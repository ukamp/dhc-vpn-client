/*
 * kernel-wintun capture: see header for the why. Implementation mirrors
 * kernel_libipsec_esp_handler.c (Linux raw-socket variant): build a
 * packet_t with src/dst host_t (port 4500 from the UDP header) plus the
 * UDP payload as data, push to ipsec->processor->queue_inbound. From
 * there libipsec decrypts via SA lookup and the existing kernel-wintun
 * router::deliver_plain hands the plaintext IP to wintun.
 *
 * Copyright (C) 2026 Tobias Herbert
 *
 * Licensed under the GPL v2 or later, matching the rest of the plugin.
 */

/* windivert_loader.h FIRST -- establishes winsock2/windows include order
 * before any strongSwan header undefs CALLBACK or pulls in compat headers.
 * (windivert.h itself does not use CALLBACK, but we still want winsock2
 * before windows.h so ntohs() and friends behave.) */
#include "windivert_loader.h"

#include "kernel_wintun_capture.h"

#include <library.h>
#include <ipsec.h>
#include <esp_packet.h>
#include <networking/host.h>
#include <networking/packet.h>
#include <daemon.h>
#include <utils/debug.h>

typedef struct private_kernel_wintun_capture_t private_kernel_wintun_capture_t;

struct private_kernel_wintun_capture_t {

    /** Public interface. */
    kernel_wintun_capture_t public;

    /** WinDivert handle, INVALID_HANDLE_VALUE when closed. */
    HANDLE handle;

    HANDLE worker;
    bool native;


    LONG stopping;
};

static SRWLOCK capture_lock = SRWLOCK_INIT;
static private_kernel_wintun_capture_t *active_capture;

bool kernel_wintun_capture_native_active(void)
{
    bool supported;

    AcquireSRWLockShared(&capture_lock);
    supported = active_capture && active_capture->native &&
        !InterlockedCompareExchange(&active_capture->stopping, 0, 0);
    ReleaseSRWLockShared(&capture_lock);
    return supported;
}

bool kernel_wintun_capture_supports_native(host_t *local, host_t *remote)
{
    return kernel_wintun_capture_native_active() &&
        local->get_family(local) == AF_INET6 &&
        remote->get_family(remote) == AF_INET6 &&
        !local->is_anyaddr(local) && !remote->is_anyaddr(remote);
}

/* SPI is stored in network byte order, as supplied by kernel_ipsec_t. */
typedef struct capture_sa_t capture_sa_t;
struct capture_sa_t {
    capture_sa_t *next;
    host_t *src, *dst;
    uint32_t spi;
    bool inbound;
    bool encap;
};
static SRWLOCK sa_lock = SRWLOCK_INIT;
static capture_sa_t *capture_sas;

static bool sa_matches(capture_sa_t *sa, host_t *src, host_t *dst, uint32_t spi)
{
    return sa->spi == spi && src->ip_equals(src, sa->src) &&
           dst->ip_equals(dst, sa->dst);
}

static bool capture_match(host_t *src, host_t *dst, chunk_t data,
                          bool inbound, bool encap)
{
    capture_sa_t *sa;
    uint32_t spi;
    bool found = FALSE;
    if (data.len < 8)
    {
        return FALSE;
    }
    memcpy(&spi, data.ptr, sizeof(spi));
    if (!spi)
    {
        return FALSE;
    }
    AcquireSRWLockShared(&sa_lock);
    for (sa = capture_sas; sa; sa = sa->next)
    {
        /* IKEv2 NAT-T peers may choose encapsulation independently when
         * there is no NAT. Both receive paths still require SA ownership. */
        if (sa->inbound == inbound && (inbound || sa->encap == encap) &&
            sa_matches(sa, src, dst, spi))
        { found = TRUE; break; }
    }
    ReleaseSRWLockShared(&sa_lock);
    return found;
}

bool kernel_wintun_capture_add_sa(host_t *src, host_t *dst, uint32_t spi,
                                 bool inbound, bool encap)
{
    capture_sa_t *sa = calloc(1, sizeof(*sa)), *cur;
    if (!sa) { return FALSE; }
    sa->src = src->clone(src);
    sa->dst = dst->clone(dst);
    sa->spi = spi;
    if (!sa->src || !sa->dst)
    {
        DESTROY_IF(sa->src);
        DESTROY_IF(sa->dst);
        free(sa);
        return FALSE;
    }
    sa->inbound = inbound;
    sa->encap = encap;
    AcquireSRWLockExclusive(&sa_lock);
    for (cur = capture_sas; cur; cur = cur->next)
    {
        if (cur->inbound == inbound && sa_matches(cur, src, dst, spi))
        {
            bool same_transport = cur->encap == encap;
            ReleaseSRWLockExclusive(&sa_lock);
            sa->src->destroy(sa->src); sa->dst->destroy(sa->dst); free(sa);
            return same_transport;
        }
    }
    sa->next = capture_sas;
    capture_sas = sa;
    ReleaseSRWLockExclusive(&sa_lock);
    return TRUE;
}

void kernel_wintun_capture_remove_sa(host_t *src, host_t *dst, uint32_t spi)
{
    capture_sa_t **link, *sa;
    AcquireSRWLockExclusive(&sa_lock);
    for (link = &capture_sas; (sa = *link); )
    {
        if (!src || sa_matches(sa, src, dst, spi))
        {
            *link = sa->next;
            sa->src->destroy(sa->src); sa->dst->destroy(sa->dst); free(sa);
        }
        else { link = &sa->next; }
    }
    ReleaseSRWLockExclusive(&sa_lock);
}

/**
 * Filter: only inbound UDP/4500 with a non-zero first 4 bytes (= ESP-in-UDP
 * SPI). IKE NAT-T packets (first 4 bytes = 0x00000000) are NOT matched and
 * flow past the WFP callout untouched, so charon's socket-win plugin keeps
 * receiving IKE on its UDP socket as today.
 */
static const char *FILTER_ESP_IN_UDP =
    "inbound and (ip or ipv6) and udp.DstPort == %u and "
    "udp.PayloadLength >= 8 and "
    "(udp.Payload[0] != 0 or udp.Payload[1] != 0 or "
    " udp.Payload[2] != 0 or udp.Payload[3] != 0)";

static void pass_packet(private_kernel_wintun_capture_t *this, BYTE *pkt,
                        UINT pkt_len, WINDIVERT_ADDRESS *addr)
{
    UINT sent = 0;

    /* Injection through the capturing handle continues at lower priority. */
    if (!WinDivertSend_p(this->handle, pkt, pkt_len, &sent, addr) ||
        sent != pkt_len)
    {
        DBG2(DBG_NET, "kernel-wintun: ESP reinjection failed: %lu", GetLastError());
    }
}

bool kernel_wintun_capture_owns_udp(packet_t *packet)
{
    return capture_match(packet->get_source(packet), packet->get_destination(packet),
                         packet->get_data(packet), TRUE, TRUE);
}

static bool capture_packet(private_kernel_wintun_capture_t *this)
{
    BYTE pkt[0xFFFF];
    WINDIVERT_ADDRESS addr;
    UINT pkt_len = 0;
    PWINDIVERT_IPHDR  ip4 = NULL;
    PWINDIVERT_IPV6HDR ip6 = NULL;
    PWINDIVERT_UDPHDR udp = NULL;
    PVOID payload = NULL;
    UINT  payload_len = 0;
    UINT8 protocol = 0;
    host_t *src, *dst;
    chunk_t data;
    packet_t *packet;

    if (InterlockedCompareExchange(&this->stopping, 0, 0))
    {
        return FALSE;
    }

    if (!WinDivertRecv_p(this->handle, pkt, sizeof(pkt), &pkt_len, &addr))
    {
        DWORD e = GetLastError();
        if (InterlockedCompareExchange(&this->stopping, 0, 0) || e == ERROR_NO_DATA || e == ERROR_INVALID_HANDLE)
        {
            return FALSE;
        }
        if (e == ERROR_INSUFFICIENT_BUFFER)
        {
            DBG2(DBG_NET, "kernel-wintun-capture: oversized packet, skipping");
            return TRUE;
        }
        DBG1(DBG_NET, "kernel-wintun-capture: WinDivertRecv failed: %lu", e);
        Sleep(1);
        return TRUE;
    }

    if (!WinDivertHelperParsePacket_p(pkt, pkt_len,
            &ip4, &ip6, &protocol, NULL, NULL, NULL, &udp,
            &payload, &payload_len, NULL, NULL))
    {
        pass_packet(this, pkt, pkt_len, &addr);
        return TRUE;
    }
    if ((!ip4 && !ip6) || !payload || payload_len < 8 ||
        (!udp && !(ip6 && protocol == 50 && this->native)))
    {
        pass_packet(this, pkt, pkt_len, &addr);
        return TRUE;
    }

    /* UDP ports identify NAT-T; native ESP uses port zero. */
    if (ip4)
    {
        src = host_create_from_chunk(AF_INET,
            chunk_create((u_char*)&ip4->SrcAddr, sizeof(ip4->SrcAddr)),
            udp ? ntohs(udp->SrcPort) : 0);
        dst = host_create_from_chunk(AF_INET,
            chunk_create((u_char*)&ip4->DstAddr, sizeof(ip4->DstAddr)),
            udp ? ntohs(udp->DstPort) : 0);
    }
    else
    {
        src = host_create_from_chunk(AF_INET6,
            chunk_create((u_char*)&ip6->SrcAddr, sizeof(ip6->SrcAddr)),
            udp ? ntohs(udp->SrcPort) : 0);
        dst = host_create_from_chunk(AF_INET6,
            chunk_create((u_char*)&ip6->DstAddr, sizeof(ip6->DstAddr)),
            udp ? ntohs(udp->DstPort) : 0);
    }
    if (!src || !dst)
    {
        DESTROY_IF(src);
        DESTROY_IF(dst);
        pass_packet(this, pkt, pkt_len, &addr);
        return TRUE;
    }

    if (!capture_match(src, dst, chunk_create(payload, payload_len), TRUE, udp != NULL))
    {
        pass_packet(this, pkt, pkt_len, &addr);
        src->destroy(src);
        dst->destroy(dst);
        return TRUE;
    }

    DBG2(DBG_NET, "kernel-wintun-capture: ESP %#H -> %#H (%u bytes), queueing",
         src, dst, payload_len);

    data = chunk_clone(chunk_create((u_char*)payload, payload_len));
    packet = packet_create();
    packet->set_source(packet, src);
    packet->set_destination(packet, dst);
    packet->set_data(packet, data);
    ipsec->processor->queue_inbound(ipsec->processor,
                                    esp_packet_create_from_packet(packet));
    return TRUE;
}

/* Native ESP is limited to registered outbound SAs. */
bool kernel_wintun_send_native(packet_t *packet)
{
    private_kernel_wintun_capture_t *this;
    host_t *src = packet->get_source(packet);
    host_t *dst = packet->get_destination(packet);
    chunk_t data = packet->get_data(packet), a, b;
    BYTE *buf;
    WINDIVERT_ADDRESS addr = {0};
    UINT sent = 0;
    bool ok;

    if (src->get_family(src) != AF_INET6 || dst->get_family(dst) != AF_INET6 ||
        !capture_match(src, dst, data, FALSE, FALSE) ||
        data.len < 8 || data.len > 65535 - 40)
    {
        return FALSE;
    }
    a = src->get_address(src);
    b = dst->get_address(dst);
    buf = calloc(1, 40 + data.len);
    if (!buf)
    {
        return FALSE;
    }
    buf[0] = 0x60;
    buf[4] = data.len >> 8;
    buf[5] = data.len & 0xff;
    buf[6] = 50; /* ESP */
    buf[7] = 64;
    memcpy(buf + 8, a.ptr, 16);
    memcpy(buf + 24, b.ptr, 16);
    memcpy(buf + 40, data.ptr, data.len);
    addr.Layer = WINDIVERT_LAYER_NETWORK;
    addr.Outbound = 1;
    addr.IPv6 = 1;
    AcquireSRWLockShared(&capture_lock);
    this = active_capture;
    ok = this && this->native && !InterlockedCompareExchange(&this->stopping, 0, 0) &&
         WinDivertSend_p(this->handle, buf, 40 + data.len, &sent, &addr);
    ReleaseSRWLockShared(&capture_lock);
    if (!ok)
    {
        DBG1(DBG_NET, "kernel-wintun: native ESP send failed: %lu", GetLastError());
    }
    free(buf);
    return ok && sent == 40 + data.len;
}

static DWORD WINAPI capture_worker(LPVOID arg)
{
    private_kernel_wintun_capture_t *this = arg;

    while (capture_packet(this))
    {
    }
    InterlockedExchange(&this->stopping, TRUE);
    return 0;
}

METHOD(kernel_wintun_capture_t, destroy_, void,
    private_kernel_wintun_capture_t *this)
{
    /* Exclude new senders and wait out any sender holding the handle. */
    AcquireSRWLockExclusive(&capture_lock);
    active_capture = NULL;
    ReleaseSRWLockExclusive(&capture_lock);
    lib->set(lib, "kernel-wintun-esp-handler", NULL);

    InterlockedExchange(&this->stopping, TRUE);
    if (!WinDivertShutdown_p(this->handle, WINDIVERT_SHUTDOWN_RECV))
    {
        CancelSynchronousIo(this->worker);
    }
    WaitForSingleObject(this->worker, INFINITE);
    CloseHandle(this->worker);
    WinDivertClose_p(this->handle);
    kernel_wintun_capture_remove_sa(NULL, NULL, 0);
    windivert_unload();
    free(this);
}

kernel_wintun_capture_t *kernel_wintun_capture_create(void)
{
    private_kernel_wintun_capture_t *this;
    uint16_t port = charon->socket->get_port(charon->socket, TRUE);
    char udp_filter[384], filter[512];
    DWORD error;

    if (!port)
    {
        DBG1(DBG_KNL, "kernel-wintun: no local UDP encapsulation socket");
        return NULL;
    }
    error = windivert_load();
    if (error)
    {
        DBG1(DBG_KNL, "kernel-wintun: WinDivert load failed: %lu", error);
        return NULL;
    }

    INIT(this,
        .public = {
            .destroy = _destroy_,
        },
        .native = lib->settings->get_bool(lib->settings,
            "%s.plugins.kernel-wintun.native_esp", FALSE, lib->ns),
    );

    snprintf(udp_filter, sizeof(udp_filter), FILTER_ESP_IN_UDP, (unsigned)port);
    snprintf(filter, sizeof(filter), "(%s) or (inbound and ipv6 and protocol == 50)",
             udp_filter);
    this->handle = WinDivertOpen_p(this->native ? filter : udp_filter,
                                   WINDIVERT_LAYER_NETWORK, 0, 0);
    if (this->native && this->handle == INVALID_HANDLE_VALUE)
    {
        DBG1(DBG_KNL, "kernel-wintun: native ESP capture unavailable, trying UDP only");
        this->native = FALSE;
        this->handle = WinDivertOpen_p(udp_filter, WINDIVERT_LAYER_NETWORK, 0, 0);
    }
    if (this->handle == INVALID_HANDLE_VALUE)
    {
        DBG1(DBG_KNL, "kernel-wintun: WinDivertOpen failed: %lu", GetLastError());
        windivert_unload();
        free(this);
        return NULL;
    }

    this->worker = CreateThread(NULL, 0, capture_worker, this, 0, NULL);
    if (!this->worker)
    {
        DBG1(DBG_KNL, "kernel-wintun: cannot start capture worker: %lu", GetLastError());
        WinDivertClose_p(this->handle);
        windivert_unload();
        free(this);
        return NULL;
    }

    AcquireSRWLockExclusive(&capture_lock);
    active_capture = this;
    ReleaseSRWLockExclusive(&capture_lock);
    if (this->native)
    {
        /* Retain the capability marker used by the integration NAT-D experiment. */
        lib->set(lib, "kernel-wintun-esp-handler", &this->public);
    }
    DBG1(DBG_KNL, "kernel-wintun: ESP capture ready on UDP/%u%s", (unsigned)port,
         this->native ? " and native IPv6" : "");
    return &this->public;
}
