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
#include <processing/jobs/callback_job.h>
#include <utils/debug.h>

typedef struct private_kernel_wintun_capture_t private_kernel_wintun_capture_t;

struct private_kernel_wintun_capture_t {

    /** Public interface. */
    kernel_wintun_capture_t public;

    /** WinDivert handle, INVALID_HANDLE_VALUE when closed. */
    HANDLE handle;

    HANDLE send_handle;


    /** Worker is exiting; set by cancel_worker / destroy. */
    bool stopping;
};

kernel_wintun_capture_t *wintun_capture = NULL;

/* SPI is stored in network byte order, as supplied by kernel_ipsec_t. */
typedef struct native_sa_t native_sa_t;
struct native_sa_t {
    native_sa_t *next;
    host_t *src, *dst;
    uint32_t spi;
    bool inbound;
};
static SRWLOCK native_lock = SRWLOCK_INIT;
static native_sa_t *native_sas;

static bool sa_matches(native_sa_t *sa, host_t *src, host_t *dst, uint32_t spi)
{
    return sa->spi == spi && src->ip_equals(src, sa->src) &&
           dst->ip_equals(dst, sa->dst);
}

static bool native_match(host_t *src, host_t *dst, chunk_t data, bool inbound)
{
    native_sa_t *sa;
    uint32_t spi;
    bool found = FALSE;
    if (data.len < 8) { return FALSE; }
    memcpy(&spi, data.ptr, sizeof(spi));
    AcquireSRWLockShared(&native_lock);
    for (sa = native_sas; sa; sa = sa->next)
    {
        if (sa->inbound == inbound && sa_matches(sa, src, dst, spi))
        { found = TRUE; break; }
    }
    ReleaseSRWLockShared(&native_lock);
    return found;
}

bool kernel_wintun_native_add(host_t *src, host_t *dst, uint32_t spi, bool inbound)
{
    native_sa_t *sa = calloc(1, sizeof(*sa)), *cur;
    if (!sa) { return FALSE; }
    sa->src = src->clone(src);
    sa->dst = dst->clone(dst);
    sa->spi = spi;
    sa->inbound = inbound;
    AcquireSRWLockExclusive(&native_lock);
    for (cur = native_sas; cur; cur = cur->next)
    {
        if (cur->inbound == inbound && sa_matches(cur, src, dst, spi))
        {
            ReleaseSRWLockExclusive(&native_lock);
            sa->src->destroy(sa->src); sa->dst->destroy(sa->dst); free(sa);
            return TRUE;
        }
    }
    sa->next = native_sas;
    native_sas = sa;
    ReleaseSRWLockExclusive(&native_lock);
    return TRUE;
}

void kernel_wintun_native_remove(host_t *src, host_t *dst, uint32_t spi)
{
    native_sa_t **link, *sa;
    AcquireSRWLockExclusive(&native_lock);
    for (link = &native_sas; (sa = *link); )
    {
        if (!src || sa_matches(sa, src, dst, spi))
        {
            *link = sa->next;
            sa->src->destroy(sa->src); sa->dst->destroy(sa->dst); free(sa);
        }
        else { link = &sa->next; }
    }
    ReleaseSRWLockExclusive(&native_lock);
}

/**
 * Filter: only inbound UDP/4500 with a non-zero first 4 bytes (= ESP-in-UDP
 * SPI). IKE NAT-T packets (first 4 bytes = 0x00000000) are NOT matched and
 * flow past the WFP callout untouched, so charon's socket-win plugin keeps
 * receiving IKE on its UDP socket as today.
 */
static const char *FILTER_ESP_IN_UDP =
    "inbound and (ip or ipv6) and udp.DstPort == 4500 and "
    "udp.PayloadLength >= 4 and "
    "(udp.Payload[0] != 0 or udp.Payload[1] != 0 or "
    " udp.Payload[2] != 0 or udp.Payload[3] != 0)";

/**
 * Worker job: one WinDivertRecv per call, requeue immediately. The
 * processor's job framework handles thread cancellation via cancel_worker.
 */
static job_requeue_t handle_capture(private_kernel_wintun_capture_t *this)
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

    if (this->stopping || this->handle == INVALID_HANDLE_VALUE)
    {
        return JOB_REQUEUE_NONE;
    }

    if (!WinDivertRecv_p(this->handle, pkt, sizeof(pkt), &pkt_len, &addr))
    {
        DWORD e = GetLastError();
        if (this->stopping || e == ERROR_NO_DATA || e == ERROR_INVALID_HANDLE)
        {
            return JOB_REQUEUE_NONE;
        }
        if (e == ERROR_INSUFFICIENT_BUFFER)
        {
            DBG2(DBG_NET, "kernel-wintun-capture: oversized packet, skipping");
            return JOB_REQUEUE_DIRECT;
        }
        DBG1(DBG_NET, "kernel-wintun-capture: WinDivertRecv failed: %lu", e);
        return JOB_REQUEUE_FAIR;
    }

    if (!WinDivertHelperParsePacket_p(pkt, pkt_len,
            &ip4, &ip6, &protocol, NULL, NULL, NULL, &udp,
            &payload, &payload_len, NULL, NULL))
    {
        DBG1(DBG_NET, "kernel-wintun-capture: parse failed (%u bytes)", pkt_len);
        return JOB_REQUEUE_DIRECT;
    }
    if ((!ip4 && !ip6) || !payload || payload_len < 8 ||
        (!udp && !(ip6 && protocol == 50 &&
                   this->send_handle != INVALID_HANDLE_VALUE)))
    {
        return JOB_REQUEUE_DIRECT;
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
        return JOB_REQUEUE_DIRECT;
    }

    if (!udp && !native_match(src, dst,
            chunk_create((u_char*)payload, payload_len), TRUE))
    {
        UINT sent = 0;
        /* Unowned ESP must continue through the Windows network stack. */
        if (!WinDivertSend_p(this->send_handle, pkt, pkt_len, &sent, &addr))
        {
            DBG1(DBG_NET, "kernel-wintun: ESP reinjection failed: %lu", GetLastError());
        }
        src->destroy(src);
        dst->destroy(dst);
        return JOB_REQUEUE_DIRECT;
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
    return JOB_REQUEUE_DIRECT;
}

/* Native ESP is limited to registered outbound SAs. */
bool kernel_wintun_send_native(packet_t *packet)
{
    private_kernel_wintun_capture_t *this =
        (private_kernel_wintun_capture_t*)wintun_capture;
    host_t *src = packet->get_source(packet);
    host_t *dst = packet->get_destination(packet);
    chunk_t data = packet->get_data(packet), a, b;
    BYTE *buf;
    WINDIVERT_ADDRESS addr = {0};
    UINT sent = 0;
    bool ok;

    if (!this || this->send_handle == INVALID_HANDLE_VALUE ||
        src->get_family(src) != AF_INET6 || dst->get_family(dst) != AF_INET6 ||
        !native_match(src, dst, data, FALSE) ||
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
    ok = WinDivertSend_p(this->send_handle, buf, 40 + data.len, &sent, &addr);
    if (!ok)
    {
        DBG1(DBG_NET, "kernel-wintun: native ESP send failed: %lu", GetLastError());
    }
    free(buf);
    return ok && sent == 40 + data.len;
}

/**
 * callback_job cancel: SetEvent equivalent. Tells WinDivertRecv to wake
 * up and return ERROR_NO_DATA so the worker bails out. Returning TRUE
 * tells the framework to skip pthread_cancel and just join us -- same
 * pattern as kernel_wintun_router::cancel_worker, for the same reason
 * (winpthreads cancellation does not fire inside WinDivertRecv).
 */
static bool cancel_worker(private_kernel_wintun_capture_t *this)
{
    this->stopping = TRUE;
    if (this->handle != INVALID_HANDLE_VALUE && WinDivertShutdown_p)
    {
        WinDivertShutdown_p(this->handle, WINDIVERT_SHUTDOWN_RECV);
    }
    return TRUE;
}

METHOD(kernel_wintun_capture_t, destroy_, void,
    private_kernel_wintun_capture_t *this)
{
    this->stopping = TRUE;
    if (this->handle != INVALID_HANDLE_VALUE)
    {
        if (WinDivertShutdown_p)
        {
            WinDivertShutdown_p(this->handle, WINDIVERT_SHUTDOWN_BOTH);
        }
        if (WinDivertClose_p)
        {
            WinDivertClose_p(this->handle);
        }
        this->handle = INVALID_HANDLE_VALUE;
    }
    lib->set(lib, "kernel-wintun-esp-handler", NULL);
    if (this->send_handle != INVALID_HANDLE_VALUE)
    {
        WinDivertClose_p(this->send_handle);
    }
    kernel_wintun_native_remove(NULL, NULL, 0);
    windivert_unload();
    wintun_capture = NULL;
    free(this);
}

kernel_wintun_capture_t *kernel_wintun_capture_create(void)
{
    private_kernel_wintun_capture_t *this;
    DWORD le;
    bool native;
    char filter[512];

    le = windivert_load();
    if (le != 0)
    {
        DBG1(DBG_KNL, "kernel-wintun-capture: windivert_load failed: GLE=%lu "
                      "(126=ERROR_MOD_NOT_FOUND -> WinDivert.dll missing next "
                      "to charon-svc.exe)", le);
        return NULL;
    }

    INIT(this,
        .public = {
            .destroy = _destroy_,
        },
        .handle = INVALID_HANDLE_VALUE,
        .send_handle = INVALID_HANDLE_VALUE,
    );

    native = lib->settings->get_bool(lib->settings,
        "%s.plugins.kernel-wintun.native_esp", FALSE, lib->ns);
    if (native)
    {
        snprintf(filter, sizeof(filter),
            "(%s) or (inbound and ipv6 and ipv6.NextHdr == 50)",
            FILTER_ESP_IN_UDP);
        this->send_handle = WinDivertOpen_p("false", WINDIVERT_LAYER_NETWORK,
                                           0, WINDIVERT_FLAG_SEND_ONLY);
        if (this->send_handle != INVALID_HANDLE_VALUE)
        {
            this->handle = WinDivertOpen_p(filter, WINDIVERT_LAYER_NETWORK,
                                           0, WINDIVERT_FLAG_RECV_ONLY);
            if (this->handle == INVALID_HANDLE_VALUE)
            {
                WinDivertClose_p(this->send_handle);
                this->send_handle = INVALID_HANDLE_VALUE;
            }
        }
        if (this->handle == INVALID_HANDLE_VALUE)
        {
            DBG1(DBG_KNL, "kernel-wintun: native ESP unavailable, using UDP only");
        }
    }
    if (this->handle == INVALID_HANDLE_VALUE)
    {
        this->handle = WinDivertOpen_p(FILTER_ESP_IN_UDP,
                                   WINDIVERT_LAYER_NETWORK, 0,
                                   WINDIVERT_FLAG_RECV_ONLY);
    }
    if (this->handle == INVALID_HANDLE_VALUE)
    {
        DWORD e = GetLastError();
        DBG1(DBG_KNL, "kernel-wintun-capture: WinDivertOpen failed: GLE=%lu "
                      "(5=ACCESS_DENIED, 2=WinDivert64.sys missing, "
                      "87=filter syntax)", e);
        windivert_unload();
        free(this);
        return NULL;
    }

    DBG1(DBG_KNL, "kernel-wintun-capture: ready -- inbound ESP-in-UDP/4500 "
                  "captured before tcpip.sys demux");

    lib->processor->queue_job(lib->processor,
        (job_t*)callback_job_create((callback_job_cb_t)handle_capture, this,
                                    NULL,
                                    (callback_job_cancel_t)cancel_worker));

    wintun_capture = &this->public;
    if (this->send_handle != INVALID_HANDLE_VALUE)
    {
        lib->set(lib, "kernel-wintun-esp-handler", wintun_capture);
        DBG1(DBG_KNL, "kernel-wintun: experimental native IPv6 ESP ready");
    }
    return &this->public;
}
