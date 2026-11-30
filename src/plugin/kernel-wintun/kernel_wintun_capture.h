/*
 * kernel-wintun capture: WinDivert-based packet source for inbound
 * ESP-in-UDP/4500. On Windows tcpip.sys silently demuxes UDP/4500 packets
 * with a non-zero first 4 bytes (= ESP SPI) away from userland sockets and
 * into the kernel IPsec engine -- which has no SAs because charon keeps
 * them in libipsec. This component captures those packets at the WFP
 * NETWORK layer (before the demux) and feeds them into the same
 * ipsec->processor->queue_inbound pipeline that charon's receiver_t feeds
 * for IKE.
 *
 * @defgroup kernel_wintun_capture kernel_wintun_capture
 * @{ @ingroup kernel_wintun
 */

#ifndef KERNEL_WINTUN_CAPTURE_H_
#define KERNEL_WINTUN_CAPTURE_H_

#include <networking/packet.h>

typedef struct kernel_wintun_capture_t kernel_wintun_capture_t;

/**
 * Singleton that owns the WinDivert handle and the capture worker thread.
 */
struct kernel_wintun_capture_t {

    /** Destructor. Stops the worker and closes the WinDivert handle. */
    void (*destroy)(kernel_wintun_capture_t *this);
};

/**
 * Create the capture singleton. Loads WinDivert.dll, opens a NETWORK-layer
 * handle with an ESP-in-UDP filter, spawns the worker job. Returns NULL on
 * failure (DLL missing, driver install denied, filter rejected).
 */
kernel_wintun_capture_t *kernel_wintun_capture_create(void);

/** Send native IPv6 ESP without taking ownership of packet. */
bool kernel_wintun_send_native(packet_t *packet);

/** Whether the active capture can send and receive native IPv6 ESP. */
bool kernel_wintun_capture_native_active(void);

bool kernel_wintun_capture_supports_native(host_t *local, host_t *remote);

/** Check ownership of ESP-in-UDP delivered by the IKE socket. */
bool kernel_wintun_capture_owns_udp(packet_t *packet);

/** Register/remove ESP ownership for the installed endpoints and SPI. */
bool kernel_wintun_capture_add_sa(host_t *src, host_t *dst, uint32_t spi,
                                 bool inbound, bool encap);
void kernel_wintun_capture_remove_sa(host_t *src, host_t *dst, uint32_t spi);

#endif /* KERNEL_WINTUN_CAPTURE_H_ */
