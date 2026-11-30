#include <library.h>
#include <networking/packet.h>

#include "kernel_wintun_capture.h"

static bool owns_udp(const char *src, const char *dst, uint32_t spi, size_t length)
{
    uint8_t bytes[8] = {0};
    packet_t *packet = packet_create();
    bool owned;

    memcpy(bytes, &spi, sizeof(spi));
    packet->set_source(packet, host_create_from_string((char*)src, 62000));
    packet->set_destination(packet, host_create_from_string((char*)dst, 4500));
    packet->set_data(packet, chunk_clone(chunk_create(bytes, length)));
    owned = kernel_wintun_capture_owns_udp(packet);
    packet->destroy(packet);
    return owned;
}

#define CHECK(condition) do { \
    if (!(condition)) { fprintf(stderr, "Failed: %s\n", #condition); return 1; } \
} while (0)

int main(void)
{
    host_t *v4_remote, *v4_local, *v6_remote, *v6_local;

    CHECK(library_init(NULL, "esp-transport-test"));
    v4_remote = host_create_from_string("192.0.2.1", 4500);
    v4_local = host_create_from_string("192.0.2.2", 4500);
    v6_remote = host_create_from_string("2001:db8::1", 0);
    v6_local = host_create_from_string("2001:db8::2", 0);

    CHECK(!kernel_wintun_capture_native_active());
    CHECK(!kernel_wintun_capture_supports_native(v6_local, v6_remote));
    CHECK(kernel_wintun_capture_add_sa(v4_remote, v4_local, 1, TRUE, TRUE));
    CHECK(kernel_wintun_capture_add_sa(v6_remote, v6_local, 1, TRUE, FALSE));
    CHECK(kernel_wintun_capture_add_sa(v6_remote, v6_local, 2, TRUE, TRUE));
    CHECK(kernel_wintun_capture_add_sa(v6_remote, v6_local, 2, TRUE, TRUE));
    CHECK(!kernel_wintun_capture_add_sa(v6_remote, v6_local, 2, TRUE, FALSE));
    CHECK(kernel_wintun_capture_add_sa(v6_local, v6_remote, 3, FALSE, FALSE));

    /* A peer's UDP source port can differ from its initial NAT-T port. */
    CHECK(owns_udp("192.0.2.1", "192.0.2.2", 1, 8));
    /* The peer may encapsulate even if this endpoint sends native ESP. */
    CHECK(owns_udp("2001:db8::1", "2001:db8::2", 1, 8));
    CHECK(owns_udp("2001:db8::1", "2001:db8::2", 2, 8));
    CHECK(!owns_udp("2001:db8::2", "2001:db8::1", 3, 8));
    CHECK(!owns_udp("2001:db8::1", "2001:db8::2", 0, 8));
    CHECK(!owns_udp("2001:db8::1", "2001:db8::2", 99, 8));
    CHECK(!owns_udp("2001:db8::3", "2001:db8::2", 1, 8));
    CHECK(!owns_udp("2001:db8::1", "2001:db8::3", 1, 8));
    CHECK(!owns_udp("2001:db8::1", "2001:db8::2", 1, 7));

    /* Overlapping SPIs represent a rekey, followed by removal of just the old SA. */
    CHECK(kernel_wintun_capture_add_sa(v6_remote, v6_local, 4, TRUE, FALSE));
    CHECK(owns_udp("2001:db8::1", "2001:db8::2", 4, 8));
    kernel_wintun_capture_remove_sa(v6_remote, v6_local, 1);
    CHECK(!owns_udp("2001:db8::1", "2001:db8::2", 1, 8));
    CHECK(owns_udp("2001:db8::1", "2001:db8::2", 4, 8));
    CHECK(owns_udp("2001:db8::1", "2001:db8::2", 2, 8));
    CHECK(owns_udp("192.0.2.1", "192.0.2.2", 1, 8));
    kernel_wintun_capture_remove_sa(NULL, NULL, 0);
    CHECK(!owns_udp("2001:db8::1", "2001:db8::2", 4, 8));
    CHECK(!owns_udp("192.0.2.1", "192.0.2.2", 1, 8));
    CHECK(kernel_wintun_capture_add_sa(v4_remote, v4_local, 5, TRUE, TRUE));
    CHECK(owns_udp("192.0.2.1", "192.0.2.2", 5, 8));
    kernel_wintun_capture_remove_sa(NULL, NULL, 0);

    v4_remote->destroy(v4_remote);
    v4_local->destroy(v4_local);
    v6_remote->destroy(v6_remote);
    v6_local->destroy(v6_local);
    library_deinit();
    puts("ESP ownership checks passed");
    return 0;
}
