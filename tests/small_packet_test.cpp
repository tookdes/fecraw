#include "small_packet.h"

#include <cassert>
#include <cstdio>
#include <cstring>

static void expect_accept(small_packet_receiver_t &rx,
                          const char *frame, int len,
                          const char *payload) {
    char out[128];
    int n = rx.receive(frame, len, out, sizeof(out));
    assert(n == (int)std::strlen(payload) + 1);
    assert(std::strcmp(out, payload) == 0);
}

int main() {
    small_packet_sender_t tx;
    small_packet_receiver_t rx;
    tx.init(128, 2);
    rx.init();

    char frame[256];

    const char one[] = "one";
    int n = tx.build_frame(one, sizeof(one), frame, sizeof(frame));
    assert(n > 0);
    expect_accept(rx, frame, n, one);
    assert(rx.receive(frame, n, frame, sizeof(frame)) == -1);

    // Use a fresh receive epoch for the wrap test. 0xfffffffe, 0xffffffff,
    // 0 and 1 are a continuous monotonic sequence under serial arithmetic.
    small_packet_receiver_t wrap_rx;
    wrap_rx.init();
    tx.seq = 0xfffffffeu;
    const char *payloads[] = {"wrap-a", "wrap-b", "wrap-c", "wrap-d"};
    for (int i = 0; i < 4; ++i) {
        n = tx.build_frame(payloads[i], (int)std::strlen(payloads[i]) + 1,
                           frame, sizeof(frame));
        assert(n > 0);
        expect_accept(wrap_rx, frame, n, payloads[i]);
    }

    // A packet older than the complete window is rejected rather than
    // re-admitted after eviction.
    char old_frame[32];
    std::memset(old_frame, 0, sizeof(old_frame));
    old_frame[0] = (char)SMALL_PKT_MARKER;
    uint32_t old_seq = 1u - (uint32_t)SMALL_PKT_DEDUP_WINDOW;
    old_frame[1] = (char)(old_seq >> 24);
    old_frame[2] = (char)(old_seq >> 16);
    old_frame[3] = (char)(old_seq >> 8);
    old_frame[4] = (char)old_seq;
    old_frame[5] = 'x';
    assert(wrap_rx.receive(old_frame, 6, frame, sizeof(frame)) == -1);

    // A peer process restart begins at seq=0 again. Resetting the authenticated
    // session epoch must make that packet admissible immediately instead of
    // waiting for it to catch up with the old 1024-packet window.
    wrap_rx.reset();
    tx.seq = 0;
    const char restart_payload[] = "restart";
    n = tx.build_frame(restart_payload, sizeof(restart_payload), frame, sizeof(frame));
    assert(n > 0);
    expect_accept(wrap_rx, frame, n, restart_payload);

    // Dynamic redundancy is now driven by protocol-v2 physical-loss feedback.
    tx.update_loss(0.80);
    tx.update_loss(0.80);
    assert(tx.get_redundancy() >= 3);

    wrap_rx.destroy();
    rx.destroy();
    std::printf("small-packet: duplicate + wraparound window OK\n");
    return 0;
}
