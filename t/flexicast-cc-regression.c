#include "picotest.h"
#include "picotls/openssl.h"
#include "quicly/defaults.h"
#include "quicly/flexicast.h"
#include "quicly/flexicast_cc.h"
#include "../lib/flexicast_member_map.h"

static quicly_flexicast_cc_config_t regression_config(void)
{
    return (quicly_flexicast_cc_config_t){.maximum_members = 64,
                                          .startup_rate_bytes_per_second = 100000,
                                          .minimum_rate_bytes_per_second = 2000,
                                          .maximum_rate_bytes_per_second = 1000000,
                                          .maximum_datagram_size = 1200,
                                          .feedback_timeout_msec = 100};
}

static void test_multicast_zero_time_and_idle(void)
{
    quicly_flexicast_cc_config_t config = regression_config();
    quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&config, 0);
    quicly_flexicast_cc_output_t output;

    ok(cc != NULL);
    ok(quicly_flexicast_cc_on_member_added(cc, 1, 0) == 0);
    quicly_flexicast_cc_get_output(cc, &output);
    /* idle group has no packets awaiting feedback and does not decay its rate */
    ok(output.next_timeout == INT64_MAX);
    for (int64_t now = 100; now <= 600; now += 100)
        quicly_flexicast_cc_on_timeout(cc, now);
    quicly_flexicast_cc_get_output(cc, &output);
    ok(output.rate_bytes_per_second == 100000 && output.reason == QUICLY_FLEXICAST_CC_REASON_NONE);

    /* sending a packet arms the feedback deadline at 0 + 100 ms */
    quicly_flexicast_cc_on_packet_sent(cc, 0, 1200, 0);
    quicly_flexicast_cc_get_output(cc, &output);
    ok(output.next_timeout == 100);
    for (int64_t now = 100; now <= 300; now += 100)
        quicly_flexicast_cc_on_timeout(cc, now);
    quicly_flexicast_cc_get_output(cc, &output);
    ok(output.rate_bytes_per_second == 50000 && output.reason == QUICLY_FLEXICAST_CC_REASON_TIMEOUT);

    /* once the sent packet is acknowledged, the timer disarms and further idle periods do not halve the rate */
    quicly_flexicast_feedback_t caught_up = {
        .member_id = 1, .epoch = 1, .largest_acknowledged = 0, .acked_packets = 1, .acked_bytes = 1200, .now = 310};
    quicly_flexicast_cc_on_feedback(cc, &caught_up);
    quicly_flexicast_cc_get_output(cc, &output);
    ok(output.next_timeout == INT64_MAX);
    uint64_t post_ack_rate = output.rate_bytes_per_second;
    for (int64_t now = 410; now <= 1010; now += 100)
        quicly_flexicast_cc_on_timeout(cc, now);
    quicly_flexicast_cc_get_output(cc, &output);
    ok(output.rate_bytes_per_second == post_ack_rate && output.next_timeout == INT64_MAX &&
       output.reason == QUICLY_FLEXICAST_CC_REASON_NONE);
    /* sending another packet rearms the feedback timer */
    quicly_flexicast_cc_on_packet_sent(cc, 1, 1200, 1050);
    quicly_flexicast_cc_get_output(cc, &output);
    ok(output.next_timeout == 1150);

    quicly_flexicast_cc_on_epoch_reset(cc, 0);
    quicly_flexicast_cc_get_output(cc, &output);
    ok(output.next_timeout == INT64_MAX);

    quicly_flexicast_feedback_t feedback = {.member_id = 1, .epoch = 1, .lost_packets = 1, .now = 0};
    quicly_flexicast_cc_on_feedback(cc, &feedback);
    quicly_flexicast_cc_get_output(cc, &output);
    uint64_t after_loss = post_ack_rate * 7 / 10;
    ok(output.rate_bytes_per_second == after_loss && output.reason == QUICLY_FLEXICAST_CC_REASON_LOSS);
    feedback.epoch = 2;
    feedback.now = 1;
    quicly_flexicast_cc_on_feedback(cc, &feedback);
    quicly_flexicast_cc_get_output(cc, &output);
    ok(output.rate_bytes_per_second == after_loss);

    quicly_flexicast_cc_on_epoch_reset(cc, 0);
    feedback = (quicly_flexicast_feedback_t){.member_id = 1, .epoch = 1, .ecn_ce_count = 1, .now = 0};
    quicly_flexicast_cc_on_feedback(cc, &feedback);
    quicly_flexicast_cc_get_output(cc, &output);
    uint64_t rate = output.rate_bytes_per_second;
    ok(rate < after_loss && output.reason == QUICLY_FLEXICAST_CC_REASON_ECN);
    feedback.epoch = 2;
    feedback.now = 1;
    quicly_flexicast_cc_on_feedback(cc, &feedback);
    quicly_flexicast_cc_get_output(cc, &output);
    ok(output.rate_bytes_per_second == rate);
    quicly_flexicast_cc_free_multicast(cc);
}

static void test_multicast_ack_grouping_invariance(void)
{
    uint64_t rates[2] = {0};
    for (int split = 0; split != 2; ++split) {
        quicly_flexicast_cc_config_t config = regression_config();
        quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&config, 100);
        quicly_flexicast_cc_output_t output;
        ok(cc != NULL);
        ok(quicly_flexicast_cc_on_member_added(cc, 1, 100) == 0);
        if (!split) {
            quicly_flexicast_feedback_t fb = {.member_id = 1,
                                              .epoch = 1,
                                              .largest_acknowledged = 7,
                                              .acked_packets = 8,
                                              .acked_bytes = 8 * 1200,
                                              .minimum_rtt_msec = 20,
                                              .latest_rtt_msec = 20,
                                              .smoothed_rtt_msec = 20,
                                              .now = 120};
            quicly_flexicast_cc_on_feedback(cc, &fb);
        } else {
            for (uint64_t i = 0; i != 8; ++i) {
                quicly_flexicast_feedback_t fb = {.member_id = 1,
                                                  .epoch = i + 1,
                                                  .largest_acknowledged = i,
                                                  .acked_packets = 1,
                                                  .acked_bytes = 1200,
                                                  .minimum_rtt_msec = 20,
                                                  .latest_rtt_msec = 20,
                                                  .smoothed_rtt_msec = 20,
                                                  .now = 120 + (int64_t)i};
                quicly_flexicast_cc_on_feedback(cc, &fb);
            }
        }
        quicly_flexicast_cc_get_output(cc, &output);
        rates[split] = output.rate_bytes_per_second;
        quicly_flexicast_cc_free_multicast(cc);
    }
    ok(rates[0] > 100000 && rates[1] > 100000);
    /* 1x8-packet ACK and 8x1-packet ACKs for the same 9600 bytes stay tightly aligned */
    uint64_t diff = rates[0] > rates[1] ? rates[0] - rates[1] : rates[1] - rates[0];
    ok(diff <= rates[0] / 20);
}

static void test_multicast_feedback_epochs(void)
{
    quicly_flexicast_cc_config_t config = regression_config();
    quicly_flexicast_cc_output_t output;
    config.startup_rate_bytes_per_second = 2000000;
    quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&config, 100);
    ok(cc != NULL);
    ok(quicly_flexicast_cc_on_member_added(cc, 1, 100) == 0);
    quicly_flexicast_cc_on_packet_sent(cc, 0, 1200, 150);
    quicly_flexicast_feedback_t feedback = {.member_id = 1, .epoch = 2, .largest_acknowledged = 0, .lost_packets = 1, .now = 200};
    quicly_flexicast_cc_on_feedback(cc, &feedback);
    quicly_flexicast_cc_get_output(cc, &output);
    ok(output.rate_bytes_per_second == 700000); /* reduce the clamped starting rate */
    quicly_flexicast_cc_on_packet_sent(cc, 1, 1200, 210);
    feedback.now = 400;
    quicly_flexicast_cc_on_feedback(cc, &feedback);
    feedback.epoch = 1;
    feedback.now = 500;
    quicly_flexicast_cc_on_feedback(cc, &feedback);
    quicly_flexicast_cc_get_output(cc, &output);
    ok(output.rate_bytes_per_second == 700000 && output.reason == QUICLY_FLEXICAST_CC_REASON_NONE);
    /* replayed reports do not defer the missing-feedback deadline */
    quicly_flexicast_cc_on_timeout(cc, 500);
    quicly_flexicast_cc_get_output(cc, &output);
    ok(output.next_timeout == 600);
    quicly_flexicast_cc_on_epoch_reset(cc, 510);
    feedback.now = 520;
    quicly_flexicast_cc_on_feedback(cc, &feedback);
    quicly_flexicast_cc_get_output(cc, &output);
    ok(output.rate_bytes_per_second == 490000 && output.reason == QUICLY_FLEXICAST_CC_REASON_LOSS);
    feedback.epoch = 2;
    feedback.lost_packets = 0;
    feedback.acked_packets = 1;
    feedback.acked_bytes = 1200;
    feedback.now = 530;
    quicly_flexicast_cc_on_feedback(cc, &feedback);
    quicly_flexicast_cc_get_output(cc, &output);
    uint64_t rate = output.rate_bytes_per_second;
    ok(rate > 490000 && output.reason == QUICLY_FLEXICAST_CC_REASON_ACK);
    feedback.now = 540;
    quicly_flexicast_cc_on_feedback(cc, &feedback);
    quicly_flexicast_cc_get_output(cc, &output);
    ok(output.rate_bytes_per_second == rate && output.reason == QUICLY_FLEXICAST_CC_REASON_NONE);
    quicly_flexicast_cc_free_multicast(cc);
}

static void test_member_map_collisions(void)
{
    flexicast_member_map_t map = {0};
    uint64_t ids[32];
    ok(flexicast_member_map_reserve(&map, 32) == 0);
    /* all probe chains wrap around the end of the table */
    for (uint64_t id = 1, count = 0; count != 32; ++id) {
        if ((flexicast_member_hash(id) & (map.capacity - 1)) == map.capacity - 1)
            ids[count++] = id;
    }
    for (size_t i = 0; i != 32; ++i)
        flexicast_member_map_set(&map, ids[i], i);
    int intact = 1;
    for (size_t i = 0; i != 32; ++i) {
        size_t removed = i * 13 % 32;
        flexicast_member_map_remove(&map, ids[removed]);
        intact &= flexicast_member_map_find(&map, ids[removed]) == -1;
        for (size_t j = 0; j != 32; ++j) {
            if (j != removed)
                intact &= flexicast_member_map_find(&map, ids[j]) == (int)j;
        }
        flexicast_member_map_set(&map, ids[removed], removed);
    }
    ok(intact);
    flexicast_member_map_dispose(&map);
}

static quicly_flexicast_flow_t *create_regression_flow_at(quicly_flexicast_cc_t **out_cc, uint64_t first_packet_number)
{
    static const uint8_t fid[2] = {0x03, 0xe8};
    uint8_t secret[PTLS_MAX_DIGEST_SIZE] = {0};
    quicly_flexicast_cc_config_t cc_cfg = regression_config();
    quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&cc_cfg, 100);
    quicly_flexicast_flow_t *flow = NULL;
    quicly_flexicast_config_t config = {.flow_id = quicly_flexicast_flow_id_init(fid, sizeof(fid)),
                                        .cipher_suite = &ptls_openssl_aes128gcmsha256,
                                        .crypto_engine = &quicly_default_crypto_engine,
                                        .traffic_secret = ptls_iovec_init(secret, ptls_openssl_aes128gcmsha256.hash->digest_size),
                                        .cc = cc,
                                        .first_packet_number = first_packet_number,
                                        .now = 100};
    ok(cc != NULL);
    ok(quicly_flexicast_flow_create(&flow, &config) == QUICLY_FLEXICAST_OK);
    *out_cc = cc;
    return flow;
}

static quicly_flexicast_flow_t *create_regression_flow(quicly_flexicast_cc_t **out_cc)
{
    return create_regression_flow_at(out_cc, 0);
}

static void test_nonzero_start_submission_deadline(void)
{
    static const uint64_t starts[] = {0, 2046, 2047, 4096};
    for (size_t i = 0; i != sizeof(starts) / sizeof(starts[0]); ++i) {
        quicly_flexicast_cc_t *cc;
        quicly_flexicast_flow_t *flow = create_regression_flow_at(&cc, starts[i]);
        ok(quicly_flexicast_attach(flow, 1, 100) == 0);
        uint8_t packet[256];
        size_t size;
        uint64_t pn;
        for (int j = 0; j != 2; ++j) {
            ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init("abcd", 4), packet, sizeof(packet), &size, &pn, 110 + 10 * j) ==
               0);
            ok(pn == starts[i] + j);
        }
        quicly_flexicast_cc_output_t output;
        quicly_flexicast_cc_get_flow_output(flow, &output);
        ok(output.next_timeout == 210);
        quicly_flexicast_send_context_t context = {
            .pacing_rate_bytes_per_second = 100000, .physical_fanout = 1, .flags = QUICLY_FLEXICAST_SAMPLE_VALID};
        ok(quicly_flexicast_mark_submitted(flow, 0, starts[i], 190, &context) == 0);
        ok(quicly_flexicast_mark_submitted(flow, 0, starts[i] + 1, 191, &context) == 0);
        quicly_flexicast_cc_get_flow_output(flow, &output);
        ok(output.next_timeout == 290);
        /* The old queue deadline must not consume a timeout probe. */
        quicly_flexicast_cc_on_flow_timeout(flow, 210);
        quicly_flexicast_cc_get_flow_output(flow, &output);
        ok(output.next_timeout == 290 && output.rate_bytes_per_second == 100000);
        quicly_flexicast_flow_free(flow);
        quicly_flexicast_cc_free_multicast(cc);
    }
}

static void test_rekey_inactive_members(void)
{
    quicly_flexicast_cc_t *cc = NULL;
    quicly_flexicast_flow_t *flow = create_regression_flow(&cc);
    uint8_t packet[128], next_secret[PTLS_MAX_DIGEST_SIZE] = {1};
    uint64_t pn;
    size_t size, acked, lost, completed;
    quicly_flexicast_cc_output_t output;
    quicly_flexicast_member_stats_t stats;

    ok(quicly_flexicast_attach(flow, 1, 100) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_attach(flow, 2, 100) == QUICLY_FLEXICAST_OK);
    for (unsigned i = 0; i != 4; ++i)
        ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init(NULL, 0), packet, sizeof(packet), &size, &pn, 110) ==
           QUICLY_FLEXICAST_OK);
    quicly_ack_frame_t ack = {
        .largest_acknowledged = 3, .smallest_acknowledged = 3, .ack_block_lengths = {1}, .ecn_counts = {0, 0, 1}};
    ok(quicly_flexicast_ack_frame(flow, 1, &ack, 0, &acked, &lost, &completed, 200) == QUICLY_FLEXICAST_OK);
    quicly_flexicast_cc_get_flow_output(flow, &output);
    uint64_t learned_rate = output.rate_bytes_per_second;
    ok(learned_rate == 85000);
    ack = (quicly_ack_frame_t){.largest_acknowledged = 3, .smallest_acknowledged = 0, .ack_block_lengths = {4}};
    ok(quicly_flexicast_ack_frame(flow, 2, &ack, 0, &acked, &lost, &completed, 201) == QUICLY_FLEXICAST_OK);

    ok(quicly_flexicast_flow_rekey(flow, ptls_iovec_init(next_secret, ptls_openssl_aes128gcmsha256.hash->digest_size), 4, 300) ==
       QUICLY_FLEXICAST_OK);
    quicly_flexicast_cc_get_flow_output(flow, &output);
    ok(quicly_flexicast_num_members(flow) == 0 && output.next_timeout == INT64_MAX);
    ok(output.limiting_member_id == 0);
    uint64_t idle_rate = output.rate_bytes_per_second;
    quicly_flexicast_cc_on_flow_timeout(flow, 1300);
    quicly_flexicast_cc_get_flow_output(flow, &output);
    ok(output.reason == QUICLY_FLEXICAST_CC_REASON_NONE && output.rate_bytes_per_second == idle_rate);

    /* suspended member 1 does not constrain rate or collect missing-feedback probes */
    ok(quicly_flexicast_attach(flow, 2, 1400) == QUICLY_FLEXICAST_OK);
    quicly_flexicast_cc_get_flow_output(flow, &output);
    ok(output.next_timeout == INT64_MAX);
    for (int64_t now = 1500; now <= 1700; now += 100) {
        ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init(NULL, 0), packet, sizeof(packet), &size, &pn, now - 10) ==
           QUICLY_FLEXICAST_OK);
        ack = (quicly_ack_frame_t){.largest_acknowledged = pn, .smallest_acknowledged = pn, .ack_block_lengths = {1}};
        ok(quicly_flexicast_ack_frame(flow, 2, &ack, 0, &acked, &lost, &completed, now - 1) == QUICLY_FLEXICAST_OK);
        quicly_flexicast_cc_on_flow_timeout(flow, now);
    }
    quicly_flexicast_cc_get_flow_output(flow, &output);
    ok(output.reason == QUICLY_FLEXICAST_CC_REASON_NONE);
    ok(output.limiting_member_id == 2 && output.rate_bytes_per_second > learned_rate);

    /* suspending preserves path history */
    ok(quicly_flexicast_detach(flow, 2, 1800) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_attach(flow, 1, 1800) == QUICLY_FLEXICAST_OK);
    quicly_flexicast_cc_get_flow_output(flow, &output);
    ok(output.rate_bytes_per_second == learned_rate);
    ok(quicly_flexicast_get_member_stats(flow, 1, &stats) == QUICLY_FLEXICAST_OK && stats.delivered_packets == 1);
    quicly_flexicast_flow_free(flow);
    quicly_flexicast_cc_free_multicast(cc);
}

static void test_rekey_16k_member_replacement(void)
{
    static const uint8_t fid[4] = {0x16, 0x38, 0x40, 0x01};
    uint8_t secret0[32] = {1}, secret1[32] = {2};
    quicly_flexicast_cc_config_t cc_cfg = regression_config();
    cc_cfg.maximum_members = QUICLY_FLEXICAST_HARD_MAX_MEMBERS;
    quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&cc_cfg, 0);
    quicly_flexicast_flow_t *flow = NULL;
    quicly_flexicast_config_t cfg = {.flow_id = quicly_flexicast_flow_id_init(fid, sizeof(fid)),
                                     .cipher_suite = &ptls_openssl_aes128gcmsha256,
                                     .crypto_engine = &quicly_default_crypto_engine,
                                     .traffic_secret = ptls_iovec_init(secret0, sizeof(secret0)),
                                     .max_members = QUICLY_FLEXICAST_HARD_MAX_MEMBERS,
                                     .cc = cc};
    ok(cc != NULL && quicly_flexicast_flow_create(&flow, &cfg) == QUICLY_FLEXICAST_OK);
    int attached = 1;
    for (uint64_t id = 1; id <= QUICLY_FLEXICAST_HARD_MAX_MEMBERS; ++id)
        attached &= quicly_flexicast_attach(flow, id, 0) == QUICLY_FLEXICAST_OK;
    ok(attached && quicly_flexicast_num_members(flow) == QUICLY_FLEXICAST_HARD_MAX_MEMBERS);
    ok(quicly_flexicast_flow_rekey(flow, ptls_iovec_init(secret1, sizeof(secret1)), 1, 1) == QUICLY_FLEXICAST_OK);

    int replaced = 1;
    for (uint64_t id = 1; id <= QUICLY_FLEXICAST_HARD_MAX_MEMBERS; ++id)
        replaced &= quicly_flexicast_attach(flow, QUICLY_FLEXICAST_HARD_MAX_MEMBERS + id, 2) == QUICLY_FLEXICAST_OK;
    ok(replaced && quicly_flexicast_num_members(flow) == QUICLY_FLEXICAST_HARD_MAX_MEMBERS);

    quicly_flexicast_flow_free(flow);
    quicly_flexicast_cc_free_multicast(cc);
}

static void test_duplicate_ack_delivery_clock(void)
{
    uint64_t delivery_rate = 0;
    for (unsigned replay = 0; replay != 2; ++replay) {
        quicly_flexicast_cc_t *cc = NULL;
        quicly_flexicast_flow_t *flow = create_regression_flow(&cc);
        uint8_t packet[256], payload[100] = {0};
        uint64_t pn;
        size_t size, acked, lost, completed;
        quicly_flexicast_member_stats_t stats;
        ok(quicly_flexicast_attach(flow, 1, 100) == QUICLY_FLEXICAST_OK);
        for (unsigned i = 0; i != 3; ++i)
            ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init(payload, sizeof(payload)), packet, sizeof(packet), &size, &pn,
                                              100 + i) == QUICLY_FLEXICAST_OK);
        quicly_ack_frame_t ack = {.largest_acknowledged = 0, .smallest_acknowledged = 0, .ack_block_lengths = {1}};
        ok(quicly_flexicast_ack_frame(flow, 1, &ack, 0, &acked, &lost, &completed, 200) == QUICLY_FLEXICAST_OK);
        if (replay) {
            ok(quicly_flexicast_ack_frame(flow, 1, &ack, 0, &acked, &lost, &completed, 299) == QUICLY_FLEXICAST_OK);
            ok(acked == 0 && lost == 0 && completed == 0);
            ok(quicly_flexicast_get_member_stats(flow, 1, &stats) == QUICLY_FLEXICAST_OK);
            ok(stats.last_feedback_at == 200 && stats.feedback_epoch == 1);
        }
        ack.largest_acknowledged = ack.smallest_acknowledged = 1;
        ok(quicly_flexicast_ack_frame(flow, 1, &ack, 0, &acked, &lost, &completed, 300) == QUICLY_FLEXICAST_OK);
        ack.largest_acknowledged = ack.smallest_acknowledged = 2;
        ok(quicly_flexicast_ack_frame(flow, 1, &ack, 0, &acked, &lost, &completed, 400) == QUICLY_FLEXICAST_OK);
        ok(quicly_flexicast_get_member_stats(flow, 1, &stats) == QUICLY_FLEXICAST_OK);
        ok(stats.delivery_rate_bytes_per_second == size * 10 && stats.feedback_epoch == 3);
        if (replay)
            ok(stats.delivery_rate_bytes_per_second == delivery_rate);
        else
            delivery_rate = stats.delivery_rate_bytes_per_second;
        quicly_flexicast_flow_free(flow);
        quicly_flexicast_cc_free_multicast(cc);
    }
}

typedef struct st_legacy_cc_t {
    quicly_flexicast_cc_t super;
    uint64_t active_member;
} legacy_cc_t;

static int legacy_on_member_added(quicly_flexicast_cc_t *_cc, uint64_t member_id, int64_t now)
{
    legacy_cc_t *cc = (legacy_cc_t *)_cc;
    cc->active_member = member_id;
    cc->super.output.limiting_member_id = member_id;
    cc->super.output.next_timeout = now + cc->super.config.feedback_timeout_msec;
    return 0;
}

static void legacy_on_member_removed(quicly_flexicast_cc_t *_cc, uint64_t member_id, int64_t now)
{
    legacy_cc_t *cc = (legacy_cc_t *)_cc;
    (void)now;
    if (cc->active_member == member_id) {
        cc->active_member = 0;
        cc->super.output.limiting_member_id = 0;
        cc->super.output.next_timeout = INT64_MAX;
    }
}

static void test_suspend_legacy_controller(void)
{
    static quicly_flexicast_cc_type_t type = {
        .name = "legacy",
        .on_member_added = legacy_on_member_added,
        .on_member_removed = legacy_on_member_removed,
    };
    legacy_cc_t cc = {0};
    quicly_flexicast_cc_config_t config = regression_config();
    quicly_flexicast_cc_output_t output;

    ok(quicly_flexicast_cc_init(&cc.super, &type, &config) == 0);
    ok(quicly_flexicast_cc_on_member_added(&cc.super, 1, 100) == 0);
    /* controller without on_member_suspended falls back cleanly to on_member_removed */
    quicly_flexicast_cc_on_member_suspended(&cc.super, 1, 200);
    quicly_flexicast_cc_get_output(&cc.super, &output);
    ok(output.next_timeout == INT64_MAX && output.limiting_member_id == 0);
    ok(quicly_flexicast_cc_on_member_added(&cc.super, 1, 300) == 0);
    quicly_flexicast_cc_get_output(&cc.super, &output);
    ok(output.next_timeout == 400 && output.limiting_member_id == 1);
}

static void test_abandon_and_exclusive_reuse(void)
{
    quicly_flexicast_cc_t *cc = NULL;
    quicly_flexicast_flow_t *flow = create_regression_flow(&cc);
    quicly_flexicast_cc_output_t output;
    uint8_t packet[256], payload[64] = {0};
    uint64_t pn0, pn1;
    size_t size;
    int complete = 0;

    ok(quicly_flexicast_attach(flow, 1, 100) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init(payload, sizeof(payload)), packet, sizeof(packet), &size, &pn0, 110) ==
       QUICLY_FLEXICAST_OK);
    quicly_flexicast_cc_get_flow_output(flow, &output);
    ok(output.next_timeout == 210);

    /* abandoning the last pending datagram retires the member's feedback obligation */
    ok(quicly_flexicast_abandon_datagram(flow, 1, pn0, &complete) == QUICLY_FLEXICAST_OK && complete);
    quicly_flexicast_cc_get_flow_output(flow, &output);
    ok(output.next_timeout == INT64_MAX && output.rate_bytes_per_second == 100000);
    for (int64_t now = 210; now <= 510; now += 100)
        quicly_flexicast_cc_on_flow_timeout(flow, now);
    quicly_flexicast_cc_get_flow_output(flow, &output);
    ok(output.rate_bytes_per_second == 100000 && output.next_timeout == INT64_MAX);

    /* abandoning a newer packet while an older packet remains pending keeps feedback armed until all are retired */
    ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init(payload, sizeof(payload)), packet, sizeof(packet), &size, &pn0, 600) ==
       QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init(payload, sizeof(payload)), packet, sizeof(packet), &size, &pn1, 620) ==
       QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_abandon_datagram(flow, 1, pn1, &complete) == QUICLY_FLEXICAST_OK && complete);
    quicly_flexicast_cc_get_flow_output(flow, &output);
    ok(output.next_timeout == 700);
    ok(quicly_flexicast_abandon_datagram(flow, 1, pn0, &complete) == QUICLY_FLEXICAST_OK && complete);
    quicly_flexicast_cc_get_flow_output(flow, &output);
    ok(output.next_timeout == INT64_MAX);

    /* old-route ECN feedback after reset_member_path updates stats without cutting the new route's rate */
    ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init(payload, sizeof(payload)), packet, sizeof(packet), &size, &pn0, 700) ==
       QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_reset_member_path(flow, 1, 710) == QUICLY_FLEXICAST_OK);
    quicly_ack_frame_t old_ce_ack = {
        .largest_acknowledged = pn0, .smallest_acknowledged = pn0, .ack_block_lengths = {1}, .ecn_counts = {0, 0, 1}};
    ok(quicly_flexicast_ack_frame(flow, 1, &old_ce_ack, 0, NULL, NULL, NULL, 720) == QUICLY_FLEXICAST_OK);
    quicly_flexicast_member_stats_t stats;
    ok(quicly_flexicast_get_member_stats(flow, 1, &stats) == QUICLY_FLEXICAST_OK && stats.ecn_ce_count == 1);
    quicly_flexicast_cc_get_flow_output(flow, &output);
    ok(output.rate_bytes_per_second == 100000 && output.next_timeout == INT64_MAX);

    /* sequential controller reuse after sending starts with a clean epoch so an idle second flow never times out */
    ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init(payload, sizeof(payload)), packet, sizeof(packet), &size, &pn1, 730) ==
       QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_ack_packet(flow, 1, pn1, &complete, 740) == QUICLY_FLEXICAST_OK && complete);
    quicly_flexicast_flow_free(flow);

    static const uint8_t fid2[4] = {0x99, 0x88, 0x77, 0x66};
    uint8_t secret[32] = {0x5a};
    quicly_flexicast_flow_t *flow2 = NULL;
    quicly_flexicast_config_t cfg2 = {.flow_id = quicly_flexicast_flow_id_init(fid2, sizeof(fid2)),
                                      .cipher_suite = &ptls_openssl_aes128gcmsha256,
                                      .crypto_engine = &quicly_default_crypto_engine,
                                      .traffic_secret = ptls_iovec_init(secret, sizeof(secret)),
                                      .cc = cc,
                                      .now = 800};
    ok(quicly_flexicast_flow_create(&flow2, &cfg2) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_attach(flow2, 2, 800) == QUICLY_FLEXICAST_OK);
    quicly_flexicast_cc_get_flow_output(flow2, &output);
    ok(output.next_timeout == INT64_MAX && output.rate_bytes_per_second == 100000);
    for (int64_t now = 900; now <= 1300; now += 100)
        quicly_flexicast_cc_on_flow_timeout(flow2, now);
    quicly_flexicast_cc_get_flow_output(flow2, &output);
    ok(output.rate_bytes_per_second == 100000 && output.next_timeout == INT64_MAX);
    quicly_flexicast_flow_free(flow2);
    quicly_flexicast_cc_free_multicast(cc);
}

static size_t positional_cc_feedback_calls;
static size_t positional_cc_timeout_calls;

static void positional_cc_on_feedback(quicly_flexicast_cc_t *cc, const quicly_flexicast_feedback_t *feedback)
{
    (void)cc;
    (void)feedback;
    ++positional_cc_feedback_calls;
}

static void positional_cc_on_timeout(quicly_flexicast_cc_t *cc, int64_t now)
{
    (void)cc;
    (void)now;
    ++positional_cc_timeout_calls;
}

/* reordered ACKs, out-of-order abandonments, positional CC table init, and window-shrink growth remainder */
static void test_reordered_pending_and_remainder(void)
{
    static const uint8_t fid[4] = {0x77, 0x66, 0x55, 0x44};
    uint8_t secret[32] = {0x42};
    quicly_flexicast_cc_config_t default_cc_cfg = {.startup_rate_bytes_per_second = 100000, .feedback_timeout_msec = 300};
    quicly_flexicast_config_t cfg = {.flow_id = quicly_flexicast_flow_id_init(fid, sizeof(fid)),
                                     .cipher_suite = &ptls_openssl_aes128gcmsha256,
                                     .crypto_engine = &quicly_default_crypto_engine,
                                     .traffic_secret = ptls_iovec_init(secret, sizeof(secret)),
                                     .now = 0};

    /* reordered ACK of pn 1 while pn 0 stays pending must keep the feedback timer armed */
    quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&default_cc_cfg, 0);
    ok(cc != NULL);
    cfg.cc = cc;
    quicly_flexicast_flow_t *flow = NULL;
    ok(quicly_flexicast_flow_create(&flow, &cfg) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_attach(flow, 1, 0) == QUICLY_FLEXICAST_OK);
    uint8_t packet[256], payload = 0x55;
    size_t size = 0;
    uint64_t pn0 = 0, pn1 = 0, pn2 = 0;
    int complete = 0;
    ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init(&payload, 1), packet, sizeof(packet), &size, &pn0, 10) ==
       QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init(&payload, 1), packet, sizeof(packet), &size, &pn1, 20) ==
       QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_ack_packet(flow, 1, pn1, &complete, 25) == QUICLY_FLEXICAST_OK && complete);
    quicly_flexicast_cc_output_t output;
    quicly_flexicast_cc_get_flow_output(flow, &output);
    ok(output.next_timeout == 325);
    ok(quicly_flexicast_ack_packet(flow, 1, pn0, &complete, 30) == QUICLY_FLEXICAST_OK && complete);
    quicly_flexicast_cc_get_flow_output(flow, &output);
    ok(output.next_timeout == INT64_MAX);
    quicly_flexicast_flow_free(flow);
    quicly_flexicast_cc_free_multicast(cc);

    /* abandoning an older timed-out packet leaves deadline anchored on the remaining packet sent at 1010 ms */
    cc = quicly_flexicast_cc_new_multicast(&default_cc_cfg, 0);
    ok(cc != NULL);
    cfg.cc = cc;
    ok(quicly_flexicast_flow_create(&flow, &cfg) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_attach(flow, 1, 0) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init(&payload, 1), packet, sizeof(packet), &size, &pn0, 10) ==
       QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_ack_packet(flow, 1, pn0, &complete, 11) == QUICLY_FLEXICAST_OK && complete);
    quicly_flexicast_cc_get_flow_output(flow, &output);
    uint64_t rate_before = output.rate_bytes_per_second;
    ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init(&payload, 1), packet, sizeof(packet), &size, &pn1, 11) ==
       QUICLY_FLEXICAST_OK);
    quicly_flexicast_cc_on_flow_timeout(flow, 311);
    quicly_flexicast_cc_on_flow_timeout(flow, 611);
    ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init(&payload, 1), packet, sizeof(packet), &size, &pn2, 1010) ==
       QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_abandon_datagram(flow, 1, pn1, &complete) == QUICLY_FLEXICAST_OK && complete);
    quicly_flexicast_cc_get_flow_output(flow, &output);
    ok(output.next_timeout == 1310);
    quicly_flexicast_cc_on_flow_timeout(flow, 1010);
    quicly_flexicast_cc_get_flow_output(flow, &output);
    ok(output.rate_bytes_per_second == rate_before && output.next_timeout == 1310);
    quicly_flexicast_flow_free(flow);
    quicly_flexicast_cc_free_multicast(cc);

    /* positional 8-field quicly_flexicast_cc_type_t initializer binds on_feedback and on_timeout properly */
    static quicly_flexicast_cc_type_t positional_type = {
        "positional", NULL, NULL, NULL, NULL, NULL, positional_cc_on_feedback, positional_cc_on_timeout};
    quicly_flexicast_cc_t pos_cc = {0};
    ok(quicly_flexicast_cc_init(&pos_cc, &positional_type, &default_cc_cfg) == 0);
    positional_cc_feedback_calls = positional_cc_timeout_calls = 0;
    quicly_flexicast_feedback_t fb = {.member_id = 1, .acked_packets = 1, .now = 10};
    quicly_flexicast_cc_on_feedback(&pos_cc, &fb);
    quicly_flexicast_cc_on_timeout(&pos_cc, 20);
    ok(positional_cc_feedback_calls == 1 && positional_cc_timeout_calls == 1);

    /* shrinking window (via shorter smoothed RTT) converts carried growth_remainder even when delivered % window == 0 */
    cc = quicly_flexicast_cc_new_multicast(&default_cc_cfg, 0);
    ok(cc != NULL);
    ok(quicly_flexicast_cc_on_member_added(cc, 1, 0) == 0);
    /* step 1: rtt = 100 ms -> window = 10000, gain = 12000; delivered = 4 -> 4 * 12000 = 48000 (+4, rate 100004, rem = 8000) */
    quicly_flexicast_feedback_t step1 = {.member_id = 1,
                                         .epoch = 1,
                                         .acked_packets = 1,
                                         .acked_bytes = 4,
                                         .minimum_rtt_msec = 10,
                                         .smoothed_rtt_msec = 100,
                                         .now = 100};
    quicly_flexicast_cc_on_feedback(cc, &step1);
    quicly_flexicast_cc_get_output(cc, &output);
    ok(output.rate_bytes_per_second == 100004);
    /* step 2: rtt = 10 ms -> window = min_window = 4800, gain = 120000; delivered = 4800 (rem_delivered == 0) + rem 8000/4800 = +1
     */
    quicly_flexicast_feedback_t step2 = {.member_id = 1,
                                         .epoch = 2,
                                         .acked_packets = 1,
                                         .acked_bytes = 4800,
                                         .minimum_rtt_msec = 10,
                                         .smoothed_rtt_msec = 10,
                                         .now = 110};
    quicly_flexicast_cc_on_feedback(cc, &step2);
    quicly_flexicast_cc_get_output(cc, &output);
    ok(output.rate_bytes_per_second == 220005);
    quicly_flexicast_cc_free_multicast(cc);

    /* delayed submission (group member_id 0 and per-member 1) updates deadline and clears pre-submission probes */
    quicly_flexicast_cc_config_t sub_cc_cfg = {.startup_rate_bytes_per_second = 100000, .feedback_timeout_msec = 100};
    quicly_flexicast_send_context_t sub_ctx = {
        .pacing_rate_bytes_per_second = 100000, .physical_fanout = 1, .flags = QUICLY_FLEXICAST_SAMPLE_VALID};
    for (int per_member = 0; per_member != 2; ++per_member) {
        cc = quicly_flexicast_cc_new_multicast(&sub_cc_cfg, 0);
        ok(cc != NULL);
        cfg.cc = cc;
        ok(quicly_flexicast_flow_create(&flow, &cfg) == QUICLY_FLEXICAST_OK);
        ok(quicly_flexicast_attach(flow, 1, 0) == QUICLY_FLEXICAST_OK);
        ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init(&payload, 1), packet, sizeof(packet), &size, &pn0, 10) ==
           QUICLY_FLEXICAST_OK);
        quicly_flexicast_cc_on_flow_timeout(flow, 110);
        quicly_flexicast_cc_on_flow_timeout(flow, 210);
        ok(quicly_flexicast_mark_submitted(flow, per_member ? 1 : 0, pn0, 1010, &sub_ctx) == QUICLY_FLEXICAST_OK);
        quicly_flexicast_cc_get_flow_output(flow, &output);
        ok(output.next_timeout == 1110 && output.rate_bytes_per_second == 100000);
        quicly_flexicast_cc_on_flow_timeout(flow, 1010);
        quicly_flexicast_cc_on_flow_timeout(flow, 1110);
        quicly_flexicast_cc_on_flow_timeout(flow, 1210);
        quicly_flexicast_cc_get_flow_output(flow, &output);
        ok(output.rate_bytes_per_second == 100000);
        quicly_flexicast_cc_on_flow_timeout(flow, 1310);
        quicly_flexicast_cc_get_flow_output(flow, &output);
        ok(output.rate_bytes_per_second == 50000);
        quicly_flexicast_flow_free(flow);
        quicly_flexicast_cc_free_multicast(cc);
    }
}

static void test_standalone_ring_wrap_timeout_order(void)
{
    quicly_flexicast_cc_config_t cfg = regression_config();
    cfg.feedback_timeout_msec = 500;
    quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&cfg, 0);
    quicly_flexicast_cc_output_t out;
    ok(cc != NULL);

    /* After the initial ACKs, member 1 waits for PN 2 sent at 500 and member 2 waits for PN 3 sent at 505. */
    quicly_flexicast_cc_on_packet_sent(cc, 0, 1200, 10);
    ok(quicly_flexicast_cc_on_member_added(cc, 1, 100) == 0);
    quicly_flexicast_cc_on_packet_sent(cc, 1, 1200, 200);
    quicly_flexicast_feedback_t fb = {
        .member_id = 1, .now = 210, .acked_packets = 1, .acked_bytes = 1200, .largest_acknowledged = 1};
    quicly_flexicast_cc_on_feedback(cc, &fb);
    quicly_flexicast_cc_on_packet_sent(cc, 2, 1200, 500);
    /* Member 2 joins at 500 and ACKs PN 2 before PN 3 is sent. */
    ok(quicly_flexicast_cc_on_member_added(cc, 2, 500) == 0);
    quicly_flexicast_feedback_t fb2 = {
        .member_id = 2, .now = 505, .acked_packets = 1, .acked_bytes = 1200, .largest_acknowledged = 2};
    quicly_flexicast_cc_on_feedback(cc, &fb2);
    quicly_flexicast_cc_on_packet_sent(cc, 3, 1200, 505);
    /* Evict PN 2 while retaining its original pending timestamp. */
    for (uint64_t pn = 4; pn <= 2 + QUICLY_FLEXICAST_SENT_WINDOW; ++pn)
        quicly_flexicast_cc_on_packet_sent(cc, pn, 1200, 510);

    /* Member 1 retains its 500 ms send base and expires before member 2. */
    quicly_flexicast_cc_get_output(cc, &out);
    ok(out.next_timeout == 1000);
    for (int64_t t = 1000; t <= 2000; t += 500)
        quicly_flexicast_cc_on_timeout(cc, t);
    quicly_flexicast_cc_get_output(cc, &out);
    ok(out.reason == QUICLY_FLEXICAST_CC_REASON_TIMEOUT && out.limiting_member_id == 1);
    quicly_flexicast_cc_free_multicast(cc);
}

static void check_delivery_sample_limitation_flags(int flags, int n_extra)
{
    quicly_flexicast_cc_t *cc = NULL;
    quicly_flexicast_flow_t *flow = create_regression_flow(&cc);
    ok(quicly_flexicast_attach(flow, 1, 100) == QUICLY_FLEXICAST_OK);
    uint8_t pkt[256];
    size_t pkt_size = 0;
    uint64_t pn[4];
    quicly_flexicast_send_context_t ctx = {
        .pacing_rate_bytes_per_second = 100000, .physical_fanout = 1, .flags = QUICLY_FLEXICAST_SAMPLE_VALID};
    for (size_t i = 0; i != 4; ++i) {
        int64_t t = i == 3 ? 300 : 110 + (int64_t)i * 10;
        ctx.flags = QUICLY_FLEXICAST_SAMPLE_VALID | (i == 1 ? flags : 0);
        ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init("abcd", 4), pkt, sizeof(pkt), &pkt_size, &pn[i], t) ==
           QUICLY_FLEXICAST_OK);
        ok(quicly_flexicast_mark_submitted(flow, 0, pn[i], t, &ctx) == QUICLY_FLEXICAST_OK);
    }
    int complete = 0;
    ok(quicly_flexicast_ack_packet(flow, 1, pn[0], &complete, 310) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_ack_packet(flow, 1, pn[2], &complete, 330) == QUICLY_FLEXICAST_OK);
    for (size_t i = 0; i < n_extra; ++i) {
        int64_t t = 331 + 2 * i;
        uint64_t extra;
        ctx.flags = QUICLY_FLEXICAST_SAMPLE_VALID | flags;
        ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init("abcd", 4), pkt, sizeof(pkt), &pkt_size, &extra, t) ==
           QUICLY_FLEXICAST_OK);
        ok(quicly_flexicast_mark_submitted(flow, 0, extra, t, &ctx) == QUICLY_FLEXICAST_OK);
    }
    quicly_flexicast_cc_output_t before, after;
    quicly_flexicast_cc_get_flow_output(flow, &before);
    ok(quicly_flexicast_ack_packet(flow, 1, pn[3], &complete, 500) == QUICLY_FLEXICAST_OK);
    quicly_flexicast_cc_get_flow_output(flow, &after);
    ok(flags ? after.rate_bytes_per_second == before.rate_bytes_per_second
             : after.rate_bytes_per_second > before.rate_bytes_per_second);
    quicly_flexicast_flow_free(flow);
    quicly_flexicast_cc_free_multicast(cc);
}
static void test_delivery_sample_limitation_flags(void)
{
    check_delivery_sample_limitation_flags(0, 64);
    check_delivery_sample_limitation_flags(QUICLY_FLEXICAST_SAMPLE_APP_LIMITED, 63);
    check_delivery_sample_limitation_flags(QUICLY_FLEXICAST_SAMPLE_APP_LIMITED, 64);
    check_delivery_sample_limitation_flags(QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED, 64);
}

/* Queued/group clocks must remain correctable after a member advances its pending cursor. */
static void test_ack_before_group_submission(void)
{
    static const uint64_t starts[] = {0, 2047, 4096};
    for (size_t i = 0; i != PTLS_ELEMENTSOF(starts); ++i) {
        for (int per_member = 0; per_member != 2; ++per_member) {
            for (int late_ack = 0; late_ack != 2; ++late_ack) {
                quicly_flexicast_cc_t *cc;
                quicly_flexicast_flow_t *flow = create_regression_flow_at(&cc, starts[i]);
                ok(quicly_flexicast_attach(flow, 1, 100) == 0);
                uint8_t packet[256];
                size_t size;
                uint64_t pn;
                int complete;
                quicly_flexicast_send_context_t ctx = {
                    .pacing_rate_bytes_per_second = 100000, .physical_fanout = 1, .flags = QUICLY_FLEXICAST_SAMPLE_VALID};
                ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init("abcd", 4), packet, sizeof(packet), &size, &pn, 110) == 0);
                ok(quicly_flexicast_mark_submitted(flow, 0, pn, 110, &ctx) == 0);
                if (!late_ack)
                    ok(quicly_flexicast_ack_packet(flow, 1, pn, &complete, 120) == 0);
                ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init("abcd", 4), packet, sizeof(packet), &size, &pn, 130) == 0);
                if (late_ack)
                    ok(quicly_flexicast_ack_packet(flow, 1, pn - 1, &complete, 140) == 0);
                ok(quicly_flexicast_mark_submitted(flow, per_member ? 1 : 0, pn, 210, &ctx) == 0);
                ok(cc->output.next_timeout == 310);
                uint64_t rate = cc->output.rate_bytes_per_second;
                quicly_flexicast_cc_on_flow_timeout(flow, 240);
                ok(cc->output.next_timeout == 310 && cc->output.rate_bytes_per_second == rate);
                quicly_flexicast_flow_free(flow);
                quicly_flexicast_cc_free_multicast(cc);
            }
        }
    }
}

static void test_evicted_group_submission(void)
{
    for (int evicted = 0; evicted != 2; ++evicted) {
        for (int nonfirst = 0; nonfirst != 2; ++nonfirst) {
            quicly_flexicast_cc_config_t cfg = regression_config();
            quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&cfg, 100);
            ok(cc != NULL);
            ok(quicly_flexicast_cc_on_member_added(cc, 1, 100) == 0);
            ok(quicly_flexicast_cc_on_member_added(cc, 2, 100) == 0);
            uint64_t oldest = nonfirst ? 2 : 0;
            for (uint64_t pn = 0; pn != oldest + QUICLY_FLEXICAST_SENT_WINDOW + evicted; ++pn) {
                quicly_flexicast_cc_on_packet_sent(cc, pn, 1200, 110 + pn / 64);
                if (nonfirst && pn == oldest) {
                    quicly_flexicast_cc_on_member_pending_updated(cc, 1, 1, oldest, 0, 110);
                    quicly_flexicast_cc_on_member_pending_updated(cc, 2, 1, oldest, 0, 110);
                }
            }
            /* An explicit member clock remains authoritative across group corrections. */
            quicly_flexicast_cc_on_member_pending_updated(cc, 2, 1, oldest, 180, 180);
            quicly_flexicast_cc_on_member_pending_updated(cc, 0, 1, oldest, 190, 190);
            ok(cc->output.next_timeout == 280);
            quicly_flexicast_cc_on_member_removed(cc, 2, 190);
            ok(cc->output.next_timeout == 290);
            while (cc->output.next_timeout <= 420)
                quicly_flexicast_cc_on_timeout(cc, cc->output.next_timeout);
            ok(cc->output.rate_bytes_per_second == 100000);
            quicly_flexicast_cc_free_multicast(cc);
        }
    }
}

static void test_lagging_member_group_submissions(void)
{
    for (int probed = 0; probed != 2; ++probed) {
        quicly_flexicast_cc_config_t cfg = regression_config();
        cfg.maximum_members = 1024;
        cfg.feedback_timeout_msec = 10000;
        quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&cfg, 1);
        ok(cc != NULL);
        for (uint64_t id = 1; id <= cfg.maximum_members; ++id)
            ok(quicly_flexicast_cc_on_member_added(cc, id, 1) == 0);
        for (uint64_t pn = 0; pn <= QUICLY_FLEXICAST_SENT_WINDOW; ++pn)
            quicly_flexicast_cc_on_packet_sent(cc, pn, 1200, 2 + pn / 20);
        for (uint64_t id = 2; id <= cfg.maximum_members; ++id)
            quicly_flexicast_cc_on_member_pending_updated(cc, id, 0, 0, 0, 120);
        if (probed)
            quicly_flexicast_cc_on_timeout(cc, 10002);
        int64_t start = probed ? 10003 : 122;
        for (uint64_t i = 0; i != 1024; ++i) {
            uint64_t pn = QUICLY_FLEXICAST_SENT_WINDOW + 1 + i;
            int64_t now = start + i * 2;
            quicly_flexicast_cc_on_packet_sent(cc, pn, 1200, now);
            quicly_flexicast_cc_on_member_pending_updated(cc, 0, 1, pn, now + 1, now + 1);
        }
        ok(cc->output.next_timeout == (probed ? 20002 : 10002));
        quicly_flexicast_cc_on_member_removed(cc, 1, start + 2100);
        ok(cc->output.next_timeout == start + 1 + cfg.feedback_timeout_msec);
        quicly_flexicast_cc_free_multicast(cc);
    }
}

static void test_latest_explicit_submission_order(void)
{
    quicly_flexicast_cc_config_t cfg = regression_config();
    quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&cfg, 100);
    ok(cc != NULL);
    ok(quicly_flexicast_cc_on_member_added(cc, 1, 100) == 0);
    ok(quicly_flexicast_cc_on_member_added(cc, 2, 100) == 0);
    quicly_flexicast_cc_on_packet_sent(cc, 0, 1200, 110);
    quicly_flexicast_cc_on_member_pending_updated(cc, 2, 1, 0, 110, 110);
    quicly_flexicast_cc_on_member_pending_updated(cc, 0, 1, 0, 190, 190);
    ok(cc->output.next_timeout == 210);
    quicly_flexicast_cc_on_timeout(cc, 210);
    ok(cc->output.next_timeout == 290);
    quicly_flexicast_cc_free_multicast(cc);
}

static void test_invalid_limited_sample_growth(void)
{
    const uint32_t flags[] = {QUICLY_FLEXICAST_SAMPLE_APP_LIMITED, QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED};
    for (size_t i = 0; i != PTLS_ELEMENTSOF(flags); ++i) {
        quicly_flexicast_cc_config_t cfg = regression_config();
        quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&cfg, 0);
        ok(cc != NULL);
        ok(quicly_flexicast_cc_on_member_added(cc, 1, 0) == 0);
        quicly_flexicast_feedback_t fb = {.member_id = 1,
                                          .acked_packets = 1,
                                          .acked_bytes = 1200,
                                          .now = 100,
                                          .delivery_rate_sample_epoch = 1,
                                          .delivery_sample_flags = flags[i],
                                          .delivery_rate_bytes_per_second = 200000};
        quicly_flexicast_cc_on_feedback(cc, &fb);
        ok(cc->output.rate_bytes_per_second == 100000);
        fb.now = 200;
        fb.delivery_sample_flags |= QUICLY_FLEXICAST_SAMPLE_VALID;
        quicly_flexicast_cc_on_feedback(cc, &fb);
        ok(cc->output.rate_bytes_per_second > 100000);
        quicly_flexicast_cc_free_multicast(cc);
    }
}

static void test_retired_key_capacity(void)
{
    quicly_flexicast_cc_t *cc = NULL;
    quicly_flexicast_flow_t *flow = create_regression_flow(&cc);
    uint8_t secret[32] = {0};
    for (unsigned i = 1; i <= QUICLY_FLEXICAST_MAX_RETIRED_KEYS + 1; ++i) {
        secret[0] = (uint8_t)i;
        secret[1] = (uint8_t)(i >> 8);
        int ret = quicly_flexicast_flow_rekey(flow, ptls_iovec_init(secret, sizeof(secret)), i, 100);
        ok(ret == (i <= QUICLY_FLEXICAST_MAX_RETIRED_KEYS ? QUICLY_FLEXICAST_OK : QUICLY_FLEXICAST_ERROR_STATE_EXHAUSTION));
    }
    quicly_flexicast_flow_free(flow);
    quicly_flexicast_cc_free_multicast(cc);
}

static void multicast_eviction_idle(int jump)
{
    quicly_flexicast_cc_config_t config = {
        .maximum_members = 1, .startup_rate_bytes_per_second = 100000, .feedback_timeout_msec = 500};
    quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&config, 0);
    ok(cc != NULL);
    if (cc == NULL)
        return;
    ok(quicly_flexicast_cc_on_member_added(cc, 1, 1) == 0);
    quicly_flexicast_cc_on_packet_sent(cc, 0, 1200, 2);
    quicly_flexicast_feedback_t fb = {.member_id = 1, .acked_packets = 1, .largest_acknowledged = 0, .now = 12};
    quicly_flexicast_cc_on_feedback(cc, &fb);
    quicly_flexicast_cc_output_t out;
    quicly_flexicast_cc_get_output(cc, &out);
    ok(out.next_timeout == INT64_MAX);
    if (jump) {
        quicly_flexicast_cc_on_packet_sent(cc, QUICLY_FLEXICAST_SENT_WINDOW * 2, 1200, 2000);
    } else {
        for (uint64_t pn = 1; pn <= QUICLY_FLEXICAST_SENT_WINDOW + 1; ++pn)
            quicly_flexicast_cc_on_packet_sent(cc, pn, 1200, 2000 + pn / 80);
    }
    quicly_flexicast_cc_get_output(cc, &out);
    ok(out.next_timeout == 2500);
    uint64_t rate = out.rate_bytes_per_second;
    for (int64_t now = 2500; now <= 3000; now += 500)
        quicly_flexicast_cc_on_timeout(cc, now);
    quicly_flexicast_cc_get_output(cc, &out);
    ok(out.rate_bytes_per_second == rate);
    ok(out.next_timeout == 3500);
    quicly_flexicast_cc_on_timeout(cc, 3500);
    quicly_flexicast_cc_get_output(cc, &out);
    ok(out.rate_bytes_per_second == rate / 2);
    quicly_flexicast_cc_free_multicast(cc);
}

static void multicast_staggered_eviction(void)
{
    const uint64_t count = 16384, window = QUICLY_FLEXICAST_SENT_WINDOW;
    quicly_flexicast_cc_config_t config = {.maximum_members = count, .feedback_timeout_msec = 1000};
    quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&config, 0);
    ok(cc != NULL);
    if (cc == NULL)
        return;
    int added = 1;
    for (uint64_t id = 1; id <= count; ++id)
        added &= quicly_flexicast_cc_on_member_added(cc, id, 1) == 0;
    ok(added);
    for (uint64_t pn = 0; pn < window; ++pn)
        quicly_flexicast_cc_on_packet_sent(cc, pn, 1200, 1 + pn / 50);
    for (uint64_t id = 1; id <= count; ++id) {
        quicly_flexicast_feedback_t fb = {
            .member_id = id, .acked_packets = 1, .largest_acknowledged = (id - 1) % window, .now = 64};
        quicly_flexicast_cc_on_feedback(cc, &fb);
    }
    for (uint64_t pn = window; pn <= 2 * window; ++pn)
        quicly_flexicast_cc_on_packet_sent(cc, pn, 1200, 65 + (pn - window) / 50);
    quicly_flexicast_cc_output_t out;
    quicly_flexicast_cc_get_output(cc, &out);
    ok(out.next_timeout == 1064);
    quicly_flexicast_cc_on_timeout(cc, 1064);
    quicly_flexicast_cc_get_output(cc, &out);
    ok(out.next_timeout == 1065);
    quicly_flexicast_cc_free_multicast(cc);
}

/* Cache presence must not reserve any valid int64_t send timestamp. */
static void test_sentinel_timestamp_eviction(void)
{
    quicly_flexicast_cc_config_t cfg = regression_config();
    quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&cfg, INT64_MIN);
    ok(cc != NULL);
    ok(quicly_flexicast_cc_on_member_added(cc, 1, INT64_MIN) == 0);
    ok(quicly_flexicast_cc_on_member_added(cc, 2, INT64_MIN) == 0);
    quicly_flexicast_cc_on_packet_sent(cc, 0, 1200, INT64_MIN);
    quicly_flexicast_cc_on_packet_sent(cc, QUICLY_FLEXICAST_SENT_WINDOW, 1200, 1);
    ok(cc->output.next_timeout == INT64_MIN + 100);
    /* Both cached members remain correctable, and the timeout heap follows the earliest. */
    quicly_flexicast_cc_on_member_pending_updated(cc, 0, 1, 0, 10, 10);
    ok(cc->output.next_timeout == 110);
    quicly_flexicast_cc_on_member_removed(cc, 1, 10);
    ok(cc->output.next_timeout == 110 && cc->output.limiting_member_id == 2);
    quicly_flexicast_cc_free_multicast(cc);
}

static void test_repeated_evicted_group_state(void)
{
    for (int evicted = 0; evicted != 2; ++evicted) {
        for (int correction = 0; correction != 2; ++correction) {
            quicly_flexicast_cc_config_t cfg = regression_config();
            quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&cfg, 10);
            ok(cc != NULL);
            quicly_flexicast_cc_on_packet_sent(cc, 0, 1200, 10);
            ok(quicly_flexicast_cc_on_member_added(cc, 1, 100) == 0);
            quicly_flexicast_cc_on_packet_sent(cc, 1, 1200, 150);
            for (uint64_t pn = 2; pn <= QUICLY_FLEXICAST_SENT_WINDOW + evicted; ++pn)
                quicly_flexicast_cc_on_packet_sent(cc, pn, 1200, 160);
            ok(cc->output.next_timeout == 250);
            quicly_flexicast_cc_on_member_pending_updated(cc, 1, 1, 1, 0, 170);
            quicly_flexicast_cc_on_member_pending_updated(cc, 1, 1, 1, 0, 180);
            ok(cc->output.next_timeout == 250);
            if (correction) {
                quicly_flexicast_cc_on_member_pending_updated(cc, 0, 1, 1, 190, 190);
                ok(cc->output.next_timeout == 290);
                quicly_flexicast_cc_on_member_pending_updated(cc, 1, 1, 1, 0, 200);
                ok(cc->output.next_timeout == 290);
            }
            int64_t first_timeout = correction ? 290 : 250;
            quicly_flexicast_cc_on_timeout(cc, first_timeout);
            quicly_flexicast_cc_on_timeout(cc, first_timeout + 100);
            /* Repeating the group clock cannot restart the three-probe sequence. */
            quicly_flexicast_cc_on_member_pending_updated(cc, 0, 1, 1, correction ? 190 : 150, first_timeout + 110);
            quicly_flexicast_cc_on_member_pending_updated(cc, 0, 1, 1, correction ? 190 : 150, first_timeout + 120);
            quicly_flexicast_cc_on_timeout(cc, first_timeout + 200);
            ok(cc->output.rate_bytes_per_second == 50000);
            quicly_flexicast_cc_free_multicast(cc);
        }
    }
}

static void test_withdraw_member_clock(void)
{
    for (int early = 0; early != 2; ++early) {
        quicly_flexicast_cc_config_t cfg = regression_config();
        quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&cfg, 10);
        ok(cc != NULL);
        quicly_flexicast_cc_on_packet_sent(cc, 0, 1200, 10);
        ok(quicly_flexicast_cc_on_member_added(cc, 1, 20) == 0);
        quicly_flexicast_cc_on_packet_sent(cc, 1, 1200, 150);
        if (early)
            quicly_flexicast_cc_on_member_pending_updated(cc, 1, 1, 1, 150, 150);
        for (uint64_t pn = 2; pn <= QUICLY_FLEXICAST_SENT_WINDOW + 1; ++pn)
            quicly_flexicast_cc_on_packet_sent(cc, pn, 1200, 150);
        if (!early)
            quicly_flexicast_cc_on_member_pending_updated(cc, 1, 1, 1, 150, 155);
        quicly_flexicast_cc_on_member_pending_updated(cc, 1, 1, 1, 0, 160);
        ok(cc->output.next_timeout == 250);
        quicly_flexicast_cc_on_timeout(cc, 250);
        quicly_flexicast_cc_on_timeout(cc, 350);
        quicly_flexicast_cc_on_member_pending_updated(cc, 1, 1, 1, 150, 360);
        quicly_flexicast_cc_on_member_pending_updated(cc, 0, 1, 1, 400, 400);
        ok(cc->output.next_timeout == 450);
        quicly_flexicast_cc_on_member_pending_updated(cc, 1, 1, 1, 0, 410);
        ok(cc->output.next_timeout == 500);
        quicly_flexicast_cc_on_timeout(cc, 500);
        ok(cc->output.rate_bytes_per_second == 100000);
        quicly_flexicast_cc_free_multicast(cc);
    }
}

static void test_withdraw_clock_after_probes(void)
{
    quicly_flexicast_cc_t *cc;
    quicly_flexicast_flow_t *flow = create_regression_flow(&cc);
    ok(quicly_flexicast_attach(flow, 1, 100) == 0);
    uint8_t packet[256];
    size_t size;
    uint64_t pn;
    ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init("abcd", 4), packet, sizeof(packet), &size, &pn, 110) == 0);
    ok(quicly_flexicast_mark_submitted(flow, 1, pn, 110, NULL) == 0);
    quicly_flexicast_cc_on_flow_timeout(flow, 210);
    quicly_flexicast_cc_on_flow_timeout(flow, 310);
    ok(quicly_flexicast_mark_submitted(flow, 0, pn, 350, NULL) == 0);
    ok(cc->output.next_timeout == 410);
    ok(quicly_flexicast_mark_submitted(flow, 1, pn, 0, NULL) == 0);
    ok(cc->output.next_timeout == 450);
    quicly_flexicast_cc_on_flow_timeout(flow, 450);
    ok(cc->output.rate_bytes_per_second == 100000);
    quicly_flexicast_flow_free(flow);
    quicly_flexicast_cc_free_multicast(cc);
}

static void test_stale_override_after_probes(void)
{
    for (int early = 0; early != 2; ++early) {
        quicly_flexicast_cc_t *cc;
        quicly_flexicast_flow_t *flow = create_regression_flow(&cc);
        ok(quicly_flexicast_attach(flow, 1, 100) == 0);
        uint8_t packet[256];
        size_t size;
        uint64_t pn;
        ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init("abcd", 4), packet, sizeof(packet), &size, &pn, 110) == 0);
        if (early)
            ok(quicly_flexicast_mark_submitted(flow, 1, pn, 110, NULL) == 0);
        ok(quicly_flexicast_mark_submitted(flow, 0, pn, 120, NULL) == 0);
        for (int i = 0; i != 6; ++i) {
            int64_t now = 220 + 100 * i;
            if (i == 2 || i == 4) {
                if (!early || i == 4)
                    ok(quicly_flexicast_mark_submitted(flow, 1, pn, 110, NULL) == 0);
                ok(quicly_flexicast_mark_submitted(flow, 1, pn, 0, NULL) == 0);
            }
            ok(cc->output.next_timeout == (early && i == 0 ? 210 : now));
            quicly_flexicast_cc_on_flow_timeout(flow, now);
            ok(cc->output.rate_bytes_per_second == (i < 2 ? 100000 : i < 5 ? 50000 : 25000));
        }
        quicly_flexicast_flow_free(flow);
        quicly_flexicast_cc_free_multicast(cc);
    }
}

static void test_repeat_clock_after_pending_advance(int send_again)
{
    for (int evicted = 0; evicted != 2; ++evicted) {
        for (int explicit_clock = 0; explicit_clock != 2; ++explicit_clock) {
            for (int correction = 0; correction != 2; ++correction) {
                quicly_flexicast_cc_config_t cfg = regression_config();
                quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&cfg, 10);
                ok(cc != NULL);
                ok(quicly_flexicast_cc_on_member_added(cc, 1, 10) == 0);
                quicly_flexicast_cc_on_packet_sent(cc, 0, 1200, 10);
                quicly_flexicast_cc_on_packet_sent(cc, 1, 1200, 50);
                quicly_flexicast_cc_on_member_pending_updated(cc, 0, 1, 1, 50, 50);
                for (uint64_t pn = 2; pn <= QUICLY_FLEXICAST_SENT_WINDOW + evicted; ++pn)
                    quicly_flexicast_cc_on_packet_sent(cc, pn, 1200, 50);
                /* Advance the cursor with PN 1 either retained or evicted. */
                quicly_flexicast_feedback_t fb = {
                    .member_id = 1, .acked_packets = 1, .now = 60, .pending_valid = 1, .has_pending = 1, .oldest_pending_pn = 1};
                quicly_flexicast_cc_on_feedback(cc, &fb);
                uint64_t prior_rate = cc->output.rate_bytes_per_second;
                if (send_again)
                    quicly_flexicast_cc_on_packet_sent(cc, QUICLY_FLEXICAST_SENT_WINDOW + 2, 1200, 70);
                ok(cc->output.next_timeout == 160);
                quicly_flexicast_cc_on_timeout(cc, 160);
                quicly_flexicast_cc_on_timeout(cc, 260);
                quicly_flexicast_cc_on_member_pending_updated(cc, explicit_clock, 1, 1, correction ? 220 : 50, 300);
                ok(cc->output.next_timeout == 360);
                quicly_flexicast_cc_on_timeout(cc, 360);
                ok(cc->output.rate_bytes_per_second == (correction ? prior_rate : prior_rate / 2));
                quicly_flexicast_cc_free_multicast(cc);
            }
        }
    }
}

static void test_nonzero_pending_probe_progress(void)
{
    static const uint64_t starts[] = {0, 1, 4096};
    for (size_t i = 0; i != PTLS_ELEMENTSOF(starts); ++i) {
        quicly_flexicast_cc_t *cc;
        quicly_flexicast_flow_t *flow = create_regression_flow_at(&cc, starts[i]);
        ok(quicly_flexicast_attach(flow, 1, 100) == 0);
        uint8_t packet[256];
        size_t size;
        uint64_t pn;
        int complete;
        ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init("abcd", 4), packet, sizeof(packet), &size, &pn, 110) == 0);
        quicly_flexicast_cc_on_flow_timeout(flow, 210);
        quicly_flexicast_cc_on_flow_timeout(flow, 310);
        ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init("abcd", 4), packet, sizeof(packet), &size, &pn, 340) == 0);
        ok(quicly_flexicast_abandon_datagram(flow, 1, pn, &complete) == 0);
        quicly_flexicast_cc_on_flow_timeout(flow, 410);
        ok(cc->output.rate_bytes_per_second == 50000);
        quicly_flexicast_flow_free(flow);
        quicly_flexicast_cc_free_multicast(cc);
    }
}

static void test_suspended_feedback_replay(void)
{
    quicly_flexicast_cc_config_t cfg = regression_config();
    quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&cfg, 100);
    ok(cc != NULL);
    ok(quicly_flexicast_cc_on_member_added(cc, 1, 100) == 0);
    ok(quicly_flexicast_cc_on_member_added(cc, 2, 100) == 0);
    quicly_flexicast_cc_on_packet_sent(cc, 0, 1200, 110);
    quicly_flexicast_feedback_t fb = {.member_id = 1, .epoch = 2, .lost_packets = 1, .now = 120};
    quicly_flexicast_cc_on_feedback(cc, &fb);
    ok(cc->output.rate_bytes_per_second == 70000);
    quicly_flexicast_cc_on_member_suspended(cc, 1, 130);
    quicly_flexicast_cc_on_member_pending_updated(cc, 2, 0, 0, 0, 135);
    for (uint64_t epoch = 1; epoch <= 2; ++epoch) {
        fb.epoch = epoch;
        fb.now = 140;
        quicly_flexicast_cc_on_feedback(cc, &fb);
        ok(cc->output.limiting_member_id == 2 && cc->output.rate_bytes_per_second == 100000);
        ok(cc->output.next_timeout == INT64_MAX);
    }
    quicly_flexicast_cc_on_packet_sent(cc, 1, 1200, 150);
    quicly_flexicast_cc_on_member_pending_updated(cc, 2, 0, 0, 0, 155);
    ok(cc->output.next_timeout == INT64_MAX);
    /* A new epoch still reactivates the member through the established feedback path. */
    fb.epoch = 3;
    fb.lost_packets = 0;
    fb.now = 160;
    quicly_flexicast_cc_on_feedback(cc, &fb);
    ok(cc->output.limiting_member_id == 1 && cc->output.rate_bytes_per_second == 70000);
    quicly_flexicast_cc_free_multicast(cc);
}

static void test_corrected_cache_pending_heap(void)
{
    quicly_flexicast_cc_config_t cfg = {.feedback_timeout_msec = 100, .startup_rate_bytes_per_second = 100000};
    quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&cfg, 10);
    ok(cc != NULL);
    ok(quicly_flexicast_cc_on_member_added(cc, 1, 10) == 0);
    ok(quicly_flexicast_cc_on_member_added(cc, 2, 10) == 0);
    quicly_flexicast_cc_on_packet_sent(cc, 0, 1200, 10);
    for (uint64_t pn = 1; pn <= QUICLY_FLEXICAST_SENT_WINDOW + 1; ++pn)
        quicly_flexicast_cc_on_packet_sent(cc, pn, 1200, 50);
    quicly_flexicast_cc_on_member_pending_updated(cc, 1, 1, 1, 0, 60);
    quicly_flexicast_cc_on_member_pending_updated(cc, 2, 1, 2, 0, 60);
    quicly_flexicast_cc_on_member_pending_updated(cc, 0, 1, 1, 100, 100);
    quicly_flexicast_cc_on_packet_sent(cc, QUICLY_FLEXICAST_SENT_WINDOW + 2, 1200, 110);
    quicly_flexicast_cc_on_member_pending_updated(cc, 1, 0, 0, 0, 110);
    /* Member 2 must retain PN 2's clock when it leaves the ring. */
    ok(cc->output.next_timeout == 150);
    quicly_flexicast_cc_free_multicast(cc);
}

static void test_corrected_evicted_group_probe(void)
{
    for (int evicted = 0; evicted != 2; ++evicted) {
        for (int probes = 0; probes != 2; ++probes) {
            for (int explicit_clock = 0; explicit_clock != 2; ++explicit_clock) {
                quicly_flexicast_cc_config_t cfg = {.feedback_timeout_msec = 100, .startup_rate_bytes_per_second = 100000};
                quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&cfg, 10);
                ok(cc != NULL);
                ok(quicly_flexicast_cc_on_member_added(cc, 1, 10) == 0);
                quicly_flexicast_cc_on_packet_sent(cc, 0, 1200, 10);
                for (uint64_t pn = 1; pn <= QUICLY_FLEXICAST_SENT_WINDOW + evicted; ++pn)
                    quicly_flexicast_cc_on_packet_sent(cc, pn, 1200, 50);
                quicly_flexicast_feedback_t fb = {.member_id = 1,
                                                  .epoch = 1,
                                                  .pending_valid = 1,
                                                  .has_pending = 1,
                                                  .oldest_pending_pn = 1,
                                                  .now = 60,
                                                  .acked_packets = 1,
                                                  .largest_acknowledged = 0,
                                                  .delivery_rate_sample_epoch = 1,
                                                  .delivery_sample_flags = QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED};
                quicly_flexicast_cc_on_feedback(cc, &fb);
                ok(cc->output.next_timeout == 160);
                if (probes) {
                    quicly_flexicast_cc_on_timeout(cc, 160);
                    quicly_flexicast_cc_on_timeout(cc, 260);
                }
                int64_t at = probes ? 300 : 100;
                if (explicit_clock)
                    quicly_flexicast_cc_on_member_pending_updated(cc, 1, 1, 1, at + 20, at);
                quicly_flexicast_cc_on_member_pending_updated(cc, 0, 1, 1, at, at);
                ok(cc->output.next_timeout == at + (explicit_clock ? 120 : 100));
                quicly_flexicast_cc_on_timeout(cc, at + 100);
                ok(cc->output.rate_bytes_per_second == 100000);
                quicly_flexicast_cc_free_multicast(cc);
            }
        }
    }
}

static void test_unrelated_group_correction(void)
{
    for (int evicted = 0; evicted != 2; ++evicted) {
        quicly_flexicast_cc_config_t cfg = regression_config();
        quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&cfg, 10);
        ok(cc != NULL);
        ok(quicly_flexicast_cc_on_member_added(cc, 1, 10) == 0);
        ok(quicly_flexicast_cc_on_member_added(cc, 2, 10) == 0);
        quicly_flexicast_cc_on_packet_sent(cc, 0, 1200, 10);
        quicly_flexicast_cc_on_member_pending_updated(cc, 2, 1, 0, 40, 40);
        for (uint64_t pn = 1; pn <= QUICLY_FLEXICAST_SENT_WINDOW + evicted; ++pn)
            quicly_flexicast_cc_on_packet_sent(cc, pn, 1200, 50);
        quicly_flexicast_feedback_t fb = {.member_id = 2,
                                          .epoch = 1,
                                          .pending_valid = 1,
                                          .has_pending = 1,
                                          .oldest_pending_pn = 1,
                                          .now = 60,
                                          .acked_packets = 1};
        quicly_flexicast_cc_on_feedback(cc, &fb);
        for (int64_t t = 110; t <= 260; t += 50)
            quicly_flexicast_cc_on_timeout(cc, t);
        /* A correction for member 1's PN 0 must not erase either probe for member 2's PN 1. */
        quicly_flexicast_cc_on_member_pending_updated(cc, 0, 1, 0, 210, 270);
        quicly_flexicast_cc_on_member_pending_updated(cc, 2, 1, 1, 0, 275);
        quicly_flexicast_cc_on_member_removed(cc, 1, 280);
        ok(cc->output.next_timeout == 360);
        uint64_t prior_rate = cc->output.rate_bytes_per_second;
        quicly_flexicast_cc_on_timeout(cc, 360);
        ok(cc->output.rate_bytes_per_second == prior_rate / 2);
        quicly_flexicast_cc_free_multicast(cc);
    }
}

static void test_late_member_clock(void)
{
    /* Correct PN 1 before eviction, after eviction, or after both members advance. */
    for (unsigned order = 0; order != 3; ++order) {
        quicly_flexicast_cc_config_t cfg = regression_config();
        quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&cfg, 10);
        ok(cc != NULL);
        ok(quicly_flexicast_cc_on_member_added(cc, 1, 10) == 0);
        ok(quicly_flexicast_cc_on_member_added(cc, 2, 10) == 0);
        quicly_flexicast_cc_on_packet_sent(cc, 0, 1200, 10);
        quicly_flexicast_cc_on_packet_sent(cc, 1, 1200, 50);
        quicly_flexicast_cc_on_member_pending_updated(cc, 1, 1, 1, 0, 50);
        if (order == 0)
            quicly_flexicast_cc_on_member_pending_updated(cc, 0, 1, 1, 90, 90);
        for (uint64_t pn = 2; pn <= QUICLY_FLEXICAST_SENT_WINDOW + 1; ++pn)
            quicly_flexicast_cc_on_packet_sent(cc, pn, 1200, 90);
        if (order == 1)
            quicly_flexicast_cc_on_member_pending_updated(cc, 0, 1, 1, 90, 91);
        quicly_flexicast_cc_on_member_pending_updated(cc, 2, 1, 1, 0, 95);
        if (order == 2)
            quicly_flexicast_cc_on_member_pending_updated(cc, 0, 1, 1, 90, 96);
        ok(cc->output.next_timeout == 190);
        /* Another complete window reuses the history slot, but both clocks are pinned. */
        quicly_flexicast_cc_on_packet_sent(cc, 2 * QUICLY_FLEXICAST_SENT_WINDOW + 1, 1200, 100);
        quicly_flexicast_cc_on_member_removed(cc, 1, 100);
        ok(cc->output.next_timeout == 190);
        quicly_flexicast_cc_on_timeout(cc, 190);
        quicly_flexicast_cc_on_timeout(cc, 290);
        ok(cc->output.rate_bytes_per_second == 100000);
        quicly_flexicast_cc_on_timeout(cc, 390);
        ok(cc->output.rate_bytes_per_second == 50000);
        quicly_flexicast_cc_free_multicast(cc);
    }
}

static void test_minimum_ring_timestamp(void)
{
    quicly_flexicast_cc_config_t cfg = regression_config();
    quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&cfg, INT64_MIN);
    ok(cc != NULL);
    ok(quicly_flexicast_cc_on_member_added(cc, 1, INT64_MIN) == 0);
    quicly_flexicast_cc_on_packet_sent(cc, 0, 1200, INT64_MIN);
    ok(quicly_flexicast_cc_on_member_added(cc, 2, INT64_MIN) == 0);
    quicly_flexicast_cc_on_packet_sent(cc, 1, 1200, INT64_MIN);
    /* Correcting PN 0 leaves member 2's PN 1 overdue. */
    quicly_flexicast_cc_on_member_pending_updated(cc, 0, 1, 0, 10, 10);
    ok(cc->output.next_timeout == 10);
    for (int64_t t = 10; t <= 210; t += 100)
        quicly_flexicast_cc_on_timeout(cc, t);
    ok(cc->output.rate_bytes_per_second == 50000 && cc->output.limiting_member_id == 2);
    quicly_flexicast_cc_free_multicast(cc);
}

static void test_partially_valid_probes(void)
{
    for (uint64_t member = 0; member != 2; ++member) {
        for (int late = 0; late != 2; ++late) {
            quicly_flexicast_cc_t *cc;
            quicly_flexicast_flow_t *flow = create_regression_flow(&cc);
            ok(quicly_flexicast_attach(flow, 1, 100) == 0);
            uint64_t pn;
            size_t size;
            uint8_t packet[256];
            ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init("abcd", 4), packet, sizeof(packet), &size, &pn, 110) == 0);
            quicly_flexicast_cc_on_flow_timeout(flow, 210);
            if (!late)
                ok(quicly_flexicast_mark_submitted(flow, member, pn, 215, NULL) == 0);
            quicly_flexicast_cc_on_flow_timeout(flow, 320);
            if (late)
                ok(quicly_flexicast_mark_submitted(flow, member, pn, 215, NULL) == 0);
            /* The corrected 315 ms deadline invalidates only the 210 ms probe. */
            ok(cc->output.next_timeout == 420);
            quicly_flexicast_cc_on_flow_timeout(flow, 420);
            ok(cc->output.rate_bytes_per_second == 100000);
            quicly_flexicast_cc_on_flow_timeout(flow, 520);
            ok(cc->output.rate_bytes_per_second == 50000);
            quicly_flexicast_flow_free(flow);
            quicly_flexicast_cc_free_multicast(cc);
        }
    }
}

static void test_provisional_probe_recovery(void)
{
    for (int member = 110; member <= 215; member += 105) {
        quicly_flexicast_cc_t *cc;
        quicly_flexicast_flow_t *flow = create_regression_flow(&cc);
        uint64_t pn;
        size_t sz;
        uint8_t buf[256];
        ok(quicly_flexicast_attach(flow, 1, 100) == 0);
        ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init("abcd", 4), buf, sizeof(buf), &sz, &pn, 110) == 0);
        quicly_flexicast_cc_on_flow_timeout(flow, 210);
        quicly_flexicast_cc_on_flow_timeout(flow, 320);
        ok(quicly_flexicast_mark_submitted(flow, 0, pn, 320, NULL) == 0);
        ok(quicly_flexicast_mark_submitted(flow, 1, pn, member, NULL) == 0);
        quicly_flexicast_cc_on_flow_timeout(flow, 420);
        if (member == 215) {
            ok(cc->output.rate_bytes_per_second == 100000);
            quicly_flexicast_cc_on_flow_timeout(flow, 520);
        }
        ok(cc->output.rate_bytes_per_second == 50000);
        quicly_flexicast_flow_free(flow);
        quicly_flexicast_cc_free_multicast(cc);
    }
}

static void test_evicted_clock_collision(void)
{
    quicly_flexicast_cc_config_t config = regression_config();
    quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&config, 10);
    ok(cc != NULL);
    ok(quicly_flexicast_cc_on_member_added(cc, 1, 10) == 0);
    ok(quicly_flexicast_cc_on_member_added(cc, 2, 10) == 0);
    uint64_t target = QUICLY_FLEXICAST_SENT_WINDOW + 2;
    for (uint64_t pn = 0; pn <= target; ++pn)
        quicly_flexicast_cc_on_packet_sent(cc, pn, 1200, pn < target ? 10 : 50);
    quicly_flexicast_cc_on_member_pending_updated(cc, 1, 1, target, 0, 50);
    quicly_flexicast_cc_on_member_pending_updated(cc, 0, 1, target, 90, 90);
    for (uint64_t pn = target + 1; pn <= target + QUICLY_FLEXICAST_SENT_WINDOW; ++pn)
        quicly_flexicast_cc_on_packet_sent(cc, pn, 1200, 90);
    quicly_flexicast_cc_on_member_pending_updated(cc, 0, 1, 2, 25, 93);
    quicly_flexicast_cc_on_member_pending_updated(cc, 2, 1, target, 0, 94);
    ok(cc->output.next_timeout == 190);
    quicly_flexicast_cc_free_multicast(cc);
}

static quicly_flexicast_cc_type_t *rtt_capture_original;
static quicly_flexicast_feedback_t rtt_capture;

static void capture_rtt_feedback(quicly_flexicast_cc_t *cc, const quicly_flexicast_feedback_t *fb)
{
    rtt_capture = *fb;
    rtt_capture_original->on_feedback(cc, fb);
}

static void test_rtt_freshness(void)
{
    for (int ecn = 0; ecn != 2; ++ecn) {
        quicly_flexicast_cc_t *cc;
        quicly_flexicast_flow_t *flow = create_regression_flow(&cc);
        rtt_capture_original = cc->type;
        struct st_quicly_flexicast_cc_type_t capture_type = *cc->type;
        capture_type.on_feedback = capture_rtt_feedback;
        cc->type = &capture_type;
        ok(quicly_flexicast_attach(flow, 1, 100) == 0);
        uint8_t buf[256];
        uint64_t pn;
        size_t size;
        int complete;
        for (int i = 0; i != 5; ++i) {
            ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init("abcd", 4), buf, sizeof(buf), &size, &pn, 110 + i * 20) == 0);
            if (i == 0) {
                /* A zero-millisecond measurement is still a fresh observation. */
                ok(quicly_flexicast_ack_packet(flow, 1, pn, &complete, 110) == 0);
                ok(rtt_capture.rtt_sample_status == QUICLY_FLEXICAST_RTT_FRESH && rtt_capture.latest_rtt_msec == 0);
            } else if (i == 1) {
                ok(quicly_flexicast_ack_packet(flow, 1, pn, &complete, 140) == 0);
                ok(rtt_capture.rtt_sample_status == QUICLY_FLEXICAST_RTT_FRESH && rtt_capture.latest_rtt_msec == 10);
                ok(rtt_capture.minimum_rtt_msec == 0 && rtt_capture.smoothed_rtt_msec == 1);
            }
        }
        quicly_ack_frame_t ack = {
            .largest_acknowledged = 4, .smallest_acknowledged = 4, .ack_block_lengths = {1}, .ecn_counts = {0, 0, ecn}};
        ok(quicly_flexicast_ack_frame(flow, 1, &ack, 0, NULL, NULL, NULL, 270) == 0);
        ok(rtt_capture.rtt_sample_status == QUICLY_FLEXICAST_RTT_FRESH && rtt_capture.latest_rtt_msec == 80);
        --ack.smallest_acknowledged;
        ++ack.ack_block_lengths[0];
        ok(quicly_flexicast_ack_frame(flow, 1, &ack, QUICLY_FLEXICAST_ACK_OMIT_RTT, NULL, NULL, NULL, 272) == 0);
        ok(rtt_capture.rtt_sample_status == QUICLY_FLEXICAST_RTT_STALE);
        uint64_t rate = cc->output.rate_bytes_per_second;
        --ack.smallest_acknowledged;
        ++ack.ack_block_lengths[0];
        ok(quicly_flexicast_ack_frame(flow, 1, &ack, 0, NULL, NULL, NULL, 275) == 0);
        ok(rtt_capture.rtt_sample_status == QUICLY_FLEXICAST_RTT_STALE && rtt_capture.latest_rtt_msec == 80);
        ok(cc->output.rate_bytes_per_second == rate && !(cc->output.reason & QUICLY_FLEXICAST_CC_REASON_RTT));
        cc->type = rtt_capture_original;
        quicly_flexicast_flow_free(flow);
        quicly_flexicast_cc_free_multicast(cc);
    }
}

static void test_small_rtt_convergence(void)
{
    for (int delay = 1; delay <= 7; ++delay) {
        quicly_flexicast_cc_output_t outputs[2];
        for (int zero_first = 0; zero_first != 2; ++zero_first) {
            quicly_flexicast_cc_t *cc;
            quicly_flexicast_flow_t *flow = create_regression_flow(&cc);
            ok(quicly_flexicast_attach(flow, 1, 100) == 0);
            quicly_flexicast_member_stats_t stats;
            for (int i = 0; i != 101; ++i) {
                uint64_t pn;
                size_t size;
                int complete, now = 110 + i * 20;
                uint8_t packet[1250], body[1150] = {0};
                ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init(body, sizeof(body)), packet, sizeof(packet), &size, &pn,
                                                  now) == 0);
                ok(quicly_flexicast_ack_packet(flow, 1, pn, &complete, now + (i == 0 && zero_first ? 0 : delay)) == 0);
                ok(complete);
            }
            ok(quicly_flexicast_get_member_stats(flow, 1, &stats) == 0);
            ok(stats.smoothed_rtt_msec == delay && stats.minimum_rtt_msec == (zero_first ? 0 : delay));
            outputs[zero_first] = cc->output;
            quicly_flexicast_flow_free(flow);
            quicly_flexicast_cc_free_multicast(cc);
        }
        /* Up to 5 ms is within the margin even with a learned zero minimum. */
        if (delay <= 5) {
            ok(outputs[0].rate_bytes_per_second == 1000000 && outputs[1].rate_bytes_per_second == 1000000);
            ok(outputs[0].inflight_bytes == outputs[1].inflight_bytes);
        }
    }
}

static void test_small_rtt_initial_order(void)
{
    quicly_flexicast_cc_output_t outputs[2];
    for (int first = 0; first != 2; ++first) {
        quicly_flexicast_cc_t *cc;
        quicly_flexicast_flow_t *flow = create_regression_flow(&cc);
        ok(quicly_flexicast_attach(flow, 1, 100) == 0);
        for (int i = 0; i != 16; ++i) {
            uint64_t pn;
            size_t size, acked;
            uint8_t packet[1250], body[1150] = {0};
            int now = 110 + i * 20, delay = i == 0 ? first : i == 1 ? 1 - first : 5;
            ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init(body, sizeof(body)), packet, sizeof(packet), &size, &pn, now) ==
               0);
            quicly_ack_frame_t ack = {
                .largest_acknowledged = pn, .ack_block_lengths = {pn + 1}, .ecn_counts = {pn < 2 ? 0 : pn - 1, 0, pn == 0 ? 1 : 2}};
            ok(quicly_flexicast_ack_frame(flow, 1, &ack, 0, &acked, NULL, NULL, now + delay) == 0 && acked == 1);
            if (i == 1)
                ok(cc->output.rate_bytes_per_second == 85000);
            if (i == 7)
                ok(cc->output.rate_bytes_per_second >= 900000);
        }
        quicly_flexicast_member_stats_t stats;
        ok(quicly_flexicast_get_member_stats(flow, 1, &stats) == 0 && stats.minimum_rtt_msec == 0);
        outputs[first] = cc->output;
        quicly_flexicast_flow_free(flow);
        quicly_flexicast_cc_free_multicast(cc);
    }
    ok(outputs[0].rate_bytes_per_second == 1000000 && outputs[1].rate_bytes_per_second == 1000000);
    ok(outputs[0].inflight_bytes == outputs[1].inflight_bytes);
}

static void test_smoothed_rtt_presence(void)
{
    quicly_flexicast_cc_config_t cfg = regression_config();
    uint64_t growth[2];
    for (int rtt = 0; rtt != 2; ++rtt) {
        quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&cfg, 100);
        ok(cc != NULL && quicly_flexicast_cc_on_member_added(cc, 1, 100) == 0);
        quicly_flexicast_feedback_t fb = {.member_id = 1, .now = 110, .smoothed_rtt_msec = 100};
        quicly_flexicast_cc_on_feedback(cc, &fb);
        ok(cc->output.inflight_bytes == 10000);
        /* Legacy / stale zero fields leave the previous estimate intact. */
        fb.smoothed_rtt_msec = 0;
        quicly_flexicast_cc_on_feedback(cc, &fb);
        ok(cc->output.inflight_bytes == 10000);
        fb.rtt_sample_status = QUICLY_FLEXICAST_RTT_STALE;
        quicly_flexicast_cc_on_feedback(cc, &fb);
        ok(cc->output.inflight_bytes == 10000);
        /* Explicit fresh zero replaces even a positive cached estimate. */
        fb.rtt_sample_status = QUICLY_FLEXICAST_RTT_FRESH;
        fb.smoothed_rtt_msec = rtt;
        quicly_flexicast_cc_on_feedback(cc, &fb);
        ok(cc->output.inflight_bytes == 4800);
        fb.acked_packets = 1;
        fb.acked_bytes = 1200;
        quicly_flexicast_cc_on_feedback(cc, &fb);
        growth[rtt] = cc->output.rate_bytes_per_second;
        quicly_flexicast_cc_free_multicast(cc);
    }
    ok(growth[0] == growth[1] && growth[0] == 400000);
}

static void test_fractional_rtt_reset(void)
{
    quicly_flexicast_cc_t *cc;
    quicly_flexicast_flow_t *flow = create_regression_flow(&cc);
    ok(quicly_flexicast_attach(flow, 1, 100) == 0);
    for (int i = 0; i != 4; ++i) {
        uint8_t packet[256];
        uint64_t pn;
        size_t size;
        int complete, now = 110 + i * 20;
        if (i == 2) {
            /* 0, 3 ms leaves a fractional estimate that rounds to zero.
             * Rekey must retain that fraction as well as the zero minimum. */
            uint8_t secret[32] = {1};
            ok(quicly_flexicast_flow_rekey(flow, ptls_iovec_init(secret, sizeof(secret)), 2, now - 1) == 0);
            ok(quicly_flexicast_attach(flow, 1, now - 1) == 0);
        } else if (i == 3) {
            ok(quicly_flexicast_reset_member_path(flow, 1, now - 1) == 0);
        }
        ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init("abcd", 4), packet, sizeof(packet), &size, &pn, now) == 0);
        ok(quicly_flexicast_ack_packet(flow, 1, pn, &complete, now + (i == 1 || i == 2 ? 3 : 0)) == 0);
        quicly_flexicast_member_stats_t stats;
        ok(quicly_flexicast_get_member_stats(flow, 1, &stats) == 0);
        ok(stats.minimum_rtt_msec == 0 && stats.smoothed_rtt_msec == (i == 2 ? 1 : 0));
        ok(cc->output.inflight_bytes == 4800);
    }
    quicly_flexicast_flow_free(flow);
    quicly_flexicast_cc_free_multicast(cc);
}

static void test_zero_rtt_minimum(void)
{
    quicly_flexicast_cc_t *cc;
    quicly_flexicast_flow_t *flow = create_regression_flow(&cc);
    ok(quicly_flexicast_attach(flow, 1, 100) == 0);
    const int sent[] = {110, 130, 170, 300, 350};
    const int delay[] = {10, 30, 0, 30, 30};
    uint64_t rate = 0, pn;
    uint8_t packet[256];
    size_t size;
    int complete;
    quicly_flexicast_member_stats_t stats;
    for (int i = 0; i != 5; ++i) {
        ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init("abcd", 4), packet, sizeof(packet), &size, &pn, sent[i]) == 0);
        ok(quicly_flexicast_ack_packet(flow, 1, pn, &complete, sent[i] + delay[i]) == 0);
        ok(quicly_flexicast_get_member_stats(flow, 1, &stats) == 0);
        ok(stats.minimum_rtt_msec == (i < 2 ? 10 : 0));
        if (i == 2)
            ok(stats.smoothed_rtt_msec == 11 && !(cc->output.reason & QUICLY_FLEXICAST_CC_REASON_RTT));
        if (i == 3)
            ok(cc->output.rate_bytes_per_second == rate / 10 * 7 + rate % 10 * 7 / 10 &&
               cc->output.reason == QUICLY_FLEXICAST_CC_REASON_RTT);
        if (i == 4)
            ok(cc->output.rate_bytes_per_second == rate && cc->output.reason == QUICLY_FLEXICAST_CC_REASON_RTT);
        rate = cc->output.rate_bytes_per_second;
    }
    /* Rekey retains path learning, including a zero minimum. */
    uint8_t secret[32] = {1};
    ok(quicly_flexicast_flow_rekey(flow, ptls_iovec_init(secret, sizeof(secret)), 5, 400) == 0);
    ok(quicly_flexicast_attach(flow, 1, 400) == 0);
    ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init("abcd", 4), packet, sizeof(packet), &size, &pn, 410) == 0);
    ok(quicly_flexicast_ack_packet(flow, 1, pn, &complete, 440) == 0);
    ok(quicly_flexicast_get_member_stats(flow, 1, &stats) == 0 && stats.minimum_rtt_msec == 0);
    /* A new path must establish its own baseline. */
    ok(quicly_flexicast_reset_member_path(flow, 1, 450) == 0);
    ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init("abcd", 4), packet, sizeof(packet), &size, &pn, 460) == 0);
    ok(quicly_flexicast_ack_packet(flow, 1, pn, &complete, 470) == 0);
    ok(quicly_flexicast_get_member_stats(flow, 1, &stats) == 0 && stats.minimum_rtt_msec == 10 && stats.smoothed_rtt_msec == 10);
    ok(!(cc->output.reason & QUICLY_FLEXICAST_CC_REASON_RTT));
    quicly_flexicast_flow_free(flow);
    quicly_flexicast_cc_free_multicast(cc);
}

static void test_zero_rtt_direct_feedback(void)
{
    quicly_flexicast_cc_config_t cfg = regression_config();
    quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&cfg, 100);
    ok(cc != NULL && quicly_flexicast_cc_on_member_added(cc, 1, 100) == 0);
    quicly_flexicast_feedback_t fb = {.member_id = 1, .acked_packets = 1, .latest_rtt_msec = 20, .now = 110};
    /* Legacy zero minimum is unavailable until an explicit fresh observation. */
    quicly_flexicast_cc_on_feedback(cc, &fb);
    ok(!(cc->output.reason & QUICLY_FLEXICAST_CC_REASON_RTT));
    fb.minimum_rtt_msec = fb.latest_rtt_msec = 10;
    fb.rtt_sample_status = QUICLY_FLEXICAST_RTT_FRESH;
    quicly_flexicast_cc_on_feedback(cc, &fb);
    fb.minimum_rtt_msec = fb.latest_rtt_msec = 0;
    fb.rtt_sample_status = QUICLY_FLEXICAST_RTT_STALE;
    quicly_flexicast_cc_on_feedback(cc, &fb);
    fb.latest_rtt_msec = 10;
    fb.rtt_sample_status = QUICLY_FLEXICAST_RTT_UNSPECIFIED;
    quicly_flexicast_cc_on_feedback(cc, &fb);
    ok(!(cc->output.reason & QUICLY_FLEXICAST_CC_REASON_RTT));
    fb.latest_rtt_msec = 0;
    fb.rtt_sample_status = QUICLY_FLEXICAST_RTT_FRESH;
    quicly_flexicast_cc_on_feedback(cc, &fb);
    uint64_t rate = cc->output.rate_bytes_per_second;
    fb.latest_rtt_msec = 10;
    quicly_flexicast_cc_on_feedback(cc, &fb);
    ok(cc->output.rate_bytes_per_second == rate / 10 * 7 + rate % 10 * 7 / 10 &&
       cc->output.reason == QUICLY_FLEXICAST_CC_REASON_RTT);
    rate = cc->output.rate_bytes_per_second;
    fb.latest_rtt_msec = 0;
    fb.rtt_sample_status = QUICLY_FLEXICAST_RTT_STALE;
    quicly_flexicast_cc_on_feedback(cc, &fb);
    ok(cc->output.rate_bytes_per_second == rate);
    quicly_flexicast_cc_free_multicast(cc);
}

static void test_combined_rtt_feedback(void)
{
    for (int loss = 0; loss != 2; ++loss) {
        quicly_flexicast_cc_config_t cfg = regression_config();
        quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&cfg, 0);
        ok(cc != NULL);
        ok(quicly_flexicast_cc_on_member_added(cc, 1, 0) == 0);
        quicly_flexicast_feedback_t fb = {.member_id = 1,
                                          .acked_packets = 1,
                                          .acked_bytes = 1200,
                                          .minimum_rtt_msec = 10,
                                          .latest_rtt_msec = 30,
                                          .rtt_sample_status = QUICLY_FLEXICAST_RTT_FRESH,
                                          .ecn_ce_count = !loss,
                                          .lost_packets = loss,
                                          .now = 100};
        quicly_flexicast_cc_on_feedback(cc, &fb);
        uint64_t rate = cc->output.rate_bytes_per_second;
        ok(rate == (loss ? 70000 : 85000));
        fb.ecn_ce_count = fb.lost_packets = 0;
        fb.rtt_sample_status = QUICLY_FLEXICAST_RTT_STALE;
        fb.now++;
        quicly_flexicast_cc_on_feedback(cc, &fb);
        ok(cc->output.rate_bytes_per_second == rate);
        fb.rtt_sample_status = QUICLY_FLEXICAST_RTT_FRESH;
        fb.now++;
        quicly_flexicast_cc_on_feedback(cc, &fb);
        ok(cc->output.rate_bytes_per_second == rate);
        /* Recovery rearms RTT even when a competing signal is in cooldown. */
        fb.latest_rtt_msec = 10;
        fb.ecn_ce_count = !loss;
        fb.lost_packets = loss;
        fb.now++;
        quicly_flexicast_cc_on_feedback(cc, &fb);
        ok(cc->output.rate_bytes_per_second == rate);
        fb.ecn_ce_count = fb.lost_packets = 0;
        fb.latest_rtt_msec = 30;
        fb.now++;
        quicly_flexicast_cc_on_feedback(cc, &fb);
        ok(cc->output.rate_bytes_per_second == rate * 7 / 10);
        quicly_flexicast_cc_free_multicast(cc);
    }
}

static void test_direct_rtt_feedback(void)
{
    quicly_flexicast_cc_config_t cfg = regression_config();
    quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&cfg, 0);
    ok(cc != NULL);
    ok(quicly_flexicast_cc_on_member_added(cc, 1, 0) == 0);
    /* Existing producers leave the new field zero and retain their behavior. */
    quicly_flexicast_feedback_t fb = {
        .member_id = 1, .acked_packets = 1, .acked_bytes = 1200, .minimum_rtt_msec = 10, .latest_rtt_msec = 20, .now = 100};
    quicly_flexicast_cc_on_feedback(cc, &fb);
    ok(cc->output.rate_bytes_per_second == 70000);
    fb.rtt_sample_status = QUICLY_FLEXICAST_RTT_STALE;
    fb.latest_rtt_msec = 0;
    fb.now++;
    quicly_flexicast_cc_on_feedback(cc, &fb);
    uint64_t rate = cc->output.rate_bytes_per_second;
    ok(rate == 70000);
    fb.rtt_sample_status = QUICLY_FLEXICAST_RTT_FRESH;
    fb.latest_rtt_msec = 20;
    fb.now++;
    quicly_flexicast_cc_on_feedback(cc, &fb);
    ok(cc->output.rate_bytes_per_second == rate);
    fb.latest_rtt_msec = 10;
    fb.now++;
    quicly_flexicast_cc_on_feedback(cc, &fb);
    rate = cc->output.rate_bytes_per_second;
    fb.latest_rtt_msec = 20;
    fb.now++;
    quicly_flexicast_cc_on_feedback(cc, &fb);
    /* re-entering high RTT inside feedback_timeout_msec must not cut again */
    ok(cc->output.rate_bytes_per_second == rate && cc->output.reason == QUICLY_FLEXICAST_CC_REASON_RTT);
    fb.latest_rtt_msec = 10;
    fb.now += cfg.feedback_timeout_msec;
    quicly_flexicast_cc_on_feedback(cc, &fb);
    rate = cc->output.rate_bytes_per_second;
    fb.latest_rtt_msec = 20;
    fb.now++;
    quicly_flexicast_cc_on_feedback(cc, &fb);
    ok(cc->output.rate_bytes_per_second == rate / 10 * 7 + rate % 10 * 7 / 10);
    /* A legacy loss-only producer supplies no RTT observation. */
    fb.rtt_sample_status = QUICLY_FLEXICAST_RTT_UNSPECIFIED;
    fb.latest_rtt_msec = 0;
    fb.lost_packets = 1;
    fb.now++;
    quicly_flexicast_cc_on_feedback(cc, &fb);
    rate = cc->output.rate_bytes_per_second;
    fb.lost_packets = 0;
    fb.latest_rtt_msec = 20;
    fb.now++;
    quicly_flexicast_cc_on_feedback(cc, &fb);
    ok(cc->output.rate_bytes_per_second == rate);
    fb.rtt_sample_status = QUICLY_FLEXICAST_RTT_FRESH;
    /* A low sample recovers the RTT episode even when another signal wins. */
    for (int loss = 0; loss != 2; ++loss) {
        fb.latest_rtt_msec = 10;
        fb.ecn_ce_count = !loss;
        fb.lost_packets = loss;
        fb.now += cfg.feedback_timeout_msec;
        quicly_flexicast_cc_on_feedback(cc, &fb);
        rate = cc->output.rate_bytes_per_second;
        fb.ecn_ce_count = fb.lost_packets = 0;
        fb.latest_rtt_msec = 20;
        fb.now++;
        quicly_flexicast_cc_on_feedback(cc, &fb);
        ok(cc->output.rate_bytes_per_second == rate / 10 * 7 + rate % 10 * 7 / 10);
    }
    quicly_flexicast_cc_free_multicast(cc);
}

static void test_rtt_reduction_cooldown(void)
{
    quicly_flexicast_cc_config_t cfg = regression_config();
    cfg.startup_rate_bytes_per_second = 1024 * 1024;
    cfg.maximum_rate_bytes_per_second = 1024 * 1024;
    cfg.feedback_timeout_msec = 1000;
    quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&cfg, 0);
    ok(cc != NULL);
    for (uint64_t id = 1; id <= 8; ++id)
        ok(quicly_flexicast_cc_on_member_added(cc, id, 0) == 0);
    /* establish a 1 ms minimum RTT baseline across all 8 receivers */
    quicly_flexicast_feedback_t fb = {.acked_packets = 1,
                                      .acked_bytes = 1200,
                                      .minimum_rtt_msec = 1,
                                      .latest_rtt_msec = 1,
                                      .smoothed_rtt_msec = 1,
                                      .rtt_sample_status = QUICLY_FLEXICAST_RTT_FRESH,
                                      .now = 100};
    for (uint64_t id = 1; id <= 8; ++id) {
        fb.member_id = id;
        quicly_flexicast_cc_on_feedback(cc, &fb);
    }
    /* repeated 1 ms <-> 7 ms oscillation within 1000 ms must reduce at most once */
    fb.member_id = 3;
    uint64_t first_cut_rate = 0;
    for (int step = 0; step != 10; ++step) {
        fb.now += 33;
        fb.latest_rtt_msec = (step % 2 == 0) ? 7 : 1;
        fb.smoothed_rtt_msec = fb.latest_rtt_msec;
        quicly_flexicast_cc_on_feedback(cc, &fb);
        if (step == 0)
            first_cut_rate = cc->output.rate_bytes_per_second;
        else
            ok(cc->output.rate_bytes_per_second >= first_cut_rate);
    }
    ok(first_cut_rate == (1024 * 1024) / 10 * 7 + (1024 * 1024) % 10 * 7 / 10);
    /* after feedback_timeout_msec elapses, a fresh high-RTT episode cuts again */
    fb.now += cfg.feedback_timeout_msec;
    fb.latest_rtt_msec = fb.smoothed_rtt_msec = 1;
    quicly_flexicast_cc_on_feedback(cc, &fb);
    uint64_t before_second_cut = cc->output.rate_bytes_per_second;
    fb.now += 10;
    fb.latest_rtt_msec = fb.smoothed_rtt_msec = 7;
    quicly_flexicast_cc_on_feedback(cc, &fb);
    ok(cc->output.rate_bytes_per_second == before_second_cut / 10 * 7 + before_second_cut % 10 * 7 / 10);
    quicly_flexicast_cc_free_multicast(cc);
}

static void run_reactivated_evicted_clock(int delayed, int suspended)
{
    quicly_flexicast_cc_config_t cfg = {.feedback_timeout_msec = 100, .startup_rate_bytes_per_second = 100000};
    quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&cfg, 10);
    ok(cc && !quicly_flexicast_cc_on_member_added(cc, 1, 10));
    for (unsigned pn = 0; pn <= 2; pn++)
        quicly_flexicast_cc_on_packet_sent(cc, pn, 1200, 10);
    if (suspended)
        quicly_flexicast_cc_on_member_suspended(cc, 1, 20);
    ok(!quicly_flexicast_cc_on_member_added(cc, 2, 20));

    for (unsigned pn = 3; pn <= QUICLY_FLEXICAST_SENT_WINDOW; pn++)
        quicly_flexicast_cc_on_packet_sent(cc, pn, 1200, 30);
    /* PN 2 was delivered ahead of PN 0 and PN 1. A new feedback epoch reactivates member 1. */
    quicly_flexicast_feedback_t fb = {.member_id = 1,
                                      .epoch = 1,
                                      .largest_acknowledged = 2,
                                      .acked_packets = 1,
                                      .acked_bytes = 1200,
                                      .pending_valid = 1,
                                      .has_pending = 1,
                                      .oldest_pending_pn = 0,
                                      .now = 40};
    quicly_flexicast_cc_on_feedback(cc, &fb);
    quicly_flexicast_cc_on_member_removed(cc, 2, 40);
    quicly_flexicast_cc_on_member_pending_updated(cc, 0, 1, 0, 80, 80);
    quicly_flexicast_cc_on_member_pending_updated(cc, 0, 1, 1, 80, 80);
    /* Abandon PN 0 immediately before or after PN 1 leaves the ring. */
    if (!delayed)
        quicly_flexicast_cc_on_member_pending_updated(cc, 1, 1, 1, 0, 81);
    quicly_flexicast_cc_on_packet_sent(cc, QUICLY_FLEXICAST_SENT_WINDOW + 1, 1200, 82);
    if (delayed)
        quicly_flexicast_cc_on_member_pending_updated(cc, 1, 1, 1, 0, 83);
    ok(cc->output.next_timeout == 180);
    uint64_t rate = cc->output.rate_bytes_per_second;
    while (cc->output.next_timeout <= 360)
        quicly_flexicast_cc_on_timeout(cc, cc->output.next_timeout);
    ok(cc->output.rate_bytes_per_second == rate);
    quicly_flexicast_cc_free_multicast(cc);
}

static void test_reactivated_evicted_clock(void)
{
    for (int suspended = 0; suspended != 2; ++suspended)
        for (int delayed = 0; delayed != 2; ++delayed)
            run_reactivated_evicted_clock(delayed, suspended);
}

static void test_delayed_group_report_cursor_bound(void)
{
    quicly_flexicast_cc_config_t cfg = regression_config();
    quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&cfg, 100);
    ok(cc != NULL);
    ok(quicly_flexicast_cc_on_member_added(cc, 1, 100) == 0);
    ok(quicly_flexicast_cc_on_member_added(cc, 2, 100) == 0);
    for (uint64_t pn = 100; pn != 132; ++pn)
        quicly_flexicast_cc_on_packet_sent(cc, pn, 1200, 110);
    for (uint64_t pn = 101; pn != 132; ++pn)
        quicly_flexicast_cc_on_member_pending_updated(cc, 0, 1, pn, 150, 150);
    ok(cc->output.next_timeout == 210);
    /* Future cursors must pick up reports that did not change current keys. */
    quicly_flexicast_cc_on_member_pending_updated(cc, 1, 1, 120, 0, 150);
    quicly_flexicast_cc_on_member_removed(cc, 2, 150);
    ok(cc->output.next_timeout == 250);
    /* A downward correction to the current key still repairs the timeout heap. */
    quicly_flexicast_cc_on_member_pending_updated(cc, 0, 1, 120, 115, 150);
    ok(cc->output.next_timeout == 215);
    quicly_flexicast_cc_free_multicast(cc);
}

void test_flexicast_cc_regressions(void)
{
    subtest("rtt-freshness", test_rtt_freshness);
    subtest("small-rtt-convergence", test_small_rtt_convergence);
    subtest("small-rtt-initial-order", test_small_rtt_initial_order);
    subtest("smoothed-rtt-presence", test_smoothed_rtt_presence);
    subtest("fractional-rtt-reset", test_fractional_rtt_reset);
    subtest("zero-rtt-minimum", test_zero_rtt_minimum);
    subtest("zero-rtt-direct-feedback", test_zero_rtt_direct_feedback);
    subtest("combined-rtt-feedback", test_combined_rtt_feedback);
    subtest("direct-rtt-feedback", test_direct_rtt_feedback);
    subtest("rtt-reduction-cooldown", test_rtt_reduction_cooldown);
    subtest("reactivated-evicted-clock", test_reactivated_evicted_clock);
    subtest("delayed-group-report-cursor-bound", test_delayed_group_report_cursor_bound);
    subtest("provisional-probe-recovery", test_provisional_probe_recovery);
    subtest("evicted-clock-collision", test_evicted_clock_collision);
    subtest("unrelated-group-correction", test_unrelated_group_correction);
    subtest("late-member-clock", test_late_member_clock);
    subtest("minimum-ring-timestamp", test_minimum_ring_timestamp);
    subtest("partially-valid-probes", test_partially_valid_probes);
    subtest("corrected-cache-pending-heap", test_corrected_cache_pending_heap);
    subtest("corrected-evicted-group-probe", test_corrected_evicted_group_probe);
    subtest("sentinel-timestamp-eviction", test_sentinel_timestamp_eviction);
    subtest("repeated-evicted-group-state", test_repeated_evicted_group_state);
    subtest("withdraw-member-clock", test_withdraw_member_clock);
    subtest("withdraw-clock-after-probes", test_withdraw_clock_after_probes);
    subtest("stale-override-after-probes", test_stale_override_after_probes);
    subtest("repeat-clock-after-pending-advance", test_repeat_clock_after_pending_advance, 0);
    subtest("repeat-clock-after-next-send", test_repeat_clock_after_pending_advance, 1);
    subtest("nonzero-pending-probe-progress", test_nonzero_pending_probe_progress);
    subtest("suspended-feedback-replay", test_suspended_feedback_replay);
    subtest("nonzero-start-submission-deadline", test_nonzero_start_submission_deadline);
    subtest("idle-ring-eviction", multicast_eviction_idle, 0);
    subtest("idle-packet-number-jump", multicast_eviction_idle, 1);
    subtest("staggered-ring-eviction", multicast_staggered_eviction);
    subtest("multicast-zero-time-and-idle", test_multicast_zero_time_and_idle);
    subtest("multicast-ack-grouping-invariance", test_multicast_ack_grouping_invariance);
    subtest("multicast-feedback-epochs", test_multicast_feedback_epochs);
    subtest("member-map-collisions", test_member_map_collisions);
    subtest("rekey-inactive-members", test_rekey_inactive_members);
    subtest("rekey-16k-member-replacement", test_rekey_16k_member_replacement);
    subtest("duplicate-ack-delivery-clock", test_duplicate_ack_delivery_clock);
    subtest("suspend-legacy-controller", test_suspend_legacy_controller);
    subtest("abandon-and-exclusive-reuse", test_abandon_and_exclusive_reuse);
    subtest("reordered-pending-and-remainder", test_reordered_pending_and_remainder);
    subtest("standalone-ring-wrap-timeout-order", test_standalone_ring_wrap_timeout_order);
    subtest("delivery-sample-limitation-flags", test_delivery_sample_limitation_flags);
    subtest("ack-before-group-submission", test_ack_before_group_submission);
    subtest("evicted-group-submission", test_evicted_group_submission);
    subtest("lagging-member-group-submissions", test_lagging_member_group_submissions);
    subtest("latest-explicit-submission-order", test_latest_explicit_submission_order);
    subtest("invalid-limited-sample-growth", test_invalid_limited_sample_growth);
    subtest("retired-key-capacity", test_retired_key_capacity);
}
