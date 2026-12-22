#include "picotls/openssl.h"
#include "quicly/defaults.h"
#include "quicly/flexicast.h"
/* Check owner movement and cache reuse without machine-specific timing limits. */
#include "../lib/flexicast.c"
#include "test.h"

static quicly_flexicast_flow_id_t make_test_flow_id(uint64_t raw_id)
{
    uint8_t bytes[8];
    quicly_encode64(bytes, raw_id);
    return quicly_flexicast_flow_id_init(bytes, sizeof(bytes));
}

static quicly_flexicast_flow_t *create_flow_at(uint64_t flow_id, const uint8_t *secret, uint64_t first_packet_number)
{
    quicly_flexicast_flow_t *flow = NULL;
    quicly_flexicast_config_t config = {.flow_id = make_test_flow_id(flow_id),
                                        .first_packet_number = first_packet_number,
                                        .cipher_suite = &ptls_openssl_aes128gcmsha256,
                                        .crypto_engine = &quicly_default_crypto_engine,
                                        .traffic_secret = ptls_iovec_init(secret, ptls_openssl_aes128gcmsha256.hash->digest_size)};
    ok(quicly_flexicast_flow_create(&flow, &config) == QUICLY_FLEXICAST_OK);
    ok(flow != NULL);
    return flow;
}

static quicly_flexicast_flow_t *create_flow(uint64_t flow_id, const uint8_t *secret)
{
    return create_flow_at(flow_id, secret, 0);
}

typedef struct st_test_flexicast_cc_t {
    quicly_flexicast_cc_t super;
    uint64_t feedback_events;
    uint64_t acked_packets;
    uint64_t lost_packets;
} test_flexicast_cc_t;

static quicly_flexicast_feedback_t test_last_feedback;

static void test_cc_on_feedback(quicly_flexicast_cc_t *_cc, const quicly_flexicast_feedback_t *feedback)
{
    test_flexicast_cc_t *cc = (test_flexicast_cc_t *)_cc;
    test_last_feedback = *feedback;
    ++cc->feedback_events;
    cc->acked_packets += feedback->acked_packets;
    cc->lost_packets += feedback->lost_packets;
    cc->super.output.rate_bytes_per_second = 10000 + cc->acked_packets * 100 + cc->lost_packets * 10;
    cc->super.output.limiting_member_id = feedback->member_id;
    cc->super.output.reason = (feedback->acked_packets != 0 ? QUICLY_FLEXICAST_CC_REASON_ACK : 0) |
                              (feedback->lost_packets != 0 ? QUICLY_FLEXICAST_CC_REASON_LOSS : 0);
}

static quicly_flexicast_cc_type_t test_cc_type = {
    .name = "test",
    .on_feedback = test_cc_on_feedback,
};

static quicly_flexicast_flow_t *create_cc_flow_with_max_members(uint64_t flow_id, const uint8_t *secret, test_flexicast_cc_t *cc,
                                                                size_t max_members)
{
    quicly_flexicast_flow_t *flow = NULL;
    quicly_flexicast_cc_config_t cc_config = {.maximum_members = max_members,
                                              .startup_rate_bytes_per_second = 10000,
                                              .minimum_rate_bytes_per_second = 100,
                                              .maximum_rate_bytes_per_second = 1000000,
                                              .maximum_datagram_size = 1400};
    memset(cc, 0, sizeof(*cc));
    ok(quicly_flexicast_cc_init(&cc->super, &test_cc_type, &cc_config) == 0);
    quicly_flexicast_config_t config = {
        .flow_id = make_test_flow_id(flow_id),
        .cipher_suite = &ptls_openssl_aes128gcmsha256,
        .crypto_engine = &quicly_default_crypto_engine,
        .traffic_secret = ptls_iovec_init(secret, ptls_openssl_aes128gcmsha256.hash->digest_size),
        .cc = &cc->super,
        .max_members = max_members,
        .packet_reordering_threshold = 3,
        .now = 100,
    };
    ok(quicly_flexicast_flow_create(&flow, &config) == QUICLY_FLEXICAST_OK);
    ok(flow != NULL);
    return flow;
}

static quicly_flexicast_flow_t *create_cc_flow(uint64_t flow_id, const uint8_t *secret, test_flexicast_cc_t *cc)
{
    return create_cc_flow_with_max_members(flow_id, secret, cc, 0);
}

static void test_congestion_feedback(void)
{
    static const uint64_t flow_id = UINT64_C(0x1020304050607081);
    static const uint8_t payload[] = "feedback";
    uint8_t secret[PTLS_MAX_DIGEST_SIZE] = {0}, packet[256];
    uint64_t packet_numbers[5];
    size_t packet_size, num_acked, num_lost, num_completed, pending;
    quicly_flexicast_member_stats_t stats;
    quicly_flexicast_cc_output_t output;
    test_flexicast_cc_t cc;

    memset(secret, 0x3c, ptls_openssl_aes128gcmsha256.hash->digest_size);
    quicly_flexicast_flow_t *flow = create_cc_flow(flow_id, secret, &cc);
    ok(quicly_flexicast_attach(flow, 101, 100) == QUICLY_FLEXICAST_OK);
    for (size_t i = 0; i != PTLS_ELEMENTSOF(packet_numbers); ++i)
        ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init(payload, sizeof(payload)), packet, sizeof(packet), &packet_size,
                                          packet_numbers + i, 100 + i) == QUICLY_FLEXICAST_OK);

    quicly_ack_frame_t ack = {
        .largest_acknowledged = packet_numbers[4], .smallest_acknowledged = packet_numbers[4], .ack_block_lengths = {1}};
    ok(quicly_flexicast_ack_frame(flow, 101, &ack, 0, &num_acked, &num_lost, &num_completed, 200) == QUICLY_FLEXICAST_OK);
    ok(num_acked == 1 && num_lost == 2 && num_completed == 3);
    ok(quicly_flexicast_get_pending_members(flow, packet_numbers[0], &pending) == QUICLY_FLEXICAST_ERROR_NOT_FOUND);
    ok(quicly_flexicast_get_pending_members(flow, packet_numbers[2], &pending) == QUICLY_FLEXICAST_OK);

    ok(quicly_flexicast_get_member_stats(flow, 101, &stats) == QUICLY_FLEXICAST_OK);
    ok(stats.feedback_epoch == 1 && stats.delivered_packets == 1 && stats.lost_packets == 2);
    ok(stats.latest_rtt_msec == 96 && stats.minimum_rtt_msec == 96);
    quicly_flexicast_cc_get_flow_output(flow, &output);
    ok(output.rate_bytes_per_second == 10120 && output.limiting_member_id == 101);
    ok(output.reason == (QUICLY_FLEXICAST_CC_REASON_ACK | QUICLY_FLEXICAST_CC_REASON_LOSS));

    /* repeated feedback is idempotent and does not advance the feedback epoch */
    ok(quicly_flexicast_ack_frame(flow, 101, &ack, 0, &num_acked, &num_lost, &num_completed, 210) == QUICLY_FLEXICAST_OK);
    ok(num_acked == 0 && num_lost == 0 && num_completed == 0);
    ok(quicly_flexicast_get_member_stats(flow, 101, &stats) == QUICLY_FLEXICAST_OK && stats.feedback_epoch == 1);

    ack = (quicly_ack_frame_t){
        .largest_acknowledged = packet_numbers[3], .smallest_acknowledged = packet_numbers[2], .ack_block_lengths = {2}};
    ok(quicly_flexicast_ack_frame(flow, 101, &ack, 0, &num_acked, &num_lost, &num_completed, 220) == QUICLY_FLEXICAST_OK);
    ok(num_acked == 2 && num_lost == 0 && num_completed == 2);
    ok(quicly_flexicast_get_member_stats(flow, 101, &stats) == QUICLY_FLEXICAST_OK);
    ok(stats.feedback_epoch == 2 && stats.delivered_packets == 3 && stats.lost_packets == 2);

    /* rekey resets active membership and packet epoch while preserving learned stats */
    uint8_t next_secret[PTLS_MAX_DIGEST_SIZE];
    memset(next_secret, 0x7e, ptls_openssl_aes128gcmsha256.hash->digest_size);
    ok(quicly_flexicast_attach(flow, 202, 224) == QUICLY_FLEXICAST_OK);
    quicly_flexicast_cc_get_flow_output(flow, &output);
    uint64_t learned_rate = output.rate_bytes_per_second;
    ok(quicly_flexicast_flow_rekey(flow, ptls_iovec_init(next_secret, ptls_openssl_aes128gcmsha256.hash->digest_size), 1000, 225) ==
       QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_num_members(flow) == 0);
    ok(quicly_flexicast_get_member_stats(flow, 101, &stats) == QUICLY_FLEXICAST_OK);
    ok(stats.delivered_packets == 3 && stats.lost_packets == 2);
    ok(quicly_flexicast_detach(flow, 202, 225) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_get_member_stats(flow, 202, &stats) == QUICLY_FLEXICAST_ERROR_NOT_FOUND);
    quicly_flexicast_cc_get_flow_output(flow, &output);
    ok(output.rate_bytes_per_second == learned_rate);
    ok(quicly_flexicast_attach(flow, 101, 226) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init(payload, sizeof(payload)), packet, sizeof(packet), &packet_size,
                                      packet_numbers, 227) == QUICLY_FLEXICAST_OK);
    ok(packet_numbers[0] == 1000);
    int complete;
    ok(quicly_flexicast_abandon_datagram(flow, 101, packet_numbers[0], &complete) == QUICLY_FLEXICAST_OK && complete);
    ok(quicly_flexicast_get_member_stats(flow, 101, &stats) == QUICLY_FLEXICAST_OK);
    ok(stats.delivered_packets == 3 && stats.lost_packets == 2);

    ok(quicly_flexicast_detach(flow, 101, 230) == QUICLY_FLEXICAST_OK);
    quicly_flexicast_flow_free(flow);
}

static void test_ack_aggregation(void)
{
    static const uint64_t flow_id = UINT64_C(0x1020304050607082);
    static const uint8_t payload[] = "ack ranges";
    uint8_t secret[PTLS_MAX_DIGEST_SIZE] = {0};
    uint8_t packets[12][256], encoded[QUICLY_FLEXICAST_MAX_ACK_ENCODED_SIZE];
    size_t packet_sizes[12], encoded_size;
    uint64_t packet_numbers[12], received_packet_number;
    ptls_iovec_t received;

    memset(secret, 0x4d, ptls_openssl_aes128gcmsha256.hash->digest_size);
    quicly_flexicast_flow_t *source = create_flow(flow_id, secret);
    quicly_flexicast_flow_t *receiver = create_flow(flow_id, secret);
    ok(!quicly_flexicast_flow_has_sender_state(receiver));
    ok(quicly_flexicast_attach(source, 101, 100) == QUICLY_FLEXICAST_OK);
    for (size_t i = 0; i != PTLS_ELEMENTSOF(packet_numbers); ++i)
        ok(quicly_flexicast_send_datagram(source, ptls_iovec_init(payload, sizeof(payload)), packets[i], sizeof(packets[i]),
                                          packet_sizes + i, packet_numbers + i, 100 + (int64_t)i) == QUICLY_FLEXICAST_OK);

    ok(quicly_flexicast_receive_datagram(receiver, packets[0], packet_sizes[0], &received, &received_packet_number, 0, 110) ==
       QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_receive_datagram(receiver, packets[2], packet_sizes[2], &received, &received_packet_number, 0, 112) ==
       QUICLY_FLEXICAST_OK);
    /* first ACK in an epoch has immediate deadline == ack_pending_since */
    ok(quicly_flexicast_get_ack_deadline(receiver) == 110);
    ok(quicly_flexicast_ack_is_due(receiver, 110));
    ok(quicly_flexicast_encode_pending_ack(receiver, flow_id, encoded, sizeof(encoded), 135, &encoded_size) == QUICLY_FLEXICAST_OK);

    const uint8_t *src = encoded, *end = encoded + encoded_size;
    ok(*src++ == QUICLY_FRAME_TYPE_PATH_ACK);
    ok(quicly_decodev(&src, end) == flow_id);
    quicly_ack_frame_t ack;
    ok(quicly_decode_ack_frame(&src, end, &ack, 0) == 0);
    ok(ack.largest_acknowledged == packet_numbers[2]);
    ok(ack.ack_delay == (23000 >> QUICLY_LOCAL_ACK_DELAY_EXPONENT));
    ok(ack.smallest_acknowledged == packet_numbers[0]);
    ok(ack.num_gaps == 1 && ack.ack_block_lengths[0] == 1 && ack.ack_block_lengths[1] == 1);
    ok(src != end && *src++ == QUICLY_FRAME_TYPE_PING && src == end);

    quicly_flexicast_ack_sent(receiver);
    ok(quicly_flexicast_get_ack_deadline(receiver) == INT64_MAX);
    ok(!quicly_flexicast_ack_is_due(receiver, 1000));

    ok(quicly_flexicast_receive_datagram(receiver, packets[1], packet_sizes[1], &received, &received_packet_number, 0, 200) ==
       QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_get_ack_deadline(receiver) == 225);
    ok(!quicly_flexicast_ack_is_due(receiver, 224));
    ok(quicly_flexicast_ack_is_due(receiver, 225));
    /* reordered arrivals fill gaps without changing the largest packet timestamp */
    ok(quicly_flexicast_encode_pending_ack(receiver, flow_id, encoded, sizeof(encoded), 201, &encoded_size) == QUICLY_FLEXICAST_OK);
    src = encoded + 1;
    end = encoded + encoded_size;
    ok(quicly_decodev(&src, end) == flow_id);
    ok(quicly_decode_ack_frame(&src, end, &ack, 0) == 0);
    ok(ack.largest_acknowledged == packet_numbers[2]);
    ok(ack.num_gaps == 0 && ack.ack_block_lengths[0] == 3);
    ok(ack.ack_delay == (89000 >> QUICLY_LOCAL_ACK_DELAY_EXPONENT));

    /* reaching ack_frequency (default 8) switches deadline from delayed to immediate */
    quicly_flexicast_ack_sent(receiver);
    for (size_t i = 3; i < 11; ++i) {
        ok(quicly_flexicast_receive_datagram(receiver, packets[i], packet_sizes[i], &received, &received_packet_number, 0,
                                             300 + (int64_t)(i - 3)) == QUICLY_FLEXICAST_OK);
        if (i < 10)
            ok(quicly_flexicast_get_ack_deadline(receiver) == 325);
        else
            ok(quicly_flexicast_get_ack_deadline(receiver) == 300 && quicly_flexicast_ack_is_due(receiver, 307));
    }

    quicly_flexicast_flow_free(receiver);
    quicly_flexicast_flow_free(source);
}

static void test_builtin_controllers(void)
{
    quicly_flexicast_cc_config_t config = {
        .startup_rate_bytes_per_second = 100000,
        .minimum_rate_bytes_per_second = 2000,
        .maximum_rate_bytes_per_second = 1000000,
        .maximum_datagram_size = 1200,
        .feedback_timeout_msec = 100,
    };
    quicly_flexicast_cc_output_t output;
    quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&config, 100);

    ok(cc != NULL);
    ok(quicly_flexicast_cc_on_member_added(cc, 101, 100) == 0);
    ok(quicly_flexicast_cc_on_member_added(cc, 202, 100) == 0);
    quicly_flexicast_cc_on_packet_sent(cc, 7, 1200, 100);
    quicly_flexicast_feedback_t feedback = {.member_id = 101,
                                            .epoch = 1,
                                            .largest_acknowledged = 7,
                                            .acked_packets = 8,
                                            .acked_bytes = 9600,
                                            .minimum_rtt_msec = 20,
                                            .latest_rtt_msec = 20,
                                            .smoothed_rtt_msec = 20,
                                            .now = 120};
    quicly_flexicast_cc_on_feedback(cc, &feedback);
    quicly_flexicast_cc_get_output(cc, &output);
    ok(output.rate_bytes_per_second == 100000); /* member 202 still limits */
    feedback.member_id = 202;
    quicly_flexicast_cc_on_feedback(cc, &feedback);
    quicly_flexicast_cc_get_output(cc, &output);
    ok(output.rate_bytes_per_second > 100000 && output.reason == QUICLY_FLEXICAST_CC_REASON_ACK);
    uint64_t multicast_growth = output.rate_bytes_per_second;
    quicly_flexicast_cc_on_packet_sent(cc, 8, 1200, 125);
    feedback.member_id = 101;
    feedback.epoch = 2;
    feedback.largest_acknowledged = 8;
    feedback.acked_packets = 0;
    feedback.acked_bytes = 0;
    feedback.lost_packets = 1;
    feedback.lost_bytes = 1200;
    feedback.now = 140;
    quicly_flexicast_cc_on_feedback(cc, &feedback);
    quicly_flexicast_cc_get_output(cc, &output);
    ok(output.rate_bytes_per_second < multicast_growth && output.reason == QUICLY_FLEXICAST_CC_REASON_LOSS);
    uint64_t loss_rate = output.rate_bytes_per_second;
    feedback.epoch = 3;
    feedback.now = 145;
    quicly_flexicast_cc_on_feedback(cc, &feedback);
    quicly_flexicast_cc_get_output(cc, &output);
    ok(output.rate_bytes_per_second == loss_rate);
    quicly_flexicast_cc_on_member_removed(cc, 101, 150);
    quicly_flexicast_cc_get_output(cc, &output);
    /* packet 8 sent at t=125 remains unacknowledged for member 202, arming 3 unanswered timeout probes at 225/325/425 */
    ok(output.limiting_member_id == 202 && output.rate_bytes_per_second == multicast_growth && output.next_timeout == 225);
    quicly_flexicast_cc_on_timeout(cc, 225);
    quicly_flexicast_cc_get_output(cc, &output);
    ok(output.reason == QUICLY_FLEXICAST_CC_REASON_NONE && output.rate_bytes_per_second == multicast_growth &&
       output.next_timeout == 325);
    quicly_flexicast_cc_on_timeout(cc, 325);
    quicly_flexicast_cc_get_output(cc, &output);
    ok(output.reason == QUICLY_FLEXICAST_CC_REASON_NONE && output.rate_bytes_per_second == multicast_growth &&
       output.next_timeout == 425);
    quicly_flexicast_cc_on_timeout(cc, 425);
    quicly_flexicast_cc_get_output(cc, &output);
    ok(output.reason == QUICLY_FLEXICAST_CC_REASON_TIMEOUT && output.rate_bytes_per_second == multicast_growth / 2 &&
       output.next_timeout == 525);
    quicly_flexicast_cc_free_multicast(cc);
}

static void test_scalable_members(void)
{
    static const size_t member_count = 1000;
    static const uint64_t first_member_id = 10000;
    static const uint8_t payload[] = "large group";
    uint8_t secret[PTLS_MAX_DIGEST_SIZE] = {0}, packet[256];
    quicly_flexicast_cc_config_t cc_cfg = {.maximum_members = member_count,
                                           .startup_rate_bytes_per_second = 100000,
                                           .minimum_rate_bytes_per_second = 2000,
                                           .maximum_datagram_size = 1200,
                                           .feedback_timeout_msec = 100};
    quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&cc_cfg, 0);
    quicly_flexicast_flow_t *flow = NULL;
    quicly_flexicast_config_t config = {
        .flow_id = make_test_flow_id(UINT64_C(0x1020304050607083)),
        .cipher_suite = &ptls_openssl_aes128gcmsha256,
        .crypto_engine = &quicly_default_crypto_engine,
        .traffic_secret = ptls_iovec_init(secret, ptls_openssl_aes128gcmsha256.hash->digest_size),
        .max_members = member_count,
        .cc = cc,
        .packet_reordering_threshold = 3,
    };
    uint64_t packet_number;
    size_t packet_size, pending;
    int all_ok = 1, complete = 0;

    memset(secret, 0x6b, ptls_openssl_aes128gcmsha256.hash->digest_size);
    ok(cc != NULL && quicly_flexicast_flow_create(&flow, &config) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_attach(flow, first_member_id, 0) == QUICLY_FLEXICAST_OK);
    uint64_t before_growth;
    ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init(payload, sizeof(payload)), packet, sizeof(packet), &packet_size,
                                      &before_growth, 0) == QUICLY_FLEXICAST_OK);
    for (size_t i = 1; i != member_count; ++i)
        if (quicly_flexicast_attach(flow, first_member_id + i, 0) != QUICLY_FLEXICAST_OK)
            all_ok = 0;
    ok(all_ok && quicly_flexicast_num_members(flow) == member_count);
    ok(quicly_flexicast_get_pending_members(flow, before_growth, &pending) == QUICLY_FLEXICAST_OK && pending == 1);
    ok(quicly_flexicast_ack_packet(flow, first_member_id, before_growth, &complete, 0) == QUICLY_FLEXICAST_OK && complete);
    ok(quicly_flexicast_attach(flow, first_member_id + member_count, 0) == QUICLY_FLEXICAST_ERROR_MEMBER_LIMIT);
    ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init(payload, sizeof(payload)), packet, sizeof(packet), &packet_size,
                                      &packet_number, 0) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_get_pending_members(flow, packet_number, &pending) == QUICLY_FLEXICAST_OK && pending == member_count);

    /* removing a member clears only its pending bit */
    uint64_t removed_id = first_member_id + 500, replacement_id = first_member_id + member_count;
    ok(quicly_flexicast_detach(flow, removed_id, 0) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_attach(flow, replacement_id, 0) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_ack_packet(flow, replacement_id, packet_number, &complete, 0) == QUICLY_FLEXICAST_ERROR_REPLAY);
    ok(quicly_flexicast_get_pending_members(flow, packet_number, &pending) == QUICLY_FLEXICAST_OK && pending == member_count - 1);

    all_ok = 1;
    for (size_t i = 0; i != member_count; ++i) {
        if (first_member_id + i == removed_id)
            continue;
        if (quicly_flexicast_ack_packet(flow, first_member_id + i, packet_number, &complete, 0) != QUICLY_FLEXICAST_OK)
            all_ok = 0;
    }
    ok(all_ok && complete);
    ok(quicly_flexicast_get_pending_members(flow, packet_number, &pending) == QUICLY_FLEXICAST_ERROR_NOT_FOUND);

    ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init(payload, sizeof(payload)), packet, sizeof(packet), &packet_size,
                                      &packet_number, 0) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_get_pending_members(flow, packet_number, &pending) == QUICLY_FLEXICAST_OK && pending == member_count);
    all_ok = 1;
    for (size_t i = 0; i != member_count; ++i) {
        uint64_t member_id = first_member_id + i;
        if (member_id == removed_id)
            member_id = replacement_id;
        if (quicly_flexicast_ack_packet(flow, member_id, packet_number, &complete, 0) != QUICLY_FLEXICAST_OK)
            all_ok = 0;
    }
    ok(all_ok && complete);
    quicly_flexicast_flow_free(flow);
    quicly_flexicast_cc_free_multicast(cc);
}

static void test_member_churn(void)
{
    quicly_flexicast_cc_config_t config = {
        .maximum_members = 2, .startup_rate_bytes_per_second = 100000, .maximum_datagram_size = 1200};
    quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&config, 100);
    quicly_flexicast_cc_output_t output;
    int all_ok = 1;
    ok(cc != NULL);
    quicly_flexicast_cc_on_member_added(cc, UINT64_MAX, 100);
    for (uint64_t id = 1; id <= 512; ++id) {
        quicly_flexicast_feedback_t feedback = {.member_id = id, .epoch = 1, .ecn_ce_count = 1, .now = 100 + (int64_t)id};
        quicly_flexicast_cc_on_member_added(cc, id, feedback.now);
        quicly_flexicast_cc_on_feedback(cc, &feedback);
        quicly_flexicast_cc_get_output(cc, &output);
        all_ok &= output.limiting_member_id == id && output.reason == QUICLY_FLEXICAST_CC_REASON_ECN;
        quicly_flexicast_cc_on_member_removed(cc, id, feedback.now);
    }
    ok(all_ok); /* joining must still work after every hash bucket has been used */
    quicly_flexicast_cc_free_multicast(cc);

    uint8_t secret[PTLS_MAX_DIGEST_SIZE] = {0}, packet[128];
    quicly_flexicast_flow_t *flow = create_flow(1000, secret);
    uint64_t ids[8], pn;
    size_t size;
    int complete;
    all_ok = 1;
    for (size_t i = 0; i != PTLS_ELEMENTSOF(ids); ++i) {
        ids[i] = i + 1;
        all_ok &= quicly_flexicast_attach(flow, ids[i], 0) == 0;
    }
    for (size_t turn = 0; turn != 512; ++turn) {
        size_t slot = turn % PTLS_ELEMENTSOF(ids);
        all_ok &= quicly_flexicast_detach(flow, ids[slot], 0) == 0;
        ids[slot] = turn + 100;
        all_ok &= quicly_flexicast_attach(flow, ids[slot], 0) == 0;
        all_ok &= quicly_flexicast_send_datagram(flow, ptls_iovec_init(NULL, 0), packet, sizeof(packet), &size, &pn, 0) == 0;
        for (size_t i = 0; i != PTLS_ELEMENTSOF(ids); ++i) {
            all_ok &= quicly_flexicast_ack_packet(flow, ids[i], pn, &complete, 0) == 0;
            all_ok &= complete == (i + 1 == PTLS_ELEMENTSOF(ids));
        }
    }
    ok(all_ok);
    quicly_flexicast_flow_free(flow);

    /* suspended members from prior epochs must be evicted when max_members slots fill */
    quicly_flexicast_cc_t *rekey_cc = quicly_flexicast_cc_new_multicast(&config, 100);
    quicly_flexicast_config_t small_cfg = {
        .flow_id = make_test_flow_id(1001),
        .cipher_suite = &ptls_openssl_aes128gcmsha256,
        .crypto_engine = &quicly_default_crypto_engine,
        .traffic_secret = ptls_iovec_init(secret, ptls_openssl_aes128gcmsha256.hash->digest_size),
        .max_members = 2,
        .cc = rekey_cc,
    };
    ok(quicly_flexicast_flow_create(&flow, &small_cfg) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_attach(flow, 10, 100) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_attach(flow, 20, 100) == QUICLY_FLEXICAST_OK);
    secret[0] = 1;
    ok(quicly_flexicast_flow_rekey(flow, ptls_iovec_init(secret, ptls_openssl_aes128gcmsha256.hash->digest_size), 1, 200) ==
       QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_attach(flow, 30, 210) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_attach(flow, 40, 210) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_num_members(flow) == 2);
    ok(quicly_flexicast_attach(flow, 50, 210) == QUICLY_FLEXICAST_ERROR_MEMBER_LIMIT);
    quicly_flexicast_flow_free(flow);
    quicly_flexicast_cc_free_multicast(rekey_cc);
}

static void test_controller_boundaries(void)
{
    quicly_flexicast_cc_config_t config = {.maximum_datagram_size = 1200, .startup_rate_bytes_per_second = UINT64_MAX};
    quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&config, 100);
    quicly_flexicast_cc_output_t output;

    ok(cc != NULL);
    ok(quicly_flexicast_cc_on_member_added(cc, 1, 100) == 0);
    quicly_flexicast_cc_get_output(cc, &output);
    ok(output.next_timeout == INT64_MAX);
    quicly_flexicast_cc_on_packet_sent(cc, 0, 1200, 100);
    quicly_flexicast_cc_get_output(cc, &output);
    ok(output.next_timeout > 100); /* zero timeout selects default, never a busy loop */
    quicly_flexicast_feedback_t feedback = {.member_id = 1, .largest_acknowledged = 0, .ecn_ce_count = 1, .now = 200};
    quicly_flexicast_cc_on_feedback(cc, &feedback);
    quicly_flexicast_cc_get_output(cc, &output);
    uint64_t reduced = output.rate_bytes_per_second;
    ok(reduced > UINT64_MAX / 2 && reduced < UINT64_MAX && output.reason == QUICLY_FLEXICAST_CC_REASON_ECN);
    quicly_flexicast_cc_on_epoch_reset(cc, 201);
    quicly_flexicast_cc_on_packet_sent(cc, 1, 1200, 201);
    feedback.largest_acknowledged = 1;
    feedback.now = 202;
    quicly_flexicast_cc_on_feedback(cc, &feedback);
    quicly_flexicast_cc_get_output(cc, &output);
    ok(output.rate_bytes_per_second < reduced);
    quicly_flexicast_cc_on_timeout(cc, output.next_timeout);
    quicly_flexicast_cc_get_output(cc, &output);
    ok(output.next_timeout > feedback.now);
    quicly_flexicast_cc_free_multicast(cc);

    test_flexicast_cc_t custom = {0};
    config = (quicly_flexicast_cc_config_t){.maximum_datagram_size = 1200, .startup_rate_bytes_per_second = 100000};
    ok(quicly_flexicast_cc_init(&custom.super, &test_cc_type, &config) == 0);
    feedback = (quicly_flexicast_feedback_t){.member_id = 1, .acked_packets = 1, .now = 200};
    quicly_flexicast_cc_on_feedback(&custom.super, &feedback);
    quicly_flexicast_cc_on_timeout(&custom.super, 201);
    quicly_flexicast_cc_get_output(&custom.super, &output);
    ok(output.reason == QUICLY_FLEXICAST_CC_REASON_NONE);
    config.minimum_rate_bytes_per_second = 2000;
    config.maximum_rate_bytes_per_second = 1000;
    ok(quicly_flexicast_cc_init(&custom.super, &test_cc_type, &config) != 0);
    ok(quicly_flexicast_cc_new_multicast(&config, 100) == NULL);
}

static void test_data_epoch_boundaries(void)
{
    uint8_t secret[PTLS_MAX_DIGEST_SIZE] = {0}, packet[128], copy[128];
    uint64_t pn, received_pn;
    size_t size, num_acked, num_lost, num_completed, pending;
    ptls_iovec_t payload;
    quicly_flexicast_member_stats_t stats;
    ptls_iovec_t secret_bytes = ptls_iovec_init(secret, ptls_openssl_aes128gcmsha256.hash->digest_size);
    quicly_flexicast_flow_t *source = create_flow_at(1000, secret, 100);
    quicly_flexicast_flow_t *receiver = create_flow_at(1000, secret, 101);

    ok(quicly_flexicast_attach(source, 1, 100) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_send_datagram(source, ptls_iovec_init(NULL, 0), packet, sizeof(packet), &size, &pn, 100) ==
       QUICLY_FLEXICAST_OK);
    /* reject packets below the advertised first packet number */
    ok(quicly_flexicast_receive_datagram(receiver, packet, size, &payload, &received_pn, 0, 110) == QUICLY_FLEXICAST_ERROR_REPLAY);
    ok(quicly_flexicast_get_ack_deadline(receiver) == INT64_MAX);
    ok(quicly_flexicast_send_datagram(source, ptls_iovec_init(NULL, 0), packet, sizeof(packet), &size, &pn, 111) ==
       QUICLY_FLEXICAST_OK);
    memcpy(copy, packet, size);
    ok(quicly_flexicast_receive_datagram(receiver, packet, size, &payload, &received_pn, 0, 120) == QUICLY_FLEXICAST_OK);
    ok(received_pn == 101);
    ok(quicly_flexicast_receive_datagram(receiver, copy, size, &payload, &received_pn, 0, 121) == QUICLY_FLEXICAST_ERROR_REPLAY);

    /* reject bogus ECN totals exceeding packets sent in this epoch */
    quicly_ack_frame_t bogus_ecn = {
        .largest_acknowledged = 101, .smallest_acknowledged = 100, .ack_block_lengths = {2}, .ecn_counts = {0, 0, 10}};
    ok(quicly_flexicast_ack_frame(source, 1, &bogus_ecn, 0, &num_acked, &num_lost, &num_completed, 129) ==
       QUICLY_FLEXICAST_ERROR_INVALID);

    quicly_ack_frame_t ack = {
        .largest_acknowledged = 101, .smallest_acknowledged = 100, .ack_block_lengths = {2}, .ecn_counts = {0, 0, 2}};
    ok(quicly_flexicast_ack_frame(source, 1, &ack, 0, &num_acked, &num_lost, &num_completed, 130) == QUICLY_FLEXICAST_OK);
    ok(num_acked == 2 && num_completed == 2);
    ok(quicly_flexicast_flow_rekey(source, secret_bytes, 101, 140) == QUICLY_FLEXICAST_ERROR_INVALID);
    ok(quicly_flexicast_get_next_packet_number(source) == 102 && quicly_flexicast_num_members(source) == 1);
    ok(quicly_flexicast_flow_rekey(receiver, secret_bytes, 101, 140) == QUICLY_FLEXICAST_ERROR_INVALID);
    ok(quicly_flexicast_flow_rekey(receiver, secret_bytes, 102, 140) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_get_ack_deadline(receiver) == INT64_MAX);

    ok(quicly_flexicast_flow_rekey(source, secret_bytes, 102, 140) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_attach(source, 1, 140) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_get_member_stats(source, 1, &stats) == QUICLY_FLEXICAST_OK);
    ok(stats.delivered_packets == 2 && stats.ecn_ce_count == 2 && stats.last_feedback_at == 0);
    ok(quicly_flexicast_send_datagram(source, ptls_iovec_init(NULL, 0), packet, sizeof(packet), &size, &pn, 150) ==
       QUICLY_FLEXICAST_OK);
    ok(pn == 102);
    ok(quicly_flexicast_receive_datagram(receiver, packet, size, &payload, &received_pn, 0, 155) == QUICLY_FLEXICAST_OK);
    /* ignore stale feedback from the previous epoch */
    ok(quicly_flexicast_ack_frame(source, 1, &ack, 0, &num_acked, &num_lost, &num_completed, 160) == QUICLY_FLEXICAST_OK);
    ok(num_acked == 0 && num_lost == 0 && num_completed == 0);
    ok(quicly_flexicast_get_pending_members(source, 102, &pending) == QUICLY_FLEXICAST_OK && pending == 1);
    ok(quicly_flexicast_get_member_stats(source, 1, &stats) == QUICLY_FLEXICAST_OK);
    ok(stats.ecn_ce_count == 2 && stats.last_feedback_at == 0);
    /* ECN totals accumulate across FC_KEY rotations and remain bounded by packets sent since join */
    ack = (quicly_ack_frame_t){
        .largest_acknowledged = 102, .smallest_acknowledged = 102, .ack_block_lengths = {1}, .ecn_counts = {0, 0, 4}};
    ok(quicly_flexicast_ack_frame(source, 1, &ack, 0, &num_acked, &num_lost, &num_completed, 169) ==
       QUICLY_FLEXICAST_ERROR_INVALID);
    ack.ecn_counts[2] = 3;
    ok(quicly_flexicast_ack_frame(source, 1, &ack, 0, &num_acked, &num_lost, &num_completed, 170) == QUICLY_FLEXICAST_OK);
    ok(num_acked == 1 && num_completed == 1);
    ok(quicly_flexicast_get_member_stats(source, 1, &stats) == QUICLY_FLEXICAST_OK);
    ok(stats.delivered_packets == 3 && stats.ecn_ce_count == 3 && stats.last_feedback_at == 170);
    /* detaching (LEAVE) and rejoining resets the member's ECN baseline and plausibility bound */
    ok(quicly_flexicast_detach(source, 1, 175) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_attach(source, 1, 176) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_send_datagram(source, ptls_iovec_init(NULL, 0), packet, sizeof(packet), &size, &pn, 180) ==
       QUICLY_FLEXICAST_OK);
    ack = (quicly_ack_frame_t){
        .largest_acknowledged = pn, .smallest_acknowledged = pn, .ack_block_lengths = {1}, .ecn_counts = {0, 0, 2}};
    ok(quicly_flexicast_ack_frame(source, 1, &ack, 0, &num_acked, &num_lost, &num_completed, 185) ==
       QUICLY_FLEXICAST_ERROR_INVALID);
    ack.ecn_counts[2] = 1;
    ok(quicly_flexicast_ack_frame(source, 1, &ack, 0, &num_acked, &num_lost, &num_completed, 186) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_get_member_stats(source, 1, &stats) == QUICLY_FLEXICAST_OK && stats.ecn_ce_count == 1);

    quicly_flexicast_flow_free(receiver);
    quicly_flexicast_flow_free(source);
}

static void test_ack_rtt_largest_only(void)
{
    uint8_t secret[PTLS_MAX_DIGEST_SIZE] = {0}, packet[128];
    size_t size, num_acked, num_lost, num_completed;
    uint64_t pn;
    quicly_flexicast_member_stats_t stats;
    quicly_flexicast_flow_t *flow = create_flow(1000, secret);
    ok(quicly_flexicast_attach(flow, 1, 100) == QUICLY_FLEXICAST_OK);
    for (int64_t i = 0; i != 2; ++i)
        ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init(NULL, 0), packet, sizeof(packet), &size, &pn, 100 + i * 10) ==
           QUICLY_FLEXICAST_OK);
    quicly_ack_frame_t ack = {.largest_acknowledged = 1, .smallest_acknowledged = 1, .ack_block_lengths = {1}};
    ok(quicly_flexicast_ack_frame(flow, 1, &ack, 0, &num_acked, &num_lost, &num_completed, 150) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_get_member_stats(flow, 1, &stats) == QUICLY_FLEXICAST_OK);
    ok(stats.latest_rtt_msec == 40 && stats.smoothed_rtt_msec == 40);
    ack.smallest_acknowledged = 0;
    ack.ack_block_lengths[0] = 2;
    ok(quicly_flexicast_ack_frame(flow, 1, &ack, 0, &num_acked, &num_lost, &num_completed, 200) == QUICLY_FLEXICAST_OK);
    ok(num_acked == 1);
    ok(quicly_flexicast_get_member_stats(flow, 1, &stats) == QUICLY_FLEXICAST_OK);
    ok(stats.latest_rtt_msec == 40 && stats.smoothed_rtt_msec == 40);
    ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init(NULL, 0), packet, sizeof(packet), &size, &pn, 210) ==
       QUICLY_FLEXICAST_OK);
    ack = (quicly_ack_frame_t){.largest_acknowledged = 2, .smallest_acknowledged = 2, .ack_block_lengths = {1}, .ack_delay = 25};
    ok(quicly_flexicast_ack_frame(flow, 1, &ack, 0, &num_acked, &num_lost, &num_completed, 275) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_get_member_stats(flow, 1, &stats) == QUICLY_FLEXICAST_OK);
    ok(stats.latest_rtt_msec == 40 && stats.smoothed_rtt_msec == 40);
    /* subtract full ACK delay from established RTT */
    ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init(NULL, 0), packet, sizeof(packet), &size, &pn, 300) == 0);
    ack = (quicly_ack_frame_t){.largest_acknowledged = 3, .smallest_acknowledged = 3, .ack_block_lengths = {1}, .ack_delay = 500};
    ok(quicly_flexicast_ack_frame(flow, 1, &ack, 0, &num_acked, &num_lost, &num_completed, 840) == 0);
    ok(quicly_flexicast_get_member_stats(flow, 1, &stats) == 0);
    ok(stats.latest_rtt_msec == 40 && stats.smoothed_rtt_msec == 40);
    quicly_flexicast_flow_free(flow);
}

static void test_single_ack_loss_retirement(void)
{
    uint8_t secret[32] = {1}, packet[128];
    test_flexicast_cc_t cc;
    quicly_flexicast_flow_t *flow = create_cc_flow(1000, secret, &cc);
    size_t size, pending;
    uint64_t pn;
    int complete;
    quicly_flexicast_member_stats_t stats;
    ok(quicly_flexicast_attach(flow, 1, 100) == 0);
    ok(quicly_flexicast_attach(flow, 2, 100) == 0);
    for (int64_t i = 0; i != 5; ++i)
        ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init(NULL, 0), packet, sizeof(packet), &size, &pn, 100 + i) == 0);
    ok(quicly_flexicast_ack_packet(flow, 2, 0, &complete, 110) == 0 && !complete);
    /* retiring packet 0 completes it without marking packet 4 complete */
    ok(quicly_flexicast_ack_packet(flow, 1, 4, &complete, 120) == 0 && !complete);
    ok(test_last_feedback.acked_packets == 1 && test_last_feedback.lost_packets == 2);
    ok(quicly_flexicast_get_member_stats(flow, 1, &stats) == 0);
    ok(stats.lost_packets == 2 && stats.lost_bytes == size * 2 && stats.largest_acknowledged == 4);
    ok(quicly_flexicast_get_pending_members(flow, 0, &pending) == QUICLY_FLEXICAST_ERROR_NOT_FOUND);
    ok(quicly_flexicast_get_pending_members(flow, 1, &pending) == 0 && pending == 1);
    ok(quicly_flexicast_get_pending_members(flow, 2, &pending) == 0 && pending == 2);
    ok(quicly_flexicast_get_pending_members(flow, 4, &pending) == 0 && pending == 1);
    ok(quicly_flexicast_ack_packet(flow, 1, 3, &complete, 130) == 0 && !complete);
    ok(test_last_feedback.lost_packets == 0);
    ok(quicly_flexicast_ack_packet(flow, 2, 4, &complete, 0) == 0 && complete);
    ok(test_last_feedback.lost_packets == 1);
    ok(quicly_flexicast_get_pending_members(flow, 1, &pending) == QUICLY_FLEXICAST_ERROR_NOT_FOUND);
    quicly_flexicast_flow_free(flow);
}

static void test_ack_range_history(void)
{
    uint8_t secret[PTLS_MAX_DIGEST_SIZE] = {0}, packet[128], encoded[QUICLY_FLEXICAST_MAX_ACK_ENCODED_SIZE];
    size_t packet_size, encoded_size;
    uint64_t pn, received_pn;
    ptls_iovec_t payload;
    quicly_ack_frame_t ack;
    quicly_flexicast_flow_t *source = create_flow(1000, secret);
    quicly_flexicast_flow_t *receiver = create_flow(1000, secret);

    ok(quicly_flexicast_attach(source, 1, 0) == QUICLY_FLEXICAST_OK);
    for (size_t i = 0; i <= QUICLY_MAX_ACK_BLOCKS * 2; ++i) {
        ok(quicly_flexicast_send_datagram(source, ptls_iovec_init(NULL, 0), packet, sizeof(packet), &packet_size, &pn, 0) ==
           QUICLY_FLEXICAST_OK);
        if (i % 2 == 0) {
            ok(quicly_flexicast_receive_datagram(receiver, packet, packet_size, &payload, &received_pn, 0, (int64_t)i) ==
               QUICLY_FLEXICAST_OK);
            if (i == 0) {
                /* zero clock value is a valid receive timestamp */
                ok(quicly_flexicast_encode_pending_ack(receiver, 1000, encoded, sizeof(encoded), 5, &encoded_size) ==
                   QUICLY_FLEXICAST_OK);
                const uint8_t *src = encoded + 1, *end = encoded + encoded_size;
                ok(quicly_decodev(&src, end) == 1000);
                ok(quicly_decode_ack_frame(&src, end, &ack, 0) == 0);
                ok(ack.ack_delay == (5000 >> QUICLY_LOCAL_ACK_DELAY_EXPONENT));
            }
        }
    }
    ok(quicly_flexicast_ack_is_due(receiver, 140));
    ok(quicly_flexicast_get_ack_deadline(receiver) == 0);
    ok(quicly_flexicast_encode_pending_ack(receiver, 1000, encoded, sizeof(encoded), 140, &encoded_size) == QUICLY_FLEXICAST_OK);
    const uint8_t *src = encoded + 1, *end = encoded + encoded_size;
    ok(quicly_decodev(&src, end) == 1000);
    ok(quicly_decode_ack_frame(&src, end, &ack, 0) == 0);
    ok(ack.num_gaps == QUICLY_MAX_ACK_BLOCKS - 1 && ack.smallest_acknowledged == 2 && ack.largest_acknowledged == 128);
    ok(ack.ack_delay == (12000 >> QUICLY_LOCAL_ACK_DELAY_EXPONENT));
    quicly_flexicast_ack_sent(receiver);
    ok(!quicly_flexicast_ack_is_due(receiver, 140));
    ok(quicly_flexicast_encode_pending_ack(receiver, 1000, encoded, sizeof(encoded), 140, &encoded_size) == QUICLY_FLEXICAST_OK);
    src = encoded + 1;
    end = encoded + encoded_size;
    ok(quicly_decodev(&src, end) == 1000);
    ok(quicly_decode_ack_frame(&src, end, &ack, 0) == 0);
    ok(ack.num_gaps == QUICLY_MAX_ACK_BLOCKS - 1 && ack.smallest_acknowledged == 2 && ack.largest_acknowledged == 128);
    ok(ack.ack_delay == (12000 >> QUICLY_LOCAL_ACK_DELAY_EXPONENT));
    quicly_flexicast_ack_sent(receiver);
    ok(!quicly_flexicast_ack_is_due(receiver, 140) && quicly_flexicast_get_ack_deadline(receiver) == INT64_MAX);

    /* retained history does not force an immediate ACK for each new packet */
    ok(quicly_flexicast_send_datagram(source, ptls_iovec_init(NULL, 0), packet, sizeof(packet), &packet_size, &pn, 0) == 0);
    ok(quicly_flexicast_receive_datagram(receiver, packet, packet_size, &payload, &received_pn, 0, 150) == 0);
    ok(!quicly_flexicast_ack_is_due(receiver, 150) && quicly_flexicast_get_ack_deadline(receiver) == 175);

    quicly_flexicast_flow_free(receiver);
    quicly_flexicast_flow_free(source);
}

static void test_packet_number_limit(void)
{
    uint8_t secret[PTLS_MAX_DIGEST_SIZE] = {0}, packet[128];
    quicly_flexicast_flow_t *flow = create_flow_at(1000, secret, PTLS_QUICINT_MAX);
    uint64_t pn;
    size_t size;
    ok(quicly_flexicast_attach(flow, 1, 0) == 0);
    ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init(NULL, 0), packet, sizeof(packet), &size, &pn, 0) == 0);
    ok(pn == PTLS_QUICINT_MAX && size == quicly_flexicast_datagram_size(flow, 0));
    ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init(NULL, 0), packet, sizeof(packet), &size, &pn, 0) ==
       QUICLY_FLEXICAST_ERROR_INVALID);
    quicly_flexicast_flow_free(flow);
}

static void regression_send(quicly_flexicast_flow_t *flow, uint8_t *packet, size_t capacity, size_t *size, uint64_t *pn,
                            int64_t now)
{
    uint8_t payload[1000] = {0};
    ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init(payload, sizeof(payload)), packet, capacity, size, pn, now) == 0);
}

static void regression_ack(quicly_flexicast_flow_t *flow, uint64_t member, uint64_t first, uint64_t last, uint64_t delay,
                           int64_t now)
{
    quicly_ack_frame_t ack = {
        .largest_acknowledged = last, .smallest_acknowledged = first, .ack_block_lengths = {last - first + 1}, .ack_delay = delay};
    size_t acked, lost, complete;
    ok(quicly_flexicast_ack_frame(flow, member, &ack, 0, &acked, &lost, &complete, now) == 0);
}

static void test_feedback_clock_and_submission(void)
{
    uint8_t secret[32] = {1}, packet[1300];
    size_t size;
    uint64_t pn;
    uint64_t rates[3];
    for (size_t mode = 0; mode != 3; ++mode) {
        test_flexicast_cc_t cc;
        quicly_flexicast_flow_t *flow = create_cc_flow(1000, secret, &cc);
        ok(quicly_flexicast_attach(flow, 1, 100) == 0);
        regression_send(flow, packet, sizeof(packet), &size, &pn, 100);
        regression_ack(flow, 1, 0, 0, 0, 200);
        for (size_t i = 0; i != 9; ++i)
            regression_send(flow, packet, sizeof(packet), &size, &pn, 201);
        if (mode == 2) {
            regression_ack(flow, 1, 0, 0, 0, 209); /* duplicate cannot move the sampler clock */
            quicly_flexicast_member_stats_t stats;
            ok(quicly_flexicast_get_member_stats(flow, 1, &stats) == 0 && stats.last_feedback_at == 200);
        }
        if (mode == 1) {
            for (uint64_t n = 1; n <= 8; ++n) {
                regression_ack(flow, 1, n, n, 0, 210);
                quicly_flexicast_member_stats_t stats;
                ok(quicly_flexicast_get_member_stats(flow, 1, &stats) == 0 && stats.delivery_rate_bytes_per_second == 0);
                ok(test_last_feedback.delivery_rate_sample_epoch == 0);
            }
        } else {
            regression_ack(flow, 1, 1, 8, 0, 210);
        }
        regression_ack(flow, 1, 9, 9, 0, 220); /* close the complete 210 ms bucket */
        quicly_flexicast_member_stats_t stats;
        ok(quicly_flexicast_get_member_stats(flow, 1, &stats) == 0);
        rates[mode] = stats.delivery_rate_bytes_per_second;
        ok(rates[mode] == size * 8 * 1000 / 101);
        ok(test_last_feedback.delivery_rate_sample_epoch == 1 && test_last_feedback.delivery_rate_bytes_per_second == rates[mode]);
        if (mode == 0) {
            /* CE feedback without new delivery retains the published sample epoch */
            quicly_ack_frame_t ack = {
                .largest_acknowledged = 9, .smallest_acknowledged = 9, .ack_block_lengths = {1}, .ecn_counts = {0, 0, 1}};
            size_t acked, lost, complete;
            ok(quicly_flexicast_ack_frame(flow, 1, &ack, 0, &acked, &lost, &complete, 221) == 0);
            ok(acked == 0 && test_last_feedback.ecn_ce_count == 1);
            ok(test_last_feedback.delivery_rate_sample_epoch == 1 &&
               test_last_feedback.delivery_rate_bytes_per_second == rates[mode]);

            /* keep learned stats across rekey without exposing a new CC sample epoch */
            uint8_t next_secret[32] = {2};
            ok(quicly_flexicast_flow_rekey(flow, ptls_iovec_init(next_secret, sizeof(next_secret)), 100, 250) == 0);
            ok(quicly_flexicast_attach(flow, 1, 250) == 0);
            for (int64_t i = 0; i != 3; ++i) {
                regression_send(flow, packet, sizeof(packet), &size, &pn, 300 + i * 10);
                regression_ack(flow, 1, pn, pn, 0, 301 + i * 10);
                ok(test_last_feedback.delivery_rate_sample_epoch == (i == 2 ? 1 : 0));
                ok((test_last_feedback.delivery_rate_bytes_per_second != 0) == (i == 2));
                ok(quicly_flexicast_get_member_stats(flow, 1, &stats) == 0 && stats.delivery_rate_bytes_per_second != 0);
            }
        }
        quicly_flexicast_flow_free(flow);
    }
    ok(rates[0] == rates[1] && rates[1] == rates[2]);

    quicly_flexicast_flow_t *flow = create_flow(1000, secret);
    ok(quicly_flexicast_attach(flow, 1, 100) == 0);
    ok(quicly_flexicast_attach(flow, 2, 100) == 0);
    regression_send(flow, packet, sizeof(packet), &size, &pn, 100);
    ok(quicly_flexicast_mark_submitted(flow, 1, pn, 110, NULL) == 0);
    ok(quicly_flexicast_mark_submitted(flow, 2, pn, 400, NULL) == 0);
    regression_ack(flow, 1, pn, pn, 0, 120);
    regression_ack(flow, 2, pn, pn, 0, 410);
    quicly_flexicast_member_stats_t stats;
    ok(quicly_flexicast_get_member_stats(flow, 1, &stats) == 0 && stats.minimum_rtt_msec == 10 && stats.latest_rtt_msec == 10);
    ok(quicly_flexicast_get_member_stats(flow, 2, &stats) == 0 && stats.minimum_rtt_msec == 10 && stats.latest_rtt_msec == 10);
    regression_send(flow, packet, sizeof(packet), &size, &pn, 500);
    ok(quicly_flexicast_mark_submitted(flow, 0, pn, 600, NULL) == 0);
    regression_ack(flow, 1, pn, pn, 25, 635);
    ok(quicly_flexicast_get_member_stats(flow, 1, &stats) == 0 && stats.latest_rtt_msec == 10);
    regression_ack(flow, 2, pn, pn, 25, 636);
    ok(quicly_flexicast_get_member_stats(flow, 2, &stats) == 0 && stats.latest_rtt_msec == 11);
    regression_send(flow, packet, sizeof(packet), &size, &pn, 700);
    ok(quicly_flexicast_mark_submitted(flow, 0, pn, 0, NULL) == 0);
    regression_ack(flow, 1, pn, pn, 0, 10000);
    ok(quicly_flexicast_get_member_stats(flow, 1, &stats) == 0 && stats.latest_rtt_msec == 10);
    quicly_flexicast_flow_free(flow);
}

static void test_submission_timestamp_bound(unsigned members)
{
    uint8_t secret[32] = {1}, packet[1300];
    size_t size;
    uint64_t pn;
    test_flexicast_cc_t cc;
    quicly_flexicast_flow_t *flow = create_cc_flow(1000, secret, &cc);
    for (uint64_t member = 1; member <= members; ++member)
        ok(quicly_flexicast_attach(flow, member, 100) == 0);
    /* Three clocks fit inline. Five distinct clocks fill the 4096 sparse entries
     * exactly over one send window. A sixth forces the omitted-clock fallback. */
    for (size_t i = 0; i != QUICLY_FLEXICAST_SENT_WINDOW; ++i) {
        regression_send(flow, packet, sizeof(packet), &size, &pn, 100);
        for (uint64_t member = 1; member <= members; ++member) {
            quicly_flexicast_send_context_t context = {
                .pacing_rate_bytes_per_second = 100000,
                .physical_fanout = members,
                .flags = QUICLY_FLEXICAST_SAMPLE_VALID | (member == 2 || member == 4 ? QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED : 0) |
                         (member == 3 || member == 5 ? QUICLY_FLEXICAST_SAMPLE_APP_LIMITED : 0)};
            ok(quicly_flexicast_mark_submitted(flow, member, pn, 110 + (int64_t)member, &context) == 0);
        }
    }
    for (uint64_t member = 1; member <= members; ++member) {
        for (uint64_t ack_pn = pn - 2; ack_pn <= pn; ++ack_pn)
            regression_ack(flow, member, ack_pn, ack_pn, 0, 1000 + (int64_t)(ack_pn - (pn - 2)));
        int recorded = members == 5 || member <= 3;
        quicly_flexicast_member_stats_t stats;
        ok(quicly_flexicast_get_member_stats(flow, member, &stats) == 0 && stats.latest_rtt_msec == (recorded ? 892 - member : 0));
        uint32_t expected = member == 2 || member == 4   ? QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED
                            : member == 3 || member == 5 ? QUICLY_FLEXICAST_SAMPLE_APP_LIMITED
                                                         : 0;
        ok((test_last_feedback.delivery_sample_flags &
            (QUICLY_FLEXICAST_SAMPLE_APP_LIMITED | QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED)) == expected);
        ok(!!(test_last_feedback.delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_VALID) == recorded);
    }
    /* loss processing releases sparse entries so reused slots record timestamps again */
    regression_send(flow, packet, sizeof(packet), &size, &pn, 2000);
    ok(quicly_flexicast_mark_submitted(flow, 1, pn, 2300, NULL) == 0);
    regression_ack(flow, 1, pn, pn, 0, 2310);
    quicly_flexicast_member_stats_t stats;
    ok(quicly_flexicast_get_member_stats(flow, 1, &stats) == 0 && stats.latest_rtt_msec == 10);
    quicly_flexicast_flow_free(flow);
}

static void decode_feedback(quicly_flexicast_flow_t *flow, int64_t now, quicly_ack_frame_t *ack, uint64_t *type)
{
    uint8_t encoded[QUICLY_FLEXICAST_MAX_ACK_ENCODED_SIZE];
    size_t size;
    ok(quicly_flexicast_encode_pending_ack(flow, 1000, encoded, sizeof(encoded), now, &size) == 0);
    const uint8_t *src = encoded, *end = encoded + size;
    *type = quicly_decodev(&src, end);
    ok(*type == QUICLY_FRAME_TYPE_PATH_ACK || *type == QUICLY_FRAME_TYPE_PATH_ACK_ECN);
    ok(quicly_decodev(&src, end) == 1000);
    ok(quicly_decode_ack_frame(&src, end, ack, *type == QUICLY_FRAME_TYPE_PATH_ACK_ECN) == 0);
    ok(src + 1 == end && *src == QUICLY_FRAME_TYPE_PING);
}

static void test_late_join_ecn(void)
{
    uint8_t secret[32] = {1}, packet[1300];
    size_t size, acked, lost, complete;
    uint64_t pn, received_pn, type;
    ptls_iovec_t payload;
    quicly_ack_frame_t ack;
    quicly_flexicast_member_stats_t stats;
    quicly_flexicast_flow_t *tx = create_flow(1000, secret), *rx = create_flow(1000, secret);
    ok(quicly_flexicast_attach(tx, 1, 100) == 0);
    /* Two datagrams predate this listener's key; two marked datagrams arrive before LISTEN. */
    for (size_t i = 0; i != 4; ++i) {
        regression_send(tx, packet, sizeof(packet), &size, &pn, 110 + (int64_t)i);
        if (i >= 2)
            ok(quicly_flexicast_receive_datagram(rx, packet, size, &payload, &received_pn, 3, 120 + (int64_t)i) == 0);
    }
    ok(quicly_flexicast_attach_at(tx, 2, 2, 130) == 0);
    ok(quicly_flexicast_attach_at(tx, 3, 3, 130) == 0);
    ok(quicly_flexicast_attach(tx, 4, 130) == 0);
    ok(quicly_flexicast_attach_at(tx, 5, 5, 130) == QUICLY_FLEXICAST_ERROR_INVALID);
    regression_send(tx, packet, sizeof(packet), &size, &pn, 140);
    ok(quicly_flexicast_receive_datagram(rx, packet, size, &payload, &received_pn, 3, 150) == 0);
    decode_feedback(rx, 160, &ack, &type);
    ok(ack.ecn_counts[2] == 3);
    ok(quicly_flexicast_ack_frame(tx, 2, &ack, 0, &acked, &lost, &complete, 170) == 0);
    ok(acked == 1);
    ok(quicly_flexicast_get_member_stats(tx, 2, &stats) == 0 && stats.delivered_packets == 1 && stats.ecn_ce_count == 3);
    ok(quicly_flexicast_ack_frame(tx, 3, &ack, 0, &acked, &lost, &complete, 170) == QUICLY_FLEXICAST_ERROR_INVALID);
    ok(quicly_flexicast_ack_frame(tx, 4, &ack, 0, &acked, &lost, &complete, 170) == QUICLY_FLEXICAST_ERROR_INVALID);
    /* The allowance excludes packets before FC_KEY even when ACK ranges include only new data. */
    ack.ecn_counts[2] = 4;
    ok(quicly_flexicast_ack_frame(tx, 2, &ack, 0, &acked, &lost, &complete, 171) == QUICLY_FLEXICAST_ERROR_INVALID);
    secret[0] = 2;
    ok(quicly_flexicast_flow_rekey(tx, ptls_iovec_init(secret, sizeof(secret)), 20, 180) == 0);
    ok(quicly_flexicast_flow_rekey(rx, ptls_iovec_init(secret, sizeof(secret)), 20, 180) == 0);
    ok(quicly_flexicast_attach_at(tx, 2, 20, 180) == 0);
    regression_send(tx, packet, sizeof(packet), &size, &pn, 190);
    ok(quicly_flexicast_receive_datagram(rx, packet, size, &payload, &received_pn, 3, 200) == 0);
    decode_feedback(rx, 210, &ack, &type);
    ok(ack.ecn_counts[2] == 4);
    ok(quicly_flexicast_ack_frame(tx, 2, &ack, 0, &acked, &lost, &complete, 220) == 0 && acked == 1);
    ok(quicly_flexicast_get_member_stats(tx, 2, &stats) == 0 && stats.ecn_ce_count == 4);
    ack.ecn_counts[2] = 5;
    ok(quicly_flexicast_ack_frame(tx, 2, &ack, 0, &acked, &lost, &complete, 221) == QUICLY_FLEXICAST_ERROR_INVALID);
    ok(quicly_flexicast_attach_at(tx, 5, 19, 222) == QUICLY_FLEXICAST_ERROR_INVALID);
    /* attach_with_ecn_history uses total_packets_sent baseline and survives PN gaps on rekey */
    uint64_t snap_sent = quicly_flexicast_get_total_packets_sent(tx);
    ok(snap_sent == 6);
    ok(quicly_flexicast_attach_with_ecn_history(tx, 6, snap_sent + 1, 223) == QUICLY_FLEXICAST_ERROR_INVALID);
    ok(quicly_flexicast_attach_with_ecn_history(tx, 6, snap_sent - 4, 223) == 0);
    secret[0] = 3;
    ok(quicly_flexicast_flow_rekey(tx, ptls_iovec_init(secret, sizeof(secret)), 500, 230) == 0);
    ok(quicly_flexicast_flow_rekey(rx, ptls_iovec_init(secret, sizeof(secret)), 500, 230) == 0);
    ok(quicly_flexicast_attach_with_ecn_history(tx, 7, 2, 230) == 0);
    regression_send(tx, packet, sizeof(packet), &size, &pn, 240);
    ok(pn == 500);
    ok(quicly_flexicast_receive_datagram(rx, packet, size, &payload, &received_pn, 3, 250) == 0);
    decode_feedback(rx, 260, &ack, &type);
    ok(ack.ecn_counts[2] == 5);
    ok(quicly_flexicast_ack_frame(tx, 7, &ack, 0, &acked, &lost, &complete, 270) == 0 && acked == 1);
    quicly_flexicast_flow_free(tx);
    quicly_flexicast_flow_free(rx);
}

static void test_feedback_backpressure_and_ecn(void)
{
    uint8_t secret[32] = {1}, packet[1300], duplicate[1300];
    size_t size;
    uint64_t pn, received_pn, type;
    ptls_iovec_t payload;
    quicly_ack_frame_t ack;
    quicly_flexicast_flow_t *tx = create_flow(1000, secret), *rx = create_flow(1000, secret);
    ok(quicly_flexicast_attach(tx, 1, 100) == 0);
    /* leave ACKs pending as if the reliable control queue were full */
    for (size_t i = 0; i != 201; ++i) {
        regression_send(tx, packet, sizeof(packet), &size, &pn, 100 + (int64_t)i);
        if (i % 2 == 0)
            ok(quicly_flexicast_receive_datagram(rx, packet, size, &payload, &received_pn, 0, 110 + (int64_t)i) == 0);
    }
    decode_feedback(rx, 400, &ack, &type);
    ok(ack.num_gaps + 1 == QUICLY_MAX_ACK_BLOCKS);
    quicly_flexicast_ack_sent(rx);
    decode_feedback(rx, 400, &ack, &type);
    ok(ack.largest_acknowledged == 200 && ack.smallest_acknowledged == 74 && ack.num_gaps == QUICLY_MAX_ACK_BLOCKS - 1);
    ok(ack.ack_delay == (90000 >> QUICLY_LOCAL_ACK_DELAY_EXPONENT));
    quicly_flexicast_ack_sent(rx);
    ok(quicly_flexicast_get_ack_deadline(rx) == INT64_MAX);
    regression_send(tx, packet, sizeof(packet), &size, &pn, 500);
    ok(quicly_flexicast_receive_datagram(rx, packet, size, &payload, &received_pn, 0, 510) == 0);
    decode_feedback(rx, 520, &ack, &type);
    ok(ack.largest_acknowledged == 201 && ack.num_gaps == QUICLY_MAX_ACK_BLOCKS - 1 && ack.ack_block_lengths[0] == 2);
    ok(ack.ack_delay == (10000 >> QUICLY_LOCAL_ACK_DELAY_EXPONENT));
    quicly_flexicast_flow_free(tx);
    quicly_flexicast_flow_free(rx);

    tx = create_flow(1000, secret);
    rx = create_flow(1000, secret);
    ok(quicly_flexicast_attach(tx, 1, 100) == 0);
    const uint8_t marks[] = {2, 1, 3, 3};
    for (size_t i = 0; i != sizeof(marks); ++i) {
        regression_send(tx, packet, sizeof(packet), &size, &pn, 100 + (int64_t)i);
        memcpy(duplicate, packet, size);
        ok(quicly_flexicast_receive_datagram(rx, packet, size, &payload, &received_pn, marks[i], 110 + (int64_t)i) == 0);
    }
    ok(quicly_flexicast_receive_datagram(rx, duplicate, size, &payload, &received_pn, 3, 120) == QUICLY_FLEXICAST_ERROR_REPLAY);
    decode_feedback(rx, 130, &ack, &type);
    ok(type == QUICLY_FRAME_TYPE_PATH_ACK_ECN && ack.ecn_counts[0] == 1 && ack.ecn_counts[1] == 1 && ack.ecn_counts[2] == 2);
    size_t acked, lost, complete;
    ok(quicly_flexicast_ack_frame(tx, 1, &ack, 0, &acked, &lost, &complete, 140) == 0);
    quicly_flexicast_member_stats_t stats;
    ok(quicly_flexicast_get_member_stats(tx, 1, &stats) == 0);
    uint64_t epoch = stats.feedback_epoch;
    ok(stats.ecn_ce_count == 2);
    ok(quicly_flexicast_ack_frame(tx, 1, &ack, 0, &acked, &lost, &complete, 141) == 0);
    ok(quicly_flexicast_get_member_stats(tx, 1, &stats) == 0 && stats.feedback_epoch == epoch && stats.ecn_ce_count == 2);
    quicly_flexicast_ack_sent(rx);
    regression_send(tx, packet, sizeof(packet), &size, &pn, 150);
    ok(quicly_flexicast_receive_datagram(rx, packet, size, &payload, &received_pn, 2, 160) == 0);
    quicly_ack_frame_t old_ack;
    decode_feedback(rx, 170, &old_ack, &type);
    ok(old_ack.ecn_counts[0] == 2 && old_ack.ecn_counts[1] == 1 && old_ack.ecn_counts[2] == 2);
    secret[0] = 2;
    ok(quicly_flexicast_flow_rekey(tx, ptls_iovec_init(secret, sizeof(secret)), 10, 180) == 0);
    ok(quicly_flexicast_flow_rekey(rx, ptls_iovec_init(secret, sizeof(secret)), 10, 180) == 0);
    ok(quicly_flexicast_attach(tx, 1, 180) == 0);
    ok(quicly_flexicast_ack_frame(tx, 1, &old_ack, 0, &acked, &lost, &complete, 181) == 0);
    ok(quicly_flexicast_get_member_stats(tx, 1, &stats) == 0 && stats.ecn_ce_count == 2 && acked == 0);
    regression_send(tx, packet, sizeof(packet), &size, &pn, 190);
    ok(quicly_flexicast_receive_datagram(rx, packet, size, &payload, &received_pn, 3, 200) == 0);
    decode_feedback(rx, 210, &ack, &type);
    ok(ack.ecn_counts[0] == 2 && ack.ecn_counts[1] == 1 && ack.ecn_counts[2] == 3);
    ok(quicly_flexicast_ack_frame(tx, 1, &ack, 0, &acked, &lost, &complete, 220) == 0);
    ok(quicly_flexicast_get_member_stats(tx, 1, &stats) == 0 && stats.ecn_ce_count == 3 && stats.feedback_epoch == epoch + 1);
    quicly_flexicast_flow_free(tx);
    quicly_flexicast_flow_free(rx);
}

static quicly_flexicast_send_context_t provenance_context(uint64_t rate, uint32_t fanout, uint32_t flags)
{
    return (quicly_flexicast_send_context_t){
        .pacing_rate_bytes_per_second = rate, .physical_fanout = fanout, .flags = QUICLY_FLEXICAST_SAMPLE_VALID | flags};
}

static uint64_t provenance_send(quicly_flexicast_flow_t *flow, int64_t now, const quicly_flexicast_send_context_t *context,
                                size_t *size)
{
    uint8_t packet[1300];
    uint64_t pn;
    regression_send(flow, packet, sizeof(packet), size, &pn, now - 1);
    ok(quicly_flexicast_mark_submitted(flow, 0, pn, now, context) == 0);
    return pn;
}

static void test_shared_submission_order(void)
{
    uint8_t secret[32] = {0x40}, packet[1300];
    for (unsigned mode = 0; mode != 8; ++mode) {
        int exception_first = mode & 1, different_clock = mode & 2, ordinary_limited = mode & 4;
        test_flexicast_cc_t cc;
        quicly_flexicast_flow_t *flow = create_cc_flow_with_max_members(2100 + mode, secret, &cc, 64);
        int operations_ok = 1;
        for (uint64_t member = 1; member <= 64; ++member)
            operations_ok &= quicly_flexicast_attach(flow, member, 100) == 0;
        quicly_flexicast_send_context_t ordinary =
            provenance_context(100000, 64, ordinary_limited ? QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED : 0);
        quicly_flexicast_send_context_t exception =
            provenance_context(100000, 64, ordinary_limited ? 0 : QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED);
        size_t size;
        uint64_t pn;
        for (unsigned i = 0; i != 70; ++i) {
            int64_t at = 110 + 3 * i, replica_at = at + (different_clock ? 5 : 0);
            operations_ok &=
                quicly_flexicast_send_datagram(flow, ptls_iovec_init("abcd", 4), packet, sizeof(packet), &size, &pn, at) == 0;
            operations_ok &= quicly_flexicast_mark_submitted(flow, 0, pn, at, &ordinary) == 0;
            if (exception_first)
                operations_ok &= quicly_flexicast_mark_submitted(flow, 1, pn, at + 1, &exception) == 0;
            for (uint64_t member = 2; member <= 64; ++member)
                operations_ok &= quicly_flexicast_mark_submitted(flow, member, pn, replica_at, &ordinary) == 0;
            if (!exception_first)
                operations_ok &= quicly_flexicast_mark_submitted(flow, 1, pn, at + 1, &exception) == 0;
            /* Corrections change group timing without changing an explicit replica. */
            operations_ok &= quicly_flexicast_mark_submitted(flow, 0, pn, at + 20, &ordinary) == 0;
        }
        ok(operations_ok);
        for (uint64_t ack_pn = 67; ack_pn <= 69; ++ack_pn)
            regression_ack(flow, 2, ack_pn, ack_pn, 0, 419 + 3 * (int64_t)(ack_pn - 67));
        quicly_flexicast_member_stats_t stats;
        ok(quicly_flexicast_get_member_stats(flow, 2, &stats) == 0 && stats.latest_rtt_msec == (different_clock ? 103 : 108));
        ok(test_last_feedback.delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_VALID);
        ok(!!(test_last_feedback.delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED) == !!ordinary_limited);
        quicly_flexicast_flow_free(flow);
    }
}

/* Retirement must make shared contexts reusable, and promotion must budget
 * for incoming copies and reclaim matching sparse records before displacement. */
static void test_replica_context_capacity(void)
{
    static const struct {
        unsigned members, groups, width, packets, retire_per_group;
    } cases[] = {
        {256, 3, 64, 67, 64}, /* All three shared groups retire. */
        {256, 3, 64, 67, 63}, /* A single owner left in each group must not strand the 64 outstanding copies. */
        {9, 3, 2, 1366, 0},   /* The third copy of a fourth context should displace a pair. */
        {10, 3, 2, 2048, 0},  /* Two exceptions per packet fill the sparse table exactly. */
        {12288, 3, 2048, 1, 0},
        /* After twelve singletons, four matching reports used to miss promotion and exhaust the table on packet 316. */
        {15, 12, 1, 316, 0},
        {16, 12, 1, 316, 0},
        {17, 12, 1, 316, 0},
        /* A 17-to-16 lead can wait until another packet needs the last sparse record. */
        {65, 3, 16, 256, 0},
        {66, 3, 16, 256, 0},
    };
    uint8_t secret[32] = {0x79}, packet[256];
    for (size_t scenario = 0; scenario != PTLS_ELEMENTSOF(cases); ++scenario) {
        unsigned count = cases[scenario].members, width = cases[scenario].width;
        unsigned groups = cases[scenario].groups, retire = cases[scenario].retire_per_group;
        for (unsigned ordinary_first = 0; ordinary_first != 2; ++ordinary_first) {
            test_flexicast_cc_t cc;
            quicly_flexicast_flow_t *flow =
                create_cc_flow_with_max_members(2900 + 2 * scenario + ordinary_first, secret, &cc, count);
            int operations_ok = 1;
            for (unsigned m = 1; m <= count; ++m)
                operations_ok &= quicly_flexicast_attach(flow, m, 100) == 0;
            quicly_flexicast_send_context_t ordinary = provenance_context(100000, count, 0);
            uint64_t pn = 0;
            size_t size;
            for (unsigned i = 0; i != cases[scenario].packets; ++i) {
                int64_t at = 110 + (retire ? 3 : 1) * i;
                operations_ok &=
                    quicly_flexicast_send_datagram(flow, ptls_iovec_init("abcd", 4), packet, sizeof(packet), &size, &pn, at) == 0;
                operations_ok &= quicly_flexicast_mark_submitted(flow, 0, pn, at, &ordinary) == 0;
                for (unsigned j = 0; j != count; ++j) {
                    unsigned m = (j + (ordinary_first ? groups * width : 0)) % count + 1;
                    quicly_flexicast_send_context_t context = ordinary;
                    if (m <= groups * width)
                        context.pacing_rate_bytes_per_second -= 1000 * (1 + (m - 1) / width);
                    operations_ok &= quicly_flexicast_mark_submitted(flow, m, pn, at, &context) == 0;
                }
                if (retire) {
                    int complete;
                    for (unsigned group = 0; group < groups; ++group)
                        for (unsigned m = 1; m <= retire; ++m)
                            operations_ok &= quicly_flexicast_ack_packet(flow, group * width + m, pn, &complete, at + 1) == 0;
                }
            }
            ok(operations_ok);
            if (retire) {
                for (uint64_t ack_pn = pn - 2; ack_pn <= pn; ++ack_pn)
                    regression_ack(flow, count, 0, ack_pn, 0, 204 + 3 * ack_pn);
            } else {
                regression_ack(flow, count, 0, pn, 0, 210 + pn);
            }
            quicly_flexicast_member_stats_t stats;
            ok(quicly_flexicast_get_member_stats(flow, count, &stats) == 0 && stats.latest_rtt_msec == (retire ? 94 : 100));
            if (retire)
                ok(test_last_feedback.delivery_sample_flags == QUICLY_FLEXICAST_SAMPLE_VALID);
            quicly_flexicast_flow_free(flow);
        }
    }
}

static void test_interleaved_submission_retirement(void)
{
    enum { width = 128, members = 4 * width };
    uint8_t secret[32] = {0x72};
    test_flexicast_cc_t cc;
    quicly_flexicast_flow_t *flow = create_cc_flow_with_max_members(2390, secret, &cc, members);
    quicly_flexicast_send_context_t contexts[4];
    for (unsigned g = 0; g != 4; ++g)
        contexts[g] = provenance_context(90000 + g * 1000, members, 0);
    int operations_ok = 1;
    for (unsigned m = 1; m <= members; ++m)
        operations_ok &= quicly_flexicast_attach(flow, m, 100) == 0;
    /* Fill the sparse budget with four equal groups per packet, except
     * packet 1 whose fourth group has yet to report. */
    for (unsigned i = 0; i <= MAX_SUBMISSION_TIMESTAMPS / width; ++i) {
        size_t size;
        uint64_t pn = provenance_send(flow, 110, contexts, &size);
        for (unsigned j = 0; j < (i == 1 ? 3 * width : members); ++j)
            operations_ok &= quicly_flexicast_mark_submitted(flow, j + 1, pn, 110, contexts + j / width) == 0;
    }
    ok(flow->num_submissions == MAX_SUBMISSION_TIMESTAMPS);
    /* Alternate which group leads by one owner between ACKs. Count how
     * often a member still pending in that group changes storage class. */
    unsigned changes = 0;
    int witness = find_member(flow, members), complete;
    for (unsigned j = 0; j != width; ++j) {
        unsigned g = 2 + j % 2;
        unsigned before = sent_submission_state(flow, get_sent(flow, 0), witness);
        operations_ok &= quicly_flexicast_ack_packet(flow, g * width + j + 1, 0, &complete, 120) == 0;
        operations_ok &= quicly_flexicast_mark_submitted(flow, 3 * width + j + 1, 1, 120, contexts + 3) == 0;
        operations_ok &= quicly_flexicast_ack_packet(flow, (5 - g) * width + j + 1, 0, &complete, 120) == 0;
        if (j + 1 < width)
            changes += sent_submission_state(flow, get_sent(flow, 0), witness) != before;
    }
    ok(changes < width / 2);
    for (unsigned m = 3 * width + 1; m <= members; ++m) {
        quicly_flexicast_member_stats_t stats;
        operations_ok &= quicly_flexicast_ack_packet(flow, m, 1, &complete, 131) == 0;
        operations_ok &= quicly_flexicast_get_member_stats(flow, m, &stats) == 0 && stats.latest_rtt_msec == 11;
    }
    ok(operations_ok);
    quicly_flexicast_flow_free(flow);
}

/* Correcting the group after the first explicit clock must leave both shared
 * slots available for the two actual replica contexts, even beyond sparse capacity. */
static void test_group_correction_shared_slots(void)
{
    uint8_t secret[32] = {0x71}, packet[1300];
    for (int early = 0; early != 2; ++early) {
        test_flexicast_cc_t cc;
        quicly_flexicast_flow_t *flow = create_cc_flow_with_max_members(2300 + early, secret, &cc, 64);
        for (uint64_t m = 1; m <= 64; ++m)
            ok(quicly_flexicast_attach(flow, m, 100) == 0);
        quicly_flexicast_send_context_t ordinary = provenance_context(100000, 64, 0);
        quicly_flexicast_send_context_t limited = provenance_context(100000, 64, QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED);
        int operations_ok = 1;
        for (unsigned i = 0; i != 70; ++i) {
            uint64_t pn;
            size_t size;
            int64_t at = 110 + 3 * i;
            operations_ok &=
                quicly_flexicast_send_datagram(flow, ptls_iovec_init("abcd", 4), packet, sizeof(packet), &size, &pn, at) == 0;
            operations_ok &= quicly_flexicast_mark_submitted(flow, 0, pn, at, &ordinary) == 0;
            if (early)
                operations_ok &= quicly_flexicast_mark_submitted(flow, 0, pn, at + 1, &ordinary) == 0;
            operations_ok &= quicly_flexicast_mark_submitted(flow, 1, pn, at + 1, &ordinary) == 0;
            if (!early)
                operations_ok &= quicly_flexicast_mark_submitted(flow, 0, pn, at + 1, &ordinary) == 0;
            for (uint64_t m = 2; m <= 64; ++m)
                operations_ok &= quicly_flexicast_mark_submitted(flow, m, pn, at + 1, m < 4 ? &limited : &ordinary) == 0;
        }
        ok(operations_ok);
        for (uint64_t pn = 67; pn <= 69; ++pn)
            regression_ack(flow, 2, 0, pn, 0, 420 + 3 * (int64_t)(pn - 67));
        quicly_flexicast_member_stats_t stats;
        ok(quicly_flexicast_get_member_stats(flow, 2, &stats) == 0 && stats.latest_rtt_msec == 108);
        ok(test_last_feedback.delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_VALID);
        ok(test_last_feedback.delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED);
        quicly_flexicast_flow_free(flow);
    }
}

/* Two pairs of exceptions arrive before the ordinary replicas. None is a singleton.
 * A later correction to either the group or the first pair must preserve every explicit clock. */
static void test_paired_submission_exceptions(void)
{
    uint8_t secret[32] = {0x74};
    for (int correct_pair = 0; correct_pair != 2; ++correct_pair) {
        test_flexicast_cc_t cc;
        quicly_flexicast_flow_t *flow = create_cc_flow_with_max_members(2320 + correct_pair, secret, &cc, 64);
        quicly_flexicast_send_context_t ordinary = provenance_context(100000, 64, 0);
        quicly_flexicast_send_context_t slow = provenance_context(90000, 64, 0);
        quicly_flexicast_send_context_t limited = provenance_context(100000, 64, QUICLY_FLEXICAST_SAMPLE_APP_LIMITED);
        int submitted = 1;
        for (uint64_t m = 1; m <= 64; ++m)
            ok(quicly_flexicast_attach(flow, m, 100) == 0);
        /* 72 packets with 60 ordinary replicas would exhaust the 4096-entry exception table. */
        for (int i = 0; i != 72; ++i) {
            int64_t at = 110 + 3 * i;
            size_t size;
            uint64_t pn = provenance_send(flow, at, &ordinary, &size);
            for (uint64_t m = 1; m <= 64; ++m)
                submitted &= quicly_flexicast_mark_submitted(flow, m, pn, at, m <= 2 ? &slow : m <= 4 ? &limited : &ordinary) == 0;
            if (correct_pair)
                for (uint64_t m = 1; m <= 2; ++m)
                    submitted &= quicly_flexicast_mark_submitted(flow, m, pn, at, &ordinary) == 0;
            submitted &= quicly_flexicast_mark_submitted(flow, 0, pn, at + 10, &slow) == 0;
        }
        ok(submitted);
        for (uint64_t pn = 69; pn <= 71; ++pn)
            regression_ack(flow, 64, 0, pn, 0, 420 + 3 * (pn - 69));
        ok(test_last_feedback.latest_rtt_msec == 103);
        ok(test_last_feedback.delivery_sample_flags == QUICLY_FLEXICAST_SAMPLE_VALID);
        for (uint64_t pn = 69; pn <= 71; ++pn)
            regression_ack(flow, 3, 0, pn, 0, 430 + 3 * (pn - 69));
        ok(test_last_feedback.delivery_sample_flags == (QUICLY_FLEXICAST_SAMPLE_VALID | QUICLY_FLEXICAST_SAMPLE_APP_LIMITED));
        quicly_flexicast_flow_free(flow);
    }
}

static void test_shared_submission_after_group_correction(unsigned members, unsigned packets)
{
    uint8_t secret[32] = {0x76};
    for (unsigned mode = 0; mode != 4; ++mode) {
        int interleaved = mode & 1, late = (mode & 2) != 0;
        test_flexicast_cc_t cc;
        quicly_flexicast_flow_t *flow = create_cc_flow_with_max_members(2340 + mode, secret, &cc, members);
        quicly_flexicast_send_context_t contexts[] = {provenance_context(100000, members, 0), provenance_context(90000, members, 0),
                                                      provenance_context(100000, members, QUICLY_FLEXICAST_SAMPLE_APP_LIMITED)};
        int submitted = 1;
        for (uint64_t m = 1; m <= members; ++m)
            submitted &= quicly_flexicast_attach(flow, m, 100) == 0;
        /* The original group snapshot and both exceptions each have two owners.
         * Duplicates exhaust the table at PN 70 for 64 members or on the first packet at maximum fanout. */
        for (unsigned i = 0; i != packets; ++i) {
            int64_t at = 110 + 3 * i;
            size_t size;
            uint64_t pn = provenance_send(flow, at, contexts, &size);
            for (unsigned m = 1; m <= 6; ++m) {
                unsigned kind = interleaved ? (m - 1) % 3 : (m - 1) / 2;
                submitted &= quicly_flexicast_mark_submitted(flow, m, pn, at, contexts + kind) == 0;
            }
            submitted &= quicly_flexicast_mark_submitted(flow, 0, pn, at + 1, contexts) == 0;
            for (int phase = 0; phase != 2; ++phase) {
                if (phase == late) {
                    submitted &= quicly_flexicast_mark_submitted(flow, 1, pn, at + 1, contexts) == 0;
                    submitted &= quicly_flexicast_mark_submitted(flow, interleaved ? 4 : 2, pn, at + 1, contexts) == 0;
                } else {
                    for (unsigned m = 7; m <= members; ++m)
                        submitted &= quicly_flexicast_mark_submitted(flow, m, pn, at + 1, contexts) == 0;
                }
            }
        }
        ok(submitted);
        for (uint64_t pn = packets - 3; pn < packets; ++pn)
            regression_ack(flow, members, 0, pn, 0, 204 + 3 * pn);
        ok(test_last_feedback.latest_rtt_msec == 93);
        ok(test_last_feedback.delivery_sample_flags == QUICLY_FLEXICAST_SAMPLE_VALID);
        for (uint64_t pn = packets - 3; pn < packets; ++pn)
            regression_ack(flow, 6, 0, pn, 0, 204 + 3 * pn);
        ok(test_last_feedback.latest_rtt_msec == 94);
        ok(test_last_feedback.delivery_sample_flags == (QUICLY_FLEXICAST_SAMPLE_VALID | QUICLY_FLEXICAST_SAMPLE_APP_LIMITED));
        quicly_flexicast_flow_free(flow);
    }
}

static void test_late_old_path_submission(void)
{
    uint8_t secret[32] = {0x77};
    for (int late = 0; late != 2; ++late) {
        test_flexicast_cc_t cc;
        quicly_flexicast_flow_t *flow = create_cc_flow(2350 + late, secret, &cc);
        quicly_flexicast_send_context_t ordinary = provenance_context(100000, 1, 0);
        quicly_flexicast_send_context_t limited = provenance_context(100000, 1, QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED);
        ok(quicly_flexicast_attach(flow, 1, 100) == 0);
        size_t size;
        uint64_t old = provenance_send(flow, 105, &ordinary, &size);
        if (!late)
            ok(quicly_flexicast_mark_submitted(flow, 1, old, 110, &limited) == 0);
        ok(quicly_flexicast_reset_member_path(flow, 1, 110) == 0);
        if (late)
            ok(quicly_flexicast_mark_submitted(flow, 1, old, 110, &limited) == 0);
        int complete;
        ok(quicly_flexicast_ack_packet(flow, 1, old, &complete, 111) == 0 && complete);
        for (int i = 0; i != 3; ++i)
            provenance_send(flow, 110 + 10 * i, &ordinary, &size);
        for (int i = 0; i != 3; ++i)
            ok(quicly_flexicast_ack_packet(flow, 1, old + 1 + i, &complete, 220 + 10 * i) == 0 && complete);
        ok(test_last_feedback.delivery_sample_flags == QUICLY_FLEXICAST_SAMPLE_VALID);
        quicly_flexicast_flow_free(flow);
    }
}

static void test_old_path_submission_reclamation(void)
{
    uint8_t secret[32] = {0x78};
    for (unsigned mode = 0; mode != 4; ++mode) {
        test_flexicast_cc_t cc;
        quicly_flexicast_flow_t *flow = create_cc_flow(2360 + mode, secret, &cc);
        quicly_flexicast_send_context_t context = provenance_context(100000, 11, 0);
        int operations_ok = 1;
        for (uint64_t m = 1; m <= 11; ++m)
            operations_ok &= quicly_flexicast_attach(flow, m, 100) == 0;
        /* Eleven distinct clocks need eight sparse records per packet. Keep
         * all 4096 records outstanding while resetting all members, one shared
         * owner, or one sparse owner. */
        size_t size;
        for (unsigned i = 0; i != 512; ++i) {
            uint64_t pn = provenance_send(flow, 110 + i / 16, &context, &size);
            for (uint64_t m = 1; m <= 11; ++m)
                operations_ok &= quicly_flexicast_mark_submitted(flow, m, pn, 110 + i / 16 + m, &context) == 0;
        }
        uint64_t reset_member = mode == 2 ? 11 : 1;
        if (mode == 3)
            operations_ok &= quicly_flexicast_suspend(flow, reset_member, 160) == 0;
        for (uint64_t m = 1; m <= 11; ++m)
            if (mode == 0 || m == reset_member)
                operations_ok &= quicly_flexicast_reset_member_path(flow, m, 170) == 0;
        if (mode == 3)
            operations_ok &= quicly_flexicast_resume(flow, reset_member, 171) == 0;
        /* Late reports for old obligations must not take the reclaimed space. */
        for (uint64_t m = 1; m <= 11; ++m)
            if (mode == 0 || m == reset_member)
                operations_ok &= quicly_flexicast_mark_submitted(flow, m, 0, 175, &context) == 0;
        uint64_t pn = provenance_send(flow, 180, &context, &size);
        for (uint64_t m = 1; m <= 4; ++m)
            operations_ok &= quicly_flexicast_mark_submitted(flow, m, pn, 200 + m, &context) == 0;
        ok(operations_ok);
        int complete;
        quicly_ack_frame_t ack = {.largest_acknowledged = pn, .smallest_acknowledged = pn, .ack_block_lengths = {1}};
        size_t acked, lost, completed;
        ok(quicly_flexicast_ack_frame(flow, 4, &ack, QUICLY_FLEXICAST_ACK_DEFER_LOSS, &acked, &lost, &completed, 304) == 0 &&
           acked == 1 && lost == 0 && completed == 0);
        quicly_flexicast_member_stats_t stats;
        ok(quicly_flexicast_get_member_stats(flow, 4, &stats) == 0 && stats.latest_rtt_msec == 100);
        /* Resetting either representation preserves both shared and sparse
         * clocks belonging to siblings on the old packet. */
        if (mode != 0) {
            uint64_t siblings[] = {reset_member == 1 ? 2 : 1, reset_member == 1 ? 11 : 4};
            for (unsigned i = 0; i != 2; ++i) {
                uint64_t m = siblings[i];
                ok(quicly_flexicast_ack_packet(flow, m, 1, &complete, 310 + m) == 0 && !complete);
                ok(quicly_flexicast_get_member_stats(flow, m, &stats) == 0 && stats.latest_rtt_msec == 200);
            }
        }
        /* Every pre-reset obligation still requires explicit retirement. Old
         * ACKs count lifetime delivery without creating a new-route RTT. */
        ok(quicly_flexicast_ack_packet(flow, reset_member, 0, &complete, 320) == 0 && !complete);
        ok(quicly_flexicast_get_member_stats(flow, reset_member, &stats) == 0 && stats.delivered_packets == 1 &&
           stats.latest_rtt_msec == 0);
        operations_ok = 1;
        uint64_t last_member = reset_member == 11 ? 10 : 11;
        for (uint64_t m = 1; m <= 11; ++m)
            if (m != reset_member)
                operations_ok &= quicly_flexicast_abandon_datagram(flow, m, 0, &complete) == 0 && complete == (m == last_member);
        ok(operations_ok);
        uint64_t feedback_events = cc.feedback_events;
        ok(quicly_flexicast_ack_packet(flow, reset_member, 511, &complete, 330) == 0 && !complete);
        ok(quicly_flexicast_get_member_stats(flow, reset_member, &stats) == 0 && stats.delivered_packets == 2 &&
           stats.lost_packets == 508 && stats.latest_rtt_msec == 0 && cc.feedback_events == feedback_events);
        quicly_flexicast_flow_free(flow);
    }
}

/* Keep sparse storage full while the omitted limited packet retires. Its
 * limitation must not migrate to the clean exceptions that remain outstanding. */
static void test_omitted_limitation_retirement(void)
{
    uint8_t secret[32] = {0x73}, packet[1300];
    for (int mode = 0; mode != 4; ++mode) {
        test_flexicast_cc_t cc;
        quicly_flexicast_flow_t *flow = create_cc_flow_with_max_members(2320 + mode, secret, &cc, 65);
        for (uint64_t m = 1; m <= 65; ++m)
            ok(quicly_flexicast_attach(flow, m, 100) == 0);
        int operations_ok = 1, complete;
        /* After abandoning member 64, 61 exceptions per packet remain. The table fills during PN 67. */
        for (unsigned i = 0; i != 73; ++i) {
            int64_t at = 110 + 3 * i;
            if (mode == 3 && i == 68)
                operations_ok &= quicly_flexicast_reset_member_path(flow, 64, at) == 0;
            uint64_t pn;
            size_t size;
            operations_ok &=
                quicly_flexicast_send_datagram(flow, ptls_iovec_init("abcd", 4), packet, sizeof(packet), &size, &pn, at) == 0;
            for (uint64_t m = 1; m <= 65; ++m) {
                quicly_flexicast_send_context_t context =
                    provenance_context(100000 + m, 65, mode != 0 && i == 67 && m == 64 ? QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED : 0);
                operations_ok &= quicly_flexicast_mark_submitted(flow, m, pn, at, &context) == 0;
            }
            if (i <= 66 && !(mode == 2 && i == 66))
                operations_ok &= quicly_flexicast_abandon_datagram(flow, 64, i, &complete) == 0;
            if (i == 70) {
                if (mode == 2) {
                    quicly_flexicast_send_context_t context = provenance_context(100064, 64, 0);
                    operations_ok &= quicly_flexicast_mark_submitted(flow, 64, 67, 311, &context) == 0;
                    operations_ok &= quicly_flexicast_ack_packet(flow, 64, 66, &complete, at - 1) == 0;
                    operations_ok &= quicly_flexicast_ack_packet(flow, 64, 67, &complete, at) == 0;
                } else {
                    operations_ok &= quicly_flexicast_abandon_datagram(flow, 64, 67, &complete) == 0;
                }
                operations_ok &= quicly_flexicast_ack_packet(flow, 64, 68, &complete, at + 1) == 0;
                if (mode == 2)
                    ok(test_last_feedback.delivery_sample_flags == QUICLY_FLEXICAST_SAMPLE_MIXED);
            }
            if (i >= 70)
                operations_ok &= quicly_flexicast_ack_packet(flow, 64, i - 1, &complete, at + 2) == 0;
        }
        ok(operations_ok);
        ok(test_last_feedback.delivery_sample_flags == QUICLY_FLEXICAST_SAMPLE_MIXED);
        quicly_flexicast_flow_free(flow);
    }
}

/* Exercise sharing before the group clock exists and after its old value is displaced. */
static void test_submission_reporting_orders(void)
{
    uint8_t secret[32] = {0x79}, packet[1300];
    for (unsigned mode = 0; mode != 6; ++mode) {
        size_t members = mode < 2 ? QUICLY_FLEXICAST_HARD_MAX_MEMBERS : 64;
        int displaced = mode >= 4, early = mode & 1, operations_ok = 1;
        test_flexicast_cc_t cc;
        quicly_flexicast_flow_t *flow = create_cc_flow_with_max_members(2350 + mode, secret, &cc, members);
        for (size_t m = 1; m <= members; ++m)
            operations_ok &= quicly_flexicast_attach(flow, m, 100) == 0;
        quicly_flexicast_send_context_t ordinary = provenance_context(100000, members, 0);
        quicly_flexicast_send_context_t exception = provenance_context(90000, members, 0);
        quicly_flexicast_send_context_t limited = provenance_context(100000, members, QUICLY_FLEXICAST_SAMPLE_APP_LIMITED);
        unsigned count = members == 64 ? 75 : 3;
        for (unsigned i = 0; i != count; ++i) {
            int64_t at = 110 + 3 * i;
            size_t size;
            uint64_t pn;
            regression_send(flow, packet, sizeof(packet), &size, &pn, at);
            if (early || displaced)
                operations_ok &= quicly_flexicast_mark_submitted(flow, 0, pn, at, &ordinary) == 0;
            if (!displaced) {
                for (size_t m = 1; m <= members; ++m)
                    operations_ok &= quicly_flexicast_mark_submitted(flow, m, pn, at,
                                                                     m <= 2   ? &exception
                                                                     : m <= 4 ? &limited
                                                                              : &ordinary) == 0;
                if (!early)
                    operations_ok &= quicly_flexicast_mark_submitted(flow, 0, pn, at, &ordinary) == 0;
            } else {
                for (unsigned m = 1; m <= 6; ++m)
                    operations_ok &= quicly_flexicast_mark_submitted(flow, m, pn, at,
                                                                     m % 3 == 1   ? &ordinary
                                                                     : m % 3 == 2 ? &exception
                                                                                  : &limited) == 0;
                operations_ok &= quicly_flexicast_mark_submitted(flow, 0, pn, at + 1, &ordinary) == 0;
                for (unsigned batch = 0; batch != 2; ++batch) {
                    int newcomers = batch == !early;
                    for (unsigned m = newcomers ? 7 : 10; m <= (newcomers ? 9 : 64); ++m)
                        operations_ok &= quicly_flexicast_mark_submitted(flow, m, pn, at + newcomers, &ordinary) == 0;
                }
                for (unsigned m = 2; m <= 5; m += 3)
                    operations_ok &= quicly_flexicast_mark_submitted(flow, m, pn, at + 1, &ordinary) == 0;
            }
        }
        for (unsigned i = count - 3; i != count; ++i) {
            quicly_ack_frame_t ack = {.largest_acknowledged = i, .ack_block_lengths = {i + 1}};
            operations_ok &= quicly_flexicast_ack_frame(flow, displaced ? 9 : members, &ack, 0, NULL, NULL, NULL, 204 + 3 * i) == 0;
        }
        ok(operations_ok);
        ok(test_last_feedback.latest_rtt_msec == (displaced ? 93 : 94));
        ok(test_last_feedback.delivery_sample_flags == QUICLY_FLEXICAST_SAMPLE_VALID);
        quicly_flexicast_flow_free(flow);
    }
}

static void test_first_report_after_deferred_ack(void)
{
    uint8_t secret[32] = {0x7a}, packet[1300];
    const int64_t times[] = {105, 110, 120, 130, 180, 260, 325, 390, 460};
    for (unsigned mode = 0; mode != 4; ++mode) {
        test_flexicast_cc_t cc;
        quicly_flexicast_flow_t *flow = create_cc_flow_with_max_members(2360 + mode, secret, &cc, 1);
        ok(quicly_flexicast_attach(flow, 1, 100) == 0);
        quicly_flexicast_send_context_t ordinary = provenance_context(100000, 1, 0);
        quicly_flexicast_send_context_t limited = provenance_context(100000, 1, QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED);
        for (unsigned i = 0; i != 9; ++i) {
            uint64_t pn;
            size_t size;
            regression_send(flow, packet, sizeof(packet), &size, &pn, times[i]);
            if (i == 0 || i >= 4)
                ok(quicly_flexicast_mark_submitted(flow, 1, pn, times[i], &limited) == 0);
            if (i == 4 && (mode & 2))
                for (unsigned j = 1; j <= 3; ++j)
                    ok(quicly_flexicast_mark_submitted(flow, 0, j, 191 + j, &ordinary) == 0);
        }
        for (unsigned phase = 0; phase != 2; ++phase) {
            if (phase == (mode & 1))
                for (unsigned i = 1; i <= 3; ++i)
                    ok(quicly_flexicast_mark_submitted(flow, 1, i, times[i], &ordinary) == 0);
            if (phase == 0) {
                quicly_ack_frame_t ack = {.largest_acknowledged = 8, .num_gaps = 1, .ack_block_lengths = {5, 1}, .gaps = {3}};
                size_t acked;
                ok(quicly_flexicast_ack_frame(flow, 1, &ack, QUICLY_FLEXICAST_ACK_DEFER_LOSS, &acked, NULL, NULL, 600) == 0);
                ok(acked == 6);
            }
        }
        for (unsigned i = 1; i <= 3; ++i) {
            int complete;
            ok(quicly_flexicast_ack_packet(flow, 1, i, &complete, 600 + i * 10) == 0);
            /* The first interval spans the previous ACK at 460. Only the
             * following ACK publishes the clean interval from 110 to 120. */
            if (i == 2)
                ok(test_last_feedback.delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED);
        }
        ok(test_last_feedback.delivery_sample_flags == QUICLY_FLEXICAST_SAMPLE_VALID);
        quicly_flexicast_flow_free(flow);
    }
}

/* A small clock correction across a 64 ms boundary must preserve the gap
 * between host marks, regardless of which member has already pruned. */
/* Both orderings must preserve the first correction when all 4096 sparse
 * records are occupied. The 16-member case also exercises a departing owner
 * that changes which shared slot is smallest. */
static void test_full_submission_correction(void)
{
    uint8_t secret[PTLS_MAX_DIGEST_SIZE] = {0};
    for (unsigned tie = 0; tie != 2; ++tie) {
        for (unsigned order = 0; order != 2; ++order) {
            quicly_flexicast_flow_t *flow = create_flow(9010 + tie * 2 + order, secret);
            unsigned members = tie ? 16 : 8, packets = tie ? 316 : QUICLY_FLEXICAST_SENT_WINDOW;
            for (unsigned m = 1; m <= members; ++m)
                ok(quicly_flexicast_attach(flow, m, 100) == 0);
            quicly_flexicast_send_context_t ordinary = provenance_context(100000, members, 0);
            int recorded = 1;
            for (unsigned i = 0; i != packets; ++i) {
                uint8_t packet[256];
                size_t size;
                uint64_t pn;
                int64_t at = tie ? (i == 0 ? 120 : 203 + i / 24) : 110 + i / 32;
                if (quicly_flexicast_send_datagram(flow, ptls_iovec_init("abcd", 4), packet, sizeof(packet), &size, &pn, at) != 0) {
                    recorded = 0;
                    break;
                }
                recorded &= quicly_flexicast_mark_submitted(flow, 0, pn, at, &ordinary) == 0;
                for (unsigned j = 0; j != members; ++j) {
                    unsigned m = (j + (order ? 0 : 2)) % members + 1;
                    quicly_flexicast_send_context_t context = ordinary;
                    int64_t marked = at;
                    if (tie && i == 0)
                        marked = m <= 6 ? 200 : m <= 9 ? 201 : m <= 14 ? 202 : 203;
                    else if (tie)
                        context.pacing_rate_bytes_per_second -= 1000 * (i == 1 && m == 2 ? 1 : m);
                    else
                        context.pacing_rate_bytes_per_second -= 10000 * (3 - (m - 1) / 2);
                    recorded &= quicly_flexicast_mark_submitted(flow, m, pn, marked, &context) == 0;
                }
            }
            ok(recorded);
            unsigned member = tie ? 7 : 1;
            int64_t corrected = tie ? 203 : 200;
            ok(quicly_flexicast_mark_submitted(flow, member, 0, corrected, &ordinary) == 0);
            int complete;
            ok(quicly_flexicast_ack_packet(flow, member, 0, &complete, corrected + 100) == 0);
            quicly_flexicast_member_stats_t stats;
            ok(quicly_flexicast_get_member_stats(flow, member, &stats) == 0);
            ok(stats.latest_rtt_msec == 100);
            quicly_flexicast_flow_free(flow);
        }
    }
}

static void test_corrected_limitation_gap(void)
{
    uint8_t secret[32] = {0x7b}, packet[1300];
    const int64_t times[] = {124, 125, 126, 126, 127, 180, 210, 260, 325};
    quicly_flexicast_send_context_t ordinary = provenance_context(100000, 2, 0);
    quicly_flexicast_send_context_t limited = provenance_context(100000, 2, QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED);
    for (unsigned correct_after_ack = 0; correct_after_ack != 2; ++correct_after_ack) {
        test_flexicast_cc_t cc;
        quicly_flexicast_flow_t *flow = create_cc_flow_with_max_members(2380 + correct_after_ack, secret, &cc, 2);
        for (unsigned m = 1; m <= 2; ++m)
            ok(quicly_flexicast_attach(flow, m, 100) == 0);
        for (unsigned i = 0; i < PTLS_ELEMENTSOF(times); ++i) {
            uint64_t pn;
            size_t size;
            regression_send(flow, packet, sizeof(packet), &size, &pn, 0);
            for (unsigned m = 1; m <= 2; ++m) {
                if (i == 0 || i >= 4)
                    ok(quicly_flexicast_mark_submitted(flow, m, pn, times[i], &limited) == 0);
                else
                    ok(quicly_flexicast_mark_submitted(flow, m, pn, 128, &ordinary) == 0);
            }
        }
        for (unsigned phase = 0; phase != 2; ++phase) {
            for (unsigned m = 1; m <= 2; ++m) {
                if (phase == correct_after_ack) {
                    for (unsigned i = 1; i <= 3; ++i)
                        ok(quicly_flexicast_mark_submitted(flow, m, i, times[i], &ordinary) == 0);
                } else {
                    quicly_ack_frame_t ack = {.largest_acknowledged = 8, .num_gaps = 1, .ack_block_lengths = {5, 1}, .gaps = {3}};
                    size_t acked;
                    unsigned flags = QUICLY_FLEXICAST_ACK_DEFER_LOSS | QUICLY_FLEXICAST_ACK_OMIT_RTT;
                    ok(quicly_flexicast_ack_frame(flow, m, &ack, flags, &acked, NULL, NULL, 600) == 0 && acked == 6);
                }
            }
        }
        for (unsigned i = 1; i <= 3; ++i) {
            for (unsigned m = 1; m <= 2; ++m) {
                int complete;
                ok(quicly_flexicast_ack_packet(flow, m, i, &complete, 600 + 10 * i) == 0);
                if (i == 3)
                    ok(test_last_feedback.delivery_sample_flags == QUICLY_FLEXICAST_SAMPLE_VALID);
            }
        }
        quicly_flexicast_flow_free(flow);
    }
}

static void test_pruned_future_limitation(void)
{
    uint8_t secret[32] = {0x72};
    const int64_t times[] = {110, 120, 130, 200, 210};
    for (int early = 0; early != 2; ++early) {
        test_flexicast_cc_t cc;
        quicly_flexicast_flow_t *flow = create_cc_flow_with_max_members(2310 + early, secret, &cc, 1);
        ok(quicly_flexicast_attach(flow, 1, 100) == 0);
        quicly_flexicast_send_context_t ordinary = provenance_context(100000, 1, 0);
        quicly_flexicast_send_context_t limited = provenance_context(100000, 1, QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED);
        for (size_t i = 0; i != 5; ++i) {
            size_t size;
            uint64_t pn = provenance_send(flow, times[i], &ordinary, &size);
            ok(quicly_flexicast_mark_submitted(flow, 1, pn, i < 3 ? 0 : times[i], i == 3 ? &limited : &ordinary) == 0);
        }
        int complete;
        if (!early)
            ok(quicly_flexicast_abandon_datagram(flow, 1, 3, &complete) == 0);
        for (uint64_t pn = 0; pn != 3; ++pn)
            ok(quicly_flexicast_mark_submitted(flow, 1, pn, times[pn], &ordinary) == 0);
        if (early)
            ok(quicly_flexicast_abandon_datagram(flow, 1, 3, &complete) == 0);
        for (uint64_t pn = 0; pn != 3; ++pn)
            ok(quicly_flexicast_ack_packet(flow, 1, pn, &complete, 220 + 10 * pn) == 0);
        ok(test_last_feedback.delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_VALID);
        ok(!(test_last_feedback.delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED));
        quicly_flexicast_flow_free(flow);
    }
}

static void test_limitation_history_gap(void)
{
    uint8_t secret[32] = {0x75};
    const int64_t times[] = {105, 110, 120, 130, 200, 210};
    test_flexicast_cc_t cc;
    quicly_flexicast_flow_t *flow = create_cc_flow(2330, secret, &cc);
    quicly_flexicast_send_context_t ordinary = provenance_context(100000, 1, 0);
    quicly_flexicast_send_context_t limited = provenance_context(100000, 1, QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED);
    ok(quicly_flexicast_attach(flow, 1, 100) == 0);
    for (size_t i = 0; i != PTLS_ELEMENTSOF(times); ++i) {
        size_t size;
        uint64_t pn = provenance_send(flow, times[i], &ordinary, &size);
        ok(quicly_flexicast_mark_submitted(flow, 1, pn, i >= 1 && i <= 3 ? 0 : times[i], i == 0 || i == 4 ? &limited : &ordinary) ==
           0);
    }
    /* Retire both limited packets while clocks for the intervening packets are unknown. */
    quicly_ack_frame_t ack = {.largest_acknowledged = 4, .num_gaps = 1, .ack_block_lengths = {1, 1}, .gaps = {3}};
    unsigned flags = QUICLY_FLEXICAST_ACK_DEFER_LOSS | QUICLY_FLEXICAST_ACK_OMIT_RTT | QUICLY_FLEXICAST_ACK_OMIT_DELIVERY_RATE;
    ok(quicly_flexicast_ack_frame(flow, 1, &ack, flags, NULL, NULL, NULL, 215) == 0);
    /* cross a pruning interval with unresolved clocks; newer marks within the
     * window must not turn the gap between 105 and 200 into a continuous limitation */
    for (int i = 0; i != 72; ++i) {
        int complete;
        size_t size;
        int64_t at = 220 + 64 * i;
        uint64_t pn = provenance_send(flow, at, &ordinary, &size);
        ok(quicly_flexicast_mark_submitted(flow, 1, pn, at, &limited) == 0);
        ok(quicly_flexicast_abandon_datagram(flow, 1, pn, &complete) == 0 && complete);
    }
    /* up to a full send window of distinct spaced and out-of-order marks must still preserve the older gap */
    int recorded = 1;
    for (int i = 0; i != QUICLY_FLEXICAST_SENT_WINDOW; ++i)
        recorded &= quicly_flexicast_mark_submitted(flow, 1, 5, 5000 + 128 * (i ^ 1), &limited) == 0;
    ok(recorded);
    ok(quicly_flexicast_mark_submitted(flow, 1, 5, 5000 + 128 * 20 + 1, &limited) == 0);
    ok(quicly_flexicast_mark_submitted(flow, 1, 5, 5000 + 128 * 10 + 64, &limited) == 0);
    for (uint64_t pn = 1; pn <= 3; ++pn)
        ok(quicly_flexicast_mark_submitted(flow, 1, pn, times[pn], &ordinary) == 0);
    for (uint64_t pn = 1; pn <= 3; ++pn) {
        int complete;
        ok(quicly_flexicast_ack_packet(flow, 1, pn, &complete, times[pn] + 110) == 0);
    }
    ok(test_last_feedback.delivery_sample_flags == QUICLY_FLEXICAST_SAMPLE_VALID);
    quicly_flexicast_flow_free(flow);
}

static void test_reordered_sample_boundary(void)
{
    uint8_t secret[32] = {0x41}, packet[1300];
    for (unsigned mode = 0; mode != 8; ++mode) {
        int reordered = mode & 1, missing = mode & 2;
        uint64_t submit_member = mode & 4 ? 1 : 0;
        test_flexicast_cc_t cc;
        quicly_flexicast_flow_t *flow = create_cc_flow(2110 + mode, secret, &cc);
        ok(quicly_flexicast_attach(flow, 1, 100) == 0);
        static const int64_t times[] = {110, 120, 130, 140, 300};
        size_t size;
        uint64_t pn;
        for (size_t i = 0; i != PTLS_ELEMENTSOF(times); ++i) {
            quicly_flexicast_send_context_t context =
                provenance_context(100000, 1, i == 1 ? QUICLY_FLEXICAST_SAMPLE_APP_LIMITED : 0);
            regression_send(flow, packet, sizeof(packet), &size, &pn, times[i]);
            ok(quicly_flexicast_mark_submitted(flow, submit_member, pn, missing && i == 3 ? 0 : times[i], &context) == 0);
        }
        regression_ack(flow, 1, reordered ? 2 : 0, reordered ? 2 : 0, 0, 310);
        regression_ack(flow, 1, reordered ? 0 : 2, reordered ? 0 : 2, 0, 311);
        if (missing)
            regression_ack(flow, 1, 3, 3, 0, 311);
        regression_ack(flow, 1, 4, 4, 0, 480);
        ok(test_last_feedback.delivery_rate_bytes_per_second == size * (missing ? 2 : 1) * 1000 / 20);
        ok(test_last_feedback.delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_APP_LIMITED);
        ok(!!(test_last_feedback.delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_VALID) == !missing);
        /* The next bucket begins at this bucket's observations, not at its carried upper bound. */
        regression_send(flow, packet, sizeof(packet), &size, &pn, 320);
        ok(quicly_flexicast_mark_submitted(flow, submit_member, pn, 320, NULL) == 0);
        regression_ack(flow, 1, pn, pn, 0, 500);
        ok(test_last_feedback.delivery_rate_bytes_per_second == size * 1000 / (reordered ? 190 : 170));
        quicly_flexicast_flow_free(flow);
    }
}

static void test_pruned_history_clock_correction(void)
{
    uint8_t secret[32] = {0x42}, packet[1300];
    for (int missing = 0; missing != 2; ++missing) {
        test_flexicast_cc_t cc;
        quicly_flexicast_flow_t *flow = create_cc_flow(2120 + missing, secret, &cc);
        ok(quicly_flexicast_attach(flow, 1, 100) == 0);
        size_t size;
        uint64_t pn;
        for (unsigned i = 0; i != 200; ++i) {
            int64_t at = 110 + i * 10;
            quicly_flexicast_send_context_t context =
                provenance_context(100000, 1, i == 1 ? QUICLY_FLEXICAST_SAMPLE_APP_LIMITED : 0);
            regression_send(flow, packet, sizeof(packet), &size, &pn, at);
            ok(quicly_flexicast_mark_submitted(flow, 1, pn, missing && i == 199 ? 0 : at, &context) == 0);
            if (i != 0)
                regression_ack(flow, 1, pn - 1, pn - 1, 0, at + 1);
        }
        quicly_flexicast_send_context_t context = provenance_context(100000, 1, 0);
        /* A late clock correction reaches back into history already pruned during steady traffic. */
        ok(quicly_flexicast_mark_submitted(flow, 1, pn, 110, &context) == 0);
        regression_ack(flow, 1, pn, pn, 0, 2110);
        regression_send(flow, packet, sizeof(packet), &size, &pn, 2200);
        ok(quicly_flexicast_mark_submitted(flow, 1, pn, 2200, &context) == 0);
        regression_ack(flow, 1, pn, pn, 0, 2210);
        ok(test_last_feedback.delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_APP_LIMITED);
        ok(test_last_feedback.delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_VALID);
        ok(test_last_feedback.delivery_rate_bytes_per_second == size * 1000 / 1980);
        uint8_t next_secret[32] = {0x44};
        ok(quicly_flexicast_flow_rekey(flow, ptls_iovec_init(next_secret, sizeof(next_secret)), pn + 1, 2300) == 0);
        ok(quicly_flexicast_attach(flow, 1, 2300) == 0);
        for (int64_t at = 110; at <= 140; at += 10) {
            regression_send(flow, packet, sizeof(packet), &size, &pn, at);
            ok(quicly_flexicast_mark_submitted(flow, 1, pn, at, &context) == 0);
            regression_ack(flow, 1, pn, pn, 0, at + 1);
        }
        ok((test_last_feedback.delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_APP_LIMITED) == 0);
        ok(test_last_feedback.delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_VALID);
        quicly_flexicast_flow_free(flow);
    }
}

static void test_reattach_rollover_deadline(void)
{
    uint8_t secret[32] = {0x43}, packet[1300];
    quicly_flexicast_cc_config_t cc_config = {.maximum_members = 2,
                                              .startup_rate_bytes_per_second = 100000,
                                              .minimum_rate_bytes_per_second = 2000,
                                              .maximum_rate_bytes_per_second = 1000000,
                                              .maximum_datagram_size = 1200,
                                              .feedback_timeout_msec = 100};
    quicly_flexicast_cc_t *cc = quicly_flexicast_cc_new_multicast(&cc_config, 100);
    quicly_flexicast_flow_t *flow = NULL;
    quicly_flexicast_config_t config = {.flow_id = make_test_flow_id(2122),
                                        .cipher_suite = &ptls_openssl_aes128gcmsha256,
                                        .crypto_engine = &quicly_default_crypto_engine,
                                        .traffic_secret = ptls_iovec_init(secret, sizeof(secret)),
                                        .cc = cc,
                                        .max_members = 2,
                                        .now = 100};
    ok(cc != NULL && quicly_flexicast_flow_create(&flow, &config) == 0);
    ok(quicly_flexicast_attach(flow, 1, 100) == 0);
    size_t size;
    uint64_t pn;
    regression_send(flow, packet, sizeof(packet), &size, &pn, 110);
    ok(quicly_flexicast_suspend(flow, 1, 120) == 0);
    ok(quicly_flexicast_attach(flow, 2, 120) == 0);
    int operations_ok = 1;
    for (unsigned i = 1; i < QUICLY_FLEXICAST_SENT_WINDOW; ++i)
        operations_ok &=
            quicly_flexicast_send_datagram(flow, ptls_iovec_init("abcd", 4), packet, sizeof(packet), &size, &pn, 130) == 0;
    ok(operations_ok);
    ok(quicly_flexicast_attach(flow, 1, 140) == 0);
    ok(quicly_flexicast_detach(flow, 2, 140) == 0);
    regression_send(flow, packet, sizeof(packet), &size, &pn, 190);
    quicly_flexicast_cc_output_t output;
    quicly_flexicast_cc_get_flow_output(flow, &output);
    ok(pn == QUICLY_FLEXICAST_SENT_WINDOW && output.next_timeout == 290);
    ok(quicly_flexicast_mark_submitted(flow, 0, pn, 220, NULL) == 0);
    quicly_flexicast_cc_get_flow_output(flow, &output);
    ok(output.next_timeout == 320);
    while (output.next_timeout <= 450) {
        quicly_flexicast_cc_on_flow_timeout(flow, output.next_timeout);
        quicly_flexicast_cc_get_flow_output(flow, &output);
    }
    ok(output.rate_bytes_per_second == 100000);
    quicly_flexicast_flow_free(flow);
    quicly_flexicast_cc_free_multicast(cc);
}

static void test_delayed_group_clock_cache(void)
{
    uint8_t secret[32] = {0x38}, packet[1300];
    test_flexicast_cc_t cc;
    quicly_flexicast_flow_t *flow = create_cc_flow(2391, secret, &cc);
    ok(quicly_flexicast_attach(flow, 1, 100) == 0);
    quicly_flexicast_send_context_t context = provenance_context(100000, 1, QUICLY_FLEXICAST_SAMPLE_APP_LIMITED);
    /* Irregular marks trigger history pruning on the first ACK. The second
     * block starts with an explicit clock and an unknown queue time. */
    const unsigned first = FLEXICAST_SENT_BLOCK_SIZE;
    for (unsigned i = 0; i < 2 * first; ++i) {
        size_t size;
        uint64_t pn;
        int64_t at = 110 + 300 * i + i % 2;
        regression_send(flow, packet, sizeof(packet), &size, &pn, i == first ? 0 : at);
        if (i <= first)
            ok(quicly_flexicast_mark_submitted(flow, 1, pn, at, &context) == 0);
    }
    regression_ack(flow, 1, 0, 0, 0, 50000);
    flexicast_lim_bound_t *bounds = flow->members[find_member(flow, 1)].lim_bounds;
    flexicast_sent_block_t *block = flow->sent[sent_block_index(first)];
    ok(bounds != NULL && bounds[sent_block_index(first)].first_pn_plus_one == first + 1);
    uint64_t revision = block->lim_revision;
    ok(quicly_flexicast_mark_submitted(flow, 0, first, 50001, &context) == 0);
    ok(block->lim_revision == revision);
    /* A correction earlier than a positive queue time still invalidates the bound. */
    ok(quicly_flexicast_mark_submitted(flow, 0, first + 1, 101, &context) == 0);
    ok(block->lim_revision != revision);
    quicly_flexicast_flow_free(flow);
}

static void test_limitation_history_sampling(void)
{
    uint8_t secret[32] = {0x37}, packet[1300];
    for (uint64_t mode = 0; mode != 4; ++mode) {
        test_flexicast_cc_t cc;
        quicly_flexicast_flow_t *flow = create_cc_flow(2090 + mode, secret, &cc);
        ok(quicly_flexicast_attach(flow, 1, 100) == 0);
        int delayed = mode >= 2;
        uint64_t submit_member = mode % 2;
        size_t samples = 0, mismatches = 0;
        int operations_ok = 1;
        for (unsigned i = 0; i != 1800; ++i) {
            size_t size;
            uint64_t pn;
            int64_t now = 110 + i;
            int limited = mode == 3 ? (i % 64 == 25 || i % 64 == 26) : i % 4 == 0;
            quicly_flexicast_send_context_t context =
                provenance_context(100000, 1, limited ? QUICLY_FLEXICAST_SAMPLE_APP_LIMITED : 0);
            operations_ok &= quicly_flexicast_send_datagram(flow, ptls_iovec_init("abcd", 4), packet, sizeof(packet), &size, &pn,
                                                            delayed && i % 64 == 25 ? 0 : now) == 0;
            operations_ok &= pn == i;
            /* Delay the first ordinary member report in mode 3. Mode 2
             * repeats group clocks after an immediate member report. */
            if (mode != 3 || limited)
                operations_ok &= quicly_flexicast_mark_submitted(flow, delayed ? 1 : submit_member, pn, now, &context) == 0;
            unsigned delay = 64 * (i % 4 + 1);
            if ((mode == 2 && i >= 256) || (mode == 3 && !limited && i >= delay)) {
                /* Offsets by whole blocks preserve the limitation pattern. */
                operations_ok &= quicly_flexicast_mark_submitted(flow, submit_member, i - delay, now - delay, &context) == 0;
            }
            if (i >= 300) {
                unsigned ack_pn = i - 300;
                int complete = 0;
                operations_ok &= quicly_flexicast_ack_packet(flow, 1, ack_pn, &complete, now) == 0 && complete;
                if (ack_pn >= 2) {
                    int expected = (ack_pn - 1) % 4 == 0 || (ack_pn - 2) % 4 == 0;
                    if (mode == 3)
                        expected = ack_pn % 64 >= 26 && ack_pn % 64 <= 28;
                    int actual = (test_last_feedback.delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_APP_LIMITED) != 0;
                    mismatches += actual != expected || !(test_last_feedback.delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_VALID);
                    ++samples;
                }
            }
        }
        ok(operations_ok && samples == 1498 && mismatches == 0);
        quicly_flexicast_flow_free(flow);

        if (delayed)
            continue;
        flow = create_cc_flow(2092 + submit_member, secret, &cc);
        ok(quicly_flexicast_attach(flow, 1, 100) == 0);
        static const int64_t times[] = {110, 120, 130, 130, 300};
        size_t mixed_packet_size = 0;
        for (unsigned i = 0; i != 5; ++i) {
            size_t size;
            uint64_t pn;
            quicly_flexicast_send_context_t context =
                provenance_context(100000, 1, i == 1 ? QUICLY_FLEXICAST_SAMPLE_APP_LIMITED : 0);
            regression_send(flow, packet, sizeof(packet), &size, &pn, times[i]);
            mixed_packet_size = size;
            ok(quicly_flexicast_mark_submitted(flow, submit_member, pn, i == 3 ? 0 : times[i], &context) == 0);
        }
        /* Packet 1 remains unacknowledged; its limitation lies in the known [110,130] span.
         * Packets 2 and 3 share an ACK bucket, with packet 3 missing its submission clock. */
        for (unsigned i = 0; i != 5; ++i) {
            if (i != 1)
                regression_ack(flow, 1, i, i, 0, i == 0 ? 310 : i < 4 ? 311 : 500);
        }
        ok(test_last_feedback.delivery_rate_sample_epoch != 0);
        ok((test_last_feedback.delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_APP_LIMITED) != 0);
        ok((test_last_feedback.delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_VALID) == 0);
        ok(test_last_feedback.delivery_rate_bytes_per_second == mixed_packet_size * 2 * 1000 / 20);
        quicly_flexicast_flow_free(flow);

        /* One observation per timestamp block forces both histories to compact
         * while a sample remains open across the retirement boundary. */
        flow = create_cc_flow(2094 + submit_member, secret, &cc);
        ok(quicly_flexicast_attach(flow, 1, 100) == 0);
        operations_ok = 1;
        mismatches = 0;
        for (unsigned i = 0; i != 8200; ++i) {
            size_t size;
            uint64_t pn;
            int complete;
            int64_t now = 110 + i * 64;
            quicly_flexicast_send_context_t context =
                provenance_context(100000, 1, i % 2 ? QUICLY_FLEXICAST_SAMPLE_APP_LIMITED : QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED);
            operations_ok &=
                quicly_flexicast_send_datagram(flow, ptls_iovec_init("abcd", 4), packet, sizeof(packet), &size, &pn, now) == 0;
            operations_ok &= quicly_flexicast_mark_submitted(flow, submit_member, pn, now, &context) == 0;
            if (i != 0)
                operations_ok &= quicly_flexicast_ack_packet(flow, 1, pn - 1, &complete, now + 1) == 0 && complete;
            if (i >= 3)
                mismatches += (test_last_feedback.delivery_sample_flags &
                               (QUICLY_FLEXICAST_SAMPLE_APP_LIMITED | QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED)) !=
                              (QUICLY_FLEXICAST_SAMPLE_APP_LIMITED | QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED);
        }
        ok(operations_ok && mismatches == 0);
        quicly_flexicast_flow_free(flow);
    }
}

static void test_limitations_without_sample_clock(void)
{
    uint8_t secret[32] = {0x39}, packet[1300];
    for (int abandon = 0; abandon != 2; ++abandon) {
        test_flexicast_cc_t cc;
        quicly_flexicast_flow_t *flow = create_cc_flow(2097 + abandon, secret, &cc);
        ok(quicly_flexicast_attach(flow, 1, 100) == 0);
        size_t size;
        uint64_t pn;
        int complete;
        quicly_flexicast_send_context_t context = provenance_context(100000, 1, QUICLY_FLEXICAST_SAMPLE_APP_LIMITED);
        for (int64_t now = 110; now <= 150; now += 10) {
            regression_send(flow, packet, sizeof(packet), &size, &pn, now);
            ok(quicly_flexicast_mark_submitted(flow, 1, pn, now, &context) == 0);
            if (abandon) {
                ok(quicly_flexicast_abandon_datagram(flow, 1, pn, &complete) == 0 && complete);
            } else {
                quicly_ack_frame_t ack = {.largest_acknowledged = pn, .smallest_acknowledged = pn, .ack_block_lengths = {1}};
                size_t completed;
                ok(quicly_flexicast_ack_frame(flow, 1, &ack, QUICLY_FLEXICAST_ACK_OMIT_DELIVERY_RATE, NULL, NULL, &completed,
                                              now) == 0 &&
                   completed == 1);
            }
        }
        /* The first new sample shares its start time with the last limited submission. */
        context = provenance_context(100000, 1, 0);
        for (int64_t now = 150; now <= 180; now += 10) {
            regression_send(flow, packet, sizeof(packet), &size, &pn, now);
            ok(quicly_flexicast_mark_submitted(flow, 1, pn, now, &context) == 0);
            ok(quicly_flexicast_ack_packet(flow, 1, pn, &complete, now + 1) == 0 && complete);
            if (now >= 170) {
                ok(test_last_feedback.delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_VALID);
                ok(!!(test_last_feedback.delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_APP_LIMITED) == (now == 170));
            }
        }
        quicly_flexicast_flow_free(flow);
    }
}

static void test_explicit_member_submission_tracking(void)
{
    uint8_t secret[32] = {0x38}, packet[1300];
    test_flexicast_cc_t cc;
    quicly_flexicast_flow_t *flow = create_cc_flow_with_max_members(2096, secret, &cc, 128);
    quicly_flexicast_send_context_t context = provenance_context(100000, 2, 0);
    size_t size;
    uint64_t pn;
    ok(quicly_flexicast_attach(flow, 1, 100) == 0);
    ok(quicly_flexicast_attach(flow, 2, 100) == 0);
    regression_send(flow, packet, sizeof(packet), &size, &pn, 110);
    ok(quicly_flexicast_mark_submitted(flow, 0, pn, 110, &context) == 0);
    regression_send(flow, packet, sizeof(packet), &size, &pn, 130);
    ok(quicly_flexicast_mark_submitted(flow, 1, pn, 150, &context) == 0);
    /* Grow both member storage and packet bitmaps with an explicit mark outstanding. */
    int attached = 1;
    for (uint64_t id = 3; id <= 70; ++id)
        attached &= quicly_flexicast_attach(flow, id, 150) == 0;
    ok(attached);
    regression_ack(flow, 2, 0, 0, 0, 160);
    ok(test_last_feedback.has_pending && test_last_feedback.oldest_pending_pn == 1 &&
       test_last_feedback.oldest_pending_sent_at == 0);
    ok(quicly_flexicast_mark_submitted(flow, 0, 1, 210, &context) == 0);
    /* A member explicitly matching the group clock must keep that clock after correction. */
    ok(quicly_flexicast_mark_submitted(flow, 2, 1, 210, &context) == 0);
    /* A newer sparse override must survive another group submission. */
    ok(quicly_flexicast_mark_submitted(flow, 1, 1, 220, &context) == 0);
    ok(quicly_flexicast_mark_submitted(flow, 0, 1, 240, &context) == 0);
    regression_ack(flow, 1, 0, 0, 0, 250);
    ok(test_last_feedback.has_pending && test_last_feedback.oldest_pending_pn == 1 &&
       test_last_feedback.oldest_pending_sent_at == 220);
    regression_send(flow, packet, sizeof(packet), &size, &pn, 260);
    ok(quicly_flexicast_mark_submitted(flow, 0, pn, 260, &context) == 0);
    regression_ack(flow, 2, 2, 2, 0, 270);
    ok(test_last_feedback.has_pending && test_last_feedback.oldest_pending_pn == 1 &&
       test_last_feedback.oldest_pending_sent_at == 210);
    /* Retired explicit submissions must not be resurrected by another group correction. */
    regression_ack(flow, 1, 1, 1, 0, 280);
    ok(quicly_flexicast_mark_submitted(flow, 0, 1, 290, &context) == 0);
    regression_ack(flow, 1, 2, 2, 0, 300);
    ok(!test_last_feedback.has_pending);
    quicly_flexicast_flow_free(flow);
}

static void test_sparse_control_and_member_lifecycle(void)
{
    uint8_t secret[32] = {0x33}, packet[1300];
    size_t size, acked, lost, completed, pending, num_ranges = 0;
    uint64_t pn, received_pn, history_lb = 0, ecn_counts[3] = {0};
    int64_t largest_at = 0;
    const quicly_range_t *ranges = NULL;
    ptls_iovec_t payload;
    quicly_flexicast_member_stats_t stats;

    /* test receive state borrowing and history_lower_bound updates */
    quicly_flexicast_flow_t *tx = create_flow_at(2000, secret, 50);
    quicly_flexicast_flow_t *rx = create_flow_at(2000, secret, 50);
    ok(quicly_flexicast_attach(tx, 1, 100) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_get_receive_state(rx, &ranges, &num_ranges, &history_lb, &largest_at, ecn_counts) == QUICLY_FLEXICAST_OK);
    ok(num_ranges == 0 && history_lb == 50 && largest_at == 0);
    for (size_t i = 0; i != 132; ++i) {
        regression_send(tx, packet, sizeof(packet), &size, &pn, 100 + (int64_t)i);
        if (i % 2 == 0)
            ok(quicly_flexicast_receive_datagram(rx, packet, size, &payload, &received_pn, 3, 200 + (int64_t)i) == 0);
    }
    ok(quicly_flexicast_get_receive_state(rx, &ranges, &num_ranges, &history_lb, &largest_at, ecn_counts) == QUICLY_FLEXICAST_OK);
    ok(num_ranges == 66 && history_lb == 50 && largest_at == 330 && ecn_counts[2] == 66);
    quicly_flexicast_ack_sent(rx);
    ok(quicly_flexicast_get_receive_state(rx, &ranges, &num_ranges, &history_lb, &largest_at, ecn_counts) == QUICLY_FLEXICAST_OK);
    ok(num_ranges == QUICLY_MAX_ACK_BLOCKS && history_lb == ranges[0].start && history_lb > 50);
    quicly_flexicast_flow_free(rx);
    quicly_flexicast_flow_free(tx);

    /* test ack_frame flags, deferred loss commit, and detach cleanup */
    test_flexicast_cc_t cc;
    quicly_flexicast_flow_t *flow = create_cc_flow(2001, secret, &cc);
    ok(quicly_flexicast_attach(flow, 1, 100) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_attach(flow, 2, 100) == QUICLY_FLEXICAST_OK);
    for (int i = 0; i != 6; ++i)
        regression_send(flow, packet, sizeof(packet), &size, &pn, 100 + i * 10);

    quicly_ack_frame_t ack = {.largest_acknowledged = 5, .smallest_acknowledged = 5, .ack_block_lengths = {1}};
    ok(quicly_flexicast_ack_frame(flow, 1, &ack, 0x80u, &acked, &lost, &completed, 200) == QUICLY_FLEXICAST_ERROR_INVALID);
    ok(quicly_flexicast_ack_frame(
           flow, 1, &ack, QUICLY_FLEXICAST_ACK_OMIT_RTT | QUICLY_FLEXICAST_ACK_OMIT_DELIVERY_RATE | QUICLY_FLEXICAST_ACK_DEFER_LOSS,
           &acked, &lost, &completed, 200) == QUICLY_FLEXICAST_OK);
    ok(acked == 1 && lost == 0 && completed == 0);
    ok(quicly_flexicast_get_member_stats(flow, 1, &stats) == QUICLY_FLEXICAST_OK);
    ok(stats.latest_rtt_msec == 0 && test_last_feedback.latest_rtt_msec == 0 && test_last_feedback.delivery_rate_sample_epoch == 0);

    /* commit loss only from pn 1..2, leaving pn 0 unresolved below coverage */
    ok(quicly_flexicast_commit_ack_loss(flow, 1, 1, 5, &lost, &completed, 205) == QUICLY_FLEXICAST_OK);
    ok(lost == 2 && completed == 0);
    ok(quicly_flexicast_ack_packet(flow, 2, 0, &(int){0}, 205) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_get_pending_members(flow, 0, &pending) == QUICLY_FLEXICAST_OK && pending == 1);
    ok(quicly_flexicast_detach(flow, 1, 206) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_get_pending_members(flow, 0, &pending) == QUICLY_FLEXICAST_ERROR_NOT_FOUND);

    /* test suspend, resume, reset_member_path, and note_member_feedback */
    regression_ack(flow, 2, 5, 5, 0, 210);
    ok(quicly_flexicast_get_member_stats(flow, 2, &stats) == QUICLY_FLEXICAST_OK && stats.latest_rtt_msec > 0);
    uint64_t epoch_before = stats.feedback_epoch;
    ok(quicly_flexicast_note_member_feedback(flow, 2, 210) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_get_member_stats(flow, 2, &stats) == QUICLY_FLEXICAST_OK && stats.feedback_epoch == epoch_before);
    ok(quicly_flexicast_note_member_feedback(flow, 2, 220) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_get_member_stats(flow, 2, &stats) == QUICLY_FLEXICAST_OK);
    ok(stats.feedback_epoch == epoch_before + 1 && stats.last_feedback_at == 220 && test_last_feedback.acked_packets == 0);

    regression_send(flow, packet, sizeof(packet), &size, &pn, 225); /* pn 6 sent before suspend/reset */
    uint64_t pre_suspend_pn;
    regression_send(flow, packet, sizeof(packet), &size, &pre_suspend_pn, 226); /* pn 7 retired via abandon while suspended */
    uint64_t pre_suspend_ack_pn;
    regression_send(flow, packet, sizeof(packet), &size, &pre_suspend_ack_pn,
                    227); /* pn 8 retired via ack_packet while suspended */
    ok(quicly_flexicast_suspend(flow, 2, 230) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_num_members(flow) == 0);
    ok(quicly_flexicast_note_member_feedback(flow, 2, 235) == QUICLY_FLEXICAST_ERROR_NOT_FOUND);
    /* suspended members can still retire pre-suspension packets via ack_frame (flags = 0), ack_packet, and abandon_datagram */
    ack = (quicly_ack_frame_t){.largest_acknowledged = 4, .smallest_acknowledged = 4, .ack_block_lengths = {1}};
    ok(quicly_flexicast_ack_frame(flow, 2, &ack, 0, &acked, &lost, &completed, 235) == QUICLY_FLEXICAST_OK);
    ok(acked == 1);
    int abandoned_complete = 0, acked_complete = 0;
    ok(quicly_flexicast_abandon_datagram(flow, 2, pre_suspend_pn, &abandoned_complete) == QUICLY_FLEXICAST_OK &&
       abandoned_complete);
    ok(quicly_flexicast_ack_packet(flow, 2, pre_suspend_ack_pn, &acked_complete, 236) == QUICLY_FLEXICAST_OK && acked_complete);

    /* resume resets path baselines and suppresses old-route samples and CC ACK counts below path_sample_floor */
    ok(quicly_flexicast_resume(flow, 2, 240) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_num_members(flow) == 1);
    ok(quicly_flexicast_get_member_stats(flow, 2, &stats) == QUICLY_FLEXICAST_OK && stats.latest_rtt_msec == 0);
    uint64_t cc_events_before = cc.feedback_events;
    regression_ack(flow, 2, 6, 6, 0, 250);
    ok(quicly_flexicast_get_member_stats(flow, 2, &stats) == QUICLY_FLEXICAST_OK);
    /* pre-reset packet 6 still increments lifetime delivered_packets without feeding new-route CC growth */
    ok(stats.latest_rtt_msec == 0 && cc.feedback_events == cc_events_before);
    regression_send(flow, packet, sizeof(packet), &size, &pn, 260); /* pn 9 on new route */
    regression_ack(flow, 2, pn, pn, 0, 275);
    ok(quicly_flexicast_get_member_stats(flow, 2, &stats) == QUICLY_FLEXICAST_OK && stats.latest_rtt_msec == 15);
    ok(cc.feedback_events == cc_events_before + 1 && test_last_feedback.acked_packets == 1);

    quicly_flexicast_flow_free(flow);
}

static int reject_add_cc_enabled;
static int reject_add_on_member_added(quicly_flexicast_cc_t *cc, uint64_t member_id, int64_t now)
{
    (void)cc;
    (void)member_id;
    (void)now;
    return reject_add_cc_enabled ? -1 : 0;
}

static void test_sparse_control_regressions(void)
{
    uint8_t secret[32] = {0x44}, packet[1300];
    size_t size, acked, lost, completed, pending;
    uint64_t pn;
    quicly_flexicast_member_stats_t stats;
    quicly_flexicast_send_context_t ctx = provenance_context(500000, 1, 0);
    test_flexicast_cc_t cc;

    /* deferred loss + commit_ack_loss preserves in-progress delivery-rate buckets */
    quicly_flexicast_flow_t *flow = create_cc_flow(2002, secret, &cc);
    ok(quicly_flexicast_attach(flow, 1, 100) == QUICLY_FLEXICAST_OK);
    for (int step = 0; step != 3; ++step) {
        for (int j = 0; j != 4; ++j)
            provenance_send(flow, 100 + step * 50 + j * 5, &ctx, &size);
        uint64_t first = (uint64_t)step * 4, last = first + 3;
        quicly_ack_frame_t ack = {.largest_acknowledged = last, .smallest_acknowledged = first, .ack_block_lengths = {4}};
        ok(quicly_flexicast_ack_frame(flow, 1, &ack, QUICLY_FLEXICAST_ACK_DEFER_LOSS, &acked, &lost, &completed, 130 + step * 50) ==
           QUICLY_FLEXICAST_OK);
        /* duplicate OMIT_DELIVERY_RATE frame does not wipe the active bucket */
        ok(quicly_flexicast_ack_frame(flow, 1, &ack, QUICLY_FLEXICAST_ACK_OMIT_DELIVERY_RATE | QUICLY_FLEXICAST_ACK_DEFER_LOSS,
                                      &acked, &lost, &completed, 131 + step * 50) == QUICLY_FLEXICAST_OK);
        ok(quicly_flexicast_commit_ack_loss(flow, 1, 0, last, &lost, &completed, 132 + step * 50) == QUICLY_FLEXICAST_OK);
        ok(lost == 0);
    }
    ok(quicly_flexicast_get_member_stats(flow, 1, &stats) == QUICLY_FLEXICAST_OK);
    ok(stats.delivery_rate_bytes_per_second > 0 && test_last_feedback.delivery_rate_sample_epoch == 1);

    /* reset_member_path hides stale sample epochs until fresh samples complete and isolates old-route packets */
    uint64_t old_rate_epoch = test_last_feedback.delivery_rate_sample_epoch;
    uint64_t old_pn_lost = provenance_send(flow, 300, &ctx, &size); /* pn 12: lost on old route */
    uint64_t old_pn_late = provenance_send(flow, 305, &ctx, &size); /* pn 13: delayed on old route */
    ok(quicly_flexicast_reset_member_path(flow, 1, 310) == QUICLY_FLEXICAST_OK);

    /* untracked new-route packet before bucket completion reports zero rate/RTT */
    uint64_t new_pn0 = provenance_send(flow, 320, &ctx, &size); /* pn 14 */
    ok(quicly_flexicast_mark_submitted(flow, 0, new_pn0, 0, NULL) == QUICLY_FLEXICAST_OK);
    regression_ack(flow, 1, new_pn0, new_pn0, 0, 330);
    ok(test_last_feedback.delivery_rate_sample_epoch == 0 && test_last_feedback.latest_rtt_msec == 0);

    /* establish clean new-route clock (retiring old_pn_lost without CC loss) and span ACK across old_pn_late + new_pn2 */
    uint64_t new_pn1 = provenance_send(flow, 340, &ctx, &size); /* pn 15 retires pn 12 */
    quicly_ack_frame_t ack1 = {.largest_acknowledged = new_pn1, .smallest_acknowledged = new_pn1, .ack_block_lengths = {1}};
    ok(quicly_flexicast_ack_frame(flow, 1, &ack1, 0, &acked, &lost, &completed, 350) == QUICLY_FLEXICAST_OK);
    ok(acked == 1 && lost == 1 && test_last_feedback.lost_packets == 0);
    ok(quicly_flexicast_get_pending_members(flow, old_pn_lost, &pending) == QUICLY_FLEXICAST_ERROR_NOT_FOUND);
    ok(test_last_feedback.latest_rtt_msec == 10);
    uint64_t new_pn2 = provenance_send(flow, 360, &ctx, &size); /* pn 16 */
    quicly_ack_frame_t span = {
        .largest_acknowledged = new_pn2, .smallest_acknowledged = old_pn_late, .ack_block_lengths = {new_pn2 - old_pn_late + 1}};
    ok(quicly_flexicast_ack_frame(flow, 1, &span, 0, &acked, &lost, &completed, 370) == QUICLY_FLEXICAST_OK);
    ok(acked == 2 && lost == 0 && test_last_feedback.acked_packets == 1 &&
       test_last_feedback.delivery_rate_sample_epoch == old_rate_epoch + 1);

    uint64_t new_pn3 = provenance_send(flow, 380, &ctx, &size); /* pn 17 closes the [350..370] bucket */
    regression_ack(flow, 1, new_pn3, new_pn3, 0, 390);
    ok(test_last_feedback.delivery_rate_sample_epoch == old_rate_epoch + 2);
    ok((test_last_feedback.delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_VALID) != 0);
    quicly_flexicast_flow_free(flow);

    /* suspend followed by attach preserves loss_cursor so pre-suspend packets retire cleanly */
    flow = create_cc_flow(2003, secret, &cc);
    ok(quicly_flexicast_attach(flow, 1, 100) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_attach(flow, 2, 100) == QUICLY_FLEXICAST_OK);
    regression_send(flow, packet, sizeof(packet), &size, &pn, 100);
    ok(quicly_flexicast_ack_packet(flow, 2, 0, &(int){0}, 105) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_suspend(flow, 1, 110) == QUICLY_FLEXICAST_OK);
    for (int i = 0; i != 3; ++i)
        regression_send(flow, packet, sizeof(packet), &size, &pn, 120 + i);
    ok(quicly_flexicast_attach(flow, 1, 130) == QUICLY_FLEXICAST_OK);
    regression_send(flow, packet, sizeof(packet), &size, &pn, 140);
    regression_ack(flow, 1, 4, 4, 0, 150);
    ok(quicly_flexicast_get_pending_members(flow, 0, &pending) == QUICLY_FLEXICAST_ERROR_NOT_FOUND);
    quicly_flexicast_flow_free(flow);

    /* validate loss threshold < send window, exclusive CC binding, and borrowed CC cleanup on flow_free */
    quicly_flexicast_cc_config_t small_cc_cfg = {
        .maximum_members = 2, .startup_rate_bytes_per_second = 50000, .maximum_datagram_size = 1200};
    quicly_flexicast_cc_t *borrowed_cc = quicly_flexicast_cc_new_multicast(&small_cc_cfg, 100);
    quicly_flexicast_config_t invalid_cfg = {
        .flow_id = make_test_flow_id(2004),
        .cipher_suite = &ptls_openssl_aes128gcmsha256,
        .crypto_engine = &quicly_default_crypto_engine,
        .traffic_secret = ptls_iovec_init(secret, sizeof(secret)),
        .packet_reordering_threshold = QUICLY_FLEXICAST_SENT_WINDOW,
    };
    ok(quicly_flexicast_flow_create(&flow, &invalid_cfg) == QUICLY_FLEXICAST_ERROR_INVALID);
    invalid_cfg.packet_reordering_threshold = QUICLY_FLEXICAST_SENT_WINDOW - 1;
    invalid_cfg.max_members = 4;
    invalid_cfg.cc = borrowed_cc;
    ok(quicly_flexicast_flow_create(&flow, &invalid_cfg) == QUICLY_FLEXICAST_ERROR_MEMBER_LIMIT);
    invalid_cfg.max_members = 2;
    quicly_flexicast_flow_t *flow_a = NULL, *flow_b = NULL;
    ok(quicly_flexicast_flow_create(&flow_a, &invalid_cfg) == QUICLY_FLEXICAST_OK);
    invalid_cfg.flow_id = make_test_flow_id(2005);
    /* concurrent attachment of one controller to two flows is rejected */
    ok(quicly_flexicast_flow_create(&flow_b, &invalid_cfg) == QUICLY_FLEXICAST_ERROR_INVALID);
    ok(quicly_flexicast_attach(flow_a, 10, 100) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_attach(flow_a, 20, 100) == QUICLY_FLEXICAST_OK);
    /* freeing flow_a unbinds borrowed_cc and resets its epoch so flow_b can reuse it cleanly */
    quicly_flexicast_flow_free(flow_a);
    quicly_flexicast_cc_output_t borrowed_out;
    quicly_flexicast_cc_get_output(borrowed_cc, &borrowed_out);
    ok(borrowed_out.limiting_member_id == 0 && borrowed_out.next_timeout == INT64_MAX);
    ok(quicly_flexicast_flow_create(&flow_b, &invalid_cfg) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_attach(flow_b, 30, 110) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_attach(flow_b, 40, 110) == QUICLY_FLEXICAST_OK);
    quicly_flexicast_flow_free(flow_b);
    quicly_flexicast_cc_free_multicast(borrowed_cc);

    /* suspended or re-attached members do not stall active receivers at the 2048-slot ring wrap */
    for (int reattach_before_wrap = 0; reattach_before_wrap != 2; ++reattach_before_wrap) {
        flow = create_flow(2006 + (uint64_t)reattach_before_wrap, secret);
        ok(quicly_flexicast_attach(flow, 1, 100) == QUICLY_FLEXICAST_OK);
        ok(quicly_flexicast_attach(flow, 2, 100) == QUICLY_FLEXICAST_OK);
        regression_send(flow, packet, sizeof(packet), &size, &pn, 100);
        ok(quicly_flexicast_ack_packet(flow, 2, pn, &(int){0}, 101) == QUICLY_FLEXICAST_OK);
        ok(quicly_flexicast_suspend(flow, 1, 102) == QUICLY_FLEXICAST_OK);
        int wrap_ok = 1;
        for (size_t step = 1; step <= QUICLY_FLEXICAST_SENT_WINDOW + 4; ++step) {
            if (reattach_before_wrap && step == QUICLY_FLEXICAST_SENT_WINDOW - 1)
                wrap_ok &= quicly_flexicast_attach(flow, 1, 200) == QUICLY_FLEXICAST_OK;
            wrap_ok &= quicly_flexicast_send_datagram(flow, ptls_iovec_init("x", 1), packet, sizeof(packet), &size, &pn,
                                                      100 + (int64_t)step) == QUICLY_FLEXICAST_OK;
            wrap_ok &= quicly_flexicast_ack_packet(flow, 2, pn, &(int){0}, 101 + (int64_t)step) == QUICLY_FLEXICAST_OK;
        }
        ok(wrap_ok);
        ok(quicly_flexicast_get_member_stats(flow, 1, &stats) == QUICLY_FLEXICAST_OK && stats.lost_packets == 1);
        quicly_flexicast_flow_free(flow);
    }

    /* continuously active unacknowledged member still enforces SEND_WINDOW at wrap */
    flow = create_flow(2008, secret);
    ok(quicly_flexicast_attach(flow, 1, 100) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_attach(flow, 2, 100) == QUICLY_FLEXICAST_OK);
    for (size_t step = 0; step != QUICLY_FLEXICAST_SENT_WINDOW; ++step) {
        regression_send(flow, packet, sizeof(packet), &size, &pn, 100 + (int64_t)step);
        ok(quicly_flexicast_ack_packet(flow, 2, pn, &(int){0}, 101 + (int64_t)step) == QUICLY_FLEXICAST_OK);
    }
    ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init("x", 1), packet, sizeof(packet), &size, &pn, 3000) ==
       QUICLY_FLEXICAST_ERROR_SEND_WINDOW);
    quicly_flexicast_flow_free(flow);

    /* failed path reset suspends the member so flow and controller stay consistent */
    static quicly_flexicast_cc_type_t reject_add_type = {
        .name = "reject-add",
        .on_member_added = reject_add_on_member_added,
    };
    quicly_flexicast_cc_t custom_cc = {0};
    quicly_flexicast_cc_config_t custom_cc_cfg = {.maximum_members = 4};
    ok(quicly_flexicast_cc_init(&custom_cc, &reject_add_type, &custom_cc_cfg) == 0);
    invalid_cfg.flow_id = make_test_flow_id(2009);
    invalid_cfg.cc = &custom_cc;
    reject_add_cc_enabled = 0;
    ok(quicly_flexicast_flow_create(&flow, &invalid_cfg) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_attach(flow, 7, 100) == QUICLY_FLEXICAST_OK && quicly_flexicast_num_members(flow) == 1);
    reject_add_cc_enabled = 1;
    ok(quicly_flexicast_reset_member_path(flow, 7, 110) == QUICLY_FLEXICAST_ERROR_MEMBER_LIMIT);
    ok(quicly_flexicast_num_members(flow) == 0);
    ok(quicly_flexicast_attach(flow, 7, 120) == QUICLY_FLEXICAST_ERROR_MEMBER_LIMIT);
    reject_add_cc_enabled = 0;
    ok(quicly_flexicast_attach(flow, 7, 130) == QUICLY_FLEXICAST_OK && quicly_flexicast_num_members(flow) == 1);
    quicly_flexicast_flow_free(flow);

    /* in-place ack_delay updates support live changes, 0 ms immediate ACK, and clamp to QUICLY_LOCAL_MAX_ACK_DELAY */
    quicly_flexicast_flow_t *tx_delay = create_flow(2010, secret), *rx_delay = create_flow(2010, secret);
    ptls_iovec_t rx_payload;
    uint64_t rx_pn;
    ok(quicly_flexicast_set_ack_delay(NULL, 10) == QUICLY_FLEXICAST_ERROR_INVALID);
    ok(quicly_flexicast_attach(tx_delay, 1, 100) == QUICLY_FLEXICAST_OK);
    regression_send(tx_delay, packet, sizeof(packet), &size, &pn, 100);
    ok(quicly_flexicast_receive_datagram(rx_delay, packet, size, &rx_payload, &rx_pn, 0, 100) == QUICLY_FLEXICAST_OK);
    quicly_flexicast_ack_sent(rx_delay);
    regression_send(tx_delay, packet, sizeof(packet), &size, &pn, 110);
    ok(quicly_flexicast_receive_datagram(rx_delay, packet, size, &rx_payload, &rx_pn, 0, 110) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_get_ack_deadline(rx_delay) == 110 + QUICLY_LOCAL_MAX_ACK_DELAY &&
       !quicly_flexicast_ack_is_due(rx_delay, 115));
    ok(quicly_flexicast_set_ack_delay(rx_delay, 5) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_get_ack_deadline(rx_delay) == 115 && quicly_flexicast_ack_is_due(rx_delay, 115));
    quicly_flexicast_ack_sent(rx_delay);
    ok(quicly_flexicast_set_ack_delay(rx_delay, 0) == QUICLY_FLEXICAST_OK);
    regression_send(tx_delay, packet, sizeof(packet), &size, &pn, 120);
    ok(quicly_flexicast_receive_datagram(rx_delay, packet, size, &rx_payload, &rx_pn, 0, 120) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_get_ack_deadline(rx_delay) == 120 && quicly_flexicast_ack_is_due(rx_delay, 120));
    ok(quicly_flexicast_set_ack_delay(rx_delay, QUICLY_LOCAL_MAX_ACK_DELAY + 50) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_get_ack_deadline(rx_delay) == 120 + QUICLY_LOCAL_MAX_ACK_DELAY);
    ok(quicly_flexicast_set_ack_delay(rx_delay, PTLS_QUICINT_MAX + 1) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_get_ack_deadline(rx_delay) == 120 + QUICLY_LOCAL_MAX_ACK_DELAY);
    ok(quicly_flexicast_set_ack_delay(rx_delay, UINT64_MAX) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_get_ack_deadline(rx_delay) == 120 + QUICLY_LOCAL_MAX_ACK_DELAY);
    quicly_flexicast_flow_free(rx_delay);
    quicly_flexicast_flow_free(tx_delay);

    /* later APP_LIMITED or HOST_LIMITED sends do not taint an earlier completed send interval */
    flow = create_cc_flow(2011, secret, &cc);
    ok(quicly_flexicast_attach(flow, 1, 100) == QUICLY_FLEXICAST_OK);
    quicly_flexicast_send_context_t app_limited = provenance_context(500000, 1, QUICLY_FLEXICAST_SAMPLE_APP_LIMITED);
    provenance_send(flow, 100, &ctx, &size); /* pn 0 */
    regression_ack(flow, 1, 0, 0, 0, 110);
    provenance_send(flow, 120, &ctx, &size);         /* pn 1 */
    regression_ack(flow, 1, 1, 1, 0, 130);           /* bucket spans [100, 120] */
    provenance_send(flow, 160, &app_limited, &size); /* pn 2 sent after [100, 120] ended, before closing ACK arrives */
    regression_ack(flow, 1, 2, 2, 0, 170);           /* closes [100, 120] */
    ok(test_last_feedback.delivery_rate_sample_epoch == 1);
    ok((test_last_feedback.delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_APP_LIMITED) == 0);
    provenance_send(flow, 180, &ctx, &size); /* pn 3 */
    regression_ack(flow, 1, 3, 3, 0, 190);   /* closes [120, 160], which contains pn 2 */
    ok(test_last_feedback.delivery_rate_sample_epoch == 2);
    ok((test_last_feedback.delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_APP_LIMITED) != 0);
    quicly_flexicast_flow_free(flow);

    /* cumulative ACK_ECN straddling reset_member_path does not penalize the new route unless CE exceeds old-route packets */
    quicly_flexicast_cc_config_t ecn_cc_cfg = {.startup_rate_bytes_per_second = 100000, .feedback_timeout_msec = 300};
    quicly_flexicast_cc_t *ecn_cc = quicly_flexicast_cc_new_multicast(&ecn_cc_cfg, 100);
    ok(ecn_cc != NULL);
    quicly_flexicast_config_t many_cfg = {.flow_id = make_test_flow_id(2013),
                                          .cipher_suite = &ptls_openssl_aes128gcmsha256,
                                          .crypto_engine = &quicly_default_crypto_engine,
                                          .traffic_secret = ptls_iovec_init(secret, ptls_openssl_aes128gcmsha256.hash->digest_size),
                                          .max_members = 4,
                                          .cc = ecn_cc,
                                          .now = 100};
    ok(quicly_flexicast_flow_create(&flow, &many_cfg) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_attach(flow, 1, 100) == QUICLY_FLEXICAST_OK);
    regression_send(flow, packet, sizeof(packet), &size, &pn, 100); /* pn 0 marked on old route */
    ok(quicly_flexicast_reset_member_path(flow, 1, 110) == QUICLY_FLEXICAST_OK);
    regression_send(flow, packet, sizeof(packet), &size, &pn, 120); /* pn 1 unmarked on new route */
    quicly_ack_frame_t straddle_ack = {.largest_acknowledged = 1, .smallest_acknowledged = 0, .ack_block_lengths = {2}};
    straddle_ack.ecn_counts[2] = 1;
    ok(quicly_flexicast_ack_frame(flow, 1, &straddle_ack, 0, NULL, NULL, NULL, 130) == QUICLY_FLEXICAST_OK);
    quicly_flexicast_cc_output_t ecn_out;
    quicly_flexicast_cc_get_flow_output(flow, &ecn_out);
    uint64_t rate_after_straddle = ecn_out.rate_bytes_per_second;
    ok(rate_after_straddle >= 100000 && (ecn_out.reason & QUICLY_FLEXICAST_CC_REASON_ECN) == 0);
    regression_send(flow, packet, sizeof(packet), &size, &pn, 140); /* pn 2 marked on new route */
    quicly_ack_frame_t new_ce_ack = {.largest_acknowledged = 2, .smallest_acknowledged = 0, .ack_block_lengths = {3}};
    new_ce_ack.ecn_counts[2] = 2;
    ok(quicly_flexicast_ack_frame(flow, 1, &new_ce_ack, 0, NULL, NULL, NULL, 150) == QUICLY_FLEXICAST_OK);
    quicly_flexicast_cc_get_flow_output(flow, &ecn_out);
    ok(ecn_out.rate_bytes_per_second < rate_after_straddle && (ecn_out.reason & QUICLY_FLEXICAST_CC_REASON_ECN) != 0);
    quicly_flexicast_flow_free(flow);
    quicly_flexicast_cc_free_multicast(ecn_cc);

    /* repeated old ACK block must not drain ECN credit of a lost old packet or mask a genuine new-route CE mark */
    ecn_cc = quicly_flexicast_cc_new_multicast(&ecn_cc_cfg, 100);
    ok(ecn_cc != NULL);
    many_cfg.flow_id = make_test_flow_id(2014);
    many_cfg.max_members = 4;
    many_cfg.cc = ecn_cc;
    ok(quicly_flexicast_flow_create(&flow, &many_cfg) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_attach(flow, 1, 100) == QUICLY_FLEXICAST_OK);
    regression_send(flow, packet, sizeof(packet), &size, &pn, 100); /* pn 0 delivered unmarked */
    quicly_ack_frame_t ack0 = {.largest_acknowledged = 0, .smallest_acknowledged = 0, .ack_block_lengths = {1}};
    ok(quicly_flexicast_ack_frame(flow, 1, &ack0, 0, NULL, NULL, NULL, 105) == QUICLY_FLEXICAST_OK);
    regression_send(flow, packet, sizeof(packet), &size, &pn, 110); /* pn 1 CE-marked on old route, delayed */
    regression_send(flow, packet, sizeof(packet), &size, &pn, 112); /* pn 2 unmarked */
    regression_send(flow, packet, sizeof(packet), &size, &pn, 114); /* pn 3 unmarked */
    regression_send(flow, packet, sizeof(packet), &size, &pn, 116); /* pn 4 unmarked */
    quicly_ack_frame_t gap_ack = {
        .largest_acknowledged = 4, .smallest_acknowledged = 0, .num_gaps = 1, .ack_block_lengths = {3, 1}, .gaps = {1}};
    ok(quicly_flexicast_ack_frame(flow, 1, &gap_ack, 0, NULL, NULL, NULL, 120) == QUICLY_FLEXICAST_OK); /* declares pn 1 lost */
    ok(quicly_flexicast_reset_member_path(flow, 1, 130) == QUICLY_FLEXICAST_OK);
    regression_send(flow, packet, sizeof(packet), &size, &pn, 140); /* pn 5 CE-marked on new route */
    quicly_ack_frame_t repeat_old_ack = {
        .largest_acknowledged = 5, .smallest_acknowledged = 0, .num_gaps = 1, .ack_block_lengths = {4, 1}, .gaps = {1}};
    repeat_old_ack.ecn_counts[2] = 1;
    ok(quicly_flexicast_ack_frame(flow, 1, &repeat_old_ack, 0, NULL, NULL, NULL, 150) == QUICLY_FLEXICAST_OK);
    quicly_flexicast_cc_get_flow_output(flow, &ecn_out);
    ok(ecn_out.rate_bytes_per_second == 85000 && (ecn_out.reason & QUICLY_FLEXICAST_CC_REASON_ECN) != 0);
    /* delayed old-route pn 1 arriving later preserves its credit and does not cut the new route */
    regression_send(flow, packet, sizeof(packet), &size, &pn, 500); /* pn 6 unmarked after ECN cooldown */
    quicly_ack_frame_t late_old_ce = {.largest_acknowledged = 6, .smallest_acknowledged = 0, .ack_block_lengths = {7}};
    late_old_ce.ecn_counts[2] = 2;
    ok(quicly_flexicast_ack_frame(flow, 1, &late_old_ce, 0, NULL, NULL, NULL, 510) == QUICLY_FLEXICAST_OK);
    quicly_flexicast_cc_get_flow_output(flow, &ecn_out);
    ok(ecn_out.rate_bytes_per_second > 85000 && (ecn_out.reason & QUICLY_FLEXICAST_CC_REASON_ECN) == 0);
    quicly_flexicast_flow_free(flow);
    quicly_flexicast_cc_free_multicast(ecn_cc);
}

static void test_pacer_arithmetic(void)
{
    static const struct {
        uint64_t rate, elapsed, remainder, divisor, cap, credit, residual;
    } vectors[] = {
        {UINT64_C(10000), UINT64_C(123), UINT64_C(7), UINT64_C(3000), UINT64_C(10000), UINT64_C(410), UINT64_C(7)},
        {UINT64_C(1), UINT64_C(499), UINT64_C(1), UINT64_C(1000), UINT64_C(10), UINT64_C(0), UINT64_C(500)},
        {UINT64_C(18446744073709551615), UINT64_C(1000), UINT64_C(0), UINT64_C(4294967295000), UINT64_C(18446744073709551615),
         UINT64_C(4294967297), UINT64_C(0)},
        {UINT64_C(18446744073709551615), UINT64_C(18446744073709551615), UINT64_C(123), UINT64_C(4294967295000),
         UINT64_C(18446744073709551615), UINT64_C(18446744073709551615), UINT64_C(0)},
        {UINT64_C(9223372036854775815), UINT64_C(3), UINT64_C(87), UINT64_C(4000000000000), UINT64_C(18446744073709551615),
         UINT64_C(6917529), UINT64_C(110564327532)},
        {UINT64_C(7), UINT64_C(1000), UINT64_C(999), UINT64_C(1000), UINT64_C(7), UINT64_C(7), UINT64_C(0)},
        {UINT64_C(0), UINT64_C(10000), UINT64_C(999), UINT64_C(1000), UINT64_C(10), UINT64_C(0), UINT64_C(999)},
    };
    for (size_t i = 0; i != PTLS_ELEMENTSOF(vectors); ++i) {
        uint64_t residual = UINT64_MAX;
        ok(pacer_credit(vectors[i].rate, vectors[i].elapsed, vectors[i].remainder, vectors[i].divisor, vectors[i].cap, &residual) ==
           vectors[i].credit);
        ok(residual == vectors[i].residual);
    }
    quicly_flexicast_pacer_t pacer = {
        .rate_numerator = UINT64_MAX, .rate_divisor = UINT32_MAX, .burst_bytes = UINT64_MAX, .last_refill_at = 0};
    /* A large deficit exercises the portable fallback and the native wide division. */
    ok(quicly_flexicast_pacer_ready_at(&pacer, NULL, UINT64_MAX, 0) == INT64_C(4294967295000));
    pacer = (quicly_flexicast_pacer_t){.rate_numerator = 1000, .rate_divisor = 1, .burst_bytes = 10, .last_refill_at = INT64_MIN};
    ok(quicly_flexicast_pacer_ready_at(&pacer, NULL, 1, INT64_MIN) == INT64_MIN + 1);
    pacer.last_refill_at = INT64_MAX - 1;
    ok(quicly_flexicast_pacer_ready_at(&pacer, NULL, 2, INT64_MAX - 1) == INT64_MAX);
    pacer =
        (quicly_flexicast_pacer_t){.rate_numerator = 1, .rate_divisor = 1, .burst_bytes = UINT64_MAX, .last_refill_at = INT64_MIN};
    ok(quicly_flexicast_pacer_ready_at(&pacer, NULL, UINT64_C(9223372036854776), INT64_MIN) == 192);
    quicly_flexicast_pacer_t disabled = {0};
    pacer.tokens = 10;
    ok(quicly_flexicast_pacer_available(&pacer, &disabled) == 10);
    ok(quicly_flexicast_pacer_ready_at(&pacer, &disabled, 1, INT64_MIN) == INT64_MIN);
}

static void test_flexicast_pacer_and_ingress(void)
{
    /* Zero is a valid timestamp; fractional credit shortens the next wait. */
    quicly_flexicast_pacer_t portable;
    quicly_flexicast_pacer_init(&portable);
    quicly_flexicast_pacer_update(&portable, 1, 1, 10, 0);
    quicly_flexicast_pacer_consume(&portable, 10);
    quicly_flexicast_pacer_update(&portable, 1, 1, 10, 500);
    ok(portable.tokens == 0 && portable.remainder == 500);
    ok(quicly_flexicast_pacer_ready_at(&portable, NULL, 1, 500) == 1000);
    ok(quicly_flexicast_pacer_ready_at(&portable, NULL, 11, 500) == INT64_MAX);
    quicly_flexicast_pacer_update(&portable, 1, 1, 10, INT64_C(1000000000000));
    ok(portable.tokens == 10 && portable.remainder == 0);
    quicly_flexicast_pacer_update(&portable, UINT64_MAX, UINT32_MAX, UINT64_MAX, INT64_C(1000000000000));
    quicly_flexicast_pacer_consume(&portable, UINT64_MAX);
    quicly_flexicast_pacer_update(&portable, UINT64_MAX, UINT32_MAX, UINT64_MAX, INT64_C(1000000001000));
    ok(portable.tokens == UINT64_C(4294967297));
    /* pacer burst calculation and fractional rate refill */
    ok(quicly_flexicast_pacer_calc_burst(100000, 0, 1200, 0) == 4800);
    ok(quicly_flexicast_pacer_calc_burst(100000, 100000, 1200, 0) == 12000);
    ok(quicly_flexicast_pacer_calc_burst(50000000, 0, 1200, 0) == 50000);
    ok(quicly_flexicast_pacer_calc_burst(50000000, 0, 1200, 20000) == 20000);

    quicly_flexicast_pacer_t flow_pacer, agg_pacer;
    quicly_flexicast_pacer_init(&flow_pacer);
    quicly_flexicast_pacer_init(&agg_pacer);
    /* 10000 / 3 bytes/sec = 3333.333... bytes/sec = 10/3 bytes/ms */
    quicly_flexicast_pacer_update(&flow_pacer, 10000, 3, 2000, 1000);
    ok(flow_pacer.tokens == 2000 && flow_pacer.rate_bytes_per_second == 3334);
    quicly_flexicast_pacer_consume(&flow_pacer, 2000);
    ok(quicly_flexicast_pacer_available(&flow_pacer, NULL) == 0);
    /* 3 ticks of 100 ms should refill exactly 1000 bytes without losing fractional remainder */
    quicly_flexicast_pacer_update(&flow_pacer, 10000, 3, 2000, 1100);
    quicly_flexicast_pacer_update(&flow_pacer, 10000, 3, 2000, 1200);
    quicly_flexicast_pacer_update(&flow_pacer, 10000, 3, 2000, 1300);
    ok(flow_pacer.tokens == 1000 && flow_pacer.remainder == 0);
    /* ready_at accounts for deficit on both flow and aggregate pacers */
    quicly_flexicast_pacer_update(&agg_pacer, 1000, 1, 1000, 1300);
    quicly_flexicast_pacer_consume(&agg_pacer, 1000);
    ok(quicly_flexicast_pacer_available(&flow_pacer, &agg_pacer) == 0);
    ok(quicly_flexicast_pacer_ready_at(&flow_pacer, NULL, 1000, 1300) == 1300);
    ok(quicly_flexicast_pacer_ready_at(&flow_pacer, &agg_pacer, 500, 1300) == 1800);
    /* zero rate with deficit is never ready */
    quicly_flexicast_pacer_update(&flow_pacer, 0, 1, 2000, 1300);
    quicly_flexicast_pacer_consume(&flow_pacer, 1000);
    ok(quicly_flexicast_pacer_ready_at(&flow_pacer, NULL, 1, 1300) == INT64_MAX);
    /* reducing burst capacity to <= current tokens must discard excess fractional credit */
    quicly_flexicast_pacer_t cap_pacer;
    quicly_flexicast_pacer_init(&cap_pacer);
    quicly_flexicast_pacer_update(&cap_pacer, 1, 1, 3, 0);
    quicly_flexicast_pacer_consume(&cap_pacer, 2);
    quicly_flexicast_pacer_update(&cap_pacer, 1, 1, 3, 1999);
    ok(cap_pacer.tokens == 2 && cap_pacer.remainder == 999);
    quicly_flexicast_pacer_update(&cap_pacer, 1, 1, 2, 1999);
    ok(cap_pacer.tokens == 2 && cap_pacer.remainder == 0);
    quicly_flexicast_pacer_consume(&cap_pacer, 2);
    ok(quicly_flexicast_pacer_ready_at(&cap_pacer, NULL, 1, 1999) == 2999);

    /* IPv4 / IPv6 multicast and SSM classification */
    static const uint8_t v4_ssm[4] = {232, 1, 2, 3}, v4_asm[4] = {239, 1, 2, 3}, v4_uni[4] = {192, 0, 2, 1};
    static const uint8_t v6_ssm[16] = {0xff, 0x3e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42, 0x42, 0, 0x64};
    static const uint8_t v6_bad_scope[16] = {0xff, 0x30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t v6_bad_prefix[16] = {0xff, 0x32, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t v6_asm[16] = {0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t v6_uni[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    ok(quicly_flexicast_addr_is_multicast(4, v4_ssm) && quicly_flexicast_addr_is_ssm(4, v4_ssm));
    ok(quicly_flexicast_addr_is_multicast(4, v4_asm) && !quicly_flexicast_addr_is_ssm(4, v4_asm));
    ok(!quicly_flexicast_addr_is_multicast(4, v4_uni) && !quicly_flexicast_addr_is_ssm(4, v4_uni));
    ok(quicly_flexicast_addr_is_multicast(6, v6_ssm) && quicly_flexicast_addr_is_ssm(6, v6_ssm));
    ok(quicly_flexicast_addr_is_multicast(6, v6_bad_scope) && !quicly_flexicast_addr_is_ssm(6, v6_bad_scope));
    ok(quicly_flexicast_addr_is_multicast(6, v6_bad_prefix) && !quicly_flexicast_addr_is_ssm(6, v6_bad_prefix));
    ok(quicly_flexicast_addr_is_multicast(6, v6_asm) && !quicly_flexicast_addr_is_ssm(6, v6_asm));
    ok(!quicly_flexicast_addr_is_multicast(6, v6_uni) && !quicly_flexicast_addr_is_ssm(6, v6_uni));

    /* announce endpoint filling, classification, and native ingress validation */
    quicly_flexicast_flow_id_t fid = quicly_flexicast_flow_id_init("\xfc\x01\x02\x03", 4);
    quicly_flexicast_announce_frame_t ann = {.flow_id = fid, .ip_version = 4};
    ok(quicly_flexicast_classify_announce(&ann) == QUICLY_FLEXICAST_ANNOUNCE_WITHDRAW);
    struct sockaddr_in src4 = {.sin_family = AF_INET}, grp4 = {.sin_family = AF_INET, .sin_port = htons(4433)};
    memcpy(&src4.sin_addr, v4_uni, 4);
    memcpy(&grp4.sin_addr, v4_ssm, 4);
    ok(quicly_flexicast_fill_announce_endpoints(&ann, (const struct sockaddr *)&grp4, (const struct sockaddr *)&src4) ==
       QUICLY_FLEXICAST_OK);
    ok(ann.ip_version == 4 && ann.udp_port == 4433);
    ok(quicly_flexicast_classify_announce(&ann) == QUICLY_FLEXICAST_ANNOUNCE_SSM);
    memcpy(ann.group_ip, v4_asm, 4);
    ok(quicly_flexicast_classify_announce(&ann) == QUICLY_FLEXICAST_ANNOUNCE_INVALID);
    memcpy(ann.group_ip, v4_uni, 4);
    ok(quicly_flexicast_classify_announce(&ann) == QUICLY_FLEXICAST_ANNOUNCE_UNICAST);
    memcpy(ann.group_ip, v4_ssm, 4);

    uint8_t pkt[16] = {0x40, 0xfc, 0x01, 0x02, 0x03, 0x00};
    quicly_flexicast_ingress_meta_t meta = {.ip_version = 4, .destination_port = 4433, .interface_index = 2};
    memcpy(meta.source_ip, v4_uni, 4);
    memcpy(meta.group_ip, v4_ssm, 4);
    ok(quicly_flexicast_validate_native_ingress(&fid, &ann, 2, pkt, sizeof(pkt), &meta));
    ok(quicly_flexicast_validate_native_ingress(&fid, &ann, 0, pkt, sizeof(pkt), &meta));
    ok(!quicly_flexicast_validate_native_ingress(&fid, &ann, 3, pkt, sizeof(pkt), &meta));
    meta.truncated = 1;
    ok(!quicly_flexicast_validate_native_ingress(&fid, &ann, 2, pkt, sizeof(pkt), &meta));
    meta.truncated = 0;
    pkt[0] = 0xc0; /* long header rejected */
    ok(!quicly_flexicast_validate_native_ingress(&fid, &ann, 2, pkt, sizeof(pkt), &meta));
    pkt[0] = 0x40;
    pkt[4] = 0x99; /* wrong flow id rejected */
    ok(!quicly_flexicast_validate_native_ingress(&fid, &ann, 2, pkt, sizeof(pkt), &meta));

    struct sockaddr_in6 src6 = {.sin6_family = AF_INET6}, grp6 = {.sin6_family = AF_INET6, .sin6_port = htons(5544)};
    memcpy(&src6.sin6_addr, v6_uni, 16);
    memcpy(&grp6.sin6_addr, v6_ssm, 16);
    ok(quicly_flexicast_fill_announce_endpoints(&ann, (const struct sockaddr *)&grp6, (const struct sockaddr *)&src4) ==
       QUICLY_FLEXICAST_ERROR_INVALID);
    ok(quicly_flexicast_fill_announce_endpoints(&ann, (const struct sockaddr *)&grp6, (const struct sockaddr *)&src6) ==
       QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_classify_announce(&ann) == QUICLY_FLEXICAST_ANNOUNCE_SSM);
}

typedef struct st_counting_legacy_cc_t {
    quicly_flexicast_cc_t super;
    int active_count;
    size_t add_calls;
    size_t remove_calls;
} counting_legacy_cc_t;

static int counting_legacy_add(quicly_flexicast_cc_t *_cc, uint64_t member_id, int64_t now)
{
    (void)member_id;
    (void)now;
    counting_legacy_cc_t *cc = (void *)_cc;
    ++cc->active_count;
    ++cc->add_calls;
    return 0;
}

static void counting_legacy_remove(quicly_flexicast_cc_t *_cc, uint64_t member_id, int64_t now)
{
    (void)member_id;
    (void)now;
    counting_legacy_cc_t *cc = (void *)_cc;
    --cc->active_count;
    ++cc->remove_calls;
}

static void counting_cc_suspend(quicly_flexicast_cc_t *_cc, uint64_t member_id, int64_t now)
{
    (void)_cc;
    (void)member_id;
    (void)now;
    /* This controller keeps the member registered during suspension. */
}

static void test_reset_full_window_and_legacy_cc(void)
{
    static const struct st_quicly_flexicast_cc_type_t legacy_cc_type = {
        .name = "counting-legacy", .on_member_added = counting_legacy_add, .on_member_removed = counting_legacy_remove};
    counting_legacy_cc_t lcc = {.super = {.type = &legacy_cc_type, .config = {.maximum_members = 4}}};
    uint8_t secret[32] = {0x55}, packet[1300];
    size_t size = 0;
    uint64_t pn = 0;
    quicly_flexicast_config_t cfg = {.flow_id = make_test_flow_id(2099),
                                     .cipher_suite = &ptls_openssl_aes128gcmsha256,
                                     .crypto_engine = &quicly_default_crypto_engine,
                                     .traffic_secret = ptls_iovec_init(secret, sizeof(secret)),
                                     .max_members = 4,
                                     .cc = &lcc.super,
                                     .now = 100};
    quicly_flexicast_flow_t *flow = NULL;
    ok(quicly_flexicast_flow_create(&flow, &cfg) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_attach(flow, 1, 100) == QUICLY_FLEXICAST_OK);
    ok(lcc.active_count == 1 && lcc.add_calls == 1 && lcc.remove_calls == 0);

    /* suspend -> resume -> suspend -> reset -> detach must never duplicate on_member_removed on legacy CC */
    ok(quicly_flexicast_suspend(flow, 1, 110) == QUICLY_FLEXICAST_OK);
    ok(lcc.active_count == 0 && lcc.remove_calls == 1);
    ok(quicly_flexicast_resume(flow, 1, 120) == QUICLY_FLEXICAST_OK);
    ok(lcc.active_count == 1 && lcc.add_calls == 2 && lcc.remove_calls == 1);
    ok(quicly_flexicast_suspend(flow, 1, 130) == QUICLY_FLEXICAST_OK);
    ok(lcc.active_count == 0 && lcc.remove_calls == 2);
    ok(quicly_flexicast_reset_member_path(flow, 1, 135) == QUICLY_FLEXICAST_OK);
    ok(lcc.active_count == 0 && lcc.remove_calls == 2);
    ok(quicly_flexicast_detach(flow, 1, 140) == QUICLY_FLEXICAST_OK);
    ok(lcc.active_count == 0 && lcc.remove_calls == 2);

    /* fill the entire sent window, reset member path, and verify rollover reclaims old-route obligations */
    ok(quicly_flexicast_attach(flow, 2, 200) == QUICLY_FLEXICAST_OK);
    for (size_t i = 0; i != QUICLY_FLEXICAST_SENT_WINDOW; ++i)
        regression_send(flow, packet, sizeof(packet), &size, &pn, 200 + (int64_t)i);
    ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init("x", 1), packet, sizeof(packet), &size, &pn, 3000) ==
       QUICLY_FLEXICAST_ERROR_SEND_WINDOW);
    ok(quicly_flexicast_reset_member_path(flow, 2, 3001) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init("x", 1), packet, sizeof(packet), &size, &pn, 3002) ==
       QUICLY_FLEXICAST_OK);
    /* suspend before flow_free must not call on_member_removed a second time during cleanup */
    ok(quicly_flexicast_suspend(flow, 2, 3003) == QUICLY_FLEXICAST_OK);
    size_t removals_before_free = lcc.remove_calls;
    ok(lcc.active_count == 0);
    quicly_flexicast_flow_free(flow);
    ok(lcc.active_count == 0 && lcc.remove_calls == removals_before_free);

    static quicly_flexicast_cc_type_t retaining_type = {.name = "counting-suspend",
                                                        .on_member_added = counting_legacy_add,
                                                        .on_member_removed = counting_legacy_remove,
                                                        .on_member_suspended = counting_cc_suspend};
    lcc = (counting_legacy_cc_t){.super = {.type = &retaining_type, .config = {.maximum_members = 4}}};
    ok(quicly_flexicast_flow_create(&flow, &cfg) == 0);
    ok(quicly_flexicast_attach(flow, 1, 100) == 0);
    ok(quicly_flexicast_suspend(flow, 1, 110) == 0);
    ok(lcc.active_count == 1 && lcc.remove_calls == 0);
    ok(quicly_flexicast_reset_member_path(flow, 1, 120) == 0);
    ok(lcc.active_count == 0 && lcc.remove_calls == 1);
    ok(quicly_flexicast_resume(flow, 1, 130) == 0);
    ok(lcc.active_count == 1 && lcc.remove_calls == 1);
    ok(quicly_flexicast_suspend(flow, 1, 140) == 0);
    ok(quicly_flexicast_reset_member_path(flow, 1, 150) == 0);
    quicly_flexicast_flow_free(flow);
    ok(lcc.active_count == 0 && lcc.add_calls == 2 && lcc.remove_calls == 2);
}

void test_flexicast(void)
{
    test_reset_full_window_and_legacy_cc();
    test_pacer_arithmetic();
    test_flexicast_pacer_and_ingress();
    static const uint64_t flow_id = UINT64_C(0x1020304050607080);
    static const uint8_t payload_bytes[] = "shared datagram";
    uint8_t secret[PTLS_MAX_DIGEST_SIZE] = {0}, wrong_secret[PTLS_MAX_DIGEST_SIZE] = {0};
    uint8_t encrypted[256], receiver_a_packet[256], receiver_b_packet[256], bad_packet[256];
    size_t encrypted_size, pending;
    uint64_t packet_number, received_packet_number;
    ptls_iovec_t received;
    int complete;

    test_limitation_history_sampling();
    test_delayed_group_clock_cache();
    test_shared_submission_order();
    test_replica_context_capacity();
    test_interleaved_submission_retirement();
    test_group_correction_shared_slots();
    test_paired_submission_exceptions();
    test_shared_submission_after_group_correction(64, 75);
    test_shared_submission_after_group_correction(QUICLY_FLEXICAST_HARD_MAX_MEMBERS, 3);
    test_late_old_path_submission();
    test_old_path_submission_reclamation();
    test_submission_reporting_orders();
    test_first_report_after_deferred_ack();
    test_corrected_limitation_gap();
    test_pruned_future_limitation();
    test_limitation_history_gap();
    test_omitted_limitation_retirement();
    test_reordered_sample_boundary();
    test_pruned_history_clock_correction();
    test_reattach_rollover_deadline();
    test_limitations_without_sample_clock();
    test_explicit_member_submission_tracking();
    test_congestion_feedback();
    test_ack_aggregation();
    test_builtin_controllers();
    test_scalable_members();
    test_member_churn();
    test_controller_boundaries();
    test_packet_number_limit();
    test_data_epoch_boundaries();
    test_ack_range_history();
    test_ack_rtt_largest_only();
    test_single_ack_loss_retirement();
    test_flexicast_cc_regressions();
    test_flexicast_crypto();
    test_flexicast_packets();
    test_feedback_clock_and_submission();
    test_full_submission_correction();
    test_submission_timestamp_bound(5);
    test_submission_timestamp_bound(6);
    test_late_join_ecn();
    test_feedback_backpressure_and_ecn();
    test_sparse_control_and_member_lifecycle();
    test_sparse_control_regressions();

    memset(secret, 0x5a, ptls_openssl_aes128gcmsha256.hash->digest_size);
    memset(wrong_secret, 0xa5, ptls_openssl_aes128gcmsha256.hash->digest_size);
    quicly_flexicast_flow_t *source = create_flow(flow_id, secret);
    quicly_flexicast_flow_t *receiver_a = create_flow(flow_id, secret);
    quicly_flexicast_flow_t *receiver_b = create_flow(flow_id, secret);
    quicly_flexicast_flow_t *wrong_receiver = create_flow(flow_id, wrong_secret);

    quicly_flexicast_flow_id_t expected_fid = make_test_flow_id(flow_id);
    ok(quicly_flexicast_flow_id_equal(quicly_flexicast_get_flow_id(source), &expected_fid));
    ok(quicly_flexicast_attach(source, 101, 0) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_attach(source, 202, 0) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_attach(source, 202, 0) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_num_members(source) == 2);

    ok(quicly_flexicast_send_datagram(source, ptls_iovec_init(payload_bytes, sizeof(payload_bytes)), encrypted, sizeof(encrypted),
                                      &encrypted_size, &packet_number, 0) == QUICLY_FLEXICAST_OK);
    ok(packet_number == 0 && quicly_flexicast_get_next_packet_number(source) == 1);
    ok(quicly_flexicast_get_pending_members(source, packet_number, &pending) == QUICLY_FLEXICAST_OK && pending == 2);

    memcpy(receiver_a_packet, encrypted, encrypted_size);
    memcpy(receiver_b_packet, encrypted, encrypted_size);
    ok(quicly_flexicast_receive_datagram(receiver_a, receiver_a_packet, encrypted_size, &received, &received_packet_number, 0, 0) ==
       QUICLY_FLEXICAST_OK);
    ok(received_packet_number == packet_number && received.len == sizeof(payload_bytes));
    ok(memcmp(received.base, payload_bytes, sizeof(payload_bytes)) == 0);
    ok(quicly_flexicast_receive_datagram(receiver_b, receiver_b_packet, encrypted_size, &received, &received_packet_number, 0, 0) ==
       QUICLY_FLEXICAST_OK);
    ok(received_packet_number == packet_number && memcmp(received.base, payload_bytes, sizeof(payload_bytes)) == 0);

    memcpy(bad_packet, encrypted, encrypted_size);
    ok(quicly_flexicast_receive_datagram(receiver_a, bad_packet, encrypted_size, &received, &received_packet_number, 0, 0) ==
       QUICLY_FLEXICAST_ERROR_REPLAY);
    memcpy(bad_packet, encrypted, encrypted_size);
    ok(quicly_flexicast_receive_datagram(wrong_receiver, bad_packet, encrypted_size, &received, &received_packet_number, 0, 0) ==
       QUICLY_FLEXICAST_ERROR_CRYPTO);
    memcpy(bad_packet, encrypted, encrypted_size);
    bad_packet[1] ^= 1;
    ok(quicly_flexicast_receive_datagram(receiver_b, bad_packet, encrypted_size, &received, &received_packet_number, 0, 0) ==
       QUICLY_FLEXICAST_ERROR_WRONG_FLOW);

    ok(quicly_flexicast_ack_packet(source, 101, packet_number, &complete, 0) == QUICLY_FLEXICAST_OK && !complete);
    ok(quicly_flexicast_get_pending_members(source, packet_number, &pending) == QUICLY_FLEXICAST_OK && pending == 1);
    ok(quicly_flexicast_ack_packet(source, 101, packet_number, &complete, 0) == QUICLY_FLEXICAST_ERROR_REPLAY);
    ok(quicly_flexicast_ack_packet(source, 202, packet_number, &complete, 0) == QUICLY_FLEXICAST_OK && complete);
    ok(quicly_flexicast_get_pending_members(source, packet_number, &pending) == QUICLY_FLEXICAST_ERROR_NOT_FOUND);

    ok(quicly_flexicast_detach(source, 202, 0) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_num_members(source) == 1);
    ok(quicly_flexicast_send_datagram(source, ptls_iovec_init(payload_bytes, 0), encrypted, sizeof(encrypted), &encrypted_size,
                                      &packet_number, 0) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_get_pending_members(source, packet_number, &pending) == QUICLY_FLEXICAST_OK && pending == 1);

    size_t num_acked, num_completed;
    quicly_ack_frame_t ack_frame = {
        .largest_acknowledged = packet_number, .smallest_acknowledged = packet_number, .ack_block_lengths = {1}};
    ok(quicly_flexicast_ack_frame(source, 101, &ack_frame, 0, &num_acked, NULL, &num_completed, 0) == QUICLY_FLEXICAST_OK);
    ok(num_acked == 1 && num_completed == 1);
    ok(quicly_flexicast_get_pending_members(source, packet_number, &pending) == QUICLY_FLEXICAST_ERROR_NOT_FOUND);

    uint64_t range_packets[3];
    for (size_t i = 0; i != 3; ++i) {
        ok(quicly_flexicast_send_datagram(source, ptls_iovec_init(payload_bytes, 0), encrypted, sizeof(encrypted), &encrypted_size,
                                          range_packets + i, 0) == QUICLY_FLEXICAST_OK);
    }
    ack_frame = (quicly_ack_frame_t){.largest_acknowledged = range_packets[2],
                                     .smallest_acknowledged = range_packets[0],
                                     .num_gaps = 1,
                                     .ack_block_lengths = {1, 1},
                                     .gaps = {1}};
    ok(quicly_flexicast_ack_frame(source, 101, &ack_frame, 0, &num_acked, NULL, &num_completed, 0) == QUICLY_FLEXICAST_OK);
    ok(num_acked == 2 && num_completed == 2);
    ok(quicly_flexicast_get_pending_members(source, range_packets[1], &pending) == QUICLY_FLEXICAST_OK && pending == 1);
    ack_frame = (quicly_ack_frame_t){
        .largest_acknowledged = range_packets[1], .smallest_acknowledged = range_packets[1], .ack_block_lengths = {1}};
    ok(quicly_flexicast_ack_frame(source, 101, &ack_frame, 0, &num_acked, NULL, &num_completed, 0) == QUICLY_FLEXICAST_OK);
    ok(num_acked == 1 && num_completed == 1);

    /* verify first_packet_number across the 16-bit truncated PN boundary */
    quicly_flexicast_flow_t *late_source = create_flow_at(flow_id, secret, 65536);
    quicly_flexicast_flow_t *late_receiver = create_flow_at(flow_id, secret, 65536);
    ok(quicly_flexicast_attach(late_source, 303, 0) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_send_datagram(late_source, ptls_iovec_init(payload_bytes, sizeof(payload_bytes)), encrypted,
                                      sizeof(encrypted), &encrypted_size, &packet_number, 0) == QUICLY_FLEXICAST_OK);
    ok(packet_number == 65536);
    memcpy(receiver_a_packet, encrypted, encrypted_size);
    ok(quicly_flexicast_receive_datagram(late_receiver, receiver_a_packet, encrypted_size, &received, &received_packet_number, 0,
                                         0) == QUICLY_FLEXICAST_OK);
    ok(received_packet_number == 65536 && memcmp(received.base, payload_bytes, sizeof(payload_bytes)) == 0);
    quicly_flexicast_flow_free(late_receiver);
    quicly_flexicast_flow_free(late_source);

    quicly_flexicast_flow_free(wrong_receiver);
    quicly_flexicast_flow_free(receiver_b);
    quicly_flexicast_flow_free(receiver_a);
    quicly_flexicast_flow_free(source);
}
