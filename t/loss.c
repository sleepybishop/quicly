/*
 * Copyright (c) 2017 Fastly, Kazuho Oku
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to
 * deal in the Software without restriction, including without limitation the
 * rights to use, copy, modify, merge, publish, distribute, sublicense, and/or
 * sell copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
 * IN THE SOFTWARE.
 */
#include <math.h>
#include "quicly/loss.h"
#include "quicly/defaults.h"
#include "test.h"

static int64_t now;
static uint64_t num_packets_lost = 0;
static uint64_t num_persistent_congestion = 0;

static void on_loss_detected(quicly_loss_t *loss, const quicly_sent_packet_t *lost_packet, int is_time_threshold)
{
    ok(loss->on_loss_iter != NULL);
    ok(quicly_sentmap_get((quicly_sentmap_iter_t *)loss->on_loss_iter)->packet_number == lost_packet->packet_number);
    ++num_packets_lost;
}

static void on_persistent_congestion(quicly_loss_t *loss)
{
    ++num_persistent_congestion;
}

static void acked(quicly_loss_t *loss, uint64_t pn, size_t epoch)
{
    quicly_sentmap_iter_t iter;
    const quicly_sent_packet_t *sent;

    quicly_loss_init_sentmap_iter(loss, &iter, now, quicly_spec_context.transport_params.max_ack_delay, 0);
    while ((sent = quicly_sentmap_get(&iter))->packet_number != pn) {
        assert(sent->packet_number != UINT64_MAX);
        quicly_sentmap_skip(&iter);
    }
    double sent_at = sent->sent_at;
    ok(quicly_loss_on_packet_acked(loss, pn) == 0);
    ok(quicly_sentmap_update(&loss->sentmap, &iter, QUICLY_SENTMAP_EVENT_ACKED) == 0);

    quicly_loss_on_ack_received(loss, pn, UINT64_MAX, pn + 1, epoch, now, sent_at, 0, QUICLY_LOSS_ACK_RECEIVED_KIND_ACK_ELICITING);
}

static void test_time_detection(void)
{
    quicly_loss_t loss;

    now = 0;
    num_packets_lost = 0;

    quicly_loss_init(&loss, &quicly_spec_context.egress[0].loss, 20, &quicly_spec_context.transport_params.max_ack_delay,
                     &quicly_spec_context.transport_params.ack_delay_exponent);
    ok(loss.loss_time == INT64_MAX);

    /* commit 3 packets (pn=0..2); check that loss timer is not active */
    ok(quicly_sentmap_prepare(&loss.sentmap, 0, now, QUICLY_EPOCH_INITIAL) == 0);
    quicly_sentmap_commit(&loss.sentmap, 10, 0);
    ok(quicly_sentmap_prepare(&loss.sentmap, 1, now, QUICLY_EPOCH_INITIAL) == 0);
    quicly_sentmap_commit(&loss.sentmap, 10, 0);
    ok(quicly_sentmap_prepare(&loss.sentmap, 2, now, QUICLY_EPOCH_INITIAL) == 0);
    quicly_sentmap_commit(&loss.sentmap, 10, 0);
    ok(quicly_loss_detect_loss(&loss, now, quicly_spec_context.transport_params.max_ack_delay, 0, on_loss_detected) == 0);
    ok(loss.loss_time == INT64_MAX);

    now += 10;

    /* receive ack for the 1st packet; check that loss timer is not active */
    acked(&loss, 0, QUICLY_EPOCH_INITIAL);
    ok(quicly_loss_detect_loss(&loss, now, quicly_spec_context.transport_params.max_ack_delay, 0, on_loss_detected) == 0);
    ok(loss.loss_time == INT64_MAX);

    now += 10;

    /* receive ack for the 3rd packet; check that loss timer is active */
    acked(&loss, 2, QUICLY_EPOCH_INITIAL);
    ok(quicly_loss_detect_loss(&loss, now, quicly_spec_context.transport_params.max_ack_delay, 0, on_loss_detected) == 0);
    ok(loss.loss_time != INT64_MAX);
    ok(num_packets_lost == 0);

    now = loss.loss_time;
    ok(quicly_loss_detect_loss(&loss, now, quicly_spec_context.transport_params.max_ack_delay, 0, on_loss_detected) == 0);
    ok(loss.loss_time == INT64_MAX);
    ok(num_packets_lost == 1);

    quicly_loss_dispose(&loss);
}

static void test_pn_detection(void)
{
    quicly_loss_t loss;

    now = 0;
    num_packets_lost = 0;

    quicly_loss_init(&loss, &quicly_spec_context.egress[0].loss, 20, &quicly_spec_context.transport_params.max_ack_delay,
                     &quicly_spec_context.transport_params.ack_delay_exponent);
    ok(loss.loss_time == INT64_MAX);

    /* commit 4 packets (pn=0..3); check that loss timer is not active */
    ok(quicly_sentmap_prepare(&loss.sentmap, 0, now, QUICLY_EPOCH_INITIAL) == 0);
    quicly_sentmap_commit(&loss.sentmap, 10, 0);
    ok(quicly_sentmap_prepare(&loss.sentmap, 1, now, QUICLY_EPOCH_INITIAL) == 0);
    quicly_sentmap_commit(&loss.sentmap, 10, 0);
    ok(quicly_sentmap_prepare(&loss.sentmap, 2, now, QUICLY_EPOCH_INITIAL) == 0);
    quicly_sentmap_commit(&loss.sentmap, 10, 0);
    ok(quicly_sentmap_prepare(&loss.sentmap, 3, now, QUICLY_EPOCH_INITIAL) == 0);
    quicly_sentmap_commit(&loss.sentmap, 10, 0);
    ok(quicly_loss_detect_loss(&loss, now, quicly_spec_context.transport_params.max_ack_delay, 0, on_loss_detected) == 0);
    ok(loss.loss_time == INT64_MAX);

    /* receive ack for the 3rd packet; loss timer is activated but no packets are declared as lost */
    acked(&loss, 2, QUICLY_EPOCH_INITIAL);
    ok(quicly_loss_detect_loss(&loss, now, quicly_spec_context.transport_params.max_ack_delay, 0, on_loss_detected) == 0);
    ok(loss.loss_time != INT64_MAX);
    ok(num_packets_lost == 0);

    /* receive ack for the 4th packet; loss timer is active and pn=0 is declared lost */
    acked(&loss, 3, QUICLY_EPOCH_INITIAL);
    ok(quicly_loss_detect_loss(&loss, now, quicly_spec_context.transport_params.max_ack_delay, 0, on_loss_detected) == 0);
    ok(loss.loss_time != INT64_MAX);
    ok(num_packets_lost == 1);

    quicly_loss_dispose(&loss);
}

static void test_slow_cert_verify(void)
{
    quicly_loss_t loss;
    double last_retransmittable_sent_at;
    size_t min_packets_to_send;
    int restrict_sending;

    now = 0;
    num_packets_lost = 0;

    quicly_loss_init(&loss, &quicly_spec_context.egress[0].loss, 20, &quicly_spec_context.transport_params.max_ack_delay,
                     &quicly_spec_context.transport_params.ack_delay_exponent);
    ok(loss.loss_time == INT64_MAX);

    /* sent Handshake+1RTT packet */
    ok(quicly_sentmap_prepare(&loss.sentmap, 1, now, QUICLY_EPOCH_HANDSHAKE) == 0);
    quicly_sentmap_commit(&loss.sentmap, 10, 0);
    ok(quicly_sentmap_prepare(&loss.sentmap, 2, now, QUICLY_EPOCH_1RTT) == 0);
    quicly_sentmap_commit(&loss.sentmap, 10, 0);
    last_retransmittable_sent_at = now;
    quicly_loss_update_alarm(&loss, now, last_retransmittable_sent_at, 1, 0, 1, 0, 1, 1);

    now += 10;

    /* receive ack for the Handshake packet, but 1RTT packet remains unacknowledged */
    acked(&loss, 1, QUICLY_EPOCH_HANDSHAKE);
    ok(quicly_loss_detect_loss(&loss, now, quicly_spec_context.transport_params.max_ack_delay, 0, on_loss_detected) == 0);
    ok(loss.loss_time == INT64_MAX);
    ok(num_packets_lost == 0);

    /* PTO fires */
    now = loss.alarm_at;
    ok(quicly_loss_on_alarm(&loss, now, quicly_spec_context.transport_params.max_ack_delay, 0, &min_packets_to_send,
                            &restrict_sending, on_loss_detected) == 0);
    ok(restrict_sending);
    ok(min_packets_to_send == 2);
    ok(num_packets_lost == 0);

    /* therefore send probes */
    ok(quicly_sentmap_prepare(&loss.sentmap, 3, now, QUICLY_EPOCH_HANDSHAKE) == 0);
    quicly_sentmap_commit(&loss.sentmap, 10, 0);
    ok(quicly_sentmap_prepare(&loss.sentmap, 4, now, QUICLY_EPOCH_1RTT) == 0);
    quicly_sentmap_commit(&loss.sentmap, 10, 0);

    now += 10;

    /* again receives an ack for the Handshake packet, but 1RTT packet remains unacknowledged */
    acked(&loss, 3, QUICLY_EPOCH_HANDSHAKE);
    ok(quicly_loss_detect_loss(&loss, now, quicly_spec_context.transport_params.max_ack_delay, 0, on_loss_detected) == 0);
    ok(loss.loss_time == INT64_MAX);
    ok(num_packets_lost == 0);

    quicly_loss_dispose(&loss);
}

static void test_late_ack_threshold_adjustment(void)
{
    quicly_loss_t loss;

    now = 0;

    quicly_loss_init(&loss, &quicly_spec_context.egress[0].loss, 20, &quicly_spec_context.transport_params.max_ack_delay,
                     &quicly_spec_context.transport_params.ack_delay_exponent);

    ok(loss.min_pn_to_relax_reorder_tolerance == 0);
    ok(loss.thresholds.use_packet_based);
    ok(loss.thresholds.time_based_percentile == 1024 / 8);

    quicly_loss_on_ack_received(&loss, 100, 100, 200, QUICLY_EPOCH_1RTT, now, now - 20, 0,
                                QUICLY_LOSS_ACK_RECEIVED_KIND_ACK_ELICITING_LATE_ACK);
    ok(loss.min_pn_to_relax_reorder_tolerance == 200);
    ok(!loss.thresholds.use_packet_based);
    ok(loss.thresholds.time_based_percentile == 1024 / 8);

    quicly_loss_on_ack_received(&loss, 101, 101, 200, QUICLY_EPOCH_1RTT, now, now - 20, 0,
                                QUICLY_LOSS_ACK_RECEIVED_KIND_ACK_ELICITING_LATE_ACK);
    ok(loss.min_pn_to_relax_reorder_tolerance == 200);
    ok(!loss.thresholds.use_packet_based);
    ok(loss.thresholds.time_based_percentile == 1024 / 8);

    quicly_loss_on_ack_received(&loss, 250, 199, 300, QUICLY_EPOCH_1RTT, now, now - 20, 0,
                                QUICLY_LOSS_ACK_RECEIVED_KIND_ACK_ELICITING_LATE_ACK);
    ok(loss.min_pn_to_relax_reorder_tolerance == 200);
    ok(!loss.thresholds.use_packet_based);
    ok(loss.thresholds.time_based_percentile == 1024 / 8);

    quicly_loss_on_ack_received(&loss, 200, 200, 300, QUICLY_EPOCH_1RTT, now, now - 20, 0,
                                QUICLY_LOSS_ACK_RECEIVED_KIND_ACK_ELICITING_LATE_ACK);
    ok(loss.min_pn_to_relax_reorder_tolerance == 300);
    ok(!loss.thresholds.use_packet_based);
    ok(loss.thresholds.time_based_percentile == 1024 / 4);

    quicly_loss_dispose(&loss);
}

static void test_rtt_floor(void)
{
    quicly_rtt_t rtt;

    quicly_rtt_init(&rtt, &quicly_spec_context.egress[0].loss, quicly_spec_context.egress[0].loss.default_initial_rtt);
    ok(quicly_rtt_get_floor(&rtt) == quicly_spec_context.egress[0].loss.default_initial_rtt);
    quicly_rtt_init(&rtt, &quicly_spec_context.egress[0].loss, 40);
    ok(quicly_rtt_get_floor(&rtt) == 40);

    quicly_rtt_update(&rtt, 16, 0, 1);
    ok(quicly_rtt_get_floor(&rtt) == 16);
    quicly_rtt_update(&rtt, 16, 0, 5);
    ok(rtt.floor.samples[0] == 16);
    ok(rtt.floor.samples[1] == 16);

    /* A lower sample in the current slot replaces its floor. */
    quicly_rtt_update(&rtt, 15, 0, 6);
    ok(quicly_rtt_get_floor(&rtt) == 15);

    /* Once the low samples age out, the floor rises. */
    quicly_rtt_update(&rtt, 21, 0, 21);
    quicly_rtt_update(&rtt, 21, 0, 25);
    quicly_rtt_update(&rtt, 21, 0, 29);
    quicly_rtt_update(&rtt, 21, 0, 33);
    ok(quicly_rtt_get_floor(&rtt) == 21);

    /* A three-slot jump retains only the previous slot 0, clearing the unsampled slots in between. */
    quicly_rtt_init(&rtt, &quicly_spec_context.egress[0].loss, 40);
    quicly_rtt_update(&rtt, 16, 0, 1);
    quicly_rtt_update(&rtt, 20, 0, 5);
    quicly_rtt_update(&rtt, 24, 0, 9);
    quicly_rtt_update(&rtt, 28, 0, 13);
    ok(quicly_rtt_get_floor(&rtt) == 16);
    quicly_rtt_update(&rtt, 32, 0, 25);
    ok(quicly_rtt_get_floor(&rtt) == 28);

    /* That retained minimum must expire on the next shift, not survive in a skipped slot. */
    quicly_rtt_update(&rtt, 36, 0, 29);
    ok(quicly_rtt_get_floor(&rtt) == 32);

    /* Reinitialization discards the old floor and uses the new initial estimate until the next sample. */
    quicly_rtt_init(&rtt, &quicly_spec_context.egress[0].loss, 80);
    ok(quicly_rtt_get_floor(&rtt) == 80);
    quicly_rtt_update(&rtt, 100, 0, 34);
    ok(quicly_rtt_get_floor(&rtt) == 100);

    /* Floor samples use the same ACK-delay adjustment as latest RTT. */
    quicly_rtt_update(&rtt, 120, 10, 200);
    ok(quicly_rtt_get_floor(&rtt) == 110);

    /* Sub-four-millisecond RTTs use one-millisecond slots rather than dividing by zero. */
    quicly_rtt_init(&rtt, &quicly_spec_context.egress[0].loss, 20);
    quicly_rtt_update(&rtt, 3, 0, 1);
    quicly_rtt_update(&rtt, 3, 0, 2);
    ok(quicly_rtt_get_floor(&rtt) == 3);

    /* Retain fractional floor values, including the fallback before the first sample. */
    quicly_rtt_init(&rtt, &quicly_spec_context.egress[0].loss, 0.75f);
    ok(quicly_rtt_get_floor(&rtt) == 0.75f);
    quicly_rtt_update(&rtt, 0.25f, 0, 1);
    ok(quicly_rtt_get_floor(&rtt) == 0.25f);
    quicly_rtt_update(&rtt, 0.5f, 0, 5);
    ok(quicly_rtt_get_floor(&rtt) == 0.5f);

    /* Accepted RTT samples update the floor as part of loss-core ACK processing. */
    quicly_loss_t loss;
    quicly_loss_init(&loss, &quicly_spec_context.egress[0].loss, 20, &quicly_spec_context.transport_params.max_ack_delay,
                     &quicly_spec_context.transport_params.ack_delay_exponent);
    quicly_loss_on_ack_received(&loss, 0, UINT64_MAX, 1, QUICLY_EPOCH_1RTT, 100, 84, 0,
                                QUICLY_LOSS_ACK_RECEIVED_KIND_ACK_ELICITING);
    ok(quicly_rtt_get_floor(&loss.rtt) == 16);
    /* An ACK without an RTT sample must not age or resample the floor. */
    int64_t newest_sample_until = loss.rtt.floor.newest_sample_until;
    quicly_loss_on_ack_received(&loss, 1, UINT64_MAX, 2, QUICLY_EPOCH_1RTT, 200, 100, 0,
                                QUICLY_LOSS_ACK_RECEIVED_KIND_NON_ACK_ELICITING);
    ok(loss.rtt.floor.newest_sample_until == newest_sample_until);
    ok(quicly_rtt_get_floor(&loss.rtt) == 16);
    quicly_loss_dispose(&loss);
}

static void test_fractional_rtt(void)
{
    quicly_loss_t loss;
    const double sent_at = 1800000000000.125;
    const uint16_t max_ack_delay = 1;
    const uint8_t ack_delay_exponent = 3;
    quicly_loss_init(&loss, &quicly_spec_context.egress[0].loss, 20, &max_ack_delay, &ack_delay_exponent);

    /* Fractional measurements are retained even with epoch-scale timestamps. */
    quicly_loss_on_ack_received(&loss, 0, UINT64_MAX, 1, QUICLY_EPOCH_1RTT, sent_at + 1.125, sent_at, 0,
                                QUICLY_LOSS_ACK_RECEIVED_KIND_ACK_ELICITING);
    ok(loss.rtt.latest == 1.125f && loss.rtt.minimum == 1.125f);
    ok(loss.rtt.smoothed == 1.125f && loss.rtt.variance == 0.5625f);
    ok(quicly_rtt_get_pto(&loss.rtt, 0, 1) == 3.375);

    /* Subtract an encoded 256us ACK delay without rounding it to milliseconds. */
    quicly_loss_on_ack_received(&loss, 1, UINT64_MAX, 2, QUICLY_EPOCH_1RTT, sent_at + 1.625, sent_at, 32,
                                QUICLY_LOSS_ACK_RECEIVED_KIND_ACK_ELICITING);
    ok(fabsf(loss.rtt.latest - 1.369f) < 0.000001f);
    ok(loss.rtt.minimum == 1.125f);
    ok(fabsf(loss.rtt.smoothed - 1.1555f) < 0.000001f);
    ok(fabsf(loss.rtt.variance - 0.482875f) < 0.000001f);

    /* The peer's maximum ACK delay is still expressed in milliseconds and caps even a huge encoded delay. */
    quicly_loss_on_ack_received(&loss, 2, UINT64_MAX, 3, QUICLY_EPOCH_1RTT, sent_at + 2.625, sent_at, UINT64_C(0x3fffffffffffffff),
                                QUICLY_LOSS_ACK_RECEIVED_KIND_ACK_ELICITING);
    ok(loss.rtt.latest == 1.625f);

    /* Sub-millisecond samples are retained; sub-microsecond and zero-duration samples are clamped to 1us. */
    quicly_loss_on_ack_received(&loss, 3, UINT64_MAX, 4, QUICLY_EPOCH_1RTT, sent_at + 0.25, sent_at, 0,
                                QUICLY_LOSS_ACK_RECEIVED_KIND_ACK_ELICITING);
    ok(loss.rtt.latest == 0.25f && loss.rtt.minimum == 0.25f);
    quicly_loss_on_ack_received(&loss, 4, UINT64_MAX, 5, QUICLY_EPOCH_1RTT, sent_at + 0.0005, sent_at, 0,
                                QUICLY_LOSS_ACK_RECEIVED_KIND_ACK_ELICITING);
    ok(loss.rtt.latest == 0.001f && loss.rtt.minimum == 0.001f);
    quicly_loss_on_ack_received(&loss, 5, UINT64_MAX, 6, QUICLY_EPOCH_1RTT, sent_at, sent_at, 0,
                                QUICLY_LOSS_ACK_RECEIVED_KIND_ACK_ELICITING);
    ok(loss.rtt.latest == 0.001f);
    quicly_loss_dispose(&loss);
}

static void test_rtt_sample_floor(void)
{
    quicly_rtt_t rtt;
    quicly_rtt_init(&rtt, &quicly_spec_context.egress[0].loss, 20);
    quicly_rtt_update(&rtt, 0, 0, 1);
    ok(rtt.latest == 0.001f && rtt.minimum == 0.001f && rtt.smoothed == 0.001f);
    ok(rtt.variance == 0.0005f);

    /* The zero-duration sample is not mistaken for "no sample" on the next update. */
    quicly_rtt_update(&rtt, 0.25f, 0.125f, 2);
    ok(rtt.latest == 0.125f && rtt.minimum == 0.001f);
    ok(fabsf(rtt.smoothed - 0.0165f) < 0.000001f);

    /* Reject an ACK delay that would reduce the adjusted sample below the measured minimum. */
    quicly_rtt_update(&rtt, 0.125f, 0.1245f, 3);
    ok(rtt.latest == 0.125f && rtt.minimum == 0.001f);
    ok(rtt.smoothed >= 0.001f && rtt.variance >= 0);
    ok(quicly_rtt_get_pto(&rtt, 0, 1) == (double)rtt.smoothed + 1);
}

static void test_submillisecond_timers(void)
{
    quicly_loss_t loss;
    const int64_t millisec = INT64_C(1800000000000);
    const double sent_at = millisec + 0.75;
    const uint16_t max_ack_delay = 0;
    const uint8_t ack_delay_exponent = 3;
    quicly_loss_init(&loss, &quicly_spec_context.egress[0].loss, 20, &max_ack_delay, &ack_delay_exponent);
    ok(quicly_sentmap_prepare(&loss.sentmap, 0, sent_at, QUICLY_EPOCH_1RTT) == 0);
    quicly_sentmap_commit(&loss.sentmap, 10, 0);

    /* ACK of a later packet supplies a 125us RTT, while packet 0 remains outstanding. */
    quicly_loss_on_ack_received(&loss, 1, UINT64_MAX, 2, QUICLY_EPOCH_1RTT, sent_at + 0.125, sent_at, 0,
                                QUICLY_LOSS_ACK_RECEIVED_KIND_ACK_ELICITING);
    ok(loss.rtt.latest == 0.125f);
    ok(quicly_rtt_get_pto(&loss.rtt, 0, 1) == 1.125);
    quicly_loss_update_alarm(&loss, millisec, sent_at, 1, 1, 0, 0, 1, 1);
    ok(loss.alarm_at == millisec + 2);

    /* The loss delay is still at least 1ms, despite the smaller RTT. */
    num_packets_lost = 0;
    ok(quicly_loss_detect_loss(&loss, millisec + 1, 0, 1, on_loss_detected) == 0);
    ok(num_packets_lost == 0 && loss.loss_time == millisec + 2);
    ok(quicly_loss_detect_loss(&loss, millisec + 2, 0, 1, on_loss_detected) == 0);
    ok(num_packets_lost == 1 && loss.loss_time == INT64_MAX);
    quicly_loss_dispose(&loss);
}

static void test_fractional_pto(void)
{
    quicly_loss_t loss;
    quicly_loss_conf_t conf = quicly_spec_context.egress[0].loss;
    conf.min_pto = 1;
    const uint16_t max_ack_delay = 1;
    const uint8_t ack_delay_exponent = 3;
    const int64_t millisec = INT64_C(1800000000000);
    quicly_loss_init(&loss, &conf, 20, &max_ack_delay, &ack_delay_exponent);
    quicly_rtt_update(&loss.rtt, 1.125f, 0, millisec);

    /* PTO is 3.375ms before ACK delay. Back off without rounding; ceil only after adding the send timestamp. */
    static const struct {
        int pto_count, handshake;
        int64_t delay_at_125us, delay_at_750us;
    } tests[] = {
        {-2, 0, 2, 2},                                              /* speculative PTO is clamped to the 1ms minimum */
        {-1, 0, 2, 3},                                              /* speculative PTO excludes ACK delay */
        {0, 0, 5, 6},  {1, 0, 9, 10}, {2, 0, 18, 19}, {0, 1, 4, 5}, /* handshake PTO excludes ACK delay */
        {1, 1, 7, 8},
    };
    for (size_t i = 0; i != PTLS_ELEMENTSOF(tests); ++i) {
        loss.pto_count = tests[i].pto_count;
        quicly_loss_update_alarm(&loss, millisec, millisec + 0.125, 1, 1, tests[i].handshake, 0, 1, 1);
        ok(loss.alarm_at == millisec + tests[i].delay_at_125us);
        quicly_loss_update_alarm(&loss, millisec, millisec + 0.75, 1, 1, tests[i].handshake, 0, 1, 1);
        ok(loss.alarm_at == millisec + tests[i].delay_at_750us);
    }

    /* An overdue alarm is still clamped to now; no outstanding packets disables it. */
    quicly_loss_update_alarm(&loss, millisec + 100, millisec + 0.75, 1, 1, 0, 0, 0, 1);
    ok(loss.alarm_at == millisec + 100);
    quicly_loss_update_alarm(&loss, millisec + 100, millisec + 0.75, 0, 1, 0, 0, 0, 1);
    ok(loss.alarm_at == INT64_MAX);

    /* The variance floor does not round SRTT down. */
    for (size_t i = 0; i != 16; ++i)
        quicly_rtt_update(&loss.rtt, 1.125f, 0, millisec + 100 + i);
    ok(quicly_rtt_get_pto(&loss.rtt, 0, 1) == 2.125);
    quicly_loss_dispose(&loss);
}

static void test_fractional_loss_deadline(void)
{
    const int64_t millisec = INT64_C(1800000000000);
    const double sent_at = millisec + 0.973;
    const uint16_t max_ack_delay = 0;
    const uint8_t ack_delay_exponent = 3;

    for (int is_1rtt_only = 0; is_1rtt_only != 2; ++is_1rtt_only) {
        quicly_loss_t loss;
        quicly_loss_init(&loss, &quicly_spec_context.egress[0].loss, 20, &max_ack_delay, &ack_delay_exponent);
        ok(quicly_sentmap_prepare(&loss.sentmap, 0, sent_at, QUICLY_EPOCH_1RTT) == 0);
        quicly_sentmap_commit(&loss.sentmap, 10, 0);
        quicly_loss_on_ack_received(&loss, 1, UINT64_MAX, 2, QUICLY_EPOCH_1RTT, sent_at + 0.913, sent_at, 0,
                                    QUICLY_LOSS_ACK_RECEIVED_KIND_ACK_ELICITING);

        /* At epoch-scale timestamps, sent_at + loss_delay rounds to the +2ms tick, but subtracting loss_delay from that
         * tick rounds below sent_at. Detection must agree with the scheduled deadline despite that rounding difference. */
        num_packets_lost = 0;
        ok(quicly_loss_detect_loss(&loss, millisec + 1, 0, is_1rtt_only, on_loss_detected) == 0);
        ok(num_packets_lost == 0 && loss.loss_time == millisec + 2);
        ok(quicly_loss_detect_loss(&loss, millisec + 2, 0, is_1rtt_only, on_loss_detected) == 0);
        ok(num_packets_lost == 1 && loss.loss_time == INT64_MAX);
        quicly_loss_dispose(&loss);
    }
}

static void test_fractional_sentmap_timers(void)
{
    quicly_loss_t loss;
    const int64_t millisec = INT64_C(1800000000000);
    const double sent_at = millisec + 0.125;
    quicly_loss_init(&loss, &quicly_spec_context.egress[0].loss, 20, &quicly_spec_context.transport_params.max_ack_delay,
                     &quicly_spec_context.transport_params.ack_delay_exponent);
    for (uint64_t pn = 0; pn != 2; ++pn) {
        ok(quicly_sentmap_prepare(&loss.sentmap, pn, sent_at, QUICLY_EPOCH_1RTT) == 0);
        quicly_sentmap_commit(&loss.sentmap, 10, 0);
    }
    quicly_sentmap_iter_t iter;
    quicly_sentmap_init_iter(&loss.sentmap, &iter);
    quicly_sentmap_skip(&iter);
    ok(quicly_sentmap_update(&loss.sentmap, &iter, QUICLY_SENTMAP_EVENT_ACKED) == 0);
    quicly_loss_on_ack_received(&loss, 1, UINT64_MAX, 2, QUICLY_EPOCH_1RTT, sent_at + 1.125, sent_at, 0,
                                QUICLY_LOSS_ACK_RECEIVED_KIND_ACK_ELICITING);

    num_packets_lost = 0;
    /* A 1.125ms RTT gives a 1.265625ms loss delay. Round the +1.390625ms deadline, not the duration, to the +2ms tick. */
    ok(quicly_loss_detect_loss(&loss, millisec + 1, 0, 1, on_loss_detected) == 0);
    ok(num_packets_lost == 0 && loss.loss_time == millisec + 2);
    ok(quicly_loss_detect_loss(&loss, millisec + 2, 0, 1, on_loss_detected) == 0);
    ok(num_packets_lost == 1 && loss.loss_time == INT64_MAX);

    /* Four PTOs are 13.5ms; sent at +0.125ms, the packet expires on the +14ms tick. */
    ok(quicly_loss_get_sentmap_expiration_time(&loss, 0) == 13.5);
    int64_t expires_at = millisec + 14;
    ok(quicly_loss_init_sentmap_iter(&loss, &iter, expires_at - 1, 0, 1) == 0);
    ok(quicly_sentmap_get(&iter)->packet_number == 0);
    ok(quicly_loss_init_sentmap_iter(&loss, &iter, expires_at, 0, 1) == 0);
    ok(quicly_sentmap_get(&iter)->packet_number == UINT64_MAX);
    /* Even the largest finite timer value must not retire the end-of-iteration sentinel. */
    ok(quicly_loss_init_sentmap_iter(&loss, &iter, INT64_MAX, 0, 1) == 0);
    ok(quicly_sentmap_get(&iter)->packet_number == UINT64_MAX);
    quicly_loss_dispose(&loss);
}

static void send_ack_eliciting(quicly_loss_t *loss, uint64_t pn, size_t epoch, int64_t sent_at)
{
    now = sent_at;
    ok(quicly_sentmap_prepare(&loss->sentmap, pn, now, epoch) == 0);
    quicly_sentmap_commit(&loss->sentmap, 10, 0);
}

static void init_persistent_congestion_test(quicly_loss_t *loss)
{
    now = 0;
    num_packets_lost = 0;
    num_persistent_congestion = 0;
    quicly_loss_init(loss, &quicly_spec_context.egress[0].loss, 20, &quicly_spec_context.transport_params.max_ack_delay,
                     &quicly_spec_context.transport_params.ack_delay_exponent);
    loss->persistent_congestion.enabled = 1;
    send_ack_eliciting(loss, 0, QUICLY_EPOCH_INITIAL, 0);
    now = 10;
    acked(loss, 0, QUICLY_EPOCH_INITIAL);
}

static void detect_loss_after_ack(quicly_loss_t *loss)
{
    ok(quicly_loss_detect_loss_after_ack(loss, now, quicly_spec_context.transport_params.max_ack_delay, 0, on_loss_detected,
                                         on_persistent_congestion) == 0);
}

static void send_non_ack_eliciting_packets(quicly_loss_t *loss, uint64_t first, uint64_t last, int64_t at)
{
    for (uint64_t pn = first; pn <= last; ++pn) {
        ok(quicly_sentmap_prepare(&loss->sentmap, pn, at, QUICLY_EPOCH_1RTT) == 0);
        quicly_sentmap_commit(&loss->sentmap, 0, 0);
    }
}

static void test_persistent_congestion(void)
{
    quicly_loss_t loss;

    /* obtain an RTT sample before sending the packets used to establish persistent congestion */
    init_persistent_congestion_test(&loss);

    /* post-sample packets span more than three PTOs and are both declared lost by the ACKs for packets 4 and 5 */
    send_ack_eliciting(&loss, 1, QUICLY_EPOCH_INITIAL, 11);
    send_ack_eliciting(&loss, 2, QUICLY_EPOCH_HANDSHAKE, 400);
    send_ack_eliciting(&loss, 4, QUICLY_EPOCH_INITIAL, 401);
    send_ack_eliciting(&loss, 5, QUICLY_EPOCH_HANDSHAKE, 402);
    now = 420;
    acked(&loss, 4, QUICLY_EPOCH_INITIAL);
    acked(&loss, 5, QUICLY_EPOCH_HANDSHAKE);
    /* exercise the loss-alarm entry point, which must retain persistent-congestion handling */
    size_t min_packets_to_send;
    int restrict_sending;
    loss.loss_time = now;
    ok(quicly_loss_on_alarm_after_ack(&loss, now, quicly_spec_context.transport_params.max_ack_delay, 0, &min_packets_to_send,
                                      &restrict_sending, on_loss_detected, on_persistent_congestion) == 0);
    ok(min_packets_to_send == 1);
    ok(!restrict_sending);
    ok(num_packets_lost == 2);
    ok(num_persistent_congestion == 1);

    /* the callback is emitted once for a continuous congestion period, even if a later packet in that period is lost */
    detect_loss_after_ack(&loss);
    ok(num_persistent_congestion == 1);
    send_ack_eliciting(&loss, 6, QUICLY_EPOCH_INITIAL, 403);
    send_ack_eliciting(&loss, 9, QUICLY_EPOCH_INITIAL, 404);
    now = 430;
    acked(&loss, 9, QUICLY_EPOCH_INITIAL);
    detect_loss_after_ack(&loss);
    ok(num_packets_lost == 3);
    ok(num_persistent_congestion == 1);
    quicly_loss_dispose(&loss);

    /* a persistent-congestion period can span packets declared lost by separate detection passes */
    init_persistent_congestion_test(&loss);
    send_ack_eliciting(&loss, 1, QUICLY_EPOCH_INITIAL, 11);
    send_ack_eliciting(&loss, 2, QUICLY_EPOCH_HANDSHAKE, 400);
    send_ack_eliciting(&loss, 4, QUICLY_EPOCH_INITIAL, 401);
    now = 410;
    acked(&loss, 4, QUICLY_EPOCH_INITIAL);
    detect_loss_after_ack(&loss);
    ok(num_packets_lost == 1);
    ok(num_persistent_congestion == 0);
    send_ack_eliciting(&loss, 5, QUICLY_EPOCH_HANDSHAKE, 411);
    now = 420;
    acked(&loss, 5, QUICLY_EPOCH_HANDSHAKE);
    detect_loss_after_ack(&loss);
    ok(num_packets_lost == 2);
    ok(num_persistent_congestion == 1);
    quicly_loss_dispose(&loss);

    /* an acknowledged packet sent between the two lost packets splits the congestion period */
    init_persistent_congestion_test(&loss);
    send_ack_eliciting(&loss, 1, QUICLY_EPOCH_INITIAL, 11);
    send_ack_eliciting(&loss, 2, QUICLY_EPOCH_HANDSHAKE, 100);
    now = 110;
    acked(&loss, 2, QUICLY_EPOCH_HANDSHAKE);
    send_ack_eliciting(&loss, 3, QUICLY_EPOCH_INITIAL, 400);
    send_ack_eliciting(&loss, 6, QUICLY_EPOCH_INITIAL, 401);
    now = 420;
    acked(&loss, 6, QUICLY_EPOCH_INITIAL);
    detect_loss_after_ack(&loss);
    ok(num_packets_lost == 2);
    ok(num_persistent_congestion == 0);
    quicly_loss_dispose(&loss);

    /* an outstanding packet between the lost packets does not interrupt persistent congestion; only an ACK does */
    init_persistent_congestion_test(&loss);
    send_ack_eliciting(&loss, 1, QUICLY_EPOCH_INITIAL, 11);
    send_ack_eliciting(&loss, 2, QUICLY_EPOCH_1RTT, 200);
    send_ack_eliciting(&loss, 3, QUICLY_EPOCH_HANDSHAKE, 400);
    send_ack_eliciting(&loss, 5, QUICLY_EPOCH_INITIAL, 401);
    send_ack_eliciting(&loss, 6, QUICLY_EPOCH_HANDSHAKE, 402);
    now = 420;
    acked(&loss, 5, QUICLY_EPOCH_INITIAL);
    acked(&loss, 6, QUICLY_EPOCH_HANDSHAKE);
    detect_loss_after_ack(&loss);
    ok(num_packets_lost == 2);
    ok(num_persistent_congestion == 1);
    quicly_loss_dispose(&loss);

    /* a late ACK at the head of the sentmap must not erase newer ACK history that separates later losses */
    init_persistent_congestion_test(&loss);
    send_ack_eliciting(&loss, 1, QUICLY_EPOCH_1RTT, 11);
    send_ack_eliciting(&loss, 2, QUICLY_EPOCH_1RTT, 12);
    send_ack_eliciting(&loss, 3, QUICLY_EPOCH_1RTT, 100);
    now = 120;
    acked(&loss, 3, QUICLY_EPOCH_1RTT);
    detect_loss_after_ack(&loss);
    ok(num_packets_lost == 2);
    ok(num_persistent_congestion == 0);
    now = 121;
    acked(&loss, 1, QUICLY_EPOCH_1RTT);
    send_ack_eliciting(&loss, 4, QUICLY_EPOCH_1RTT, 400);
    send_ack_eliciting(&loss, 7, QUICLY_EPOCH_1RTT, 401);
    now = 420;
    acked(&loss, 7, QUICLY_EPOCH_1RTT);
    detect_loss_after_ack(&loss);
    ok(num_packets_lost == 3);
    ok(num_persistent_congestion == 0);
    quicly_loss_dispose(&loss);

    /* declaring a long interval lost in a single pass triggers persistent congestion even with a large sentmap */
    init_persistent_congestion_test(&loss);
    send_ack_eliciting(&loss, 1, QUICLY_EPOCH_1RTT, 11);
    for (uint64_t pn = 2; pn <= 35; ++pn)
        send_ack_eliciting(&loss, pn, QUICLY_EPOCH_1RTT, 500 + (double)pn);
    now = 600;
    acked(&loss, 35, QUICLY_EPOCH_1RTT);
    detect_loss_after_ack(&loss);
    /* pn 1 was in flight and could not be expired before loss detection */
    ok(num_persistent_congestion == 1);
    quicly_loss_dispose(&loss);

    /* an ACK separating an expired lost packet from later losses still suppresses persistent congestion */
    init_persistent_congestion_test(&loss);
    send_ack_eliciting(&loss, 1, QUICLY_EPOCH_1RTT, 11);
    send_ack_eliciting(&loss, 2, QUICLY_EPOCH_1RTT, 12);
    send_ack_eliciting(&loss, 3, QUICLY_EPOCH_1RTT, 13);
    send_ack_eliciting(&loss, 4, QUICLY_EPOCH_1RTT, 14);
    now = 25;
    acked(&loss, 4, QUICLY_EPOCH_1RTT);
    detect_loss_after_ack(&loss);
    ok(num_packets_lost == 2 && num_persistent_congestion == 0);
    for (uint64_t pn = 5; pn <= 40; ++pn)
        send_ack_eliciting(&loss, pn, QUICLY_EPOCH_1RTT, 500 + (double)pn);
    now = 600;
    acked(&loss, 40, QUICLY_EPOCH_1RTT);
    detect_loss_after_ack(&loss);
    ok(num_persistent_congestion == 0);
    quicly_loss_dispose(&loss);

    /* an ACK block covering only a prefix of expired losses preserves the unacknowledged lost suffix */
    init_persistent_congestion_test(&loss);
    send_ack_eliciting(&loss, 1, QUICLY_EPOCH_1RTT, 11);
    send_ack_eliciting(&loss, 2, QUICLY_EPOCH_1RTT, 12);
    send_non_ack_eliciting_packets(&loss, 3, 36, 550);
    send_ack_eliciting(&loss, 37, QUICLY_EPOCH_HANDSHAKE, 610);
    send_ack_eliciting(&loss, 40, QUICLY_EPOCH_1RTT, 611);
    now = 621;
    quicly_sentmap_iter_t iter;
    ok(quicly_loss_init_sentmap_iter(&loss, &iter, now, quicly_spec_context.transport_params.max_ack_delay, 0) == 0);
    ok(quicly_sentmap_get(&iter)->packet_number == 1);
    /* lose pn 1 and pn 2 so both expire on the next init_sentmap_iter */
    acked(&loss, 40, QUICLY_EPOCH_1RTT);
    detect_loss_after_ack(&loss);
    ok(num_packets_lost == 2 && num_persistent_congestion == 0);
    now = 622;
    ok(quicly_loss_init_sentmap_iter(&loss, &iter, now, quicly_spec_context.transport_params.max_ack_delay, 0) == 0);
    uint64_t head_pn = quicly_sentmap_get(&iter)->packet_number;
    ok(head_pn > 2 && loss.persistent_congestion.expired_lost.count >= 2);
    /* ACK block strictly before expired losses preserves all of them */
    ok(quicly_loss_on_ack_block(&loss, 0, 0) == 0);
    ok(loss.persistent_congestion.expired_lost.count >= 2);
    /* partial ACK for pn 1 removes pn 1 but preserves the lost suffix starting at pn 2 */
    ok(quicly_loss_on_ack_block(&loss, 1, 1) == 0);
    ok(loss.persistent_congestion.expired_lost.count >= 1 && loss.persistent_congestion.expired_lost.entries[0].packet_number == 2);
    /* persistent congestion from preserved suffix pn 2 (t=12) to lost pn 37 (t=610) is still detected */
    send_ack_eliciting(&loss, 41, QUICLY_EPOCH_HANDSHAKE, 625);
    now = 635;
    acked(&loss, 41, QUICLY_EPOCH_HANDSHAKE);
    detect_loss_after_ack(&loss);
    ok(num_persistent_congestion == 1);
    quicly_loss_dispose(&loss);

    /* lost packets evicted behind an in-flight head packet are retained for persistent congestion */
    init_persistent_congestion_test(&loss);
    send_ack_eliciting(&loss, 1, QUICLY_EPOCH_INITIAL, 10);
    send_ack_eliciting(&loss, 2, QUICLY_EPOCH_1RTT, 11);
    send_non_ack_eliciting_packets(&loss, 3, 36, 550);
    send_ack_eliciting(&loss, 37, QUICLY_EPOCH_HANDSHAKE, 610);
    send_ack_eliciting(&loss, 40, QUICLY_EPOCH_1RTT, 611);
    now = 621;
    /* ACK 1-RTT pn 40 without touching Initial pn 1, so pn 1 stays in-flight while 1-RTT pn 2 is lost */
    acked(&loss, 40, QUICLY_EPOCH_1RTT);
    detect_loss_after_ack(&loss);
    ok(num_packets_lost == 1 && num_persistent_congestion == 0);
    now = 622;
    ok(quicly_loss_init_sentmap_iter(&loss, &iter, now, quicly_spec_context.transport_params.max_ack_delay, 0) == 0);
    /* pn 1 stayed at head (in-flight), while lost pn 2 expired behind it and was preserved */
    ok(quicly_sentmap_get(&iter)->packet_number == 1);
    ok(loss.persistent_congestion.expired_lost.count >= 1 && loss.persistent_congestion.expired_lost.entries[0].packet_number == 2);
    /* ACK pn 1, then lose pn 37 (t=610): persistent congestion from expired pn 2 (t=11) to pn 37 IS detected */
    acked(&loss, 1, QUICLY_EPOCH_INITIAL);
    send_ack_eliciting(&loss, 41, QUICLY_EPOCH_HANDSHAKE, 625);
    now = 635;
    acked(&loss, 41, QUICLY_EPOCH_HANDSHAKE);
    detect_loss_after_ack(&loss);
    ok(num_persistent_congestion == 1);
    quicly_loss_dispose(&loss);

    /* a late ACK for a packet evicted above an in-flight sentmap head is recorded in acked_packets and breaks PC */
    init_persistent_congestion_test(&loss);
    send_ack_eliciting(&loss, 1, QUICLY_EPOCH_INITIAL, 10);
    send_ack_eliciting(&loss, 2, QUICLY_EPOCH_1RTT, 11);
    send_ack_eliciting(&loss, 3, QUICLY_EPOCH_1RTT, 12);
    send_non_ack_eliciting_packets(&loss, 4, 36, 550);
    send_ack_eliciting(&loss, 37, QUICLY_EPOCH_HANDSHAKE, 610);
    send_ack_eliciting(&loss, 40, QUICLY_EPOCH_1RTT, 611);
    now = 621;
    acked(&loss, 40, QUICLY_EPOCH_1RTT);
    detect_loss_after_ack(&loss);
    ok(num_packets_lost == 2 && num_persistent_congestion == 0);
    now = 622;
    ok(quicly_loss_init_sentmap_iter(&loss, &iter, now, quicly_spec_context.transport_params.max_ack_delay, 0) == 0);
    ok(quicly_sentmap_get(&iter)->packet_number == 1);
    /* late-ACK evicted pn 3 (> head pn 1) and ACK head pn 1 -> separates pn 2 from pn 37 */
    ok(quicly_loss_on_ack_block(&loss, 3, 3) == 0);
    acked(&loss, 1, QUICLY_EPOCH_INITIAL);
    send_ack_eliciting(&loss, 41, QUICLY_EPOCH_HANDSHAKE, 625);
    now = 635;
    acked(&loss, 41, QUICLY_EPOCH_HANDSHAKE);
    detect_loss_after_ack(&loss);
    ok(num_persistent_congestion == 0);
    quicly_loss_dispose(&loss);

    /* A later loss can expire before an earlier packet in another PN space is declared lost. */
    init_persistent_congestion_test(&loss);
    send_ack_eliciting(&loss, 1, QUICLY_EPOCH_INITIAL, 11);
    send_ack_eliciting(&loss, 2, QUICLY_EPOCH_HANDSHAKE, 400);
    send_ack_eliciting(&loss, 5, QUICLY_EPOCH_HANDSHAKE, 401);
    now = 411;
    acked(&loss, 5, QUICLY_EPOCH_HANDSHAKE);
    detect_loss_after_ack(&loss);
    ok(num_packets_lost == 1 && num_persistent_congestion == 0);
    send_non_ack_eliciting_packets(&loss, 6, 41, 550);
    send_ack_eliciting(&loss, 42, QUICLY_EPOCH_INITIAL, 900);
    now = 910;
    acked(&loss, 42, QUICLY_EPOCH_INITIAL);
    ok(loss.persistent_congestion.expired_lost.count == 1 && loss.persistent_congestion.expired_lost.entries[0].packet_number == 2);
    detect_loss_after_ack(&loss);
    ok(num_packets_lost == 2 && num_persistent_congestion == 1);
    quicly_loss_dispose(&loss);

    /* An incomplete second interval retains its left endpoint when the first interval is reported. */
    init_persistent_congestion_test(&loss);
    send_ack_eliciting(&loss, 1, QUICLY_EPOCH_1RTT, 11);
    send_ack_eliciting(&loss, 2, QUICLY_EPOCH_1RTT, 400);
    send_ack_eliciting(&loss, 3, QUICLY_EPOCH_1RTT, 401);
    send_ack_eliciting(&loss, 4, QUICLY_EPOCH_1RTT, 402);
    send_ack_eliciting(&loss, 5, QUICLY_EPOCH_1RTT, 800);
    send_ack_eliciting(&loss, 6, QUICLY_EPOCH_1RTT, 801);
    send_ack_eliciting(&loss, 7, QUICLY_EPOCH_1RTT, 802);
    now = 805;
    acked(&loss, 7, QUICLY_EPOCH_1RTT);
    acked(&loss, 3, QUICLY_EPOCH_1RTT);
    detect_loss_after_ack(&loss);
    ok(num_packets_lost == 3 && num_persistent_congestion == 1);
    now = 850;
    detect_loss_after_ack(&loss);
    ok(num_packets_lost == 5 && num_persistent_congestion == 2);
    detect_loss_after_ack(&loss);
    ok(num_persistent_congestion == 2);
    quicly_loss_dispose(&loss);

    /* A late separator makes an already lost suffix reportable, including an ACK of the previous endpoint. */
    static const struct {
        uint64_t pn;
        enum { LIVE, EXPIRE_SEPARATOR, EXPIRE_FLIGHT } expiry;
    } separators[] = {{3, LIVE}, {2, LIVE}, {2, EXPIRE_SEPARATOR}, {3, EXPIRE_FLIGHT}};
    for (size_t i = 0; i < PTLS_ELEMENTSOF(separators); ++i) {
        uint64_t separator = separators[i].pn;
        init_persistent_congestion_test(&loss);
        send_ack_eliciting(&loss, 1, QUICLY_EPOCH_INITIAL, 11);
        send_ack_eliciting(&loss, 2, QUICLY_EPOCH_HANDSHAKE, 400);
        send_ack_eliciting(&loss, 3, QUICLY_EPOCH_1RTT, 401);
        send_ack_eliciting(&loss, 4, QUICLY_EPOCH_1RTT, 800);
        send_ack_eliciting(&loss, 5, QUICLY_EPOCH_1RTT, 1200);
        send_ack_eliciting(&loss, 8, QUICLY_EPOCH_INITIAL, 1201);
        send_ack_eliciting(&loss, 9, QUICLY_EPOCH_HANDSHAKE, 1202);
        now = 1212;
        acked(&loss, 8, QUICLY_EPOCH_INITIAL);
        acked(&loss, 9, QUICLY_EPOCH_HANDSHAKE);
        detect_loss_after_ack(&loss);
        ok(num_packets_lost == 2 && num_persistent_congestion == 1);
        send_ack_eliciting(&loss, 10, QUICLY_EPOCH_1RTT, 1213);
        now = 1223;
        acked(&loss, 10, QUICLY_EPOCH_1RTT);
        detect_loss_after_ack(&loss);
        ok(num_packets_lost == 5 && num_persistent_congestion == 1);
        ++now;
        if (separators[i].expiry == LIVE) {
            acked(&loss, separator, separator == 2 ? QUICLY_EPOCH_HANDSHAKE : QUICLY_EPOCH_1RTT);
        } else if (separators[i].expiry == EXPIRE_SEPARATOR) {
            quicly_sentmap_iter_t iter;
            quicly_sentmap_init_iter(&loss.sentmap, &iter);
            while (quicly_sentmap_get(&iter)->packet_number < separator)
                quicly_sentmap_skip(&iter);
            assert(quicly_sentmap_get(&iter)->packet_number == separator);
            ok(quicly_sentmap_update(&loss.sentmap, &iter, QUICLY_SENTMAP_EVENT_EXPIRED) == 0);
            ok(quicly_loss_on_ack_block(&loss, separator, separator) == 0);
        } else {
            /* Retire packets 3 through 5, which extended the original report, before ACK 3 separates packets 4 and 5. */
            quicly_sentmap_iter_t iter;
            now = 2400;
            send_non_ack_eliciting_packets(&loss, 11, 50, now);
            ok(quicly_loss_init_sentmap_iter(&loss, &iter, now, quicly_spec_context.transport_params.max_ack_delay, 0) == 0);
            ok(quicly_sentmap_get(&iter)->packet_number == 11);
            ok(quicly_loss_on_ack_block(&loss, separator, separator) == 0);
        }
        detect_loss_after_ack(&loss);
        ok(num_packets_lost == 5 && num_persistent_congestion == 2);
        ok(loss.persistent_congestion.reported.first_pn == separator + 1 && loss.persistent_congestion.reported.last_pn == 5);
        quicly_loss_dispose(&loss);
    }
}

static void test_persistent_congestion_interior_ack(void)
{
    for (int side = 0; side != 3; ++side) {
        quicly_loss_t loss;
        init_persistent_congestion_test(&loss);
        send_ack_eliciting(&loss, 1, QUICLY_EPOCH_1RTT, side == 1 ? 390 : 11);
        send_ack_eliciting(&loss, 2, QUICLY_EPOCH_1RTT, 400);
        send_ack_eliciting(&loss, 3, QUICLY_EPOCH_1RTT, 401);
        send_ack_eliciting(&loss, 4, QUICLY_EPOCH_1RTT, 800);
        send_ack_eliciting(&loss, 5, QUICLY_EPOCH_1RTT, side == 2 ? 810 : 1200);
        send_ack_eliciting(&loss, 6, QUICLY_EPOCH_HANDSHAKE, side == 2 ? 811 : 1201);
        send_ack_eliciting(&loss, 7, QUICLY_EPOCH_HANDSHAKE, side == 2 ? 1210 : 1600);
        send_ack_eliciting(&loss, 8, QUICLY_EPOCH_1RTT, 1601);
        now = 1611;
        acked(&loss, 8, QUICLY_EPOCH_1RTT);
        detect_loss_after_ack(&loss);
        ok(num_persistent_congestion == 1 && loss.persistent_congestion.reported.first_pn == 1 &&
           loss.persistent_congestion.reported.last_pn == 5);

        if (side == 0) {
            /* A late ACK can divide the interval even after its loss records leave the sentmap. */
            send_non_ack_eliciting_packets(&loss, 9, 48, 2000);
            quicly_sentmap_iter_t iter;
            now = 2000;
            ok(quicly_loss_init_sentmap_iter(&loss, &iter, now, quicly_spec_context.transport_params.max_ack_delay, 0) == 0);
            ok(quicly_sentmap_get(&iter)->packet_number == 6 && loss.persistent_congestion.expired_lost.count == 5);
            ok(quicly_loss_on_ack_block(&loss, 3, 3) == 0);
        } else {
            ++now;
            acked(&loss, 3, QUICLY_EPOCH_1RTT);
        }
        detect_loss_after_ack(&loss);
        ok(num_persistent_congestion == (side == 0 ? 2 : 1));
        ok(loss.persistent_congestion.reported.first_pn == (side == 2 ? 1 : 4));

        /* More losses can extend the suffix. A short suffix reports once it qualifies. */
        send_ack_eliciting(&loss, 49, QUICLY_EPOCH_HANDSHAKE, 2001);
        now = 2011;
        acked(&loss, 49, QUICLY_EPOCH_HANDSHAKE);
        detect_loss_after_ack(&loss);
        detect_loss_after_ack(&loss);
        ok(num_persistent_congestion == (side == 1 ? 1 : 2));
        ok(loss.persistent_congestion.reported.last_pn == (side == 2 ? 7 : 5));
        quicly_loss_dispose(&loss);
    }
}

static void test_persistent_congestion_late_ack_order(void)
{
    /* ACKs of 3 and 6 divide one report into three intervals. Each pair of remaining packets spans at least 389 ms. */
    const int64_t sent_at[] = {11, 400, 401, 500, 900, 901, 1000, 1400};
    const uint64_t ack_order[][2] = {{3, 6}, {6, 3}};
    for (size_t i = 0; i < PTLS_ELEMENTSOF(ack_order); ++i) {
        quicly_loss_t loss;
        init_persistent_congestion_test(&loss);
        for (size_t j = 0; j < PTLS_ELEMENTSOF(sent_at); ++j)
            send_ack_eliciting(&loss, j + 1, QUICLY_EPOCH_1RTT, sent_at[j]);
        send_ack_eliciting(&loss, 11, QUICLY_EPOCH_1RTT, 1410);
        now = 1420;
        acked(&loss, 11, QUICLY_EPOCH_1RTT);
        detect_loss_after_ack(&loss);
        ok(num_packets_lost == 8 && num_persistent_congestion == 1);
        for (size_t j = 0; j < PTLS_ELEMENTSOF(ack_order[i]); ++j) {
            ++now;
            acked(&loss, ack_order[i][j], QUICLY_EPOCH_1RTT);
            detect_loss_after_ack(&loss);
            ok(num_persistent_congestion == j + 2);
        }
        quicly_loss_dispose(&loss);
    }
}

static void test_persistent_congestion_ack_history(void)
{
    quicly_loss_t loss;
    init_persistent_congestion_test(&loss);
    send_ack_eliciting(&loss, 1, QUICLY_EPOCH_1RTT, 11);
    send_ack_eliciting(&loss, 2, QUICLY_EPOCH_1RTT, 400);
    send_ack_eliciting(&loss, 5, QUICLY_EPOCH_1RTT, 401);
    now = 411;
    acked(&loss, 5, QUICLY_EPOCH_1RTT);
    detect_loss_after_ack(&loss);
    ok(num_persistent_congestion == 1);

    /* Leave an ACK gap in every flight while keeping all subsequent loss episodes below the congestion period. */
    for (uint64_t first = 6; first < 6 + 9 * 40; first += 9) {
        int64_t sent_at = now + 1;
        for (uint64_t pn = first; pn < first + 9; ++pn)
            send_ack_eliciting(&loss, pn, QUICLY_EPOCH_1RTT, sent_at + (int64_t)(pn - first));
        now += 10;
        for (uint64_t pn = first + 1; pn < first + 9; ++pn)
            acked(&loss, pn, QUICLY_EPOCH_1RTT);
        detect_loss_after_ack(&loss);
    }
    ok(num_persistent_congestion == 1 && num_packets_lost == 42);
    ok(loss.persistent_congestion.acked_packets.num_ranges < 35);
    ok(loss.persistent_congestion.reported.next_ack_pn == 5);
    quicly_loss_dispose(&loss);

    /* closed reports with >2 expired losses expire after one expiration window and ignore ancient interior ACKs */
    init_persistent_congestion_test(&loss);
    const int64_t multi_sent[] = {11, 400, 401, 500, 900};
    for (size_t j = 0; j < PTLS_ELEMENTSOF(multi_sent); ++j)
        send_ack_eliciting(&loss, j + 1, QUICLY_EPOCH_1RTT, multi_sent[j]);
    send_ack_eliciting(&loss, 8, QUICLY_EPOCH_1RTT, 910);
    now = 920;
    acked(&loss, 8, QUICLY_EPOCH_1RTT);
    detect_loss_after_ack(&loss);
    ok(num_persistent_congestion == 1 && loss.persistent_congestion.reports.count == 1);
    /* in-order ACKs above the active report stay on the fast path without adding acked_packets ranges */
    /* Keep the RTT sample at 10 ms so the next second spans a full sentmap expiration window. */
    send_ack_eliciting(&loss, 9, QUICLY_EPOCH_1RTT, 1990);
    send_non_ack_eliciting_packets(&loss, 10, 45, 2000);
    now = 2000;
    acked(&loss, 9, QUICLY_EPOCH_1RTT);
    ok(loss.persistent_congestion.acked_packets.num_ranges == 0);
    quicly_sentmap_iter_t iter;
    ok(quicly_loss_init_sentmap_iter(&loss, &iter, now, quicly_spec_context.transport_params.max_ack_delay, 0) == 0);
    ok(loss.persistent_congestion.reports.count == 1 && loss.persistent_congestion.expired_lost.count == 5);
    /* once another expiration window passes after closing, the retired report and its expired losses are dropped */
    now = 3000;
    ok(quicly_loss_init_sentmap_iter(&loss, &iter, now, quicly_spec_context.transport_params.max_ack_delay, 0) == 0);
    ok(loss.persistent_congestion.reports.count == 0 && loss.persistent_congestion.expired_lost.count == 0);
    ok(quicly_loss_on_ack_block(&loss, 3, 3) == 0);
    detect_loss_after_ack(&loss);
    ok(num_persistent_congestion == 1);
    quicly_loss_dispose(&loss);
}

static void test_legacy_loss_history(void)
{
    quicly_loss_t loss;
    quicly_loss_init(&loss, &quicly_spec_context.egress[0].loss, 20, &quicly_spec_context.transport_params.max_ack_delay,
                     &quicly_spec_context.transport_params.ack_delay_exponent);
    send_ack_eliciting(&loss, 0, QUICLY_EPOCH_1RTT, 0);
    now = 10;
    acked(&loss, 0, QUICLY_EPOCH_1RTT);
    for (uint64_t flight = 0; flight < 4; ++flight) {
        uint64_t first = 1 + 40 * flight;
        int64_t at = 500 * (flight + 1);
        for (uint64_t pn = first; pn < first + 40; ++pn)
            send_ack_eliciting(&loss, pn, QUICLY_EPOCH_1RTT, at);
        now = at + 100;
        acked(&loss, first + 39, QUICLY_EPOCH_1RTT);
        ok(quicly_loss_detect_loss(&loss, now, quicly_spec_context.transport_params.max_ack_delay, 1, on_loss_detected) == 0);
        ok(!loss.persistent_congestion.enabled && loss.persistent_congestion.expired_lost.entries == NULL &&
           loss.persistent_congestion.expired_lost.count == 0 && loss.persistent_congestion.expired_lost.capacity == 0);
    }
    quicly_loss_dispose(&loss);
}

void test_loss(void)
{
    subtest("fractional-rtt", test_fractional_rtt);
    subtest("rtt-sample-floor", test_rtt_sample_floor);
    subtest("submillisecond-timers", test_submillisecond_timers);
    subtest("fractional-pto", test_fractional_pto);
    subtest("fractional-loss-deadline", test_fractional_loss_deadline);
    subtest("fractional-sentmap-timers", test_fractional_sentmap_timers);
    subtest("time-detection", test_time_detection);
    subtest("pn-detection", test_pn_detection);
    subtest("slow-cert-verify", test_slow_cert_verify);
    subtest("late-ack-threshold-adjustment", test_late_ack_threshold_adjustment);
    subtest("rtt-floor", test_rtt_floor);
    subtest("persistent-congestion", test_persistent_congestion);
    subtest("persistent-congestion-interior-ack", test_persistent_congestion_interior_ack);
    subtest("persistent-congestion-late-ack-order", test_persistent_congestion_late_ack_order);
    subtest("persistent-congestion-ack-history", test_persistent_congestion_ack_history);
    subtest("legacy-loss-history", test_legacy_loss_history);
}
