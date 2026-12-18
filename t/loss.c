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
    send_ack_eliciting(loss, 0, QUICLY_EPOCH_INITIAL, 0);
    now = 10;
    acked(loss, 0, QUICLY_EPOCH_INITIAL);
}

static void detect_loss_after_ack(quicly_loss_t *loss)
{
    ok(quicly_loss_detect_loss_after_ack(loss, now, quicly_spec_context.transport_params.max_ack_delay, 0, on_loss_detected,
                                         on_persistent_congestion) == 0);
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

    /* persistent congestion survives sentmap expiry of earlier lost packets when >32 packets are queued */
    init_persistent_congestion_test(&loss);
    send_ack_eliciting(&loss, 1, QUICLY_EPOCH_1RTT, 11);
    for (uint64_t pn = 2; pn <= 35; ++pn)
        send_ack_eliciting(&loss, pn, QUICLY_EPOCH_1RTT, 500 + (double)pn);
    now = 600;
    acked(&loss, 35, QUICLY_EPOCH_1RTT);
    detect_loss_after_ack(&loss);
    /* pn 1 expired (sent at 11 <= 600 - 4*PTO) and pn 2..32 were lost at 502..532 (>3*PTO after 11) */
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
    for (uint64_t pn = 3; pn <= 36; ++pn)
        send_ack_eliciting(&loss, pn, QUICLY_EPOCH_1RTT, 500 + (double)pn);
    now = 600;
    quicly_sentmap_iter_t iter;
    ok(quicly_loss_init_sentmap_iter(&loss, &iter, now, quicly_spec_context.transport_params.max_ack_delay, 0) == 0);
    ok(quicly_sentmap_get(&iter)->packet_number == 1);
    /* lose pn 1 and pn 2 so both expire on the next init_sentmap_iter */
    acked(&loss, 36, QUICLY_EPOCH_1RTT);
    ok(quicly_loss_detect_loss(&loss, now, quicly_spec_context.transport_params.max_ack_delay, 1, on_loss_detected) == 0);
    send_ack_eliciting(&loss, 37, QUICLY_EPOCH_1RTT, 610);
    now = 620;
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
    send_ack_eliciting(&loss, 40, QUICLY_EPOCH_1RTT, 625);
    now = 630;
    acked(&loss, 40, QUICLY_EPOCH_1RTT);
    detect_loss_after_ack(&loss);
    ok(num_persistent_congestion == 1);
    quicly_loss_dispose(&loss);

    /* lost packets evicted behind an in-flight head packet are retained for persistent congestion */
    init_persistent_congestion_test(&loss);
    send_ack_eliciting(&loss, 1, QUICLY_EPOCH_INITIAL, 10);
    send_ack_eliciting(&loss, 2, QUICLY_EPOCH_1RTT, 11);
    for (uint64_t pn = 3; pn <= 36; ++pn)
        send_ack_eliciting(&loss, pn, QUICLY_EPOCH_1RTT, 500 + (double)pn);
    now = 600;
    /* ACK 1-RTT pn 36 without touching Initial pn 1, so pn 1 stays in-flight while 1-RTT pn 2 is lost */
    acked(&loss, 36, QUICLY_EPOCH_1RTT);
    ok(quicly_loss_detect_loss(&loss, now, quicly_spec_context.transport_params.max_ack_delay, 0, on_loss_detected) == 0);
    send_ack_eliciting(&loss, 37, QUICLY_EPOCH_1RTT, 610);
    now = 620;
    ok(quicly_loss_init_sentmap_iter(&loss, &iter, now, quicly_spec_context.transport_params.max_ack_delay, 0) == 0);
    /* pn 1 stayed at head (in-flight), while lost pn 2 expired behind it and was preserved */
    ok(quicly_sentmap_get(&iter)->packet_number == 1);
    ok(loss.persistent_congestion.expired_lost.count >= 1 && loss.persistent_congestion.expired_lost.entries[0].packet_number == 2);
    /* ACK pn 1, then lose pn 37 (t=610): persistent congestion from expired pn 2 (t=11) to pn 37 IS detected */
    acked(&loss, 1, QUICLY_EPOCH_INITIAL);
    send_ack_eliciting(&loss, 40, QUICLY_EPOCH_1RTT, 625);
    now = 630;
    acked(&loss, 40, QUICLY_EPOCH_1RTT);
    detect_loss_after_ack(&loss);
    ok(num_persistent_congestion == 1);
    quicly_loss_dispose(&loss);

    /* a late ACK for a packet evicted above an in-flight sentmap head is recorded in acked_packets and breaks PC */
    init_persistent_congestion_test(&loss);
    send_ack_eliciting(&loss, 1, QUICLY_EPOCH_INITIAL, 10);
    send_ack_eliciting(&loss, 2, QUICLY_EPOCH_1RTT, 11);
    send_ack_eliciting(&loss, 3, QUICLY_EPOCH_1RTT, 12);
    for (uint64_t pn = 4; pn <= 36; ++pn)
        send_ack_eliciting(&loss, pn, QUICLY_EPOCH_1RTT, 500 + (double)pn);
    now = 600;
    acked(&loss, 36, QUICLY_EPOCH_1RTT);
    ok(quicly_loss_detect_loss(&loss, now, quicly_spec_context.transport_params.max_ack_delay, 0, on_loss_detected) == 0);
    send_ack_eliciting(&loss, 37, QUICLY_EPOCH_1RTT, 610);
    now = 620;
    ok(quicly_loss_init_sentmap_iter(&loss, &iter, now, quicly_spec_context.transport_params.max_ack_delay, 0) == 0);
    ok(quicly_sentmap_get(&iter)->packet_number == 1);
    /* late-ACK evicted pn 3 (> head pn 1) and ACK head pn 1 -> separates pn 2 from pn 4..37 */
    ok(quicly_loss_on_ack_block(&loss, 3, 3) == 0);
    acked(&loss, 1, QUICLY_EPOCH_INITIAL);
    send_ack_eliciting(&loss, 40, QUICLY_EPOCH_1RTT, 625);
    now = 630;
    acked(&loss, 40, QUICLY_EPOCH_1RTT);
    detect_loss_after_ack(&loss);
    ok(num_persistent_congestion == 0);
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
}
