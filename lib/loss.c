/*
 * Copyright (c) 2017-2020 Fastly, Kazuho Oku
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

static int has_ack_between(const quicly_loss_t *loss, size_t *range_index, uint64_t start_pn, uint64_t end_pn)
{
    while (*range_index != loss->persistent_congestion.acked_packets.num_ranges &&
           loss->persistent_congestion.acked_packets.ranges[*range_index].end <= start_pn + 1)
        ++*range_index;
    return *range_index != loss->persistent_congestion.acked_packets.num_ranges &&
           loss->persistent_congestion.acked_packets.ranges[*range_index].start < end_pn;
}

static void prune_expired_lost_upto(quicly_loss_t *loss, uint64_t max_pn)
{
    size_t drop = 0;
    while (drop < loss->persistent_congestion.expired_lost.count &&
           loss->persistent_congestion.expired_lost.entries[drop].packet_number <= max_pn)
        ++drop;
    if (drop != 0) {
        loss->persistent_congestion.expired_lost.count -= drop;
        if (loss->persistent_congestion.expired_lost.count != 0)
            memmove(loss->persistent_congestion.expired_lost.entries, loss->persistent_congestion.expired_lost.entries + drop,
                    loss->persistent_congestion.expired_lost.count * sizeof(loss->persistent_congestion.expired_lost.entries[0]));
    }
}

static void remove_expired_lost_range(quicly_loss_t *loss, uint64_t start_pn, uint64_t end_pn)
{
    size_t count = loss->persistent_congestion.expired_lost.count;
    if (count == 0)
        return;
    quicly_loss_expired_packet_t *entries = loss->persistent_congestion.expired_lost.entries;
    size_t lo = 0, hi = count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (entries[mid].packet_number < start_pn)
            lo = mid + 1;
        else
            hi = mid;
    }
    size_t first = lo;
    while (lo < count && entries[lo].packet_number <= end_pn)
        ++lo;
    if (lo > first) {
        size_t tail = count - lo;
        if (tail != 0)
            memmove(entries + first, entries + lo, tail * sizeof(entries[0]));
        loss->persistent_congestion.expired_lost.count = first + tail;
    }
}

static quicly_error_t record_expired_lost(quicly_loss_t *loss, uint64_t pn, double sent_at)
{
    size_t count = loss->persistent_congestion.expired_lost.count;
    quicly_loss_expired_packet_t *entries = loss->persistent_congestion.expired_lost.entries;
    size_t pos = count;

    if (count != 0 && pn <= entries[count - 1].packet_number) {
        size_t lo = 0, hi = count;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (entries[mid].packet_number < pn)
                lo = mid + 1;
            else
                hi = mid;
        }
        if (lo < count && entries[lo].packet_number == pn) {
            if (sent_at < entries[lo].sent_at)
                entries[lo].sent_at = sent_at;
            return 0;
        }
        pos = lo;
    }

    if (count == loss->persistent_congestion.expired_lost.capacity) {
        size_t new_cap =
            loss->persistent_congestion.expired_lost.capacity == 0 ? 16 : loss->persistent_congestion.expired_lost.capacity * 2;
        quicly_loss_expired_packet_t *new_entries = realloc(entries, new_cap * sizeof(new_entries[0]));
        if (new_entries == NULL)
            return PTLS_ERROR_NO_MEMORY;
        entries = loss->persistent_congestion.expired_lost.entries = new_entries;
        loss->persistent_congestion.expired_lost.capacity = new_cap;
    }

    if (pos < count)
        memmove(entries + pos + 1, entries + pos, (count - pos) * sizeof(entries[0]));
    entries[pos] = (quicly_loss_expired_packet_t){.packet_number = pn, .sent_at = sent_at};
    loss->persistent_congestion.expired_lost.count = count + 1;
    return 0;
}

quicly_error_t quicly_loss_on_ack_block(quicly_loss_t *r, uint64_t start_pn, uint64_t end_pn)
{
    if (!r->persistent_congestion.enabled || r->persistent_congestion.first_rtt_sample_pn == UINT64_MAX ||
        end_pn < r->persistent_congestion.first_rtt_sample_pn || start_pn > end_pn)
        return 0;
    if (start_pn < r->persistent_congestion.first_rtt_sample_pn)
        start_pn = r->persistent_congestion.first_rtt_sample_pn;

    quicly_sentmap_iter_t iter;
    quicly_sentmap_init_iter(&r->sentmap, &iter);
    uint64_t sentmap_head_pn = quicly_sentmap_get(&iter)->packet_number;

    /* remove ACKed PNs while preserving any unacknowledged suffix */
    remove_expired_lost_range(r, start_pn, end_pn);

    /* any ACK strictly below sentmap_head_pn separates older expired losses from all remaining packets */
    if (start_pn < sentmap_head_pn) {
        uint64_t ack_before_head = end_pn < sentmap_head_pn ? end_pn : sentmap_head_pn - 1;
        prune_expired_lost_upto(r, ack_before_head);
    }

    /* record ACKed PNs above the earliest tracked packet so evicted losses cannot bridge across them */
    uint64_t min_pn = sentmap_head_pn;
    if (r->persistent_congestion.expired_lost.count != 0 && r->persistent_congestion.expired_lost.entries[0].packet_number < min_pn)
        min_pn = r->persistent_congestion.expired_lost.entries[0].packet_number;
    if (end_pn > min_pn && end_pn != UINT64_MAX) {
        uint64_t rec_start = start_pn > min_pn ? start_pn : min_pn + 1;
        return quicly_ranges_add(&r->persistent_congestion.acked_packets, rec_start, end_pn + 1);
    }
    return 0;
}

quicly_error_t quicly_loss_init_sentmap_iter(quicly_loss_t *loss, quicly_sentmap_iter_t *iter, int64_t now, uint32_t max_ack_delay,
                                             int is_closing)
{
    quicly_sentmap_init_iter(&loss->sentmap, iter);

    double retire_before = now - quicly_loss_get_sentmap_expiration_time(loss, max_ack_delay);

    if (!loss->persistent_congestion.enabled || loss->persistent_congestion.first_rtt_sample_pn == UINT64_MAX) {
        loss->persistent_congestion.expired_lost.count = 0;
    } else if (loss->persistent_congestion.first_rtt_sample_pn != 0) {
        prune_expired_lost_upto(loss, loss->persistent_congestion.first_rtt_sample_pn - 1);
    }

    /* Retire entries older than the time specified, unless the connection is alive and the number of packets in the sentmap is
     * below 32 packets. This exception (the threshold of 32) exists to be capable of recognizing excessively late-ACKs when under
     * heavy loss; in such case, 32 is more than enough, yet small enough that the memory footprint does not matter. */
    const quicly_sent_packet_t *sent;
    quicly_error_t ret;
    while ((sent = quicly_sentmap_get(iter))->sent_at <= retire_before) {
        if (!is_closing && loss->sentmap.num_packets < 32)
            break;
        if (sent->cc_bytes_in_flight != 0) {
            /* cannot retire packets with cc_bytes_in_flight, but we may find retirable ones later in the map */
            quicly_sentmap_skip(iter);
            continue;
        }
        /* preserve expired lost ack-eliciting packets for persistent congestion, even behind an in-flight head */
        if (loss->persistent_congestion.enabled && sent->packet_number >= loss->persistent_congestion.first_rtt_sample_pn &&
            sent->ack_eliciting) {
            if ((ret = record_expired_lost(loss, sent->packet_number, sent->sent_at)) != 0)
                return ret;
        }
        if ((ret = quicly_sentmap_update(&loss->sentmap, iter, QUICLY_SENTMAP_EVENT_EXPIRED)) != 0)
            return ret;
    }

    /* rewind iter to the head of the sentmap, before returning it to the caller */
    quicly_sentmap_init_iter(&loss->sentmap, iter);

    /* prune expired losses separated from the sentmap head by an ACK, then trim obsolete ACK history */
    uint64_t head_pn = quicly_sentmap_get(iter)->packet_number;
    if (loss->persistent_congestion.expired_lost.count != 0 && loss->persistent_congestion.acked_packets.num_ranges != 0) {
        uint64_t max_ack_before_head = UINT64_MAX;
        for (size_t i = 0; i < loss->persistent_congestion.acked_packets.num_ranges; ++i) {
            quicly_range_t range = loss->persistent_congestion.acked_packets.ranges[i];
            if (range.start >= head_pn)
                break;
            uint64_t hi = range.end < head_pn ? range.end - 1 : head_pn - 1;
            max_ack_before_head = hi;
        }
        if (max_ack_before_head != UINT64_MAX)
            prune_expired_lost_upto(loss, max_ack_before_head);
    }
    if (loss->persistent_congestion.acked_packets.num_ranges != 0) {
        uint64_t min_pn = head_pn;
        if (loss->persistent_congestion.expired_lost.count != 0 &&
            loss->persistent_congestion.expired_lost.entries[0].packet_number < min_pn)
            min_pn = loss->persistent_congestion.expired_lost.entries[0].packet_number;
        if (min_pn == UINT64_MAX) {
            quicly_ranges_clear(&loss->persistent_congestion.acked_packets);
        } else if ((ret = quicly_ranges_subtract(&loss->persistent_congestion.acked_packets, 0, min_pn)) != 0) {
            return ret;
        }
    }

    return 0;
}

static void detect_persistent_congestion(quicly_loss_t *loss, uint64_t max_lost_pn, uint32_t max_ack_delay,
                                         quicly_loss_on_persistent_congestion_cb on_persistent_congestion)
{
    if (!loss->persistent_congestion.enabled || loss->persistent_congestion.first_rtt_sample_pn == UINT64_MAX)
        return;

    double start_at = INFINITY;
    uint64_t previous_lost_pn = UINT64_MAX;
    int detected = 0;
    size_t ack_range_index = 0, exp_index = 0;
    quicly_sentmap_iter_t iter;
    const quicly_sent_packet_t *sent;
    double congestion_period = 3 * quicly_rtt_get_pto(&loss->rtt, max_ack_delay, loss->conf->min_pto);

    quicly_sentmap_init_iter(&loss->sentmap, &iter);
    while (1) {
        while ((sent = quicly_sentmap_get(&iter))->packet_number <= max_lost_pn &&
               (sent->packet_number < loss->persistent_congestion.first_rtt_sample_pn || !sent->ack_eliciting ||
                sent->cc_bytes_in_flight != 0))
            quicly_sentmap_skip(&iter);
        int has_sent = sent->packet_number <= max_lost_pn;

        while (exp_index < loss->persistent_congestion.expired_lost.count &&
               loss->persistent_congestion.expired_lost.entries[exp_index].packet_number <
                   loss->persistent_congestion.first_rtt_sample_pn)
            ++exp_index;
        int has_exp = exp_index < loss->persistent_congestion.expired_lost.count &&
                      loss->persistent_congestion.expired_lost.entries[exp_index].packet_number <= max_lost_pn;

        if (!has_sent && !has_exp)
            break;

        uint64_t pn;
        double sent_at;
        if (has_exp &&
            (!has_sent || loss->persistent_congestion.expired_lost.entries[exp_index].packet_number < sent->packet_number)) {
            pn = loss->persistent_congestion.expired_lost.entries[exp_index].packet_number;
            sent_at = loss->persistent_congestion.expired_lost.entries[exp_index].sent_at;
            ++exp_index;
        } else {
            pn = sent->packet_number;
            sent_at = sent->sent_at;
            if (has_exp && loss->persistent_congestion.expired_lost.entries[exp_index].packet_number == pn)
                ++exp_index;
            quicly_sentmap_skip(&iter);
        }

        /* ACKed entries have already left the sentmap, so consult retained ACK history for gaps */
        if (start_at == INFINITY || has_ack_between(loss, &ack_range_index, previous_lost_pn, pn))
            start_at = sent_at;
        previous_lost_pn = pn;
        if (start_at < sent_at && sent_at - start_at >= congestion_period)
            detected = 1;
    }

    if (detected) {
        /* advance past all lost packets so far so this congestion period is not reported again */
        loss->persistent_congestion.first_rtt_sample_pn = previous_lost_pn + 1;
        prune_expired_lost_upto(loss, previous_lost_pn);
        on_persistent_congestion(loss);
    }
}

quicly_error_t quicly_loss_detect_loss_after_ack(quicly_loss_t *loss, int64_t now, uint32_t max_ack_delay, int is_1rtt_only,
                                                 quicly_loss_on_detect_cb on_loss_detected,
                                                 quicly_loss_on_persistent_congestion_cb on_persistent_congestion)
{
    /* This function ensures that the value returned in loss_time is when the next application timer should be set for loss
     * detection. if no timer is required, loss_time is set to INT64_MAX. */

    const float rtt_for_threshold = loss->rtt.latest > loss->rtt.smoothed ? loss->rtt.latest : loss->rtt.smoothed;
    double delay_until_lost = (double)rtt_for_threshold * (1024 + loss->thresholds.time_based_percentile) / 1024;
    if (delay_until_lost < 1)
        delay_until_lost = 1;
    quicly_sentmap_iter_t iter;
    const quicly_sent_packet_t *sent;
    quicly_error_t ret;
    uint64_t max_lost_pn = UINT64_MAX;
    int newly_lost_ack_eliciting = 0;

    /* Share the deadline calculation between loss detection and timer scheduling to keep floating-point rounding consistent. */
#define LOSS_DEADLINE(sent) ((sent)->sent_at + delay_until_lost)
#define CHECK_TIME_THRESHOLD(sent) (LOSS_DEADLINE(sent) <= now)
#define CHECK_PACKET_THRESHOLD(sent)                                                                                               \
    (loss->thresholds.use_packet_based &&                                                                                          \
     (int64_t)(sent)->packet_number <= largest_acked_signed - QUICLY_LOSS_DEFAULT_PACKET_THRESHOLD)

    loss->loss_time = INT64_MAX;

    if ((ret = quicly_loss_init_sentmap_iter(loss, &iter, now, max_ack_delay, 0)) != 0)
        return ret;

    /* Mark packets as lost if they are smaller than the largest_acked and outside either time-threshold or packet-threshold
     * windows. Once marked as lost, cc_bytes_in_flight becomes zero. */
    while ((sent = quicly_sentmap_get(&iter))->packet_number != UINT64_MAX) {
        int64_t largest_acked_signed = loss->largest_acked_packet_plus1.per_epoch[sent->ack_epoch] - 1;
        if ((int64_t)sent->packet_number < largest_acked_signed && (CHECK_TIME_THRESHOLD(sent) || CHECK_PACKET_THRESHOLD(sent))) {
            if (sent->ack_eliciting)
                max_lost_pn = sent->packet_number;
            if (sent->cc_bytes_in_flight != 0) {
                if (sent->ack_eliciting && loss->persistent_congestion.first_rtt_sample_pn <= sent->packet_number)
                    newly_lost_ack_eliciting = 1;
                const quicly_sentmap_iter_t *previous_iter = loss->on_loss_iter;
                loss->on_loss_iter = &iter;
                on_loss_detected(loss, sent, !CHECK_PACKET_THRESHOLD(sent));
                loss->on_loss_iter = previous_iter;
                if ((ret = quicly_sentmap_update(&loss->sentmap, &iter, QUICLY_SENTMAP_EVENT_LOST)) != 0)
                    return ret;
            } else {
                quicly_sentmap_skip(&iter);
            }
        } else {
            /* When only one PN space is active, it is possible to stop looking for packets that have to be considered lost and
             * continue on to calculating the loss time. Otherwise, iterate through the entire sentmap. */
            if (is_1rtt_only)
                break;
            if (sent->ack_eliciting && sent->cc_bytes_in_flight == 0)
                max_lost_pn = sent->packet_number;
            quicly_sentmap_skip(&iter);
        }
    }

#undef CHECK_TIME_THRESHOLD
#undef CHECK_PACKET_THRESHOLD

    if (!is_1rtt_only) {
        quicly_sentmap_init_iter(&loss->sentmap, &iter);
        sent = quicly_sentmap_get(&iter);
    }

    /* schedule time-threshold alarm if there is a packet outstanding that is smaller than largest_acked */
    while (sent->sent_at != INFINITY && sent->packet_number + 1 < loss->largest_acked_packet_plus1.per_epoch[sent->ack_epoch]) {
        if (sent->cc_bytes_in_flight != 0) {
            assert(now < LOSS_DEADLINE(sent));
            loss->loss_time = ceil(LOSS_DEADLINE(sent));
            break;
        }
        quicly_sentmap_skip(&iter);
        sent = quicly_sentmap_get(&iter);
    }

#undef LOSS_DEADLINE

    if (newly_lost_ack_eliciting && on_persistent_congestion != NULL)
        detect_persistent_congestion(loss, max_lost_pn, max_ack_delay, on_persistent_congestion);

    return 0;
}

quicly_error_t quicly_loss_detect_loss(quicly_loss_t *loss, int64_t now, uint32_t max_ack_delay, int is_1rtt_only,
                                       quicly_loss_on_detect_cb on_loss_detected)
{
    return quicly_loss_detect_loss_after_ack(loss, now, max_ack_delay, is_1rtt_only, on_loss_detected, NULL);
}
