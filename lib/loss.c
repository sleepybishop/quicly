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

#define QUICLY_LOSS_MAX_CLOSED_REPORTS 16

/* first ACK range containing or following pn */
static size_t find_ack_range(const quicly_loss_t *loss, uint64_t pn)
{
    const quicly_ranges_t *acks = &loss->persistent_congestion.acked_packets;
    size_t lo = 0, hi = acks->num_ranges;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (acks->ranges[mid].end <= pn)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}

/* first report whose covered run contains or follows pn */
static size_t find_congestion_report(const quicly_loss_t *loss, uint64_t pn)
{
    size_t lo = 0, hi = loss->persistent_congestion.reports.count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (loss->persistent_congestion.reports.entries[mid].next_ack_pn <= pn)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}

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

static size_t find_expired_lost(const quicly_loss_t *loss, uint64_t pn)
{
    size_t lo = 0, hi = loss->persistent_congestion.expired_lost.count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (loss->persistent_congestion.expired_lost.entries[mid].packet_number < pn)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}

static void remove_expired_lost_range(quicly_loss_t *loss, uint64_t start_pn, uint64_t end_pn)
{
    size_t count = loss->persistent_congestion.expired_lost.count;
    quicly_loss_expired_packet_t *entries = loss->persistent_congestion.expired_lost.entries;
    size_t first = find_expired_lost(loss, start_pn), lo = first;
    while (lo < count && entries[lo].packet_number <= end_pn)
        ++lo;
    if (lo > first) {
        size_t tail = count - lo;
        if (tail != 0)
            memmove(entries + first, entries + lo, tail * sizeof(entries[0]));
        loss->persistent_congestion.expired_lost.count = first + tail;
    }
}

/* a report retains its loss evidence and extension up to the first ACK separating it from later losses */
static void prune_unreported_expired_lost(quicly_loss_t *loss, uint64_t start_pn, uint64_t end_pn)
{
    if (start_pn >= end_pn || loss->persistent_congestion.expired_lost.count == 0)
        return;
    size_t i = find_congestion_report(loss, start_pn);
    while (start_pn < end_pn && i < loss->persistent_congestion.reports.count) {
        const quicly_loss_congestion_report_t *report = loss->persistent_congestion.reports.entries + i++;
        if (report->first_pn >= end_pn)
            break;
        if (start_pn < report->first_pn)
            remove_expired_lost_range(loss, start_pn, report->first_pn - 1);
        start_pn = report->next_ack_pn;
    }
    if (start_pn < end_pn)
        remove_expired_lost_range(loss, start_pn, end_pn - 1);
}

static void remove_congestion_report(quicly_loss_t *loss, size_t i)
{
    quicly_loss_congestion_report_t *entries = loss->persistent_congestion.reports.entries;
    quicly_loss_congestion_report_t report = entries[i];
    remove_expired_lost_range(loss, report.first_pn, report.next_ack_pn - 1);
    size_t count = --loss->persistent_congestion.reports.count;
    if (i < count)
        memmove(entries + i, entries + i + 1, (count - i) * sizeof(*entries));
}

static int forget_closed_report(quicly_loss_t *loss, size_t i, double now, double expire_after)
{
    quicly_loss_congestion_report_t *entries = loss->persistent_congestion.reports.entries;
    quicly_loss_congestion_report_t *report = entries + i;
    if (report->first_late_ack_pn != UINT64_MAX || report->next_ack_pn > loss->persistent_congestion.closed_before_pn)
        return 0;
    if (report->closed_at == INFINITY && now != INFINITY)
        report->closed_at = now;
    size_t begin = find_expired_lost(loss, report->first_pn), end = find_expired_lost(loss, report->next_ack_pn);
    int expired = report->closed_at != INFINITY && now != INFINITY && now - report->closed_at > expire_after;
    /* drop retired reports with <= 2 losses immediately, and older closed reports after one expiration window */
    if (end - begin > 2 && !expired)
        return 0;
    remove_congestion_report(loss, i);
    return 1;
}

static void prune_closed_reports(quicly_loss_t *loss, double now, double expire_after)
{
    size_t closed_count = 0;
    for (size_t i = 0; i < loss->persistent_congestion.reports.count;) {
        quicly_loss_congestion_report_t *report = loss->persistent_congestion.reports.entries + i;
        if (report->next_ack_pn > loss->persistent_congestion.closed_before_pn)
            break;
        if (forget_closed_report(loss, i, now, expire_after))
            continue;
        if (report->first_late_ack_pn == UINT64_MAX)
            ++closed_count;
        ++i;
    }
    for (size_t i = 0; closed_count > QUICLY_LOSS_MAX_CLOSED_REPORTS && i < loss->persistent_congestion.reports.count;) {
        quicly_loss_congestion_report_t *report = loss->persistent_congestion.reports.entries + i;
        if (report->next_ack_pn > loss->persistent_congestion.closed_before_pn)
            break;
        if (report->first_late_ack_pn == UINT64_MAX) {
            remove_congestion_report(loss, i);
            --closed_count;
        } else {
            ++i;
        }
    }
}

static void close_expired_lost_before(quicly_loss_t *loss, uint64_t end_pn, double now, double expire_after)
{
    uint64_t start_pn = loss->persistent_congestion.closed_before_pn;
    if (start_pn >= end_pn)
        return;
    prune_unreported_expired_lost(loss, start_pn, end_pn);
    loss->persistent_congestion.closed_before_pn = end_pn;
    for (size_t i = find_congestion_report(loss, start_pn); i < loss->persistent_congestion.reports.count;) {
        if (loss->persistent_congestion.reports.entries[i].next_ack_pn > end_pn)
            break;
        if (!forget_closed_report(loss, i, now, expire_after))
            ++i;
    }
}

static quicly_error_t record_expired_lost(quicly_loss_t *loss, uint64_t pn, double sent_at)
{
    size_t count = loss->persistent_congestion.expired_lost.count;
    quicly_loss_expired_packet_t *entries = loss->persistent_congestion.expired_lost.entries;
    size_t pos = count;

    if (count != 0 && pn <= entries[count - 1].packet_number) {
        size_t lo = find_expired_lost(loss, pn);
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
    if (!r->persistent_congestion.enabled || start_pn > end_pn)
        return 0;
    if (r->persistent_congestion.first_rtt_sample_pn == UINT64_MAX || end_pn < r->persistent_congestion.first_rtt_sample_pn)
        return 0;
    if (start_pn < r->persistent_congestion.first_rtt_sample_pn)
        start_pn = r->persistent_congestion.first_rtt_sample_pn;
    if (end_pn == UINT64_MAX)
        return 0;
    uint64_t next_pn = end_pn + 1;
    for (size_t i = find_congestion_report(r, start_pn); i < r->persistent_congestion.reports.count; ++i) {
        quicly_loss_congestion_report_t *report = r->persistent_congestion.reports.entries + i;
        if (report->first_pn > end_pn)
            break;
        uint64_t separator = start_pn > report->first_pn ? start_pn : report->first_pn;
        if (separator < report->first_late_ack_pn) {
            report->first_late_ack_pn = separator;
            if (!r->persistent_congestion.separator_changed || report->first_pn < r->persistent_congestion.first_dirty_report_pn)
                r->persistent_congestion.first_dirty_report_pn = report->first_pn;
            if (!r->persistent_congestion.separator_changed || report->first_pn > r->persistent_congestion.last_dirty_report_pn)
                r->persistent_congestion.last_dirty_report_pn = report->first_pn;
            r->persistent_congestion.separator_changed = 1;
        }
    }
    quicly_sentmap_iter_t iter;
    quicly_sentmap_init_iter(&r->sentmap, &iter);
    uint64_t head_pn = quicly_sentmap_get(&iter)->packet_number;

    remove_expired_lost_range(r, start_pn, end_pn);
    if (start_pn < head_pn)
        close_expired_lost_before(r, next_pn < head_pn ? next_pn : head_pn, INFINITY, INFINITY);

    uint64_t min_pn = head_pn;
    if (r->persistent_congestion.expired_lost.count != 0 && r->persistent_congestion.expired_lost.entries[0].packet_number < min_pn)
        min_pn = r->persistent_congestion.expired_lost.entries[0].packet_number;
    if (min_pn < r->persistent_congestion.closed_before_pn)
        min_pn = r->persistent_congestion.closed_before_pn;
    if (r->persistent_congestion.separator_changed && r->persistent_congestion.first_dirty_report_pn < min_pn)
        min_pn = r->persistent_congestion.first_dirty_report_pn;
    if (next_pn > min_pn)
        return quicly_ranges_add(&r->persistent_congestion.acked_packets, start_pn > min_pn ? start_pn : min_pn, next_pn);
    return 0;
}

quicly_error_t quicly_loss_init_sentmap_iter(quicly_loss_t *loss, quicly_sentmap_iter_t *iter, int64_t now, uint32_t max_ack_delay,
                                             int is_closing)
{
    quicly_sentmap_init_iter(&loss->sentmap, iter);

    double expiration_time = quicly_loss_get_sentmap_expiration_time(loss, max_ack_delay);
    double retire_before = now - expiration_time;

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

    /* an ACK before the sentmap head closes ordinary expired loss runs; reports retain bounded history */
    uint64_t head_pn = quicly_sentmap_get(iter)->packet_number;
    size_t ack_index = find_ack_range(loss, head_pn);
    const quicly_ranges_t *acks = &loss->persistent_congestion.acked_packets;
    if (ack_index != acks->num_ranges && acks->ranges[ack_index].start < head_pn) {
        close_expired_lost_before(loss, head_pn, (double)now, expiration_time);
    } else if (ack_index != 0) {
        close_expired_lost_before(loss, acks->ranges[ack_index - 1].end, (double)now, expiration_time);
    }
    if (loss->persistent_congestion.reports.count != 0)
        prune_closed_reports(loss, (double)now, expiration_time);
    uint64_t min_pn = loss->persistent_congestion.closed_before_pn;
    if (loss->persistent_congestion.separator_changed && loss->persistent_congestion.first_dirty_report_pn < min_pn)
        min_pn = loss->persistent_congestion.first_dirty_report_pn;
    if ((ret = quicly_ranges_subtract(&loss->persistent_congestion.acked_packets, 0, min_pn)) != 0)
        return ret;
    return 0;
}

typedef struct st_persistent_congestion_run_t {
    uint64_t first_pn, last_pn;
    size_t num_packets;
} persistent_congestion_run_t;

static int find_persistent_congestion(quicly_loss_t *loss, uint64_t start_pn, uint64_t end_pn, double congestion_period,
                                      persistent_congestion_run_t *run)
{
    if (start_pn >= end_pn)
        return 0;
    double start_at = INFINITY;
    uint64_t first_lost_pn = UINT64_MAX, previous_lost_pn = UINT64_MAX;
    size_t num_packets = 0;
    int detected = 0;
    size_t ack_range_index = find_ack_range(loss, start_pn), exp_index = find_expired_lost(loss, start_pn);
    quicly_sentmap_iter_t iter;
    const quicly_sent_packet_t *sent;

    quicly_sentmap_init_iter(&loss->sentmap, &iter);
    while (1) {
        while ((sent = quicly_sentmap_get(&iter))->packet_number < end_pn &&
               (sent->packet_number < start_pn || !sent->ack_eliciting || sent->cc_bytes_in_flight != 0))
            quicly_sentmap_skip(&iter);
        int has_sent = sent->packet_number < end_pn;

        int has_exp = exp_index < loss->persistent_congestion.expired_lost.count &&
                      loss->persistent_congestion.expired_lost.entries[exp_index].packet_number < end_pn;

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
        if (start_at == INFINITY || has_ack_between(loss, &ack_range_index, previous_lost_pn, pn)) {
            if (detected)
                break;
            start_at = sent_at;
            first_lost_pn = pn;
            num_packets = 0;
        }
        previous_lost_pn = pn;
        ++num_packets;
        if (start_at < sent_at && sent_at - start_at >= congestion_period)
            detected = 1;
    }

    if (!detected)
        return 0;
    *run = (persistent_congestion_run_t){first_lost_pn, previous_lost_pn, num_packets};
    return 1;
}

static quicly_loss_congestion_report_t make_congestion_report(quicly_loss_t *loss, const persistent_congestion_run_t *run,
                                                              uint64_t end_pn, double period)
{
    const quicly_ranges_t *acks = &loss->persistent_congestion.acked_packets;
    size_t i = find_ack_range(loss, run->last_pn + 1);
    if (i < acks->num_ranges) {
        uint64_t separator = acks->ranges[i].start > run->last_pn ? acks->ranges[i].start : run->last_pn + 1;
        if (separator < end_pn)
            end_pn = separator;
    }
    return (quicly_loss_congestion_report_t){run->first_pn, run->last_pn, run->num_packets, end_pn, UINT64_MAX, period, INFINITY};
}

static quicly_error_t insert_congestion_report(quicly_loss_t *loss, size_t pos, quicly_loss_congestion_report_t report)
{
    size_t count = loss->persistent_congestion.reports.count;
    quicly_loss_congestion_report_t *entries = loss->persistent_congestion.reports.entries;
    if (count == loss->persistent_congestion.reports.capacity) {
        size_t capacity = count != 0 ? count * 2 : 4;
        entries = realloc(entries, capacity * sizeof(*entries));
        if (entries == NULL)
            return PTLS_ERROR_NO_MEMORY;
        loss->persistent_congestion.reports.entries = entries;
        loss->persistent_congestion.reports.capacity = capacity;
    }
    if (pos < count)
        memmove(entries + pos + 1, entries + pos, (count - pos) * sizeof(*entries));
    entries[pos] = report;
    loss->persistent_congestion.reports.count = count + 1;
    return 0;
}

/* notify for newly qualifying runs in a gap in the report history */
static quicly_error_t report_congestion_in_gap(quicly_loss_t *loss, size_t *pos, uint64_t start_pn, uint64_t limit_pn,
                                               uint64_t separator_pn, double period,
                                               quicly_loss_on_persistent_congestion_cb on_persistent_congestion)
{
    uint64_t generation = loss->persistent_congestion.generation;
    uint64_t end_pn = loss->persistent_congestion.largest_lost_pn_plus1;
    if (end_pn > limit_pn)
        end_pn = limit_pn;
    persistent_congestion_run_t run;
    while (find_persistent_congestion(loss, start_pn, end_pn, period, &run)) {
        quicly_loss_congestion_report_t report = make_congestion_report(loss, &run, separator_pn, period);
        if (report.next_ack_pn > limit_pn)
            break; /* this run extends into the following report */
        quicly_error_t ret = insert_congestion_report(loss, *pos, report);
        if (ret != 0)
            return ret;
        ++*pos;
        loss->persistent_congestion.reported = report;
        ++loss->persistent_congestion.num_reports;
        on_persistent_congestion(loss);
        /* a callback may reset tracking or change the sentmap */
        if (generation != loss->persistent_congestion.generation)
            break;
        start_pn = report.next_ack_pn;
    }
    return 0;
}

static quicly_error_t detect_persistent_congestion(quicly_loss_t *loss, uint32_t max_ack_delay, uint64_t first_new_lost_pn,
                                                   quicly_loss_on_persistent_congestion_cb on_persistent_congestion)
{
    if (!loss->persistent_congestion.enabled || loss->persistent_congestion.first_rtt_sample_pn == UINT64_MAX)
        return 0;

    uint64_t generation = loss->persistent_congestion.generation;
    double period = 3 * quicly_rtt_get_pto(&loss->rtt, max_ack_delay, loss->conf->min_pto);
    quicly_error_t ret;
    if (loss->persistent_congestion.separator_changed) {
        size_t i = find_congestion_report(loss, loss->persistent_congestion.first_dirty_report_pn);
        for (; i < loss->persistent_congestion.reports.count;) {
            quicly_loss_congestion_report_t *entries = loss->persistent_congestion.reports.entries;
            quicly_loss_congestion_report_t old = entries[i];
            if (old.first_pn > loss->persistent_congestion.last_dirty_report_pn)
                break;
            if (old.first_late_ack_pn == UINT64_MAX) {
                ++i;
                continue;
            }
            /* the first still-qualifying part of the old report keeps the original notification */
            size_t first = i;
            uint64_t start_pn = old.first_late_ack_pn + 1;
            persistent_congestion_run_t run = {old.first_pn, old.last_pn, old.num_packets};
            if (old.first_late_ack_pn > old.last_pn ||
                find_persistent_congestion(loss, old.first_pn, old.last_pn + 1, old.congestion_period, &run)) {
                quicly_loss_congestion_report_t report = make_congestion_report(loss, &run, old.next_ack_pn, old.congestion_period);
                report.closed_at = old.closed_at;
                entries[i++] = report;
                loss->persistent_congestion.reported = report;
                start_pn = report.next_ack_pn;
            } else {
                size_t count = --loss->persistent_congestion.reports.count;
                if (i < count)
                    memmove(entries + i, entries + i + 1, (count - i) * sizeof(*entries));
                if (loss->persistent_congestion.reported.first_pn == old.first_pn)
                    loss->persistent_congestion.reported.num_packets = 0;
            }
            if ((ret = report_congestion_in_gap(loss, &i, start_pn, old.next_ack_pn, old.next_ack_pn, period,
                                                on_persistent_congestion)) != 0)
                return ret;
            if (generation != loss->persistent_congestion.generation)
                return 0;
            uint64_t closed_before = loss->persistent_congestion.closed_before_pn;
            prune_unreported_expired_lost(loss, old.first_pn, old.next_ack_pn < closed_before ? old.next_ack_pn : closed_before);
            while (first < i) {
                if (forget_closed_report(loss, first, INFINITY, INFINITY)) {
                    --i;
                } else {
                    ++first;
                }
            }
        }
        loss->persistent_congestion.separator_changed = 0;
    }

    if (first_new_lost_pn != UINT64_MAX) {
        uint64_t start_pn = loss->persistent_congestion.first_rtt_sample_pn;
        if (start_pn < loss->persistent_congestion.closed_before_pn)
            start_pn = loss->persistent_congestion.closed_before_pn;
        size_t ack_index = find_ack_range(loss, first_new_lost_pn);
        if (ack_index != 0) {
            uint64_t next_pn = loss->persistent_congestion.acked_packets.ranges[ack_index - 1].end;
            if (start_pn < next_pn)
                start_pn = next_pn;
        }
        size_t i = find_congestion_report(loss, start_pn);
        while (start_pn < loss->persistent_congestion.largest_lost_pn_plus1) {
            const quicly_loss_congestion_report_t *entries = loss->persistent_congestion.reports.entries;
            if (i == loss->persistent_congestion.reports.count)
                return report_congestion_in_gap(loss, &i, start_pn, UINT64_MAX, UINT64_MAX, period, on_persistent_congestion);
            uint64_t first_pn = entries[i].first_pn, next_pn = entries[i].next_ack_pn;
            if ((ret = report_congestion_in_gap(loss, &i, start_pn, first_pn, UINT64_MAX, period, on_persistent_congestion)) != 0)
                return ret;
            if (generation != loss->persistent_congestion.generation)
                break;
            ++i;
            start_pn = next_pn;
        }
    }
    return 0;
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
    uint64_t first_new_lost_pn = UINT64_MAX;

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
            if (sent->cc_bytes_in_flight != 0) {
                if (sent->ack_eliciting && loss->persistent_congestion.first_rtt_sample_pn <= sent->packet_number) {
                    if (first_new_lost_pn == UINT64_MAX)
                        first_new_lost_pn = sent->packet_number;
                    if (loss->persistent_congestion.largest_lost_pn_plus1 <= sent->packet_number)
                        loss->persistent_congestion.largest_lost_pn_plus1 = sent->packet_number + 1;
                }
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

    if (on_persistent_congestion != NULL && (first_new_lost_pn != UINT64_MAX || loss->persistent_congestion.separator_changed))
        return detect_persistent_congestion(loss, max_ack_delay, first_new_lost_pn, on_persistent_congestion);

    return 0;
}

quicly_error_t quicly_loss_detect_loss(quicly_loss_t *loss, int64_t now, uint32_t max_ack_delay, int is_1rtt_only,
                                       quicly_loss_on_detect_cb on_loss_detected)
{
    return quicly_loss_detect_loss_after_ack(loss, now, max_ack_delay, is_1rtt_only, on_loss_detected, NULL);
}
