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
#include <assert.h>
#include <string.h>
#include "quicly/frame.h"

uint8_t *quicly_encode_path_challenge_frame(uint8_t *dst, int is_response, const uint8_t *data)
{
    *dst++ = is_response ? QUICLY_FRAME_TYPE_PATH_RESPONSE : QUICLY_FRAME_TYPE_PATH_CHALLENGE;
    memcpy(dst, data, QUICLY_PATH_CHALLENGE_DATA_LEN);
    dst += QUICLY_PATH_CHALLENGE_DATA_LEN;
    return dst;
}

static int ranges_contains_pn(const quicly_ranges_t *ranges, uint64_t pn)
{
    if (ranges->num_ranges == 0 || pn < ranges->ranges[0].start || pn >= ranges->ranges[ranges->num_ranges - 1].end)
        return 0;
    size_t i = ranges->num_ranges;
    while (pn < ranges->ranges[--i].start)
        ;
    return pn < ranges->ranges[i].end;
}

static uint8_t *encode_ack_frame_core(uint8_t *dst, uint8_t *dst_end, quicly_ranges_t *ranges, uint64_t *ecn_counts,
                                      uint64_t ack_delay, int has_ecn, size_t reserve_tail)
{
#define WRITE_BLOCK(start, end)                                                                                                    \
    do {                                                                                                                           \
        uint64_t _start = (start), _end = (end);                                                                                   \
        assert(_start < _end);                                                                                                     \
        if (dst_end - dst < (ptrdiff_t)(8 + reserve_tail))                                                                         \
            return NULL;                                                                                                           \
        dst = quicly_encodev(dst, _end - _start - 1);                                                                              \
    } while (0)

    size_t range_index = ranges->num_ranges - 1;

    assert(ranges->num_ranges != 0);
    if ((size_t)(dst_end - dst) <
        quicly_encodev_capacity(ranges->ranges[range_index].end - 1) + quicly_encodev_capacity(ack_delay) + 1 + reserve_tail)
        return NULL;

    dst = quicly_encodev(dst, ranges->ranges[range_index].end - 1); /* largest acknowledged */
    dst = quicly_encodev(dst, ack_delay);                           /* ack delay */
    PTLS_BUILD_ASSERT(QUICLY_MAX_ACK_BLOCKS - 1 <= 63);
    *dst++ = (uint8_t)(ranges->num_ranges - 1); /* ack blocks */

    while (1) {
        WRITE_BLOCK(ranges->ranges[range_index].start, ranges->ranges[range_index].end); /* ACK block count */
        if (range_index-- == 0)
            break;
        WRITE_BLOCK(ranges->ranges[range_index].end, ranges->ranges[range_index + 1].start);
    }

    if (has_ecn) {
        uint8_t buf[24], *p = buf;
        for (size_t i = 0; i < 3; ++i)
            p = quicly_encodev(p, ecn_counts[i]);
        size_t len = p - buf;
        if (dst_end - dst < (ptrdiff_t)(len + reserve_tail))
            return NULL;
        memcpy(dst, buf, len);
        dst += len;
    }

    return dst;

#undef WRITE_BLOCK
}

uint8_t *quicly_encode_ack_frame(uint8_t *dst, uint8_t *dst_end, quicly_ranges_t *ranges, uint64_t *ecn_counts, uint64_t ack_delay)
{
    /* emit ACK_ECN frame if any of the three ECN counts are non-zero */
    int has_ecn = (ecn_counts[0] | ecn_counts[1] | ecn_counts[2]) != 0;
    if (dst_end - dst < 1)
        return NULL;
    *dst++ = has_ecn ? QUICLY_FRAME_TYPE_ACK_ECN : QUICLY_FRAME_TYPE_ACK;
    return encode_ack_frame_core(dst, dst_end, ranges, ecn_counts, ack_delay, has_ecn, 0);
}

uint8_t *quicly_encode_path_ack_frame(uint8_t *dst, uint8_t *dst_end, uint64_t path_id, quicly_ranges_t *ranges,
                                      uint64_t *ecn_counts, uint64_t ack_delay)
{
    /* emit PATH_ACK_ECN frame if any of the three ECN counts are non-zero */
    int has_ecn = (ecn_counts[0] | ecn_counts[1] | ecn_counts[2]) != 0;
    size_t path_id_len = quicly_encodev_capacity(path_id);
    if ((size_t)(dst_end - dst) < 1 + path_id_len)
        return NULL;
    *dst++ = has_ecn ? QUICLY_FRAME_TYPE_PATH_ACK_ECN : QUICLY_FRAME_TYPE_PATH_ACK;
    dst = quicly_encodev(dst, path_id);
    return encode_ack_frame_core(dst, dst_end, ranges, ecn_counts, ack_delay, has_ecn, 0);
}

static uint8_t *encode_ack_receive_timestamps_core(uint8_t *dst, uint8_t *dst_end, quicly_ranges_t *ranges, uint64_t *ecn_counts,
                                                   uint64_t ack_delay, int has_ecn, const quicly_receive_timestamp_t *timestamps,
                                                   size_t num_timestamps, uint64_t max_timestamps, uint8_t timestamps_exponent)
{
    uint64_t largest_acked = ranges->ranges[ranges->num_ranges - 1].end - 1;

    if ((dst = encode_ack_frame_core(dst, dst_end, ranges, ecn_counts, ack_delay, has_ecn, 1)) == NULL)
        return NULL;

    /* size timestamp ranges from newest to oldest, omitting older ones if buffer space is exhausted */
    size_t avail = (size_t)(dst_end - dst), payload_bytes = 0, accepted = 0;
    uint64_t range_count = 0, cur_add_count = 0, prev_pn = 0, prev_q = 0;

    if (timestamps != NULL && max_timestamps != 0) {
        for (size_t i = num_timestamps; i > 0 && accepted < max_timestamps; --i) {
            uint64_t pn = timestamps[i - 1].packet_number;
            if (!ranges_contains_pn(ranges, pn))
                continue;
            uint64_t q = timestamps[i - 1].timestamp >> timestamps_exponent;
            assert(q <= (UINT64_C(0x3fffffffffffffff) >> timestamps_exponent));
            assert(accepted == 0 || q <= prev_q);
            uint64_t delta = accepted == 0 ? q : prev_q - q;
            size_t delta_cap = quicly_encodev_capacity(delta);

            if (accepted > 0 && prev_pn > 0 && pn == prev_pn - 1) {
                uint64_t new_add = cur_add_count + 1;
                size_t extra = quicly_encodev_capacity(new_add) - quicly_encodev_capacity(cur_add_count) + delta_cap;
                if (quicly_encodev_capacity(range_count) + payload_bytes + extra > avail)
                    break;
                payload_bytes += extra;
                cur_add_count = new_add;
            } else {
                uint64_t delta_la = largest_acked - pn;
                uint64_t new_rc = range_count + 1;
                size_t extra = quicly_encodev_capacity(delta_la) + 1 + delta_cap;
                if (quicly_encodev_capacity(new_rc) + payload_bytes + extra > avail)
                    break;
                payload_bytes += extra;
                range_count = new_rc;
                cur_add_count = 0;
            }
            prev_pn = pn;
            prev_q = q;
            ++accepted;
        }
    }

    if (accepted == 0) {
        *dst++ = 0;
        return dst;
    }

    dst = quicly_encodev(dst, range_count);
    int is_first = 1;
    size_t i = num_timestamps;
    while (accepted > 0) {
        while (!ranges_contains_pn(ranges, timestamps[i - 1].packet_number))
            --i;
        uint64_t range_largest_pn = timestamps[i - 1].packet_number;
        cur_add_count = 0;
        for (size_t j = i - 1; j > 0 && cur_add_count + 1 < accepted; --j) {
            if (!ranges_contains_pn(ranges, timestamps[j - 1].packet_number))
                continue;
            if (timestamps[j - 1].packet_number + 1 != range_largest_pn - cur_add_count)
                break;
            ++cur_add_count;
        }
        dst = quicly_encodev(dst, largest_acked - range_largest_pn);
        dst = quicly_encodev(dst, cur_add_count);
        for (uint64_t k = 0; k <= cur_add_count; ++k) {
            while (!ranges_contains_pn(ranges, timestamps[i - 1].packet_number))
                --i;
            uint64_t q = timestamps[i - 1].timestamp >> timestamps_exponent;
            uint64_t delta = is_first ? q : prev_q - q;
            dst = quicly_encodev(dst, delta);
            prev_q = q;
            is_first = 0;
            --i;
            --accepted;
        }
    }
    assert(dst <= dst_end);

    return dst;
}

uint8_t *quicly_encode_ack_receive_timestamps_frame(uint8_t *dst, uint8_t *dst_end, quicly_ranges_t *ranges, uint64_t *ecn_counts,
                                                    uint64_t ack_delay, const quicly_receive_timestamp_t *timestamps,
                                                    size_t num_timestamps, uint64_t max_timestamps, uint8_t timestamps_exponent)
{
    int has_ecn = (ecn_counts[0] | ecn_counts[1] | ecn_counts[2]) != 0;

    assert(ranges->num_ranges != 0);
    assert(timestamps_exponent <= QUICLY_MAX_RECEIVE_TIMESTAMPS_EXPONENT);

    if (dst_end - dst < QUICLY_ACK_RECEIVE_TIMESTAMPS_FRAME_CAPACITY)
        return NULL;

    dst = quicly_encodev(dst, has_ecn ? QUICLY_FRAME_TYPE_ACK_RECEIVE_TIMESTAMPS_ECN : QUICLY_FRAME_TYPE_ACK_RECEIVE_TIMESTAMPS);
    return encode_ack_receive_timestamps_core(dst, dst_end, ranges, ecn_counts, ack_delay, has_ecn, timestamps, num_timestamps,
                                              max_timestamps, timestamps_exponent);
}

uint8_t *quicly_encode_path_ack_receive_timestamps_frame(uint8_t *dst, uint8_t *dst_end, uint64_t path_id, quicly_ranges_t *ranges,
                                                         uint64_t *ecn_counts, uint64_t ack_delay,
                                                         const quicly_receive_timestamp_t *timestamps, size_t num_timestamps,
                                                         uint64_t max_timestamps, uint8_t timestamps_exponent)
{
    int has_ecn = (ecn_counts[0] | ecn_counts[1] | ecn_counts[2]) != 0;
    size_t path_id_len = quicly_encodev_capacity(path_id);

    assert(ranges->num_ranges != 0);
    assert(timestamps_exponent <= QUICLY_MAX_RECEIVE_TIMESTAMPS_EXPONENT);

    if (dst_end - dst < QUICLY_PATH_ACK_RECEIVE_TIMESTAMPS_FRAME_CAPACITY || (size_t)(dst_end - dst) < 4 + path_id_len)
        return NULL;

    dst = quicly_encodev(dst, has_ecn ? QUICLY_FRAME_TYPE_PATH_ACK_RECEIVE_TIMESTAMPS_ECN
                                      : QUICLY_FRAME_TYPE_PATH_ACK_RECEIVE_TIMESTAMPS);
    dst = quicly_encodev(dst, path_id);
    return encode_ack_receive_timestamps_core(dst, dst_end, ranges, ecn_counts, ack_delay, has_ecn, timestamps, num_timestamps,
                                              max_timestamps, timestamps_exponent);
}

quicly_error_t quicly_decode_ack_frame(const uint8_t **src, const uint8_t *end, quicly_ack_frame_t *frame, int is_ack_ecn)
{
    uint64_t i, num_gaps, gap, ack_range;

    frame->num_receive_timestamps = 0;
    frame->total_receive_timestamps = 0;
    frame->receive_timestamps_encoded = ptls_iovec_init(NULL, 0);

    if ((frame->largest_acknowledged = quicly_decodev(src, end)) == UINT64_MAX)
        goto Error;
    if ((frame->ack_delay = quicly_decodev(src, end)) == UINT64_MAX)
        goto Error;
    if ((num_gaps = quicly_decodev(src, end)) == UINT64_MAX)
        goto Error;

    if ((ack_range = quicly_decodev(src, end)) == UINT64_MAX)
        goto Error;
    if (frame->largest_acknowledged < ack_range)
        goto Error;
    frame->smallest_acknowledged = frame->largest_acknowledged - ack_range;
    frame->ack_block_lengths[0] = ack_range + 1;
    frame->num_gaps = 0;

    for (i = 0; i != num_gaps; ++i) {
        if ((gap = quicly_decodev(src, end)) == UINT64_MAX)
            goto Error;
        if ((ack_range = quicly_decodev(src, end)) == UINT64_MAX)
            goto Error;
        if (i < QUICLY_ACK_MAX_GAPS) {
            if (frame->smallest_acknowledged < gap + ack_range + 2)
                goto Error;
            frame->gaps[i] = gap + 1;
            frame->ack_block_lengths[i + 1] = ack_range + 1;
            frame->smallest_acknowledged -= gap + ack_range + 2;
            ++frame->num_gaps;
        }
    }

    if (is_ack_ecn) {
        for (i = 0; i < PTLS_ELEMENTSOF(frame->ecn_counts); ++i)
            if ((frame->ecn_counts[i] = quicly_decodev(src, end)) == UINT64_MAX)
                goto Error;
    } else {
        for (i = 0; i < PTLS_ELEMENTSOF(frame->ecn_counts); ++i)
            frame->ecn_counts[i] = 0;
    }

    return 0;
Error:
    return QUICLY_TRANSPORT_ERROR_FRAME_ENCODING;
}

quicly_error_t quicly_decode_path_ack_frame(const uint8_t **src, const uint8_t *end, uint64_t *path_id, quicly_ack_frame_t *frame,
                                            int is_ack_ecn)
{
    if ((*path_id = quicly_decodev(src, end)) == UINT64_MAX)
        return QUICLY_TRANSPORT_ERROR_FRAME_ENCODING;
    return quicly_decode_ack_frame(src, end, frame, is_ack_ecn);
}

quicly_error_t quicly_decode_ack_receive_timestamps_frame(const uint8_t **src, const uint8_t *end, quicly_ack_frame_t *frame,
                                                          int is_ack_ecn, uint64_t max_receive_timestamps_per_ack,
                                                          uint8_t receive_timestamps_exponent)
{
    uint64_t range_count, cur_ts = 0, max_unscaled_delta;
    quicly_error_t ret;

    assert(max_receive_timestamps_per_ack <= PTLS_ELEMENTSOF(frame->receive_timestamps));
    assert(receive_timestamps_exponent <= QUICLY_MAX_RECEIVE_TIMESTAMPS_EXPONENT);

    if ((ret = quicly_decode_ack_frame(src, end, frame, is_ack_ecn)) != 0)
        return ret;

    const uint8_t *ts_start = *src;
    if ((range_count = quicly_decodev(src, end)) == UINT64_MAX)
        goto Error;

    max_unscaled_delta = UINT64_C(0x3fffffffffffffff) >> receive_timestamps_exponent;

    for (uint64_t r = 0; r != range_count; ++r) {
        uint64_t delta_largest_acked, additional_count;
        if ((delta_largest_acked = quicly_decodev(src, end)) == UINT64_MAX)
            goto Error;
        if ((additional_count = quicly_decodev(src, end)) == UINT64_MAX)
            goto Error;
        if (delta_largest_acked > frame->largest_acknowledged ||
            additional_count > frame->largest_acknowledged - delta_largest_acked)
            goto Error;
        uint64_t pn = frame->largest_acknowledged - delta_largest_acked;
        for (uint64_t j = 0; j <= additional_count; ++j) {
            uint64_t delta, scaled;
            if ((delta = quicly_decodev(src, end)) == UINT64_MAX)
                goto Error;
            if (delta > max_unscaled_delta)
                goto Error;
            scaled = delta << receive_timestamps_exponent;
            if (frame->total_receive_timestamps == 0) {
                cur_ts = scaled;
            } else {
                if (scaled > cur_ts)
                    goto Error;
                cur_ts -= scaled;
            }
            if (frame->num_receive_timestamps < PTLS_ELEMENTSOF(frame->receive_timestamps)) {
                frame->receive_timestamps[frame->num_receive_timestamps++] =
                    (quicly_receive_timestamp_t){.packet_number = pn - j, .timestamp = cur_ts};
            }
            ++frame->total_receive_timestamps;
        }
    }

    frame->receive_timestamps_encoded = ptls_iovec_init(ts_start, *src - ts_start);

    if (frame->total_receive_timestamps > max_receive_timestamps_per_ack)
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;

    return 0;
Error:
    return QUICLY_TRANSPORT_ERROR_FRAME_ENCODING;
}

quicly_error_t quicly_decode_path_ack_receive_timestamps_frame(const uint8_t **src, const uint8_t *end, uint64_t *path_id,
                                                               quicly_ack_frame_t *frame, int is_ack_ecn,
                                                               uint64_t max_receive_timestamps_per_ack,
                                                               uint8_t receive_timestamps_exponent)
{
    if ((*path_id = quicly_decodev(src, end)) == UINT64_MAX)
        return QUICLY_TRANSPORT_ERROR_FRAME_ENCODING;
    return quicly_decode_ack_receive_timestamps_frame(src, end, frame, is_ack_ecn, max_receive_timestamps_per_ack,
                                                      receive_timestamps_exponent);
}

static size_t encode_close_frame(uint8_t *const base, uint64_t error_code, uint64_t offending_frame_type, const char *reason_phrase)
{
    size_t offset = 0, reason_phrase_len = strlen(reason_phrase);

#define PUSHV(v)                                                                                                                   \
    do {                                                                                                                           \
        if (base != NULL) {                                                                                                        \
            offset = quicly_encodev(base + offset, (v)) - base;                                                                    \
        } else {                                                                                                                   \
            offset += quicly_encodev_capacity(v);                                                                                  \
        }                                                                                                                          \
    } while (0)

    PUSHV(offending_frame_type == UINT64_MAX ? QUICLY_FRAME_TYPE_APPLICATION_CLOSE : QUICLY_FRAME_TYPE_TRANSPORT_CLOSE);
    PUSHV(error_code);
    if (offending_frame_type != UINT64_MAX)
        PUSHV(offending_frame_type);
    PUSHV(reason_phrase_len);
    if (base != NULL)
        memcpy(base + offset, reason_phrase, reason_phrase_len);
    offset += reason_phrase_len;

#undef PUSHV

    return offset;
}

size_t quicly_close_frame_capacity(uint64_t error_code, uint64_t offending_frame_type, const char *reason_phrase)
{
    return encode_close_frame(NULL, error_code, offending_frame_type, reason_phrase);
}

uint8_t *quicly_encode_close_frame(uint8_t *const base, uint64_t error_code, uint64_t offending_frame_type,
                                   const char *reason_phrase)
{
    return base + encode_close_frame(base, error_code, offending_frame_type, reason_phrase);
}
