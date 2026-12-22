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
        if ((size_t)(dst_end - dst) < quicly_encodev_capacity(_end - _start - 1) + reserve_tail)                                                  \
            return NULL;                                                                                                           \
        dst = quicly_encodev(dst, _end - _start - 1);                                                                              \
    } while (0)

    size_t range_index = ranges->num_ranges - 1;

    assert(ranges->num_ranges != 0);
    if (ranges->num_ranges > QUICLY_MAX_ACK_BLOCKS ||
        (size_t)(dst_end - dst) <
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

    /* filter and size timestamp ranges from newest to oldest, omitting older ones if buffer space is exhausted */
    size_t avail = (size_t)(dst_end - dst), payload_bytes = 0, accepted = 0;
    uint64_t range_count = 0, cur_add_count = 0, prev_pn = 0, prev_q = 0;
    const quicly_receive_timestamp_t *picked[QUICLY_MAX_RECEIVE_TIMESTAMPS];
    size_t limit = max_timestamps < PTLS_ELEMENTSOF(picked) ? (size_t)max_timestamps : PTLS_ELEMENTSOF(picked);

    if (timestamps != NULL && limit != 0) {
        for (size_t i = num_timestamps; i > 0 && accepted < limit; --i) {
            uint64_t pn = timestamps[i - 1].packet_number;
            if (!ranges_contains_pn(ranges, pn))
                continue;
            uint64_t q = timestamps[i - 1].timestamp >> timestamps_exponent;
            assert(q <= (UINT64_C(0x3fffffffffffffff) >> timestamps_exponent));
            assert(accepted == 0 || q <= prev_q);
            size_t delta_cap = quicly_encodev_capacity(accepted == 0 ? q : prev_q - q);

            if (accepted > 0 && prev_pn > 0 && pn == prev_pn - 1) {
                uint64_t new_add = cur_add_count + 1;
                size_t extra = quicly_encodev_capacity(new_add) - quicly_encodev_capacity(cur_add_count) + delta_cap;
                if (quicly_encodev_capacity(range_count) + payload_bytes + extra > avail)
                    break;
                payload_bytes += extra;
                cur_add_count = new_add;
            } else {
                uint64_t new_rc = range_count + 1;
                size_t extra = quicly_encodev_capacity(largest_acked - pn) + 1 + delta_cap;
                if (quicly_encodev_capacity(new_rc) + payload_bytes + extra > avail)
                    break;
                payload_bytes += extra;
                range_count = new_rc;
                cur_add_count = 0;
            }
            prev_pn = pn;
            prev_q = q;
            picked[accepted++] = timestamps + (i - 1);
        }
    }

    if (accepted == 0) {
        *dst++ = 0;
        return dst;
    }

    dst = quicly_encodev(dst, range_count);
    for (size_t i = 0; i < accepted;) {
        uint64_t range_largest = picked[i]->packet_number, add = 0;
        while (i + add + 1 < accepted && picked[i + add + 1]->packet_number + 1 == range_largest - add)
            ++add;
        dst = quicly_encodev(dst, largest_acked - range_largest);
        dst = quicly_encodev(dst, add);
        for (uint64_t k = 0; k <= add; ++k, ++i) {
            uint64_t q = picked[i]->timestamp >> timestamps_exponent;
            dst = quicly_encodev(dst, i == 0 ? q : prev_q - q);
            prev_q = q;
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
    uint64_t i, num_gaps, gap, ack_range, smallest;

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
    smallest = frame->smallest_acknowledged;
    frame->ack_block_lengths[0] = ack_range + 1;
    frame->num_gaps = 0;

    for (i = 0; i != num_gaps; ++i) {
        if ((gap = quicly_decodev(src, end)) == UINT64_MAX)
            goto Error;
        if ((ack_range = quicly_decodev(src, end)) == UINT64_MAX)
            goto Error;
        /* even ranges that do not fit in output must be well formed */
        if (smallest < gap + ack_range + 2)
            goto Error;
        smallest -= gap + ack_range + 2;
        if (i < QUICLY_ACK_MAX_GAPS) {
            frame->gaps[i] = gap + 1;
            frame->ack_block_lengths[i + 1] = ack_range + 1;
            frame->smallest_acknowledged = smallest;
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

#if QUICLY_HAVE_FLEXICAST
static size_t fc_frame_prefix_capacity(uint64_t frame_type, const quicly_flexicast_flow_id_t *flow_id, uint64_t sequence)
{
    if (!quicly_flexicast_flow_id_is_valid(flow_id) || sequence > PTLS_QUICINT_MAX)
        return 0;
    return quicly_encodev_capacity(frame_type) + 1 + flow_id->len + quicly_encodev_capacity(sequence);
}

static uint8_t *encode_fc_frame_prefix(uint8_t *dst, uint64_t frame_type, const quicly_flexicast_flow_id_t *flow_id,
                                       uint64_t sequence)
{
    dst = quicly_encodev(dst, frame_type);
    *dst++ = flow_id->len;
    memcpy(dst, flow_id->bytes, flow_id->len);
    dst += flow_id->len;
    return quicly_encodev(dst, sequence);
}

static quicly_error_t decode_fc_frame_prefix(const uint8_t **src, const uint8_t *end, quicly_flexicast_flow_id_t *flow_id,
                                             uint64_t *sequence)
{
    if (*src == end)
        return QUICLY_TRANSPORT_ERROR_FRAME_ENCODING;
    flow_id->len = *(*src)++;
    if (!quicly_flexicast_flow_id_is_valid(flow_id) || (size_t)(end - *src) < flow_id->len)
        return QUICLY_TRANSPORT_ERROR_FRAME_ENCODING;
    memcpy(flow_id->bytes, *src, flow_id->len);
    *src += flow_id->len;
    if ((*sequence = quicly_decodev(src, end)) == UINT64_MAX)
        return QUICLY_TRANSPORT_ERROR_FRAME_ENCODING;
    return 0;
}

size_t quicly_fc_announce_frame_capacity(const quicly_flexicast_announce_frame_t *frame)
{
    size_t prefix, address_size;

    if (frame == NULL || (frame->ip_version != 4 && frame->ip_version != 6) ||
        (prefix = fc_frame_prefix_capacity(QUICLY_FRAME_TYPE_FC_ANNOUNCE, &frame->flow_id, frame->sequence)) == 0)
        return 0;
    address_size = frame->ip_version == 4 ? 4 : 16;
    return prefix + 1 + 2 * address_size + 2 + 8;
}

uint8_t *quicly_encode_fc_announce_frame(uint8_t *dst, const quicly_flexicast_announce_frame_t *frame)
{
    size_t address_size;

    assert(quicly_fc_announce_frame_capacity(frame) != 0);
    address_size = frame->ip_version == 4 ? 4 : 16;
    dst = encode_fc_frame_prefix(dst, QUICLY_FRAME_TYPE_FC_ANNOUNCE, &frame->flow_id, frame->sequence);
    *dst++ = frame->ip_version;
    memcpy(dst, frame->source_ip, address_size);
    dst += address_size;
    memcpy(dst, frame->group_ip, address_size);
    dst += address_size;
    dst = quicly_encode16(dst, frame->udp_port);
    return quicly_encode64(dst, frame->ack_delay_msec);
}

quicly_error_t quicly_decode_fc_announce_frame(const uint8_t **src, const uint8_t *end, quicly_flexicast_announce_frame_t *frame)
{
    size_t address_size;
    quicly_error_t ret;

    memset(frame, 0, sizeof(*frame));
    if ((ret = decode_fc_frame_prefix(src, end, &frame->flow_id, &frame->sequence)) != 0)
        return ret;
    if (*src == end || (**src != 4 && **src != 6))
        return QUICLY_TRANSPORT_ERROR_FRAME_ENCODING;
    frame->ip_version = *(*src)++;
    address_size = frame->ip_version == 4 ? 4 : 16;
    if ((size_t)(end - *src) < 2 * address_size + 2 + 8)
        return QUICLY_TRANSPORT_ERROR_FRAME_ENCODING;
    memcpy(frame->source_ip, *src, address_size);
    *src += address_size;
    memcpy(frame->group_ip, *src, address_size);
    *src += address_size;
    frame->udp_port = quicly_decode16(src);
    frame->ack_delay_msec = quicly_decode64(src);
    return 0;
}

static int valid_fc_state_action(uint64_t action)
{
    return action == QUICLY_FLEXICAST_STATE_JOIN || action == QUICLY_FLEXICAST_STATE_LEAVE ||
           action == QUICLY_FLEXICAST_STATE_LISTEN;
}

size_t quicly_fc_state_frame_capacity(const quicly_flexicast_state_frame_t *frame)
{
    size_t prefix;

    if (frame == NULL || !valid_fc_state_action(frame->action) ||
        (prefix = fc_frame_prefix_capacity(QUICLY_FRAME_TYPE_FC_STATE, &frame->flow_id, frame->sequence)) == 0)
        return 0;
    return prefix + 8;
}

uint8_t *quicly_encode_fc_state_frame(uint8_t *dst, const quicly_flexicast_state_frame_t *frame)
{
    assert(quicly_fc_state_frame_capacity(frame) != 0);
    dst = encode_fc_frame_prefix(dst, QUICLY_FRAME_TYPE_FC_STATE, &frame->flow_id, frame->sequence);
    return quicly_encode64(dst, frame->action);
}

quicly_error_t quicly_decode_fc_state_frame(const uint8_t **src, const uint8_t *end, quicly_flexicast_state_frame_t *frame)
{
    quicly_error_t ret;

    memset(frame, 0, sizeof(*frame));
    if ((ret = decode_fc_frame_prefix(src, end, &frame->flow_id, &frame->sequence)) != 0)
        return ret;
    if ((size_t)(end - *src) < 8)
        return QUICLY_TRANSPORT_ERROR_FRAME_ENCODING;
    frame->action = quicly_decode64(src);
    if (!valid_fc_state_action(frame->action))
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    return 0;
}

static size_t fc_key_hash_length(uint64_t algorithm)
{
    /* RFC 9001 section 5.3 permitted TLS 1.3 cipher suites (zero-extended 16-bit IDs) */
    switch (algorithm) {
    case 0x1301: /* TLS_AES_128_GCM_SHA256 */
    case 0x1303: /* TLS_CHACHA20_POLY1305_SHA256 */
    case 0x1304: /* TLS_AES_128_CCM_SHA256 */
        return 32;
    case 0x1302: /* TLS_AES_256_GCM_SHA384 */
        return 48;
    default:
        return 0;
    }
}

size_t quicly_fc_key_frame_capacity(const quicly_flexicast_key_frame_t *frame)
{
    size_t prefix, pn_capacity, key_len_capacity, hash_len;

    if (frame == NULL || frame->first_packet_number > PTLS_QUICINT_MAX || (hash_len = fc_key_hash_length(frame->algorithm)) == 0 ||
        frame->key.len != hash_len || frame->key.base == NULL ||
        (prefix = fc_frame_prefix_capacity(QUICLY_FRAME_TYPE_FC_KEY, &frame->flow_id, frame->sequence)) == 0)
        return 0;
    pn_capacity = quicly_encodev_capacity(frame->first_packet_number);
    key_len_capacity = quicly_encodev_capacity(frame->key.len);
    if (frame->key.len > SIZE_MAX - prefix - pn_capacity - key_len_capacity - 8)
        return 0;
    return prefix + pn_capacity + key_len_capacity + frame->key.len + 8;
}

uint8_t *quicly_encode_fc_key_frame(uint8_t *dst, const quicly_flexicast_key_frame_t *frame)
{
    assert(quicly_fc_key_frame_capacity(frame) != 0);
    dst = encode_fc_frame_prefix(dst, QUICLY_FRAME_TYPE_FC_KEY, &frame->flow_id, frame->sequence);
    dst = quicly_encodev(dst, frame->first_packet_number);
    dst = quicly_encodev(dst, frame->key.len);
    if (frame->key.len != 0) {
        memcpy(dst, frame->key.base, frame->key.len);
        dst += frame->key.len;
    }
    return quicly_encode64(dst, frame->algorithm);
}

quicly_error_t quicly_decode_fc_key_frame(const uint8_t **src, const uint8_t *end, quicly_flexicast_key_frame_t *frame)
{
    uint64_t key_len;
    size_t hash_len;
    quicly_error_t ret;

    memset(frame, 0, sizeof(*frame));
    if ((ret = decode_fc_frame_prefix(src, end, &frame->flow_id, &frame->sequence)) != 0)
        return ret;
    if ((frame->first_packet_number = quicly_decodev(src, end)) == UINT64_MAX ||
        (key_len = quicly_decodev(src, end)) == UINT64_MAX || (size_t)(end - *src) < 8 || key_len > (uint64_t)((end - *src) - 8))
        return QUICLY_TRANSPORT_ERROR_FRAME_ENCODING;
    frame->key = ptls_iovec_init(*src, (size_t)key_len);
    *src += key_len;
    frame->algorithm = quicly_decode64(src);
    if ((hash_len = fc_key_hash_length(frame->algorithm)) == 0)
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    if (frame->key.len != hash_len)
        return QUICLY_TRANSPORT_ERROR_FRAME_ENCODING;
    return 0;
}
#endif
