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
#include "quicly/frame.h"
#include "test.h"

static void test_ack_decode_underflow(void)
{
    quicly_ack_frame_t decoded;

    { /* ack pn=0 */
        const uint8_t pat[] = {0, 0, 0, 0}, *src = pat;
        ok(quicly_decode_ack_frame(&src, pat + sizeof(pat), &decoded, 0) == 0);
        ok(src == pat + sizeof(pat));
        ok(decoded.largest_acknowledged == 0);
        ok(decoded.num_gaps == 0);
        ok(decoded.ack_block_lengths[0] == 1);
        ok(decoded.smallest_acknowledged == 0);
    }
    { /* underflow in first block length */
        const uint8_t pat[] = {0, 0, 0, 1}, *src = pat;
        ok(quicly_decode_ack_frame(&src, pat + sizeof(pat), &decoded, 0) != 0);
    }

    { /* frame with gap going down to pn=0 */
        const uint8_t pat[] = {2, 0, 1, 0, 0, 0}, *src = pat;
        ok(quicly_decode_ack_frame(&src, pat + sizeof(pat), &decoded, 0) == 0);
        ok(src == pat + sizeof(pat));
        ok(decoded.largest_acknowledged == 2);
        ok(decoded.num_gaps == 1);
        ok(decoded.ack_block_lengths[0] == 1);
        ok(decoded.ack_block_lengths[1] == 1);
        ok(decoded.smallest_acknowledged == 0);
    }

    { /* additional block length going negative */
        const uint8_t pat[] = {2, 0, 1, 0, 0, 1}, *src = pat;
        ok(quicly_decode_ack_frame(&src, pat + sizeof(pat), &decoded, 0) != 0);
    }
    { /* gap going negative */
        const uint8_t pat[] = {2, 0, 1, 0, 3, 0}, *src = pat;
        ok(quicly_decode_ack_frame(&src, pat + sizeof(pat), &decoded, 0) != 0);
    }
    { /* ranges beyond the retained limit must still be checked for underflow */
        uint8_t pat[2 * QUICLY_ACK_MAX_GAPS + 32], *end = pat;
        const uint8_t *src = pat;
        end = quicly_encodev(end, 2 * QUICLY_ACK_MAX_GAPS);
        end = quicly_encodev(end, 0);
        end = quicly_encodev(end, QUICLY_ACK_MAX_GAPS + 1);
        end = quicly_encodev(end, 0);
        for (size_t i = 0; i != QUICLY_ACK_MAX_GAPS + 1; ++i) {
            end = quicly_encodev(end, 0);
            end = quicly_encodev(end, 0);
        }
        ok(quicly_decode_ack_frame(&src, end, &decoded, 0) == QUICLY_TRANSPORT_ERROR_FRAME_ENCODING);
    }
}

static void test_ack_decode(void)
{
    {
        const uint8_t pat[] = {0x34, 0x00, 0x00, 0x11}, *src = pat;
        quicly_ack_frame_t decoded;
        ok(quicly_decode_ack_frame(&src, pat + sizeof(pat), &decoded, 0) == 0);
        ok(src == pat + sizeof(pat));
        ok(decoded.largest_acknowledged == 0x34);
        ok(decoded.num_gaps == 0);
        ok(decoded.ack_block_lengths[0] == 0x12);
        ok(decoded.smallest_acknowledged == 0x34 - 0x12 + 1);
    }

    {
        const uint8_t pat[] = {0x34, 0x00, 0x02, 0x00, 0x01, 0x02, 0x03, 0x04}, *src = pat;
        quicly_ack_frame_t decoded;
        ok(quicly_decode_ack_frame(&src, pat + sizeof(pat), &decoded, 0) == 0);
        ok(src == pat + sizeof(pat));
        ok(decoded.largest_acknowledged == 0x34);
        ok(decoded.num_gaps == 2);
        ok(decoded.ack_block_lengths[0] == 1);
        ok(decoded.gaps[0] == 2);
        ok(decoded.ack_block_lengths[1] == 3);
        ok(decoded.gaps[1] == 4);
        ok(decoded.ack_block_lengths[2] == 5);
        ok(decoded.smallest_acknowledged == 0x34 - 1 - 2 - 3 - 4 - 5 + 1);
    }

    { /* Bogus ACK Frame larger than the internal buffer */
        uint8_t pat[1024], *end = pat;
        const uint8_t *src = pat;
        uint64_t i, range_sum;
        quicly_ack_frame_t decoded;
        end = quicly_encodev(end, 0xFA00);
        end = quicly_encodev(end, 0);
        end = quicly_encodev(end, QUICLY_ACK_MAX_GAPS + 30); // with excess ranges
        end = quicly_encodev(end, 8);
        for (i = 0; i < QUICLY_ACK_MAX_GAPS + 30; ++i) {
            end = quicly_encodev(end, i);      // gap
            end = quicly_encodev(end, i % 10); // ack-range
        }

        ok(quicly_decode_ack_frame(&src, end, &decoded, 0) == 0);
        ok(decoded.largest_acknowledged == 0xFA00);
        ok(decoded.ack_delay == 0);
        ok(decoded.num_gaps == QUICLY_ACK_MAX_GAPS);
        ok(decoded.ack_block_lengths[0] == 8 + 1); // first ack-range
        range_sum = decoded.ack_block_lengths[0];
        for (i = 0; i < decoded.num_gaps; ++i) {
            ok(decoded.gaps[i] == i + 1);
            ok(decoded.ack_block_lengths[i + 1] == (i % 10) + 1);
            range_sum += decoded.gaps[i] + decoded.ack_block_lengths[i + 1];
        }
        ok(src == end); // decoded the entire frame
        ok(decoded.smallest_acknowledged == 0xFA00 - range_sum + 1);
    }

    subtest("underflow", test_ack_decode_underflow);
}

static void test_ack_encode(void)
{
    quicly_ranges_t ranges;
    uint8_t buf[256], *end;
    const uint8_t *src;
    quicly_ack_frame_t decoded;
    uint64_t ecn_counts[3] = {};

    quicly_ranges_init(&ranges);
    quicly_ranges_add(&ranges, 0x12, 0x14);

    { /* PATH_ACK must reserve the entire path ID before writing anything */
        uint8_t short_buf[3] = {0xaa, 0xbb, 0xcc};
        ok(quicly_encode_path_ack_frame(short_buf, short_buf + 2, 64, &ranges, ecn_counts, 0) == NULL);
        ok(short_buf[0] == 0xaa && short_buf[1] == 0xbb && short_buf[2] == 0xcc);
    }

    /* encode */
    end = quicly_encode_ack_frame(buf, buf + sizeof(buf), &ranges, ecn_counts, 63);
    ok(end - buf == 5);
    /* decode */
    src = buf + 1;
    ok(quicly_decode_ack_frame(&src, end, &decoded, 0) == 0);
    ok(src == end);
    ok(decoded.ack_delay == 63);
    ok(decoded.num_gaps == 0);
    ok(decoded.largest_acknowledged == 0x13);
    ok(decoded.ack_block_lengths[0] == 2);
    ok(decoded.ecn_counts[0] == 0);
    ok(decoded.ecn_counts[1] == 0);
    ok(decoded.ecn_counts[2] == 0);

    quicly_ranges_add(&ranges, 0x10, 0x11);
    ecn_counts[0] = 12;
    ecn_counts[1] = 34;
    ecn_counts[2] = 56;

    /* encode */
    end = quicly_encode_ack_frame(buf, buf + sizeof(buf), &ranges, ecn_counts, 63);
    ok(end - buf == 10);
    /* decode */
    src = buf + 1;
    ok(quicly_decode_ack_frame(&src, end, &decoded, 1) == 0);
    ok(src == end);
    ok(decoded.ack_delay == 63);
    ok(decoded.num_gaps == 1);
    ok(decoded.largest_acknowledged == 0x13);
    ok(decoded.ack_block_lengths[0] == 2);
    ok(decoded.gaps[0] == 1);
    ok(decoded.ack_block_lengths[1] == 1);
    ok(decoded.ecn_counts[0] == 12);
    ok(decoded.ecn_counts[1] == 34);
    ok(decoded.ecn_counts[2] == 56);

    quicly_ranges_clear(&ranges);
}

static void test_ack_encode_capacity(void)
{
    quicly_ranges_t ranges;
    uint64_t ecn_counts[3] = {PTLS_QUICINT_MAX, 64, 16384};
    uint8_t buf[128], reference[128];
    quicly_ranges_init(&ranges);
    ok(quicly_ranges_add(&ranges, PTLS_QUICINT_MAX - 2, PTLS_QUICINT_MAX + 1) == 0);

    for (int path = 0; path != 2; ++path) {
        uint8_t *end =
            path ? quicly_encode_path_ack_frame(reference, reference + sizeof(reference), PTLS_QUICINT_MAX, &ranges, ecn_counts,
                                                PTLS_QUICINT_MAX)
                 : quicly_encode_ack_frame(reference, reference + sizeof(reference), &ranges, ecn_counts, PTLS_QUICINT_MAX);
        ok(end != NULL);
        size_t required = (size_t)(end - reference);
        for (size_t capacity = 0; capacity <= required; ++capacity) {
            memset(buf, 0xaa, sizeof(buf));
            end = path ? quicly_encode_path_ack_frame(buf, buf + capacity, PTLS_QUICINT_MAX, &ranges, ecn_counts, PTLS_QUICINT_MAX)
                       : quicly_encode_ack_frame(buf, buf + capacity, &ranges, ecn_counts, PTLS_QUICINT_MAX);
            ok(capacity < required ? end == NULL : end == buf + required);
            int intact = 1;
            for (size_t i = capacity; i != sizeof(buf); ++i)
                intact &= buf[i] == 0xaa;
            ok(intact);
            if (capacity == required)
                ok(memcmp(buf, reference, required) == 0);
        }
    }
    quicly_ranges_clear(&ranges);
}

#if QUICLY_HAVE_FLEXICAST
static quicly_flexicast_flow_id_t make_fc_flow_id(size_t len)
{
    quicly_flexicast_flow_id_t flow_id = {0};
    flow_id.len = (uint8_t)len;
    for (size_t i = 0; i != len && i != sizeof(flow_id.bytes); ++i)
        flow_id.bytes[i] = (uint8_t)(0xa0 + i);
    return flow_id;
}

static void test_flexicast_frames(void)
{
    uint8_t encoded[256], key_bytes[32], v6_source[16], v6_group[16], *end;
    const uint8_t *src;

    for (size_t i = 0; i != sizeof(key_bytes); ++i)
        key_bytes[i] = (uint8_t)i;
    for (size_t i = 0; i != 16; ++i) {
        v6_source[i] = (uint8_t)(0x20 + i);
        v6_group[i] = (uint8_t)(0xff - i);
    }

    { /* FC_ANNOUNCE IPv4 and IPv6 */
        quicly_flexicast_announce_frame_t announce = {
            .flow_id = make_fc_flow_id(8),
            .sequence = 63,
            .ip_version = 4,
            .source_ip = {192, 0, 2, 1},
            .group_ip = {232, 1, 2, 3},
            .udp_port = 4433,
            .ack_delay_msec = 25,
        };
        size_t cap = quicly_fc_announce_frame_capacity(&announce);
        ok(cap != 0);
        end = quicly_encode_fc_announce_frame(encoded, &announce);
        ok((size_t)(end - encoded) == cap);
        ok(memcmp(encoded, "\x80\x17\x3e\x00\x08", 5) == 0);
        encoded[cap] = 0xaa;
        quicly_flexicast_announce_frame_t decoded;
        src = encoded;
        ok(quicly_decodev(&src, end + 1) == QUICLY_FRAME_TYPE_FC_ANNOUNCE);
        ok(quicly_decode_fc_announce_frame(&src, end + 1, &decoded) == 0);
        ok(src == end);
        ok(decoded.flow_id.len == announce.flow_id.len &&
           memcmp(decoded.flow_id.bytes, announce.flow_id.bytes, announce.flow_id.len) == 0);
        ok(decoded.sequence == announce.sequence && decoded.ip_version == 4);
        ok(memcmp(decoded.source_ip, announce.source_ip, 4) == 0 && memcmp(decoded.group_ip, announce.group_ip, 4) == 0);
        ok(decoded.udp_port == announce.udp_port && decoded.ack_delay_msec == announce.ack_delay_msec);
        for (size_t i = 4; i != cap; ++i) {
            src = encoded + 4;
            ok(quicly_decode_fc_announce_frame(&src, encoded + i, &decoded) == QUICLY_TRANSPORT_ERROR_FRAME_ENCODING);
        }

        announce.flow_id = make_fc_flow_id(QUICLY_FLEXICAST_MAX_FLOW_ID_SIZE);
        announce.sequence = 16384;
        announce.ip_version = 6;
        memcpy(announce.source_ip, v6_source, 16);
        memcpy(announce.group_ip, v6_group, 16);
        cap = quicly_fc_announce_frame_capacity(&announce);
        end = quicly_encode_fc_announce_frame(encoded, &announce);
        ok((size_t)(end - encoded) == cap);
        src = encoded + 4;
        ok(quicly_decode_fc_announce_frame(&src, end, &decoded) == 0 && src == end && decoded.ip_version == 6);
        ok(memcmp(decoded.source_ip, v6_source, 16) == 0 && memcmp(decoded.group_ip, v6_group, 16) == 0);
        announce.flow_id.len = 0;
        ok(quicly_fc_announce_frame_capacity(&announce) == 0);
        announce.flow_id = make_fc_flow_id(8);
        announce.ip_version = 5;
        ok(quicly_fc_announce_frame_capacity(&announce) == 0);
    }

    { /* FC_STATE */
        quicly_flexicast_state_frame_t state = {
            .flow_id = make_fc_flow_id(3), .sequence = 64, .action = QUICLY_FLEXICAST_STATE_LISTEN};
        static const uint8_t listen_wire[] = {0x80, 0x17, 0x3e, 0x01, 3, 0xa0, 0xa1, 0xa2, 0x40, 0x40, 0, 0, 0, 0, 0, 0, 0, 3};
        size_t cap = quicly_fc_state_frame_capacity(&state);
        end = quicly_encode_fc_state_frame(encoded, &state);
        ok((size_t)(end - encoded) == cap && cap == sizeof(listen_wire) && memcmp(encoded, listen_wire, sizeof(listen_wire)) == 0);
        quicly_flexicast_state_frame_t decoded;
        src = encoded + 4;
        ok(quicly_decode_fc_state_frame(&src, end, &decoded) == 0 && src == end);
        ok(decoded.sequence == state.sequence && decoded.action == QUICLY_FLEXICAST_STATE_LISTEN);
        ok(memcmp(decoded.flow_id.bytes, state.flow_id.bytes, state.flow_id.len) == 0);
        for (size_t i = 4; i != cap; ++i) {
            src = encoded + 4;
            ok(quicly_decode_fc_state_frame(&src, encoded + i, &decoded) == QUICLY_TRANSPORT_ERROR_FRAME_ENCODING);
        }
        encoded[cap - 1] = 4;
        src = encoded + 4;
        ok(quicly_decode_fc_state_frame(&src, end, &decoded) == QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION);
        state.action = 4;
        ok(quicly_fc_state_frame_capacity(&state) == 0);
    }

    { /* FC_KEY and malformed flow_id / algorithm / key lengths */
        uint8_t key48[48];
        for (size_t i = 0; i != sizeof(key48); ++i)
            key48[i] = (uint8_t)(0x40 + i);
        const struct {
            uint64_t algorithm;
            size_t hash_len;
        } valid_suites[] = {{0x1301, 32}, {0x1302, 48}, {0x1303, 32}, {0x1304, 32}};
        for (size_t s = 0; s != PTLS_ELEMENTSOF(valid_suites); ++s) {
            quicly_flexicast_key_frame_t key = {.flow_id = make_fc_flow_id(20),
                                                .sequence = 1073741824 + s,
                                                .first_packet_number = 16383,
                                                .key = ptls_iovec_init(key48, valid_suites[s].hash_len),
                                                .algorithm = valid_suites[s].algorithm};
            size_t cap = quicly_fc_key_frame_capacity(&key);
            ok(cap != 0);
            end = quicly_encode_fc_key_frame(encoded, &key);
            ok((size_t)(end - encoded) == cap);
            quicly_flexicast_key_frame_t decoded;
            src = encoded + 4;
            ok(quicly_decode_fc_key_frame(&src, end, &decoded) == 0 && src == end);
            ok(decoded.flow_id.len == key.flow_id.len && memcmp(decoded.flow_id.bytes, key.flow_id.bytes, key.flow_id.len) == 0);
            ok(decoded.sequence == key.sequence && decoded.first_packet_number == key.first_packet_number);
            ok(decoded.key.len == key.key.len && memcmp(decoded.key.base, key.key.base, key.key.len) == 0);
            ok(decoded.algorithm == key.algorithm);
            if (s == 0) {
                for (size_t i = 4; i != cap; ++i) {
                    src = encoded + 4;
                    ok(quicly_decode_fc_key_frame(&src, encoded + i, &decoded) == QUICLY_TRANSPORT_ERROR_FRAME_ENCODING);
                }
            }
        }

        /* invalid or unpermitted algorithms (including non-zero upper 48 bits and CCM_8 0x1305) -> PROTOCOL_VIOLATION */
        const uint64_t bad_algs[] = {0, 0x1305, 0x1306, UINT64_C(0x0001000000001301), UINT64_C(0x1301000000000001)};
        for (size_t i = 0; i != PTLS_ELEMENTSOF(bad_algs); ++i) {
            quicly_flexicast_key_frame_t bad_key = {.flow_id = make_fc_flow_id(4),
                                                    .sequence = 1,
                                                    .first_packet_number = 0,
                                                    .key = ptls_iovec_init(key_bytes, sizeof(key_bytes)),
                                                    .algorithm = bad_algs[i]};
            ok(quicly_fc_key_frame_capacity(&bad_key) == 0);
            /* build wire bytes directly with mismatched key length (16) to verify algorithm check takes precedence */
            uint8_t wire[64];
            uint8_t *p = wire;
            *p++ = 1;
            *p++ = 0xa0;
            p = quicly_encodev(p, 1);
            p = quicly_encodev(p, 0);
            p = quicly_encodev(p, 16);
            memset(p, 0x55, 16);
            p += 16;
            p = quicly_encode64(p, bad_algs[i]);
            quicly_flexicast_key_frame_t decoded;
            src = wire;
            ok(quicly_decode_fc_key_frame(&src, p, &decoded) == QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION);
        }

        /* valid algorithm with mismatched key length -> FRAME_ENCODING_ERROR */
        const struct {
            uint64_t algorithm;
            size_t bad_len;
        } bad_lens[] = {{0x1301, 0}, {0x1301, 16}, {0x1301, 48}, {0x1302, 32}};
        for (size_t i = 0; i != PTLS_ELEMENTSOF(bad_lens); ++i) {
            quicly_flexicast_key_frame_t bad_key = {.flow_id = make_fc_flow_id(4),
                                                    .sequence = 1,
                                                    .first_packet_number = 0,
                                                    .key = ptls_iovec_init(key48, bad_lens[i].bad_len),
                                                    .algorithm = bad_lens[i].algorithm};
            ok(quicly_fc_key_frame_capacity(&bad_key) == 0);
            uint8_t wire[96];
            uint8_t *p = wire;
            *p++ = 1;
            *p++ = 0xa0;
            p = quicly_encodev(p, 1);
            p = quicly_encodev(p, 0);
            p = quicly_encodev(p, bad_lens[i].bad_len);
            memset(p, 0x55, bad_lens[i].bad_len);
            p += bad_lens[i].bad_len;
            p = quicly_encode64(p, bad_lens[i].algorithm);
            quicly_flexicast_key_frame_t decoded;
            src = wire;
            ok(quicly_decode_fc_key_frame(&src, p, &decoded) == QUICLY_TRANSPORT_ERROR_FRAME_ENCODING);
        }

        quicly_flexicast_key_frame_t decoded;
        quicly_flexicast_announce_frame_t bad_ann;
        quicly_flexicast_state_frame_t bad_state;
        for (size_t i = 0; i != 2; ++i) {
            uint8_t bad = i == 0 ? 0 : QUICLY_FLEXICAST_MAX_FLOW_ID_SIZE + 1;
            src = &bad;
            ok(quicly_decode_fc_announce_frame(&src, &bad + 1, &bad_ann) == QUICLY_TRANSPORT_ERROR_FRAME_ENCODING);
            src = &bad;
            ok(quicly_decode_fc_state_frame(&src, &bad + 1, &bad_state) == QUICLY_TRANSPORT_ERROR_FRAME_ENCODING);
            src = &bad;
            ok(quicly_decode_fc_key_frame(&src, &bad + 1, &decoded) == QUICLY_TRANSPORT_ERROR_FRAME_ENCODING);
        }

        static const uint8_t oversized_key[] = {1,    0xa0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                                0xff, 0xff, 0, 0, 0,    0,    0,    0,    0,    0};
        src = oversized_key;
        ok(quicly_decode_fc_key_frame(&src, oversized_key + sizeof(oversized_key), &decoded) ==
           QUICLY_TRANSPORT_ERROR_FRAME_ENCODING);
    }
}
#endif

static void test_mozquic(void)
{
    quicly_stream_frame_t frame;
    static const char *mess = "\xc5\0\0\0\0\0\0\xb6\x16\x03";
    const uint8_t *p = (void *)mess, type_flags = *p++;
    quicly_decode_stream_frame(type_flags, &p, p + 9, &frame);
}

static void test_multipath_frames(void)
{
    uint8_t buf[256], *end;
    const uint8_t *src;

    { /* MAX_PATH_ID */
        quicly_max_path_id_frame_t frame = {0};
        end = quicly_encode_max_path_id_frame(buf, 0x1234);
        ok((size_t)(end - buf) == quicly_max_path_id_frame_capacity(0x1234));
        src = buf + 2;
        ok(quicly_decode_max_path_id_frame(&src, end, &frame) == 0 && src == end && frame.max_path_id == 0x1234);
        src = buf + 2;
        ok(quicly_decode_max_path_id_frame(&src, end - 1, &frame) == QUICLY_TRANSPORT_ERROR_FRAME_ENCODING);
    }

    { /* PATHS_BLOCKED */
        quicly_paths_blocked_frame_t frame = {0};
        end = quicly_encode_paths_blocked_frame(buf, 7);
        ok((size_t)(end - buf) == quicly_paths_blocked_frame_capacity(7));
        src = buf + 2;
        ok(quicly_decode_paths_blocked_frame(&src, end, &frame) == 0 && src == end && frame.max_path_id == 7);
        src = buf + 2;
        ok(quicly_decode_paths_blocked_frame(&src, buf + 2, &frame) == QUICLY_TRANSPORT_ERROR_FRAME_ENCODING);
    }

    { /* PATH_CIDS_BLOCKED */
        quicly_path_cids_blocked_frame_t frame = {0};
        end = quicly_encode_path_cids_blocked_frame(buf, 3, 42);
        ok((size_t)(end - buf) == quicly_path_cids_blocked_frame_capacity(3, 42));
        src = buf + 2;
        ok(quicly_decode_path_cids_blocked_frame(&src, end, &frame) == 0 && src == end);
        ok(frame.path_id == 3 && frame.next_sequence == 42);
        src = buf + 2;
        ok(quicly_decode_path_cids_blocked_frame(&src, end - 1, &frame) == QUICLY_TRANSPORT_ERROR_FRAME_ENCODING);
    }

    { /* PATH_STATUS_AVAILABLE and PATH_STATUS_BACKUP */
        for (int is_backup = 0; is_backup < 2; ++is_backup) {
            quicly_path_status_frame_t frame = {0};
            end = quicly_encode_path_status_frame(buf, is_backup, 2, 99);
            ok((size_t)(end - buf) == quicly_path_status_frame_capacity(is_backup, 2, 99));
            src = buf;
            uint64_t type = ptls_decode_quicint(&src, end);
            ok(type == (is_backup ? QUICLY_FRAME_TYPE_PATH_STATUS_BACKUP : QUICLY_FRAME_TYPE_PATH_STATUS_AVAILABLE));
            ok(quicly_decode_path_status_frame(&src, end, &frame) == 0 && src == end);
            ok(frame.path_id == 2 && frame.sequence == 99);
            src = buf + 2;
            ok(quicly_decode_path_status_frame(&src, end - 1, &frame) == QUICLY_TRANSPORT_ERROR_FRAME_ENCODING);
        }
    }

    { /* PATH_ABANDON */
        quicly_path_abandon_frame_t frame = {0};
        end = quicly_encode_path_abandon_frame(buf, 5, QUICLY_PATH_ABANDON_ERROR_UNSTABLE_OR_POOR);
        ok((size_t)(end - buf) == quicly_path_abandon_frame_capacity(5, QUICLY_PATH_ABANDON_ERROR_UNSTABLE_OR_POOR));
        src = buf + 2;
        ok(quicly_decode_path_abandon_frame(&src, end, &frame) == 0 && src == end);
        ok(frame.path_id == 5 && frame.error_code == QUICLY_PATH_ABANDON_ERROR_UNSTABLE_OR_POOR);
        src = buf + 2;
        ok(quicly_decode_path_abandon_frame(&src, end - 1, &frame) == QUICLY_TRANSPORT_ERROR_FRAME_ENCODING);
    }

    { /* PATH_NEW_CONNECTION_ID */
        static const uint8_t cid[8] = {1, 2, 3, 4, 5, 6, 7, 8}, srt[16] = {9, 8, 7, 6};
        quicly_path_new_connection_id_frame_t frame = {0};
        end = quicly_encode_path_new_connection_id_frame(buf, 2, 4, 1, cid, sizeof(cid), srt);
        ok((size_t)(end - buf) == quicly_path_new_connection_id_frame_capacity(2, 4, 1, sizeof(cid)));
        src = buf + 2;
        ok(quicly_decode_path_new_connection_id_frame(&src, end, &frame) == 0 && src == end);
        ok(frame.path_id == 2 && frame.base.sequence == 4 && frame.base.retire_prior_to == 1);
        ok(frame.base.cid.len == sizeof(cid) && memcmp(frame.base.cid.base, cid, sizeof(cid)) == 0);
        ok(memcmp(frame.base.stateless_reset_token, srt, sizeof(srt)) == 0);
        src = buf + 2;
        ok(quicly_decode_path_new_connection_id_frame(&src, end - 1, &frame) == QUICLY_TRANSPORT_ERROR_FRAME_ENCODING);
    }

    { /* PATH_RETIRE_CONNECTION_ID */
        quicly_path_retire_connection_id_frame_t frame = {0};
        end = quicly_encode_path_retire_connection_id_frame(buf, 1, 12);
        ok((size_t)(end - buf) == quicly_path_retire_connection_id_frame_capacity(1, 12));
        src = buf + 2;
        ok(quicly_decode_path_retire_connection_id_frame(&src, end, &frame) == 0 && src == end);
        ok(frame.path_id == 1 && frame.sequence == 12);
        src = buf + 2;
        ok(quicly_decode_path_retire_connection_id_frame(&src, end - 1, &frame) == QUICLY_TRANSPORT_ERROR_FRAME_ENCODING);
    }

    { /* PATH_ACK and PATH_ACK_ECN */
        quicly_ranges_t ranges;
        uint64_t zero_ecn[3] = {0}, ecn_counts[3] = {10, 20, 30};
        uint64_t path_id;
        quicly_ack_frame_t ack;
        quicly_ranges_init(&ranges);
        quicly_ranges_add(&ranges, 5, 8);
        for (int is_ecn = 0; is_ecn < 2; ++is_ecn) {
            end = quicly_encode_path_ack_frame(buf, buf + sizeof(buf), 3, &ranges, is_ecn ? ecn_counts : zero_ecn, 15);
            ok(end != NULL);
            src = buf;
            uint64_t type = ptls_decode_quicint(&src, end);
            ok(type == (is_ecn ? QUICLY_FRAME_TYPE_PATH_ACK_ECN : QUICLY_FRAME_TYPE_PATH_ACK));
            ok(quicly_decode_path_ack_frame(&src, end, &path_id, &ack, is_ecn) == 0 && src == end);
            ok(path_id == 3 && ack.largest_acknowledged == 7 && ack.smallest_acknowledged == 5 && ack.ack_delay == 15);
            if (is_ecn)
                ok(ack.ecn_counts[0] == 10 && ack.ecn_counts[1] == 20 && ack.ecn_counts[2] == 30);
            src = buf;
            (void)ptls_decode_quicint(&src, end);
            ok(quicly_decode_path_ack_frame(&src, end - 1, &path_id, &ack, is_ecn) == QUICLY_TRANSPORT_ERROR_FRAME_ENCODING);
        }
        quicly_ranges_clear(&ranges);
    }
}

static void test_ack_receive_timestamps(void)
{
    quicly_ranges_t ranges;
    uint8_t buf[512], *end;
    const uint8_t *src;
    quicly_ack_frame_t decoded;
    uint64_t ecn_counts[3] = {0};

    /* worked example from draft-ietf-quic-receive-ts-04 section 4.1 */
    {
        static const quicly_receive_timestamp_t ts[] = {
            {87, 300}, {88, 305}, {89, 310}, {90, 320}, {91, 330}, {96, 350}, {97, 355}, {98, 360}, {99, 370}, {100, 380},
        };
        static const uint8_t expected_ts_wire[] = {
            2,                        /* timestamp range count */
            0,    4,                  /* delta_la=0, add_cnt=4 */
            0x41, 0x7c, 10, 10, 5, 5, /* 380 (2-byte varint), 10, 10, 5, 5 */
            9,    4,                  /* delta_la=9, add_cnt=4 */
            20,   10,   10, 5,  5,
        };
        quicly_ranges_init(&ranges);
        quicly_ranges_add(&ranges, 87, 92);
        quicly_ranges_add(&ranges, 96, 101);

        end = quicly_encode_ack_receive_timestamps_frame(buf, buf + sizeof(buf), &ranges, ecn_counts, 7, ts, PTLS_ELEMENTSOF(ts),
                                                         64, 0);
        ok(end != NULL);
        src = buf;
        ok(quicly_decodev(&src, end) == QUICLY_FRAME_TYPE_ACK_RECEIVE_TIMESTAMPS);
        ok(quicly_decode_ack_receive_timestamps_frame(&src, end, &decoded, 0, 64, 0) == 0);
        ok(src == end);
        ok(decoded.largest_acknowledged == 100);
        ok(decoded.ack_delay == 7);
        ok(decoded.num_gaps == 1);
        ok(decoded.receive_timestamps_encoded.len == sizeof(expected_ts_wire));
        ok(memcmp(decoded.receive_timestamps_encoded.base, expected_ts_wire, sizeof(expected_ts_wire)) == 0);
        ok(decoded.num_receive_timestamps == 10);
        ok(decoded.total_receive_timestamps == 10);
        for (size_t i = 0; i < 10; ++i) {
            size_t rev = 9 - i;
            ok(decoded.receive_timestamps[i].packet_number == ts[rev].packet_number);
            ok(decoded.receive_timestamps[i].timestamp == ts[rev].timestamp);
        }
        quicly_ranges_clear(&ranges);
    }

    /* ECN, exponent scaling, out-of-order packet numbers across ranges, and PATH_ACK_RECEIVE_TIMESTAMPS(_ECN) */
    {
        static const quicly_receive_timestamp_t ts[] = {
            {10, 1000},
            {12, 1016},
            {11, 1040},
        };
        uint64_t ecn[3] = {5, 6, 1}, path_id = 0;
        quicly_ranges_init(&ranges);
        quicly_ranges_add(&ranges, 10, 13);

        end = quicly_encode_ack_receive_timestamps_frame(buf, buf + sizeof(buf), &ranges, ecn, 3, ts, PTLS_ELEMENTSOF(ts), 10, 3);
        ok(end != NULL);
        src = buf;
        ok(quicly_decodev(&src, end) == QUICLY_FRAME_TYPE_ACK_RECEIVE_TIMESTAMPS_ECN);
        ok(quicly_decode_ack_receive_timestamps_frame(&src, end, &decoded, 1, 10, 3) == 0);
        ok(src == end);
        ok(decoded.ecn_counts[0] == 5 && decoded.ecn_counts[1] == 6 && decoded.ecn_counts[2] == 1);
        ok(decoded.num_receive_timestamps == 3);
        ok(decoded.receive_timestamps[0].packet_number == 11 && decoded.receive_timestamps[0].timestamp == 1040);
        ok(decoded.receive_timestamps[1].packet_number == 12 && decoded.receive_timestamps[1].timestamp == 1016);
        ok(decoded.receive_timestamps[2].packet_number == 10 && decoded.receive_timestamps[2].timestamp == 1000);

        for (int is_ecn = 0; is_ecn < 2; ++is_ecn) {
            end = quicly_encode_path_ack_receive_timestamps_frame(buf, buf + sizeof(buf), 3, &ranges, is_ecn ? ecn : ecn_counts, 5,
                                                                  ts, PTLS_ELEMENTSOF(ts), 10, 3);
            ok(end != NULL);
            src = buf;
            ok(quicly_decodev(&src, end) ==
               (is_ecn ? QUICLY_FRAME_TYPE_PATH_ACK_RECEIVE_TIMESTAMPS_ECN : QUICLY_FRAME_TYPE_PATH_ACK_RECEIVE_TIMESTAMPS));
            ok(quicly_decode_path_ack_receive_timestamps_frame(&src, end, &path_id, &decoded, is_ecn, 10, 3) == 0);
            ok(src == end && path_id == 3 && decoded.ack_delay == 5 && decoded.num_receive_timestamps == 3);
            if (is_ecn)
                ok(decoded.ecn_counts[0] == 5 && decoded.ecn_counts[1] == 6 && decoded.ecn_counts[2] == 1);
            ok(decoded.receive_timestamps[0].packet_number == 11 && decoded.receive_timestamps[0].timestamp == 1040);
            ok(decoded.receive_timestamps[1].packet_number == 12 && decoded.receive_timestamps[1].timestamp == 1016);
            ok(decoded.receive_timestamps[2].packet_number == 10 && decoded.receive_timestamps[2].timestamp == 1000);
            src = buf;
            (void)quicly_decodev(&src, end);
            ok(quicly_decode_path_ack_receive_timestamps_frame(&src, end - 1, &path_id, &decoded, is_ecn, 10, 3) ==
               QUICLY_TRANSPORT_ERROR_FRAME_ENCODING);
        }

        /* max_timestamps cap retains most recently received packets */
        end = quicly_encode_ack_receive_timestamps_frame(buf, buf + sizeof(buf), &ranges, ecn_counts, 0, ts, PTLS_ELEMENTSOF(ts), 2,
                                                         0);
        ok(end != NULL);
        src = buf;
        ok(quicly_decodev(&src, end) == QUICLY_FRAME_TYPE_ACK_RECEIVE_TIMESTAMPS);
        ok(quicly_decode_ack_receive_timestamps_frame(&src, end, &decoded, 0, 2, 0) == 0);
        ok(src == end);
        ok(decoded.num_receive_timestamps == 2);
        ok(decoded.receive_timestamps[0].packet_number == 11 && decoded.receive_timestamps[0].timestamp == 1040);
        ok(decoded.receive_timestamps[1].packet_number == 12 && decoded.receive_timestamps[1].timestamp == 1016);

        /* zero timestamps emits timestamp_range_count = 0 */
        end = quicly_encode_ack_receive_timestamps_frame(buf, buf + sizeof(buf), &ranges, ecn_counts, 0, NULL, 0, 10, 0);
        ok(end != NULL);
        src = buf;
        ok(quicly_decodev(&src, end) == QUICLY_FRAME_TYPE_ACK_RECEIVE_TIMESTAMPS);
        ok(quicly_decode_ack_receive_timestamps_frame(&src, end, &decoded, 0, 10, 0) == 0);
        ok(src == end && decoded.num_receive_timestamps == 0 && decoded.total_receive_timestamps == 0);

        quicly_ranges_clear(&ranges);
    }

    /* buffer truncation fits newest timestamps without overrunning dst_end (both single-path and multipath) */
    {
        quicly_receive_timestamp_t ts[16];
        quicly_ranges_init(&ranges);
        quicly_ranges_add(&ranges, 0, 16);
        for (size_t i = 0; i < 16; ++i)
            ts[i] = (quicly_receive_timestamp_t){.packet_number = i, .timestamp = 1000 + i * 100};

        uint8_t *full_end =
            quicly_encode_ack_receive_timestamps_frame(buf, buf + sizeof(buf), &ranges, ecn_counts, 0, ts, 16, 16, 0);
        ok(full_end != NULL);
        size_t full_len = (size_t)(full_end - buf);
        size_t prev_count = 16;
        for (size_t cap = full_len; cap >= QUICLY_ACK_RECEIVE_TIMESTAMPS_FRAME_CAPACITY; --cap) {
            end = quicly_encode_ack_receive_timestamps_frame(buf, buf + cap, &ranges, ecn_counts, 0, ts, 16, 16, 0);
            if (end == NULL)
                continue;
            ok((size_t)(end - buf) <= cap);
            src = buf;
            ok(quicly_decodev(&src, end) == QUICLY_FRAME_TYPE_ACK_RECEIVE_TIMESTAMPS);
            ok(quicly_decode_ack_receive_timestamps_frame(&src, end, &decoded, 0, 16, 0) == 0);
            ok(src == end);
            ok(decoded.num_receive_timestamps <= prev_count);
            for (size_t i = 0; i < decoded.num_receive_timestamps; ++i)
                ok(decoded.receive_timestamps[i].packet_number == 15 - i);
            prev_count = decoded.num_receive_timestamps;
        }
        ok(quicly_encode_ack_receive_timestamps_frame(buf, buf + QUICLY_ACK_RECEIVE_TIMESTAMPS_FRAME_CAPACITY - 1, &ranges,
                                                      ecn_counts, 0, ts, 16, 16, 0) == NULL);

        full_end =
            quicly_encode_path_ack_receive_timestamps_frame(buf, buf + sizeof(buf), 2, &ranges, ecn_counts, 0, ts, 16, 16, 0);
        ok(full_end != NULL);
        full_len = (size_t)(full_end - buf);
        prev_count = 16;
        for (size_t cap = full_len; cap >= QUICLY_PATH_ACK_RECEIVE_TIMESTAMPS_FRAME_CAPACITY; --cap) {
            uint64_t path_id = 0;
            end = quicly_encode_path_ack_receive_timestamps_frame(buf, buf + cap, 2, &ranges, ecn_counts, 0, ts, 16, 16, 0);
            if (end == NULL)
                continue;
            ok((size_t)(end - buf) <= cap);
            src = buf;
            ok(quicly_decodev(&src, end) == QUICLY_FRAME_TYPE_PATH_ACK_RECEIVE_TIMESTAMPS);
            ok(quicly_decode_path_ack_receive_timestamps_frame(&src, end, &path_id, &decoded, 0, 16, 0) == 0);
            ok(src == end && path_id == 2);
            ok(decoded.num_receive_timestamps <= prev_count);
            for (size_t i = 0; i < decoded.num_receive_timestamps; ++i)
                ok(decoded.receive_timestamps[i].packet_number == 15 - i);
            prev_count = decoded.num_receive_timestamps;
        }
        ok(quicly_encode_path_ack_receive_timestamps_frame(buf, buf + QUICLY_PATH_ACK_RECEIVE_TIMESTAMPS_FRAME_CAPACITY - 1, 2,
                                                           &ranges, ecn_counts, 0, ts, 16, 16, 0) == NULL);
        quicly_ranges_clear(&ranges);
    }

    /* decode error cases */
    {
        /* negative PN via delta_largest_acked > largest_acknowledged */
        const uint8_t neg_la[] = {2, 0, 0, 2, 1, 3, 0, 10};
        src = neg_la;
        ok(quicly_decode_ack_receive_timestamps_frame(&src, neg_la + sizeof(neg_la), &decoded, 0, 10, 0) ==
           QUICLY_TRANSPORT_ERROR_FRAME_ENCODING);

        /* negative PN via additional_count > range_largest_pn */
        const uint8_t neg_add[] = {2, 0, 0, 2, 1, 1, 2, 10, 1, 1};
        src = neg_add;
        ok(quicly_decode_ack_receive_timestamps_frame(&src, neg_add + sizeof(neg_add), &decoded, 0, 10, 0) ==
           QUICLY_TRANSPORT_ERROR_FRAME_ENCODING);

        /* timestamp underflow below basis within range */
        const uint8_t underflow1[] = {2, 0, 0, 2, 1, 0, 1, 10, 11};
        src = underflow1;
        ok(quicly_decode_ack_receive_timestamps_frame(&src, underflow1 + sizeof(underflow1), &decoded, 0, 10, 0) ==
           QUICLY_TRANSPORT_ERROR_FRAME_ENCODING);

        /* timestamp underflow across ranges */
        const uint8_t underflow2[] = {2, 0, 0, 2, 2, 0, 0, 10, 2, 0, 11};
        src = underflow2;
        ok(quicly_decode_ack_receive_timestamps_frame(&src, underflow2 + sizeof(underflow2), &decoded, 0, 10, 0) ==
           QUICLY_TRANSPORT_ERROR_FRAME_ENCODING);

        /* scaled delta exceeding 2^62 - 1 when exponent > 0 */
        uint8_t overflow_buf[32], *p = overflow_buf;
        p = quicly_encodev(p, 0); /* largest_acked */
        p = quicly_encodev(p, 0); /* ack_delay */
        p = quicly_encodev(p, 0); /* num_gaps */
        p = quicly_encodev(p, 0); /* first_ack_range */
        p = quicly_encodev(p, 1); /* range_count */
        p = quicly_encodev(p, 0); /* delta_la */
        p = quicly_encodev(p, 0); /* add_cnt */
        p = quicly_encodev(p, (UINT64_C(0x3fffffffffffffff) >> 1) + 1);
        src = overflow_buf;
        ok(quicly_decode_ack_receive_timestamps_frame(&src, p, &decoded, 0, 10, 1) == QUICLY_TRANSPORT_ERROR_FRAME_ENCODING);

        /* exceeding max_receive_timestamps_per_ack returns PROTOCOL_VIOLATION */
        const uint8_t too_many[] = {2, 0, 0, 2, 1, 0, 2, 30, 5, 5};
        src = too_many;
        ok(quicly_decode_ack_receive_timestamps_frame(&src, too_many + sizeof(too_many), &decoded, 0, 2, 0) ==
           QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION);
    }
}

void test_frame(void)
{
    subtest("ack-decode", test_ack_decode);
    subtest("ack-encode", test_ack_encode);
    subtest("ack-receive-timestamps", test_ack_receive_timestamps);
    subtest("ack-encode-capacity", test_ack_encode_capacity);
    subtest("multipath-frames", test_multipath_frames);
#if QUICLY_HAVE_FLEXICAST
    subtest("flexicast-frames", test_flexicast_frames);
#endif
    subtest("mozquic", test_mozquic);
}
