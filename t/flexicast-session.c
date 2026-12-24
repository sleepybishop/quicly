#include <string.h>
#include "picotls/openssl.h"
#include "quicly/defaults.h"
#include "quicly/flexicast_session.h"
#include "test.h"

static uint8_t test_rng_counter;

static void deterministic_random_bytes(void *buf, size_t len)
{
    uint8_t *dst = buf;
    ++test_rng_counter;
    for (size_t i = 0; i != len; ++i)
        dst[i] = (uint8_t)(test_rng_counter * 37 + i * 13 + 7);
}

static void repeating_random_bytes(void *buf, size_t len)
{
    memset(buf, 0xaa, len);
}

static quicly_flexicast_announce_frame_t make_ssm_announce(const quicly_flexicast_flow_id_t *flow_id, uint64_t seq, uint16_t port,
                                                           uint64_t ack_delay_msec)
{
    return (quicly_flexicast_announce_frame_t){.flow_id = *flow_id,
                                               .sequence = seq,
                                               .ip_version = 4,
                                               .source_ip = {127, 0, 0, 1},
                                               .group_ip = {232, 1, 2, 3},
                                               .udp_port = port,
                                               .ack_delay_msec = ack_delay_msec};
}

typedef struct st_session_harness_t {
    quicly_receive_flexicast_frame_t frame_cb;
    quicly_receive_flexicast_ack_t ack_cb;
    quicly_flexicast_source_t *source;
    quicly_flexicast_receiver_t *receivers[4];
    quicly_conn_t *clients[4];
    quicly_conn_t *servers[4];
    size_t num_peers;
    size_t rx_announce_calls;
    size_t rx_announce_updates;
    size_t rx_key_calls;
    size_t rx_rekey_calls;
    size_t rx_leave_calls;
    quicly_flexicast_receiver_leave_reason_t last_leave_reason;
    size_t rx_withdraw_calls;
    size_t src_rekey_calls;
    uint64_t last_rekey_seq;
    size_t src_state_events[10];
    size_t src_ack_frames;
    size_t src_acked_packets;
    int last_frame_error;
} session_harness_t;

static session_harness_t *active_harness;

static quicly_flexicast_receiver_t *find_receiver_for_conn(session_harness_t *h, quicly_conn_t *conn)
{
    for (size_t i = 0; i != h->num_peers; ++i) {
        if (h->clients[i] == conn)
            return h->receivers[i];
    }
    return NULL;
}

static quicly_error_t harness_on_flexicast_frame(quicly_receive_flexicast_frame_t *self, quicly_conn_t *conn,
                                                 const quicly_flexicast_frame_t *frame)
{
    (void)self;
    session_harness_t *h = active_harness;
    quicly_error_t err = 0;
    if (quicly_is_client(conn)) {
        quicly_flexicast_receiver_t *rx = find_receiver_for_conn(h, conn);
        if (rx != NULL)
            err = quicly_flexicast_receiver_on_frame(rx, frame, quic_now);
    } else if (h->source != NULL && frame->type == QUICLY_FRAME_TYPE_FC_STATE) {
        err = quicly_flexicast_source_on_state(h->source, conn, &frame->data.state, quic_now);
    }
    if (err != 0)
        h->last_frame_error = (int)err;
    return err;
}

static quicly_error_t harness_on_flexicast_ack(quicly_receive_flexicast_ack_t *self, quicly_conn_t *conn, uint64_t ack_path_id,
                                               const quicly_flexicast_flow_id_t *flow_id, const quicly_ack_frame_t *frame)
{
    (void)self;
    (void)ack_path_id;
    (void)flow_id;
    session_harness_t *h = active_harness;
    ++h->src_ack_frames;
    if (h->source != NULL) {
        size_t acked = 0, lost = 0, completed = 0;
        ok(quicly_flexicast_source_on_path_ack(h->source, conn, frame, 0, &acked, &lost, &completed, quic_now) ==
           QUICLY_FLEXICAST_OK);
        h->src_acked_packets += acked;
    }
    return 0;
}

static void on_rx_announce(quicly_flexicast_receiver_t *receiver, const quicly_flexicast_receiver_flow_info_t *info, int is_update,
                           void *cb_ctx)
{
    (void)receiver;
    (void)info;
    session_harness_t *h = cb_ctx;
    ++h->rx_announce_calls;
    if (is_update)
        ++h->rx_announce_updates;
}

static void on_rx_key(quicly_flexicast_receiver_t *receiver, const quicly_flexicast_receiver_flow_info_t *info, int is_rekey,
                      void *cb_ctx)
{
    (void)receiver;
    (void)info;
    session_harness_t *h = cb_ctx;
    ++h->rx_key_calls;
    if (is_rekey)
        ++h->rx_rekey_calls;
}

static void on_rx_leave(quicly_flexicast_receiver_t *receiver, const quicly_flexicast_flow_id_t *flow_id,
                        quicly_flexicast_receiver_leave_reason_t reason, void *cb_ctx)
{
    (void)receiver;
    (void)flow_id;
    session_harness_t *h = cb_ctx;
    ++h->rx_leave_calls;
    h->last_leave_reason = reason;
}

static void on_rx_withdraw(quicly_flexicast_receiver_t *receiver, const quicly_flexicast_flow_id_t *flow_id, void *cb_ctx)
{
    (void)receiver;
    (void)flow_id;
    session_harness_t *h = cb_ctx;
    ++h->rx_withdraw_calls;
}

static void on_src_member_state(quicly_flexicast_source_t *source, quicly_conn_t *conn, uint64_t member_id,
                                quicly_flexicast_member_state_t old_state, quicly_flexicast_member_state_t new_state,
                                quicly_flexicast_member_event_t reason, void *cb_ctx)
{
    (void)source;
    (void)conn;
    (void)member_id;
    (void)old_state;
    (void)new_state;
    session_harness_t *h = cb_ctx;
    if ((size_t)reason < PTLS_ELEMENTSOF(h->src_state_events))
        ++h->src_state_events[reason];
}

static void on_src_rekey(quicly_flexicast_source_t *source, uint64_t key_sequence, uint64_t first_packet_number, void *cb_ctx)
{
    (void)source;
    (void)first_packet_number;
    session_harness_t *h = cb_ctx;
    ++h->src_rekey_calls;
    h->last_rekey_seq = key_sequence;
}

static void connect_peer_pair(quicly_conn_t **client, quicly_conn_t **server)
{
    quicly_error_t ret = quicly_connect(client, &quic_ctx, "example.com", &fake_address.sa, NULL, new_master_id(),
                                        ptls_iovec_init(NULL, 0), NULL, NULL, NULL);
    ok(ret == 0);
    struct iovec raw[16];
    uint8_t buf[16 * 1500];
    size_t num_packets = PTLS_ELEMENTSOF(raw);
    quicly_address_t dest, src;
    ret = quicly_send(*client, &dest, &src, raw, &num_packets, buf, sizeof(buf));
    ok(ret == 0 && num_packets == 1);
    quicly_decoded_packet_t decoded[16];
    size_t num_decoded = decode_packets(decoded, raw, num_packets);
    ok(num_decoded == 1);
    ret = quicly_accept(server, &quic_ctx, NULL, &fake_address.sa, &decoded[0], NULL, new_master_id(), NULL, NULL);
    ok(ret == 0);
    for (int i = 0; i != 16; ++i) {
        size_t s = transmit(*server, *client);
        size_t c = transmit(*client, *server);
        if (s == 0 && c == 0)
            break;
        quic_now += 5;
    }
    ok(quicly_connection_is_ready(*client) && quicly_connection_is_ready(*server));
    ok(quicly_flexicast_is_negotiated(*client) && quicly_flexicast_is_negotiated(*server));
}

static void exchange_pair(quicly_conn_t *client, quicly_conn_t *server)
{
    for (int i = 0; i != 16; ++i) {
        size_t s = transmit(server, client);
        size_t c = transmit(client, server);
        if (s == 0 && c == 0)
            break;
        quic_now += 5;
    }
}

static void exchange_all(session_harness_t *h)
{
    for (int round = 0; round != 12; ++round) {
        size_t moved = 0;
        for (size_t i = 0; i != h->num_peers; ++i) {
            moved += transmit(h->servers[i], h->clients[i]);
            moved += transmit(h->clients[i], h->servers[i]);
        }
        if (h->source != NULL)
            quicly_flexicast_source_tick(h->source, quic_now);
        if (moved == 0)
            break;
        quic_now += 5;
    }
}

static void harness_init(session_harness_t *h, quicly_context_t *saved_ctx, quicly_cid_encryptor_t **cid_enc)
{
    memset(h, 0, sizeof(*h));
    h->frame_cb.cb = harness_on_flexicast_frame;
    h->ack_cb.cb = harness_on_flexicast_ack;
    *saved_ctx = quic_ctx;
    char cid_key[] = "0123456789abcdef";
    *cid_enc = quicly_new_default_cid_encryptor(&ptls_openssl_quiclb, &ptls_openssl_aes128ecb, &ptls_openssl_sha256,
                                                ptls_iovec_init(cid_key, strlen(cid_key)));
    quic_ctx.cid_encryptor = *cid_enc;
    quic_ctx.transport_params.initial_max_path_id = 4;
    quic_ctx.transport_params.flexicast_support.ipv4 = 1;
    quic_ctx.receive_flexicast_frame = &h->frame_cb;
    quic_ctx.receive_flexicast_ack = &h->ack_cb;
    active_harness = h;
    test_rng_counter = 0;
}

static void harness_add_peer(session_harness_t *h, ptls_cipher_suite_t *const *cipher_suites)
{
    size_t idx = h->num_peers++;
    connect_peer_pair(&h->clients[idx], &h->servers[idx]);
    quicly_flexicast_receiver_config_t rcfg = {
        .conn = h->clients[idx],
        .cipher_suites = cipher_suites,
        .callbacks = {.on_announce = on_rx_announce, .on_key = on_rx_key, .on_leave = on_rx_leave, .on_withdraw = on_rx_withdraw},
        .cb_ctx = h};
    ok(quicly_flexicast_receiver_create(&h->receivers[idx], &rcfg) == QUICLY_FLEXICAST_OK);
}

static void harness_dispose(session_harness_t *h, const quicly_context_t *saved_ctx, quicly_cid_encryptor_t *cid_enc)
{
    if (h->source != NULL) {
        quicly_flexicast_source_free(h->source);
        h->source = NULL;
    }
    for (size_t i = 0; i != h->num_peers; ++i) {
        quicly_flexicast_receiver_free(h->receivers[i]);
        quicly_free(h->clients[i]);
        quicly_free(h->servers[i]);
    }
    quicly_free_default_cid_encryptor(cid_enc);
    quic_ctx = *saved_ctx;
    active_harness = NULL;
}

static void test_end_to_end_handshake_and_data(void)
{
    session_harness_t h;
    quicly_context_t saved_ctx;
    quicly_cid_encryptor_t *cid_enc;
    harness_init(&h, &saved_ctx, &cid_enc);
    harness_add_peer(&h, NULL);

    quicly_flexicast_flow_id_t fid = {.len = 4, .bytes = {0xfc, 0x10, 0x20, 0x30}};
    quicly_flexicast_source_policy_t policy = quicly_flexicast_source_default_policy();
    policy.rekey_holdoff_msec = 0;
    quicly_flexicast_source_config_t scfg = {.flow_id = fid,
                                             .first_packet_number = 10,
                                             .cipher_suite = &ptls_openssl_aes128gcmsha256,
                                             .random_bytes = deterministic_random_bytes,
                                             .now = quic_now,
                                             .policy = policy,
                                             .callbacks = {.on_member_state = on_src_member_state, .on_rekey = on_src_rekey},
                                             .cb_ctx = &h};
    ok(quicly_flexicast_source_create(&h.source, &scfg) == QUICLY_FLEXICAST_OK);

    /* offer with deferred network_ready=0 so receiver pauses in JOINED until set_ready */
    quicly_flexicast_announce_frame_t ann = make_ssm_announce(&fid, 0, 4444, 0);
    uint64_t reserved_pid = 0;
    ok(quicly_flexicast_source_offer(h.source, h.servers[0], 1, &ann, &reserved_pid) == QUICLY_FLEXICAST_OK);
    ok(reserved_pid != 0);
    exchange_all(&h);
    ok(h.rx_announce_calls == 1 && h.rx_announce_updates == 0);
    ok(quicly_flexicast_receiver_num_flows(h.receivers[0]) == 1);

    quicly_flexicast_receiver_flow_info_t info;
    ok(quicly_flexicast_receiver_get_flow(h.receivers[0], &fid, &info) == QUICLY_FLEXICAST_OK);
    ok(info.state == QUICLY_FLEXICAST_RECEIVER_AWARE && info.announce_kind == QUICLY_FLEXICAST_ANNOUNCE_SSM && !info.has_key);

    /* join with network_ready=0 */
    ok(quicly_flexicast_receiver_join(h.receivers[0], &fid, reserved_pid, 0) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_receiver_get_flow(h.receivers[0], &fid, &info) == QUICLY_FLEXICAST_OK &&
       info.state == QUICLY_FLEXICAST_RECEIVER_JOINED_NEEDS_KEY);
    exchange_all(&h);
    ok(h.rx_key_calls == 1 && h.rx_rekey_calls == 0);
    ok(quicly_flexicast_receiver_get_flow(h.receivers[0], &fid, &info) == QUICLY_FLEXICAST_OK);
    ok(info.state == QUICLY_FLEXICAST_RECEIVER_JOINED && info.has_key && info.flow != NULL);
    ok(quicly_flexicast_source_num_listening(h.source) == 0);

    /* set_ready transitions JOINED -> READY_TO_LISTEN and sends FC_STATE(LISTEN) */
    ok(quicly_flexicast_receiver_set_ready(h.receivers[0], &fid) == QUICLY_FLEXICAST_OK);
    exchange_all(&h);
    ok(quicly_flexicast_receiver_get_flow(h.receivers[0], &fid, &info) == QUICLY_FLEXICAST_OK &&
       info.state == QUICLY_FLEXICAST_RECEIVER_READY_TO_LISTEN);
    ok(quicly_flexicast_source_num_listening(h.source) == 1);
    ok(quicly_flexicast_num_members(quicly_flexicast_source_get_flow(h.source)) == 1);

    /* send multicast datagram, receive on receiver flow, tick to emit PATH_ACK, deliver to source */
    uint8_t pkt[1200];
    size_t pkt_len = 0;
    uint64_t pn = 0;
    const char msg[] = "hello flexicast session";
    ok(quicly_flexicast_send_datagram(quicly_flexicast_source_get_flow(h.source), ptls_iovec_init(msg, sizeof(msg)), pkt,
                                      sizeof(pkt), &pkt_len, &pn, quic_now) == QUICLY_FLEXICAST_OK);
    ok(pn == 10);
    ptls_iovec_t recv_payload = {0};
    uint64_t recv_pn = 0;
    ok(quicly_flexicast_receive_datagram(info.flow, pkt, pkt_len, &recv_payload, &recv_pn, 0, quic_now) == QUICLY_FLEXICAST_OK);
    ok(recv_pn == 10 && recv_payload.len == sizeof(msg) && memcmp(recv_payload.base, msg, sizeof(msg)) == 0);
    ok(quicly_flexicast_receiver_get_first_timeout(h.receivers[0], quic_now) <= quic_now);
    ok(quicly_flexicast_get_ack_deadline(info.flow) == quic_now);
    /* A full unicast control queue must postpone due ACK work by a bounded delay. */
    /* KEY is server-only; receiver STATE coalesces, so distinct flow IDs fill the queue. */
    quicly_error_t queue_error = 0;
    uint16_t queued = 0;
    for (; queued != 4096; ++queued) {
        quicly_flexicast_state_frame_t frame = {.flow_id = {.len = 2, .bytes = {queued >> 8, queued & 255}},
                                                .action = QUICLY_FLEXICAST_STATE_JOIN};
        queue_error = quicly_flexicast_send_state(h.clients[0], &frame);
        if (queue_error != 0)
            break;
    }
    ok(queue_error == QUICLY_ERROR_STATE_EXHAUSTION);
    quicly_flexicast_receiver_tick(h.receivers[0], quic_now);
    ok(quicly_flexicast_receiver_get_first_timeout(h.receivers[0], quic_now) == quic_now + 10);
    for (uint16_t i = 0; i != queued; ++i) {
        quicly_flexicast_flow_id_t id = {.len = 2, .bytes = {i >> 8, i & 255}};
        quicly_flexicast_cancel_flow_control(h.clients[0], &id);
    }
    quic_now += 10;
    quicly_flexicast_receiver_tick(h.receivers[0], quic_now);
    exchange_all(&h);
    ok(h.src_ack_frames >= 1 && h.src_acked_packets == 1);

    /* update FC_ANNOUNCE updates ack_delay_msec and fires is_update=1 */
    ann.ack_delay_msec = 12;
    ok(quicly_flexicast_source_offer(h.source, h.servers[0], 1, &ann, NULL) == QUICLY_FLEXICAST_OK);
    exchange_all(&h);
    ok(h.rx_announce_calls == 2 && h.rx_announce_updates == 1);
    ok(quicly_flexicast_receiver_get_flow(h.receivers[0], &fid, &info) == QUICLY_FLEXICAST_OK &&
       info.announce.ack_delay_msec == 12);

    /* rotate key while listening: receiver rekeys and automatically confirms FC_STATE(LISTEN) */
    ok(quicly_flexicast_source_rotate_key(h.source, quic_now) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_source_get_key_sequence(h.source) == 1 && h.src_rekey_calls == 1);
    ok(quicly_flexicast_source_num_listening(h.source) == 0);
    exchange_all(&h);
    ok(h.rx_key_calls == 2 && h.rx_rekey_calls == 1);
    ok(quicly_flexicast_source_num_listening(h.source) == 1);

    /* send datagram under rotated key */
    ok(quicly_flexicast_send_datagram(quicly_flexicast_source_get_flow(h.source), ptls_iovec_init(msg, sizeof(msg)), pkt,
                                      sizeof(pkt), &pkt_len, &pn, quic_now) == QUICLY_FLEXICAST_OK);
    ok(pn == 11);
    ok(quicly_flexicast_receiver_get_flow(h.receivers[0], &fid, &info) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_receive_datagram(info.flow, pkt, pkt_len, &recv_payload, &recv_pn, 0, quic_now) == QUICLY_FLEXICAST_OK);
    ok(recv_pn == 11);

    /* A receiver joining this epoch after PN 11 starts at PN 12. */
    harness_add_peer(&h, NULL);
    ann.ack_delay_msec = 0;
    ok(quicly_flexicast_source_offer(h.source, h.servers[1], 2, &ann, &reserved_pid) == 0);
    exchange_all(&h);
    ok(quicly_flexicast_receiver_join(h.receivers[1], &fid, reserved_pid, 1) == 0);
    exchange_all(&h);
    ok(quicly_flexicast_receiver_get_flow(h.receivers[1], &fid, &info) == 0 && info.flow != NULL);
    const quicly_range_t *ranges;
    size_t num_ranges;
    uint64_t lower_bound, ecn_counts[3];
    int64_t largest_at;
    ok(quicly_flexicast_get_receive_state(info.flow, &ranges, &num_ranges, &lower_bound, &largest_at, ecn_counts) == 0);
    ok(lower_bound == 12 && num_ranges == 0);
    /* A zero timer advertised at the initial offer applies even after the first, always-immediate ACK. */
    for (size_t i = 0; i != 2; ++i) {
        ++quic_now;
        ok(quicly_flexicast_send_datagram(quicly_flexicast_source_get_flow(h.source), ptls_iovec_init(msg, sizeof(msg)), pkt,
                                          sizeof(pkt), &pkt_len, &pn, quic_now) == 0);
        ok(quicly_flexicast_receive_datagram(info.flow, pkt, pkt_len, &recv_payload, &recv_pn, 0, quic_now) == 0);
        ok(quicly_flexicast_get_ack_deadline(info.flow) == quic_now);
        quicly_flexicast_receiver_tick(h.receivers[1], quic_now);
        exchange_all(&h);
    }

    harness_dispose(&h, &saved_ctx, cid_enc);
}

static void test_receiver_protocol_rules(void)
{
    session_harness_t h;
    quicly_context_t saved_ctx;
    quicly_cid_encryptor_t *cid_enc;
    harness_init(&h, &saved_ctx, &cid_enc);

    /* restrict receiver cipher suites to AES-128-GCM only to test permitted-but-unimplemented suite (0x1302) */
    static ptls_cipher_suite_t *const aes128_only[] = {&ptls_openssl_aes128gcmsha256, NULL};
    harness_add_peer(&h, aes128_only);

    quicly_flexicast_flow_id_t fid = {.len = 3, .bytes = {0xaa, 0xbb, 0xcc}};
    quicly_flexicast_flow_id_t unknown_fid = {.len = 3, .bytes = {0xde, 0xad, 0x01}};

    /* unannounced FC_STATE and FC_KEY return PROTOCOL_VIOLATION */
    quicly_flexicast_frame_t f = {.type = QUICLY_FRAME_TYPE_FC_STATE,
                                  .data.state = {.flow_id = unknown_fid, .sequence = 0, .action = QUICLY_FLEXICAST_STATE_LEAVE}};
    ok(quicly_flexicast_receiver_on_frame(h.receivers[0], &f, quic_now) == QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION);

    uint8_t secret32[32];
    deterministic_random_bytes(secret32, sizeof(secret32));
    f = (quicly_flexicast_frame_t){.type = QUICLY_FRAME_TYPE_FC_KEY,
                                   .data.key = {.flow_id = unknown_fid,
                                                .sequence = 0,
                                                .first_packet_number = 0,
                                                .algorithm = PTLS_CIPHER_SUITE_AES_128_GCM_SHA256,
                                                .key = ptls_iovec_init(secret32, sizeof(secret32))}};
    ok(quicly_flexicast_receiver_on_frame(h.receivers[0], &f, quic_now) == QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION);

    /* announce flow with sequence 5, then verify stale sequences 4 and 5 are ignored */
    quicly_flexicast_announce_frame_t ann = make_ssm_announce(&fid, 5, 5000, 10);
    f = (quicly_flexicast_frame_t){.type = QUICLY_FRAME_TYPE_FC_ANNOUNCE, .data.announce = ann};
    ok(quicly_flexicast_receiver_on_frame(h.receivers[0], &f, quic_now) == 0);
    ok(h.rx_announce_calls == 1);
    f.data.announce.sequence = 4;
    ok(quicly_flexicast_receiver_on_frame(h.receivers[0], &f, quic_now) == 0 && h.rx_announce_calls == 1);
    f.data.announce.sequence = 5;
    ok(quicly_flexicast_receiver_on_frame(h.receivers[0], &f, quic_now) == 0 && h.rx_announce_calls == 1);

    /* FC_KEY while AWARE (unjoined) is ignored without advancing highest_key_seq */
    f = (quicly_flexicast_frame_t){.type = QUICLY_FRAME_TYPE_FC_KEY,
                                   .data.key = {.flow_id = fid,
                                                .sequence = 2,
                                                .first_packet_number = 0,
                                                .algorithm = PTLS_CIPHER_SUITE_AES_128_GCM_SHA256,
                                                .key = ptls_iovec_init(secret32, sizeof(secret32))}};
    ok(quicly_flexicast_receiver_on_frame(h.receivers[0], &f, quic_now) == 0);
    ok(h.rx_key_calls == 0);

    /* reserve an unclaimed ack_path_id on server so client receives MAX_PATH_ID */
    uint64_t reserved_pid = 0;
    ok(quicly_flexicast_reserve_ack_path(h.servers[0], &fid, &reserved_pid) == 0 && reserved_pid != 0);
    ok(quicly_flexicast_receiver_join(h.receivers[0], &fid, reserved_pid, 1) == QUICLY_FLEXICAST_ERROR_SEND_WINDOW);
    exchange_all(&h);

    /* join with network_ready=1 so FC_KEY auto-transitions to READY_TO_LISTEN */
    ok(quicly_flexicast_receiver_join(h.receivers[0], &fid, reserved_pid, 1) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_receiver_on_frame(h.receivers[0], &f, quic_now) == 0);
    ok(h.rx_key_calls == 1);
    quicly_flexicast_receiver_flow_info_t info;
    ok(quicly_flexicast_receiver_get_flow(h.receivers[0], &fid, &info) == QUICLY_FLEXICAST_OK);
    ok(info.state == QUICLY_FLEXICAST_RECEIVER_READY_TO_LISTEN && info.highest_key_sequence == 2 && info.flow != NULL);

    /* duplicate FC_KEY with identical material is ignored and preserves flow state */
    quicly_flexicast_flow_t *orig_flow = info.flow;
    ok(quicly_flexicast_receiver_on_frame(h.receivers[0], &f, quic_now) == 0);
    ok(h.rx_key_calls == 1);
    ok(quicly_flexicast_receiver_get_flow(h.receivers[0], &fid, &info) == QUICLY_FLEXICAST_OK && info.flow == orig_flow);

    /* duplicate FC_KEY sequence with different secret is PROTOCOL_VIOLATION */
    uint8_t other32[32];
    memcpy(other32, secret32, sizeof(other32));
    other32[0] ^= 0xff;
    f.data.key.key = ptls_iovec_init(other32, sizeof(other32));
    ok(quicly_flexicast_receiver_on_frame(h.receivers[0], &f, quic_now) == QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION);

    /* lower-sequence FC_KEY is ignored */
    f.data.key.sequence = 1;
    ok(quicly_flexicast_receiver_on_frame(h.receivers[0], &f, quic_now) == 0 && h.rx_key_calls == 1);

    /* permitted-but-unimplemented suite (0x1302) triggers LEAVE without advancing highest_key_seq */
    uint8_t secret48[48];
    deterministic_random_bytes(secret48, sizeof(secret48));
    f.data.key.sequence = 3;
    f.data.key.algorithm = PTLS_CIPHER_SUITE_AES_256_GCM_SHA384;
    f.data.key.key = ptls_iovec_init(secret48, sizeof(secret48));
    ok(quicly_flexicast_receiver_on_frame(h.receivers[0], &f, quic_now) == 0);
    ok(h.rx_leave_calls == 1 && h.last_leave_reason == QUICLY_FLEXICAST_LEAVE_UNSUPPORTED_SUITE);
    ok(quicly_flexicast_receiver_get_flow(h.receivers[0], &fid, &info) == QUICLY_FLEXICAST_OK);
    ok(info.state == QUICLY_FLEXICAST_RECEIVER_AWARE && !info.has_key && info.flow == NULL && info.highest_key_sequence == 2);

    /* rejoin keeps the same ack_path_id and accepts key sequence 3 with supported suite */
    ok(quicly_flexicast_receiver_join(h.receivers[0], &fid, reserved_pid + 1, 1) == QUICLY_FLEXICAST_ERROR_INVALID);
    ok(quicly_flexicast_receiver_join(h.receivers[0], &fid, reserved_pid, 1) == QUICLY_FLEXICAST_OK);
    f.data.key.algorithm = PTLS_CIPHER_SUITE_AES_128_GCM_SHA256;
    f.data.key.key = ptls_iovec_init(other32, sizeof(other32));
    ok(quicly_flexicast_receiver_on_frame(h.receivers[0], &f, quic_now) == 0);
    ok(h.rx_key_calls == 2);
    ok(quicly_flexicast_receiver_get_flow(h.receivers[0], &fid, &info) == QUICLY_FLEXICAST_OK &&
       info.state == QUICLY_FLEXICAST_RECEIVER_READY_TO_LISTEN && info.highest_key_sequence == 3);

    /* withdraw (null-IP FC_ANNOUNCE) removes flow, populates tombstone, and ignores late FC_STATE / FC_KEY */
    quicly_flexicast_announce_frame_t withdraw = {.flow_id = fid, .sequence = 6, .ip_version = 4};
    f = (quicly_flexicast_frame_t){.type = QUICLY_FRAME_TYPE_FC_ANNOUNCE, .data.announce = withdraw};
    ok(quicly_flexicast_receiver_on_frame(h.receivers[0], &f, quic_now) == 0);
    ok(h.rx_withdraw_calls == 1 && quicly_flexicast_receiver_num_flows(h.receivers[0]) == 0);

    f = (quicly_flexicast_frame_t){.type = QUICLY_FRAME_TYPE_FC_STATE,
                                   .data.state = {.flow_id = fid, .sequence = 10, .action = QUICLY_FLEXICAST_STATE_LEAVE}};
    ok(quicly_flexicast_receiver_on_frame(h.receivers[0], &f, quic_now) == 0);
    f = (quicly_flexicast_frame_t){.type = QUICLY_FRAME_TYPE_FC_KEY,
                                   .data.key = {.flow_id = fid,
                                                .sequence = 4,
                                                .first_packet_number = 0,
                                                .algorithm = PTLS_CIPHER_SUITE_AES_128_GCM_SHA256,
                                                .key = ptls_iovec_init(secret32, sizeof(secret32))}};
    ok(quicly_flexicast_receiver_on_frame(h.receivers[0], &f, quic_now) == 0);

    /* stale re-announcement (seq <= 6) is ignored; higher sequence re-announces preserving highest_key_seq */
    ann.sequence = 6;
    f = (quicly_flexicast_frame_t){.type = QUICLY_FRAME_TYPE_FC_ANNOUNCE, .data.announce = ann};
    ok(quicly_flexicast_receiver_on_frame(h.receivers[0], &f, quic_now) == 0 &&
       quicly_flexicast_receiver_num_flows(h.receivers[0]) == 0);
    ann.sequence = 7;
    f.data.announce = ann;
    ok(quicly_flexicast_receiver_on_frame(h.receivers[0], &f, quic_now) == 0 &&
       quicly_flexicast_receiver_num_flows(h.receivers[0]) == 1);
    ok(quicly_flexicast_receiver_get_flow(h.receivers[0], &fid, &info) == QUICLY_FLEXICAST_OK && info.highest_key_sequence == 3);

    harness_dispose(&h, &saved_ctx, cid_enc);
}

static void test_evict_rejoin_and_join_while_joined(void)
{
    session_harness_t h;
    quicly_context_t saved_ctx;
    quicly_cid_encryptor_t *cid_enc;
    harness_init(&h, &saved_ctx, &cid_enc);
    harness_add_peer(&h, NULL);

    quicly_flexicast_flow_id_t fid = {.len = 4, .bytes = {0x11, 0x22, 0x33, 0x44}};
    quicly_flexicast_source_policy_t policy = quicly_flexicast_source_default_policy();
    policy.rekey_holdoff_msec = 0;
    quicly_flexicast_source_config_t scfg = {.flow_id = fid,
                                             .cipher_suite = &ptls_openssl_aes128gcmsha256,
                                             .random_bytes = deterministic_random_bytes,
                                             .now = quic_now,
                                             .policy = policy,
                                             .callbacks = {.on_member_state = on_src_member_state, .on_rekey = on_src_rekey},
                                             .cb_ctx = &h};
    ok(quicly_flexicast_source_create(&h.source, &scfg) == QUICLY_FLEXICAST_OK);

    quicly_flexicast_announce_frame_t ann = make_ssm_announce(&fid, 0, 5555, 5);
    uint64_t reserved_pid = 0;
    ok(quicly_flexicast_source_offer(h.source, h.servers[0], 1, &ann, &reserved_pid) == QUICLY_FLEXICAST_OK);
    exchange_all(&h);
    ok(quicly_flexicast_receiver_join(h.receivers[0], &fid, reserved_pid, 1) == QUICLY_FLEXICAST_OK);
    exchange_all(&h);
    ok(quicly_flexicast_source_num_listening(h.source) == 1);

    /* source evicts member -> sends FC_STATE(LEAVE), schedules immediate rekey, receiver echoes FC_STATE(LEAVE) */
    ok(quicly_flexicast_source_evict(h.source, h.servers[0], quic_now) == QUICLY_FLEXICAST_OK);
    ok(h.src_state_events[QUICLY_FLEXICAST_MEMBER_EVENT_EVICTED] == 1);
    ok(quicly_flexicast_source_get_key_sequence(h.source) == 1);
    exchange_all(&h);
    ok(h.rx_leave_calls == 1 && h.last_leave_reason == QUICLY_FLEXICAST_LEAVE_SOURCE);
    quicly_flexicast_receiver_flow_info_t info;
    ok(quicly_flexicast_receiver_get_flow(h.receivers[0], &fid, &info) == QUICLY_FLEXICAST_OK);
    ok(info.state == QUICLY_FLEXICAST_RECEIVER_AWARE && info.ack_path_id == reserved_pid);

    /* PATH_ACK while not listening is silently ignored */
    quicly_ack_frame_t stray_ack = {.largest_acknowledged = 0, .smallest_acknowledged = 0};
    size_t acked = 99;
    ok(quicly_flexicast_source_on_path_ack(h.source, h.servers[0], &stray_ack, 0, &acked, NULL, NULL, quic_now) ==
       QUICLY_FLEXICAST_OK);
    ok(acked == 0);

    /* rejoin reuses the bound ack_path_id and receives the rotated key sequence 1 */
    ok(quicly_flexicast_receiver_join(h.receivers[0], &fid, 0, 1) == QUICLY_FLEXICAST_OK);
    exchange_all(&h);
    ok(quicly_flexicast_source_num_listening(h.source) == 1);
    ok(quicly_flexicast_receiver_get_flow(h.receivers[0], &fid, &info) == QUICLY_FLEXICAST_OK &&
       info.state == QUICLY_FLEXICAST_RECEIVER_READY_TO_LISTEN && info.highest_key_sequence == 1);

    /* JOIN while already LISTENING (draft section 11.2): applies LEAVE + fresh JOIN + key rotation */
    quicly_flexicast_state_frame_t dup_join = {.flow_id = fid, .sequence = 100, .action = QUICLY_FLEXICAST_STATE_JOIN};
    size_t left_before = h.src_state_events[QUICLY_FLEXICAST_MEMBER_EVENT_LEFT];
    size_t joined_before = h.src_state_events[QUICLY_FLEXICAST_MEMBER_EVENT_JOINED];
    ok(quicly_flexicast_source_on_state(h.source, h.servers[0], &dup_join, quic_now) == 0);
    ok(h.src_state_events[QUICLY_FLEXICAST_MEMBER_EVENT_LEFT] == left_before + 1);
    ok(h.src_state_events[QUICLY_FLEXICAST_MEMBER_EVENT_JOINED] == joined_before + 1);
    ok(quicly_flexicast_source_get_key_sequence(h.source) == 2);
    exchange_all(&h);
    /* receiver received rotated key seq 2; confirm LISTEN with sequence > 100 */
    ok(quicly_flexicast_receiver_get_flow(h.receivers[0], &fid, &info) == QUICLY_FLEXICAST_OK && info.highest_key_sequence == 2);
    quicly_flexicast_state_frame_t confirm_listen = {.flow_id = fid, .sequence = 101, .action = QUICLY_FLEXICAST_STATE_LISTEN};
    ok(quicly_flexicast_source_on_state(h.source, h.servers[0], &confirm_listen, quic_now) == 0);
    ok(quicly_flexicast_source_num_listening(h.source) == 1);

    /* withdraw sends null-IP FC_ANNOUNCE to all members and retires ack_path_id on both sides */
    quicly_flexicast_source_withdraw(h.source, quic_now);
    ok(quicly_flexicast_source_num_members(h.source) == 0 && quicly_flexicast_source_num_listening(h.source) == 0);
    ok(h.src_state_events[QUICLY_FLEXICAST_MEMBER_EVENT_WITHDRAWN] == 1);
    exchange_all(&h);
    ok(h.rx_withdraw_calls == 1 && quicly_flexicast_receiver_num_flows(h.receivers[0]) == 0);

    harness_dispose(&h, &saved_ctx, cid_enc);
}

static void test_source_policies_and_fallback(void)
{
    session_harness_t h;
    quicly_context_t saved_ctx;
    quicly_cid_encryptor_t *cid_enc;
    harness_init(&h, &saved_ctx, &cid_enc);
    harness_add_peer(&h, NULL);
    harness_add_peer(&h, NULL);

    quicly_flexicast_flow_id_t fid = {.len = 4, .bytes = {0x99, 0x88, 0x77, 0x66}};
    quicly_flexicast_source_policy_t policy = {
        .rekey_holdoff_msec = 200, .rekey_on_join = 1, .ready_timeout_msec = 500, .max_transitions_per_sec = 3};
    quicly_flexicast_source_config_t scfg = {.flow_id = fid,
                                             .cipher_suite = &ptls_openssl_aes128gcmsha256,
                                             .random_bytes = deterministic_random_bytes,
                                             .now = quic_now,
                                             .policy = policy,
                                             .callbacks = {.on_member_state = on_src_member_state, .on_rekey = on_src_rekey},
                                             .cb_ctx = &h};
    ok(quicly_flexicast_source_create(&h.source, &scfg) == QUICLY_FLEXICAST_OK);

    quicly_flexicast_announce_frame_t ann = make_ssm_announce(&fid, 0, 6000, 10);
    uint64_t pid0 = 0, pid1 = 0;
    ok(quicly_flexicast_source_offer(h.source, h.servers[0], 1, &ann, &pid0) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_source_offer(h.source, h.servers[1], 2, &ann, &pid1) == QUICLY_FLEXICAST_OK);
    exchange_all(&h);

    /* both peers join within holdoff window -> batched into a single rekey_on_join rotation */
    ok(quicly_flexicast_receiver_join(h.receivers[0], &fid, pid0, 1) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_receiver_join(h.receivers[1], &fid, pid1, 0) == QUICLY_FLEXICAST_OK);
    exchange_all(&h);
    ok(quicly_flexicast_source_get_key_sequence(h.source) == 0 && h.src_rekey_calls == 0);
    int64_t rekey_at = quicly_flexicast_source_get_first_timeout(h.source, quic_now);
    ok(rekey_at > quic_now && rekey_at < INT64_MAX);
    quic_now = rekey_at;
    quicly_flexicast_source_tick(h.source, quic_now);
    ok(quicly_flexicast_source_get_key_sequence(h.source) == 1 && h.src_rekey_calls == 1);
    exchange_all(&h);
    /* peer 0 had network_ready=1 so it is LISTENING; peer 1 had network_ready=0 so it stays JOINED */
    ok(quicly_flexicast_source_num_listening(h.source) == 1);
    quicly_flexicast_member_state_t st0, st1;
    ok(quicly_flexicast_source_get_member_state(h.source, h.servers[0], &st0, NULL) == QUICLY_FLEXICAST_OK &&
       st0 == QUICLY_FLEXICAST_MEMBER_LISTENING);
    ok(quicly_flexicast_source_get_member_state(h.source, h.servers[1], &st1, NULL) == QUICLY_FLEXICAST_OK &&
       st1 == QUICLY_FLEXICAST_MEMBER_JOINED);

    /* peer 1 never calls set_ready -> evicted after ready_timeout_msec */
    int64_t key_sent_at;
    ok(quicly_flexicast_get_key_sent_at(h.servers[1], &fid, 1, &key_sent_at));
    int64_t ready_at = key_sent_at + policy.ready_timeout_msec;
    ok(ready_at > quic_now && ready_at < INT64_MAX);
    quic_now = ready_at;
    quicly_flexicast_source_tick(h.source, quic_now);
    ok(h.src_state_events[QUICLY_FLEXICAST_MEMBER_EVENT_READY_TIMEOUT] == 1);
    ok(quicly_flexicast_source_get_member_state(h.source, h.servers[1], &st1, NULL) == QUICLY_FLEXICAST_OK &&
       st1 == QUICLY_FLEXICAST_MEMBER_OFFERED);
    /* advance past eviction rekey holdoff so peer 0 rekeys and resumes listening */
    quic_now += 250;
    quicly_flexicast_source_tick(h.source, quic_now);
    exchange_all(&h);
    ok(quicly_flexicast_source_get_key_sequence(h.source) == 2 && quicly_flexicast_source_num_listening(h.source) == 1);

    /* churn throttling: rapid JOIN/LEAVE on peer 1 hits max_transitions_per_sec=3 within 1000 ms */
    quic_now += 1000;
    quicly_flexicast_state_frame_t sf = {.flow_id = fid, .sequence = 10, .action = QUICLY_FLEXICAST_STATE_JOIN};
    ok(quicly_flexicast_source_on_state(h.source, h.servers[1], &sf, quic_now) == 0); /* 1 */
    sf.sequence = 11;
    sf.action = QUICLY_FLEXICAST_STATE_LEAVE;
    ok(quicly_flexicast_source_on_state(h.source, h.servers[1], &sf, quic_now) == 0); /* 2 */
    sf.sequence = 12;
    sf.action = QUICLY_FLEXICAST_STATE_JOIN;
    ok(quicly_flexicast_source_on_state(h.source, h.servers[1], &sf, quic_now) == 0); /* 3 */
    sf.sequence = 13;
    sf.action = QUICLY_FLEXICAST_STATE_LEAVE;
    ok(quicly_flexicast_source_on_state(h.source, h.servers[1], &sf, quic_now) == 0); /* still honored */
    sf.sequence = 14;
    sf.action = QUICLY_FLEXICAST_STATE_JOIN;
    ok(quicly_flexicast_source_on_state(h.source, h.servers[1], &sf, quic_now) == 0); /* throttled */
    ok(h.src_state_events[QUICLY_FLEXICAST_MEMBER_EVENT_THROTTLED] == 1);
    ok(quicly_flexicast_source_get_member_state(h.source, h.servers[1], &st1, NULL) == QUICLY_FLEXICAST_OK &&
       st1 == QUICLY_FLEXICAST_MEMBER_OFFERED);

    /* remove_member detaches and unbinds ack_path_id */
    ok(quicly_flexicast_source_remove_member(h.source, h.servers[1], quic_now) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_source_num_members(h.source) == 1);
    ok(h.src_state_events[QUICLY_FLEXICAST_MEMBER_EVENT_REMOVED] == 1);

    harness_dispose(&h, &saved_ctx, cid_enc);

    /* automatic fallback on rekey failure (e.g., reused/exhausted secret causes flow_rekey to fail) */
    harness_init(&h, &saved_ctx, &cid_enc);
    harness_add_peer(&h, NULL);
    uint8_t fixed_secret[32];
    memset(fixed_secret, 0xaa, sizeof(fixed_secret));
    quicly_flexicast_source_policy_t no_holdoff = quicly_flexicast_source_default_policy();
    no_holdoff.rekey_holdoff_msec = 0;
    quicly_flexicast_source_config_t fail_cfg = {.flow_id = fid,
                                                 .cipher_suite = &ptls_openssl_aes128gcmsha256,
                                                 .random_bytes = repeating_random_bytes,
                                                 .initial_secret = ptls_iovec_init(fixed_secret, sizeof(fixed_secret)),
                                                 .max_packets_per_key = 1,
                                                 .now = quic_now,
                                                 .policy = no_holdoff,
                                                 .callbacks = {.on_member_state = on_src_member_state, .on_rekey = on_src_rekey},
                                                 .cb_ctx = &h};
    ok(quicly_flexicast_source_create(&h.source, &fail_cfg) == QUICLY_FLEXICAST_OK);
    uint64_t fail_pid = 0;
    ok(quicly_flexicast_source_offer(h.source, h.servers[0], 1, &ann, &fail_pid) == QUICLY_FLEXICAST_OK);
    exchange_all(&h);
    ok(quicly_flexicast_receiver_join(h.receivers[0], &fid, fail_pid, 1) == QUICLY_FLEXICAST_OK);
    exchange_all(&h);
    ok(quicly_flexicast_source_num_listening(h.source) == 1);

    /* exhaust max_packets_per_key=1 so rotating with the same secret fails with KEY_UPDATE_REQUIRED */
    uint8_t pkt[1200];
    size_t pkt_len = 0;
    uint64_t pn = 0;
    const char msg[] = "x";
    ok(quicly_flexicast_send_datagram(quicly_flexicast_source_get_flow(h.source), ptls_iovec_init(msg, 1), pkt, sizeof(pkt),
                                      &pkt_len, &pn, quic_now) == QUICLY_FLEXICAST_OK);
    ok(quicly_flexicast_source_rotate_key(h.source, quic_now) == QUICLY_FLEXICAST_ERROR_KEY_UPDATE_REQUIRED);
    ok(h.src_state_events[QUICLY_FLEXICAST_MEMBER_EVENT_REKEY_FAILED] == 1);
    ok(quicly_flexicast_source_num_listening(h.source) == 0);
    exchange_pair(h.clients[0], h.servers[0]);
    ok(h.rx_leave_calls == 1 && h.last_leave_reason == QUICLY_FLEXICAST_LEAVE_SOURCE);

    harness_dispose(&h, &saved_ctx, cid_enc);
}

static void test_withdraw_reoffer_and_free(void)
{
    session_harness_t h;
    quicly_context_t saved_ctx;
    quicly_cid_encryptor_t *cid_enc;
    harness_init(&h, &saved_ctx, &cid_enc);
    harness_add_peer(&h, NULL);
    quicly_conn_t *server = h.servers[0], *client = h.clients[0];
    quicly_flexicast_source_config_t config = {.flow_id = {.len = 2, .bytes = {1, 2}},
                                               .cipher_suite = &ptls_openssl_aes128gcmsha256,
                                               .random_bytes = deterministic_random_bytes,
                                               .policy = quicly_flexicast_source_default_policy(),
                                               .callbacks = {.on_member_state = on_src_member_state},
                                               .cb_ctx = &h,
                                               .now = quic_now};
    quicly_flexicast_announce_frame_t offer = make_ssm_announce(&config.flow_id, 0, 5555, 5);
    uint64_t pid;
    ok(quicly_flexicast_source_create(&h.source, &config) == 0);
    ok(quicly_flexicast_source_offer(h.source, server, 1, &offer, &pid) == 0);
    exchange_all(&h);
    ok(quicly_flexicast_receiver_join(h.receivers[0], &config.flow_id, pid, 1) == 0);
    exchange_all(&h);
    ok(quicly_flexicast_source_num_listening(h.source) == 1);

    /* Queue updates for a different flow so the withdrawal shares a full connection control queue. */
    quicly_flexicast_flow_id_t other_id = {.len = 1, .bytes = {3}};
    quicly_flexicast_announce_frame_t other = make_ssm_announce(&other_id, 0, 5556, 5);
    quicly_error_t ret;
    do {
        ret = quicly_flexicast_send_announce(server, &other);
        ++other.sequence;
    } while (ret == 0 && other.sequence <= 256);
    ok(ret == QUICLY_ERROR_STATE_EXHAUSTION);
    /* Both endpoints change state before receiving the other endpoint's frame. */
    ok(quicly_flexicast_receiver_leave(h.receivers[0], &config.flow_id) == 0);
    quicly_flexicast_source_withdraw(h.source, quic_now);
    ok(quicly_flexicast_source_offer(h.source, server, 1, &offer, NULL) == QUICLY_FLEXICAST_ERROR_SEND_WINDOW);
    for (int i = 0; i != 16 && h.rx_withdraw_calls == 0; ++i) {
        exchange_all(&h);
        quic_now += 25;
        quicly_flexicast_source_tick(h.source, quic_now);
    }
    ok(h.last_frame_error == 0);
    ok(h.rx_withdraw_calls == 1);
    quicly_flexicast_receiver_flow_info_t info;
    ok(quicly_flexicast_receiver_get_flow(h.receivers[0], &config.flow_id, &info) == QUICLY_FLEXICAST_ERROR_NOT_FOUND);
    ok(quicly_flexicast_receiver_get_flow(h.receivers[0], &other_id, &info) == 0);
    /* Delivery alone is insufficient: reoffer is blocked until the withdrawal ACK. */
    uint64_t new_pid = 0;
    int offer_ret = QUICLY_FLEXICAST_ERROR_SEND_WINDOW;
    for (int i = 0; i != 16 && offer_ret == QUICLY_FLEXICAST_ERROR_SEND_WINDOW; ++i) {
        quic_now += 25;
        exchange_all(&h);
        offer_ret = quicly_flexicast_source_offer(h.source, server, 1, &offer, &new_pid);
    }
    ok(offer_ret == 0);
    ok(new_pid != pid);
    ok(h.src_state_events[QUICLY_FLEXICAST_MEMBER_EVENT_OFFERED] == 2);
    exchange_all(&h);
    ok(quicly_flexicast_receiver_join(h.receivers[0], &config.flow_id, new_pid, 1) == 0);
    exchange_all(&h);
    quic_now += config.policy.rekey_holdoff_msec;
    quicly_flexicast_source_tick(h.source, quic_now);
    exchange_all(&h);
    ok(quicly_flexicast_source_num_listening(h.source) == 1);

    /* Destroy the sessions with their connections still alive and an announcement waiting to be sent. */
    size_t announces = h.rx_announce_calls;
    ok(quicly_flexicast_source_offer(h.source, server, 1, &offer, NULL) == 0);
    quicly_flexicast_source_free(h.source);
    h.source = NULL;
    ok(quicly_flexicast_unbind_ack_path(server, &config.flow_id) == PTLS_ERROR_LIBRARY);
    exchange_all(&h);
    ok(h.rx_announce_calls == announces);
    quicly_flexicast_receiver_free(h.receivers[0]);
    h.receivers[0] = NULL;
    ok(quicly_flexicast_unbind_ack_path(client, &config.flow_id) == PTLS_ERROR_LIBRARY);
    harness_dispose(&h, &saved_ctx, cid_enc);
}

static void test_retired_history_capacity(void)
{
    session_harness_t h;
    quicly_context_t saved_ctx;
    quicly_cid_encryptor_t *cid_enc;
    harness_init(&h, &saved_ctx, &cid_enc);
    harness_add_peer(&h, NULL);
    quicly_flexicast_receiver_free(h.receivers[0]);
    quicly_flexicast_receiver_config_t config = {.conn = h.clients[0], .max_flows = 1};
    ok(quicly_flexicast_receiver_create(&h.receivers[0], &config) == 0);
    quicly_flexicast_flow_id_t first = {.len = 1, .bytes = {71}};
    for (uint8_t id = 71; id != 75; ++id) {
        quicly_flexicast_frame_t frame = {.type = QUICLY_FRAME_TYPE_FC_ANNOUNCE};
        frame.data.announce.flow_id = (quicly_flexicast_flow_id_t){.len = 1, .bytes = {id}};
        frame.data.announce.sequence = 5;
        frame.data.announce.ip_version = 4;
        ok(quicly_flexicast_receiver_on_frame(h.receivers[0], &frame, quic_now) == 0);
    }
    quicly_flexicast_frame_t stale = {.type = QUICLY_FRAME_TYPE_FC_ANNOUNCE};
    stale.data.announce = make_ssm_announce(&first, 4, 4444, 0);
    ok(quicly_flexicast_receiver_on_frame(h.receivers[0], &stale, quic_now) == 0);
    ok(quicly_flexicast_receiver_num_flows(h.receivers[0]) == 0);
    stale.data.announce.sequence = 6;
    ok(quicly_flexicast_receiver_on_frame(h.receivers[0], &stale, quic_now) == 0);
    ok(quicly_flexicast_receiver_num_flows(h.receivers[0]) == 1);
    harness_dispose(&h, &saved_ctx, cid_enc);
}

static const quicly_flexicast_flow_id_t ordering_fid = {.len = 2, .bytes = {0xfc, 0xab}};

static uint64_t offer_ordering_flow(session_harness_t *h)
{
    size_t i = h->num_peers;
    harness_add_peer(h, NULL);
    if (i == 0) {
        quicly_flexicast_source_config_t config = {.flow_id = ordering_fid,
                                                   .cipher_suite = &ptls_openssl_aes128gcmsha256,
                                                   .random_bytes = deterministic_random_bytes,
                                                   .now = quic_now,
                                                   .policy = quicly_flexicast_source_default_policy()};
        config.policy.rekey_holdoff_msec = 0;
        ok(quicly_flexicast_source_create(&h->source, &config) == 0);
    }
    quicly_flexicast_announce_frame_t ann = make_ssm_announce(&ordering_fid, 0, 4444, 0);
    uint64_t pid = 0;
    ok(quicly_flexicast_source_offer(h->source, h->servers[i], i + 1, &ann, &pid) == 0);
    exchange_all(h);
    ok(quicly_flexicast_receiver_join(h->receivers[i], &ordering_fid, pid, 1) == 0);
    ok(transmit(h->clients[i], h->servers[i]) > 0);
    quic_now += 5;
    return pid;
}

static void test_rejoin_before_key(void)
{
    session_harness_t h;
    quicly_context_t saved;
    quicly_cid_encryptor_t *enc;
    harness_init(&h, &saved, &enc);
    uint64_t pid = offer_ordering_flow(&h);

    /* Deliver LEAVE before the source has sent the first FC_KEY. Rejoin and drain the server first. */
    ok(quicly_flexicast_receiver_leave(h.receivers[0], &ordering_fid) == 0);
    ok(transmit(h.clients[0], h.servers[0]) > 0);
    ok(quicly_flexicast_receiver_join(h.receivers[0], &ordering_fid, pid, 1) == 0);
    quic_now += 5;
    /* drain delayed FC_KEY(0) to client -> client queues LISTEN(3) behind JOIN(2) */
    ok(transmit(h.servers[0], h.clients[0]) > 0);
    /* client sends JOIN(2) + LISTEN(3) together; source must NOT activate before FC_KEY(1) is sent */
    ok(transmit(h.clients[0], h.servers[0]) > 0);
    ok(quicly_flexicast_source_num_listening(h.source) == 0);
    exchange_all(&h);
    quic_now += 5000;
    quicly_flexicast_source_tick(h.source, quic_now);
    quicly_flexicast_receiver_tick(h.receivers[0], quic_now);
    exchange_all(&h);
    quicly_flexicast_receiver_flow_info_t info;
    ok(quicly_flexicast_receiver_get_flow(h.receivers[0], &ordering_fid, &info) == 0 &&
       info.state == QUICLY_FLEXICAST_RECEIVER_READY_TO_LISTEN);
    ok(quicly_flexicast_source_num_listening(h.source) == 1);
    ok(h.last_frame_error == 0);
    harness_dispose(&h, &saved, enc);
}

static void test_leave_before_listen_rejoin_holdoff(void)
{
    session_harness_t h;
    quicly_context_t saved;
    quicly_cid_encryptor_t *enc;
    harness_init(&h, &saved, &enc);
    harness_add_peer(&h, NULL);
    quicly_flexicast_source_config_t config = {.flow_id = ordering_fid,
                                               .cipher_suite = &ptls_openssl_aes128gcmsha256,
                                               .random_bytes = deterministic_random_bytes,
                                               .now = quic_now,
                                               .policy = quicly_flexicast_source_default_policy()};
    config.policy.rekey_holdoff_msec = 200;
    ok(quicly_flexicast_source_create(&h.source, &config) == 0);
    quicly_flexicast_announce_frame_t ann = make_ssm_announce(&ordering_fid, 0, 4444, 0);
    uint64_t pid = 0;
    ok(quicly_flexicast_source_offer(h.source, h.servers[0], 1, &ann, &pid) == 0);
    exchange_all(&h);

    /* join -> source queues FC_KEY(0) (awaiting_listen = 1), receiver leaves before sending LISTEN */
    ok(quicly_flexicast_receiver_join(h.receivers[0], &ordering_fid, pid, 1) == 0);
    ok(transmit(h.clients[0], h.servers[0]) > 0);
    ok(quicly_flexicast_receiver_leave(h.receivers[0], &ordering_fid) == 0);
    ok(transmit(h.clients[0], h.servers[0]) > 0);
    /* rejoin while holdoff rekey is pending; tick must rotate and send FC_KEY(1) instead of stalling */
    ok(quicly_flexicast_receiver_join(h.receivers[0], &ordering_fid, pid, 1) == 0);
    exchange_all(&h);
    quic_now += 250;
    quicly_flexicast_source_tick(h.source, quic_now);
    exchange_all(&h);
    ok(quicly_flexicast_source_get_key_sequence(h.source) == 1);
    ok(quicly_flexicast_source_num_listening(h.source) == 1);
    quicly_flexicast_receiver_flow_info_t info;
    /* The interrupted offer requires a fresh confirmation under wire offer 2;
     * the group's key generation remains 1. */
    ok(quicly_flexicast_receiver_get_flow(h.receivers[0], &ordering_fid, &info) == 0 &&
       info.state == QUICLY_FLEXICAST_RECEIVER_READY_TO_LISTEN && info.highest_key_sequence == 2);
    harness_dispose(&h, &saved, enc);
}

static void test_listen_during_rotation(void)
{
    session_harness_t h;
    quicly_context_t saved;
    quicly_cid_encryptor_t *enc;
    harness_init(&h, &saved, &enc);
    offer_ordering_flow(&h);
    ok(transmit(h.servers[0], h.clients[0]) > 0);
    ok(h.rx_key_calls == 1);
    /* The pending LISTEN was generated before the new FC_KEY could reach this receiver. */
    ok(quicly_flexicast_source_rotate_key(h.source, quic_now) == 0);
    quic_now += 5;
    ok(transmit(h.clients[0], h.servers[0]) > 0);
    ok(quicly_flexicast_source_num_listening(h.source) == 0);
    exchange_all(&h);
    ok(h.rx_key_calls == 2);
    ok(quicly_flexicast_source_num_listening(h.source) == 1);
    harness_dispose(&h, &saved, enc);
}

static void receive_marked_packet(session_harness_t *h)
{
    quicly_flexicast_receiver_flow_info_t info;
    ok(quicly_flexicast_receiver_get_flow(h->receivers[1], &ordering_fid, &info) == 0 && info.has_key);
    uint8_t pkt[1200];
    size_t len = 0;
    uint64_t pn = 0, received_pn = 0;
    ptls_iovec_t payload;
    ++quic_now;
    ok(quicly_flexicast_send_datagram(quicly_flexicast_source_get_flow(h->source), ptls_iovec_init("x", 1), pkt, sizeof(pkt), &len,
                                      &pn, quic_now) == 0);
    ok(quicly_flexicast_receive_datagram(info.flow, pkt, len, &payload, &received_pn, 2, quic_now) == 0 && received_pn == pn);
}

static void test_ecn_before_first_listen(void)
{
    session_harness_t h;
    quicly_context_t saved;
    quicly_cid_encryptor_t *enc;
    harness_init(&h, &saved, &enc);
    offer_ordering_flow(&h);
    exchange_all(&h);
    offer_ordering_flow(&h);
    ok(transmit(h.servers[1], h.clients[1]) > 0);
    /* Peer 1 receives an ECT(0) packet before its first LISTEN reaches the source. */
    ok(quicly_flexicast_source_num_listening(h.source) == 1);
    receive_marked_packet(&h);
    ok(quicly_flexicast_source_rotate_key(h.source, ++quic_now) == 0);
    exchange_all(&h);
    ok(quicly_flexicast_source_num_listening(h.source) == 2);
    /* The ECN count includes both packets, but only the second creates a delivery obligation. */
    receive_marked_packet(&h);
    quicly_flexicast_receiver_tick(h.receivers[1], quic_now);
    exchange_all(&h);
    ok(h.src_acked_packets == 1);
    harness_dispose(&h, &saved, enc);
}

static void test_crossed_rejoin(void)
{
    session_harness_t h;
    quicly_context_t saved;
    quicly_cid_encryptor_t *enc;
    harness_init(&h, &saved, &enc);
    uint64_t pid = offer_ordering_flow(&h);
    quicly_address_t da, sa;
    struct iovec datagrams[8];
    uint8_t buf[8 * 1500];
    quicly_decoded_packet_t decoded[16];
    size_t n = 8;
    /* KEY(0) on the wire */
    ok(!quicly_send(h.servers[0], &da, &sa, datagrams, &n, buf, sizeof(buf)) && n > 0);
    ok(quicly_flexicast_receiver_leave(h.receivers[0], &ordering_fid) == 0);
    ok(transmit(h.clients[0], h.servers[0]) > 0);
    ok(quicly_flexicast_receiver_join(h.receivers[0], &ordering_fid, pid, 1) == 0);
    quic_now += 5;
    ok(transmit(h.clients[0], h.servers[0]) > 0);
    size_t count = decode_packets(decoded, datagrams, n);
    for (size_t i = 0; i < count; ++i)
        ok(!quicly_receive(h.clients[0], NULL, &fake_address.sa, decoded + i));
    n = 8;
    quic_now += 5;
    /* KEY(1) en route */
    ok(!quicly_send(h.servers[0], &da, &sa, datagrams, &n, buf, sizeof(buf)) && n > 0);
    ok(transmit(h.clients[0], h.servers[0]) > 0);
    quicly_flexicast_receiver_flow_info_t info;
    ok(quicly_flexicast_receiver_get_flow(h.receivers[0], &ordering_fid, &info) == 0);
    ok(quicly_flexicast_source_num_listening(h.source) == 0);
    /* Deliver the current key after the stale LISTEN, then its ACK and fresh LISTEN. */
    count = decode_packets(decoded, datagrams, n);
    for (size_t i = 0; i != count; ++i)
        ok(quicly_receive(h.clients[0], NULL, &fake_address.sa, decoded + i) == 0);
    exchange_all(&h);
    quicly_flexicast_source_tick(h.source, ++quic_now);
    ok(quicly_flexicast_source_num_listening(h.source) == 1);
    harness_dispose(&h, &saved, enc);
}

static void run_crossed_rejoin_not_ready(int backpressured)
{
    session_harness_t h;
    quicly_context_t saved;
    quicly_cid_encryptor_t *enc;
    harness_init(&h, &saved, &enc);
    uint64_t pid = offer_ordering_flow(&h);
    quicly_address_t da, sa;
    struct iovec datagrams[8];
    uint8_t buf[8 * 1500];
    quicly_decoded_packet_t decoded[16];
    size_t n = 8;
    /* hold KEY(0) on the wire, then leave and rejoin with network_ready=0 */
    ok(!quicly_send(h.servers[0], &da, &sa, datagrams, &n, buf, sizeof(buf)) && n > 0);
    ok(quicly_flexicast_receiver_leave(h.receivers[0], &ordering_fid) == 0);
    ok(transmit(h.clients[0], h.servers[0]) > 0);
    ok(quicly_flexicast_receiver_join(h.receivers[0], &ordering_fid, pid, 0) == 0);
    quic_now += 5;
    ok(transmit(h.clients[0], h.servers[0]) > 0);
    /* deliver delayed KEY(0), then simulate stale LISTEN arriving before KEY(1) is ACKed */
    size_t count = decode_packets(decoded, datagrams, n);
    for (size_t i = 0; i != count; ++i)
        ok(!quicly_receive(h.clients[0], NULL, &fake_address.sa, decoded + i));
    quicly_flexicast_state_frame_t stale_listen = {
        .flow_id = ordering_fid, .sequence = 10, .action = QUICLY_FLEXICAST_STATE_LISTEN};
    n = 8;
    quic_now += 5;
    ok(!quicly_send(h.servers[0], &da, &sa, datagrams, &n, buf, sizeof(buf)) && n > 0);
    if (!backpressured)
        ok(quicly_flexicast_source_on_state(h.source, h.servers[0], &stale_listen, quic_now) == 0);
    ok(quicly_flexicast_source_num_listening(h.source) == 0);
    /* deliver KEY(1) and its transport ACK; receiver is still JOINED (not ready), so source must NOT activate */
    count = decode_packets(decoded, datagrams, n);
    for (size_t i = 0; i != count; ++i)
        ok(quicly_receive(h.clients[0], NULL, &fake_address.sa, decoded + i) == 0);
    if (backpressured) {
        /* A stale confirmation arriving after the new offer's ACK must still
         * request a fresh confirmation, never activate the new membership. */
        quic_now += 25;
        ok(transmit(h.clients[0], h.servers[0]) > 0);
        ok(quicly_flexicast_is_key_acked(h.servers[0], &ordering_fid, 1));
        quicly_flexicast_flow_id_t other_id = {.len = 1, .bytes = {99}};
        quicly_flexicast_announce_frame_t other = make_ssm_announce(&other_id, 0, 5555, 0);
        quicly_error_t err;
        do {
            err = quicly_flexicast_send_announce(h.servers[0], &other);
            ++other.sequence;
        } while (err == 0 && other.sequence <= 256);
        ok(err == QUICLY_ERROR_STATE_EXHAUSTION);
        ok(quicly_flexicast_source_on_state(h.source, h.servers[0], &stale_listen, quic_now) == 0);
        ok(quicly_flexicast_source_num_listening(h.source) == 0);
        /* Advance the group's PN while its confirmation challenge is waiting
         * for queue space. This independent attached member represents peers
         * that remain active while this member is joining. */
        quicly_flexicast_flow_t *flow = quicly_flexicast_source_get_flow(h.source);
        ok(quicly_flexicast_attach(flow, 99, quic_now) == 0);
        uint8_t packet[1200];
        size_t packet_len;
        uint64_t pn;
        ok(quicly_flexicast_send_datagram(flow, ptls_iovec_init("x", 1), packet, sizeof(packet), &packet_len, &pn, quic_now) == 0);
        ok(quicly_flexicast_detach(flow, 99, quic_now) == 0);
        exchange_all(&h);
        quic_now += 25;
        quicly_flexicast_source_tick(h.source, quic_now);
        exchange_all(&h);
        quicly_flexicast_receiver_flow_info_t info;
        ok(quicly_flexicast_receiver_get_flow(h.receivers[0], &ordering_fid, &info) == 0 && info.highest_key_sequence == 2 &&
           info.state == QUICLY_FLEXICAST_RECEIVER_JOINED);
        ok(h.last_frame_error == 0);
    }
    exchange_all(&h);
    quicly_flexicast_source_tick(h.source, ++quic_now);
    ok(quicly_flexicast_source_num_listening(h.source) == 0);
    harness_dispose(&h, &saved, enc);
}

static void test_crossed_rejoin_not_ready(void)
{
    run_crossed_rejoin_not_ready(0);
}

static void test_backpressured_confirmation(void)
{
    run_crossed_rejoin_not_ready(1);
}

static void test_withdraw_new_peer(void)
{
    session_harness_t h;
    quicly_context_t saved;
    quicly_cid_encryptor_t *enc;
    harness_init(&h, &saved, &enc);
    offer_ordering_flow(&h);
    exchange_all(&h);
    ok(quicly_flexicast_source_num_listening(h.source) == 1);
    uint64_t seq = quicly_flexicast_source_get_key_sequence(h.source);
    quicly_flexicast_source_withdraw(h.source, quic_now);
    exchange_all(&h);
    offer_ordering_flow(&h);
    exchange_all(&h);
    ok(quicly_flexicast_source_num_listening(h.source) == 1);
    ok(seq != quicly_flexicast_source_get_key_sequence(h.source));
    harness_dispose(&h, &saved, enc);
}
static void test_ecn_switch(void)
{
    session_harness_t h;
    quicly_context_t saved;
    quicly_cid_encryptor_t *enc;
    harness_init(&h, &saved, &enc);
    offer_ordering_flow(&h);
    exchange_all(&h);
    offer_ordering_flow(&h);
    exchange_all(&h);
    receive_marked_packet(&h);
    quicly_flexicast_receiver_flow_info_t info;
    ok(quicly_flexicast_receiver_get_flow(h.receivers[1], &ordering_fid, &info) == 0 && info.has_key);
    const quicly_range_t *ranges;
    size_t nr;
    uint64_t lower_bound, ecn_counts[3];
    int64_t largest_at;
    ok(quicly_flexicast_get_receive_state(info.flow, &ranges, &nr, &lower_bound, &largest_at, ecn_counts) == 0);
    uint8_t secret48[48];
    deterministic_random_bytes(secret48, sizeof(secret48));
    quicly_flexicast_frame_t f = {.type = QUICLY_FRAME_TYPE_FC_KEY,
                                  .data.key = {.flow_id = ordering_fid,
                                               .sequence = 1,
                                               .first_packet_number = 1,
                                               .algorithm = PTLS_CIPHER_SUITE_AES_256_GCM_SHA384,
                                               .key = ptls_iovec_init(secret48, sizeof(secret48))}};
    ok(quicly_flexicast_receiver_on_frame(h.receivers[1], &f, quic_now) == 0);
    ok(quicly_flexicast_receiver_get_flow(h.receivers[1], &ordering_fid, &info) == 0 && info.has_key &&
       info.highest_key_sequence == 1);
    ok(quicly_flexicast_get_receive_state(info.flow, &ranges, &nr, &lower_bound, &largest_at, ecn_counts) == 0);
    ok(ecn_counts[0] == 1);
    harness_dispose(&h, &saved, enc);
}
static void on_left_withdraw(quicly_flexicast_source_t *source, quicly_conn_t *conn, uint64_t member_id,
                             quicly_flexicast_member_state_t old_state, quicly_flexicast_member_state_t new_state,
                             quicly_flexicast_member_event_t reason, void *cb_ctx)
{
    on_src_member_state(source, conn, member_id, old_state, new_state, reason, cb_ctx);
    if (reason == QUICLY_FLEXICAST_MEMBER_EVENT_LEFT && quicly_flexicast_source_num_listening(source) == 0)
        quicly_flexicast_source_withdraw(source, quic_now);
}

static void test_reentrant_withdraw(void)
{
    session_harness_t h;
    quicly_context_t saved;
    quicly_cid_encryptor_t *enc;
    harness_init(&h, &saved, &enc);
    harness_add_peer(&h, NULL);
    quicly_flexicast_source_config_t config = {.flow_id = ordering_fid,
                                               .cipher_suite = &ptls_openssl_aes128gcmsha256,
                                               .random_bytes = deterministic_random_bytes,
                                               .now = quic_now,
                                               .callbacks = {.on_member_state = on_left_withdraw, .on_rekey = on_src_rekey},
                                               .cb_ctx = &h,
                                               .policy = quicly_flexicast_source_default_policy()};
    config.policy.rekey_holdoff_msec = 0;
    ok(quicly_flexicast_source_create(&h.source, &config) == 0);
    quicly_flexicast_announce_frame_t ann = make_ssm_announce(&ordering_fid, 0, 4444, 0);
    uint64_t pid = 0;
    ok(quicly_flexicast_source_offer(h.source, h.servers[0], 1, &ann, &pid) == 0);
    exchange_all(&h);
    ok(quicly_flexicast_receiver_join(h.receivers[0], &ordering_fid, pid, 1) == 0);
    exchange_all(&h);
    ok(quicly_flexicast_source_num_listening(h.source) == 1);
    ok(quicly_flexicast_receiver_leave(h.receivers[0], &ordering_fid) == 0);
    ok(quicly_flexicast_receiver_join(h.receivers[0], &ordering_fid, pid, 1) == 0);
    ok(transmit(h.clients[0], h.servers[0]) > 0);
    ok(quicly_flexicast_source_num_members(h.source) == 0);
    ok(h.src_state_events[QUICLY_FLEXICAST_MEMBER_EVENT_JOINED] == 1);
    ok(h.src_state_events[QUICLY_FLEXICAST_MEMBER_EVENT_WITHDRAWN] == 1);
    /* ensure no replacement key was queued after reentrant withdraw */
    exchange_all(&h);
    int64_t sent_at = 0;
    ok(!quicly_flexicast_get_key_sent_at(h.servers[0], &ordering_fid, 1, &sent_at));
    harness_dispose(&h, &saved, enc);
}

/* send flow-to-path associations in reverse offer order on a reliable application stream */
static void test_application_ack_association(void)
{
    session_harness_t h;
    quicly_context_t saved;
    quicly_cid_encryptor_t *enc;
    harness_init(&h, &saved, &enc);
    harness_add_peer(&h, NULL);
    quicly_flexicast_flow_id_t ids[2] = {{.len = 1, .bytes = {31}}, {.len = 1, .bytes = {32}}};
    uint64_t paths[2];
    for (size_t i = 0; i != 2; ++i) {
        ok(quicly_flexicast_reserve_ack_path(h.servers[0], ids + i, paths + i) == 0);
        quicly_flexicast_announce_frame_t ann = make_ssm_announce(ids + i, 0, 4444 + i, 0);
        ok(quicly_flexicast_send_announce(h.servers[0], &ann) == 0);
    }
    uint8_t records[2 * (1 + sizeof(uint64_t))], *dst = records;
    for (size_t i = 0; i != 2; ++i) {
        *dst++ = ids[1 - i].bytes[0];
        dst = quicly_encode64(dst, paths[1 - i]);
    }
    quicly_stream_callbacks_t callbacks = stream_callbacks;
    callbacks.on_destroy = quicly_streambuf_destroy;
    quicly_stream_t *stream = NULL;
    ok(quicly_open_stream(h.servers[0], &stream, 0) == 0);
    if (stream == NULL)
        goto Exit;
    stream->callbacks = &callbacks;
    ok(quicly_streambuf_egress_write(stream, records, sizeof(records)) == 0);
    exchange_all(&h);
    quicly_stream_t *remote = quicly_get_stream(h.clients[0], stream->stream_id);
    ok(remote != NULL);
    if (remote == NULL)
        goto Exit;
    remote->callbacks = &callbacks;
    ptls_iovec_t received = quicly_streambuf_ingress_get(remote);
    ok(received.len == sizeof(records));
    if (received.len != sizeof(records))
        goto Exit;
    const uint8_t *src = received.base;
    for (size_t i = 0; i != 2; ++i) {
        quicly_flexicast_flow_id_t id = {.len = 1, .bytes = {*src++}};
        uint64_t path = quicly_decode64(&src);
        ok(quicly_flexicast_receiver_join(h.receivers[0], &id, path, 0) == 0);
        quicly_flexicast_receiver_flow_info_t info;
        ok(quicly_flexicast_receiver_get_flow(h.receivers[0], &id, &info) == 0);
        ok(info.ack_path_id == paths[1 - i]);
    }
Exit:
    harness_dispose(&h, &saved, enc);
}

static void test_listen_before_key_ack(void)
{
    session_harness_t h;
    quicly_context_t saved;
    quicly_cid_encryptor_t *enc;
    harness_init(&h, &saved, &enc);
    harness_add_peer(&h, NULL);
    quicly_flexicast_source_config_t config = {.flow_id = {.len = 1, .bytes = {33}},
                                               .cipher_suite = &ptls_openssl_aes128gcmsha256,
                                               .random_bytes = deterministic_random_bytes,
                                               .policy = quicly_flexicast_source_default_policy(),
                                               .now = quic_now};
    config.policy.ready_timeout_msec = 100;
    ok(quicly_flexicast_source_create(&h.source, &config) == 0);
    quicly_flexicast_announce_frame_t ann = make_ssm_announce(&config.flow_id, 0, 4444, 0);
    uint64_t pid;
    ok(quicly_flexicast_source_offer(h.source, h.servers[0], 1, &ann, &pid) == 0);
    exchange_all(&h);
    ok(quicly_flexicast_receiver_join(h.receivers[0], &config.flow_id, pid, 0) == 0);
    ok(transmit(h.clients[0], h.servers[0]) > 0);
    /* Queueing the key cannot start the readiness timer. */
    quic_now += 200;
    quicly_flexicast_source_tick(h.source, quic_now);
    quicly_flexicast_member_state_t state;
    ok(quicly_flexicast_source_get_member_state(h.source, h.servers[0], &state, NULL) == 0);
    ok(state == QUICLY_FLEXICAST_MEMBER_JOINED);
    ok(transmit(h.servers[0], h.clients[0]) > 0);
    ok(!quicly_flexicast_is_key_acked(h.servers[0], &config.flow_id, 0));
    quicly_flexicast_state_frame_t listen = {.flow_id = config.flow_id, .sequence = 1, .action = QUICLY_FLEXICAST_STATE_LISTEN};
    ok(quicly_flexicast_source_on_state(h.source, h.servers[0], &listen, quic_now) == 0);
    ok(quicly_flexicast_source_num_listening(h.source) == 0);
    /* Transport ACK arrives later, without another LISTEN. */
    quic_now += 25;
    ok(transmit(h.clients[0], h.servers[0]) > 0);
    ok(quicly_flexicast_is_key_acked(h.servers[0], &config.flow_id, 0));
    ok(quicly_flexicast_source_get_first_timeout(h.source, quic_now) == quic_now);
    quicly_flexicast_source_tick(h.source, quic_now);
    ok(quicly_flexicast_source_num_listening(h.source) == 1);
    harness_dispose(&h, &saved, enc);
}

static void test_ecn_rapid_leave_rejoin_holdoff(void)
{
    session_harness_t h;
    quicly_context_t saved;
    quicly_cid_encryptor_t *enc;
    harness_init(&h, &saved, &enc);
    harness_add_peer(&h, NULL);
    harness_add_peer(&h, NULL);
    quicly_flexicast_source_config_t config = {.flow_id = ordering_fid,
                                               .cipher_suite = &ptls_openssl_aes128gcmsha256,
                                               .random_bytes = deterministic_random_bytes,
                                               .now = quic_now,
                                               .policy = quicly_flexicast_source_default_policy()};
    config.policy.rekey_holdoff_msec = 250;
    ok(quicly_flexicast_source_create(&h.source, &config) == 0);

    quicly_flexicast_announce_frame_t ann = make_ssm_announce(&ordering_fid, 0, 4444, 0);
    uint64_t pid0 = 0, pid1 = 0;
    ok(quicly_flexicast_source_offer(h.source, h.servers[0], 1, &ann, &pid0) == 0);
    ok(quicly_flexicast_source_offer(h.source, h.servers[1], 2, &ann, &pid1) == 0);
    exchange_all(&h);
    ok(quicly_flexicast_receiver_join(h.receivers[0], &ordering_fid, pid0, 1) == 0);
    exchange_all(&h);
    ok(quicly_flexicast_source_num_listening(h.source) == 1);

    /* peer 1 joins; source sends FC_KEY(0) into datagrams buffer, held on the wire */
    ok(quicly_flexicast_receiver_join(h.receivers[1], &ordering_fid, pid1, 1) == 0);
    ok(transmit(h.clients[1], h.servers[1]) > 0);
    quicly_address_t da, sa;
    struct iovec datagrams[8];
    uint8_t buf[8 * 1500];
    quicly_decoded_packet_t decoded[16];
    size_t n = 8;
    ok(!quicly_send(h.servers[1], &da, &sa, datagrams, &n, buf, sizeof(buf)) && n > 0);

    /* peer 1 leaves and immediately rejoins during the 250 ms rekey holdoff */
    ok(quicly_flexicast_receiver_leave(h.receivers[1], &ordering_fid) == 0);
    ok(transmit(h.clients[1], h.servers[1]) > 0);
    ok(quicly_flexicast_receiver_join(h.receivers[1], &ordering_fid, pid1, 1) == 0);
    ok(transmit(h.clients[1], h.servers[1]) > 0);

    /* delayed FC_KEY(0) reaches peer 1 during holdoff and peer 1 receives an ECT(0) packet */
    size_t count = decode_packets(decoded, datagrams, n);
    for (size_t i = 0; i != count; ++i)
        ok(quicly_receive(h.clients[1], NULL, &fake_address.sa, decoded + i) == 0);
    receive_marked_packet(&h);

    /* holdoff expires -> source rotates to key 1; peer 1 confirms LISTEN and receives a second ECT(0) packet */
    quic_now += 260;
    quicly_flexicast_source_tick(h.source, quic_now);
    exchange_all(&h);
    quicly_flexicast_source_tick(h.source, ++quic_now);
    exchange_all(&h);
    ok(quicly_flexicast_source_num_listening(h.source) == 2);
    h.src_acked_packets = 0;
    receive_marked_packet(&h);
    quicly_flexicast_receiver_tick(h.receivers[1], quic_now);
    exchange_all(&h);
    ok(h.src_acked_packets == 1);
    harness_dispose(&h, &saved, enc);
}

static void test_remove_withdrawn_member_reoffer(void)
{
    session_harness_t h;
    quicly_context_t saved;
    quicly_cid_encryptor_t *enc;
    harness_init(&h, &saved, &enc);
    offer_ordering_flow(&h);
    exchange_all(&h);
    ok(quicly_flexicast_source_num_listening(h.source) == 1);

    /* withdraw flow, flush client's delayed ACK for the withdrawal, and remove the retired member while conn stays alive */
    quicly_flexicast_source_withdraw(h.source, quic_now);
    exchange_all(&h);
    quic_now += 25;
    exchange_all(&h);
    ok(quicly_flexicast_receiver_num_flows(h.receivers[0]) == 0);
    ok(quicly_flexicast_source_remove_member(h.source, h.servers[0], quic_now) == QUICLY_FLEXICAST_OK);

    /* reoffer the same flow on the same live connection; sequence numbers must continue monotonically */
    quicly_flexicast_announce_frame_t ann = make_ssm_announce(&ordering_fid, 0, 4444, 0);
    uint64_t new_pid = 0;
    ok(quicly_flexicast_source_offer(h.source, h.servers[0], 1, &ann, &new_pid) == QUICLY_FLEXICAST_OK && new_pid != 0);
    exchange_all(&h);
    ok(quicly_flexicast_receiver_num_flows(h.receivers[0]) == 1);
    ok(quicly_flexicast_receiver_join(h.receivers[0], &ordering_fid, new_pid, 1) == QUICLY_FLEXICAST_OK);
    exchange_all(&h);
    ok(quicly_flexicast_source_num_listening(h.source) == 1);
    harness_dispose(&h, &saved, enc);
}

void test_flexicast_session(void)
{
    subtest("ecn-rapid-leave-rejoin-holdoff", test_ecn_rapid_leave_rejoin_holdoff);
    subtest("remove-withdrawn-member-reoffer", test_remove_withdrawn_member_reoffer);
    subtest("application-ack-association", test_application_ack_association);
    subtest("listen-before-key-ack", test_listen_before_key_ack);
    subtest("crossed-rejoin", test_crossed_rejoin);
    subtest("crossed-rejoin-not-ready", test_crossed_rejoin_not_ready);
    subtest("backpressured-confirmation", test_backpressured_confirmation);
    subtest("withdraw-new-peer", test_withdraw_new_peer);
    subtest("ecn-switch", test_ecn_switch);
    subtest("reentrant-withdraw", test_reentrant_withdraw);
    subtest("rejoin-before-key", test_rejoin_before_key);
    subtest("leave-before-listen-rejoin-holdoff", test_leave_before_listen_rejoin_holdoff);
    subtest("listen-during-rotation", test_listen_during_rotation);
    subtest("ecn-before-first-listen", test_ecn_before_first_listen);
    subtest("retired-history-capacity", test_retired_history_capacity);
    subtest("withdraw-reoffer-and-free", test_withdraw_reoffer_and_free);
    subtest("end-to-end-handshake-and-data", test_end_to_end_handshake_and_data);
    subtest("receiver-protocol-rules", test_receiver_protocol_rules);
    subtest("evict-rejoin-and-join-while-joined", test_evict_rejoin_and_join_while_joined);
    subtest("source-policies-and-fallback", test_source_policies_and_fallback);
}
