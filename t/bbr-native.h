/* native per-path accounting and controller transition regressions for BBRv3 */

static size_t bbr_drop_transmit(quicly_conn_t *src)
{
    quicly_address_t destaddr, srcaddr;
    struct iovec datagrams[32];
    uint8_t datagramsbuf[PTLS_ELEMENTSOF(datagrams) * quicly_get_context(src)->transport_params.max_udp_payload_size];
    size_t num_datagrams = PTLS_ELEMENTSOF(datagrams);
    ok(quicly_send(src, &destaddr, &srcaddr, datagrams, &num_datagrams, datagramsbuf, sizeof(datagramsbuf)) == 0);
    return num_datagrams;
}

static quicly_error_t bbr_process_test_ack_with_ce(quicly_conn_t *conn, quicly_ranges_t *ranges, uint64_t ce)
{
    uint8_t buf[128];
    uint64_t ecn[3] = {0, 0, ce};
    uint8_t *end = quicly_encode_ack_frame(buf, buf + sizeof(buf), ranges, ecn, 0);
    assert(end != NULL);
    struct st_quicly_handle_payload_state_t state = {
        .src = buf + 1,
        .end = end,
        .epoch = QUICLY_EPOCH_1RTT,
        .frame_type = buf[0],
    };
    return handle_ack_frame(conn, &state);
}

static quicly_error_t bbr_process_test_ack(quicly_conn_t *conn, quicly_ranges_t *ranges)
{
    return bbr_process_test_ack_with_ce(conn, ranges, 0);
}

static void bbr_record_test_packet(quicly_path_space_t *ps, uint64_t pn, double sent_at, uint16_t bytes)
{
    ok(quicly_sentmap_prepare(&ps->recovery->loss.sentmap, pn, sent_at, QUICLY_EPOCH_1RTT) == 0);
    if (bytes != 0) {
        ok(quicly_bbr_record_packet(&ps->recovery->cc, &ps->recovery->loss.sentmap, bytes, pn, sent_at, 0) == 0);
        ps->recovery->loss.sentmap._pending_packet->data.packet.ack_eliciting = 1;
    }
    quicly_sentmap_commit(&ps->recovery->loss.sentmap, bytes, 0);
    ps->recovery->packet_number = pn + 1;
}

static void bbr_ack_test_range(quicly_conn_t *conn, uint64_t first, uint64_t end, int64_t now, uint64_t ce_count)
{
    quicly_ranges_t ranges;
    quicly_ranges_init(&ranges);
    ok(quicly_ranges_add(&ranges, first, end) == 0);
    quic_now = now;
    lock_now(conn, 0);
    ok(bbr_process_test_ack_with_ce(conn, &ranges, ce_count) == 0);
    unlock_now(conn);
    quicly_ranges_clear(&ranges);
}

static void bbr_ack_test_packet(quicly_conn_t *conn, uint64_t pn, int64_t now, uint64_t ce_count)
{
    bbr_ack_test_range(conn, pn, pn + 1, now, ce_count);
}

static void test_bbr_native(void)
{
    quicly_context_t saved = quic_ctx;
    int64_t saved_now = quic_now;
    quic_ctx.transport_params.max_datagram_frame_size = UINT16_MAX;
    quic_ctx.receive_datagram_frame = &receive_datagram_frame;
    quic_ctx.egress[0].cc.init_cc = &quicly_cc_bbr_init;
    quic_ctx.egress[0].cc.initcwnd_packets = 100;
    quic_ctx.egress[0].pacing = 1;
    quicly_conn_t *client, *server;
    setup_multipath_scheduling_peers(&client, &server, &test_round_robin_path_scheduler);
    quicly_path_space_t *primary = client->path_spaces[0], *alternative = client->path_spaces[1];
    ok(primary->recovery->cc.type == &quicly_cc_type_bbr && alternative->recovery->cc.type == &quicly_cc_type_bbr);
    quicly_stats_t snapshot;
    ok(quicly_get_stats(client, &snapshot) == 0);
    ok(snapshot.cc.type == &quicly_cc_type_bbr && snapshot.cc.state.bbr == NULL);
    ok(snapshot.cc.cwnd == primary->recovery->cc.cwnd);
    uint64_t alternate_delivered = alternative->recovery->cc.state.bbr->rst.delivered;
    uint64_t primary_delivered = primary->recovery->cc.state.bbr->rst.delivered;
    uint8_t payload[200000];
    memset(payload, 0x6a, sizeof(payload));
    quicly_stream_t *stream;
    ok(quicly_open_stream(client, &stream, 0) == 0);
    ok(quicly_streambuf_egress_write(stream, payload, sizeof(payload)) == 0);
    quicly_stream_t *received = NULL;
    for (size_t i = 0; i < 5000; ++i) {
        ++quic_now;
        transmit_multipath(client, server);
        ++quic_now; /* bandwidth samples require a nonzero send-to-ACK interval */
        transmit_multipath(server, client);
        received = quicly_get_stream(server, stream->stream_id);
        if (received != NULL && quicly_streambuf_ingress_get(received).len == sizeof(payload) &&
            primary->recovery->loss.sentmap.bytes_in_flight == 0)
            break;
    }
    ok(received != NULL && quicly_streambuf_ingress_get(received).len == sizeof(payload));
    if (received != NULL && quicly_streambuf_ingress_get(received).len == sizeof(payload))
        ok(memcmp(quicly_streambuf_ingress_get(received).base, payload, sizeof(payload)) == 0);
    ok(primary->recovery->cc.state.bbr->rst.delivered > primary_delivered + sizeof(payload));
    ok(alternative->recovery->cc.state.bbr->rst.delivered < alternate_delivered + 4096);
    ok(primary->recovery->cc.state.bbr->max_bw != 0);
    ok(primary->recovery->cc.state.bbr->rst.delivered == primary->recovery->num_packets.bytes_acked);
    ok(primary->recovery->cc.state.bbr->pacing_interval_m != 0);

    /* classic ECN reduces the model once per recovery flight and exits Startup / ProbeBW_UP */
    primary->recovery->cc.cwnd = primary->recovery->cc.state.bbr->cwnd = 20000;
    primary->recovery->cc.state.bbr->state = QUICLY_BBR_STATE_STARTUP;
    primary->recovery->cc.state.bbr->full_bw_reached = 0;
    uint64_t next = primary->recovery->packet_number + 1;
    primary->recovery->cc.type->cc_on_lost(&primary->recovery->cc, &primary->recovery->loss, 0, next - 1, next, quic_now,
                                           primary->recovery->max_udp_payload_size);
    ok(primary->recovery->cc.cwnd == 14000 && primary->recovery->cc.state.bbr->prior_cwnd == 14000);
    ok(primary->recovery->cc.state.bbr->state == QUICLY_BBR_STATE_DRAIN && primary->recovery->cc.state.bbr->full_bw_reached);
    primary->recovery->cc.type->cc_on_lost(&primary->recovery->cc, &primary->recovery->loss, 0, next - 1, next, quic_now,
                                           primary->recovery->max_udp_payload_size);
    ok(primary->recovery->cc.cwnd == 14000 && primary->recovery->cc.num_ecn_loss_episodes == 1);
    primary->recovery->cc.state.bbr->state = QUICLY_BBR_STATE_PROBE_BW_UP;
    primary->recovery->cc.type->cc_on_lost(&primary->recovery->cc, &primary->recovery->loss, 0, next, next + 1, quic_now,
                                           primary->recovery->max_udp_payload_size);
    ok(primary->recovery->cc.state.bbr->state == QUICLY_BBR_STATE_PROBE_BW_DOWN);
    ok(primary->recovery->cc.state.bbr->prev_probe_too_high);

    /* ignore pre-switch BBR sentmap metadata when switching through another CC and back */
    uint64_t pre_switch_pn = alternative->recovery->cc.state.bbr->start_pn;
    ok(quicly_request_path_probe(client, 1) == 0);
    transmit_multipath_with_loss(client, server, 20000);
    quicly_sentmap_iter_t old;
    quicly_sent_t *old_meta = NULL;
    quicly_sentmap_init_iter(&alternative->recovery->loss.sentmap, &old);
    while (quicly_sentmap_get(&old)->packet_number != UINT64_MAX) {
        old_meta = quicly_bbr_find_meta(&old);
        if (old_meta != NULL && quicly_sentmap_get(&old)->ack_eliciting)
            break;
        quicly_sentmap_skip(&old);
    }
    ok(old_meta != NULL);
    ok(quicly_set_cc(client, &quicly_cc_type_cubic) == 1);
    uint32_t initial_cwnd = alternative->recovery->cc.cwnd_initial;
    ok(quicly_set_cc(client, &quicly_cc_type_bbr) == 1);
    ok(alternative->recovery->cc.cwnd_initial == initial_cwnd && alternative->recovery->cc.state.bbr->initial_cwnd == initial_cwnd);
    ok(alternative->recovery->cc.state.bbr->start_pn > pre_switch_pn);
    if (old_meta != NULL) {
        lock_now(client, 0);
        quicly_bbr_begin_ack(&alternative->recovery->cc, client->stash.now_double);
        ok(quicly_sentmap_update(&alternative->recovery->loss.sentmap, &old, QUICLY_SENTMAP_EVENT_ACKED) == 0);
        ok(alternative->recovery->cc.state.bbr->rst.delivered == 0);
        unlock_now(client);
    }
    ok(quicly_set_cc(client, &quicly_cc_type_pico) == 1);
    ok(quicly_set_cc(client, &quicly_cc_type_bbr) == 1);
    ok(quicly_set_cc(client, &quicly_cc_type_cubic_legacy) == 1);
    ok(quicly_set_cc(client, &quicly_cc_type_bbr) == 1);
    uint64_t unchanged = alternative->recovery->cc.state.bbr->start_pn;
    ok(quicly_set_cc(client, &quicly_cc_type_bbr) == 1);
    ok(alternative->recovery->cc.state.bbr->start_pn == unchanged);

    struct st_quicly_cc_type_t rejected = quicly_cc_type_cubic;
    rejected.name = "rejected";
    quicly_cc_bbr_t *saved_alt_bbr = alternative->recovery->cc.state.bbr;
    alternative->recovery->cc.type = &rejected;
    uint64_t primary_start_pn = primary->recovery->cc.state.bbr->start_pn;
    ok(quicly_set_cc(client, &quicly_cc_type_cubic) == 0);
    ok(primary->recovery->cc.type == &quicly_cc_type_bbr && primary->recovery->cc.state.bbr->start_pn == primary_start_pn);
    alternative->recovery->cc.type = &quicly_cc_type_bbr;
    alternative->recovery->cc.state.bbr = saved_alt_bbr;
    quic_ctx.egress[0].ecn = QUICLY_ECN_MODE_L4S;
    ok(quicly_set_cc(client, &quicly_cc_type_bbr) == 0);
    quic_ctx.egress[0].ecn = saved.egress[0].ecn;
    ok(quicly_set_cc(client, &quicly_cc_type_cubic) == 1);

    struct st_quicly_cc_type_t custom = quicly_cc_type_cubic;
    custom.name = "custom";
    alternative->recovery->cc.type = &custom;
    uint32_t old_cwnd = primary->recovery->cc.cwnd;
    ok(quicly_set_cc(client, &quicly_cc_type_bbr) == 0);
    ok(primary->recovery->cc.type == &quicly_cc_type_cubic && primary->recovery->cc.cwnd == old_cwnd);
    ok(alternative->recovery->cc.type == &custom);
    alternative->recovery->cc.type = &quicly_cc_type_cubic;
    quicly_pacer_t *pacer = primary->recovery->pacer;
    primary->recovery->pacer = NULL;
    ok(quicly_set_cc(client, &quicly_cc_type_bbr) == 0);
    /* a custom wrapper whose cc_switch installs BBR must also be validated and configured */
    struct st_quicly_cc_type_t bbr_wrapper = quicly_cc_type_cubic;
    bbr_wrapper.name = "bbr-wrapper";
    bbr_wrapper.cc_switch = quicly_cc_type_bbr.cc_switch;
    ok(quicly_set_cc(client, &bbr_wrapper) == 0);
    ok(primary->recovery->cc.type == &quicly_cc_type_cubic && alternative->recovery->cc.type == &quicly_cc_type_cubic);
    primary->recovery->pacer = pacer;
    quic_ctx.egress[0].ecn = QUICLY_ECN_MODE_L4S;
    ok(quicly_set_cc(client, &bbr_wrapper) == 0);
    ok(primary->recovery->cc.type == &quicly_cc_type_cubic && alternative->recovery->cc.type == &quicly_cc_type_cubic);
    quic_ctx.egress[0].ecn = saved.egress[0].ecn;
    ok(quicly_set_cc(client, &bbr_wrapper) == 1);
    ok(primary->recovery->cc.type == &quicly_cc_type_bbr && alternative->recovery->cc.type == &quicly_cc_type_bbr);
    ok(primary->recovery->cc.state.bbr->start_pn == primary->recovery->packet_number);

    /* after a CE episode, only a batch beyond the rounded send quantum restores the normal burst allowance */
    quicly_cc_bbr_t *model = primary->recovery->cc.state.bbr;
    model->full_bw_reached = 1;
    model->send_quantum = 2 * model->mtu;
    model->extra_acked = model->send_quantum + model->mtu;
    ok(!get_pacing(primary).limit_burst);
    model->ecn_recovery_end = 1;
    ok(get_pacing(primary).limit_burst);
    ++model->extra_acked;
    ok(!get_pacing(primary).limit_burst);

    ok(quicly_set_cc(client, &quicly_cc_type_cubic) == 1);

    /* application-limited sends mark BBR as app-limited for subsequent snapshots */
    ok(quicly_set_cc(client, &quicly_cc_type_bbr) == 1);
    primary->recovery->cc.state.bbr->rst.app_limited = 0;
    uint8_t small_dg[64] = {0x42};
    ptls_iovec_t dg_vec = ptls_iovec_init(small_dg, sizeof(small_dg));
    quicly_send_datagram_frames(client, &dg_vec, 1);
    ++quic_now;
    transmit_multipath_with_loss(client, server, 20000);
    ok(primary->recovery->cc.state.bbr->rst.app_limited != 0);

    /* RTT follows the largest newly ACKed packet even when that packet has no BBR delivery snapshot */
    ++quic_now;
    lock_now(client, 0);
    double data_sent_at = client->stash.now_double;
    uint64_t data_pn = primary->recovery->packet_number;
    bbr_record_test_packet(primary, data_pn, data_sent_at, 1200);
    primary->recovery->last_retransmittable_sent_at = data_sent_at;
    unlock_now(client);

    quic_now += 10;
    lock_now(client, 0);
    uint64_t ack_only_pn = primary->recovery->packet_number;
    bbr_record_test_packet(primary, ack_only_pn, client->stash.now_double, 0);
    unlock_now(client);

    quic_now += 10;
    lock_now(client, 0);
    primary->recovery->loss.rtt.latest = primary->recovery->loss.rtt.minimum = primary->recovery->loss.rtt.smoothed = 10;
    quicly_cc_bbr_t *b = primary->recovery->cc.state.bbr;
    b->min_rtt = b->probe_rtt_min_delay = UINT64_MAX;
    uint64_t delivered_before = b->rst.delivered;
    quicly_ack_frame_t ack = {.largest_acknowledged = ack_only_pn, .smallest_acknowledged = data_pn, .ack_block_lengths = {2}};
    struct st_quicly_handle_payload_state_t ack_state = {.epoch = QUICLY_EPOCH_1RTT, .frame_type = QUICLY_FRAME_TYPE_ACK};
    ok(process_ack_frame_core(client, &ack_state, primary->path_id, &ack) == 0);
    ok(b->rst.delivered == delivered_before + 1200);
    ok(b->ack_largest_sent_at == quicly_bbr_time(data_sent_at));
    ok(b->ack_rtt == 10 * QUICLY_BBR_MILLISECONDS);
    ok(b->latest_rtt == 10 * QUICLY_BBR_MILLISECONDS && b->min_rtt == 10 * QUICLY_BBR_MILLISECONDS);
    unlock_now(client);

    quicly_free(client);
    quicly_free(server);
    quicly_free_default_cid_encryptor(quic_ctx.cid_encryptor);
    quic_ctx = saved;
    quic_now = saved_now;
}

static void test_bbr_switch_clock(void)
{
    quicly_context_t saved = quic_ctx;
    int64_t saved_now = quic_now;
    quic_now = 10000;
    quic_ctx.egress[0].cc.init_cc = &quicly_cc_cubic_init;
    quic_ctx.egress[0].pacing = 1;
    quicly_conn_t *client, *server;
    setup_multipath_scheduling_peers(&client, &server, &test_round_robin_path_scheduler);
    quicly_path_space_t *primary = client->path_spaces[0];

    /* an application call has no cached clock; starting at zero would expire ProbeRTT on the first ACK */
    ok(client->stash.lock_count == 0 && isnan(client->stash.now_double));
    ok(quicly_set_cc(client, &quicly_cc_type_bbr) == 1);
    uint64_t switched_at = quicly_bbr_time(quic_now + quic_now_submillisec);
    for (size_t i = 0; i < PTLS_ELEMENTSOF(client->path_spaces); ++i)
        if (client->path_spaces[i] != NULL && client->path_spaces[i]->recovery != NULL)
            ok(client->path_spaces[i]->recovery->cc.state.bbr->probe_rtt_min_stamp == switched_at);
    ok(client->stash.lock_count == 0 && isnan(client->stash.now_double));

    quicly_stream_t *stream;
    ok(quicly_open_stream(client, &stream, 0) == 0);
    uint8_t payload[1000] = {0};
    ok(quicly_streambuf_egress_write(stream, payload, sizeof(payload)) == 0);
    for (size_t i = 0; i < 100 && primary->recovery->cc.state.bbr->rst.delivered == 0; ++i) {
        ++quic_now;
        transmit_multipath(client, server);
        transmit_multipath(server, client);
    }
    ok(primary->recovery->cc.state.bbr->rst.delivered != 0);
    ok(primary->recovery->cc.state.bbr->state == QUICLY_BBR_STATE_STARTUP);
    ok(!primary->recovery->cc.state.bbr->probe_rtt_expired);

    /* a switch from a protocol callback retains its caller's clock lock */
    ok(quicly_set_cc(client, &quicly_cc_type_cubic) == 1);
    lock_now(client, 0);
    double callback_time = client->stash.now_double;
    quic_now += 100;
    ok(quicly_set_cc(client, &quicly_cc_type_bbr) == 1);
    ok(client->stash.lock_count == 1 && client->stash.now_double == callback_time);
    ok(primary->recovery->cc.state.bbr->probe_rtt_min_stamp == quicly_bbr_time(callback_time));
    unlock_now(client);
    ok(client->stash.lock_count == 0 && isnan(client->stash.now_double));

    /* a later path rejecting the switch leaves both the model and the caller's clock intact */
    ok(quicly_set_cc(client, &quicly_cc_type_cubic) == 1);
    quicly_path_space_t *alternative = client->path_spaces[1];
    quicly_cc_type_t custom = quicly_cc_type_cubic;
    alternative->recovery->cc.type = &custom;
    uint32_t cwnd = primary->recovery->cc.cwnd;
    lock_now(client, 0);
    callback_time = client->stash.now_double;
    ok(quicly_set_cc(client, &quicly_cc_type_bbr) == 0);
    ok(primary->recovery->cc.type == &quicly_cc_type_cubic && primary->recovery->cc.cwnd == cwnd);
    ok(alternative->recovery->cc.type == &custom);
    ok(client->stash.lock_count == 1 && client->stash.now_double == callback_time);
    unlock_now(client);
    alternative->recovery->cc.type = &quicly_cc_type_cubic;

    quicly_free(client);
    quicly_free(server);
    quicly_free_default_cid_encryptor(quic_ctx.cid_encryptor);
    quic_ctx = saved;
    quic_now = saved_now;
}

#if QUICLY_USE_TRACER
struct st_bbr_ack_switch_observer_t {
    quicly_conn_t *conn;
    quicly_cc_type_t *target;
    const char *trigger;
    int acks, switches;
};

static void bbr_switch_on_ack_trace(void *ctx, const char *fmt, ...)
{
    struct st_bbr_ack_switch_observer_t *o = ctx;
    if (strstr(fmt, "cc-ack-received") != NULL)
        ++o->acks;
    if (o->switches == 0 && strstr(fmt, o->trigger) != NULL) {
        ++o->switches;
        ok(quicly_set_cc(o->conn, o->target));
    }
}
#endif

static void test_bbr_ack_switch(void)
{
#if QUICLY_USE_TRACER
    quicly_context_t saved = quic_ctx;
    int64_t saved_now = quic_now;
    enum { BBR_DUPLICATE_ACK, BBR_FRESH_ACK, CUBIC_FRESH_ACK, BBR_LOSS, NUM_PATHS };
    for (int path = 0; path != NUM_PATHS; ++path) {
        quic_ctx.egress[0].cc.init_cc = &quicly_cc_bbr_init;
        quic_ctx.egress[0].pacing = 1;
        quicly_conn_t *client, *server;
        test_setup_connected_peers(&client, &server);
        quicly_path_space_t *ps = client->path_spaces[0];
        uint64_t pn = ps->recovery->packet_number;
        int64_t start = quic_now;
        int num_packets = path == BBR_LOSS ? 4 : 1;
        for (int i = 0; i != num_packets; ++i)
            bbr_record_test_packet(ps, pn + i, start + 1, 1200);
        if (path == BBR_DUPLICATE_ACK)
            bbr_ack_test_packet(client, pn, start + 10, 0);
        if (path == CUBIC_FRESH_ACK)
            ok(quicly_set_cc(client, &quicly_cc_type_cubic));
        struct st_bbr_ack_switch_observer_t observer = {
            .conn = client,
            .target = path == CUBIC_FRESH_ACK ? &quicly_cc_type_bbr : &quicly_cc_type_cubic,
            .trigger = path == BBR_LOSS ? "packet-lost" : "cc-ack-received",
        };
        *quicly_get_tracer(client) = (quicly_tracer_t){.cb = bbr_switch_on_ack_trace, .ctx = &observer};
        if (path == BBR_LOSS)
            bbr_ack_test_range(client, pn + 1, pn + num_packets, start + 20, 0);
        else
            bbr_ack_test_packet(client, pn, start + 20, 0);
        *quicly_get_tracer(client) = (quicly_tracer_t){0};
        ok(observer.switches == 1);
        ok(observer.acks == 1);
        ok(ps->recovery->cc.type == observer.target);
        /* a controller installed by the ACK tracer must not consume the ACK a second time */
        if (path == CUBIC_FRESH_ACK)
            ok(ps->recovery->cc.state.bbr->rst.delivered == 0);
        quicly_free(client);
        quicly_free(server);
    }
    quic_ctx = saved;
    quic_now = saved_now;
#else
    ok(1);
#endif
}

static void test_bbr_ecn_episode_undo(void)
{
    quicly_context_t saved = quic_ctx;
    int64_t saved_now = quic_now;
    quic_ctx.egress[0].cc.init_cc = &quicly_cc_bbr_init;
    quic_ctx.egress[0].pacing = 1;
    quicly_conn_t *client, *server;
    test_setup_connected_peers(&client, &server);
    quicly_path_space_t *ps = client->path_spaces[0];
    ps->recovery->ecn.state = QUICLY_ECN_ON;
    quicly_cc_t *cc = &ps->recovery->cc;
    uint64_t pn = ps->recovery->packet_number;
    int64_t start = quic_now;
    uint32_t episodes = cc->num_loss_episodes, ecn_only = cc->num_ecn_loss_episodes, undone = cc->num_loss_episodes_undone;

    /* a spurious loss inside a CE-only episode temporarily changes its classification */
    bbr_record_test_packet(ps, pn, start + 10, 1200);
    bbr_record_test_packet(ps, pn + 1, start + 11, 1200);
    bbr_ack_test_packet(client, pn, start + 100, 1);
    ok(cc->num_loss_episodes == episodes + 1 && cc->num_ecn_loss_episodes == ecn_only + 1 && cc->recovery_end == pn + 2);
    bbr_record_test_packet(ps, pn + 2, start + 103, 1200);
    bbr_ack_test_packet(client, pn + 2, start + 342, 1);
    ok(cc->num_loss_episodes == episodes + 1 && cc->num_ecn_loss_episodes == ecn_only && !cc->episode_by_ecn);
    bbr_ack_test_packet(client, pn + 1, start + 343, 1);
    ok(cc->num_loss_episodes == episodes + 1 && cc->num_ecn_loss_episodes == ecn_only + 1 && cc->episode_by_ecn);
    ok(cc->recovery_end == pn + 2 && cc->num_loss_episodes_undone == undone);

    /* an ACK for an ACK-only packet detects loss without ending BBR's preceding CE recovery */
    bbr_record_test_packet(ps, pn + 3, start + 350, 1200);
    bbr_ack_test_packet(client, pn + 3, start + 450, 2);
    ok(cc->num_loss_episodes == episodes + 2 && cc->recovery_end == pn + 4);
    bbr_record_test_packet(ps, pn + 4, start + 460, 1200);
    bbr_record_test_packet(ps, pn + 5, start + 465, 0);
    bbr_record_test_packet(ps, pn + 6, start + 470, 1200);
    bbr_ack_test_packet(client, pn + 5, start + 750, 2);
    ok(cc->num_loss_episodes == episodes + 3 && cc->recovery_end == pn + 7 && cc->state.bbr->in_loss_recovery);
    bbr_ack_test_packet(client, pn + 4, start + 751, 2);
    ok(cc->num_loss_episodes == episodes + 2 && cc->num_loss_episodes_undone == undone + 1);
    ok(cc->recovery_end == pn + 4 && cc->episode_by_ecn);

    /* the still-outstanding packet starts a fresh loss episode when its loss is confirmed */
    bbr_record_test_packet(ps, pn + 7, start + 760, 1200);
    bbr_ack_test_packet(client, pn + 7, start + 870, 2);
    ok(cc->num_loss_episodes == episodes + 3 && cc->num_ecn_loss_episodes == ecn_only + 2 && !cc->episode_by_ecn);

    /* the same ACK declares loss and reports CE; a late ACK leaves the CE cap and reclassifies the episode */
    bbr_record_test_packet(ps, pn + 8, start + 880, 1200);
    bbr_record_test_packet(ps, pn + 9, start + 1080, 1200);
    bbr_ack_test_packet(client, pn + 9, start + 1180, 3);
    ok(cc->num_loss_episodes == episodes + 4 && cc->num_ecn_loss_episodes == ecn_only + 2);
    uint64_t cap = cc->state.bbr->ecn_cwnd;
    bbr_ack_test_packet(client, pn + 8, start + 1181, 3);
    ok(cc->num_loss_episodes == episodes + 4 && cc->num_ecn_loss_episodes == ecn_only + 3 && cc->episode_by_ecn);
    ok(cap != UINT64_MAX && cc->state.bbr->ecn_cwnd == cap);
    quicly_free(client);
    quicly_free(server);
    quic_ctx = saved;
    quic_now = saved_now;
}

static void test_bbr_reordered_rounds(void)
{
    quicly_context_t saved = quic_ctx;
    int64_t start = quic_now;
    quic_ctx.egress[0].cc.init_cc = &quicly_cc_bbr_init;
    quic_ctx.egress[0].cc.initcwnd_packets = 100;
    quic_ctx.egress[0].pacing = 1;
    quicly_conn_t *client, *server;
    test_setup_connected_peers(&client, &server);
    quicly_path_space_t *ps = client->path_spaces[0];
    quicly_cc_t *cc = &ps->recovery->cc;
    quicly_cc_bbr_t *b = cc->state.bbr;
    uint64_t pn = ps->recovery->packet_number, late = client->super.stats.num_packets.late_acked;
    uint32_t episodes = cc->num_loss_episodes;
    int64_t now = quic_now;
    quicly_ranges_t ranges;

    /* reorder one packet, then six more across the loss-round boundary */
    for (int i = 0; i < 4; ++i)
        bbr_record_test_packet(ps, pn + i, now + 10, 1000);
    /* a PTO marks the first packet's frames for retransmission; actual loss still needs its snapshot for late ACK undo */
    uint64_t lost = b->rst.lost;
    size_t to_mark = 1000;
    quic_now = now + 50;
    lock_now(client, 0);
    ok(mark_frames_on_pto(client, ps, QUICLY_EPOCH_1RTT, &to_mark) == 0 && to_mark == 0);
    unlock_now(client);
    ok(b->rst.lost == lost);
    bbr_ack_test_range(client, pn + 1, pn + 4, now + 110, 0);
    ok(b->rst.lost == lost + 1000);
    for (int i = 4; i < 18; ++i)
        bbr_record_test_packet(ps, pn + i, now + 111, 1000);
    quicly_ranges_init(&ranges);
    for (int i = 5; i < 15; i += 2)
        ok(quicly_ranges_add(&ranges, pn + i, pn + i + 1) == 0);
    ok(quicly_ranges_add(&ranges, pn + 15, pn + 18) == 0);
    quic_now = now + 211;
    lock_now(client, 0);
    ok(bbr_process_test_ack(client, &ranges) == 0);
    unlock_now(client);
    quicly_ranges_clear(&ranges);
    ok(b->state == QUICLY_BBR_STATE_STARTUP && b->loss_events_in_round == 6);

    /* all originals arrive before the next round ends */
    bbr_ack_test_range(client, pn, pn + 18, now + 212, 0);
    ok(client->super.stats.num_packets.late_acked == late + 7);
    ok(b->loss_events_in_round == 0 && b->bytes_lost_in_round == 0);
    bbr_record_test_packet(ps, pn + 18, now + 213, 1000);
    bbr_ack_test_packet(client, pn + 18, now + 313, 0);
    ok(b->state == QUICLY_BBR_STATE_STARTUP && !b->full_bw_reached);
    ok(cc->num_loss_episodes == episodes);
    quicly_free(client);
    quicly_free(server);

    /* ACK-only feedback in the middle flight lets two recovery episodes share one queued loss round */
    for (unsigned marks = 0; marks < 8; ++marks) {
        test_setup_connected_peers(&client, &server);
        ps = client->path_spaces[0];
        cc = &ps->recovery->cc;
        pn = ps->recovery->packet_number;
        now = quic_now;
        unsigned ce = 0;
        uint64_t recovery_end = cc->recovery_end;
        for (int i = 0; i < 3; ++i) {
            uint64_t first = pn + 4 * i;
            for (int j = 0; j < 4; ++j)
                bbr_record_test_packet(ps, first + j, now + 10, i == 1 && j != 0 ? 0 : 1200);
            if (marks & (1u << i)) {
                ps->recovery->ecn.state = QUICLY_ECN_ON;
                ++ce;
                recovery_end = first + 4;
            }
            bbr_ack_test_range(client, first + 1, first + 4, now + 110, ce);
            now += 101;
        }
        ok(cc->num_loss_episodes == 3);
        bbr_ack_test_range(client, pn, pn + 12, now + 10, ce);
        ok(cc->num_loss_episodes == ce && cc->num_ecn_loss_episodes == ce && cc->num_loss_episodes_undone == 3 - ce);
        ok(cc->episode_by_ecn == (ce != 0) && cc->recovery_end == recovery_end);
        quicly_free(client);
        quicly_free(server);
    }
    quic_ctx = saved;
    quic_now = start;
}

static void run_bbr_queued_probe_loss(int ack_only)
{
    quicly_context_t saved = quic_ctx;
    int64_t start = quic_now;
    quic_ctx.egress[0].cc.init_cc = &quicly_cc_bbr_init;
    quic_ctx.egress[0].cc.initcwnd_packets = 100;
    quic_ctx.egress[0].pacing = 1;
    quicly_conn_t *client, *server;
    test_setup_connected_peers(&client, &server);
    quicly_path_space_t *ps = client->path_spaces[0];
    quicly_cc_t *cc = &ps->recovery->cc;
    quicly_cc_bbr_t *b = cc->state.bbr;
    quicly_stream_t *stream;
    ok(quicly_open_stream(client, &stream, 0) == 0);
    ok(quicly_streambuf_egress_write(stream, "pending", 7) == 0);
    uint64_t pn = ps->recovery->packet_number;
    int64_t now = quic_now;
    for (int i = 0; i < 10 && b->state != QUICLY_BBR_STATE_PROBE_BW_REFILL; ++i) {
        for (int j = 0; j < 20; ++j)
            bbr_record_test_packet(ps, pn++, now + 10, 1200);
        bbr_ack_test_range(client, pn - 20, pn, now + 110, 0);
        now += 102;
    }
    ok(b->state == QUICLY_BBR_STATE_PROBE_BW_REFILL);

    /* open a loss round in REFILL; a late ACK can precede or follow promotion of the queued probe losses */
    for (int i = 0; i < 5; ++i)
        bbr_record_test_packet(ps, pn + i, now + 10, 1200);
    bbr_ack_test_packet(client, pn + 3, now + 110, 0);
    ok(b->state == QUICLY_BBR_STATE_PROBE_BW_UP && cc->num_loss_episodes == 1);
    uint64_t cap = b->inflight_longterm;
    for (int i = 5; i < 10 - ack_only; ++i)
        bbr_record_test_packet(ps, pn + i, now + 112, ack_only && i > 5 ? 0 : 1200);
    bbr_ack_test_packet(client, pn + 9 - ack_only, now + 212, 0);
    ok(cc->num_loss_episodes == 2 && b->inflight_longterm < cap);
    bbr_ack_test_packet(client, pn + 5, now + 213, 0);
    if (!ack_only) {
        /* two losses in UP stay together even when the first ends the probe */
        ok(cc->num_loss_episodes == 2 && b->inflight_longterm < cap);
        bbr_ack_test_packet(client, pn + 6, now + 214, 0);
    }
    ok(cc->num_loss_episodes == 1 && b->inflight_longterm == cap && b->state == QUICLY_BBR_STATE_PROBE_BW_REFILL);
    quicly_free(client);
    quicly_free(server);
    quic_ctx = saved;
    quic_now = start;
}

static void test_bbr_queued_probe_loss(void)
{
    run_bbr_queued_probe_loss(0);
    run_bbr_queued_probe_loss(1);
}

struct st_bbr_switch_and_send_t {
    quicly_stream_scheduler_t super, *original;
    quicly_cc_type_t *target;
};

static quicly_error_t bbr_switch_and_send(quicly_stream_scheduler_t *self, quicly_conn_t *conn, quicly_send_context_t *s)
{
    struct st_bbr_switch_and_send_t *sched = (void *)self;
    ok(quicly_set_cc(conn, sched->target));
    return sched->original->do_send(sched->original, conn, s);
}

static void run_bbr_switch_send_window(int pending_ack)
{
    quicly_context_t saved = quic_ctx;
    int64_t start = quic_now;
    for (int to_bbr = 0; to_bbr != 2; ++to_bbr) {
        quic_ctx.egress[0].cc.init_cc = to_bbr ? &quicly_cc_cubic_init : &quicly_cc_bbr_init;
        quic_ctx.egress[0].cc.initcwnd_packets = 10;
        quic_ctx.egress[0].pacing = 1;
        quicly_conn_t *client, *server;
        test_setup_connected_peers(&client, &server);
        quicly_path_space_t *ps = client->path_spaces[0];
        quicly_stream_t *stream;
        uint8_t payload[120000] = {0};
        ok(quicly_open_stream(client, &stream, 0) == 0);
        ok(quicly_streambuf_egress_write(stream, payload, sizeof(payload)) == 0);
        for (int i = 0; i < 2; ++i) {
            ++quic_now;
            transmit(client, server);
            ++quic_now;
            transmit(server, client);
        }
        ok(ps->recovery->loss.sentmap.bytes_in_flight == 0 && ps->recovery->cc.cwnd > ps->recovery->cc.cwnd_initial);
        if (pending_ack) {
            /* fill the new controller's window, then arrange for an ACK to be open when the scheduler switches */
            ++quic_now;
            ok(bbr_drop_transmit(client) != 0);
            ++quic_now;
            ok(quicly_open_stream(server, &stream, 0) == 0);
            ok(quicly_streambuf_egress_write(stream, payload, 3600) == 0);
            ok(transmit(server, client) != 0);
        }
        uint64_t inflight = ps->recovery->loss.sentmap.bytes_in_flight, acks = client->super.stats.num_frames_sent.ack;
        struct st_bbr_switch_and_send_t sched = {.super = *quic_ctx.stream_scheduler,
                                                 .original = quic_ctx.stream_scheduler,
                                                 .target = to_bbr ? &quicly_cc_type_bbr : &quicly_cc_type_cubic};
        sched.super.do_send = bbr_switch_and_send;
        quic_ctx.stream_scheduler = &sched.super;
        ++quic_now;
        ok(bbr_drop_transmit(client) != 0);
        quic_ctx.stream_scheduler = sched.original;
        ok(ps->recovery->cc.type == sched.target);
        if (pending_ack) {
            ok(inflight >= ps->recovery->cc.cwnd && ps->recovery->loss.sentmap.bytes_in_flight == inflight);
            ok(client->super.stats.num_frames_sent.ack == acks + 1);
        } else {
            ok(ps->recovery->loss.sentmap.bytes_in_flight < ps->recovery->cc.cwnd + ps->recovery->max_udp_payload_size);
        }
        quicly_free(client);
        quicly_free(server);
    }
    quic_ctx = saved;
    quic_now = start;
}

static void test_bbr_switch_send_window(void)
{
    run_bbr_switch_send_window(0);
    run_bbr_switch_send_window(1);
}

static void run_bbr_first_loss(int reordered)
{
    quicly_context_t saved = quic_ctx;
    int64_t start = quic_now;
    quic_ctx.egress[0].cc.init_cc = &quicly_cc_cubic_init;
    quic_ctx.egress[0].cc.initcwnd_packets = 100;
    quic_ctx.egress[0].pacing = 1;
    quicly_conn_t *client, *server;
    test_setup_connected_peers(&client, &server);
    ok(quicly_set_cc(client, &quicly_cc_type_bbr));
    quicly_path_space_t *ps = client->path_spaces[0];
    quicly_cc_bbr_t *b = ps->recovery->cc.state.bbr;
    quicly_stream_t *stream;
    ok(quicly_open_stream(client, &stream, 0) == 0);
    ok(quicly_streambuf_egress_write(stream, "waiting", 7) == 0);
    uint64_t pn = ps->recovery->packet_number;
    int64_t now = quic_now;

    /* five 200 kB/s rounds, then five 100 kB/s rounds; compare actual loss with CE and reordered packets */
    for (int i = 0; i < 10; ++i) {
        int64_t sent = now + 10 + i * 101;
        uint64_t first = pn;
        for (int j = 0; j < (i < 5 ? 20 : 10); ++j)
            bbr_record_test_packet(ps, pn++, sent, 1000);
        if (i == 8 && reordered) {
            ps->recovery->ecn.state = QUICLY_ECN_ON;
            /* the second hole is reported after CE, in the same recovery episode */
            if (reordered == 2)
                bbr_ack_test_range(client, first + 1, first + 4, sent + 100, 1);
            bbr_ack_test_range(client, first + (reordered == 2 ? 5 : 1), pn, sent + 101, 1);
            bbr_ack_test_range(client, first, pn, sent + 102, 1);
            now += 2;
            ok(ps->recovery->cc.episode_by_ecn && ps->recovery->cc.num_ecn_loss_episodes == 1);
            ok(b->ecn_bw == 140000 && !b->is_loss_in_round && b->bytes_lost_in_round == 0);
        } else {
            bbr_ack_test_range(client, first + (i == 8), pn, sent + 100, reordered && i > 8);
        }
    }
    ok(b->state == QUICLY_BBR_STATE_PROBE_BW_CRUISE);
    ok(b->max_bw == 200000 && b->delivery_rate_sec == 100000);
    if (reordered) {
        ok(b->ecn_bw == UINT64_MAX && b->bw == b->max_bw);
    } else {
        ok(b->bw_shortterm == 140000 && b->bw == 140000);
    }
    quicly_free(client);
    quicly_free(server);
    quic_ctx = saved;
    quic_now = start;
}

static void test_bbr_first_loss(void)
{
    for (int reordered = 0; reordered <= 2; ++reordered)
        run_bbr_first_loss(reordered);
}

struct st_bbr_idle_switch_scheduler_t {
    quicly_stream_scheduler_t super;
    int called, switch_back;
};

static quicly_error_t bbr_switch_during_idle_send(quicly_stream_scheduler_t *self, quicly_conn_t *conn, quicly_send_context_t *s)
{
    (void)s;
    struct st_bbr_idle_switch_scheduler_t *sched = (void *)self;
    if (!sched->called++) {
        ok(quicly_set_cc(conn, &quicly_cc_type_cubic));
        if (sched->switch_back)
            ok(quicly_set_cc(conn, &quicly_cc_type_bbr));
    }
    return 0;
}

static void test_bbr_idle_switch(void)
{
    for (int switch_back = 0; switch_back != 2; ++switch_back) {
        quicly_conn_t *client, *server;
        setup_multipath_scheduling_peers(&client, &server, &test_round_robin_path_scheduler);
        quicly_path_space_t *ps = client->path_spaces[0];
        ok(ps->recovery->cc.type == &quicly_cc_type_bbr && ps->recovery->loss.sentmap.bytes_in_flight == 0);
        quicly_bbr_set_app_limited(&ps->recovery->cc, 0);
        quicly_stream_t *stream;
        ok(quicly_open_stream(client, &stream, 0) == 0);
        ok(quicly_streambuf_egress_write(stream, "pending", 7) == 0);
        quicly_stream_scheduler_t *original = quic_ctx.stream_scheduler;
        struct st_bbr_idle_switch_scheduler_t sched = {.super = *original, .switch_back = switch_back};
        sched.super.do_send = bbr_switch_during_idle_send;
        quic_ctx.stream_scheduler = &sched.super;
        quicly_address_t dest, src;
        struct iovec dgrams[10];
        uint8_t dgram_buf[15000];
        size_t num_dgrams = PTLS_ELEMENTSOF(dgrams);
        ok(quicly_send(client, &dest, &src, dgrams, &num_dgrams, dgram_buf, sizeof(dgram_buf)) == 0);
        ok(sched.called != 0 && num_dgrams == 0);
        for (size_t i = 0; i != PTLS_ELEMENTSOF(client->path_spaces); ++i) {
            quicly_path_space_t *current = client->path_spaces[i];
            if (current == NULL || current->recovery == NULL)
                continue;
            ok(current->recovery->cc.type == (switch_back ? &quicly_cc_type_bbr : &quicly_cc_type_cubic));
            if (switch_back)
                ok(current->recovery->cc.state.bbr->start_pn == current->recovery->packet_number);
        }
        quic_ctx.stream_scheduler = original;
        quicly_free(client);
        quicly_free(server);
        quicly_free_default_cid_encryptor(quic_ctx.cid_encryptor);
    }
}

static void shrink_cwnd_on_sent(quicly_cc_t *cc, const quicly_loss_t *loss, uint32_t bytes, int64_t now)
{
    (void)loss;
    (void)bytes;
    (void)now;
    cc->cwnd = 4800;
}

static void test_bbr_idle_restart(void)
{
    quicly_cc_t cc;
    quicly_cc_conf_t conf = {
        .init_cc = &quicly_cc_bbr_init,
        .initcwnd_packets = 100,
    };
    quicly_cc_bbr_init.cb(&quicly_cc_bbr_init, &cc, &conf, 1200, 0);
    quicly_bbr_configure(&cc, 1200, 100, 0, 0, NULL);
    quicly_loss_t loss;
    uint16_t delay = 25;
    uint8_t exponent = 3;
    quicly_loss_init(&loss, &quic_ctx.egress[0].loss, 100, &delay, &exponent);
    loss.rtt.latest = loss.rtt.minimum = loss.rtt.smoothed = 100;
    quicly_cc_bbr_t *b = cc.state.bbr;
    b->state = QUICLY_BBR_STATE_PROBE_BW_CRUISE;
    b->full_bw_reached = 1;
    b->bw = b->max_bw = 10000000;
    b->pacing_interval_m = 1;
    quicly_bbr_set_app_limited(&cc, 0);
    quicly_bbr_packet_t packet;
    ok(quicly_bbr_packet_sent(&cc, &packet, 1200, 1200, 0, 1000.5));
    loss.sentmap.bytes_in_flight = 1200;
    cc.type->cc_on_sent(&cc, &loss, 1200, 1000);
    ok(b->idle_restart);
    ok(b->extra_acked_interval_start == quicly_bbr_time(1000.5));
    ok(quicly_bbr_pacing_rate(&cc) >= 9800 && quicly_bbr_pacing_rate(&cc) <= 10000);
    ok(b->bytes_in_flight == 1200);

    b->idle_restart = 0;
    uint64_t restarted_at = b->extra_acked_interval_start;
    ok(quicly_bbr_packet_sent(&cc, &packet, 1200, 2400, 1, 1001.5));
    loss.sentmap.bytes_in_flight = 2400;
    cc.type->cc_on_sent(&cc, &loss, 1200, 1001);
    ok(!b->idle_restart && b->extra_acked_interval_start == restarted_at && b->bytes_in_flight == 2400);

    b->rst.app_limited = 0;
    ok(quicly_bbr_packet_sent(&cc, &packet, 1200, 1200, 2, 2000.5));
    loss.sentmap.bytes_in_flight = 1200;
    cc.type->cc_on_sent(&cc, &loss, 1200, 2000);
    ok(!b->idle_restart);

    b->state = QUICLY_BBR_STATE_PROBE_RTT;
    b->probe_rtt_done_stamp = quicly_bbr_time(2500);
    b->prior_cwnd = 50000;
    b->extra_acked_delivered = 9999;
    cc.cwnd = b->cwnd = 4800;
    quicly_bbr_set_app_limited(&cc, 0);
    ok(quicly_bbr_packet_sent(&cc, &packet, 1200, 1200, 3, 3000.5));
    loss.sentmap.bytes_in_flight = 1200;
    cc.type->cc_on_sent(&cc, &loss, 1200, 3000);
    ok(b->state == QUICLY_BBR_STATE_PROBE_BW_CRUISE && b->extra_acked_delivered == 0);
    ok(cc.cwnd == 50000 && b->cwnd == 50000 && b->bytes_in_flight == 1200);

    /* idle restart in probe_rtt with unarmed done_stamp arms the timer */
    b->state = QUICLY_BBR_STATE_PROBE_RTT;
    b->probe_rtt_done_stamp = UINT64_MAX;
    b->min_rtt = 100 * QUICLY_BBR_MILLISECONDS;
    cc.cwnd = b->cwnd = 4800;
    quicly_bbr_set_app_limited(&cc, 0);
    ok(quicly_bbr_packet_sent(&cc, &packet, 1200, 1200, 4, 4000.0));
    loss.sentmap.bytes_in_flight = 1200;
    cc.type->cc_on_sent(&cc, &loss, 1200, 4000);
    ok(b->state == QUICLY_BBR_STATE_PROBE_RTT && b->probe_rtt_done_stamp == quicly_bbr_time(4200.0));
    quicly_loss_dispose(&loss);
    cc.type->cc_dispose(&cc);

    /* do_send expands send_window when idle restart exits probe_rtt, while a no-op send leaves probe_rtt untouched */
    quicly_context_t saved = quic_ctx;
    int64_t saved_now = quic_now;
    quic_ctx.egress[0].cc.init_cc = &quicly_cc_bbr_init;
    quic_ctx.egress[0].cc.initcwnd_packets = 100;
    quic_ctx.egress[0].pacing = 1;
    quicly_conn_t *client, *server;
    setup_multipath_scheduling_peers(&client, &server, &test_round_robin_path_scheduler);
    quicly_path_space_t *primary = client->path_spaces[0];
    quicly_cc_bbr_t *pb = primary->recovery->cc.state.bbr;
    pb->state = QUICLY_BBR_STATE_PROBE_RTT;
    pb->full_bw_reached = 1;
    pb->bw = pb->max_bw = 10000000;
    pb->min_rtt = 10 * QUICLY_BBR_MILLISECONDS;
    pb->prior_cwnd = 60000;
    primary->recovery->cc.cwnd = pb->cwnd = 4800;
    quic_now += 1000;
    pb->probe_rtt_done_stamp = quicly_bbr_time((double)(quic_now - 10));
    quicly_bbr_set_app_limited(&primary->recovery->cc, 0);
    quicly_address_t dest, src;
    struct iovec dgrams[10];
    uint8_t dgram_buf[15000];
    size_t num_dgrams = PTLS_ELEMENTSOF(dgrams);
    ok(quicly_send(client, &dest, &src, dgrams, &num_dgrams, dgram_buf, sizeof(dgram_buf)) == 0);
    ok(num_dgrams == 0 && pb->state == QUICLY_BBR_STATE_PROBE_RTT && primary->recovery->cc.cwnd == 4800);

    quicly_stream_t *stream;
    ok(quicly_open_stream(client, &stream, 0) == 0);
    uint8_t burst[10000];
    memset(burst, 0x5a, sizeof(burst));
    ok(quicly_streambuf_egress_write(stream, burst, sizeof(burst)) == 0);
    num_dgrams = PTLS_ELEMENTSOF(dgrams);
    ok(quicly_send(client, &dest, &src, dgrams, &num_dgrams, dgram_buf, sizeof(dgram_buf)) == 0);
    ok(pb->state == QUICLY_BBR_STATE_PROBE_BW_CRUISE);
    ok(primary->recovery->cc.cwnd == 60000);
    ok(primary->recovery->loss.sentmap.bytes_in_flight > 4800);
    quicly_free(client);
    quicly_free(server);
    quicly_free_default_cid_encryptor(quic_ctx.cid_encryptor);

    /* first send batch after idle uses the restarted pacing rate without mutating BBR on no-op sends */
    setup_multipath_scheduling_peers(&client, &server, &test_round_robin_path_scheduler);
    primary = client->path_spaces[0];
    pb = primary->recovery->cc.state.bbr;
    uint16_t mtu = primary->recovery->max_udp_payload_size;
    struct iovec batch_dgrams[48];
    uint8_t batch_buf[65536], large_burst[50000];
    memset(large_burst, 0x6b, sizeof(large_burst));

    /* probe_bw_up (1.25x) drops to 1.0x for the first batch out of idle */
    quic_now += 500;
    pb->state = QUICLY_BBR_STATE_PROBE_BW_UP;
    pb->full_bw_reached = 1;
    pb->idle_restart = 0;
    pb->bw = pb->max_bw = 24000000;
    pb->pacing_gain_h = 125;
    pb->pacing_interval_m = (QUICLY_BBR_SECONDS << 10) * 100 * 100 / 125 / pb->bw / 99;
    primary->recovery->cc.cwnd = pb->cwnd = 60000;
    quicly_bbr_set_app_limited(&primary->recovery->cc, 0);
    uint64_t pre_idle_interval = pb->pacing_interval_m;
    uint32_t up_rate = quicly_bbr_pacing_rate(&primary->recovery->cc);
    uint32_t cruise_rate = quicly_bbr_effective_pacing_rate(&primary->recovery->cc, 0, (double)quic_now);
    ok(cruise_rate < up_rate);
    num_dgrams = PTLS_ELEMENTSOF(batch_dgrams);
    ok(quicly_send(client, &dest, &src, batch_dgrams, &num_dgrams, batch_buf, sizeof(batch_buf)) == 0);
    ok(num_dgrams == 0 && pb->state == QUICLY_BBR_STATE_PROBE_BW_UP && pb->pacing_interval_m == pre_idle_interval &&
       !pb->idle_restart);
    ok(quicly_open_stream(client, &stream, 0) == 0);
    ok(quicly_streambuf_egress_write(stream, large_burst, sizeof(large_burst)) == 0);
    num_dgrams = PTLS_ELEMENTSOF(batch_dgrams);
    ok(quicly_send(client, &dest, &src, batch_dgrams, &num_dgrams, batch_buf, sizeof(batch_buf)) == 0);
    uint64_t expected_1x_window = (uint64_t)((cruise_rate + mtu - 1) / mtu) * mtu;
    uint64_t stale_up_window = (uint64_t)((up_rate + mtu - 1) / mtu) * mtu;
    ok(expected_1x_window < stale_up_window);
    ok(primary->recovery->loss.sentmap.bytes_in_flight == expected_1x_window);
    ok(quicly_bbr_pacing_rate(&primary->recovery->cc) == cruise_rate);
    deliver_multipath_datagrams(server, &dest.sa, &src.sa, batch_dgrams, num_dgrams);
    for (size_t i = 0; i < 40 && primary->recovery->loss.sentmap.bytes_in_flight != 0; ++i) {
        ++quic_now;
        transmit_multipath(server, client);
        transmit_multipath(client, server);
    }
    ok(primary->recovery->loss.sentmap.bytes_in_flight == 0);

    /* probe_bw_down (0.90x) rises to 1.0x for the first batch out of idle */
    quic_now += 500;
    pb->state = QUICLY_BBR_STATE_PROBE_BW_DOWN;
    pb->full_bw_reached = 1;
    pb->bw = pb->max_bw = 36000000;
    pb->pacing_gain_h = 90;
    pb->pacing_interval_m = (QUICLY_BBR_SECONDS << 10) * 100 * 100 / 90 / pb->bw / 99;
    primary->recovery->cc.cwnd = pb->cwnd = 60000;
    quicly_bbr_set_app_limited(&primary->recovery->cc, 0);
    uint32_t down_rate = quicly_bbr_pacing_rate(&primary->recovery->cc);
    cruise_rate = quicly_bbr_effective_pacing_rate(&primary->recovery->cc, 0, (double)quic_now);
    ok(cruise_rate > down_rate);
    ok(quicly_streambuf_egress_write(stream, large_burst, sizeof(large_burst)) == 0);
    num_dgrams = PTLS_ELEMENTSOF(batch_dgrams);
    ok(quicly_send(client, &dest, &src, batch_dgrams, &num_dgrams, batch_buf, sizeof(batch_buf)) == 0);
    expected_1x_window = (uint64_t)((cruise_rate + mtu - 1) / mtu) * mtu;
    uint64_t stale_down_window = (uint64_t)((down_rate + mtu - 1) / mtu) * mtu;
    ok(expected_1x_window > stale_down_window);
    ok(primary->recovery->loss.sentmap.bytes_in_flight == expected_1x_window);
    deliver_multipath_datagrams(server, &dest.sa, &src.sa, batch_dgrams, num_dgrams);
    for (size_t i = 0; i < 40 && primary->recovery->loss.sentmap.bytes_in_flight != 0; ++i) {
        ++quic_now;
        transmit_multipath(server, client);
        transmit_multipath(client, server);
    }
    ok(primary->recovery->loss.sentmap.bytes_in_flight == 0);

    /* probe_rtt expiry wakes a pacer-blocked idle sender at done_stamp instead of the slow pre-expiry drain time */
    quic_now += 500;
    int64_t base_now = quic_now;
    pb->state = QUICLY_BBR_STATE_PROBE_RTT;
    pb->full_bw_reached = 0;
    pb->max_bw = 15000000;
    pb->bw = pb->bw_shortterm = 1200000;
    pb->pacing_gain_h = 100;
    pb->pacing_interval_m = (QUICLY_BBR_SECONDS << 10) * 100 / pb->bw / 99;
    pb->prior_cwnd = 60000;
    primary->recovery->cc.cwnd = pb->cwnd = 4800;
    pb->probe_rtt_done_stamp = quicly_bbr_time((double)(base_now + 5));
    primary->recovery->pacer->at = base_now - 1;
    primary->recovery->pacer->bytes_sent = 50000;
    quicly_bbr_set_app_limited(&primary->recovery->cc, 0);
    ok(quicly_streambuf_egress_write(stream, large_burst, sizeof(large_burst)) == 0);
    int64_t expected_wakeup = base_now + 6;
    ok(quicly_get_first_timeout(client) == expected_wakeup);
    quic_now = base_now + 3;
    num_dgrams = PTLS_ELEMENTSOF(batch_dgrams);
    ok(quicly_send(client, &dest, &src, batch_dgrams, &num_dgrams, batch_buf, sizeof(batch_buf)) == 0);
    ok(num_dgrams == 0 && pb->state == QUICLY_BBR_STATE_PROBE_RTT);
    ok(quicly_get_first_timeout(client) == expected_wakeup);
    quic_now = expected_wakeup;
    uint32_t startup_rate = quicly_bbr_effective_pacing_rate(&primary->recovery->cc, 0, (double)quic_now);
    ok(startup_rate > 40000);
    ok(pacer_can_send_at(primary) <= quic_now && quicly_get_first_timeout(client) <= quic_now);
    num_dgrams = PTLS_ELEMENTSOF(batch_dgrams);
    ok(quicly_send(client, &dest, &src, batch_dgrams, &num_dgrams, batch_buf, sizeof(batch_buf)) == 0);
    ok(pb->state == QUICLY_BBR_STATE_STARTUP);
    ok(primary->recovery->loss.sentmap.bytes_in_flight > 30000);
    quicly_free(client);
    quicly_free(server);
    quicly_free_default_cid_encryptor(quic_ctx.cid_encryptor);

    /* shrinking CWND in cc_on_sent clamps ordinary sends but preserves the second PTO probe */
    quic_ctx = saved;
    quic_ctx.egress[0].pacing = 1;
    setup_asymmetric_peers(&client, &server, &quic_ctx, &quic_ctx, 0, 0);
    primary = client->path_spaces[0];
    mtu = primary->recovery->max_udp_payload_size;
    struct st_quicly_cc_type_t shrink_cc = quicly_cc_type_reno;
    shrink_cc.cc_on_sent = shrink_cwnd_on_sent;
    ok(quicly_set_cc(client, &quicly_cc_type_reno) == 1);
    primary->recovery->cc.type = &shrink_cc;
    primary->recovery->cc.cwnd = 60000;
    quic_now += 500;
    ok(quicly_open_stream(client, &stream, 0) == 0);
    ok(quicly_streambuf_egress_write(stream, large_burst, 20000) == 0);
    num_dgrams = PTLS_ELEMENTSOF(batch_dgrams);
    ok(quicly_send(client, &dest, &src, batch_dgrams, &num_dgrams, batch_buf, sizeof(batch_buf)) == 0);
    ok(num_dgrams > 0 && primary->recovery->loss.sentmap.bytes_in_flight <= 4800 + (size_t)mtu);
    primary->recovery->cc.cwnd = 60000;
    primary->recovery->loss.pto_count = 0;
    ok(primary->recovery->loss.alarm_at < INT64_MAX);
    quic_now = primary->recovery->loss.alarm_at;
    num_dgrams = PTLS_ELEMENTSOF(batch_dgrams);
    ok(quicly_send(client, &dest, &src, batch_dgrams, &num_dgrams, batch_buf, sizeof(batch_buf)) == 0);
    ok(primary->recovery->loss.pto_count == 1 && num_dgrams == 2 && primary->recovery->cc.cwnd == 4800);
    primary->recovery->cc.type = &quicly_cc_type_reno;
    quicly_free(client);
    quicly_free(server);

    quic_ctx.egress[0].cc.init_cc = &quicly_cc_bbr_init;
    quic_ctx.egress[0].cc.initcwnd_packets = 100;
    test_bbr_idle_switch();
    quic_ctx = saved;
    quic_now = saved_now;
}

static void test_bbr_blackout(void)
{
    quicly_context_t saved = quic_ctx;
    quic_ctx.egress[0].cc.init_cc = &quicly_cc_bbr_init;
    quic_ctx.egress[0].pacing = 1;
    int64_t saved_now = quic_now;
    quicly_conn_t *client, *server;
    setup_multipath_scheduling_peers(&client, &server, &test_round_robin_path_scheduler);
    quicly_stream_t *stream, *reverse;
    ok(quicly_open_stream(client, &stream, 0) == 0);
    ok(quicly_open_stream(server, &reverse, 0) == 0);
    uint8_t payload[50000];
    for (size_t i = 0; i < sizeof(payload); ++i)
        payload[i] = (uint8_t)(i * 13 + i / 31);
    ok(quicly_streambuf_egress_write(stream, payload, sizeof(payload)) == 0);
    ok(quicly_streambuf_egress_write(reverse, payload, sizeof(payload)) == 0);
    for (size_t i = 0; i < 5000; ++i) {
        multipath_round(client, server, 0, 0);
        if (multipath_received_length(server, stream->stream_id) == sizeof(payload) &&
            multipath_received_length(client, reverse->stream_id) == sizeof(payload))
            break;
    }
    ok(client->path_spaces[0]->recovery->loss.pto_count >= 2);
    for (int i = 0; i < 2; ++i) {
        quicly_stream_t *received = quicly_get_stream(i == 0 ? server : client, i == 0 ? stream->stream_id : reverse->stream_id);
        ptls_iovec_t bytes = received != NULL ? quicly_streambuf_ingress_get(received) : ptls_iovec_init(NULL, 0);
        ok(bytes.len == sizeof(payload) && memcmp(bytes.base, payload, sizeof(payload)) == 0);
    }
    uint64_t before = client->path_spaces[0]->recovery->num_packets.sent;
    multipath_run(client, server, 5000, 0, 0);
    ok(client->path_spaces[0]->recovery->num_packets.sent - before <= 20);
    for (size_t i = 0; i < 20000 && client->path_spaces[0]->recovery->loss.pto_count >= 2; ++i)
        multipath_round(client, server, -1, -1);
    ok(client->path_spaces[0]->recovery->loss.pto_count < 2);
    free_multipath_regression_peers(client, server, saved);
    quic_now = saved_now;
}

static void wrap_bbr_init(quicly_init_cc_t *self, quicly_cc_t *cc, const quicly_cc_conf_t *conf, uint16_t max_udp_payload_size,
                          int64_t now)
{
    (void)self;
    quicly_cc_bbr_init.cb(&quicly_cc_bbr_init, cc, conf, max_udp_payload_size, now);
}

static void test_bbr_configuration(void)
{
    quicly_init_cc_t wrapper = {wrap_bbr_init};
    quicly_init_cc_t *const inits[] = {&quicly_cc_bbr_init, &wrapper};
    for (size_t j = 0; j != PTLS_ELEMENTSOF(inits); ++j) {
        quicly_context_t ctx = quic_ctx;
        ctx.egress[0].cc.init_cc = inits[j];
        for (size_t i = 0; i != 2; ++i) {
            ctx.egress[0].pacing = i != 0;
            ctx.egress[0].ecn = i == 0 ? QUICLY_ECN_MODE_CLASSIC : QUICLY_ECN_MODE_L4S;
            quicly_conn_t *conn = NULL;
            quicly_error_t ret = quicly_connect(&conn, &ctx, "example.com", &fake_address.sa, NULL, new_master_id(),
                                                ptls_iovec_init(NULL, 0), NULL, NULL, NULL);
            if (i == 0) {
                ok(ret == 0);
                ok(conn != NULL && conn->path_spaces[0]->recovery->pacer != NULL);
                if (conn != NULL) {
                    /* the Initial has no application data to send and does not restart an idle connection */
                    ok(!has_application_egress_keys(conn));
                    ok(bbr_drop_transmit(conn) != 0);
                    quicly_sentmap_iter_t iter;
                    quicly_sentmap_init_iter(&conn->path_spaces[0]->recovery->loss.sentmap, &iter);
                    quicly_sent_t *slot = quicly_bbr_find_meta(&iter);
                    ok(slot != NULL);
                    if (slot != NULL) {
                        quicly_bbr_packet_meta_t sample;
                        memcpy(&sample, slot->data.cc_data, sizeof(sample));
                        ok(sample.app_limited && !conn->path_spaces[0]->recovery->cc.state.bbr->idle_restart);
                    }
                    /* automatic pacing does not survive switching away from BBR */
                    ok(quicly_set_cc(conn, &quicly_cc_type_cubic) == 1);
                    ok(conn->path_spaces[0]->recovery->pacer == NULL);
                    quicly_free(conn);
                }
            } else {
                ok(ret == PTLS_ERROR_NOT_AVAILABLE);
                ok(conn == NULL);
            }
        }
    }
}

#if PTLS_HAVE_LOG
#include <fcntl.h>
#include <signal.h>
#include <unistd.h>

static size_t drain_bbr_log_pipe(int fd, char *buf, size_t cap)
{
    size_t off = 0;
    while (off + 1 < cap) {
        ssize_t r = read(fd, buf + off, cap - 1 - off);
        if (r <= 0)
            break;
        off += (size_t)r;
    }
    buf[off] = '\0';
    return off;
}

static void test_bbr_log_trace(void)
{
    quicly_context_t saved = quic_ctx;
    int64_t saved_now = quic_now;
    quic_now = 5000;
    quic_ctx.egress[0].cc.init_cc = &quicly_cc_bbr_init;
    quic_ctx.egress[0].cc.initcwnd_packets = 10;
    quic_ctx.egress[0].pacing = 1;

    quicly_conn_t *client, *server;
    setup_multipath_scheduling_peers(&client, &server, &test_round_robin_path_scheduler);
    quicly_path_space_t *primary = client->path_spaces[0];

    int pipefd[2];
    ok(pipe(pipefd) == 0);
    ok(fcntl(pipefd[0], F_SETFL, O_NONBLOCK) == 0);
    ok(fcntl(pipefd[1], F_SETFL, O_NONBLOCK) == 0);
    ok(ptls_log_add_fd(pipefd[1], 1.f, "quicly:bbr\0quicly:cc_ack_received\0", NULL, NULL, 0) == 0);

    char logbuf[65536];

    quic_now += 10;
    lock_now(client, 0);
    uint64_t base_pn = primary->recovery->packet_number;
    for (size_t i = 0; i < 5; ++i)
        bbr_record_test_packet(primary, base_pn + i, client->stash.now_double, 1200);
    primary->recovery->last_retransmittable_sent_at = client->stash.now_double;
    unlock_now(client);
    drain_bbr_log_pipe(pipefd[0], logbuf, sizeof(logbuf));

    uint32_t pre_ack_cwnd = primary->recovery->cc.cwnd;
    quic_now += 20;
    lock_now(client, 0);
    quicly_ack_frame_t ack = {.largest_acknowledged = base_pn + 4, .smallest_acknowledged = base_pn + 4, .ack_block_lengths = {1}};
    struct st_quicly_handle_payload_state_t state = {.epoch = QUICLY_EPOCH_1RTT, .frame_type = QUICLY_FRAME_TYPE_ACK};
    ok(process_ack_frame_core(client, &state, primary->path_id, &ack) == 0);
    unlock_now(client);
    uint32_t post_ack_cwnd = primary->recovery->cc.cwnd;
    ok(post_ack_cwnd > pre_ack_cwnd);

    size_t len = drain_bbr_log_pipe(pipefd[0], logbuf, sizeof(logbuf));
    ok(len != 0);
    char *cc_ack_line = strstr(logbuf, "\"type\":\"cc_ack_received\"");
    char *loss_line = strstr(logbuf, "\"type\":\"bbr\"");
    char *ack_line = loss_line != NULL ? strstr(loss_line + 1, "\"event\":\"ack\"") : NULL;
    ok(loss_line != NULL && cc_ack_line != NULL && ack_line != NULL && loss_line < cc_ack_line && cc_ack_line < ack_line);
    ok(loss_line != NULL && strstr(loss_line, "\"event\":\"loss\"") != NULL);
    /* check the generic ACK record independently of the BBR record that follows it */
    if (cc_ack_line != NULL)
        cc_ack_line[strcspn(cc_ack_line, "\n")] = '\0';
    char expected[128];
    snprintf(expected, sizeof(expected), "\"cwnd\":%" PRIu32, post_ack_cwnd);
    ok(cc_ack_line != NULL && strstr(cc_ack_line, expected) != NULL);
    ok(cc_ack_line != NULL && strstr(cc_ack_line, "\"inflight\":2400") != NULL);
    ok(ack_line != NULL && strstr(ack_line, expected) != NULL);
    ok(ack_line != NULL && strstr(ack_line, "\"bytes_acked\":1200,\"bytes_lost\":2400") != NULL);
    ok(ack_line != NULL && strstr(ack_line, "\"inflight\":2400") != NULL);
    ok(ack_line != NULL && strstr(ack_line, "\"round_start\":true") != NULL);
    snprintf(expected, sizeof(expected), "\"time\":%" PRId64, quic_now);
    ok(strstr(logbuf, expected) != NULL);

    quic_now += 5;
    lock_now(client, 0);
    uint64_t ack_only_pn = primary->recovery->packet_number;
    bbr_record_test_packet(primary, ack_only_pn, client->stash.now_double, 0);
    unlock_now(client);
    quic_now += 5;
    lock_now(client, 0);
    quicly_ack_frame_t ack_only_frame = {
        .largest_acknowledged = ack_only_pn, .smallest_acknowledged = ack_only_pn, .ack_block_lengths = {1}};
    ok(process_ack_frame_core(client, &state, primary->path_id, &ack_only_frame) == 0);
    unlock_now(client);
    len = drain_bbr_log_pipe(pipefd[0], logbuf, sizeof(logbuf));
    ok(len != 0);
    char *zero_ack_line = strstr(logbuf, "\"event\":\"ack\"");
    ok(zero_ack_line != NULL && strstr(zero_ack_line, "\"bytes_acked\":0") != NULL);
    ok(zero_ack_line != NULL && strstr(zero_ack_line, "\"round_start\":false") != NULL);
    ok(!primary->recovery->cc.state.bbr->round_start);

    quic_now += 20;
    lock_now(client, 0);
    notify_congestion_to_cc(client, primary, 0, base_pn + 4, primary->recovery->packet_number);
    unlock_now(client);
    len = drain_bbr_log_pipe(pipefd[0], logbuf, sizeof(logbuf));
    ok(len != 0 && strstr(logbuf, "\"event\":\"ecn_ce\"") != NULL);
    ok(strstr(logbuf, "\"state\":\"drain\"") != NULL);
    ok(strstr(logbuf, "\"ecn_bw\":") != NULL && strstr(logbuf, "\"ecn_cwnd\":") != NULL);

    quicly_sentmap_iter_t iter;
    quicly_sentmap_init_iter(&primary->recovery->loss.sentmap, &iter);
    while (quicly_sentmap_get(&iter)->packet_number != UINT64_MAX)
        ok(quicly_sentmap_update(&primary->recovery->loss.sentmap, &iter, QUICLY_SENTMAP_EVENT_EXPIRED) == 0);
    ok(primary->recovery->loss.sentmap.bytes_in_flight == 0);
    primary->recovery->loss.alarm_at = INT64_MAX;
    primary->recovery->loss.loss_time = INT64_MAX;
    quicly_bbr_set_app_limited(&primary->recovery->cc, 0);
    drain_bbr_log_pipe(pipefd[0], logbuf, sizeof(logbuf));

    quicly_address_t dest, src;
    struct iovec dgrams[4];
    uint8_t dgram_buf[6000];
    size_t num_dgrams = PTLS_ELEMENTSOF(dgrams);
    quic_now += 100;
    ok(quicly_send(client, &dest, &src, dgrams, &num_dgrams, dgram_buf, sizeof(dgram_buf)) == 0);
    ok(num_dgrams == 0 && drain_bbr_log_pipe(pipefd[0], logbuf, sizeof(logbuf)) == 0);

    quicly_stream_t *stream;
    ok(quicly_open_stream(client, &stream, 0) == 0);
    ok(quicly_streambuf_egress_write(stream, "restart", 7) == 0);
    num_dgrams = PTLS_ELEMENTSOF(dgrams);
    ok(quicly_send(client, &dest, &src, dgrams, &num_dgrams, dgram_buf, sizeof(dgram_buf)) == 0);
    ok(num_dgrams != 0);
    len = drain_bbr_log_pipe(pipefd[0], logbuf, sizeof(logbuf));
    ok(len != 0 && strstr(logbuf, "\"event\":\"idle_restart\"") != NULL && strstr(logbuf, "\"idle_restart\":true") != NULL);

    void (*prev_sigpipe)(int) = signal(SIGPIPE, SIG_IGN);
    close(pipefd[0]);
    lock_now(client, 0);
    log_bbr_event(client, primary, QUICLY_BBR_LOG_ACK, 0, 0);
    unlock_now(client);
    signal(SIGPIPE, prev_sigpipe);

    quicly_free(client);
    quicly_free(server);
    quicly_free_default_cid_encryptor(quic_ctx.cid_encryptor);
    quic_ctx = saved;
    quic_now = saved_now;
}
#else
static void test_bbr_log_trace(void)
{
    ok(1);
}
#endif

static void test_requested_probe_before_application_keys(void)
{
    quicly_conn_t *client;
    ok(quicly_connect(&client, &quic_ctx, "example.com", &fake_address.sa, NULL, new_master_id(), ptls_iovec_init(NULL, 0), NULL,
                      NULL, NULL) == 0);
    quicly_address_t dest, src;
    struct iovec datagrams[8];
    uint8_t buf[PTLS_ELEMENTSOF(datagrams) * quic_ctx.transport_params.max_udp_payload_size];
    size_t count = PTLS_ELEMENTSOF(datagrams);
    ok(quicly_send(client, &dest, &src, datagrams, &count, buf, sizeof(buf)) == 0);
    ok(count != 0);
    int64_t deadline = quicly_get_first_timeout(client);
    ok(deadline > quic_now);

    /* path zero exists before application keys; reject probes until application keys exist */
    ok(quicly_request_path_probe(client, 0) == -1);
    ok(!get_path(client, 0)->probe_requested);
    ok(quicly_get_first_timeout(client) == deadline);
    count = PTLS_ELEMENTSOF(datagrams);
    ok(quicly_send(client, &dest, &src, datagrams, &count, buf, sizeof(buf)) == 0);
    ok(count == 0);
    ok(quicly_get_first_timeout(client) == deadline);

    /* allocating application space alone does not make it writable */
    ok(setup_application_space(client) == 0);
    ok(quicly_request_path_probe(client, 0) == -1);
    ok(!get_path(client, 0)->probe_requested);
    ok(quicly_get_first_timeout(client) == deadline);
    quicly_free(client);
}

static void test_multipath_requested_probe(void)
{
    quicly_context_t saved = quic_ctx;
    int64_t saved_now = quic_now;
    quicly_conn_t *client, *server;
    setup_multipath_scheduling_peers(&client, &server, &test_round_robin_path_scheduler);
    quicly_path_space_t *alternative = client->path_spaces[1];
    uint64_t frames_before = client->super.stats.num_frames_sent.ping + client->super.stats.num_frames_sent.immediate_ack;
    uint64_t old_ack = alternative->recovery->num_packets.acked;
    ok(quicly_request_path_probe(NULL, 0) == -1);
    ok(quicly_request_path_probe(client, QUICLY_MAX_PATH_INDICES) == -1);
    alternative->recovery->loss.pto_count = 2;
    ok(quicly_request_path_probe(client, 1) == -1);
    alternative->recovery->loss.pto_count = 0;
    for (size_t i = 0; i < 100; ++i)
        ok(quicly_request_path_probe(client, 1) == 0);
    for (size_t i = 0; i < 100; ++i) {
        ++quic_now;
        transmit_multipath(client, server);
        transmit_multipath(server, client);
    }
    ok(alternative->recovery->num_packets.acked > old_ack);
    ok(client->super.stats.num_frames_sent.ping + client->super.stats.num_frames_sent.immediate_ack == frames_before + 1);
    ok(alternative->recovery->loss.pto_count == 0);
    quicly_free(client);
    quicly_free(server);
    quicly_free_default_cid_encryptor(quic_ctx.cid_encryptor);
    quic_ctx = saved;
    quic_now = saved_now;
}

static double time_dependent_pacing_drop_at;
static quicly_conn_t *pacing_stats_conn;
static unsigned pacing_stats_calls, pacing_stats_depth, stats_clock_calls;

static void stats_reading_now_cb(quicly_now_t *self, double *now)
{
    static unsigned depth;
    ++stats_clock_calls;
    ok(++depth == 1);
    if (depth == 1) {
        quicly_path_stats_t stats;
        ok(quicly_get_path_stats(pacing_stats_conn, 0, &stats) == 0);
    }
    --depth;
    get_now_cb(self, now);
}

static quicly_cc_pacing_t time_dependent_get_pacing(const quicly_cc_t *cc, uint64_t inflight, double now)
{
    (void)cc;
    (void)inflight;
    if (pacing_stats_conn != NULL) {
        ++pacing_stats_calls;
        ok(++pacing_stats_depth == 1);
        if (pacing_stats_depth == 1) {
            quicly_path_stats_t stats;
            ok(quicly_get_path_stats(pacing_stats_conn, 0, &stats) == 0);
        }
        --pacing_stats_depth;
    }
    return (quicly_cc_pacing_t){
        .bytes_per_msec = now < time_dependent_pacing_drop_at ? 2000 : 500,
        .limit_burst = 1,
        .next_change_at = INT64_MAX,
    };
}

static void failing_cc_init_cb(quicly_init_cc_t *self, quicly_cc_t *cc, const quicly_cc_conf_t *conf, uint16_t mtu, int64_t now)
{
    (void)self;
    (void)conf;
    (void)mtu;
    (void)now;
    cc->type = NULL;
}

static void noop_cc_dispose(quicly_cc_t *cc)
{
    (void)cc;
}

static void test_bbr_transport_regressions(void)
{
    quicly_context_t saved = quic_ctx;
    int64_t saved_now = quic_now;

    /* maintenance/ACK-only send must not mark a backlogged multipath BBR path app-limited */
    quic_ctx.egress[0].cc.init_cc = &quicly_cc_bbr_init;
    quic_ctx.egress[0].cc.initcwnd_packets = 100;
    quic_ctx.egress[0].pacing = 1;
    quicly_conn_t *client, *server;
    setup_multipath_scheduling_peers(&client, &server, &test_round_robin_path_scheduler);
    quicly_path_space_t *primary = client->path_spaces[0];
    quicly_stream_t *stream, *rev;
    ok(quicly_open_stream(client, &stream, 0) == 0);
    uint8_t payload[8192] = {0x55};
    ok(quicly_streambuf_egress_write(stream, payload, sizeof(payload)) == 0);
    ok(quicly_open_stream(server, &rev, 0) == 0);
    ok(quicly_streambuf_egress_write(rev, "hi", 2) == 0);
    ++quic_now;
    transmit_multipath(server, client);
    int have_ack = 0;
    for (size_t i = 0; i < PTLS_ELEMENTSOF(client->path_spaces); ++i) {
        quicly_path_space_t *ps = client->path_spaces[i];
        if (ps != NULL && ps->recovery != NULL && ps->recovery->pn_space != NULL && ps->recovery->pn_space->unacked_count != 0) {
            ps->recovery->pn_space->send_ack_at = quic_now;
            have_ack = 1;
        }
    }
    ok(have_ack);
    primary->recovery->cc.state.bbr->rst.app_limited = 0;
    quicly_address_t dest, src;
    struct iovec dgrams[8];
    uint8_t dgram_buf[16384];
    size_t num_dgrams = PTLS_ELEMENTSOF(dgrams);
    lock_now(client, 0);
    quicly_send_context_t s = {.datagrams = dgrams,
                               .max_datagrams = num_dgrams,
                               .payload_buf = {.datagram = dgram_buf, .end = dgram_buf + sizeof(dgram_buf)}};
    ok(send_path_control(client, &s, 0) == 0);
    unlock_now(client);
    ok(s.num_datagrams != 0);
    ok(primary->recovery->cc.state.bbr->rst.app_limited == 0);
    /* once the application queue drains, a maintenance send marks the path app-limited */
    for (size_t i = 0; i < 20 && scheduler_can_send(client); ++i) {
        ++quic_now;
        transmit_multipath(client, server);
    }
    ok(!scheduler_can_send(client));
    primary->recovery->cc.state.bbr->rst.app_limited = 0;
    primary->recovery->pn_space->send_ack_at = quic_now;
    lock_now(client, 0);
    s = (quicly_send_context_t){.datagrams = dgrams,
                                .max_datagrams = num_dgrams,
                                .payload_buf = {.datagram = dgram_buf, .end = dgram_buf + sizeof(dgram_buf)}};
    ok(send_path_control(client, &s, 0) == 0);
    unlock_now(client);
    ok(primary->recovery->cc.state.bbr->rst.app_limited != 0);
    quicly_free(client);
    quicly_free(server);
    quicly_free_default_cid_encryptor(quic_ctx.cid_encryptor);

    /* path stats must report cc_limited while BBR pacing holds bytes_in_flight below cwnd, and clear when pacing expires */
    quic_ctx = saved;
    quic_ctx.egress[0].cc.init_cc = &quicly_cc_bbr_init;
    quic_ctx.egress[0].cc.initcwnd_packets = 100;
    quic_ctx.egress[0].pacing = 1;
    test_setup_connected_peers(&client, &server);
    exchange_until_idle(client, server);
    ok(quicly_open_stream(client, &stream, 0) == 0);
    uint8_t bulk[65536] = {0x42};
    ok(quicly_streambuf_egress_write(stream, bulk, sizeof(bulk)) == 0);
    quicly_path_stats_t pst;
    int saw_paced_cc_limited = 0;
    for (size_t i = 0; i < 64 && !saw_paced_cc_limited; ++i) {
        num_dgrams = PTLS_ELEMENTSOF(dgrams);
        ok(quicly_send(client, &dest, &src, dgrams, &num_dgrams, dgram_buf, sizeof(dgram_buf)) == 0);
        ok(quicly_get_path_stats(client, 0, &pst) == 0);
        int64_t pace_at = pacer_can_send_at(client->path_spaces[0]);
        ok(pst.cc_limited == (pst.bytes_in_flight >= pst.cwnd || pace_at > quic_now));
        if (num_dgrams < PTLS_ELEMENTSOF(dgrams) && pace_at > quic_now && pst.bytes_in_flight < pst.cwnd) {
            ok(pst.cc_limited);
            quic_now = pace_at;
            ok(quicly_get_path_stats(client, 0, &pst) == 0 && !pst.cc_limited);
            saw_paced_cc_limited = 1;
        } else if (num_dgrams == 0) {
            ++quic_now;
        }
    }
    ok(saw_paced_cc_limited);
    for (size_t i = 0; i < 2000 && scheduler_can_send(client); ++i) {
        quic_now += 5;
        transmit(client, server);
        transmit(server, client);
    }
    ok(!scheduler_can_send(client));
    ok(quicly_get_path_stats(client, 0, &pst) == 0 && !pst.cc_limited);
    quicly_free(client);
    quicly_free(server);

    /* filling a small caller datagram batch must not report cc_limited when neither cwnd nor pacer blocks */
    quic_ctx = saved;
    quic_ctx.egress[0].cc.init_cc = &quicly_cc_reno_init;
    quic_ctx.egress[0].pacing = 0;
    test_setup_connected_peers(&client, &server);
    ok(quicly_open_stream(client, &stream, 0) == 0);
    ok(quicly_streambuf_egress_write(stream, bulk, sizeof(bulk)) == 0);
    num_dgrams = 1;
    ok(quicly_send(client, &dest, &src, dgrams, &num_dgrams, dgram_buf, sizeof(dgram_buf)) == 0);
    ok(num_dgrams == 1);
    ok(quicly_get_path_stats(client, 0, &pst) == 0 && pst.bytes_in_flight < pst.cwnd && !pst.cc_limited);
    quicly_free(client);
    quicly_free(server);

    /* a drained flight can fill CWND; the next public write must become visible even when send exits early */
    for (int timeout_first = 0; timeout_first != 2; ++timeout_first) {
        test_setup_connected_peers(&client, &server);
        ok(quicly_open_stream(client, &stream, 0) == 0);
        ok(quicly_streambuf_egress_write(stream, bulk, 15000) == 0);
        for (size_t i = 0; i < 4 && scheduler_can_send(client); ++i) {
            num_dgrams = PTLS_ELEMENTSOF(dgrams);
            ok(quicly_send(client, &dest, &src, dgrams, &num_dgrams, dgram_buf, sizeof(dgram_buf)) == 0);
        }
        ok(!scheduler_can_send(client));
        ok(quicly_get_path_stats(client, 0, &pst) == 0 && pst.bytes_in_flight >= pst.cwnd && !pst.cc_limited);
        ok(quicly_streambuf_egress_write(stream, payload, sizeof(payload)) == 0);
        if (timeout_first) {
            (void)quicly_get_first_timeout(client);
            ok(quicly_get_path_stats(client, 0, &pst) == 0 && pst.cc_limited);
        }
        num_dgrams = PTLS_ELEMENTSOF(dgrams);
        ok(quicly_send(client, &dest, &src, dgrams, &num_dgrams, dgram_buf, sizeof(dgram_buf)) == 0);
        ok(num_dgrams == 0);
        ok(quicly_get_path_stats(client, 0, &pst) == 0 && pst.cc_limited);
        ok(quicly_close(client, 0, "done") == 0);
        ok(quicly_get_path_stats(client, 0, &pst) == 0 && !pst.cc_limited);
        quicly_free(client);
        quicly_free(server);
    }

    /* time-dependent cc_get_pacing must see the connection clock in quicly_get_first_timeout */
    quic_ctx = saved;
    quic_ctx.egress[0].cc.init_cc = &quicly_cc_reno_init;
    quic_ctx.egress[0].pacing = 1;
    test_setup_connected_peers(&client, &server);
    primary = client->path_spaces[0];
    struct st_quicly_cc_type_t timed_cc = quicly_cc_type_reno;
    timed_cc.cc_get_pacing = time_dependent_get_pacing;
    primary->recovery->cc.type = &timed_cc;
    ok(quicly_open_stream(client, &stream, 0) == 0);
    ok(quicly_streambuf_egress_write(stream, payload, sizeof(payload)) == 0);
    int64_t base = quic_now + 100;
    time_dependent_pacing_drop_at = (double)(base + 4);
    primary->recovery->pacer->at = base;
    primary->recovery->pacer->bytes_sent = 6000;
    quic_now = base + 5;
    ok(client->stash.lock_count == 0 && isnan(client->stash.now_double));
    pacing_stats_conn = client;
    pacing_stats_calls = 0;
    int64_t deadline = quicly_get_first_timeout(client);
    ok(deadline == base + 12);
    ok(client->stash.lock_count == 0 && isnan(client->stash.now_double));
    num_dgrams = PTLS_ELEMENTSOF(dgrams);
    ok(quicly_send(client, &dest, &src, dgrams, &num_dgrams, dgram_buf, sizeof(dgram_buf)) == 0);
    ok(num_dgrams == 0);
    ok(quicly_get_first_timeout(client) == base + 12);
    ok(pacing_stats_calls != 0);
    unsigned calls_before_stats = pacing_stats_calls;
    ok(quicly_get_path_stats(client, 0, &pst) == 0 && pst.cc_limited);
    ok(pacing_stats_calls == calls_before_stats);
    quicly_now_t stats_clock = {stats_reading_now_cb};
    quicly_now_t *saved_clock = client->super.ctx->now;
    client->super.ctx->now = &stats_clock;
    stats_clock_calls = 0;
    ok(quicly_get_path_stats(client, 0, &pst) == 0 && pst.cc_limited);
    ok(stats_clock_calls == 1);
    stats_clock_calls = 0;
    ok(quicly_get_first_timeout(client) == base + 12);
    ok(stats_clock_calls == 1);
    stats_clock_calls = 0;
    num_dgrams = PTLS_ELEMENTSOF(dgrams);
    ok(quicly_send(client, &dest, &src, dgrams, &num_dgrams, dgram_buf, sizeof(dgram_buf)) == 0);
    ok(num_dgrams == 0 && stats_clock_calls == 1);
    ok(client->stash.lock_count == 0 && isnan(client->stash.now_double));
    client->super.ctx->now = saved_clock;
    pacing_stats_conn = NULL;
    primary->recovery->cc.type = &quicly_cc_type_reno;

    /* failed custom CC init in promote_path must not swap or leak the active path address */
    quicly_init_cc_t failing_init = {failing_cc_init_cb};
    struct st_quicly_cc_type_t failing_cc = quicly_cc_type_reno;
    failing_cc.cc_init = &failing_init;
    failing_cc.cc_dispose = noop_cc_dispose;
    primary->recovery->cc.type = &failing_cc;
    quicly_address_t alt_addr = fake_address;
    alt_addr.sin.sin_port = htons(ntohs(fake_address.sin.sin_port) + 7);
    size_t cand = encode_flat_path_index(0, 1);
    lock_now(client, 0);
    ok(new_path(client, cand, 0, &alt_addr.sa, NULL) == 0);
    struct st_quicly_conn_path_t *old_active = primary->addrs[0], *cand_path = primary->addrs[1];
    uint64_t promoted_before = client->super.stats.num_paths.promoted;
    ok(promote_path(client, cand) == PTLS_ERROR_NO_MEMORY);
    ok(primary->addrs[0] == old_active && primary->addrs[1] == cand_path);
    ok(client->super.stats.num_paths.promoted == promoted_before);
    unlock_now(client);
    primary->recovery->cc.type = &quicly_cc_type_reno;

    quicly_free(client);
    quicly_free(server);
    quic_ctx = saved;
    quic_now = saved_now;
}
