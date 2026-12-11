/* native per-path accounting and controller transition regressions */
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
    uint64_t alternate_delivered = alternative->recovery->cc.state.bbr.rst.delivered;
    uint64_t primary_delivered = primary->recovery->cc.state.bbr.rst.delivered;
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
    ok(primary->recovery->cc.state.bbr.rst.delivered > primary_delivered + sizeof(payload));
    ok(alternative->recovery->cc.state.bbr.rst.delivered < alternate_delivered + 4096);
    ok(primary->recovery->cc.state.bbr.max_bw != 0);
    ok(primary->recovery->cc.state.bbr.rst.delivered == primary->recovery->num_packets.bytes_acked);
    ok(primary->recovery->cc.state.bbr.pacing_interval_m != 0);

    /* classic ECN reduces the model once per recovery flight and exits Startup / ProbeBW_UP */
    primary->recovery->cc.cwnd = primary->recovery->cc.state.bbr.cwnd = 20000;
    primary->recovery->cc.state.bbr.state = QUICLY_BBR_STATE_STARTUP;
    primary->recovery->cc.state.bbr.full_bw_reached = 0;
    uint64_t next = primary->recovery->packet_number + 1;
    primary->recovery->cc.type->cc_on_lost(&primary->recovery->cc, &primary->recovery->loss, 0, next - 1, next, quic_now,
                                           primary->recovery->max_udp_payload_size);
    ok(primary->recovery->cc.cwnd == 14000 && primary->recovery->cc.state.bbr.prior_cwnd == 14000);
    ok(primary->recovery->cc.state.bbr.state == QUICLY_BBR_STATE_DRAIN && primary->recovery->cc.state.bbr.full_bw_reached);
    primary->recovery->cc.type->cc_on_lost(&primary->recovery->cc, &primary->recovery->loss, 0, next - 1, next, quic_now,
                                           primary->recovery->max_udp_payload_size);
    ok(primary->recovery->cc.cwnd == 14000 && primary->recovery->cc.num_ecn_loss_episodes == 1);
    primary->recovery->cc.state.bbr.state = QUICLY_BBR_STATE_PROBE_BW_UP;
    primary->recovery->cc.type->cc_on_lost(&primary->recovery->cc, &primary->recovery->loss, 0, next, next + 1, quic_now,
                                           primary->recovery->max_udp_payload_size);
    ok(primary->recovery->cc.state.bbr.state == QUICLY_BBR_STATE_PROBE_BW_DOWN);
    ok(primary->recovery->cc.state.bbr.prev_probe_too_high);

    /* ignore pre-switch BBR sentmap metadata when switching through another CC and back */
    uint64_t pre_switch_pn = alternative->recovery->cc.state.bbr.start_pn;
    ok(quicly_request_path_probe(client, 1) == 0);
    transmit_multipath_with_loss(client, server, 20000);
    quicly_sentmap_iter_t old;
    quicly_sent_t *old_meta = NULL;
    quicly_sentmap_init_iter(&alternative->recovery->loss.sentmap, &old);
    while (quicly_sentmap_get(&old)->packet_number != UINT64_MAX) {
        old_meta = quicly_sentmap_find_frame(&old, on_ack_bbr_meta);
        if (old_meta != NULL && quicly_sentmap_get(&old)->ack_eliciting)
            break;
        quicly_sentmap_skip(&old);
    }
    ok(old_meta != NULL);
    ok(quicly_set_cc(client, &quicly_cc_type_cubic) == 1);
    uint32_t initial_cwnd = alternative->recovery->cc.cwnd_initial;
    ok(quicly_set_cc(client, &quicly_cc_type_bbr) == 1);
    ok(alternative->recovery->cc.cwnd_initial == initial_cwnd && alternative->recovery->cc.state.bbr.initial_cwnd == initial_cwnd);
    ok(alternative->recovery->cc.state.bbr.start_pn > pre_switch_pn);
    if (old_meta != NULL) {
        quicly_bbr_begin_ack(&alternative->recovery->cc, quic_now);
        ok(quicly_sentmap_update(&alternative->recovery->loss.sentmap, &old, QUICLY_SENTMAP_EVENT_ACKED) == 0);
        ok(alternative->recovery->cc.state.bbr.rst.delivered == 0);
    }
    ok(quicly_set_cc(client, &quicly_cc_type_pico) == 1);
    ok(quicly_set_cc(client, &quicly_cc_type_bbr) == 1);
    ok(quicly_set_cc(client, &quicly_cc_type_cubic_legacy) == 1);
    ok(quicly_set_cc(client, &quicly_cc_type_bbr) == 1);
    uint64_t unchanged = alternative->recovery->cc.state.bbr.start_pn;
    ok(quicly_set_cc(client, &quicly_cc_type_bbr) == 1);
    ok(alternative->recovery->cc.state.bbr.start_pn == unchanged);

    struct st_quicly_cc_type_t rejected = quicly_cc_type_cubic;
    rejected.name = "rejected";
    alternative->recovery->cc.type = &rejected;
    uint64_t primary_start_pn = primary->recovery->cc.state.bbr.start_pn;
    ok(quicly_set_cc(client, &quicly_cc_type_cubic) == 0);
    ok(primary->recovery->cc.type == &quicly_cc_type_bbr && primary->recovery->cc.state.bbr.start_pn == primary_start_pn);
    alternative->recovery->cc.type = &quicly_cc_type_bbr;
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
    primary->recovery->pacer = pacer;

    /* application-limited sends mark the final flight's sentmap snapshots */
    ok(quicly_set_cc(client, &quicly_cc_type_bbr) == 1);
    primary->recovery->cc.state.bbr.rst.app_limited = 0;
    uint8_t small_dg[64] = {0x42};
    ptls_iovec_t dg_vec = ptls_iovec_init(small_dg, sizeof(small_dg));
    quicly_send_datagram_frames(client, &dg_vec, 1);
    ++quic_now;
    transmit_multipath_with_loss(client, server, 20000);
    ok(primary->recovery->cc.state.bbr.rst.app_limited != 0);
    quicly_sentmap_iter_t dg_iter;
    quicly_sent_t *dg_meta = NULL;
    quicly_sentmap_init_iter(&primary->recovery->loss.sentmap, &dg_iter);
    while (quicly_sentmap_get(&dg_iter)->packet_number != UINT64_MAX) {
        if (quicly_sentmap_get(&dg_iter)->frames_in_flight)
            dg_meta = quicly_sentmap_find_frame(&dg_iter, on_ack_bbr_meta);
        quicly_sentmap_skip(&dg_iter);
    }
    ok(dg_meta != NULL && dg_meta->data.bbr_meta.app_limited == 1);

    /* RTT follows the largest newly ACKed packet even when that packet has no BBR delivery snapshot */
    ++quic_now;
    lock_now(client, 0);
    double data_sent_at = client->stash.now_double;
    uint64_t data_pn = primary->recovery->packet_number++;
    quicly_bbr_packet_t sample;
    ok(quicly_bbr_packet_sent(&primary->recovery->cc, &sample, 1200,
                              (uint32_t)primary->recovery->loss.sentmap.bytes_in_flight + 1200, data_pn, data_sent_at));
    ok(quicly_sentmap_prepare(&primary->recovery->loss.sentmap, data_pn, data_sent_at, QUICLY_EPOCH_1RTT) == 0);
    quicly_sent_t *times = quicly_sentmap_allocate(&primary->recovery->loss.sentmap, on_ack_bbr_times);
    quicly_sent_t *meta = quicly_sentmap_allocate(&primary->recovery->loss.sentmap, on_ack_bbr_meta);
    ok(times != NULL && meta != NULL);
    times->data.bbr_times = sample.times;
    meta->data.bbr_meta = sample.meta;
    quicly_sentmap_commit(&primary->recovery->loss.sentmap, 1200, 0);
    primary->recovery->last_retransmittable_sent_at[QUICLY_EPOCH_1RTT] = data_sent_at;
    unlock_now(client);

    quic_now += 10;
    lock_now(client, 0);
    uint64_t ack_only_pn = primary->recovery->packet_number++;
    ok(quicly_sentmap_prepare(&primary->recovery->loss.sentmap, ack_only_pn, client->stash.now_double, QUICLY_EPOCH_1RTT) == 0);
    quicly_sentmap_commit(&primary->recovery->loss.sentmap, 0, 0);
    unlock_now(client);

    quic_now += 10;
    lock_now(client, 0);
    primary->recovery->loss.rtt.latest = primary->recovery->loss.rtt.minimum = primary->recovery->loss.rtt.smoothed = 10;
    quicly_cc_bbr_t *b = &primary->recovery->cc.state.bbr;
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
            ok(client->path_spaces[i]->recovery->cc.state.bbr.probe_rtt_min_stamp == switched_at);
    ok(client->stash.lock_count == 0 && isnan(client->stash.now_double));

    quicly_stream_t *stream;
    ok(quicly_open_stream(client, &stream, 0) == 0);
    uint8_t payload[1000] = {0};
    ok(quicly_streambuf_egress_write(stream, payload, sizeof(payload)) == 0);
    for (size_t i = 0; i < 100 && primary->recovery->cc.state.bbr.rst.delivered == 0; ++i) {
        ++quic_now;
        transmit_multipath(client, server);
        transmit_multipath(server, client);
    }
    ok(primary->recovery->cc.state.bbr.rst.delivered != 0);
    ok(primary->recovery->cc.state.bbr.state == QUICLY_BBR_STATE_STARTUP);
    ok(!primary->recovery->cc.state.bbr.probe_rtt_expired);

    /* a switch from a protocol callback retains its caller's clock lock */
    ok(quicly_set_cc(client, &quicly_cc_type_cubic) == 1);
    lock_now(client, 0);
    double callback_time = client->stash.now_double;
    quic_now += 100;
    ok(quicly_set_cc(client, &quicly_cc_type_bbr) == 1);
    ok(client->stash.lock_count == 1 && client->stash.now_double == callback_time);
    ok(primary->recovery->cc.state.bbr.probe_rtt_min_stamp == quicly_bbr_time(callback_time));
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

static quicly_sent_t *bbr_record_test_packet(quicly_path_space_t *ps, uint64_t pn, double sent_at, uint16_t bytes, int skipped)
{
    quicly_bbr_packet_t sample;
    if (bytes != 0)
        ok(quicly_bbr_packet_sent(&ps->recovery->cc, &sample, bytes, (uint32_t)ps->recovery->loss.sentmap.bytes_in_flight + bytes,
                                  pn, sent_at));
    ok(quicly_sentmap_prepare(&ps->recovery->loss.sentmap, pn, sent_at, QUICLY_EPOCH_1RTT) == 0);
    quicly_sent_t *meta = NULL;
    if (bytes != 0) {
        quicly_sent_t *times = quicly_sentmap_allocate(&ps->recovery->loss.sentmap, on_ack_bbr_times);
        meta = quicly_sentmap_allocate(&ps->recovery->loss.sentmap, on_ack_bbr_meta);
        ok(times != NULL && meta != NULL);
        times->data.bbr_times = sample.times;
        meta->data.bbr_meta = sample.meta;
    } else if (skipped) {
        ok(quicly_sentmap_allocate(&ps->recovery->loss.sentmap, on_invalid_ack) != NULL);
    }
    quicly_sentmap_commit(&ps->recovery->loss.sentmap, bytes, 0);
    ps->recovery->packet_number = pn + 1;
    return meta;
}

static void bbr_lose_test_packet(quicly_path_space_t *ps, uint64_t pn, double now)
{
    quicly_sentmap_iter_t iter;
    quicly_sentmap_init_iter(&ps->recovery->loss.sentmap, &iter);
    while (quicly_sentmap_get(&iter)->packet_number < pn)
        quicly_sentmap_skip(&iter);
    const quicly_sent_packet_t *packet = quicly_sentmap_get(&iter);
    ok(packet->packet_number == pn && packet->cc_bytes_in_flight != 0);
    quicly_sent_t *meta = quicly_sentmap_find_frame(&iter, on_ack_bbr_meta);
    ok(meta != NULL);
    quicly_bbr_packet_lost(&ps->recovery->cc, &meta->data.bbr_meta, pn, packet->sent_at,
                           (uint32_t)ps->recovery->loss.sentmap.bytes_in_flight, now);
    ps->recovery->cc.type->cc_on_lost(&ps->recovery->cc, &ps->recovery->loss, packet->cc_bytes_in_flight, pn,
                                      ps->recovery->packet_number, (int64_t)now, 1200);
    ok(quicly_sentmap_update(&ps->recovery->loss.sentmap, &iter, QUICLY_SENTMAP_EVENT_LOST) == 0);
}

static void bbr_ack_test_packet(quicly_path_space_t *ps, uint64_t pn, double now)
{
    quicly_sentmap_iter_t iter;
    quicly_sentmap_init_iter(&ps->recovery->loss.sentmap, &iter);
    while (quicly_sentmap_get(&iter)->packet_number < pn)
        quicly_sentmap_skip(&iter);
    ok(quicly_sentmap_get(&iter)->packet_number == pn);
    ps->conn->stash.now_double = now;
    quicly_bbr_begin_ack(&ps->recovery->cc, now);
    quicly_bbr_acknowledge_packet(&ps->recovery->cc, pn);
    ok(quicly_sentmap_update(&ps->recovery->loss.sentmap, &iter, QUICLY_SENTMAP_EVENT_ACKED) == 0);
}

static void test_bbr_congestion_and_undo(void)
{
    quicly_path_space_t ps;
    quicly_path_recovery_t recovery = {.path_space = &ps};
    ps = (quicly_path_space_t){.recovery = &recovery};
    quicly_cc_t *cc = &ps.recovery->cc;
    quicly_loss_t *loss = &ps.recovery->loss;
    quicly_cc_conf_t conf = {
        .init_cc = &quicly_cc_bbr_init,
        .initcwnd_packets = 100,
        .bbr_probe_rtt_interval_ms = QUICLY_BBR_DEFAULT_PROBE_RTT_INTERVAL_MS,
    };
    quicly_cc_bbr_init.cb(&quicly_cc_bbr_init, cc, &conf, 1200, 0);
    quicly_bbr_configure(cc, 1200, 100, 0, 0);
    uint16_t delay = 25;
    uint8_t exponent = 3;
    quicly_loss_init(loss, &quic_ctx.egress[0].loss, 100, &delay, &exponent);
    loss->rtt.latest = loss->rtt.minimum = loss->rtt.smoothed = 100;
    loss->rtt.variance = 5;
    cc->state.bbr.first_rtt_sample_ts = 0;
    uint32_t initial = cc->cwnd;
    quicly_sent_t *meta[2];
    meta[0] = bbr_record_test_packet(&ps, 0, 0, 1000, 0);
    meta[1] = bbr_record_test_packet(&ps, 1, 1000, 1000, 0);
    bbr_lose_test_packet(&ps, 0, 2000);
    bbr_lose_test_packet(&ps, 1, 2000);
    check_bbr_persistent_congestion(&ps);
    ok(cc->state.bbr.persistent_pending);
    quicly_bbr_begin_ack(cc, 2000);
    cc->type->cc_on_acked(cc, loss, 0, 1, 0, 0, 2, 2000, 1200, NULL);
    ok(cc->state.bbr.persistent_events == 1 && cc->cwnd == 4800);
    quicly_bbr_packet_t packets[2] = {{.times = {0, 0, 0}, .meta = meta[0]->data.bbr_meta},
                                      {.times = {0, 0, 0}, .meta = meta[1]->data.bbr_meta}};
    quicly_bbr_begin_ack(cc, 3000);
    quicly_bbr_packet_acked(cc, packets, 0, 0, 3000);
    ok(cc->num_loss_episodes_undone == 0 && cc->cwnd == 4800);
    quicly_bbr_packet_acked(cc, packets + 1, 1, 1000, 3000);
    ok(cc->num_loss_episodes_undone == 1 && cc->cwnd >= initial);
    quicly_bbr_packet_acked(cc, packets + 1, 1, 1000, 3001);
    ok(cc->num_loss_episodes_undone == 1);
    quicly_loss_dispose(loss);
}

static void bbr_test_detected_loss(quicly_loss_t *loss, const quicly_sent_packet_t *packet, int is_time_threshold)
{
    (void)is_time_threshold;
    quicly_path_recovery_t *recovery = (void *)((char *)loss - offsetof(quicly_path_recovery_t, loss));
    quicly_path_space_t *ps = recovery->path_space;
    quicly_sent_t *meta = quicly_sentmap_find_frame(loss->on_loss_iter, on_ack_bbr_meta);
    ok(meta != NULL);
    quicly_bbr_packet_lost(&ps->recovery->cc, &meta->data.bbr_meta, packet->packet_number, packet->sent_at,
                           (uint32_t)loss->sentmap.bytes_in_flight, ps->conn->stash.now_double);
    ps->recovery->cc.type->cc_on_lost(&ps->recovery->cc, loss, packet->cc_bytes_in_flight, packet->packet_number,
                                      ps->recovery->packet_number, (int64_t)ps->conn->stash.now_double, 1200);
}

static void test_bbr_persistent_expiration(void)
{
    quicly_cc_conf_t conf = {
        .init_cc = &quicly_cc_bbr_init,
        .initcwnd_packets = 100,
        .bbr_probe_rtt_interval_ms = QUICLY_BBR_DEFAULT_PROBE_RTT_INTERVAL_MS,
    };
    uint16_t delay = 25;
    uint8_t exponent = 3;
    for (int scenario = 0; scenario != 6; ++scenario) {
        quicly_conn_t conn = {0};
        quicly_path_space_t ps;
        quicly_path_recovery_t recovery = {.path_space = &ps};
        ps = (quicly_path_space_t){.recovery = &recovery, .conn = &conn};
        quicly_cc_bbr_init.cb(&quicly_cc_bbr_init, &ps.recovery->cc, &conf, 1200, 0);
        quicly_bbr_configure(&ps.recovery->cc, 1200, 100, 0, 0);
        quicly_loss_init(&ps.recovery->loss, &quic_ctx.egress[0].loss, 100, &delay, &exponent);
        ps.recovery->loss.before_expire = before_sentmap_expire;
        ps.recovery->loss.rtt.latest = ps.recovery->loss.rtt.minimum = ps.recovery->loss.rtt.smoothed = 100;
        ps.recovery->loss.rtt.variance = 5;
        ps.recovery->cc.state.bbr.first_rtt_sample_ts = 0;
        if (scenario < 2) {
            bbr_record_test_packet(&ps, 0, 1, 1000, 0);
            bbr_record_test_packet(&ps, 1, 250, 0, 0);
            bbr_record_test_packet(&ps, 2, 500, 1000, 0);
            for (uint64_t pn = 3; pn != 40; ++pn)
                bbr_record_test_packet(&ps, pn, 800, 1000, 0);
            if (scenario == 1)
                bbr_ack_test_packet(&ps, 1, 850);
            conn.stash.now_double = 900;
            ps.recovery->loss.largest_acked_packet_plus1.all_ =
                ps.recovery->loss.largest_acked_packet_plus1.per_epoch[QUICLY_EPOCH_1RTT] = 4;
            ok(quicly_loss_detect_loss(&ps.recovery->loss, 900, delay, 1, bbr_test_detected_loss) == 0);
            check_bbr_persistent_congestion(&ps);
            ok(ps.recovery->cc.state.bbr.persistent_pending == (scenario == 0));
        } else if (scenario < 4) {
            for (uint64_t pn = 0; pn != 40; ++pn)
                bbr_record_test_packet(&ps, pn, pn == 0 ? 0 : (double)(1000 + pn), 1000, 0);
            conn.stash.now_double = 2000;
            ps.recovery->loss.largest_acked_packet_plus1.all_ =
                ps.recovery->loss.largest_acked_packet_plus1.per_epoch[QUICLY_EPOCH_1RTT] = 42;
            ok(quicly_loss_detect_loss(&ps.recovery->loss, 2000, delay, scenario == 3, bbr_test_detected_loss) == 0);
            check_bbr_persistent_congestion(&ps);
            ok(ps.recovery->cc.state.bbr.persistent_pending);
            ok(ps.recovery->loss.sentmap.num_packets == 40);
        } else {
            bbr_record_test_packet(&ps, 0, 0, 1000, 0);
            bbr_record_test_packet(&ps, 1, 100, 0, 0);
            if (scenario == 4)
                bbr_record_test_packet(&ps, 2, 1000, 1000, 0);
            bbr_lose_test_packet(&ps, 0, 1100);
            check_bbr_persistent_congestion(&ps);
            quicly_sentmap_iter_t iter;
            quicly_sentmap_init_iter(&ps.recovery->loss.sentmap, &iter);
            ok(quicly_sentmap_update(&ps.recovery->loss.sentmap, &iter, QUICLY_SENTMAP_EVENT_EXPIRED) == 0);
            ok(quicly_sentmap_update(&ps.recovery->loss.sentmap, &iter, QUICLY_SENTMAP_EVENT_EXPIRED) == 0);
            if (scenario == 5)
                bbr_record_test_packet(&ps, 2, 1200, 1000, 0);
            bbr_lose_test_packet(&ps, 2, 1300);
            check_bbr_persistent_congestion(&ps);
            ok(ps.recovery->cc.state.bbr.persistent_pending);
        }
        quicly_loss_dispose(&ps.recovery->loss);
    }
}

static void test_bbr_persistent_congestion(void)
{
    test_bbr_persistent_expiration();
    enum { SKIPPED, ACK_ONLY, ACKED_ACK_ONLY, MISSING, UNRESOLVED, OLD_GENERATION, ACKED_DATA };
    for (int kind = SKIPPED; kind <= ACKED_DATA; ++kind) {
        quicly_conn_t conn = {0};
        quicly_path_space_t ps;
        quicly_path_recovery_t recovery = {.path_space = &ps};
        ps = (quicly_path_space_t){.recovery = &recovery, .conn = &conn};
        quicly_cc_conf_t conf = {
            .init_cc = &quicly_cc_bbr_init,
            .initcwnd_packets = 100,
            .bbr_probe_rtt_interval_ms = QUICLY_BBR_DEFAULT_PROBE_RTT_INTERVAL_MS,
        };
        quicly_cc_bbr_init.cb(&quicly_cc_bbr_init, &ps.recovery->cc, &conf, 1200, 0);
        quicly_bbr_configure(&ps.recovery->cc, 1200, 100, 0, 0);
        uint16_t delay = 25;
        uint8_t exponent = 3;
        quicly_loss_init(&ps.recovery->loss, &quic_ctx.egress[0].loss, 100, &delay, &exponent);
        ps.recovery->loss.rtt.latest = ps.recovery->loss.rtt.minimum = ps.recovery->loss.rtt.smoothed = 100;
        ps.recovery->loss.rtt.variance = 5;
        ps.recovery->cc.state.bbr.first_rtt_sample_ts = 0;
        bbr_record_test_packet(&ps, 0, 0, 1000, 0);
        if (kind != MISSING)
            bbr_record_test_packet(&ps, 1, 500, kind >= UNRESOLVED ? 1000 : 0, kind == SKIPPED);
        bbr_record_test_packet(&ps, 2, 1000, 1000, 0);
        if (kind == ACKED_ACK_ONLY || kind == ACKED_DATA) {
            bbr_ack_test_packet(&ps, 1, 1500);
        } else if (kind == OLD_GENERATION) {
            bbr_lose_test_packet(&ps, 1, 1500);
            ps.recovery->cc.state.bbr.start_pn = 2;
        }
        bbr_lose_test_packet(&ps, 0, 2000);
        check_bbr_persistent_congestion(&ps);
        bbr_lose_test_packet(&ps, 2, 2000);
        check_bbr_persistent_congestion(&ps);
        int persistent = kind == SKIPPED || kind == ACK_ONLY;
        ok(ps.recovery->cc.state.bbr.persistent_pending == persistent);
        quicly_bbr_apply_persistent_congestion(&ps.recovery->cc);
        ok(ps.recovery->cc.state.bbr.persistent_events == (uint64_t)persistent);
        if (kind == UNRESOLVED) {
            bbr_lose_test_packet(&ps, 1, 2100);
            check_bbr_persistent_congestion(&ps);
            ok(ps.recovery->cc.state.bbr.persistent_pending);
            quicly_bbr_apply_persistent_congestion(&ps.recovery->cc);
            ok(ps.recovery->cc.state.bbr.persistent_events == 1);
            ps.recovery->cc.state.bbr.loss_scan_first_pn = 0;
            ps.recovery->cc.state.bbr.loss_scan_last_pn = 2;
            check_bbr_persistent_congestion(&ps);
            ok(!ps.recovery->cc.state.bbr.persistent_pending);
        }
        if (kind == ACK_ONLY || kind == UNRESOLVED) {
            bbr_ack_test_packet(&ps, 1, 2200);
            check_bbr_persistent_congestion(&ps);
            ok(ps.recovery->cc.state.bbr.loss_run_valid && ps.recovery->cc.state.bbr.loss_first_pn == 2);
            ok(!ps.recovery->cc.state.bbr.persistent_notified);
            bbr_record_test_packet(&ps, 3, 2300, 1000, 0);
            bbr_lose_test_packet(&ps, 3, 2400);
            check_bbr_persistent_congestion(&ps);
            ok(ps.recovery->cc.state.bbr.persistent_pending);
            quicly_bbr_apply_persistent_congestion(&ps.recovery->cc);
            ok(ps.recovery->cc.state.bbr.persistent_events == 2);
        }
        quicly_loss_dispose(&ps.recovery->loss);
    }

    /* exercise ACK-only success through the native ACK path */
    quicly_context_t saved = quic_ctx;
    int64_t saved_now = quic_now;
    quic_ctx.egress[0].cc.init_cc = &quicly_cc_bbr_init;
    quic_ctx.egress[0].cc.initcwnd_packets = 100;
    quic_ctx.egress[0].pacing = 1;
    for (int ack_middle = 0; ack_middle != 2; ++ack_middle) {
        quicly_conn_t *client, *server;
        setup_multipath_scheduling_peers(&client, &server, &test_round_robin_path_scheduler);
        quicly_path_space_t *ps = client->path_spaces[0];
        uint64_t pn = ps->recovery->packet_number, events = ps->recovery->cc.state.bbr.persistent_events;
        double sent_at = (double)quic_now;
        bbr_record_test_packet(ps, pn, sent_at, 1000, 0);
        bbr_record_test_packet(ps, pn + 1, sent_at + 500, 0, 0);
        bbr_record_test_packet(ps, pn + 2, sent_at + 1000, 1000, 0);
        bbr_record_test_packet(ps, pn + 3, sent_at + 1900, 0, 0);
        ps->recovery->last_retransmittable_sent_at[QUICLY_EPOCH_1RTT] = sent_at + 1000;
        ps->recovery->loss.rtt.latest = ps->recovery->loss.rtt.minimum = ps->recovery->loss.rtt.smoothed = 100;
        ps->recovery->loss.rtt.variance = 5;
        quic_now += 2000;
        lock_now(client, 0);
        quicly_ack_frame_t ack = {
            .largest_acknowledged = pn + 3,
            .smallest_acknowledged = pn + (ack_middle ? 1 : 3),
            .ack_block_lengths = {1, 1},
            .gaps = {1},
            .num_gaps = (size_t)ack_middle,
        };
        struct st_quicly_handle_payload_state_t state = {.epoch = QUICLY_EPOCH_1RTT, .frame_type = QUICLY_FRAME_TYPE_ACK};
        ok(process_ack_frame_core(client, &state, ps->path_id, &ack) == 0);
        ok(ps->recovery->cc.state.bbr.persistent_events == events + (uint64_t)!ack_middle);
        if (!ack_middle) {
            ack = (quicly_ack_frame_t){.largest_acknowledged = pn + 1, .smallest_acknowledged = pn + 1, .ack_block_lengths = {1}};
            ok(process_ack_frame_core(client, &state, ps->path_id, &ack) == 0);
            ok(ps->recovery->cc.state.bbr.loss_run_valid && ps->recovery->cc.state.bbr.loss_first_pn == pn + 2);
            ok(!ps->recovery->cc.state.bbr.persistent_notified);
        }
        unlock_now(client);
        quicly_free(client);
        quicly_free(server);
        quicly_free_default_cid_encryptor(quic_ctx.cid_encryptor);
    }
    quic_ctx = saved;
    quic_now = saved_now;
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
                ok(current->recovery->cc.state.bbr.start_pn == current->recovery->packet_number);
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
        .bbr_probe_rtt_interval_ms = QUICLY_BBR_DEFAULT_PROBE_RTT_INTERVAL_MS,
    };
    quicly_cc_bbr_init.cb(&quicly_cc_bbr_init, &cc, &conf, 1200, 0);
    quicly_bbr_configure(&cc, 1200, 100, 0, 0);
    quicly_loss_t loss;
    uint16_t delay = 25;
    uint8_t exponent = 3;
    quicly_loss_init(&loss, &quic_ctx.egress[0].loss, 100, &delay, &exponent);
    loss.rtt.latest = loss.rtt.minimum = loss.rtt.smoothed = 100;
    quicly_cc_bbr_t *b = &cc.state.bbr;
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

    /* do_send expands send_window when idle restart exits probe_rtt, while a no-op send leaves probe_rtt untouched */
    quicly_context_t saved = quic_ctx;
    int64_t saved_now = quic_now;
    quic_ctx.egress[0].cc.init_cc = &quicly_cc_bbr_init;
    quic_ctx.egress[0].cc.initcwnd_packets = 100;
    quic_ctx.egress[0].pacing = 1;
    quicly_conn_t *client, *server;
    setup_multipath_scheduling_peers(&client, &server, &test_round_robin_path_scheduler);
    quicly_path_space_t *primary = client->path_spaces[0];
    quicly_cc_bbr_t *pb = &primary->recovery->cc.state.bbr;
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
    pb = &primary->recovery->cc.state.bbr;
    uint16_t mtu = primary->recovery->max_udp_payload_size;
    struct iovec batch_dgrams[48];
    uint8_t batch_buf[65536], large_burst[50000];
    memset(large_burst, 0x6b, sizeof(large_burst));

    /* probe_bw_up (1.25x) drops to 1.0x for the first batch out of idle */
    quic_now += 500;
    pb->state = QUICLY_BBR_STATE_PROBE_BW_UP;
    pb->full_bw_reached = 1;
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

static void test_bbr_configuration(void)
{
    quicly_context_t ctx = quic_ctx;
    ctx.egress[0].cc.init_cc = &quicly_cc_bbr_init;
    for (size_t i = 0; i != 2; ++i) {
        ctx.egress[0].pacing = i != 0;
        ctx.egress[0].ecn = i == 0 ? QUICLY_ECN_MODE_CLASSIC : QUICLY_ECN_MODE_L4S;
        quicly_conn_t *conn = NULL;
        ok(quicly_connect(&conn, &ctx, "example.com", &fake_address.sa, NULL, new_master_id(), ptls_iovec_init(NULL, 0), NULL, NULL,
                          NULL) != 0);
        ok(conn == NULL);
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
        bbr_record_test_packet(primary, base_pn + i, client->stash.now_double, 1200, 0);
    primary->recovery->last_retransmittable_sent_at[QUICLY_EPOCH_1RTT] = client->stash.now_double;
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
    ok(cc_ack_line != NULL && loss_line != NULL && ack_line != NULL);
    char expected[128];
    snprintf(expected, sizeof(expected), "\"cwnd\":%" PRIu32, pre_ack_cwnd);
    ok(cc_ack_line != NULL && strstr(cc_ack_line, expected) != NULL);
    ok(loss_line != NULL && strstr(loss_line, "\"event\":\"loss\"") != NULL);
    snprintf(expected, sizeof(expected), "\"cwnd\":%" PRIu32, post_ack_cwnd);
    ok(ack_line != NULL && strstr(ack_line, expected) != NULL);
    ok(ack_line != NULL && strstr(ack_line, "\"bytes_acked\":1200,\"bytes_lost\":2400") != NULL);
    ok(ack_line != NULL && strstr(ack_line, "\"inflight\":2400") != NULL);
    ok(ack_line != NULL && strstr(ack_line, "\"round_start\":true") != NULL);
    snprintf(expected, sizeof(expected), "\"time\":%" PRId64, quic_now);
    ok(strstr(logbuf, expected) != NULL);

    quic_now += 5;
    lock_now(client, 0);
    uint64_t ack_only_pn = primary->recovery->packet_number;
    bbr_record_test_packet(primary, ack_only_pn, client->stash.now_double, 0, 0);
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
    ok(!primary->recovery->cc.state.bbr.round_start);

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
    drain_bbr_log_pipe(pipefd[0], logbuf, sizeof(logbuf));

    quic_now += 20;
    lock_now(client, 0);
    uint64_t pc_pn = primary->recovery->packet_number;
    bbr_record_test_packet(primary, pc_pn, client->stash.now_double, 1200, 0);
    unlock_now(client);
    quic_now += 3000;
    lock_now(client, 0);
    for (size_t i = 1; i <= 4; ++i)
        bbr_record_test_packet(primary, pc_pn + i, client->stash.now_double, 1200, 0);
    primary->recovery->last_retransmittable_sent_at[QUICLY_EPOCH_1RTT] = client->stash.now_double;
    unlock_now(client);
    quic_now += 20;
    lock_now(client, 0);
    quicly_ack_frame_t pc_ack = {.largest_acknowledged = pc_pn + 4, .smallest_acknowledged = pc_pn + 4, .ack_block_lengths = {1}};
    ok(process_ack_frame_core(client, &state, primary->path_id, &pc_ack) == 0);
    unlock_now(client);
    len = drain_bbr_log_pipe(pipefd[0], logbuf, sizeof(logbuf));
    ok(len != 0);
    char *pc_line = strstr(logbuf, "\"event\":\"persistent_congestion\"");
    char *pc_ack_line = pc_line != NULL ? strstr(pc_line + 1, "\"event\":\"ack\"") : NULL;
    ok(pc_line != NULL && pc_ack_line != NULL && strstr(pc_line, "\"in_recovery\":false") != NULL);

    quicly_sentmap_init_iter(&primary->recovery->loss.sentmap, &iter);
    while (quicly_sentmap_get(&iter)->packet_number != UINT64_MAX)
        ok(quicly_sentmap_update(&primary->recovery->loss.sentmap, &iter, QUICLY_SENTMAP_EVENT_EXPIRED) == 0);
    ok(primary->recovery->loss.sentmap.bytes_in_flight == 0);
    primary->recovery->loss.alarm_at = INT64_MAX;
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
    log_bbr_event(client, primary, QUICLY_BBR_LOG_ACK, 0, 0, 0);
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
