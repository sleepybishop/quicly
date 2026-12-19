/* native accounting and controller transition regressions for BBRv3 */

static size_t bbr_drop_transmit(quicly_conn_t *src)
{
    quicly_address_t destaddr, srcaddr;
    struct iovec datagrams[32];
    uint8_t datagramsbuf[PTLS_ELEMENTSOF(datagrams) * quicly_get_context(src)->transport_params.max_udp_payload_size];
    size_t num_datagrams = PTLS_ELEMENTSOF(datagrams);
    ok(quicly_send(src, &destaddr, &srcaddr, datagrams, &num_datagrams, datagramsbuf, sizeof(datagramsbuf)) == 0);
    return num_datagrams;
}

static void bbr_deliver_datagrams(quicly_conn_t *dst, struct iovec *datagrams, size_t num_datagrams)
{
    quicly_decoded_packet_t decoded[64];
    size_t num_packets = decode_packets(decoded, datagrams, num_datagrams);
    for (size_t i = 0; i != num_packets; ++i) {
        quicly_error_t ret = quicly_receive(dst, NULL, &fake_address.sa, decoded + i);
        ok(ret == 0 || ret == QUICLY_ERROR_PACKET_IGNORED);
    }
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
    test_setup_connected_peers(&client, &server);
    ok(client->egress.cc.type == &quicly_cc_type_bbr);
    uint64_t initial_delivered = client->egress.cc.state.bbr.rst.delivered;
    uint8_t payload[200000];
    memset(payload, 0x6a, sizeof(payload));
    quicly_stream_t *stream;
    ok(quicly_open_stream(client, &stream, 0) == 0);
    ok(quicly_streambuf_egress_write(stream, payload, sizeof(payload)) == 0);
    quicly_stream_t *received = NULL;
    for (size_t i = 0; i < 5000; ++i) {
        ++quic_now;
        transmit(client, server);
        ++quic_now; /* bandwidth samples require a nonzero send-to-ACK interval */
        transmit(server, client);
        received = quicly_get_stream(server, stream->stream_id);
        if (received != NULL && quicly_streambuf_ingress_get(received).len == sizeof(payload) &&
            client->egress.loss.sentmap.bytes_in_flight == 0)
            break;
    }
    ok(received != NULL && quicly_streambuf_ingress_get(received).len == sizeof(payload));
    if (received != NULL && quicly_streambuf_ingress_get(received).len == sizeof(payload))
        ok(memcmp(quicly_streambuf_ingress_get(received).base, payload, sizeof(payload)) == 0);
    ok(client->egress.cc.state.bbr.rst.delivered > initial_delivered + sizeof(payload));
    ok(client->egress.cc.state.bbr.max_bw != 0);
    ok(client->egress.cc.state.bbr.rst.delivered == client->super.stats.num_bytes.ack_received);
    ok(client->egress.cc.state.bbr.pacing_interval_m != 0);

    /* classic ECN reduces the model once per recovery flight and exits Startup / ProbeBW_UP */
    client->egress.cc.cwnd = client->egress.cc.state.bbr.cwnd = 20000;
    client->egress.cc.state.bbr.state = QUICLY_BBR_STATE_STARTUP;
    client->egress.cc.state.bbr.full_bw_reached = 0;
    uint64_t next = client->egress.packet_number + 1;
    client->egress.cc.type->cc_on_lost(&client->egress.cc, &client->egress.loss, 0, next - 1, next, quic_now,
                                       client->egress.max_udp_payload_size);
    ok(client->egress.cc.cwnd == 14000 && client->egress.cc.state.bbr.prior_cwnd == 14000);
    ok(client->egress.cc.state.bbr.state == QUICLY_BBR_STATE_DRAIN && client->egress.cc.state.bbr.full_bw_reached);
    client->egress.cc.type->cc_on_lost(&client->egress.cc, &client->egress.loss, 0, next - 1, next, quic_now,
                                       client->egress.max_udp_payload_size);
    ok(client->egress.cc.cwnd == 14000 && client->egress.cc.num_ecn_loss_episodes == 1);
    client->egress.cc.state.bbr.state = QUICLY_BBR_STATE_PROBE_BW_UP;
    client->egress.cc.type->cc_on_lost(&client->egress.cc, &client->egress.loss, 0, next, next + 1, quic_now,
                                       client->egress.max_udp_payload_size);
    ok(client->egress.cc.state.bbr.state == QUICLY_BBR_STATE_PROBE_BW_DOWN);
    ok(client->egress.cc.state.bbr.prev_probe_too_high);

    /* ignore pre-switch BBR sentmap metadata when switching through another CC and back */
    uint64_t pre_switch_pn = client->egress.cc.state.bbr.start_pn;
    ok(quicly_streambuf_egress_write(stream, "probe", 5) == 0);
    ++quic_now;
    ok(bbr_drop_transmit(client) != 0);
    quicly_sentmap_iter_t old;
    quicly_sent_t *old_meta = NULL;
    quicly_sentmap_init_iter(&client->egress.loss.sentmap, &old);
    while (quicly_sentmap_get(&old)->packet_number != UINT64_MAX) {
        old_meta = quicly_sentmap_find_frame(&old, on_ack_bbr_meta);
        if (old_meta != NULL && quicly_sentmap_get(&old)->ack_eliciting)
            break;
        quicly_sentmap_skip(&old);
    }
    ok(old_meta != NULL);
    ok(quicly_set_cc(client, &quicly_cc_type_cubic) == 1);
    uint32_t initial_cwnd = client->egress.cc.cwnd_initial;
    ok(quicly_set_cc(client, &quicly_cc_type_bbr) == 1);
    ok(client->egress.cc.cwnd_initial == initial_cwnd && client->egress.cc.state.bbr.initial_cwnd == initial_cwnd);
    ok(client->egress.cc.state.bbr.start_pn > pre_switch_pn);
    if (old_meta != NULL) {
        lock_now(client, 0);
        quicly_bbr_begin_ack(&client->egress.cc, client->stash.now_double);
        ok(quicly_sentmap_update(&client->egress.loss.sentmap, &old, QUICLY_SENTMAP_EVENT_ACKED) == 0);
        ok(client->egress.cc.state.bbr.rst.delivered == 0);
        unlock_now(client);
    }
    ok(quicly_set_cc(client, &quicly_cc_type_pico) == 1);
    ok(quicly_set_cc(client, &quicly_cc_type_bbr) == 1);
    ok(quicly_set_cc(client, &quicly_cc_type_cubic_legacy) == 1);
    ok(quicly_set_cc(client, &quicly_cc_type_bbr) == 1);
    uint64_t unchanged = client->egress.cc.state.bbr.start_pn;
    ok(quicly_set_cc(client, &quicly_cc_type_bbr) == 1);
    ok(client->egress.cc.state.bbr.start_pn == unchanged);

    quic_ctx.egress[0].ecn = QUICLY_ECN_MODE_L4S;
    ok(quicly_set_cc(client, &quicly_cc_type_bbr) == 0);
    quic_ctx.egress[0].ecn = saved.egress[0].ecn;
    ok(quicly_set_cc(client, &quicly_cc_type_cubic) == 1);

    struct st_quicly_cc_type_t custom = quicly_cc_type_cubic;
    custom.name = "custom";
    client->egress.cc.type = &custom;
    ok(quicly_set_cc(client, &quicly_cc_type_bbr) == 0);
    ok(client->egress.cc.type == &custom);
    client->egress.cc.type = &quicly_cc_type_cubic;
    quicly_pacer_t *pacer = client->egress.pacer;
    client->egress.pacer = NULL;
    ok(quicly_set_cc(client, &quicly_cc_type_bbr) == 0);
    /* a custom wrapper whose cc_switch installs BBR must also be validated and configured */
    struct st_quicly_cc_type_t bbr_wrapper = quicly_cc_type_cubic;
    bbr_wrapper.name = "bbr-wrapper";
    bbr_wrapper.cc_switch = quicly_cc_type_bbr.cc_switch;
    ok(quicly_set_cc(client, &bbr_wrapper) == 0);
    ok(client->egress.cc.type == &quicly_cc_type_cubic);
    client->egress.pacer = pacer;
    quic_ctx.egress[0].ecn = QUICLY_ECN_MODE_L4S;
    ok(quicly_set_cc(client, &bbr_wrapper) == 0);
    ok(client->egress.cc.type == &quicly_cc_type_cubic);
    quic_ctx.egress[0].ecn = saved.egress[0].ecn;
    ok(quicly_set_cc(client, &bbr_wrapper) == 1);
    ok(client->egress.cc.type == &quicly_cc_type_bbr);
    ok(client->egress.cc.state.bbr.start_pn == client->egress.packet_number);
    ok(client->egress.loss.persistent_congestion.enabled == 1);

    /* After a CE episode, only a batch beyond the rounded send quantum restores the normal burst allowance. */
    quicly_cc_bbr_t *model = &client->egress.cc.state.bbr;
    model->full_bw_reached = 1;
    model->send_quantum = 2 * model->mtu;
    model->extra_acked = model->send_quantum + model->mtu;
    ok(!limit_pacer_burst_to_one_msec(client));
    model->ecn_recovery_end = 1;
    ok(limit_pacer_burst_to_one_msec(client));
    ++model->extra_acked;
    ok(!limit_pacer_burst_to_one_msec(client));

    ok(quicly_set_cc(client, &quicly_cc_type_cubic) == 1);
    ok(client->egress.loss.persistent_congestion.enabled == 0);

    /* application-limited sends mark the final flight's sentmap snapshots */
    ok(quicly_set_cc(client, &quicly_cc_type_bbr) == 1);
    client->egress.cc.state.bbr.rst.app_limited = 0;
    uint8_t small_dg[64] = {0x42};
    ptls_iovec_t dg_vec = ptls_iovec_init(small_dg, sizeof(small_dg));
    quicly_send_datagram_frames(client, &dg_vec, 1);
    ++quic_now;
    ok(bbr_drop_transmit(client) != 0);
    ok(client->egress.cc.state.bbr.rst.app_limited != 0);
    quicly_sentmap_iter_t dg_iter;
    quicly_sent_t *dg_meta = NULL;
    quicly_sentmap_init_iter(&client->egress.loss.sentmap, &dg_iter);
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
    uint64_t data_pn = client->egress.packet_number++;
    quicly_bbr_packet_t sample;
    ok(quicly_bbr_packet_sent(&client->egress.cc, &sample, 1200, (uint32_t)client->egress.loss.sentmap.bytes_in_flight + 1200,
                              data_pn, data_sent_at));
    ok(quicly_sentmap_prepare(&client->egress.loss.sentmap, data_pn, data_sent_at, QUICLY_EPOCH_1RTT) == 0);
    quicly_sent_t *times = quicly_sentmap_allocate(&client->egress.loss.sentmap, on_ack_bbr_times);
    quicly_sent_t *meta = quicly_sentmap_allocate(&client->egress.loss.sentmap, on_ack_bbr_meta);
    ok(times != NULL && meta != NULL);
    times->data.bbr_times = sample.times;
    meta->data.bbr_meta = sample.meta;
    quicly_sentmap_commit(&client->egress.loss.sentmap, 1200, 0);
    client->egress.last_retransmittable_sent_at = data_sent_at;
    unlock_now(client);

    quic_now += 10;
    lock_now(client, 0);
    uint64_t ack_only_pn = client->egress.packet_number++;
    ok(quicly_sentmap_prepare(&client->egress.loss.sentmap, ack_only_pn, client->stash.now_double, QUICLY_EPOCH_1RTT) == 0);
    quicly_sentmap_commit(&client->egress.loss.sentmap, 0, 0);
    unlock_now(client);

    quic_now += 10;
    lock_now(client, 0);
    client->egress.loss.rtt.latest = client->egress.loss.rtt.minimum = client->egress.loss.rtt.smoothed = 10;
    quicly_cc_bbr_t *b = &client->egress.cc.state.bbr;
    b->min_rtt = b->probe_rtt_min_delay = UINT64_MAX;
    uint64_t delivered_before = b->rst.delivered;
    quicly_ranges_t ack_ranges;
    quicly_ranges_init(&ack_ranges);
    ok(quicly_ranges_add(&ack_ranges, data_pn, ack_only_pn + 1) == 0);
    ok(bbr_process_test_ack(client, &ack_ranges) == 0);
    quicly_ranges_clear(&ack_ranges);
    ok(b->rst.delivered == delivered_before + 1200);
    ok(b->ack_largest_sent_at == quicly_bbr_time(data_sent_at));
    ok(b->ack_rtt == 10 * QUICLY_BBR_MILLISECONDS);
    ok(b->latest_rtt == 10 * QUICLY_BBR_MILLISECONDS && b->min_rtt == 10 * QUICLY_BBR_MILLISECONDS);
    unlock_now(client);

    quicly_free(client);
    quicly_free(server);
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
    test_setup_connected_peers(&client, &server);

    /* an application call has no cached clock; starting at zero would expire ProbeRTT on the first ACK */
    ok(client->stash.lock_count == 0 && isnan(client->stash.now_double));
    ok(quicly_set_cc(client, &quicly_cc_type_bbr) == 1);
    uint64_t switched_at = quicly_bbr_time(quic_now + quic_now_submillisec);
    ok(client->egress.cc.state.bbr.probe_rtt_min_stamp == switched_at);
    ok(client->stash.lock_count == 0 && isnan(client->stash.now_double));

    quicly_stream_t *stream;
    ok(quicly_open_stream(client, &stream, 0) == 0);
    uint8_t payload[1000] = {0};
    ok(quicly_streambuf_egress_write(stream, payload, sizeof(payload)) == 0);
    for (size_t i = 0; i < 100 && client->egress.cc.state.bbr.rst.delivered == 0; ++i) {
        ++quic_now;
        transmit(client, server);
        transmit(server, client);
    }
    ok(client->egress.cc.state.bbr.rst.delivered != 0);
    ok(client->egress.cc.state.bbr.state == QUICLY_BBR_STATE_STARTUP);
    ok(!client->egress.cc.state.bbr.probe_rtt_expired);

    /* a switch from a protocol callback retains its caller's clock lock */
    ok(quicly_set_cc(client, &quicly_cc_type_cubic) == 1);
    lock_now(client, 0);
    double callback_time = client->stash.now_double;
    quic_now += 100;
    ok(quicly_set_cc(client, &quicly_cc_type_bbr) == 1);
    ok(client->stash.lock_count == 1 && client->stash.now_double == callback_time);
    ok(client->egress.cc.state.bbr.probe_rtt_min_stamp == quicly_bbr_time(callback_time));
    unlock_now(client);
    ok(client->stash.lock_count == 0 && isnan(client->stash.now_double));

    /* a rejected switch leaves both the model and the caller's clock intact */
    ok(quicly_set_cc(client, &quicly_cc_type_cubic) == 1);
    struct st_quicly_cc_type_t custom = quicly_cc_type_cubic;
    custom.name = "custom";
    client->egress.cc.type = &custom;
    uint32_t cwnd = client->egress.cc.cwnd;
    lock_now(client, 0);
    callback_time = client->stash.now_double;
    ok(quicly_set_cc(client, &quicly_cc_type_bbr) == 0);
    ok(client->egress.cc.type == &custom && client->egress.cc.cwnd == cwnd);
    ok(client->stash.lock_count == 1 && client->stash.now_double == callback_time);
    unlock_now(client);
    client->egress.cc.type = &quicly_cc_type_cubic;

    quicly_free(client);
    quicly_free(server);
    quic_ctx = saved;
    quic_now = saved_now;
}

static quicly_sent_t *bbr_record_test_packet(quicly_conn_t *conn, uint64_t pn, double sent_at, uint16_t bytes)
{
    quicly_bbr_packet_t sample;
    if (bytes != 0)
        ok(quicly_bbr_packet_sent(&conn->egress.cc, &sample, bytes, (uint32_t)conn->egress.loss.sentmap.bytes_in_flight + bytes, pn,
                                  sent_at));
    ok(quicly_sentmap_prepare(&conn->egress.loss.sentmap, pn, sent_at, QUICLY_EPOCH_1RTT) == 0);
    quicly_sent_t *meta = NULL;
    if (bytes != 0) {
        quicly_sent_t *times = quicly_sentmap_allocate(&conn->egress.loss.sentmap, on_ack_bbr_times);
        meta = quicly_sentmap_allocate(&conn->egress.loss.sentmap, on_ack_bbr_meta);
        ok(times != NULL && meta != NULL);
        times->data.bbr_times = sample.times;
        meta->data.bbr_meta = sample.meta;
    }
    quicly_sentmap_commit(&conn->egress.loss.sentmap, bytes, 0);
    conn->egress.packet_number = pn + 1;
    return meta;
}

static void bbr_lose_test_packet(quicly_conn_t *conn, uint64_t pn, double now)
{
    quicly_sentmap_iter_t iter;
    quicly_sentmap_init_iter(&conn->egress.loss.sentmap, &iter);
    while (quicly_sentmap_get(&iter)->packet_number < pn)
        quicly_sentmap_skip(&iter);
    const quicly_sent_packet_t *packet = quicly_sentmap_get(&iter);
    ok(packet->packet_number == pn && packet->cc_bytes_in_flight != 0);
    quicly_sent_t *meta = quicly_sentmap_find_frame(&iter, on_ack_bbr_meta);
    ok(meta != NULL);
    quicly_bbr_packet_lost(&conn->egress.cc, &meta->data.bbr_meta, pn, packet->sent_at,
                           (uint32_t)conn->egress.loss.sentmap.bytes_in_flight, now);
    conn->egress.cc.type->cc_on_lost(&conn->egress.cc, &conn->egress.loss, packet->cc_bytes_in_flight, pn,
                                     conn->egress.packet_number, (int64_t)now, 1200);
    ok(quicly_sentmap_update(&conn->egress.loss.sentmap, &iter, QUICLY_SENTMAP_EVENT_LOST) == 0);
}

static void bbr_ack_test_packet(quicly_conn_t *conn, uint64_t pn, int64_t now, uint64_t ce_count)
{
    quicly_ranges_t ranges;
    quicly_ranges_init(&ranges);
    ok(quicly_ranges_add(&ranges, pn, pn + 1) == 0);
    quic_now = now;
    lock_now(conn, 0);
    ok(bbr_process_test_ack_with_ce(conn, &ranges, ce_count) == 0);
    unlock_now(conn);
    quicly_ranges_clear(&ranges);
}

static void test_bbr_ecn_episode_undo(void)
{
    quicly_context_t saved = quic_ctx;
    int64_t saved_now = quic_now;
    quic_ctx.egress[0].cc.init_cc = &quicly_cc_bbr_init;
    quic_ctx.egress[0].pacing = 1;
    quicly_conn_t *client, *server;
    test_setup_connected_peers(&client, &server);
    client->egress.ecn.state = QUICLY_ECN_ON;
    quicly_cc_t *cc = &client->egress.cc;
    uint64_t pn = client->egress.packet_number;
    int64_t start = quic_now;
    uint32_t episodes = cc->num_loss_episodes, ecn_only = cc->num_ecn_loss_episodes, undone = cc->num_loss_episodes_undone;

    /* A spurious loss inside a CE-only episode temporarily changes its classification. */
    bbr_record_test_packet(client, pn, start + 10, 1200);
    bbr_record_test_packet(client, pn + 1, start + 11, 1200);
    bbr_ack_test_packet(client, pn, start + 100, 1);
    ok(cc->num_loss_episodes == episodes + 1 && cc->num_ecn_loss_episodes == ecn_only + 1 && cc->recovery_end == pn + 2);
    bbr_record_test_packet(client, pn + 2, start + 103, 1200);
    bbr_ack_test_packet(client, pn + 2, start + 342, 1);
    ok(cc->num_loss_episodes == episodes + 1 && cc->num_ecn_loss_episodes == ecn_only && !cc->episode_by_ecn);
    bbr_ack_test_packet(client, pn + 1, start + 343, 1);
    ok(cc->num_loss_episodes == episodes + 1 && cc->num_ecn_loss_episodes == ecn_only + 1 && cc->episode_by_ecn);
    ok(cc->recovery_end == pn + 2 && cc->num_loss_episodes_undone == undone);

    /* An ACK for an ACK-only packet detects loss without ending BBR's preceding CE recovery. */
    bbr_record_test_packet(client, pn + 3, start + 350, 1200);
    bbr_ack_test_packet(client, pn + 3, start + 450, 2);
    ok(cc->num_loss_episodes == episodes + 2 && cc->recovery_end == pn + 4);
    bbr_record_test_packet(client, pn + 4, start + 460, 1200);
    bbr_record_test_packet(client, pn + 5, start + 465, 0);
    bbr_record_test_packet(client, pn + 6, start + 470, 1200);
    bbr_ack_test_packet(client, pn + 5, start + 750, 2);
    ok(cc->num_loss_episodes == episodes + 3 && cc->recovery_end == pn + 7 && cc->state.bbr.in_loss_recovery);
    bbr_ack_test_packet(client, pn + 4, start + 751, 2);
    ok(cc->num_loss_episodes == episodes + 2 && cc->num_loss_episodes_undone == undone + 1);
    ok(cc->recovery_end == pn + 4 && cc->episode_by_ecn);

    /* The still-outstanding packet starts a fresh loss episode when its loss is confirmed. */
    bbr_record_test_packet(client, pn + 7, start + 760, 1200);
    bbr_ack_test_packet(client, pn + 7, start + 870, 2);
    ok(cc->num_loss_episodes == episodes + 3 && cc->num_ecn_loss_episodes == ecn_only + 2 && !cc->episode_by_ecn);
    quicly_free(client);
    quicly_free(server);
    quic_ctx = saved;
    quic_now = saved_now;
}

static void test_bbr_congestion_and_undo(void)
{
    quicly_conn_t conn = {0};
    quicly_cc_t *cc = &conn.egress.cc;
    quicly_loss_t *loss = &conn.egress.loss;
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
    loss->persistent_congestion.first_rtt_sample_pn = 0;
    uint32_t initial = cc->cwnd;
    quicly_sent_t *meta[2];
    meta[0] = bbr_record_test_packet(&conn, 0, 0, 1000);
    meta[1] = bbr_record_test_packet(&conn, 1, 1000, 1000);
    bbr_lose_test_packet(&conn, 0, 2000);
    bbr_lose_test_packet(&conn, 1, 2000);
    cc->type->cc_on_persistent_congestion(cc, loss, 2000, 1200);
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

    subtest("ecn-episode-undo", test_bbr_ecn_episode_undo);
}

static void test_bbr_persistent_congestion(void)
{
    /* exercise persistent congestion through the native loss detection and ACK path */
    quicly_context_t saved = quic_ctx;
    int64_t saved_now = quic_now;
    quic_ctx.egress[0].cc.init_cc = &quicly_cc_bbr_init;
    quic_ctx.egress[0].cc.initcwnd_packets = 100;
    quic_ctx.egress[0].pacing = 1;
    for (int scenario = 0; scenario != 3; ++scenario) {
        int ack_middle = scenario == 1, with_ce = scenario == 2;
        quicly_conn_t *client, *server;
        test_setup_connected_peers(&client, &server);
        quicly_cc_t *cc = &client->egress.cc;
        quicly_cc_bbr_t *bbr = &cc->state.bbr;
        uint64_t cwnd_before = cc->cwnd;
        uint32_t episodes_before = cc->num_loss_episodes, ecn_episodes_before = cc->num_ecn_loss_episodes;
        if (with_ce)
            client->egress.ecn.state = QUICLY_ECN_ON;
        uint64_t pn = client->egress.packet_number, events = client->egress.cc.state.bbr.persistent_events;
        double sent_at = (double)quic_now;
        bbr_record_test_packet(client, pn, sent_at, 1000);
        bbr_record_test_packet(client, pn + 1, sent_at + 500, 0);
        bbr_record_test_packet(client, pn + 2, sent_at + 1000, 1000);
        bbr_record_test_packet(client, pn + 3, sent_at + 1900, 0);
        client->egress.last_retransmittable_sent_at = sent_at + 1000;
        client->egress.loss.rtt.latest = client->egress.loss.rtt.minimum = client->egress.loss.rtt.smoothed = 100;
        client->egress.loss.rtt.variance = 5;
        quic_now += 2000;
        lock_now(client, 0);
        quicly_ranges_t ack_ranges;
        quicly_ranges_init(&ack_ranges);
        if (ack_middle)
            ok(quicly_ranges_add(&ack_ranges, pn + 1, pn + 2) == 0);
        ok(quicly_ranges_add(&ack_ranges, pn + 3, pn + 4) == 0);
        ok(bbr_process_test_ack_with_ce(client, &ack_ranges, with_ce) == 0);
        quicly_ranges_clear(&ack_ranges);
        ok(client->egress.cc.state.bbr.persistent_events == events + (uint64_t)!ack_middle);
        unlock_now(client);
        if (!ack_middle) {
            uint32_t reduced_cwnd = client->egress.cc.cwnd;
            uint32_t undone = client->egress.cc.num_loss_episodes_undone;
            uint64_t ecn_cap = bbr->ecn_cwnd, ecn_bw = bbr->ecn_bw;
            ok(reduced_cwnd == 4 * client->egress.max_udp_payload_size);
            if (with_ce) {
                ok(ecn_cap == cwnd_before * 7 / 10 && ecn_bw != UINT64_MAX);
                ok(bbr->full_bw_reached && cc->num_loss_episodes == episodes_before + 1);
            }
            ++quic_now;
            lock_now(client, 0);
            ok(quicly_ranges_add(&ack_ranges, pn, pn + 1) == 0);
            ok(quicly_ranges_add(&ack_ranges, pn + 2, pn + 3) == 0);
            ok(bbr_process_test_ack(client, &ack_ranges) == 0);
            quicly_ranges_clear(&ack_ranges);
            unlock_now(client);
            ok(client->egress.cc.num_loss_episodes_undone == undone + 1 && client->egress.cc.cwnd > reduced_cwnd + 2000);
            if (with_ce) {
                ok(bbr->ecn_cwnd == ecn_cap && bbr->ecn_bw == ecn_bw && cc->cwnd <= ecn_cap && bbr->full_bw_reached);
                ok(cc->num_loss_episodes == episodes_before + 1 && cc->num_ecn_loss_episodes == ecn_episodes_before + 1);
            }
        }
        quicly_free(client);
        quicly_free(server);
    }

    /* a late ACK for a packet expired during init_acks_iter still suppresses persistent congestion */
    {
        quicly_conn_t *client, *server;
        test_setup_connected_peers(&client, &server);
        uint64_t pn = client->egress.packet_number, events = client->egress.cc.state.bbr.persistent_events;
        double sent_at = (double)quic_now;
        client->egress.loss.rtt.latest = client->egress.loss.rtt.minimum = client->egress.loss.rtt.smoothed = 20;
        client->egress.loss.rtt.variance = 5;
        bbr_record_test_packet(client, pn, sent_at, 1000);
        bbr_record_test_packet(client, pn + 1, sent_at + 1, 1000);
        bbr_lose_test_packet(client, pn, sent_at + 40);
        bbr_lose_test_packet(client, pn + 1, sent_at + 40);
        for (uint64_t i = 2; i <= 38; ++i)
            bbr_record_test_packet(client, pn + i, sent_at + 600 + (double)i, 1000);
        client->egress.last_retransmittable_sent_at = sent_at + 638;
        quic_now += 700;
        lock_now(client, 0);
        quicly_ranges_t ack_ranges;
        quicly_ranges_init(&ack_ranges);
        ok(quicly_ranges_add(&ack_ranges, pn + 1, pn + 2) == 0);
        ok(quicly_ranges_add(&ack_ranges, pn + 38, pn + 39) == 0);
        ok(bbr_process_test_ack(client, &ack_ranges) == 0);
        quicly_ranges_clear(&ack_ranges);
        ok(client->egress.cc.state.bbr.persistent_events == events);
        unlock_now(client);
        quicly_free(client);
        quicly_free(server);
    }

    /* A genuine persistent-congestion interval in the next loss round survives undo of a separate, earlier loss. */
    {
        quicly_conn_t *client, *server;
        test_setup_connected_peers(&client, &server);
        quicly_cc_t *cc = &client->egress.cc;
        uint64_t pn = client->egress.packet_number;
        double sent_at = (double)quic_now;
        client->egress.loss.rtt.latest = client->egress.loss.rtt.minimum = client->egress.loss.rtt.smoothed = 100;
        client->egress.loss.rtt.variance = 5;
        for (uint64_t i = 0; i <= 3; ++i)
            bbr_record_test_packet(client, pn + i, sent_at + i, i == 0 ? 1200 : 0);
        client->egress.last_retransmittable_sent_at = sent_at;
        quic_now = sent_at + 105;
        lock_now(client, 0);
        quicly_ranges_t ack_ranges;
        quicly_ranges_init(&ack_ranges);
        ok(quicly_ranges_add(&ack_ranges, pn + 3, pn + 4) == 0);
        ok(bbr_process_test_ack(client, &ack_ranges) == 0);
        quicly_ranges_clear(&ack_ranges);
        unlock_now(client);
        ok(cc->state.bbr.undo_pending == 1 && cc->state.bbr.persistent_events == 0);

        for (uint64_t i = 4; i <= 14; ++i)
            bbr_record_test_packet(client, pn + i, sent_at + (i < 8 ? 120 : 700) + i, i <= 11 ? 1200 : 0);
        client->egress.last_retransmittable_sent_at = sent_at + 711;
        quic_now = sent_at + 855;
        lock_now(client, 0);
        ok(quicly_ranges_add(&ack_ranges, pn + 14, pn + 15) == 0);
        ok(bbr_process_test_ack(client, &ack_ranges) == 0);
        quicly_ranges_clear(&ack_ranges);
        unlock_now(client);
        ok(cc->state.bbr.persistent_events == 1 && cc->cwnd == 4 * client->egress.max_udp_payload_size);
        uint32_t reduced_cwnd = cc->cwnd;
        quic_now = sent_at + 856;
        lock_now(client, 0);
        ok(quicly_ranges_add(&ack_ranges, pn, pn + 1) == 0);
        ok(bbr_process_test_ack(client, &ack_ranges) == 0);
        quicly_ranges_clear(&ack_ranges);
        unlock_now(client);
        ok(cc->state.bbr.undo_pending == 0 && cc->num_loss_episodes_undone == 1);
        ok(cc->cwnd <= reduced_cwnd + 1200);
        quicly_free(client);
        quicly_free(server);
    }

    /* controllers without cc_on_persistent_congestion do not allocate ACK history on out-of-order ACKs */
    {
        quic_ctx.egress[0].cc.init_cc = &quicly_cc_cubic_init;
        quicly_conn_t *client, *server;
        test_setup_connected_peers(&client, &server);
        uint64_t pn = client->egress.packet_number;
        double sent_at = (double)quic_now;
        for (uint64_t i = 0; i < 4; ++i) {
            ok(quicly_sentmap_prepare(&client->egress.loss.sentmap, pn + i, sent_at + (double)i, QUICLY_EPOCH_1RTT) == 0);
            quicly_sentmap_commit(&client->egress.loss.sentmap, 1000, 0);
        }
        client->egress.packet_number = pn + 4;
        client->egress.last_retransmittable_sent_at = sent_at + 3;
        quic_now += 20;
        lock_now(client, 0);
        quicly_ranges_t ack_ranges;
        quicly_ranges_init(&ack_ranges);
        ok(quicly_ranges_add(&ack_ranges, pn + 2, pn + 4) == 0);
        ok(bbr_process_test_ack(client, &ack_ranges) == 0);
        quicly_ranges_clear(&ack_ranges);
        ok(client->egress.loss.persistent_congestion.acked_packets.num_ranges == 0);
        unlock_now(client);
        quicly_free(client);
        quicly_free(server);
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

static quicly_error_t bbr_close_after_send_in_scheduler(quicly_stream_scheduler_t *self, quicly_conn_t *conn,
                                                        quicly_send_context_t *s)
{
    struct st_bbr_idle_switch_scheduler_t *sched = (void *)self;
    quicly_error_t ret = quicly_default_stream_scheduler.do_send(&quicly_default_stream_scheduler, conn, s);
    if (ret == 0 && !sched->called++) {
        if (s->target.first_byte_at != NULL)
            ok(commit_send_packet(conn, s, 0) == 0);
        ok(s->bbr_mark_block != NULL);
        ok(quicly_close(conn, 0, NULL) == 0);
    }
    return ret;
}

static void test_bbr_idle_switch(void)
{
    for (int switch_back = 0; switch_back != 2; ++switch_back) {
        quicly_conn_t *client, *server;
        test_setup_connected_peers(&client, &server);
        ok(client->egress.cc.type == &quicly_cc_type_bbr && client->egress.loss.sentmap.bytes_in_flight == 0);
        quicly_bbr_set_app_limited(&client->egress.cc, 0);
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
        ok(client->egress.cc.type == (switch_back ? &quicly_cc_type_bbr : &quicly_cc_type_cubic));
        if (switch_back)
            ok(client->egress.cc.state.bbr.start_pn == client->egress.packet_number);
        quic_ctx.stream_scheduler = original;
        quicly_free(client);
        quicly_free(server);
    }

    /* closing during do_send after committing a BBR packet invalidates the app-limited cursor without UAF */
    {
        quicly_conn_t *client, *server;
        test_setup_connected_peers(&client, &server);
        quicly_stream_t *stream;
        ok(quicly_open_stream(client, &stream, 0) == 0);
        uint8_t payload[2000];
        memset(payload, 0x33, sizeof(payload));
        ok(quicly_streambuf_egress_write(stream, payload, sizeof(payload)) == 0);
        quicly_stream_scheduler_t *original = quic_ctx.stream_scheduler;
        struct st_bbr_idle_switch_scheduler_t sched = {.super = *original};
        sched.super.do_send = bbr_close_after_send_in_scheduler;
        quic_ctx.stream_scheduler = &sched.super;
        quicly_address_t dest, src;
        struct iovec dgrams[10];
        uint8_t dgram_buf[15000];
        size_t num_dgrams = PTLS_ELEMENTSOF(dgrams);
        ok(quicly_send(client, &dest, &src, dgrams, &num_dgrams, dgram_buf, sizeof(dgram_buf)) == 0);
        ok(sched.called == 1 && client->super.state == QUICLY_STATE_CLOSING);
        quic_ctx.stream_scheduler = original;
        quicly_free(client);
        quicly_free(server);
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
    test_setup_connected_peers(&client, &server);
    quicly_cc_bbr_t *pb = &client->egress.cc.state.bbr;
    pb->state = QUICLY_BBR_STATE_PROBE_RTT;
    pb->full_bw_reached = 1;
    pb->bw = pb->max_bw = 10000000;
    pb->min_rtt = 10 * QUICLY_BBR_MILLISECONDS;
    pb->prior_cwnd = 60000;
    client->egress.cc.cwnd = pb->cwnd = 4800;
    quic_now += 1000;
    pb->probe_rtt_done_stamp = quicly_bbr_time((double)(quic_now - 10));
    quicly_bbr_set_app_limited(&client->egress.cc, 0);
    quicly_address_t dest, src;
    struct iovec dgrams[10];
    uint8_t dgram_buf[15000];
    size_t num_dgrams = PTLS_ELEMENTSOF(dgrams);
    ok(quicly_send(client, &dest, &src, dgrams, &num_dgrams, dgram_buf, sizeof(dgram_buf)) == 0);
    ok(num_dgrams == 0 && pb->state == QUICLY_BBR_STATE_PROBE_RTT && client->egress.cc.cwnd == 4800);

    quicly_stream_t *stream;
    ok(quicly_open_stream(client, &stream, 0) == 0);
    uint8_t burst[10000];
    memset(burst, 0x5a, sizeof(burst));
    ok(quicly_streambuf_egress_write(stream, burst, sizeof(burst)) == 0);
    num_dgrams = PTLS_ELEMENTSOF(dgrams);
    ok(quicly_send(client, &dest, &src, dgrams, &num_dgrams, dgram_buf, sizeof(dgram_buf)) == 0);
    ok(pb->state == QUICLY_BBR_STATE_PROBE_BW_CRUISE);
    ok(client->egress.cc.cwnd == 60000);
    ok(client->egress.loss.sentmap.bytes_in_flight > 4800);
    quicly_free(client);
    quicly_free(server);

    /* first send batch after idle uses the restarted pacing rate without mutating BBR on no-op sends */
    test_setup_connected_peers(&client, &server);
    pb = &client->egress.cc.state.bbr;
    uint16_t mtu = client->egress.max_udp_payload_size;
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
    client->egress.cc.cwnd = pb->cwnd = 60000;
    quicly_bbr_set_app_limited(&client->egress.cc, 0);
    uint64_t pre_idle_interval = pb->pacing_interval_m;
    uint32_t up_rate = quicly_bbr_pacing_rate(&client->egress.cc);
    uint32_t cruise_rate = quicly_bbr_effective_pacing_rate(&client->egress.cc, 0, (double)quic_now);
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
    ok(client->egress.loss.sentmap.bytes_in_flight == expected_1x_window);
    ok(quicly_bbr_pacing_rate(&client->egress.cc) == cruise_rate);
    bbr_deliver_datagrams(server, batch_dgrams, num_dgrams);
    for (size_t i = 0; i < 40 && client->egress.loss.sentmap.bytes_in_flight != 0; ++i) {
        ++quic_now;
        transmit(server, client);
        transmit(client, server);
    }
    ok(client->egress.loss.sentmap.bytes_in_flight == 0);

    /* probe_bw_down (0.90x) rises to 1.0x for the first batch out of idle */
    quic_now += 500;
    pb->state = QUICLY_BBR_STATE_PROBE_BW_DOWN;
    pb->full_bw_reached = 1;
    pb->bw = pb->max_bw = 36000000;
    pb->pacing_gain_h = 90;
    pb->pacing_interval_m = (QUICLY_BBR_SECONDS << 10) * 100 * 100 / 90 / pb->bw / 99;
    client->egress.cc.cwnd = pb->cwnd = 60000;
    quicly_bbr_set_app_limited(&client->egress.cc, 0);
    uint32_t down_rate = quicly_bbr_pacing_rate(&client->egress.cc);
    cruise_rate = quicly_bbr_effective_pacing_rate(&client->egress.cc, 0, (double)quic_now);
    ok(cruise_rate > down_rate);
    ok(quicly_streambuf_egress_write(stream, large_burst, sizeof(large_burst)) == 0);
    num_dgrams = PTLS_ELEMENTSOF(batch_dgrams);
    ok(quicly_send(client, &dest, &src, batch_dgrams, &num_dgrams, batch_buf, sizeof(batch_buf)) == 0);
    expected_1x_window = (uint64_t)((cruise_rate + mtu - 1) / mtu) * mtu;
    uint64_t stale_down_window = (uint64_t)((down_rate + mtu - 1) / mtu) * mtu;
    ok(expected_1x_window > stale_down_window);
    ok(client->egress.loss.sentmap.bytes_in_flight == expected_1x_window);
    bbr_deliver_datagrams(server, batch_dgrams, num_dgrams);
    for (size_t i = 0; i < 40 && client->egress.loss.sentmap.bytes_in_flight != 0; ++i) {
        ++quic_now;
        transmit(server, client);
        transmit(client, server);
    }
    ok(client->egress.loss.sentmap.bytes_in_flight == 0);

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
    client->egress.cc.cwnd = pb->cwnd = 4800;
    pb->probe_rtt_done_stamp = quicly_bbr_time((double)(base_now + 5));
    client->egress.pacer->at = base_now - 1;
    client->egress.pacer->bytes_sent = 50000;
    quicly_bbr_set_app_limited(&client->egress.cc, 0);
    ok(quicly_streambuf_egress_write(stream, large_burst, sizeof(large_burst)) == 0);
    int64_t expected_wakeup = base_now + 6;
    ok(quicly_get_first_timeout(client) == expected_wakeup);
    quic_now = base_now + 3;
    num_dgrams = PTLS_ELEMENTSOF(batch_dgrams);
    ok(quicly_send(client, &dest, &src, batch_dgrams, &num_dgrams, batch_buf, sizeof(batch_buf)) == 0);
    ok(num_dgrams == 0 && pb->state == QUICLY_BBR_STATE_PROBE_RTT);
    ok(quicly_get_first_timeout(client) == expected_wakeup);
    quic_now = expected_wakeup;
    uint32_t startup_rate = quicly_bbr_effective_pacing_rate(&client->egress.cc, 0, (double)quic_now);
    ok(startup_rate > 40000);
    ok(pacer_can_send_at(client) <= quic_now && quicly_get_first_timeout(client) <= quic_now);
    num_dgrams = PTLS_ELEMENTSOF(batch_dgrams);
    ok(quicly_send(client, &dest, &src, batch_dgrams, &num_dgrams, batch_buf, sizeof(batch_buf)) == 0);
    ok(pb->state == QUICLY_BBR_STATE_STARTUP);
    ok(client->egress.loss.sentmap.bytes_in_flight > 30000);
    quicly_free(client);
    quicly_free(server);

    /* shrinking CWND in cc_on_sent clamps ordinary sends but preserves the second PTO probe */
    quic_ctx = saved;
    quic_ctx.egress[0].pacing = 1;
    test_setup_connected_peers(&client, &server);
    mtu = client->egress.max_udp_payload_size;
    struct st_quicly_cc_type_t shrink_cc = quicly_cc_type_reno;
    shrink_cc.cc_on_sent = shrink_cwnd_on_sent;
    ok(quicly_set_cc(client, &quicly_cc_type_reno) == 1);
    client->egress.cc.type = &shrink_cc;
    client->egress.cc.cwnd = 60000;
    quic_now += 500;
    ok(quicly_open_stream(client, &stream, 0) == 0);
    ok(quicly_streambuf_egress_write(stream, large_burst, 20000) == 0);
    num_dgrams = PTLS_ELEMENTSOF(batch_dgrams);
    ok(quicly_send(client, &dest, &src, batch_dgrams, &num_dgrams, batch_buf, sizeof(batch_buf)) == 0);
    ok(num_dgrams > 0 && client->egress.loss.sentmap.bytes_in_flight <= 4800 + (size_t)mtu);
    client->egress.cc.cwnd = 60000;
    client->egress.loss.pto_count = 0;
    ok(client->egress.loss.alarm_at < INT64_MAX);
    quic_now = client->egress.loss.alarm_at;
    num_dgrams = PTLS_ELEMENTSOF(batch_dgrams);
    ok(quicly_send(client, &dest, &src, batch_dgrams, &num_dgrams, batch_buf, sizeof(batch_buf)) == 0);
    ok(client->egress.loss.pto_count == 1 && num_dgrams == 2 && client->egress.cc.cwnd == 4800);
    client->egress.cc.type = &quicly_cc_type_reno;
    quicly_free(client);
    quicly_free(server);

    quic_ctx.egress[0].cc.init_cc = &quicly_cc_bbr_init;
    quic_ctx.egress[0].cc.initcwnd_packets = 100;
    test_bbr_idle_switch();
    quic_ctx = saved;
    quic_now = saved_now;
}

static size_t bbr_received_length(quicly_conn_t *conn, quicly_stream_id_t stream_id)
{
    quicly_stream_t *stream = quicly_get_stream(conn, stream_id);
    return stream != NULL ? quicly_streambuf_ingress_get(stream).len : 0;
}

static void test_bbr_blackout(void)
{
    quicly_context_t saved = quic_ctx;
    int64_t saved_now = quic_now;
    quic_ctx.egress[0].cc.init_cc = &quicly_cc_bbr_init;
    quic_ctx.egress[0].pacing = 1;
    quicly_conn_t *client, *server;
    test_setup_connected_peers(&client, &server);
    quicly_stream_t *stream, *reverse;
    ok(quicly_open_stream(client, &stream, 0) == 0);
    ok(quicly_open_stream(server, &reverse, 0) == 0);
    uint8_t payload[50000];
    for (size_t i = 0; i < sizeof(payload); ++i)
        payload[i] = (uint8_t)(i * 13 + i / 31);
    ok(quicly_streambuf_egress_write(stream, payload, sizeof(payload)) == 0);
    ok(quicly_streambuf_egress_write(reverse, payload, sizeof(payload)) == 0);

    /* drop packets through a sustained blackout and verify PTO backoff bounds probe rate */
    for (size_t i = 0; i < 2000 && client->egress.loss.pto_count < 2; ++i) {
        quic_now += 2;
        bbr_drop_transmit(client);
        bbr_drop_transmit(server);
    }
    ok(client->egress.loss.pto_count >= 2);
    uint64_t before = client->super.stats.num_packets.sent;
    for (size_t i = 0; i < 2500; ++i) {
        quic_now += 2;
        bbr_drop_transmit(client);
        bbr_drop_transmit(server);
    }
    ok(client->super.stats.num_packets.sent - before <= 20);

    /* restore connectivity and verify both directions complete */
    for (size_t i = 0; i < 20000; ++i) {
        ++quic_now;
        transmit(client, server);
        ++quic_now;
        transmit(server, client);
        if (bbr_received_length(server, stream->stream_id) == sizeof(payload) &&
            bbr_received_length(client, reverse->stream_id) == sizeof(payload) && client->egress.loss.pto_count < 2)
            break;
    }
    ok(client->egress.loss.pto_count < 2);
    for (int i = 0; i < 2; ++i) {
        quicly_stream_t *received = quicly_get_stream(i == 0 ? server : client, i == 0 ? stream->stream_id : reverse->stream_id);
        ptls_iovec_t bytes = received != NULL ? quicly_streambuf_ingress_get(received) : ptls_iovec_init(NULL, 0);
        ok(bytes.len == sizeof(payload) && memcmp(bytes.base, payload, sizeof(payload)) == 0);
    }
    quicly_free(client);
    quicly_free(server);
    quic_ctx = saved;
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
            ok(quicly_connect(&conn, &ctx, "example.com", &fake_address.sa, NULL, new_master_id(), ptls_iovec_init(NULL, 0), NULL,
                              NULL, NULL) != 0);
            ok(conn == NULL);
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
    test_setup_connected_peers(&client, &server);

    int pipefd[2];
    ok(pipe(pipefd) == 0);
    ok(fcntl(pipefd[0], F_SETFL, O_NONBLOCK) == 0);
    ok(fcntl(pipefd[1], F_SETFL, O_NONBLOCK) == 0);
    ok(ptls_log_add_fd(pipefd[1], 1.f, "quicly:bbr\0quicly:cc_ack_received\0", NULL, NULL, 0) == 0);

    char logbuf[65536];

    quic_now += 10;
    lock_now(client, 0);
    uint64_t base_pn = client->egress.packet_number;
    for (size_t i = 0; i < 5; ++i)
        bbr_record_test_packet(client, base_pn + i, client->stash.now_double, 1200);
    client->egress.last_retransmittable_sent_at = client->stash.now_double;
    unlock_now(client);
    drain_bbr_log_pipe(pipefd[0], logbuf, sizeof(logbuf));

    uint32_t pre_ack_cwnd = client->egress.cc.cwnd;
    quic_now += 20;
    lock_now(client, 0);
    quicly_ranges_t ack_ranges;
    quicly_ranges_init(&ack_ranges);
    ok(quicly_ranges_add(&ack_ranges, base_pn + 4, base_pn + 5) == 0);
    ok(bbr_process_test_ack(client, &ack_ranges) == 0);
    quicly_ranges_clear(&ack_ranges);
    unlock_now(client);
    uint32_t post_ack_cwnd = client->egress.cc.cwnd;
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
    uint64_t ack_only_pn = client->egress.packet_number;
    bbr_record_test_packet(client, ack_only_pn, client->stash.now_double, 0);
    unlock_now(client);
    quic_now += 5;
    lock_now(client, 0);
    ok(quicly_ranges_add(&ack_ranges, ack_only_pn, ack_only_pn + 1) == 0);
    ok(bbr_process_test_ack(client, &ack_ranges) == 0);
    quicly_ranges_clear(&ack_ranges);
    unlock_now(client);
    len = drain_bbr_log_pipe(pipefd[0], logbuf, sizeof(logbuf));
    ok(len != 0);
    char *zero_ack_line = strstr(logbuf, "\"event\":\"ack\"");
    ok(zero_ack_line != NULL && strstr(zero_ack_line, "\"bytes_acked\":0") != NULL);
    ok(zero_ack_line != NULL && strstr(zero_ack_line, "\"round_start\":false") != NULL);
    ok(!client->egress.cc.state.bbr.round_start);

    quic_now += 20;
    lock_now(client, 0);
    notify_congestion_to_cc(client, 0, base_pn + 4, client->egress.packet_number);
    unlock_now(client);
    len = drain_bbr_log_pipe(pipefd[0], logbuf, sizeof(logbuf));
    ok(len != 0 && strstr(logbuf, "\"event\":\"ecn_ce\"") != NULL);
    ok(strstr(logbuf, "\"state\":\"drain\"") != NULL);
    ok(strstr(logbuf, "\"ecn_bw\":") != NULL && strstr(logbuf, "\"ecn_cwnd\":") != NULL);

    quicly_sentmap_iter_t iter;
    quicly_sentmap_init_iter(&client->egress.loss.sentmap, &iter);
    while (quicly_sentmap_get(&iter)->packet_number != UINT64_MAX)
        ok(quicly_sentmap_update(&client->egress.loss.sentmap, &iter, QUICLY_SENTMAP_EVENT_EXPIRED) == 0);
    ok(client->egress.loss.sentmap.bytes_in_flight == 0);
    drain_bbr_log_pipe(pipefd[0], logbuf, sizeof(logbuf));

    quic_now += 20;
    lock_now(client, 0);
    uint64_t pc_pn = client->egress.packet_number;
    bbr_record_test_packet(client, pc_pn, client->stash.now_double, 1200);
    unlock_now(client);
    quic_now += 3000;
    lock_now(client, 0);
    for (size_t i = 1; i <= 4; ++i)
        bbr_record_test_packet(client, pc_pn + i, client->stash.now_double, 1200);
    client->egress.last_retransmittable_sent_at = client->stash.now_double;
    unlock_now(client);
    quic_now += 20;
    lock_now(client, 0);
    ok(quicly_ranges_add(&ack_ranges, pc_pn + 4, pc_pn + 5) == 0);
    ok(bbr_process_test_ack(client, &ack_ranges) == 0);
    quicly_ranges_clear(&ack_ranges);
    unlock_now(client);
    len = drain_bbr_log_pipe(pipefd[0], logbuf, sizeof(logbuf));
    ok(len != 0);
    char *pc_line = strstr(logbuf, "\"event\":\"persistent_congestion\"");
    char *pc_ack_line = pc_line != NULL ? strstr(pc_line + 1, "\"event\":\"ack\"") : NULL;
    ok(pc_line != NULL && pc_ack_line != NULL && strstr(pc_line, "\"in_recovery\":false") != NULL);

    quicly_sentmap_init_iter(&client->egress.loss.sentmap, &iter);
    while (quicly_sentmap_get(&iter)->packet_number != UINT64_MAX)
        ok(quicly_sentmap_update(&client->egress.loss.sentmap, &iter, QUICLY_SENTMAP_EVENT_EXPIRED) == 0);
    ok(client->egress.loss.sentmap.bytes_in_flight == 0);
    client->egress.loss.alarm_at = INT64_MAX;
    client->egress.loss.loss_time = INT64_MAX;
    quicly_bbr_set_app_limited(&client->egress.cc, 0);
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
    log_bbr_event(client, QUICLY_BBR_LOG_ACK, 0, 0, 0);
    unlock_now(client);
    signal(SIGPIPE, prev_sigpipe);

    quicly_free(client);
    quicly_free(server);
    quic_ctx = saved;
    quic_now = saved_now;
}
#else
static void test_bbr_log_trace(void)
{
    ok(1);
}
#endif
