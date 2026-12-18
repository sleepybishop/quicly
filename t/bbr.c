/* unit tests for BBRv3 arithmetic, delivery sampler, ECN, undo, and model transitions */
#ifndef QUICLY_BBR_FORCE_PORTABLE_MATH
#define QUICLY_BBR_FORCE_PORTABLE_MATH
#endif
#include "test.h"
#include "quicly/defaults.h"

#define MS QUICLY_BBR_MILLISECONDS

static void init_bbr_unit(quicly_cc_t *cc, quicly_loss_t *loss, double rtt_ms)
{
    static const quicly_cc_conf_t conf = {
        .init_cc = &quicly_cc_bbr_init,
        .initcwnd_packets = 100,
        .bbr_probe_rtt_interval_ms = QUICLY_BBR_DEFAULT_PROBE_RTT_INTERVAL_MS,
    };
    static const quicly_loss_conf_t loss_conf = {.min_pto = 1};
    static const uint16_t max_ack_delay = 25;
    static const uint8_t ack_delay_exponent = 3;
    quicly_cc_bbr_init.cb(&quicly_cc_bbr_init, cc, &conf, 1200, 0);
    quicly_bbr_configure(cc, 1200, rtt_ms, 0, 0);
    *loss = (quicly_loss_t){
        .conf = &loss_conf,
        .max_ack_delay = &max_ack_delay,
        .ack_delay_exponent = &ack_delay_exponent,
        .rtt = {.latest = (float)rtt_ms, .minimum = (float)rtt_ms, .smoothed = (float)rtt_ms, .variance = 5},
    };
}

static void lose_bbr_unit_pkt(quicly_cc_t *cc, quicly_loss_t *loss, quicly_bbr_packet_t *pkt, uint64_t pn, uint64_t next_pn,
                              double sent_at, double now)
{
    quicly_bbr_packet_lost(cc, &pkt->meta, pn, sent_at, (uint32_t)loss->sentmap.bytes_in_flight, now);
    cc->type->cc_on_lost(cc, loss, pkt->meta.bytes, pn, next_pn, (int64_t)now, 1200);
    loss->sentmap.bytes_in_flight -= pkt->meta.bytes;
}

static void ack_bbr_unit_pkt(quicly_cc_t *cc, quicly_loss_t *loss, quicly_bbr_packet_t *pkt, uint64_t pn, double sent_at,
                             double now, int cc_limited, uint64_t next_pn, const quicly_cc_ecn_counts_t *ecn)
{
    int was_lost = (pkt->meta.flags & QUICLY_BBR_PACKET_LOST) != 0;
    quicly_bbr_begin_ack(cc, now);
    quicly_bbr_packet_acked(cc, pkt, pn, sent_at, now);
    if (!was_lost && loss->sentmap.bytes_in_flight >= pkt->meta.bytes)
        loss->sentmap.bytes_in_flight -= pkt->meta.bytes;
    cc->type->cc_on_acked(cc, loss, was_lost ? 0 : pkt->meta.bytes, pn, (uint32_t)loss->sentmap.bytes_in_flight, cc_limited,
                          next_pn, (int64_t)now, 1200, ecn);
}

static void test_muldiv_and_cc_switch(void)
{
    static const struct {
        uint64_t a, b, divisor, expected;
    } cases[] = {
        {0, UINT64_MAX, 1, 0},
        {UINT64_MAX, 0, UINT64_MAX, 0},
        {7, 3, 2, 10},
        {UINT64_MAX, 1, 1, UINT64_MAX},
        {UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX},
        {UINT64_MAX, UINT64_MAX, UINT64_MAX - 1, UINT64_MAX},
        {UINT64_MAX, UINT64_MAX, 1, UINT64_MAX},
        {UINT64_MAX, 2, 2, UINT64_MAX},
        {UINT64_MAX, 2, 3, UINT64_C(12297829382473034410)},
        {UINT64_C(1) << 32, UINT64_C(1) << 32, 1, UINT64_MAX},
        {UINT64_C(1) << 32, UINT64_C(1) << 32, 2, UINT64_C(1) << 63},
        {UINT64_MAX, UINT64_C(1000000000), UINT64_MAX, UINT64_C(1000000000)},
        {UINT64_C(1) << 63, UINT64_C(1) << 63, UINT64_MAX, UINT64_C(1) << 62},
        {UINT64_MAX, UINT64_C(102400), UINT64_C(277) * 120000, UINT64_C(56827514835976476)},
        {UINT64_MAX, UINT64_C(102400), 277, UINT64_MAX},
    };
    for (size_t i = 0; i != PTLS_ELEMENTSOF(cases); ++i) {
        ok(quicly_bbr_muldiv(cases[i].a, cases[i].b, cases[i].divisor) == cases[i].expected);
        ok(quicly_bbr_muldiv(cases[i].b, cases[i].a, cases[i].divisor) == cases[i].expected);
    }
#if defined(__SIZEOF_INT128__)
    uint64_t state = UINT64_C(0x123456789abcdef);
    size_t mismatches = 0;
    for (size_t i = 0; i != 4096; ++i) {
        state = state * UINT64_C(6364136223846793005) + 1;
        uint64_t a = state;
        state = state * UINT64_C(6364136223846793005) + 1;
        uint64_t b = i % 3 == 0 ? UINT64_C(1000000000) : i % 3 == 1 ? UINT64_C(102400) : state;
        state = state * UINT64_C(6364136223846793005) + 1;
        uint64_t divisor = state | 1;
        __uint128_t q = (__uint128_t)a * b / divisor;
        uint64_t expected = q > UINT64_MAX ? UINT64_MAX : (uint64_t)q;
        mismatches += quicly_bbr_muldiv(a, b, divisor) != expected;
    }
    ok(mismatches == 0);
#endif

    /* verify switching across every pair of registered CC types */
    quicly_cc_conf_t conf = {.initcwnd_packets = 10, .bbr_probe_rtt_interval_ms = QUICLY_BBR_DEFAULT_PROBE_RTT_INTERVAL_MS};
    for (quicly_cc_type_t **from = quicly_cc_all_types; *from != NULL; ++from) {
        for (quicly_cc_type_t **to = quicly_cc_all_types; *to != NULL; ++to) {
            for (int in_ca = 0; in_ca != 2; ++in_ca) {
                quicly_cc_t cc;
                (*from)->cc_init->cb((*from)->cc_init, &cc, &conf, 1200, 0);
                if (in_ca) {
                    cc.cwnd_exiting_slow_start = cc.cwnd_initial;
                    cc.cwnd = cc.ssthresh = cc.cwnd_initial / 2;
                }
                ok((*to)->cc_switch(&cc));
                ok(cc.type == *to && cc.conf == &conf);
            }
        }
    }
}

static void test_first_rtt_persistent_congestion(void)
{
    quicly_cc_t cc;
    quicly_loss_t loss;
    init_bbr_unit(&cc, &loss, 100);
    quicly_loss_conf_t loss_conf = {.min_pto = 1};
    uint16_t max_ack_delay = 25;
    uint8_t ack_delay_exponent = 3;
    quicly_loss_init(&loss, &loss_conf, 100, &max_ack_delay, &ack_delay_exponent);
    quicly_cc_bbr_t *b = &cc.state.bbr;

    /* persistent congestion resets cwnd to max(bytes_in_flight + mtu, 4 * mtu) and exits recovery */
    b->in_loss_recovery = 1;
    b->congestion_recovery_start_ts = 1000;
    loss.sentmap.bytes_in_flight = 2400;
    cc.type->cc_on_persistent_congestion(&cc, &loss, 2400, 1200);
    ok(b->persistent_events == 1 && cc.cwnd == 4800 && !b->in_loss_recovery && b->congestion_recovery_start_ts == UINT64_MAX);
    loss.sentmap.bytes_in_flight = 6000;
    cc.type->cc_on_persistent_congestion(&cc, &loss, 2500, 1200);
    ok(b->persistent_events == 2 && cc.cwnd == 7200);

    /* pre-switch in-flight packets (pn < start_pn) are excluded from the persistent-congestion cwnd reset */
    loss.sentmap.bytes_in_flight = 0;
    quicly_sentmap_prepare(&loss.sentmap, 0, 100, QUICLY_EPOCH_1RTT);
    quicly_sentmap_commit(&loss.sentmap, 6000, 0);
    quicly_sentmap_prepare(&loss.sentmap, 5, 200, QUICLY_EPOCH_1RTT);
    quicly_sentmap_commit(&loss.sentmap, 1200, 0);
    quicly_bbr_configure(&cc, 1200, 100, 5, 2500);
    cc.type->cc_on_persistent_congestion(&cc, &loss, 2600, 1200);
    ok(b->persistent_events == 1 && cc.cwnd == 4800);
    quicly_loss_dispose(&loss);
}

static void test_sampler_and_delivery_rate(void)
{
    quicly_cc_t cc;
    quicly_loss_t loss;
    init_bbr_unit(&cc, &loss, 1);
    quicly_cc_bbr_t *b = &cc.state.bbr;
    quicly_bbr_packet_t p[3];

    /* compressed ACKs use send_elapsed rather than ACK spacing */
    ok(quicly_bbr_packet_sent(&cc, p, 1000, 1000, 0, 0));
    ok(quicly_bbr_packet_sent(&cc, p + 1, 1000, 2000, 1, 1));
    loss.sentmap.bytes_in_flight = 2000;
    ack_bbr_unit_pkt(&cc, &loss, p, 0, 0, 100, 0, 2, NULL);
    ok(b->delivery_rate_sec == 10000);

    ok(quicly_bbr_packet_sent(&cc, p + 2, 1000, 2000, 2, 150));
    loss.sentmap.bytes_in_flight = 2000;
    quicly_bbr_begin_ack(&cc, 151);
    quicly_bbr_packet_acked(&cc, p + 2, 2, 150, 151);
    /* older packet in the same ACK cannot replace the newest snapshot */
    quicly_bbr_packet_acked(&cc, p + 1, 1, 1, 151);
    loss.sentmap.bytes_in_flight = 0;
    cc.type->cc_on_acked(&cc, &loss, 2000, 2, 0, 0, 3, 151, 1200, NULL);
    ok(b->rst.rs.send_elapsed == 150 * MS && b->rst.rs.ack_elapsed == 51 * MS);
    ok(b->rst.rs.last_acked_pkt_id == 2);
    ok(b->delivery_rate_sec == 2000 * QUICLY_BBR_SECONDS / (150 * MS));
    ok(b->rst.delivered == 3000);
    /* duplicate ACK on already-acked metadata is ignored */
    quicly_bbr_packet_acked(&cc, p + 2, 2, 150, 152);
    ok(b->rst.delivered == 3000);

    /* late ACK supplies delivery evidence once, and packets below start_pn after reconfigure are ignored */
    init_bbr_unit(&cc, &loss, 1);
    ok(quicly_bbr_packet_sent(&cc, p, 1000, 1000, 0, 1));
    loss.sentmap.bytes_in_flight = 1000;
    lose_bbr_unit_pkt(&cc, &loss, p, 0, 1, 1, 50);
    quicly_bbr_packet_lost(&cc, &p->meta, 0, 1, 0, 51);
    ok(b->rst.lost == 1000);
    ack_bbr_unit_pkt(&cc, &loss, p, 0, 1, 101, 0, 1, NULL);
    ok(b->rst.delivered == 1000);
    quicly_bbr_packet_lost(&cc, &p->meta, 0, 1, 0, 102);
    ok(b->rst.lost == 1000);
    ok(quicly_bbr_packet_sent(&cc, p + 1, 1000, 1000, 1, 102));
    quicly_bbr_configure(&cc, 1200, 1, 2, 150);
    quicly_bbr_begin_ack(&cc, 202);
    quicly_bbr_packet_acked(&cc, p + 1, 1, 102, 202);
    quicly_bbr_packet_lost(&cc, &p[1].meta, 1, 102, 1000, 202);
    ok(b->rst.delivered == 0 && b->rst.lost == 0);
    /* new generation starts fresh sample timestamps even when prior flight is still in flight */
    ok(quicly_bbr_packet_sent(&cc, p + 2, 1000, 5000, 20, 10000));
    ok(p[2].times.first_sent_at == 10000 * MS && p[2].times.delivered_at == 10000 * MS);

    /* losses discovered during ACK processing are included in the ACK's rate sample */
    init_bbr_unit(&cc, &loss, 1);
    ok(quicly_bbr_packet_sent(&cc, p, 1000, 1000, 0, 0));
    ok(quicly_bbr_packet_sent(&cc, p + 1, 1000, 2000, 1, 1));
    loss.sentmap.bytes_in_flight = 1000;
    quicly_bbr_begin_ack(&cc, 101);
    quicly_bbr_packet_acked(&cc, p + 1, 1, 1, 101);
    lose_bbr_unit_pkt(&cc, &loss, p, 0, 2, 0, 101);
    cc.type->cc_on_acked(&cc, &loss, 1000, 1, 0, 0, 2, 101, 1200, NULL);
    ok(b->rst.rs.lost == 1000 && b->rst.rs.tx_in_flight == 2000);
    quicly_bbr_set_app_limited(&cc, 1000);
    ok(b->rst.app_limited == 2000);
    quicly_bbr_begin_ack(&cc, 201);
    quicly_bbr_packet_acked(&cc, p, 0, 0, 201);
    ok(b->rst.app_limited == 2000);

    /* idle period resets sample timestamps; invalid parameters and sub-min-RTT intervals are rejected; 64-bit counters work */
    init_bbr_unit(&cc, &loss, 100);
    quicly_bbr_set_app_limited(&cc, 0);
    ok(b->rst.app_limited == 1);
    ok(quicly_bbr_packet_sent(&cc, p, 1000, 1000, 0, 1));
    ok(p[0].meta.app_limited);
    loss.sentmap.bytes_in_flight = 1000;
    ack_bbr_unit_pkt(&cc, &loss, p, 0, 1, 101, 0, 1, NULL);
    ok(b->rst.rs.is_app_limited && b->rst.app_limited == 0);
    ok(quicly_bbr_packet_sent(&cc, p, 1000, 1000, 1, 10000));
    ok(p[0].times.first_sent_at == 10000 * MS && p[0].times.delivered_at == 10000 * MS);
    loss.sentmap.bytes_in_flight = 1000;
    ack_bbr_unit_pkt(&cc, &loss, p, 1, 10000, 10100, 0, 2, NULL);
    ok(b->delivery_rate_sec == 10000);

    init_bbr_unit(&cc, &loss, 1);
    ok(!quicly_bbr_packet_sent(&cc, p, 0, 1, 0, 1));
    ok(!quicly_bbr_packet_sent(&cc, p, 1000, 999, 0, 1));
    ok(quicly_bbr_packet_sent(&cc, p, 1000, 1000, 0, 1));
    ack_bbr_unit_pkt(&cc, &loss, p, 0, 1, 1, 0, 1, NULL);
    ok(b->delivery_rate_sec == 0);

    init_bbr_unit(&cc, &loss, 1);
    b->rst.delivered = UINT64_C(1) << 50;
    ok(quicly_bbr_packet_sent(&cc, p, 1000, 1000, 0, 1));
    b->rst.delivered += UINT64_C(1) << 50;
    ack_bbr_unit_pkt(&cc, &loss, p, 0, 1, 1001, 0, 1, NULL);
    ok(b->delivery_rate_sec == (UINT64_C(1) << 50) + 1000);
}

static void test_ecn_regressions(void)
{
    /* 1. mixed loss and ECN-CE */
    for (int with_loss = 0; with_loss != 2; ++with_loss) {
        quicly_cc_t cc;
        quicly_loss_t loss;
        init_bbr_unit(&cc, &loss, 100);
        quicly_cc_bbr_t *b = &cc.state.bbr;
        quicly_bbr_packet_t packets[100];
        for (size_t i = 0; i != PTLS_ELEMENTSOF(packets); ++i)
            ok(quicly_bbr_packet_sent(&cc, packets + i, 1200, (uint32_t)(i + 1) * 1200, i, 1));
        loss.sentmap.bytes_in_flight = 120000;

        quicly_bbr_begin_ack(&cc, 101);
        quicly_bbr_packet_acked(&cc, packets + 3, 3, 1, 101);
        loss.sentmap.bytes_in_flight -= 1200;
        if (with_loss)
            lose_bbr_unit_pkt(&cc, &loss, packets, 0, 100, 1, 101);
        quicly_cc_ecn_counts_t ecn = {.total = 1, .ce = 1};
        cc.type->cc_on_acked(&cc, &loss, 1200, 3, (uint32_t)loss.sentmap.bytes_in_flight, 1, 100, 101, 1200, &ecn);
        uint32_t before_cwnd = cc.cwnd;
        uint64_t before_bw = b->bw;
        ok(before_bw != 0 && !b->full_bw_reached);
        cc.type->cc_on_lost(&cc, &loss, 0, 3, 100, 101, 1200);
        ok(cc.cwnd == before_cwnd * 7 / 10 && b->ecn_cwnd == cc.cwnd && b->ecn_bw == before_bw * 7 / 10);
        ok(b->full_bw_reached && b->state == QUICLY_BBR_STATE_DRAIN);
        ok(cc.num_ecn_loss_episodes == (with_loss ? 0 : 1));
        uint64_t rate = (QUICLY_BBR_SECONDS << 10) / b->pacing_interval_m;
        ok(b->pacing_gain_h == 50 && rate != 0 && rate <= b->ecn_bw / 2);

        uint32_t capped_cwnd = cc.cwnd;
        uint64_t capped_bw = b->ecn_bw, capped_interval = b->pacing_interval_m;
        cc.type->cc_on_lost(&cc, &loss, 0, 4, 100, 102, 1200);
        ok(cc.cwnd == capped_cwnd && b->ecn_bw == capped_bw && b->pacing_interval_m == capped_interval);

        quicly_bbr_packet_t next;
        ok(quicly_bbr_packet_sent(&cc, &next, 1200, (uint32_t)loss.sentmap.bytes_in_flight + 1200, 100, 103));
        loss.sentmap.bytes_in_flight += 1200;
        cc.type->cc_on_lost(&cc, &loss, 0, 100, 101, 203, 1200);
        ok(cc.cwnd == capped_cwnd * 7 / 10 && b->ecn_bw == capped_bw * 7 / 10);
        ok(cc.num_ecn_loss_episodes == (with_loss ? 1 : 2));
    }

    /* 2. ECN in ProbeBW_UP updates pacing immediately, and later loss in same episode reclassifies ECN counter */
    {
        quicly_cc_t cc;
        quicly_loss_t loss;
        init_bbr_unit(&cc, &loss, 100);
        quicly_cc_bbr_t *b = &cc.state.bbr;
        b->full_bw_reached = 1;
        b->state = QUICLY_BBR_STATE_PROBE_BW_UP;
        b->bw = b->max_bw = 1000000;
        b->pacing_interval_m = 1;
        quicly_bbr_packet_t pkt;
        ok(quicly_bbr_packet_sent(&cc, &pkt, 1200, 1200, 0, 1));
        loss.sentmap.bytes_in_flight = 1200;
        cc.type->cc_on_lost(&cc, &loss, 0, 0, 1, 100, 1200);
        uint64_t rate = (QUICLY_BBR_SECONDS << 10) / b->pacing_interval_m;
        ok(b->state == QUICLY_BBR_STATE_PROBE_BW_DOWN && b->ecn_bw == 700000);
        ok(b->pacing_gain_h == 90 && rate != 0 && rate <= b->ecn_bw * 9 / 10);
        ok(cc.num_ecn_loss_episodes == 1);
        lose_bbr_unit_pkt(&cc, &loss, &pkt, 0, 1, 1, 101);
        ok(cc.num_loss_episodes == 1 && cc.num_ecn_loss_episodes == 0);
    }

    /* 3. ECN before any bandwidth sample derives cap from initial pacing rate */
    {
        quicly_cc_t cc;
        quicly_loss_t loss;
        init_bbr_unit(&cc, &loss, 100);
        quicly_cc_bbr_t *b = &cc.state.bbr;
        uint64_t initial_rate = (QUICLY_BBR_SECONDS << 10) / b->pacing_interval_m;
        cc.type->cc_on_lost(&cc, &loss, 0, 0, 1, 100, 1200);
        uint64_t rate = (QUICLY_BBR_SECONDS << 10) / b->pacing_interval_m;
        ok(b->ecn_bw == initial_rate * 7 / 10 && b->full_bw_reached && b->state == QUICLY_BBR_STATE_DRAIN);
        ok(rate != 0 && rate <= b->ecn_bw / 2);
    }

    /* 4. ECN survives old loss undo, clears on clean post-CE ACK, and leaves future loss undoable */
    {
        quicly_cc_t cc;
        quicly_loss_t loss;
        init_bbr_unit(&cc, &loss, 100);
        quicly_cc_bbr_t *b = &cc.state.bbr;
        quicly_bbr_packet_t packets[5];
        ok(quicly_bbr_packet_sent(&cc, packets, 1000, 1000, 0, 0));
        ok(quicly_bbr_packet_sent(&cc, packets + 1, 1000, 2000, 1, 1));
        loss.sentmap.bytes_in_flight = 2000;
        ack_bbr_unit_pkt(&cc, &loss, packets + 1, 1, 1, 101, 0, 2, NULL);
        lose_bbr_unit_pkt(&cc, &loss, packets, 0, 2, 0, 200);
        ok(b->undo_pending == 1);

        ok(quicly_bbr_packet_sent(&cc, packets + 2, 1000, 1000, 2, 201));
        loss.sentmap.bytes_in_flight = 1000;
        quicly_cc_ecn_counts_t ecn = {.total = 1, .ce = 1};
        ack_bbr_unit_pkt(&cc, &loss, packets + 2, 2, 201, 301, 0, 3, &ecn);
        cc.type->cc_on_lost(&cc, &loss, 0, 2, 3, 301, 1200);
        uint64_t cap = b->ecn_cwnd, bw_cap = b->ecn_bw;
        ok(cap != UINT64_MAX && bw_cap != UINT64_MAX && b->state == QUICLY_BBR_STATE_DRAIN);

        ack_bbr_unit_pkt(&cc, &loss, packets, 0, 0, 302, 0, 3, NULL);
        ok(cc.num_loss_episodes_undone == 0 && b->full_bw_reached && b->state != QUICLY_BBR_STATE_STARTUP);
        ok(b->ecn_cwnd == cap && b->ecn_bw == bw_cap && cc.cwnd <= cap && quicly_bbr_pacing_rate(&cc) <= bw_cap / 1000);

        ok(quicly_bbr_packet_sent(&cc, packets + 3, 1000, 1000, 3, 303));
        loss.sentmap.bytes_in_flight = 1000;
        ack_bbr_unit_pkt(&cc, &loss, packets + 3, 3, 303, 403, 0, 4, NULL);
        ok(b->ecn_cwnd == UINT64_MAX && b->ecn_bw == UINT64_MAX && b->full_bw_reached);

        ok(quicly_bbr_packet_sent(&cc, packets + 4, 1000, 1000, 4, 404));
        loss.sentmap.bytes_in_flight = 1000;
        lose_bbr_unit_pkt(&cc, &loss, packets + 4, 4, 5, 404, 504);
        ok(b->undo_pending == 1);
        ack_bbr_unit_pkt(&cc, &loss, packets + 4, 4, 404, 604, 0, 5, NULL);
        ok(cc.num_loss_episodes_undone == 1 && b->undo_pending == 0);
    }
}

static void init_probe_bw_up(quicly_cc_t *cc, quicly_loss_t *loss)
{
    init_bbr_unit(cc, loss, 100);
    quicly_cc_bbr_t *b = &cc->state.bbr;
    b->state = QUICLY_BBR_STATE_PROBE_BW_UP;
    b->full_bw_reached = 1;
    b->is_bw_probe_sample = 1;
    b->inflight_longterm = 100000;
    b->bw = b->max_bw = 1000000;
    b->bdp = 100000;
    b->cwnd = cc->cwnd = 100000;
}

static void test_loss_rounds_and_undo(void)
{
    /* 1. sub-threshold loss undo preserves independently observed bandwidth plateau */
    for (int probe_bw = 0; probe_bw != 2; ++probe_bw) {
        quicly_cc_t cc;
        quicly_loss_t loss;
        init_bbr_unit(&cc, &loss, 100);
        quicly_cc_bbr_t *b = &cc.state.bbr;
        b->min_rtt = 100 * MS;
        if (probe_bw) {
            b->state = QUICLY_BBR_STATE_PROBE_BW_UP;
            b->full_bw_reached = b->is_bw_probe_sample = 1;
            b->pacing_gain_h = 125;
            b->cwnd_gain_h = 225;
        }
        quicly_bbr_packet_t flights[4], lost_pkt;
        for (size_t round = 0; round != 4; ++round) {
            double sent_t = (double)(round * 100 + 1);
            ok(quicly_bbr_packet_sent(&cc, flights + round, 60000, 120000, round * 2 + 1, sent_t));
            if (round == 3) {
                ok(quicly_bbr_packet_sent(&cc, &lost_pkt, 1200, 120000, 100, sent_t + 1));
                loss.sentmap.bytes_in_flight = 120000;
                lose_bbr_unit_pkt(&cc, &loss, &lost_pkt, 100, 101, sent_t + 1, 399);
                ok(b->undo_state == QUICLY_BBR_STATE_NONE);
            }
            loss.sentmap.bytes_in_flight = 0;
            ack_bbr_unit_pkt(&cc, &loss, flights + round, round * 2 + 1, sent_t, (double)((round + 1) * 100 + 1), 1, 101, NULL);
        }
        ok(b->full_bw_reached && b->full_bw_count == 3);
        ok(b->state == (probe_bw ? QUICLY_BBR_STATE_PROBE_BW_DOWN : QUICLY_BBR_STATE_PROBE_BW_CRUISE));
        quicly_bbr_state_t state = b->state;
        uint64_t gain = b->pacing_gain_h;
        quicly_bbr_begin_ack(&cc, 410);
        quicly_bbr_packet_acked(&cc, &lost_pkt, 100, 302, 410);
        ok(cc.num_loss_episodes_undone == 1 && b->state == state && b->full_bw_reached && b->pacing_gain_h == gain);
    }

    /* 2. ProbeBW_UP loss undo requires all packets in batch before restoring REFILL and inflight_longterm */
    {
        quicly_cc_t cc;
        quicly_loss_t loss;
        init_probe_bw_up(&cc, &loss);
        quicly_cc_bbr_t *b = &cc.state.bbr;
        quicly_bbr_packet_t packets[4];
        for (size_t i = 0; i < 2; ++i)
            ok(quicly_bbr_packet_sent(&cc, packets + i, 1000, (uint32_t)(i + 1) * 1000, i, (double)(i + 1)));
        loss.sentmap.bytes_in_flight = 2000;
        for (size_t i = 0; i < 2; ++i)
            lose_bbr_unit_pkt(&cc, &loss, packets + i, i, 2, (double)(i + 1), 200);
        ok(b->state == QUICLY_BBR_STATE_PROBE_BW_DOWN && b->undo_state == QUICLY_BBR_STATE_PROBE_BW_UP);
        ok(b->inflight_longterm < 100000 && packets[0].meta.loss_epoch == packets[1].meta.loss_epoch);
        quicly_bbr_begin_ack(&cc, 200);
        cc.type->cc_on_acked(&cc, &loss, 0, 1, 0, 0, 2, 200, 1200, NULL);

        ack_bbr_unit_pkt(&cc, &loss, packets + 1, 1, 2, 300, 0, 2, NULL);
        ok(cc.num_loss_episodes_undone == 0 && b->undo_pending == 1 && b->in_loss_recovery);

        ack_bbr_unit_pkt(&cc, &loss, packets, 0, 1, 400, 0, 2, NULL);
        ok(cc.num_loss_episodes_undone == 1 && b->undo_pending == 0 && !b->in_loss_recovery);
        ok(b->inflight_longterm == 100000 && b->state == QUICLY_BBR_STATE_PROBE_BW_REFILL);

        /* new loss round replaces undo epoch so old packets cannot undo the newer round */
        init_probe_bw_up(&cc, &loss);
        for (size_t i = 0; i < 2; ++i)
            ok(quicly_bbr_packet_sent(&cc, packets + i, 1000, (uint32_t)(i + 1) * 1000, i, (double)(i + 1)));
        loss.sentmap.bytes_in_flight = 2000;
        for (size_t i = 0; i < 2; ++i)
            lose_bbr_unit_pkt(&cc, &loss, packets + i, i, 2, (double)(i + 1), 200);
        uint32_t first_epoch = packets[0].meta.loss_epoch;
        ok(quicly_bbr_packet_sent(&cc, packets + 2, 1000, 1000, 2, 201));
        loss.sentmap.bytes_in_flight = 1000;
        ack_bbr_unit_pkt(&cc, &loss, packets + 2, 2, 201, 301, 0, 3, NULL);
        uint64_t latest_bound = b->inflight_longterm;
        ok(latest_bound < 100000);
        ok(quicly_bbr_packet_sent(&cc, packets + 3, 1000, 1000, 3, 302));
        loss.sentmap.bytes_in_flight = 1000;
        lose_bbr_unit_pkt(&cc, &loss, packets + 3, 3, 4, 302, 500);
        ok(packets[3].meta.loss_epoch != first_epoch);
        quicly_bbr_begin_ack(&cc, 600);
        quicly_bbr_packet_acked(&cc, packets, 0, 1, 600);
        quicly_bbr_packet_acked(&cc, packets + 1, 1, 2, 600);
        ok(cc.num_loss_episodes_undone == 0 && b->undo_pending == 1);
        quicly_bbr_packet_acked(&cc, packets + 3, 3, 302, 600);
        ok(cc.num_loss_episodes_undone == 1 && b->undo_pending == 0 && b->inflight_longterm == latest_bound);
    }

    /* 3. startup reordering batches undo cleanly and preserve prior pre-CE epochs */
    {
        quicly_cc_t cc;
        quicly_loss_t loss;
        init_bbr_unit(&cc, &loss, 100);
        quicly_cc_bbr_t *b = &cc.state.bbr;
        quicly_bbr_packet_t packets[32];
        for (size_t i = 0; i < PTLS_ELEMENTSOF(packets); ++i)
            ok(quicly_bbr_packet_sent(&cc, packets + i, 1200, (uint32_t)(i + 1) * 1200, i, 1 + i / 100.0));
        loss.sentmap.bytes_in_flight = PTLS_ELEMENTSOF(packets) * 1200;

        for (size_t batch = 0; batch < 7; ++batch) {
            uint64_t largest = 3 + 4 * batch;
            quicly_bbr_begin_ack(&cc, (double)(100 + batch));
            quicly_bbr_packet_acked(&cc, packets + largest, largest, 1 + largest / 100.0, (double)(100 + batch));
            loss.sentmap.bytes_in_flight -= 1200;
            for (size_t i = 0; i <= largest - 3; ++i)
                if (packets[i].meta.flags == 0)
                    lose_bbr_unit_pkt(&cc, &loss, packets + i, i, PTLS_ELEMENTSOF(packets), 1 + i / 100.0, (double)(100 + batch));
            cc.type->cc_on_acked(&cc, &loss, 1200, largest, (uint32_t)loss.sentmap.bytes_in_flight, 1, PTLS_ELEMENTSOF(packets),
                                 (int64_t)(100 + batch), 1200, NULL);
        }
        ok(b->state == QUICLY_BBR_STATE_STARTUP && b->in_loss_recovery && b->loss_events_in_round == 7);
        uint64_t round = b->round_count, cum_lost = b->rst.lost;
        quicly_bbr_begin_ack(&cc, 200);
        for (size_t i = 0; i < PTLS_ELEMENTSOF(packets); ++i)
            if (packets[i].meta.flags & QUICLY_BBR_PACKET_LOST)
                quicly_bbr_packet_acked(&cc, packets + i, i, 1 + i / 100.0, 200);
        ok(cc.num_loss_episodes_undone == 1 && cc.num_loss_episodes_undone_in_startup == 1 && !b->in_loss_recovery);
        cc.type->cc_on_acked(&cc, &loss, 0, 27, (uint32_t)loss.sentmap.bytes_in_flight, 1, PTLS_ELEMENTSOF(packets), 200, 1200,
                             NULL);
        ok(b->round_count == round && !b->round_start && b->rst.lost == cum_lost && b->loss_events_in_round == 0);
        ok(b->state == QUICLY_BBR_STATE_STARTUP && !b->full_bw_reached);
    }

    for (int contiguous = 0; contiguous != 2; ++contiguous) {
        quicly_cc_t cc;
        quicly_loss_t loss;
        init_bbr_unit(&cc, &loss, 100);
        quicly_cc_bbr_t *b = &cc.state.bbr;
        quicly_bbr_packet_t packets[10];
        for (size_t i = 0; i < 6; ++i)
            ok(quicly_bbr_packet_sent(&cc, packets + i, 1200, (uint32_t)(i + 1) * 1200, i, 1 + i / 100.0));
        loss.sentmap.bytes_in_flight = 7200;
        ack_bbr_unit_pkt(&cc, &loss, packets, 0, 1, 101, 1, 6, NULL);
        for (size_t i = 6; i < 8; ++i) {
            loss.sentmap.bytes_in_flight += 1200;
            ok(quicly_bbr_packet_sent(&cc, packets + i, 1200, (uint32_t)loss.sentmap.bytes_in_flight, i, (double)(96 + i)));
        }
        quicly_bbr_begin_ack(&cc, 104);
        quicly_bbr_packet_acked(&cc, packets + 1, 1, 1.01, 104);
        loss.sentmap.bytes_in_flight -= 1200;
        lose_bbr_unit_pkt(&cc, &loss, packets + 2, 2, 8, 1.02, 104);
        cc.type->cc_on_acked(&cc, &loss, 1200, 1, (uint32_t)loss.sentmap.bytes_in_flight, 1, 8, 104, 1200, NULL);
        for (size_t i = 8; i < 10; ++i) {
            loss.sentmap.bytes_in_flight += 1200;
            ok(quicly_bbr_packet_sent(&cc, packets + i, 1200, (uint32_t)loss.sentmap.bytes_in_flight, i, (double)(97 + i)));
        }
        quicly_bbr_begin_ack(&cc, 107);
        quicly_bbr_packet_acked(&cc, packets + 6, 6, 102, 107);
        loss.sentmap.bytes_in_flight -= 1200;
        lose_bbr_unit_pkt(&cc, &loss, packets + 3, 3, 10, 1.03, 107);
        cc.type->cc_on_acked(&cc, &loss, 1200, 6, (uint32_t)loss.sentmap.bytes_in_flight, 1, 10, 107, 1200, NULL);
        ok(b->round_start && !b->loss_round_start && b->loss_events_in_round == 1 && b->bytes_lost_in_round == 2400);

        cc.type->cc_on_lost(&cc, &loss, 0, 6, 10, 107, 1200);
        uint64_t later_pn = contiguous ? 4 : 5;
        double later_sent = 1 + later_pn / 100.0;
        quicly_bbr_begin_ack(&cc, 108);
        quicly_bbr_packet_acked(&cc, packets + 7, 7, 103, 108);
        loss.sentmap.bytes_in_flight -= 1200;
        lose_bbr_unit_pkt(&cc, &loss, packets + later_pn, later_pn, 10, later_sent, 108);
        cc.type->cc_on_acked(&cc, &loss, 1200, 7, (uint32_t)loss.sentmap.bytes_in_flight, 1, 10, 108, 1200, NULL);
        ok(b->loss_events_in_round == (contiguous ? 1 : 2) && b->bytes_lost_in_round == 3600);

        quicly_bbr_begin_ack(&cc, 109);
        quicly_bbr_packet_acked(&cc, packets + later_pn, later_pn, later_sent, 109);
        cc.type->cc_on_acked(&cc, &loss, 1200, later_pn, (uint32_t)loss.sentmap.bytes_in_flight, 1, 10, 109, 1200, NULL);
        ok(cc.num_loss_episodes_undone == 1 && b->loss_events_in_round == 1 && b->bytes_lost_in_round == 2400);
        ok(b->last_lost_pkt_num == 3 && b->rst.lost == 3600);

        ack_bbr_unit_pkt(&cc, &loss, packets + 8, 8, 105, 110, 1, 10, NULL);
        ok(b->loss_round_start && b->loss_events_in_round == 0 && b->bytes_lost_in_round == 0);
    }
}

static void run_startup_pn_range_case(size_t num_losses, int spread, int mode, int *exited_early, int *exited_at_boundary,
                                      size_t *out_events, quicly_cc_t *out_cc)
{
    quicly_cc_t local_cc, *cc = out_cc != NULL ? out_cc : &local_cc;
    quicly_loss_t loss;
    init_bbr_unit(cc, &loss, 100);
    quicly_cc_bbr_t *b = &cc->state.bbr;
    quicly_bbr_packet_t packets[32];
    uint64_t next_pn = 0;

    if (mode == 2) {
        ok(quicly_bbr_packet_sent(cc, packets, 1200, 1200, next_pn++, 1));
        loss.sentmap.bytes_in_flight = 1200;
        for (size_t i = 0; i < 20; ++i) {
            loss.sentmap.bytes_in_flight += 1200;
            ok(quicly_bbr_packet_sent(cc, packets + 1 + i, 1200, (uint32_t)loss.sentmap.bytes_in_flight, next_pn++, 2 + i * 0.1));
        }
        ack_bbr_unit_pkt(cc, &loss, packets, 0, 1, 101, 1, next_pn, NULL);
        loss.sentmap.bytes_in_flight += 1200;
        ok(quicly_bbr_packet_sent(cc, packets + next_pn, 1200, (uint32_t)loss.sentmap.bytes_in_flight, next_pn, 102));
        ++next_pn;
    } else {
        for (size_t i = 0; i < 20; ++i) {
            loss.sentmap.bytes_in_flight += 1200;
            ok(quicly_bbr_packet_sent(cc, packets + i, 1200, (uint32_t)loss.sentmap.bytes_in_flight, next_pn++, 10 + i * 0.1));
        }
    }

    uint64_t flight_base = mode == 2 ? 1 : 0;
    double base_sent = mode == 2 ? 2.0 : 10.0;
    uint64_t round_boundary_pn = mode == 2 ? next_pn - 1 : UINT64_MAX;
    uint64_t post_loss_pn = UINT64_MAX;
    double post_loss_sent = 0;

    if (mode == 1) {
        uint64_t ack_pn = flight_base + 19;
        quicly_bbr_begin_ack(cc, 120);
        quicly_bbr_packet_acked(cc, packets + ack_pn, ack_pn, base_sent + 19 * 0.1, 120);
        loss.sentmap.bytes_in_flight -= 1200;
        for (size_t i = 0; i < num_losses; ++i) {
            uint64_t lost_pn = flight_base + 1 + (spread ? i * 2 : i);
            lose_bbr_unit_pkt(cc, &loss, packets + lost_pn, lost_pn, next_pn, base_sent + (lost_pn - flight_base) * 0.1, 120);
        }
        cc->type->cc_on_acked(cc, &loss, 1200, ack_pn, (uint32_t)loss.sentmap.bytes_in_flight, 1, next_pn, 120, 1200, NULL);
        post_loss_pn = next_pn++;
        post_loss_sent = 121;
        loss.sentmap.bytes_in_flight += 1200;
        ok(quicly_bbr_packet_sent(cc, packets + post_loss_pn, 1200, (uint32_t)loss.sentmap.bytes_in_flight, post_loss_pn,
                                  post_loss_sent));
    } else {
        for (size_t i = 0; i < num_losses; ++i) {
            if (mode == 2 && i == num_losses / 2) {
                ack_bbr_unit_pkt(cc, &loss, packets + round_boundary_pn, round_boundary_pn, 102, 115, 1, next_pn, NULL);
                ok(b->round_start && !b->loss_round_start);
            }
            uint64_t lost_pn = flight_base + 1 + (spread ? i * 2 : i);
            uint64_t ack_pn = spread ? lost_pn + 1 : flight_base + 11 + i;
            double now = 110 + (double)i + (mode == 2 && i >= num_losses / 2 ? 10 : 0);
            quicly_bbr_begin_ack(cc, now);
            quicly_bbr_packet_acked(cc, packets + ack_pn, ack_pn, base_sent + (ack_pn - flight_base) * 0.1, now);
            loss.sentmap.bytes_in_flight -= 1200;
            lose_bbr_unit_pkt(cc, &loss, packets + lost_pn, lost_pn, next_pn, base_sent + (lost_pn - flight_base) * 0.1, now);
            cc->type->cc_on_acked(cc, &loss, 1200, ack_pn, (uint32_t)loss.sentmap.bytes_in_flight, 1, next_pn, (int64_t)now, 1200,
                                  NULL);
            if (i == 0) {
                post_loss_pn = next_pn++;
                post_loss_sent = now + 0.5;
                loss.sentmap.bytes_in_flight += 1200;
                ok(quicly_bbr_packet_sent(cc, packets + post_loss_pn, 1200, (uint32_t)loss.sentmap.bytes_in_flight, post_loss_pn,
                                          post_loss_sent));
            }
        }
    }
    *exited_early = b->full_bw_reached || b->state != QUICLY_BBR_STATE_STARTUP;
    *out_events = b->loss_events_in_round;
    ack_bbr_unit_pkt(cc, &loss, packets + post_loss_pn, post_loss_pn, post_loss_sent, post_loss_sent + 100, 1, next_pn, NULL);
    ok(b->loss_round_start);
    *exited_at_boundary = b->full_bw_reached && b->state != QUICLY_BBR_STATE_STARTUP;

    if (out_cc != NULL) {
        /* verify late-ACK undo restores STARTUP after high-loss exit */
        quicly_bbr_begin_ack(cc, post_loss_sent + 110);
        for (size_t i = 0; i < num_losses; ++i) {
            uint64_t lost_pn = flight_base + 1 + (spread ? i * 2 : i);
            quicly_bbr_packet_acked(cc, packets + lost_pn, lost_pn, base_sent + (lost_pn - flight_base) * 0.1,
                                    post_loss_sent + 110);
        }
    }
}

static void test_startup_high_loss_and_next_round_promotion(void)
{
    for (int mode = 0; mode != 3; ++mode) {
        int exited_early = 0, exited = 0;
        size_t events = 0;
        quicly_cc_t undone_cc;
        run_startup_pn_range_case(5, 1, mode, &exited_early, &exited, &events, NULL);
        ok(events == 5 && !exited_early && !exited);
        run_startup_pn_range_case(6, 1, mode, &exited_early, &exited, &events, mode == 0 ? &undone_cc : NULL);
        ok(events == 6 && !exited_early && exited);
        if (mode == 0) {
            ok(!undone_cc.state.bbr.full_bw_reached && undone_cc.state.bbr.state == QUICLY_BBR_STATE_STARTUP);
            ok(undone_cc.state.bbr.pacing_gain_h == 277 && undone_cc.num_loss_episodes_undone == 1);
            ok(undone_cc.recovery_end == 0 && undone_cc.num_loss_episodes == 0);
            ok(undone_cc.cwnd_exiting_slow_start == 0 && undone_cc.exit_slow_start_at == INT64_MAX);
        }
        run_startup_pn_range_case(8, 0, mode, &exited_early, &exited, &events, NULL);
        ok(events == 1 && !exited_early && !exited);
    }

    /* losses from round 2 must stay separate from round 1 and be promoted when round 1 ends */
    quicly_cc_t cc;
    quicly_loss_t loss;
    init_bbr_unit(&cc, &loss, 100);
    quicly_cc_bbr_t *b = &cc.state.bbr;
    quicly_bbr_packet_t packets[16];
    loss.sentmap.bytes_in_flight = 0;
    for (uint64_t pn = 0; pn < 6; ++pn) {
        loss.sentmap.bytes_in_flight += 1200;
        ok(quicly_bbr_packet_sent(&cc, packets + pn, 1200, (uint32_t)loss.sentmap.bytes_in_flight, pn, 10.0 + (double)pn));
    }
    /* open loss round 1 with PN 1 lost while max sent PN is 5 */
    lose_bbr_unit_pkt(&cc, &loss, packets + 1, 1, 6, 11.0, 110.0);
    ok(b->is_loss_in_round && b->loss_round_max_pkt_id == 5);
    /* send round-2 packets (PN 6..9) after round 1 opened */
    for (uint64_t pn = 6; pn < 10; ++pn) {
        loss.sentmap.bytes_in_flight += 1200;
        ok(quicly_bbr_packet_sent(&cc, packets + pn, 1200, (uint32_t)loss.sentmap.bytes_in_flight, pn, 115.0 + (double)pn));
    }
    /* lose round-2 PN 6 and PN 8 before round 1 closes; they must queue in next_round_losses */
    lose_bbr_unit_pkt(&cc, &loss, packets + 6, 6, 10, 121.0, 215.0);
    lose_bbr_unit_pkt(&cc, &loss, packets + 8, 8, 10, 123.0, 215.0);
    ok(b->next_round_losses.events == 2 && b->pending_losses.events == 1);
    /* ACK PN 9 to close round 1; round 1 has only 1 loss event (stays in STARTUP) and promotes round 2's 2 events */
    ack_bbr_unit_pkt(&cc, &loss, packets + 9, 9, 124.0, 224.0, 1, 10, NULL);
    ok(b->loss_round_start && !b->full_bw_reached && b->state == QUICLY_BBR_STATE_STARTUP);
    ok(b->is_loss_in_round && b->loss_events_in_round == 2 && b->bytes_lost_in_round == 2400);

    /* undoing round 1 after round 2 has promoted losses must preserve round 2's losses and recovery end */
    uint64_t inflight_before_late_ack = loss.sentmap.bytes_in_flight;
    ack_bbr_unit_pkt(&cc, &loss, packets + 1, 1, 11.0, 225.0, 1, 10, NULL);
    ok(loss.sentmap.bytes_in_flight == inflight_before_late_ack);
    ok(cc.num_loss_episodes_undone == 1);
    ok(b->is_loss_in_round && b->loss_events_in_round == 2 && b->bytes_lost_in_round == 2400);
    ok(cc.recovery_end == 10 && cc.num_loss_episodes == 1);

    /* undoing round 1 BEFORE round 1 closes must count promoted round-2 losses once and drop episode 1 from num_loss_episodes */
    init_bbr_unit(&cc, &loss, 100);
    b = &cc.state.bbr;
    loss.sentmap.bytes_in_flight = 0;
    for (uint64_t pn = 0; pn < 6; ++pn) {
        loss.sentmap.bytes_in_flight += 1200;
        ok(quicly_bbr_packet_sent(&cc, packets + pn, 1200, (uint32_t)loss.sentmap.bytes_in_flight, pn, 10.0 + (double)pn));
    }
    lose_bbr_unit_pkt(&cc, &loss, packets + 1, 1, 6, 11.0, 110.0);
    for (uint64_t pn = 6; pn < 10; ++pn) {
        loss.sentmap.bytes_in_flight += 1200;
        ok(quicly_bbr_packet_sent(&cc, packets + pn, 1200, (uint32_t)loss.sentmap.bytes_in_flight, pn, 115.0 + (double)pn));
    }
    lose_bbr_unit_pkt(&cc, &loss, packets + 6, 6, 10, 121.0, 215.0);
    lose_bbr_unit_pkt(&cc, &loss, packets + 8, 8, 10, 123.0, 215.0);
    ok(cc.num_loss_episodes == 2 && b->in_loss_recovery && b->pending_lost == 3600);
    ack_bbr_unit_pkt(&cc, &loss, packets + 1, 1, 11.0, 216.0, 1, 10, NULL);
    ok(cc.num_loss_episodes_undone == 1);
    ok(b->in_loss_recovery && b->is_loss_in_round && b->loss_events_in_round == 2 && b->bytes_lost_in_round == 2400);
    ok(cc.recovery_end == 10 && cc.num_loss_episodes == 1);

    /* an older round's undo must not reverse a newer round's STARTUP exit or restore its inflight_longterm */
    init_bbr_unit(&cc, &loss, 100);
    b = &cc.state.bbr;
    quicly_bbr_packet_t many[24];
    loss.sentmap.bytes_in_flight = 0;
    for (uint64_t pn = 0; pn < 4; ++pn) {
        loss.sentmap.bytes_in_flight += 1200;
        ok(quicly_bbr_packet_sent(&cc, many + pn, 1200, (uint32_t)loss.sentmap.bytes_in_flight, pn, 10.0 + (double)pn));
    }
    lose_bbr_unit_pkt(&cc, &loss, many + 1, 1, 4, 11.0, 110.0);
    for (uint64_t pn = 4; pn < 20; ++pn) {
        loss.sentmap.bytes_in_flight += 1200;
        ok(quicly_bbr_packet_sent(&cc, many + pn, 1200, (uint32_t)loss.sentmap.bytes_in_flight, pn, 115.0 + (double)pn));
    }
    for (uint64_t pn = 4; pn <= 14; pn += 2)
        lose_bbr_unit_pkt(&cc, &loss, many + pn, pn, 20, 115.0 + (double)pn, 215.0);
    /* ACK PN 2 (sent before recovery started) to close round 1 in recovery and promote round 2's 6 events */
    ack_bbr_unit_pkt(&cc, &loss, many + 2, 2, 12.0, 220.0, 1, 20, NULL);
    ok(!b->full_bw_reached && b->state == QUICLY_BBR_STATE_STARTUP && b->loss_events_in_round == 6);
    /* send PN 20 after round 2 opened and ACK it to close round 2, exiting STARTUP via high loss */
    loss.sentmap.bytes_in_flight += 1200;
    ok(quicly_bbr_packet_sent(&cc, many + 20, 1200, (uint32_t)loss.sentmap.bytes_in_flight, 20, 225.0));
    ack_bbr_unit_pkt(&cc, &loss, many + 20, 20, 225.0, 325.0, 1, 21, NULL);
    ok(b->full_bw_reached && b->state == QUICLY_BBR_STATE_DRAIN);
    ok(cc.cwnd_exiting_slow_start != 0 && cc.exit_slow_start_at != INT64_MAX);
    uint64_t exit_longterm = b->inflight_longterm;
    uint32_t exit_cwnd = cc.cwnd_exiting_slow_start;
    int64_t exit_at = cc.exit_slow_start_at;
    /* now late-ACK PN 1 from round 1: must NOT revert round 2's STARTUP exit */
    ack_bbr_unit_pkt(&cc, &loss, many + 1, 1, 11.0, 336.0, 1, 21, NULL);
    ok(cc.num_loss_episodes_undone == 1);
    ok(b->full_bw_reached && b->state != QUICLY_BBR_STATE_STARTUP);
    ok(b->inflight_longterm <= exit_longterm);
    ok(cc.cwnd_exiting_slow_start == exit_cwnd && cc.exit_slow_start_at == exit_at);
}

static void test_rtt_filters_growth_and_probe_rtt(void)
{
    quicly_cc_t cc;
    quicly_loss_t loss;

    /* 1. cumulative ACKs preserve CWND-limited evidence through ProbeBW_UP growth */
    init_bbr_unit(&cc, &loss, 100);
    quicly_cc_bbr_t *b = &cc.state.bbr;
    b->full_bw_reached = 1;
    b->state = QUICLY_BBR_STATE_PROBE_BW_REFILL;
    b->ack_phase = QUICLY_BBR_ACK_PHASE_REFILLING;
    b->min_rtt = b->probe_rtt_min_delay = 100 * MS;
    b->max_bw = b->bw = 120000;
    b->inflight_longterm = b->bdp = 12000;
    b->cwnd = cc.cwnd = 12000;
    quicly_bbr_wf_update(&b->max_bw_filter, 120000, 0);
    for (size_t i = 0; i < 5; ++i) {
        quicly_bbr_packet_t pkt;
        double sent_t = (double)(i * 100);
        ok(quicly_bbr_packet_sent(&cc, &pkt, 12000, 12000, i, sent_t));
        loss.sentmap.bytes_in_flight = 12000;
        b->rtt_sample_valid = 1;
        quicly_bbr_begin_ack(&cc, sent_t + 100);
        quicly_bbr_packet_acked(&cc, &pkt, i, sent_t, sent_t + 100);
        quicly_bbr_update_rtt(&cc, 100, sent_t, sent_t + 100);
        loss.sentmap.bytes_in_flight = 0;
        cc.type->cc_on_acked(&cc, &loss, 12000, i, 0, 1, i + 1, (int64_t)(sent_t + 100), 1200, NULL);
    }
    ok(b->inflight_longterm > 12000 && b->bw_probe_up_rounds > 1 && cc.cwnd > 12000);

    /* 2. sub-ms float ULP rounding, 500 ns RTT, and recovery exit ordering */
    init_bbr_unit(&cc, &loss, 100);
    loss.rtt = (quicly_rtt_t){.minimum = FLT_MAX};
    quicly_bbr_packet_t p[5];
    ok(quicly_bbr_packet_sent(&cc, p, 1200, 1200, 0, 10.0));
    quicly_rtt_update(&loss.rtt, 100.3f, 0, 110);
    quicly_bbr_begin_ack(&cc, 110.3);
    b->rtt_sample_valid = 1;
    quicly_bbr_packet_acked(&cc, p, 0, 10.0, 110.3);
    quicly_bbr_update_rtt(&cc, loss.rtt.latest, 10.0, 110.3);
    cc.type->cc_on_acked(&cc, &loss, 1200, 0, 0, 1, 1, 110, 1200, NULL);
    ok(b->raw_min_rtt == quicly_bbr_time(110.3) - quicly_bbr_time(10.0) && b->delivery_rate_sec != 0 && b->max_bw != 0);

    ok(quicly_bbr_packet_sent(&cc, p + 1, 1200, 1200, 1, 200.0));
    quicly_rtt_update(&loss.rtt, 0.0005f, 0, 200);
    quicly_bbr_begin_ack(&cc, 200.0005);
    b->rtt_sample_valid = 1;
    quicly_bbr_packet_acked(&cc, p + 1, 1, 200.0, 200.0005);
    quicly_bbr_update_rtt(&cc, loss.rtt.latest, 200.0, 200.0005);
    cc.type->cc_on_acked(&cc, &loss, 1200, 1, 0, 1, 2, 200, 1200, NULL);
    ok(b->raw_min_rtt == 500 && b->min_rtt == 500 && b->delivery_rate_sec != 0);

    init_bbr_unit(&cc, &loss, 100);
    b->bw = b->max_bw = 1200000;
    b->bdp = 120000;
    b->cwnd = cc.cwnd = 120000;
    ok(quicly_bbr_packet_sent(&cc, p, 1200, 1200, 0, 10));
    ok(quicly_bbr_packet_sent(&cc, p + 1, 1200, 2400, 1, 11));
    loss.sentmap.bytes_in_flight = 2400;
    quicly_bbr_begin_ack(&cc, 111);
    b->rtt_sample_valid = 1;
    quicly_bbr_packet_acked(&cc, p + 1, 1, 11, 111);
    quicly_bbr_update_rtt(&cc, loss.rtt.latest, 11, 111);
    lose_bbr_unit_pkt(&cc, &loss, p, 0, 2, 10, 111);
    loss.sentmap.bytes_in_flight = 0;
    cc.type->cc_on_acked(&cc, &loss, 1200, 1, 0, 0, 2, 111, 1200, NULL);
    ok(b->in_loss_recovery && b->prior_cwnd == 120000);

    b->cwnd = cc.cwnd = 6000;
    ok(quicly_bbr_packet_sent(&cc, p + 2, 1200, 1200, 2, 120));
    ok(quicly_bbr_packet_sent(&cc, p + 3, 1200, 2400, 3, 121));
    ok(quicly_bbr_packet_sent(&cc, p + 4, 1200, 3600, 4, 122));
    loss.sentmap.bytes_in_flight = 3600;
    quicly_bbr_begin_ack(&cc, 221);
    b->rtt_sample_valid = 1;
    quicly_bbr_packet_acked(&cc, p + 3, 3, 121, 221);
    quicly_bbr_update_rtt(&cc, loss.rtt.latest, 121, 221);
    lose_bbr_unit_pkt(&cc, &loss, p + 2, 2, 5, 120, 221);
    loss.sentmap.bytes_in_flight = 1200;
    cc.type->cc_on_acked(&cc, &loss, 1200, 3, 1200, 0, 5, 221, 1200, NULL);
    ok(b->in_loss_recovery && b->prior_cwnd == 120000 && b->round_start && b->loss_round_start);

    size_t prev_events = b->loss_events_in_round;
    uint64_t prev_lost = b->bytes_lost_in_round;
    lose_bbr_unit_pkt(&cc, &loss, p + 4, 4, 5, 122, 330);
    quicly_bbr_begin_ack(&cc, 330);
    cc.type->cc_on_acked(&cc, &loss, 0, 3, 0, 0, 5, 330, 1200, NULL);
    ok(!b->round_start && !b->loss_round_start && b->loss_events_in_round == prev_events + 1 &&
       b->bytes_lost_in_round == prev_lost + 1200);

    /* 3. native ACK-delay adjustments keep raw_min_rtt unadjusted for sampler */
    static const struct {
        double raw_rtt;
        uint64_t ack_delay_encoded, expected_rtt;
    } rtt_cases[] = {
        {36, 3125, 11 * MS},
        {36, 12500, 11 * MS},
        {20, 3125, 20 * MS},
        {0, 0, 1000},
    };
    for (size_t i = 0; i < PTLS_ELEMENTSOF(rtt_cases); ++i) {
        init_bbr_unit(&cc, &loss, 10);
        loss.rtt.variance = 1;
        b->min_rtt = b->probe_rtt_min_delay = 10 * MS;
        double sent_at = 11000, now = sent_at + rtt_cases[i].raw_rtt;
        quicly_bbr_packet_t pkt;
        ok(quicly_bbr_packet_sent(&cc, &pkt, 1200, 1200, 0, sent_at));
        quicly_bbr_begin_ack(&cc, now);
        quicly_bbr_packet_acked(&cc, &pkt, 0, sent_at, now);
        quicly_loss_on_ack_received(&loss, 0, UINT64_MAX, 1, QUICLY_EPOCH_1RTT, now, sent_at, rtt_cases[i].ack_delay_encoded,
                                    QUICLY_LOSS_ACK_RECEIVED_KIND_ACK_ELICITING);
        b->rtt_sample_valid = 1;
        quicly_bbr_update_rtt(&cc, loss.rtt.latest, sent_at, now);
        cc.type->cc_on_acked(&cc, &loss, 1200, 0, 0, 1, 1, (int64_t)now, 1200, NULL);
        ok(b->latest_rtt == rtt_cases[i].expected_rtt && b->min_rtt == rtt_cases[i].expected_rtt);
        if (rtt_cases[i].raw_rtt != 0)
            ok(b->raw_min_rtt == 10 * MS);
    }

    /* 4. max_bw_filter window, ECN survival across REFILL, ProbeRTT entry, and MTU sync */
    init_bbr_unit(&cc, &loss, 100);
    quicly_bbr_wf_update(&b->max_bw_filter, 1000000, 0);
    quicly_bbr_wf_update(&b->max_bw_filter, 500000, 1);
    ok(b->max_bw_filter.samples[0].value == 1000000);
    quicly_bbr_wf_update(&b->max_bw_filter, 400000, 2);
    ok(b->max_bw_filter.samples[0].value == 500000);

    init_bbr_unit(&cc, &loss, 100);
    b->full_bw_reached = 1;
    b->state = QUICLY_BBR_STATE_PROBE_BW_CRUISE;
    quicly_bbr_wf_update(&b->max_bw_filter, 1000000, 0);
    b->max_bw = b->bw = 1000000;
    b->min_rtt = b->probe_rtt_min_delay = 100 * MS;
    b->inflight_longterm = 80000;
    cc.cwnd = b->cwnd = 50000;
    b->prev_probe_precautionary = 1;
    ok(quicly_bbr_packet_sent(&cc, p, 1200, 1200, 0, 10));
    ok(quicly_bbr_packet_sent(&cc, p + 1, 1200, 2400, 1, 20));
    loss.sentmap.bytes_in_flight = 2400;
    cc.type->cc_on_lost(&cc, &loss, 0, 0, 2, 110, 1200);
    ok(b->ecn_cwnd == 35000 && cc.cwnd == 35000 && b->ecn_bw == 700000 && b->bw == 700000);
    ok(b->prev_probe_too_high == 1 && b->state == QUICLY_BBR_STATE_PROBE_BW_DOWN);

    b->bw_probe_wait = 0;
    b->cycle_stamp = 0;
    loss.sentmap.bytes_in_flight = 0;
    quicly_bbr_begin_ack(&cc, 120);
    b->rtt_sample_valid = 1;
    quicly_bbr_packet_acked(&cc, p + 1, 1, 20, 120);
    quicly_bbr_update_rtt(&cc, 100, 20, 120);
    cc.type->cc_on_acked(&cc, &loss, 1200, 1, 0, 0, 2, 120, 1200, NULL);
    ok(b->state == QUICLY_BBR_STATE_PROBE_BW_REFILL && b->ecn_cwnd == 35000 && b->ecn_bw == 700000 && b->bw == 700000);

    ok(quicly_bbr_packet_sent(&cc, p + 2, 1200, 1200, 2, 130));
    quicly_bbr_begin_ack(&cc, 230);
    b->rtt_sample_valid = 1;
    quicly_bbr_packet_acked(&cc, p + 2, 2, 130, 230);
    quicly_bbr_update_rtt(&cc, 100, 130, 230);
    cc.type->cc_on_acked(&cc, &loss, 1200, 2, 0, 0, 3, 230, 1200, NULL);
    ok(b->ecn_cwnd == UINT64_MAX && b->ecn_bw == UINT64_MAX && b->bw == 1000000);

    init_bbr_unit(&cc, &loss, 100);
    b->full_bw_reached = 1;
    b->state = QUICLY_BBR_STATE_PROBE_BW_CRUISE;
    b->prev_probe_precautionary = 1;
    b->min_rtt = b->probe_rtt_min_delay = 100 * MS;
    ok(quicly_bbr_packet_sent(&cc, p, 12000, 12000, 0, 5000));
    loss.sentmap.bytes_in_flight = 5500;
    quicly_bbr_begin_ack(&cc, 5100);
    b->rtt_sample_valid = 1;
    quicly_bbr_packet_acked(&cc, p, 0, 5000, 5100);
    quicly_bbr_update_rtt(&cc, 100, 5000, 5100);
    cc.type->cc_on_acked(&cc, &loss, 12000, 0, 5500, 0, 1, 5100, 1200, NULL);
    ok(b->state == QUICLY_BBR_STATE_PROBE_RTT && !b->prev_probe_precautionary && b->probe_rtt_done_stamp != UINT64_MAX);

    cc.cwnd = b->cwnd = 4800;
    quicly_bbr_sync_mtu(&cc, 1500);
    ok(b->mtu == 1500 && cc.cwnd == 6000 && b->send_quantum >= 3000);

    /* 5. configurable probe_rtt_interval (default 5s/10s, short 2s/10s, long 15s/30s across cc_switch, 0 = disabled) */
    quicly_cc_conf_t positional_cubic = {&quicly_cc_cubic_init, 10, 1};
    ok(positional_cubic.rapid_start == 1 && positional_cubic.bbr_probe_rtt_interval_ms == 0);
    ok(quicly_spec_context.egress[0].cc.bbr_probe_rtt_interval_ms == QUICLY_BBR_DEFAULT_PROBE_RTT_INTERVAL_MS);
    ok(quicly_performant_context.egress[0].cc.bbr_probe_rtt_interval_ms == QUICLY_BBR_DEFAULT_PROBE_RTT_INTERVAL_MS);
    quicly_cc_bbr_init.cb(&quicly_cc_bbr_init, &cc, &quicly_spec_context.egress[0].cc, 1200, 0);
    ok(b->probe_rtt_interval == 5000 * MS && b->min_rtt_filterlen == 10000 * MS);

    quicly_cc_conf_t short_conf = {.init_cc = &quicly_cc_bbr_init, .initcwnd_packets = 100, .bbr_probe_rtt_interval_ms = 2000};
    quicly_cc_bbr_init.cb(&quicly_cc_bbr_init, &cc, &short_conf, 1200, 0);
    ok(b->probe_rtt_interval == 2000 * MS && b->min_rtt_filterlen == 10000 * MS);
    b->full_bw_reached = 1;
    b->state = QUICLY_BBR_STATE_PROBE_BW_CRUISE;
    b->min_rtt = b->probe_rtt_min_delay = 100 * MS;
    ok(quicly_bbr_packet_sent(&cc, p, 1200, 1200, 0, 2000));
    quicly_bbr_begin_ack(&cc, 2100);
    b->rtt_sample_valid = 1;
    quicly_bbr_packet_acked(&cc, p, 0, 2000, 2100);
    quicly_bbr_update_rtt(&cc, 100, 2000, 2100);
    cc.type->cc_on_acked(&cc, &loss, 1200, 0, 0, 0, 1, 2100, 1200, NULL);
    ok(b->state == QUICLY_BBR_STATE_PROBE_RTT);

    quicly_cc_conf_t long_conf = {.init_cc = &quicly_cc_cubic_init, .initcwnd_packets = 100, .bbr_probe_rtt_interval_ms = 15000};
    quicly_cc_cubic_init.cb(&quicly_cc_cubic_init, &cc, &long_conf, 1200, 0);
    ok(quicly_cc_type_bbr.cc_switch(&cc));
    ok(b->probe_rtt_interval == 15000 * MS && b->min_rtt_filterlen == 30000 * MS);
    b->full_bw_reached = 1;
    b->state = QUICLY_BBR_STATE_PROBE_BW_CRUISE;
    b->min_rtt = b->probe_rtt_min_delay = 100 * MS;
    ok(quicly_bbr_packet_sent(&cc, p, 1200, 1200, 0, 11850));
    quicly_bbr_begin_ack(&cc, 12000);
    b->rtt_sample_valid = 1;
    quicly_bbr_packet_acked(&cc, p, 0, 11850, 12000);
    quicly_bbr_update_rtt(&cc, 150, 11850, 12000);
    cc.type->cc_on_acked(&cc, &loss, 1200, 0, 0, 0, 1, 12000, 1200, NULL);
    ok(b->state != QUICLY_BBR_STATE_PROBE_RTT && b->min_rtt == 100 * MS);

    ok(quicly_bbr_packet_sent(&cc, p, 1200, 1200, 1, 14950));
    quicly_bbr_begin_ack(&cc, 15100);
    b->rtt_sample_valid = 1;
    quicly_bbr_packet_acked(&cc, p, 1, 14950, 15100);
    quicly_bbr_update_rtt(&cc, 150, 14950, 15100);
    cc.type->cc_on_acked(&cc, &loss, 1200, 1, 0, 0, 2, 15100, 1200, NULL);
    ok(b->state == QUICLY_BBR_STATE_PROBE_RTT && b->min_rtt == 100 * MS);

    b->state = QUICLY_BBR_STATE_PROBE_BW_CRUISE;
    ok(quicly_bbr_packet_sent(&cc, p, 1200, 1200, 2, 30050));
    quicly_bbr_begin_ack(&cc, 30200);
    b->rtt_sample_valid = 1;
    quicly_bbr_packet_acked(&cc, p, 2, 30050, 30200);
    quicly_bbr_update_rtt(&cc, 150, 30050, 30200);
    cc.type->cc_on_acked(&cc, &loss, 1200, 2, 0, 0, 3, 30200, 1200, NULL);
    ok(b->min_rtt == 150 * MS);

    quicly_cc_conf_t off_conf = {.init_cc = &quicly_cc_bbr_init, .initcwnd_packets = 100, .bbr_probe_rtt_interval_ms = 0};
    quicly_cc_bbr_init.cb(&quicly_cc_bbr_init, &cc, &off_conf, 1200, 0);
    ok(b->probe_rtt_interval == UINT64_MAX && b->min_rtt_filterlen == UINT64_MAX);
    b->full_bw_reached = 1;
    b->state = QUICLY_BBR_STATE_PROBE_BW_CRUISE;
    b->min_rtt = b->probe_rtt_min_delay = 100 * MS;
    ok(quicly_bbr_packet_sent(&cc, p, 1200, 1200, 0, 59820));
    quicly_bbr_begin_ack(&cc, 60000);
    b->rtt_sample_valid = 1;
    quicly_bbr_packet_acked(&cc, p, 0, 59820, 60000);
    quicly_bbr_update_rtt(&cc, 180, 59820, 60000);
    cc.type->cc_on_acked(&cc, &loss, 1200, 0, 0, 0, 1, 60000, 1200, NULL);
    ok(b->state != QUICLY_BBR_STATE_PROBE_RTT && b->min_rtt == 100 * MS);
    loss.rtt.minimum = 80;
    ok(quicly_bbr_packet_sent(&cc, p, 1200, 1200, 1, 60920));
    quicly_bbr_begin_ack(&cc, 61000);
    b->rtt_sample_valid = 1;
    quicly_bbr_packet_acked(&cc, p, 1, 60920, 61000);
    quicly_bbr_update_rtt(&cc, 80, 60920, 61000);
    cc.type->cc_on_acked(&cc, &loss, 1200, 1, 0, 0, 2, 61000, 1200, NULL);
    ok(b->min_rtt == 80 * MS);
}

void test_bbr(void)
{
    subtest("muldiv-and-cc-switch", test_muldiv_and_cc_switch);
    subtest("first-rtt-persistent-congestion", test_first_rtt_persistent_congestion);
    subtest("sampler-and-delivery-rate", test_sampler_and_delivery_rate);
    subtest("ecn-regressions", test_ecn_regressions);
    subtest("loss-rounds-and-undo", test_loss_rounds_and_undo);
    subtest("startup-high-loss-and-next-round-promotion", test_startup_high_loss_and_next_round_promotion);
    subtest("rtt-filters-growth-and-probe-rtt", test_rtt_filters_growth_and_probe_rtt);
}
