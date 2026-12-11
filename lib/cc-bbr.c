/* BBRv3 congestion controller for quicly */
#include <assert.h>
#include <float.h>
#include <limits.h>
#include <math.h>
#include <string.h>
#include "quicly.h"
#include "quicly/cc-bbr.h"

_Static_assert(sizeof(quicly_bbr_packet_times_t) <= 24, "sentmap time payload");
_Static_assert(sizeof(quicly_bbr_packet_meta_t) <= 24, "sentmap metadata payload");

#define BBR_MAX_BW_FILTERLEN 1
#define BBR_EXTRA_ACKED_FILTERLEN 10
#define BBR_STARTUP_PACING_GAIN_H 277
#define BBR_DRAIN_PACING_GAIN_H 50
#define BBR_DEFAULT_CWND_GAIN_H 200
#define BBR_PROBE_RTT_CWND_GAIN_H 50
#define BBR_BETA_NUMER 7
#define BBR_BETA_DENOM 10
#define BBR_LOSS_THRESH_NUMER 2
#define BBR_LOSS_THRESH_DENOM 100
#define BBR_STARTUP_FULL_LOSS_CNT 6
#define BBR_HEADROOM_NUMER 15
#define BBR_HEADROOM_DENOM 100
#define BBR_MIN_RTT_FILTERLEN (10 * QUICLY_BBR_SECONDS)
#define BBR_PROBE_RTT_DURATION (200 * QUICLY_BBR_MILLISECONDS)
#define BBR_PACING_MARGIN_PERCENT 1
#define BBR_MAX_DRAIN_ROUNDS 3
#define BBR_MAX_BDP (10 * (1ULL << 30))

static inline uint64_t bbr_min(uint64_t a, uint64_t b)
{
    return a < b ? a : b;
}

static inline uint64_t bbr_max(uint64_t a, uint64_t b)
{
    return a > b ? a : b;
}

uint64_t quicly_bbr_time(double ms)
{
    if (!(ms >= 0))
        return 0;
    if (ms >= (double)UINT64_MAX / QUICLY_BBR_MILLISECONDS)
        return UINT64_MAX;
    return (uint64_t)(ms * QUICLY_BBR_MILLISECONDS);
}

const char *quicly_bbr_state_name(quicly_bbr_state_t state)
{
    switch (state) {
    case QUICLY_BBR_STATE_NONE:
        return "none";
    case QUICLY_BBR_STATE_STARTUP:
        return "startup";
    case QUICLY_BBR_STATE_DRAIN:
        return "drain";
    case QUICLY_BBR_STATE_PROBE_BW_DOWN:
        return "probe_bw_down";
    case QUICLY_BBR_STATE_PROBE_BW_CRUISE:
        return "probe_bw_cruise";
    case QUICLY_BBR_STATE_PROBE_BW_REFILL:
        return "probe_bw_refill";
    case QUICLY_BBR_STATE_PROBE_BW_UP:
        return "probe_bw_up";
    case QUICLY_BBR_STATE_PROBE_RTT:
        return "probe_rtt";
    default:
        return "invalid";
    }
}

const char *quicly_bbr_ack_phase_name(quicly_bbr_ack_phase_t phase)
{
    switch (phase) {
    case QUICLY_BBR_ACK_PHASE_INIT:
        return "init";
    case QUICLY_BBR_ACK_PHASE_PROBE_STARTING:
        return "probe_starting";
    case QUICLY_BBR_ACK_PHASE_PROBE_STOPPING:
        return "probe_stopping";
    case QUICLY_BBR_ACK_PHASE_PROBE_FEEDBACK:
        return "probe_feedback";
    case QUICLY_BBR_ACK_PHASE_REFILLING:
        return "refilling";
    default:
        return "invalid";
    }
}

static void advance_time(quicly_cc_bbr_t *b, double now)
{
    uint64_t at = quicly_bbr_time(now);
    if (at > b->event_time)
        b->event_time = at;
}

static uint32_t bbr_rand_n(uint64_t *state, uint32_t n)
{
    assert(n != 0);
    uint64_t z = (*state += UINT64_C(0x9e3779b97f4a7c15));
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return (uint32_t)(((uint64_t)(uint32_t)(z ^ (z >> 31)) * n) >> 32);
}

void quicly_bbr_wf_update(quicly_bbr_wf_t *wf, uint64_t value, uint64_t ts)
{
    if (wf->samples[0].value <= value || ts - wf->samples[2].ts > wf->win) {
        wf->samples[0].value = wf->samples[1].value = wf->samples[2].value = value;
        wf->samples[0].ts = wf->samples[1].ts = wf->samples[2].ts = ts;
        return;
    }
    if (wf->samples[1].value <= value) {
        wf->samples[1].value = wf->samples[2].value = value;
        wf->samples[1].ts = wf->samples[2].ts = ts;
    } else if (wf->samples[2].value <= value) {
        wf->samples[2].value = value;
        wf->samples[2].ts = ts;
    }
    if (ts - wf->samples[1].ts > wf->win) {
        wf->samples[0] = wf->samples[2];
        wf->samples[1].value = wf->samples[2].value = value;
        wf->samples[1].ts = wf->samples[2].ts = ts;
        return;
    }
    if (ts - wf->samples[0].ts > wf->win) {
        wf->samples[0] = wf->samples[1];
        wf->samples[1] = wf->samples[2];
        wf->samples[2].value = value;
        wf->samples[2].ts = ts;
        return;
    }
    if (wf->samples[0].value == wf->samples[1].value && ts - wf->samples[0].ts > wf->win / 4) {
        wf->samples[1].value = wf->samples[2].value = value;
        wf->samples[1].ts = wf->samples[2].ts = ts;
        return;
    }
    if (wf->samples[1].value == wf->samples[2].value && ts - wf->samples[0].ts > wf->win / 2) {
        wf->samples[2].value = value;
        wf->samples[2].ts = ts;
    }
}

static void sampler_begin_ack(quicly_bbr_rst_t *rst)
{
    rst->rs = (quicly_bbr_rs_t){.interval = UINT64_MAX, .prior_ts = UINT64_MAX, .last_acked_pkt_id = -1};
    rst->selected_lost = 0;
}

static void sampler_finish_ack(quicly_cc_bbr_t *b)
{
    quicly_bbr_rst_t *rst = &b->rst;
    quicly_bbr_rs_t *rs = &rst->rs;
    b->delivery_rate_sec = 0;
    if (rs->prior_ts == UINT64_MAX)
        return;
    rs->interval = bbr_max(rs->send_elapsed, rs->ack_elapsed);
    rs->delivered = rst->delivered - rs->prior_delivered;
    rs->lost = rst->lost - rst->selected_lost;
    if (rs->interval == 0 || rs->interval < b->raw_min_rtt)
        return;
    b->delivery_rate_sec = quicly_bbr_muldiv(rs->delivered, QUICLY_BBR_SECONDS, rs->interval);
}

void quicly_bbr_set_app_limited(quicly_cc_t *cc, uint64_t inflight)
{
    quicly_bbr_rst_t *rst = &cc->state.bbr.rst;
    uint64_t marker = rst->delivered > UINT64_MAX - inflight ? UINT64_MAX : rst->delivered + inflight;
    rst->app_limited = marker != 0 ? marker : 1;
}

static inline uint64_t min_pipe_cwnd(size_t mtu)
{
    return (uint64_t)mtu * 4;
}

static int bbr_is_in_probe_bw(const quicly_cc_bbr_t *b)
{
    switch (b->state) {
    case QUICLY_BBR_STATE_PROBE_BW_DOWN:
    case QUICLY_BBR_STATE_PROBE_BW_CRUISE:
    case QUICLY_BBR_STATE_PROBE_BW_REFILL:
    case QUICLY_BBR_STATE_PROBE_BW_UP:
        return 1;
    default:
        return 0;
    }
}

static int bbr_is_probing_bw(const quicly_cc_bbr_t *b)
{
    switch (b->state) {
    case QUICLY_BBR_STATE_STARTUP:
    case QUICLY_BBR_STATE_PROBE_BW_REFILL:
    case QUICLY_BBR_STATE_PROBE_BW_UP:
        return 1;
    default:
        return 0;
    }
}

static inline void bbr_start_round(quicly_cc_bbr_t *b)
{
    b->next_round_delivered = b->rst.delivered;
}

static void bbr_reset_congestion_signals(quicly_cc_bbr_t *b)
{
    b->is_loss_in_round = 0;
    b->bw_latest = 0;
    b->inflight_latest = 0;
}

static void bbr_bound_bw_for_model(quicly_cc_bbr_t *b)
{
    b->bw = bbr_min(bbr_min(b->max_bw, b->bw_shortterm), b->ecn_bw);
}

static void bbr_reset_shortterm_model(quicly_cc_bbr_t *b)
{
    b->bw_shortterm = UINT64_MAX;
    b->inflight_shortterm = UINT64_MAX;
    bbr_bound_bw_for_model(b);
}

static void bbr_reset_full_bw(quicly_cc_bbr_t *b)
{
    b->full_bw = 0;
    b->full_bw_count = 0;
    b->full_bw_now = 0;
}

static void bbr_pick_probe_wait(quicly_cc_bbr_t *b)
{
    b->rounds_since_probe_up = bbr_rand_n(&b->rng, 2);
    b->bw_probe_wait = 2 * QUICLY_BBR_SECONDS + bbr_rand_n(&b->rng, QUICLY_BBR_SECONDS + 1);
}

static uint64_t bbr_calc_pacing_interval(uint64_t current, uint64_t bw, uint64_t ecn_bw, uint64_t gain_h, int allow_increase)
{
    if (bw == 0)
        return current;
    uint64_t interval_m = (QUICLY_BBR_SECONDS << 10) * 100 * 100 / gain_h / bw / (100 - BBR_PACING_MARGIN_PERCENT);
    if (ecn_bw != UINT64_MAX)
        interval_m = bbr_max(interval_m, (QUICLY_BBR_SECONDS << 10) / ecn_bw);
    interval_m = bbr_max(interval_m, 1);
    return allow_increase || ecn_bw != UINT64_MAX || interval_m < current ? interval_m : current;
}

static void bbr_set_pacing_rate_with_gain(quicly_cc_bbr_t *b, uint64_t gain_h)
{
    b->pacing_interval_m =
        bbr_calc_pacing_interval(b->pacing_interval_m, b->bw, b->ecn_bw, gain_h, b->full_bw_reached || bbr_is_in_probe_bw(b));
}

static void bbr_set_send_quantum(quicly_cc_bbr_t *b)
{
    size_t quantum = 64 * 1024;
    if (b->pacing_interval_m != 0)
        quantum = (size_t)bbr_min(quantum, (QUICLY_BBR_MILLISECONDS << 10) / b->pacing_interval_m);
    b->send_quantum = (size_t)bbr_max(quantum, 2 * b->mtu);
}

static void bbr_update_pacing(quicly_cc_bbr_t *b)
{
    bbr_set_pacing_rate_with_gain(b, b->pacing_gain_h);
    bbr_set_send_quantum(b);
    b->offload_budget = 3 * b->send_quantum;
}

static uint64_t bbr_bdp_multiple(quicly_cc_bbr_t *b, uint64_t gain_h)
{
    if (b->min_rtt == UINT64_MAX)
        return b->initial_cwnd;
    if (b->min_rtt != 0 && b->bw > BBR_MAX_BDP * QUICLY_BBR_SECONDS / b->min_rtt)
        b->bdp = BBR_MAX_BDP;
    else
        b->bdp = bbr_max(b->bw * b->min_rtt / QUICLY_BBR_SECONDS, 1);
    return b->bdp * gain_h / 100;
}

static uint64_t bbr_quantization_budget(quicly_cc_bbr_t *b, uint64_t inflight)
{
    b->offload_budget = 3 * b->send_quantum;
    inflight = bbr_max(inflight, b->offload_budget);
    inflight = bbr_max(inflight, min_pipe_cwnd(b->mtu));
    if (b->state == QUICLY_BBR_STATE_PROBE_BW_UP)
        inflight += 2 * b->mtu;
    return inflight;
}

static uint64_t bbr_inflight(quicly_cc_bbr_t *b, uint64_t gain_h)
{
    return bbr_quantization_budget(b, bbr_bdp_multiple(b, gain_h));
}

static uint64_t bbr_inflight_with_headroom(const quicly_cc_bbr_t *b)
{
    if (b->inflight_longterm == UINT64_MAX)
        return UINT64_MAX;
    uint64_t headroom = bbr_max(b->mtu, b->inflight_longterm * BBR_HEADROOM_NUMER / BBR_HEADROOM_DENOM);
    uint64_t mpcwnd = min_pipe_cwnd(b->mtu);
    return b->inflight_longterm > headroom ? bbr_max(b->inflight_longterm - headroom, mpcwnd) : mpcwnd;
}

static uint64_t bbr_probe_rtt_cwnd(quicly_cc_bbr_t *b)
{
    return bbr_max(bbr_bdp_multiple(b, BBR_PROBE_RTT_CWND_GAIN_H), min_pipe_cwnd(b->mtu));
}

static void bbr_save_cwnd(quicly_cc_bbr_t *b)
{
    if (!b->in_loss_recovery && b->state != QUICLY_BBR_STATE_PROBE_RTT)
        b->prior_cwnd = b->cwnd;
    else
        b->prior_cwnd = bbr_max(b->prior_cwnd, b->cwnd);
}

static void bbr_restore_cwnd(quicly_cc_bbr_t *b)
{
    b->cwnd = bbr_max(b->cwnd, b->prior_cwnd);
}

static void bbr_bound_cwnd_for_model(quicly_cc_bbr_t *b)
{
    uint64_t cap = UINT64_MAX;
    if (bbr_is_in_probe_bw(b) && b->state != QUICLY_BBR_STATE_PROBE_BW_CRUISE)
        cap = b->inflight_longterm;
    else if (b->state == QUICLY_BBR_STATE_PROBE_RTT || b->state == QUICLY_BBR_STATE_PROBE_BW_CRUISE)
        cap = bbr_inflight_with_headroom(b);
    cap = bbr_min(bbr_min(cap, b->inflight_shortterm), b->ecn_cwnd);
    cap = bbr_max(cap, min_pipe_cwnd(b->mtu));
    b->cwnd = bbr_min(b->cwnd, cap);
}

static void bbr_set_cwnd(quicly_cc_bbr_t *b, uint64_t bytes_delivered)
{
    b->max_inflight = bbr_quantization_budget(b, bbr_bdp_multiple(b, b->cwnd_gain_h) + b->extra_acked);
    if (b->full_bw_reached) {
        b->cwnd = bbr_min(b->cwnd + bytes_delivered, b->max_inflight);
    } else if (b->cwnd < b->max_inflight || b->rst.delivered < b->initial_cwnd) {
        b->cwnd += bytes_delivered;
    }
    b->cwnd = bbr_max(b->cwnd, min_pipe_cwnd(b->mtu));
    if (b->state == QUICLY_BBR_STATE_PROBE_RTT)
        b->cwnd = bbr_min(b->cwnd, bbr_probe_rtt_cwnd(b));
    bbr_bound_cwnd_for_model(b);
}

static void bbr_enter_startup(quicly_cc_bbr_t *b)
{
    b->state = QUICLY_BBR_STATE_STARTUP;
    b->pacing_gain_h = BBR_STARTUP_PACING_GAIN_H;
    b->cwnd_gain_h = BBR_DEFAULT_CWND_GAIN_H;
}

static void bbr_enter_drain(quicly_cc_bbr_t *b)
{
    b->state = QUICLY_BBR_STATE_DRAIN;
    b->pacing_gain_h = BBR_DRAIN_PACING_GAIN_H;
    b->cwnd_gain_h = BBR_DEFAULT_CWND_GAIN_H;
    b->drain_start_round = b->round_count;
}

static void bbr_enter_probe_bw_down_common(quicly_cc_bbr_t *b, uint64_t ts)
{
    b->probe_up_acked_per_inc = UINT64_MAX;
    bbr_pick_probe_wait(b);
    b->cycle_stamp = ts;
    b->ack_phase = QUICLY_BBR_ACK_PHASE_PROBE_STOPPING;
    bbr_start_round(b);
    b->state = QUICLY_BBR_STATE_PROBE_BW_DOWN;
    b->pacing_gain_h = 90;
    b->cwnd_gain_h = BBR_DEFAULT_CWND_GAIN_H;
}

static void bbr_start_probe_bw_down(quicly_cc_bbr_t *b, uint64_t ts)
{
    bbr_reset_congestion_signals(b);
    bbr_enter_probe_bw_down_common(b, ts);
}

static void bbr_start_probe_bw_cruise(quicly_cc_bbr_t *b)
{
    b->state = QUICLY_BBR_STATE_PROBE_BW_CRUISE;
    b->pacing_gain_h = 100;
    b->cwnd_gain_h = BBR_DEFAULT_CWND_GAIN_H;
}

static void bbr_start_probe_bw_refill(quicly_cc_bbr_t *b)
{
    bbr_reset_shortterm_model(b);
    b->bw_probe_up_rounds = 0;
    b->bw_probe_up_acked = 0;
    b->prev_probe_precautionary = 0;
    b->ack_phase = QUICLY_BBR_ACK_PHASE_REFILLING;
    bbr_start_round(b);
    b->state = QUICLY_BBR_STATE_PROBE_BW_REFILL;
    b->pacing_gain_h = 100;
    b->cwnd_gain_h = BBR_DEFAULT_CWND_GAIN_H;
}

static void bbr_raise_inflight_longterm_slope(quicly_cc_bbr_t *b)
{
    uint64_t growth = 1ULL << b->bw_probe_up_rounds;
    b->bw_probe_up_rounds = (size_t)bbr_min(b->bw_probe_up_rounds + 1, 30);
    b->probe_up_acked_per_inc = bbr_max(b->cwnd / growth, b->mtu);
}

static void bbr_start_probe_bw_up(quicly_cc_bbr_t *b)
{
    b->ack_phase = QUICLY_BBR_ACK_PHASE_PROBE_STARTING;
    bbr_start_round(b);
    bbr_reset_full_bw(b);
    b->full_bw = b->delivery_rate_sec;
    b->state = QUICLY_BBR_STATE_PROBE_BW_UP;
    b->pacing_gain_h = 125;
    b->cwnd_gain_h = 225;
    bbr_raise_inflight_longterm_slope(b);
}

static void bbr_reset_loss_batch(quicly_bbr_loss_batch_t *batch)
{
    *batch = (quicly_bbr_loss_batch_t){.first_pn = -1, .last_pn = -1};
}

static void bbr_record_loss_batch(quicly_bbr_loss_batch_t *batch, int64_t pn, size_t pktlen, uint64_t tx_in_flight)
{
    if (batch->events == 0) {
        batch->first_pn = batch->last_pn = pn;
        batch->events = 1;
    } else {
        if (batch->last_pn < 0 || pn < 0 || pn != batch->last_pn + 1)
            ++batch->events;
        batch->last_pn = pn;
    }
    batch->bytes += pktlen;
    batch->max_inflight = bbr_max(batch->max_inflight, tx_in_flight);
}

static void bbr_apply_loss_batch(quicly_cc_bbr_t *b, quicly_bbr_loss_batch_t *batch)
{
    if (batch->events == 0)
        return;
    size_t added = batch->events;
    if (b->last_lost_pkt_num >= 0 && batch->first_pn >= 0 && batch->first_pn == b->last_lost_pkt_num + 1)
        --added;
    b->bytes_lost_in_round += batch->bytes;
    b->loss_events_in_round += added;
    b->last_lost_pkt_num = batch->last_pn;
    b->loss_round_max_inflight = bbr_max(b->loss_round_max_inflight, batch->max_inflight);
    bbr_reset_loss_batch(batch);
}

static void bbr_merge_pending_losses(quicly_cc_bbr_t *b, uint64_t bytes_lost)
{
    int had_pkt_loss = b->saw_pkt_loss;
    b->saw_pkt_loss = 0;
    bbr_apply_loss_batch(b, &b->pending_losses);
    if (!had_pkt_loss && bytes_lost != 0) {
        if (!b->is_loss_in_round) {
            b->loss_round_delivered = b->rst.delivered;
            b->loss_round_max_pkt_id = b->rst.pkt_id;
            b->loss_round_start_lost = b->rst.lost;
            b->is_loss_in_round = 1;
        }
        b->bytes_lost_in_round += bytes_lost;
        ++b->loss_events_in_round;
        b->last_lost_pkt_num = -1;
    }
}

static void bbr_clear_next_round_undo(quicly_cc_bbr_t *b)
{
    b->next_undo_valid = 0;
    b->next_undo_probing_bw = 0;
    b->next_undo_adapted_longterm = 0;
    b->next_undo_state = QUICLY_BBR_STATE_NONE;
    b->next_undo_prior_cwnd = 0;
    b->next_undo_bw_shortterm = 0;
    b->next_undo_inflight_shortterm = 0;
    b->next_undo_inflight_longterm = 0;
    bbr_reset_loss_batch(&b->next_undo_losses);
}

static void bbr_save_next_round_undo(quicly_cc_bbr_t *b)
{
    b->next_undo_valid = 1;
    b->next_undo_probing_bw = bbr_is_probing_bw(b) != 0;
    b->next_undo_prior_cwnd =
        (!b->in_loss_recovery && b->state != QUICLY_BBR_STATE_PROBE_RTT) ? b->cwnd : bbr_max(b->prior_cwnd, b->cwnd);
    b->next_undo_state = QUICLY_BBR_STATE_NONE;
    b->next_undo_bw_shortterm = b->bw_shortterm;
    b->next_undo_inflight_shortterm = b->inflight_shortterm;
    b->next_undo_inflight_longterm = b->inflight_longterm;
    b->next_undo_adapted_longterm = 0;
    b->next_undo_losses = b->next_round_losses;
}

static void bbr_promote_next_round_losses(quicly_cc_bbr_t *b, uint64_t ts)
{
    b->loss_round_delivered = b->rst.delivered;
    b->loss_round_start_ts = ts;
    b->loss_round_max_pkt_id = b->rst.pkt_id;
    b->loss_round_start_lost = b->rst.lost;
    b->is_loss_in_round = 1;
    if (b->in_loss_recovery)
        b->loss_round_in_recovery = 1;

    if (b->next_undo_valid) {
        quicly_bbr_loss_batch_t full_losses = b->next_round_losses;
        quicly_bbr_loss_batch_t base_losses = b->next_undo_losses;

        /* seed undo counters from any non-undoable losses queued before a CE mark */
        bbr_apply_loss_batch(b, &base_losses);
        b->prior_cwnd = (!b->in_loss_recovery && b->state != QUICLY_BBR_STATE_PROBE_RTT)
                            ? b->next_undo_prior_cwnd
                            : bbr_max(b->prior_cwnd, b->next_undo_prior_cwnd);
        b->undo_state = b->next_undo_state;
        b->undo_bw_shortterm = b->bw_shortterm;
        b->undo_inflight_shortterm = b->inflight_shortterm;
        b->undo_inflight_longterm = b->next_undo_adapted_longterm ? b->next_undo_inflight_longterm : b->inflight_longterm;
        b->undo_round_count = b->loss_round_count;
        b->undo_bytes_lost_in_round = b->bytes_lost_in_round;
        b->undo_loss_events_in_round = b->loss_events_in_round;
        b->undo_last_lost_pkt_num = b->last_lost_pkt_num;
        b->undo_loss_round_max_inflight = b->loss_round_max_inflight;
        b->undo_loss_round_in_recovery = b->undo_loss_events_in_round != 0 ? b->loss_round_in_recovery : 0;
        bbr_clear_next_round_undo(b);

        b->bytes_lost_in_round = 0;
        b->loss_events_in_round = 0;
        b->last_lost_pkt_num = -1;
        b->loss_round_max_inflight = 0;
        bbr_apply_loss_batch(b, &full_losses);
        bbr_reset_loss_batch(&b->next_round_losses);
        b->undo_loss_in_round = 1;
    } else {
        bbr_apply_loss_batch(b, &b->next_round_losses);
        b->undo_loss_in_round = 0;
    }
}

static int bbr_is_next_loss_round_pkt(const quicly_cc_bbr_t *b, int64_t pn, uint64_t lost, uint64_t sent_ts)
{
    if (!b->is_loss_in_round && !b->next_undo_valid && b->next_round_losses.events == 0)
        return 0;
    if (b->rst.pkt_id > b->loss_round_max_pkt_id && pn >= 0)
        return pn > b->loss_round_max_pkt_id;
    if (b->loss_round_start_lost != 0 && lost >= b->loss_round_start_lost)
        return 1;
    return sent_ts > b->loss_round_start_ts;
}

static void bbr_undo_next_round_loss(quicly_cc_bbr_t *b)
{
    uint64_t prior_cwnd = 0;
    if (b->next_undo_valid) {
        prior_cwnd = b->next_undo_prior_cwnd;
        b->next_round_losses = b->next_undo_losses;
        b->bw_shortterm = bbr_max(b->bw_shortterm, b->next_undo_bw_shortterm);
        b->inflight_shortterm = bbr_max(b->inflight_shortterm, b->next_undo_inflight_shortterm);
        b->inflight_longterm = bbr_max(b->inflight_longterm, b->next_undo_inflight_longterm);
        if (b->next_undo_state == QUICLY_BBR_STATE_PROBE_BW_UP && b->state != QUICLY_BBR_STATE_PROBE_BW_UP &&
            b->state != QUICLY_BBR_STATE_PROBE_RTT)
            bbr_start_probe_bw_refill(b);
        bbr_clear_next_round_undo(b);
    } else {
        bbr_reset_loss_batch(&b->next_round_losses);
    }
    if (b->pending_losses.events == 0 && b->next_round_losses.events == 0)
        b->saw_pkt_loss = 0;
    if (!b->loss_round_in_recovery && b->next_round_losses.events == 0) {
        b->congestion_recovery_start_ts = UINT64_MAX;
        b->in_loss_recovery = 0;
        b->round_count_at_recovery = UINT64_MAX;
        bbr_restore_cwnd(b);
        b->cwnd = bbr_max(b->cwnd, prior_cwnd);
    }
    bbr_bound_bw_for_model(b);
}

static void bbr_save_state_upon_loss(quicly_cc_bbr_t *b)
{
    bbr_apply_loss_batch(b, &b->pending_losses);
    bbr_save_cwnd(b);
    /* only a loss-induced phase change needs to be undone */
    b->undo_state = QUICLY_BBR_STATE_NONE;
    b->undo_bw_shortterm = b->bw_shortterm;
    b->undo_inflight_shortterm = b->inflight_shortterm;
    b->undo_inflight_longterm = b->inflight_longterm;
    b->undo_round_count = b->loss_round_count;
    b->undo_bytes_lost_in_round = b->bytes_lost_in_round;
    b->undo_loss_events_in_round = b->loss_events_in_round;
    b->undo_last_lost_pkt_num = b->last_lost_pkt_num;
    b->undo_loss_round_max_inflight = b->loss_round_max_inflight;
    b->undo_loss_round_in_recovery = b->loss_round_in_recovery;
}

static void bbr_note_loss(quicly_cc_bbr_t *b, uint64_t ts)
{
    if (!b->is_loss_in_round) {
        b->loss_round_delivered = b->rst.delivered;
        b->loss_round_start_ts = ts;
        b->loss_round_max_pkt_id = b->rst.pkt_id;
        b->loss_round_start_lost = b->rst.lost;
    }
    if (!b->undo_loss_in_round) {
        bbr_save_state_upon_loss(b);
        b->undo_loss_in_round = 1;
    }
    b->is_loss_in_round = 1;
    if (b->in_loss_recovery)
        b->loss_round_in_recovery = 1;
}

static void bbr_on_spurious_congestion(quicly_cc_bbr_t *b, uint64_t ts)
{
    int same_loss_round = b->loss_round_count == b->undo_round_count;
    bbr_restore_cwnd(b);
    b->undo_loss_in_round = 0;
    if (b->next_round_losses.events == 0)
        b->saw_pkt_loss = 0;
    bbr_reset_loss_batch(&b->pending_losses);
    /* discard this episode's loss events while preserving earlier episodes in the same round */
    b->bytes_lost_in_round = same_loss_round ? b->undo_bytes_lost_in_round : 0;
    b->loss_events_in_round = same_loss_round ? b->undo_loss_events_in_round : 0;
    b->last_lost_pkt_num = same_loss_round ? b->undo_last_lost_pkt_num : -1;
    b->loss_round_max_inflight = same_loss_round ? b->undo_loss_round_max_inflight : 0;
    b->loss_round_in_recovery = same_loss_round ? b->undo_loss_round_in_recovery : 0;
    b->is_loss_in_round = b->loss_events_in_round != 0;

    bbr_reset_full_bw(b);
    b->bw_shortterm = bbr_max(b->bw_shortterm, b->undo_bw_shortterm);
    b->inflight_shortterm = bbr_max(b->inflight_shortterm, b->undo_inflight_shortterm);
    if (!b->next_undo_adapted_longterm)
        b->inflight_longterm = bbr_max(b->inflight_longterm, b->undo_inflight_longterm);

    if (b->undo_state == QUICLY_BBR_STATE_STARTUP && b->state != QUICLY_BBR_STATE_STARTUP) {
        b->full_bw_reached = 0;
        if (b->state != QUICLY_BBR_STATE_PROBE_RTT)
            bbr_enter_startup(b);
    } else if (!b->next_undo_valid && b->undo_state == QUICLY_BBR_STATE_PROBE_BW_UP && b->state != QUICLY_BBR_STATE_PROBE_BW_UP) {
        if (b->state != QUICLY_BBR_STATE_PROBE_RTT)
            bbr_start_probe_bw_refill(b);
    }
    b->undo_state = QUICLY_BBR_STATE_NONE;
    bbr_bound_bw_for_model(b);

    if (b->next_round_losses.events != 0) {
        b->in_loss_recovery = 1;
        if (!b->is_loss_in_round)
            bbr_promote_next_round_losses(b, ts);
        return;
    }
    if (!b->is_loss_in_round) {
        b->congestion_recovery_start_ts = UINT64_MAX;
        b->in_loss_recovery = 0;
        b->round_count_at_recovery = UINT64_MAX;
    }
}

static inline int bbr_is_inflight_too_high(const quicly_bbr_rs_t *rs)
{
    return rs->lost * BBR_LOSS_THRESH_DENOM > rs->tx_in_flight * BBR_LOSS_THRESH_NUMER;
}

static inline uint64_t bbr_target_inflight(const quicly_cc_bbr_t *b)
{
    return bbr_min(b->bdp, b->cwnd);
}

static uint64_t bbr_inflight_at_loss(size_t pktlen, const quicly_bbr_rs_t *rs)
{
    assert(rs->tx_in_flight >= pktlen && rs->lost >= pktlen);
    uint64_t inflight_prev = rs->tx_in_flight - pktlen;
    uint64_t lost_prev = rs->lost - pktlen;
    if (inflight_prev * BBR_LOSS_THRESH_NUMER < lost_prev * BBR_LOSS_THRESH_DENOM)
        return inflight_prev;
    uint64_t lost_prefix = (inflight_prev * BBR_LOSS_THRESH_NUMER - lost_prev * BBR_LOSS_THRESH_DENOM) /
                           (BBR_LOSS_THRESH_DENOM - BBR_LOSS_THRESH_NUMER);
    return inflight_prev + lost_prefix;
}

static void bbr_handle_inflight_too_high(quicly_cc_bbr_t *b, const quicly_bbr_rs_t *rs, uint64_t ts, int is_next_round)
{
    b->prev_probe_too_high = 1;
    b->is_bw_probe_sample = 0;
    if (!rs->is_app_limited) {
        b->inflight_longterm = bbr_max(rs->tx_in_flight, bbr_target_inflight(b) * BBR_BETA_NUMER / BBR_BETA_DENOM);
        if (is_next_round)
            b->next_undo_adapted_longterm = 1;
    }
    if (b->state == QUICLY_BBR_STATE_PROBE_BW_UP) {
        if (is_next_round)
            b->next_undo_state = QUICLY_BBR_STATE_PROBE_BW_UP;
        else
            b->undo_state = QUICLY_BBR_STATE_PROBE_BW_UP;
        bbr_start_probe_bw_down(b, ts);
    }
}

static void bbr_handle_lost_packet(quicly_cc_bbr_t *b, int64_t pn, size_t pktlen, uint64_t lost, uint64_t tx_in_flight,
                                   int is_app_limited, uint64_t ts, int is_next_round)
{
    b->saw_pkt_loss = 1;
    /* count discontiguous lost PN ranges; packets sent after the active loss round began belong to the next round */
    if (is_next_round) {
        if (!b->next_undo_valid)
            bbr_save_next_round_undo(b);
        bbr_record_loss_batch(&b->next_round_losses, pn, pktlen, tx_in_flight);
    } else {
        bbr_note_loss(b, ts);
        bbr_record_loss_batch(&b->pending_losses, pn, pktlen, tx_in_flight);
    }
    if (!b->is_bw_probe_sample)
        return;

    assert(b->rst.lost >= lost);
    quicly_bbr_rs_t rs = {.tx_in_flight = tx_in_flight, .lost = b->rst.lost - lost, .is_app_limited = is_app_limited};
    if (bbr_is_inflight_too_high(&rs)) {
        rs.tx_in_flight = bbr_inflight_at_loss(pktlen, &rs);
        bbr_handle_inflight_too_high(b, &rs, ts, is_next_round);
    }
}

static void bbr_update_latest_delivery_signals(quicly_cc_bbr_t *b)
{
    b->loss_round_start = 0;
    b->bw_latest = bbr_max(b->bw_latest, b->delivery_rate_sec);
    b->inflight_latest = bbr_max(b->inflight_latest, b->rst.rs.delivered);
    if (b->rst.rs.prior_delivered >= b->loss_round_delivered) {
        b->loss_round_delivered = b->rst.delivered;
        b->loss_round_start = 1;
    }
}

static void bbr_advance_latest_delivery_signals(quicly_cc_bbr_t *b, uint64_t ts)
{
    if (!b->loss_round_start)
        return;
    b->bw_latest = b->delivery_rate_sec;
    b->inflight_latest = b->rst.rs.delivered;
    ++b->loss_round_count;
    b->bytes_lost_in_round = 0;
    b->loss_events_in_round = 0;
    b->last_lost_pkt_num = -1;
    b->loss_round_max_inflight = 0;
    b->loss_round_in_recovery = 0;
    if (b->next_round_losses.events != 0)
        bbr_promote_next_round_losses(b, ts);
    else if (b->in_loss_recovery)
        b->loss_round_in_recovery = 1;
}

static void bbr_update_max_bw(quicly_cc_bbr_t *b, uint64_t pkt_delivered)
{
    if (pkt_delivered >= b->next_round_delivered) {
        bbr_start_round(b);
        ++b->round_count;
        ++b->rounds_since_probe_up;
        b->round_start = 1;
    } else {
        b->round_start = 0;
    }
    if (b->delivery_rate_sec != 0 && (b->delivery_rate_sec >= b->max_bw || !b->rst.rs.is_app_limited)) {
        quicly_bbr_wf_update(&b->max_bw_filter, b->delivery_rate_sec, b->cycle_count);
        b->max_bw = b->max_bw_filter.samples[0].value;
    }
}

static void bbr_update_congestion_signals(quicly_cc_bbr_t *b, uint64_t pkt_delivered, uint64_t bytes_lost)
{
    bbr_update_max_bw(b, pkt_delivered);
    bbr_merge_pending_losses(b, bytes_lost);
    if (!b->loss_round_start) {
        if (b->is_loss_in_round)
            b->loss_round_max_inflight = bbr_max(b->loss_round_max_inflight, b->rst.rs.tx_in_flight);
        bbr_bound_bw_for_model(b);
        return;
    }
    if (b->is_loss_in_round && b->loss_round_max_inflight == 0)
        b->loss_round_max_inflight = b->rst.rs.tx_in_flight;
    if (!bbr_is_probing_bw(b) && !(b->next_undo_valid && b->next_undo_probing_bw) && b->is_loss_in_round) {
        if (b->bw_shortterm == UINT64_MAX)
            b->bw_shortterm = b->max_bw;
        if (b->inflight_shortterm == UINT64_MAX)
            b->inflight_shortterm = b->cwnd;
        b->bw_shortterm = bbr_max(b->bw_latest, b->bw_shortterm * BBR_BETA_NUMER / BBR_BETA_DENOM);
        b->inflight_shortterm = bbr_max(b->inflight_latest, b->inflight_shortterm * BBR_BETA_NUMER / BBR_BETA_DENOM);
    }
    bbr_bound_bw_for_model(b);
    b->is_loss_in_round = 0;
    b->undo_loss_in_round = 0;
}

static void bbr_update_ack_aggregation(quicly_cc_bbr_t *b, uint64_t bytes_delivered, uint64_t ts)
{
    uint64_t interval = ts - b->extra_acked_interval_start;
    uint64_t expected = b->bw * interval / QUICLY_BBR_SECONDS;
    if (b->extra_acked_delivered <= expected) {
        b->extra_acked_delivered = 0;
        b->extra_acked_interval_start = ts;
        expected = 0;
    }
    b->extra_acked_delivered += bytes_delivered;
    uint64_t extra = b->extra_acked_delivered <= expected ? 0 : bbr_min(b->extra_acked_delivered - expected, b->cwnd);
    b->extra_acked_filter.win = b->full_bw_reached ? BBR_EXTRA_ACKED_FILTERLEN : 1;
    quicly_bbr_wf_update(&b->extra_acked_filter, extra, b->round_count);
    b->extra_acked = b->extra_acked_filter.samples[0].value;
}

static void bbr_check_full_bw_reached(quicly_cc_bbr_t *b)
{
    if (b->full_bw_now || !b->round_start || b->rst.rs.is_app_limited)
        return;
    if (b->delivery_rate_sec * 100 >= b->full_bw * 125) {
        bbr_reset_full_bw(b);
        b->full_bw = b->delivery_rate_sec;
        return;
    }
    ++b->full_bw_count;
    b->full_bw_now = b->full_bw_count >= 3;
    if (b->full_bw_now)
        b->full_bw_reached = 1;
}

static void bbr_check_startup_done(quicly_cc_bbr_t *b)
{
    if (!b->full_bw_reached && b->loss_round_start && b->loss_round_in_recovery &&
        b->loss_events_in_round >= BBR_STARTUP_FULL_LOSS_CNT) {
        quicly_bbr_rs_t round_rs = {.tx_in_flight = b->loss_round_max_inflight, .lost = b->bytes_lost_in_round};
        if (bbr_is_inflight_too_high(&round_rs)) {
            b->undo_state = QUICLY_BBR_STATE_STARTUP;
            b->full_bw_reached = 1;
            b->inflight_longterm = bbr_max(bbr_bdp_multiple(b, b->cwnd_gain_h), b->inflight_latest);
        }
    }
    if (b->state == QUICLY_BBR_STATE_STARTUP && b->full_bw_reached)
        bbr_enter_drain(b);
}

static void bbr_check_drain_done(quicly_cc_bbr_t *b, uint64_t ts)
{
    if (b->state == QUICLY_BBR_STATE_DRAIN &&
        (b->bytes_in_flight <= bbr_inflight(b, 100) || b->round_count > b->drain_start_round + BBR_MAX_DRAIN_ROUNDS))
        bbr_start_probe_bw_down(b, ts);
}

static int bbr_adapt_longterm_model(quicly_cc_bbr_t *b, uint64_t bytes_delivered)
{
    if (b->ack_phase == QUICLY_BBR_ACK_PHASE_PROBE_STARTING && b->round_start)
        b->ack_phase = QUICLY_BBR_ACK_PHASE_PROBE_FEEDBACK;
    if (b->ack_phase == QUICLY_BBR_ACK_PHASE_PROBE_STOPPING && b->round_start) {
        b->is_bw_probe_sample = 0;
        b->ack_phase = QUICLY_BBR_ACK_PHASE_INIT;
        if (bbr_is_in_probe_bw(b) && !b->rst.rs.is_app_limited)
            ++b->cycle_count;
        if (bbr_is_in_probe_bw(b) && b->prev_probe_precautionary && !b->prev_probe_too_high) {
            bbr_start_probe_bw_refill(b);
            return 1;
        }
    }
    if (!bbr_is_inflight_too_high(&b->rst.rs)) {
        if (b->inflight_longterm == UINT64_MAX)
            return 0;
        if (b->rst.rs.tx_in_flight > b->inflight_longterm)
            b->inflight_longterm = b->rst.rs.tx_in_flight;
        if (b->state == QUICLY_BBR_STATE_PROBE_BW_UP && b->rst.is_cwnd_limited && b->cwnd >= b->inflight_longterm) {
            b->bw_probe_up_acked += bytes_delivered;
            if (b->bw_probe_up_acked >= b->probe_up_acked_per_inc) {
                uint64_t delta = b->bw_probe_up_acked / b->probe_up_acked_per_inc;
                b->bw_probe_up_acked -= delta * b->probe_up_acked_per_inc;
                b->inflight_longterm += delta * b->mtu;
            }
            if (b->round_start)
                bbr_raise_inflight_longterm_slope(b);
        }
    }
    return 0;
}

static int bbr_is_time_to_probe_bw(quicly_cc_bbr_t *b, uint64_t ts)
{
    uint64_t reno_rounds = bbr_target_inflight(b) / b->mtu;
    if (ts > b->cycle_stamp + b->bw_probe_wait || b->rounds_since_probe_up >= bbr_min(reno_rounds, 63)) {
        bbr_start_probe_bw_refill(b);
        return 1;
    }
    return 0;
}

static void bbr_update_probe_bw_cycle_phase(quicly_cc_bbr_t *b, uint64_t bytes_delivered, uint64_t ts)
{
    if (!b->full_bw_reached || bbr_adapt_longterm_model(b, bytes_delivered) || !bbr_is_in_probe_bw(b))
        return;

    switch (b->state) {
    case QUICLY_BBR_STATE_PROBE_BW_DOWN:
        if (bbr_is_time_to_probe_bw(b, ts))
            return;
        if (b->bytes_in_flight <= bbr_min(bbr_inflight_with_headroom(b), bbr_inflight(b, 100)))
            bbr_start_probe_bw_cruise(b);
        break;
    case QUICLY_BBR_STATE_PROBE_BW_CRUISE:
        bbr_is_time_to_probe_bw(b, ts);
        break;
    case QUICLY_BBR_STATE_PROBE_BW_REFILL:
        if (b->round_start) {
            b->is_bw_probe_sample = 1;
            bbr_start_probe_bw_up(b);
        }
        break;
    case QUICLY_BBR_STATE_PROBE_BW_UP:
        if (b->prev_probe_too_high && b->bytes_in_flight >= b->inflight_longterm) {
            b->prev_probe_precautionary = 1;
            b->prev_probe_too_high = 0;
            bbr_start_probe_bw_down(b, ts);
        } else if (b->rst.is_cwnd_limited && b->cwnd >= b->inflight_longterm) {
            bbr_reset_full_bw(b);
            b->full_bw = b->delivery_rate_sec;
        } else if (b->full_bw_now) {
            b->prev_probe_too_high = 0;
            bbr_start_probe_bw_down(b, ts);
        }
        break;
    default:
        break;
    }
}

static void bbr_update_min_rtt(quicly_cc_bbr_t *b, uint64_t rtt, uint64_t ts)
{
    b->probe_rtt_expired =
        b->probe_rtt_interval != UINT64_MAX && ts > b->probe_rtt_min_stamp && ts - b->probe_rtt_min_stamp > b->probe_rtt_interval;
    if (rtt != UINT64_MAX && (rtt < b->probe_rtt_min_delay || b->probe_rtt_expired)) {
        b->probe_rtt_min_delay = rtt;
        b->probe_rtt_min_stamp = ts;
    }
    int min_rtt_expired =
        b->min_rtt_filterlen != UINT64_MAX && ts > b->min_rtt_stamp && ts - b->min_rtt_stamp > b->min_rtt_filterlen;
    if (b->probe_rtt_min_delay < b->min_rtt || min_rtt_expired) {
        b->min_rtt = b->probe_rtt_min_delay;
        b->min_rtt_stamp = b->probe_rtt_min_stamp;
    }
}

static void bbr_check_probe_rtt_done(quicly_cc_bbr_t *b, uint64_t ts)
{
    if (b->probe_rtt_done_stamp == UINT64_MAX || ts <= b->probe_rtt_done_stamp)
        return;
    b->probe_rtt_min_stamp = ts;
    bbr_restore_cwnd(b);
    bbr_reset_shortterm_model(b);
    b->probe_rtt_done_stamp = UINT64_MAX;
    b->probe_rtt_round_done = 0;
    b->probe_rtt_expired = 0;
    if (b->full_bw_reached) {
        bbr_start_probe_bw_down(b, ts);
        bbr_start_probe_bw_cruise(b);
    } else {
        bbr_enter_startup(b);
    }
}

static void bbr_check_probe_rtt(quicly_cc_bbr_t *b, uint64_t ts)
{
    if (b->state != QUICLY_BBR_STATE_PROBE_RTT && b->probe_rtt_expired && !b->idle_restart) {
        b->state = QUICLY_BBR_STATE_PROBE_RTT;
        b->pacing_gain_h = 100;
        b->cwnd_gain_h = BBR_PROBE_RTT_CWND_GAIN_H;
        b->prev_probe_precautionary = 0;
        bbr_save_cwnd(b);
        b->probe_rtt_done_stamp = UINT64_MAX;
        b->ack_phase = QUICLY_BBR_ACK_PHASE_PROBE_STOPPING;
        bbr_start_round(b);
    }
    if (b->state == QUICLY_BBR_STATE_PROBE_RTT) {
        b->rst.app_limited = bbr_max(b->rst.delivered + b->bytes_in_flight, 1);
        if (b->probe_rtt_done_stamp == UINT64_MAX && b->bytes_in_flight <= bbr_probe_rtt_cwnd(b)) {
            b->probe_rtt_done_stamp = ts + BBR_PROBE_RTT_DURATION;
            b->probe_rtt_round_done = 0;
            bbr_start_round(b);
        } else if (b->probe_rtt_done_stamp != UINT64_MAX) {
            if (b->round_start)
                b->probe_rtt_round_done = 1;
            if (b->probe_rtt_round_done)
                bbr_check_probe_rtt_done(b, ts);
        }
    }
    if (b->rst.rs.delivered != 0)
        b->idle_restart = 0;
}

static void bbr_handle_restart_from_idle(quicly_cc_bbr_t *b, uint64_t ts)
{
    if (b->bytes_in_flight != 0 || b->rst.app_limited == 0)
        return;
    b->idle_restart = 1;
    b->extra_acked_interval_start = ts;
    b->extra_acked_delivered = 0;
    if (bbr_is_in_probe_bw(b)) {
        bbr_set_pacing_rate_with_gain(b, 100);
        bbr_set_send_quantum(b);
    } else if (b->state == QUICLY_BBR_STATE_PROBE_RTT) {
        if (b->probe_rtt_done_stamp == UINT64_MAX && b->bytes_in_flight <= bbr_probe_rtt_cwnd(b)) {
            b->probe_rtt_done_stamp = ts + BBR_PROBE_RTT_DURATION;
            b->probe_rtt_round_done = 0;
            bbr_start_round(b);
        } else {
            bbr_check_probe_rtt_done(b, ts);
            if (b->state != QUICLY_BBR_STATE_PROBE_RTT) {
                bbr_update_pacing(b);
                bbr_bound_cwnd_for_model(b);
            }
        }
    }
}

static inline int in_congestion_recovery(const quicly_cc_bbr_t *b, uint64_t sent_ts)
{
    return b->congestion_recovery_start_ts != UINT64_MAX && sent_ts <= b->congestion_recovery_start_ts;
}

static void bbr_on_congestion_event(quicly_cc_bbr_t *b, uint64_t sent_ts, uint64_t ts)
{
    if (b->in_loss_recovery || in_congestion_recovery(b, sent_ts))
        return;
    b->in_loss_recovery = 1;
    if (b->next_round_losses.events == 0)
        b->loss_round_in_recovery = 1;
    b->round_count_at_recovery = b->round_start ? b->round_count : b->round_count + 1;
    b->congestion_recovery_start_ts = ts;
}

static void bbr_on_ack_recv(quicly_cc_bbr_t *b, uint64_t bytes_delivered, uint64_t bytes_lost, uint64_t pkt_delivered,
                            uint64_t largest_sent_ts, uint64_t rtt, uint64_t ts)
{
    if (b->in_loss_recovery && b->next_round_losses.events == 0)
        b->loss_round_in_recovery = 1;
    if (b->in_loss_recovery && largest_sent_ts != UINT64_MAX && !in_congestion_recovery(b, largest_sent_ts)) {
        b->in_loss_recovery = 0;
        b->round_count_at_recovery = UINT64_MAX;
        bbr_restore_cwnd(b);
    }
    if (bytes_delivered == 0) {
        b->round_start = 0;
        b->loss_round_start = 0;
        bbr_merge_pending_losses(b, bytes_lost);
        return;
    }

    bbr_update_latest_delivery_signals(b);
    bbr_update_congestion_signals(b, pkt_delivered, bytes_lost);
    bbr_update_ack_aggregation(b, bytes_delivered, ts);
    bbr_check_full_bw_reached(b);
    bbr_check_startup_done(b);
    bbr_check_drain_done(b, ts);
    bbr_update_probe_bw_cycle_phase(b, bytes_delivered, ts);
    bbr_update_min_rtt(b, rtt, ts);
    bbr_check_probe_rtt(b, ts);
    bbr_advance_latest_delivery_signals(b, ts);
    bbr_bound_bw_for_model(b);

    bbr_set_pacing_rate_with_gain(b, b->pacing_gain_h);
    bbr_set_send_quantum(b);
    bbr_set_cwnd(b, bytes_delivered);

    /* keep the completed round's evidence through ProbeBW model updates */
    if (b->round_start)
        b->rst.is_cwnd_limited = 0;
}

static void sync_window(quicly_cc_t *cc)
{
    quicly_cc_bbr_t *b = &cc->state.bbr;
    uint64_t floor = min_pipe_cwnd(b->mtu);
    if (b->cwnd < floor)
        b->cwnd = floor;
    if (b->cwnd > INT32_MAX)
        b->cwnd = INT32_MAX;
    cc->cwnd = (uint32_t)b->cwnd;
    if (cc->cwnd < cc->cwnd_minimum)
        cc->cwnd_minimum = cc->cwnd;
    if (cc->cwnd > cc->cwnd_maximum)
        cc->cwnd_maximum = cc->cwnd;
    if (b->full_bw_reached && cc->exit_slow_start_at == INT64_MAX) {
        cc->cwnd_exiting_slow_start = cc->cwnd;
        cc->exit_slow_start_at = (int64_t)(b->event_time / QUICLY_BBR_MILLISECONDS);
    }
}

static void sync_path(quicly_cc_t *cc, const quicly_loss_t *loss, uint32_t mtu, uint64_t inflight, int64_t now)
{
    quicly_cc_bbr_t *b = &cc->state.bbr;
    advance_time(b, (double)now);
    b->mtu = mtu;
    b->bytes_in_flight = inflight;
    b->latest_rtt = b->rtt_sample_valid && b->ack_rtt != UINT64_MAX ? b->ack_rtt : quicly_bbr_time(loss->rtt.latest);
    b->smoothed_rtt = quicly_bbr_time(loss->rtt.smoothed);
    if (loss->rtt.minimum == FLT_MAX) {
        b->raw_min_rtt = UINT64_MAX;
    } else {
        uint64_t loss_min = quicly_bbr_time(loss->rtt.minimum);
        if (b->raw_min_rtt == UINT64_MAX || loss_min + 100 < b->raw_min_rtt)
            b->raw_min_rtt = loss_min;
    }
    if ((b->latest_rtt != 0 || b->raw_min_rtt != UINT64_MAX) && b->first_rtt_sample_ts == UINT64_MAX)
        b->first_rtt_sample_ts = b->event_time;
}

static void exit_recovery_if_acked(quicly_cc_bbr_t *b)
{
    if (!b->in_ack || !b->in_loss_recovery || b->ack_largest_sent_at == UINT64_MAX ||
        b->congestion_recovery_start_ts == UINT64_MAX || b->ack_largest_sent_at <= b->congestion_recovery_start_ts)
        return;
    b->in_loss_recovery = 0;
    b->round_count_at_recovery = UINT64_MAX;
    bbr_restore_cwnd(b);
}

void quicly_bbr_configure(quicly_cc_t *cc, uint16_t mtu, double initial_rtt, uint64_t start_pn, double now)
{
    quicly_cc_bbr_t *b = &cc->state.bbr;
    uint64_t now_ns = quicly_bbr_time(now);
    uint32_t interval_ms = cc->conf != NULL ? cc->conf->bbr_probe_rtt_interval_ms : QUICLY_BBR_DEFAULT_PROBE_RTT_INTERVAL_MS;
    uint64_t probe_rtt_interval = interval_ms == 0 ? UINT64_MAX : (uint64_t)interval_ms * QUICLY_BBR_MILLISECONDS;
    uint64_t min_rtt_filterlen = interval_ms == 0 ? UINT64_MAX : bbr_max(probe_rtt_interval * 2, BBR_MIN_RTT_FILTERLEN);

    *b = (quicly_cc_bbr_t){
        .rst = {.pkt_id = -1, .rs = {.interval = UINT64_MAX, .prior_ts = UINT64_MAX, .last_acked_pkt_id = -1}},
        .max_bw_filter = {.win = BBR_MAX_BW_FILTERLEN},
        .extra_acked_filter = {.win = BBR_EXTRA_ACKED_FILTERLEN},
        .pending_losses = {.first_pn = -1, .last_pn = -1},
        .next_round_losses = {.first_pn = -1, .last_pn = -1},
        .next_undo_losses = {.first_pn = -1, .last_pn = -1},
        .rng = now_ns ^ (start_pn << 32) ^ (uintptr_t)cc,
        .start_pn = start_pn,
        .initial_cwnd = cc->cwnd,
        .cwnd = cc->cwnd,
        .mtu = mtu,
        .send_quantum = (size_t)mtu * 10,
        .raw_min_rtt = UINT64_MAX,
        .initial_rtt = quicly_bbr_time(initial_rtt),
        .first_rtt_sample_ts = UINT64_MAX,
        .congestion_recovery_start_ts = UINT64_MAX,
        .min_rtt = UINT64_MAX,
        .min_rtt_stamp = now_ns,
        .probe_rtt_done_stamp = UINT64_MAX,
        .probe_rtt_min_delay = UINT64_MAX,
        .probe_rtt_min_stamp = now_ns,
        .probe_rtt_interval = probe_rtt_interval,
        .min_rtt_filterlen = min_rtt_filterlen,
        .extra_acked_interval_start = now_ns,
        .bw_shortterm = UINT64_MAX,
        .inflight_shortterm = UINT64_MAX,
        .inflight_longterm = UINT64_MAX,
        .ecn_bw = UINT64_MAX,
        .ecn_cwnd = UINT64_MAX,
        .round_count_at_recovery = UINT64_MAX,
        .cycle_stamp = UINT64_MAX,
        .probe_up_acked_per_inc = UINT64_MAX,
        .pacing_gain_h = BBR_STARTUP_PACING_GAIN_H,
        .cwnd_gain_h = BBR_DEFAULT_CWND_GAIN_H,
        .state = QUICLY_BBR_STATE_STARTUP,
        .ack_phase = QUICLY_BBR_ACK_PHASE_INIT,
        .undo_last_lost_pkt_num = -1,
        .loss_round_max_pkt_id = -1,
        .last_lost_pkt_num = -1,
        .loss_round_delivered = UINT64_MAX,
        .event_time = now_ns,
        .ack_largest_sent_at = UINT64_MAX,
        .ack_rtt = UINT64_MAX,
        .ack_max_pn = UINT64_MAX,
        .ecn_ce_end_pn = UINT64_MAX,
        .loss_scan_first_pn = UINT64_MAX,
        .persistent_notified_pn = UINT64_MAX,
    };
    uint64_t rtt = b->initial_rtt != 0 ? b->initial_rtt : QUICLY_BBR_MILLISECONDS;
    uint64_t interval = quicly_bbr_muldiv(rtt, UINT64_C(102400), UINT64_C(277) * cc->cwnd);
    b->pacing_interval_m = interval != 0 ? interval : 1;
}

void quicly_bbr_begin_ack(quicly_cc_t *cc, double now)
{
    quicly_cc_bbr_t *b = &cc->state.bbr;
    advance_time(b, now);
    b->rtt_sample_valid = 0;
    b->in_ack = 1;
    b->ack_congestion_event = 0;
    sampler_begin_ack(&b->rst);
    b->ack_bytes = 0;
    b->ack_lost = 0;
    b->ack_largest_sent_at = UINT64_MAX;
    b->ack_rtt = UINT64_MAX;
    b->ack_max_pn = UINT64_MAX;
    b->ack_times_valid = 0;
    b->ack_cwnd_limited = 0;
    b->ack_undone = 0;
}

void quicly_bbr_update_rtt(quicly_cc_t *cc, float latest_rtt, double sent_at, double now)
{
    quicly_cc_bbr_t *b = &cc->state.bbr;
    float raw_rtt = (float)(now - sent_at);
    uint64_t precise_rtt = quicly_bbr_time(now) - quicly_bbr_time(sent_at);
    /* preserve native ACK-delay correction and the zero-duration floor; otherwise retain nanosecond precision */
    if (precise_rtt != 0 && latest_rtt == (raw_rtt >= 0.001f ? raw_rtt : 0.001f))
        b->ack_rtt = precise_rtt;
    else
        b->ack_rtt = quicly_bbr_time(latest_rtt);
    if (b->first_rtt_sample_ts == UINT64_MAX)
        b->first_rtt_sample_ts = quicly_bbr_time(now);
}

int quicly_bbr_packet_sent(quicly_cc_t *cc, quicly_bbr_packet_t *packet, uint16_t bytes, uint32_t inflight, uint64_t pn, double now)
{
    quicly_cc_bbr_t *b = &cc->state.bbr;
    quicly_bbr_rst_t *rst = &b->rst;
    advance_time(b, now);
    if (bytes == 0 || inflight < bytes || pn < b->start_pn || pn > INT64_MAX || (int64_t)pn <= rst->pkt_id ||
        b->event_time < rst->first_sent_ts || b->event_time < rst->delivered_ts)
        return 0;
    /* start the first sample at this send even when a prior generation flight is nonempty */
    if (rst->pkt_id == -1 || inflight == bytes)
        rst->first_sent_ts = rst->delivered_ts = b->event_time;
    *packet = (quicly_bbr_packet_t){
        .times = {rst->delivered, rst->delivered_ts, rst->first_sent_ts},
        .meta = {.lost = rst->lost, .inflight = inflight, .bytes = bytes, .app_limited = rst->app_limited != 0},
    };
    rst->pkt_id = (int64_t)pn;
    return 1;
}

static uint32_t next_undo_epoch(quicly_cc_bbr_t *b)
{
    if (++b->undo_epoch_seq == 0)
        ++b->undo_epoch_seq;
    return b->undo_epoch_seq;
}

void quicly_bbr_packet_acked(quicly_cc_t *cc, quicly_bbr_packet_t *packet, uint64_t pn, double sent_at, double now)
{
    quicly_cc_bbr_t *b = &cc->state.bbr;
    quicly_bbr_rst_t *rst = &b->rst;
    quicly_bbr_rs_t *rs = &rst->rs;
    advance_time(b, now);
    uint64_t at = quicly_bbr_time(sent_at);

    if (pn < b->start_pn || (packet->meta.flags & QUICLY_BBR_PACKET_ACKED) || packet->meta.bytes == 0 || pn > INT64_MAX ||
        (int64_t)pn > rst->pkt_id || b->event_time < at || b->event_time < packet->times.delivered_at ||
        at < packet->times.first_sent_at || packet->times.delivered > rst->delivered || packet->meta.lost > rst->lost ||
        rst->delivered > UINT64_MAX - packet->meta.bytes)
        return;

    packet->meta.flags |= QUICLY_BBR_PACKET_ACKED;
    rst->delivered += packet->meta.bytes;
    rst->delivered_ts = b->event_time;
    if (rs->prior_ts == UINT64_MAX || (int64_t)pn > rs->last_acked_pkt_id) {
        rs->prior_delivered = packet->times.delivered;
        rs->prior_ts = packet->times.delivered_at;
        rs->is_app_limited = packet->meta.app_limited;
        rs->send_elapsed = at - packet->times.first_sent_at;
        rs->ack_elapsed = b->event_time - packet->times.delivered_at;
        rs->last_acked_pkt_id = (int64_t)pn;
        rs->tx_in_flight = packet->meta.inflight;
        rst->selected_lost = packet->meta.lost;
        rst->first_sent_ts = at;
    }
    if (rst->app_limited != 0 && rst->delivered > rst->app_limited)
        rst->app_limited = 0;

    b->ack_bytes += packet->meta.bytes;
    if (packet->meta.flags & QUICLY_BBR_PACKET_LOST) {
        if (packet->meta.loss_epoch == b->undo_epoch && b->undo_pending != 0 && --b->undo_pending == 0) {
            /* all losses since this undo snapshot are false; do not subtract old packets from a newer batch */
            b->pending_lost = b->pending_lost >= b->undo_pending_lost ? b->pending_lost - b->undo_pending_lost : 0;
            b->undo_pending_lost = 0;
            if (b->undo_was_in_startup)
                cc->num_loss_episodes_undone_in_startup++;
            int had_next_round_losses = b->next_round_losses.events != 0;
            bbr_on_spurious_congestion(b, b->event_time);
            if (had_next_round_losses && b->next_round_losses.events == 0) {
                b->undo_epoch = b->next_undo_epoch;
                b->undo_pending = b->next_undo_pending;
                b->undo_pending_lost = b->next_undo_pending_lost;
                b->undo_was_in_startup = b->state == QUICLY_BBR_STATE_STARTUP;
                b->next_undo_epoch = 0;
                b->next_undo_pending = 0;
                b->next_undo_pending_lost = 0;
                b->next_undo_was_in_startup = 0;
            }
            cc->num_loss_episodes_undone++;
            b->ack_undone = 1;
            sync_window(cc);
        } else if (packet->meta.loss_epoch == b->next_undo_epoch && b->next_undo_pending != 0 && --b->next_undo_pending == 0) {
            b->pending_lost = b->pending_lost >= b->next_undo_pending_lost ? b->pending_lost - b->next_undo_pending_lost : 0;
            b->next_undo_pending_lost = 0;
            if (b->next_undo_was_in_startup)
                cc->num_loss_episodes_undone_in_startup++;
            bbr_undo_next_round_loss(b);
            b->next_undo_epoch = 0;
            b->next_undo_was_in_startup = 0;
            cc->num_loss_episodes_undone++;
            b->ack_undone = 1;
            sync_window(cc);
        }
    }
    quicly_bbr_acknowledge_packet(cc, pn);
    uint64_t pkt_rtt = b->event_time - at;
    if (pkt_rtt != 0 && pkt_rtt < b->raw_min_rtt)
        b->raw_min_rtt = pkt_rtt;
    if (b->ack_largest_sent_at == UINT64_MAX || at >= b->ack_largest_sent_at)
        b->ack_largest_sent_at = at;
    if (b->ack_max_pn == UINT64_MAX || pn > b->ack_max_pn)
        b->ack_max_pn = pn;
}

void quicly_bbr_packet_lost(quicly_cc_t *cc, quicly_bbr_packet_meta_t *packet, uint64_t pn, double sent_at, uint32_t inflight,
                            double now)
{
    quicly_cc_bbr_t *b = &cc->state.bbr;
    advance_time(b, now);
    b->loss_event_valid = 0;
    if (pn < b->start_pn || packet->bytes == 0 || (packet->flags & (QUICLY_BBR_PACKET_LOST | QUICLY_BBR_PACKET_ACKED)) ||
        b->rst.lost > UINT64_MAX - packet->bytes)
        return;
    packet->flags |= QUICLY_BBR_PACKET_LOST;
    b->rst.lost += packet->bytes;

    exit_recovery_if_acked(b);
    b->last_lost_sent_at = quicly_bbr_time(sent_at);
    int is_next_round = bbr_is_next_loss_round_pkt(b, (int64_t)pn, packet->lost, b->last_lost_sent_at);
    if (is_next_round) {
        if (!b->next_undo_valid) {
            b->next_undo_epoch = next_undo_epoch(b);
            b->next_undo_pending = 0;
            b->next_undo_pending_lost = 0;
            b->next_undo_was_in_startup = b->state == QUICLY_BBR_STATE_STARTUP;
        }
        packet->loss_epoch = b->next_undo_epoch;
        b->next_undo_pending++;
        b->next_undo_pending_lost += packet->bytes;
    } else {
        if (!b->undo_loss_in_round) {
            b->undo_epoch = next_undo_epoch(b);
            b->undo_pending = 0;
            b->undo_pending_lost = 0;
            b->undo_was_in_startup = b->state == QUICLY_BBR_STATE_STARTUP;
        }
        packet->loss_epoch = b->undo_epoch;
        b->undo_pending++;
        b->undo_pending_lost += packet->bytes;
    }
    b->pending_lost += packet->bytes;
    b->bytes_in_flight = inflight >= packet->bytes ? inflight - packet->bytes : 0;
    b->last_lost_since_sent = b->rst.lost - packet->lost;
    b->last_lost_tx_in_flight = packet->inflight;
    b->last_lost_app_limited = packet->app_limited != 0;
    b->loss_event_valid = 1;
    bbr_handle_lost_packet(b, (int64_t)pn, packet->bytes, packet->lost, packet->inflight, packet->app_limited, b->event_time,
                           is_next_round);
    if (b->loss_scan_first_pn == UINT64_MAX || pn < b->loss_scan_first_pn)
        b->loss_scan_first_pn = pn;
    if (pn > b->loss_scan_last_pn)
        b->loss_scan_last_pn = pn;
}

void quicly_bbr_acknowledge_packet(quicly_cc_t *cc, uint64_t pn)
{
    quicly_cc_bbr_t *b = &cc->state.bbr;
    if (b->loss_run_valid && pn >= b->loss_first_pn && pn <= b->loss_last_pn) {
        b->loss_run_valid = 0;
        b->persistent_pending = 0;
        /* rebuild retained suffix after this ACK is removed so later losses can form a new interval */
        if (b->persistent_notified_pn != UINT64_MAX && b->persistent_notified_pn > pn)
            b->persistent_notified_pn = pn;
        if (b->loss_scan_first_pn == UINT64_MAX || pn < b->loss_scan_first_pn)
            b->loss_scan_first_pn = pn;
        if (b->loss_scan_last_pn < b->loss_last_pn)
            b->loss_scan_last_pn = b->loss_last_pn;
    }
}

void quicly_bbr_track_persistent_loss(quicly_cc_t *cc, const quicly_loss_t *loss, uint64_t pn, double sent_at)
{
    quicly_cc_bbr_t *b = &cc->state.bbr;
    uint64_t at = quicly_bbr_time(sent_at);
    /* only packets sent with an established RTT estimate can begin a persistent-congestion interval (RFC 9002 section 7.6.2) */
    if (b->first_rtt_sample_ts == UINT64_MAX || at < b->first_rtt_sample_ts) {
        b->loss_run_valid = 0;
        return;
    }
    if (!b->loss_run_valid || at < b->loss_first_sent_at) {
        b->loss_first_pn = pn;
        b->loss_first_sent_at = at;
        b->persistent_notified = b->persistent_notified_pn != UINT64_MAX && pn <= b->persistent_notified_pn;
    }
    b->loss_last_pn = pn;
    b->loss_run_valid = 1;
    uint64_t threshold =
        quicly_bbr_time(3 * quicly_rtt_get_pto((quicly_rtt_t *)&loss->rtt, *loss->max_ack_delay, loss->conf->min_pto));
    if (!b->persistent_notified && at - b->loss_first_sent_at >= threshold) {
        b->persistent_pending = 1;
        b->persistent_notified = 1;
    }
    if (b->persistent_notified && (b->persistent_notified_pn == UINT64_MAX || pn > b->persistent_notified_pn))
        b->persistent_notified_pn = pn;
}

static uint32_t bbr_pacing_rate_from_interval(uint64_t interval)
{
    uint64_t rate = interval != 0 ? (QUICLY_BBR_MILLISECONDS << 10) / interval : 0;
    return rate > UINT32_MAX ? UINT32_MAX : rate != 0 ? (uint32_t)rate : 1;
}

uint32_t quicly_bbr_pacing_rate(const quicly_cc_t *cc)
{
    return bbr_pacing_rate_from_interval(cc->state.bbr.pacing_interval_m);
}

uint32_t quicly_bbr_effective_pacing_rate(const quicly_cc_t *cc, uint64_t bytes_in_flight, double now)
{
    const quicly_cc_bbr_t *b = &cc->state.bbr;
    uint64_t interval = b->pacing_interval_m;
    if (bytes_in_flight == 0 && b->rst.app_limited != 0) {
        if (bbr_is_in_probe_bw(b)) {
            interval = bbr_calc_pacing_interval(interval, b->bw, b->ecn_bw, 100, 1);
        } else if (b->state == QUICLY_BBR_STATE_PROBE_RTT && b->probe_rtt_done_stamp != UINT64_MAX) {
            uint64_t ts = bbr_max(b->event_time, quicly_bbr_time(now));
            if (ts > b->probe_rtt_done_stamp) {
                uint64_t bw = bbr_min(b->max_bw, b->ecn_bw);
                uint64_t gain = b->full_bw_reached ? 100 : BBR_STARTUP_PACING_GAIN_H;
                interval = bbr_calc_pacing_interval(interval, bw, b->ecn_bw, gain, b->full_bw_reached);
            }
        }
    }
    return bbr_pacing_rate_from_interval(interval);
}

void quicly_bbr_apply_persistent_congestion(quicly_cc_t *cc)
{
    quicly_cc_bbr_t *b = &cc->state.bbr;
    if (!b->persistent_pending)
        return;
    b->congestion_recovery_start_ts = UINT64_MAX;
    b->in_loss_recovery = 0;
    b->loss_round_in_recovery = 0;
    b->round_count_at_recovery = UINT64_MAX;
    b->cwnd = bbr_max(b->bytes_in_flight + b->mtu, min_pipe_cwnd(b->mtu));
    b->persistent_pending = 0;
    b->persistent_events++;
    sync_window(cc);
}

void quicly_bbr_sync_mtu(quicly_cc_t *cc, uint16_t mtu)
{
    quicly_cc_bbr_t *b = &cc->state.bbr;
    if (b->mtu == mtu)
        return;
    b->mtu = mtu;
    bbr_update_pacing(b);
    sync_window(cc);
}

static void on_acked(quicly_cc_t *cc, const quicly_loss_t *loss, uint32_t bytes, uint64_t largest_acked, uint32_t inflight,
                     int cc_limited, uint64_t next_pn, int64_t now, uint32_t mtu, const quicly_cc_ecn_counts_t *l4s)
{
    quicly_cc_bbr_t *b = &cc->state.bbr;
    (void)bytes;
    (void)largest_acked;
    (void)inflight;
    (void)next_pn;
    sync_path(cc, loss, mtu, loss->sentmap.bytes_in_flight, now);
    if (cc_limited)
        b->rst.is_cwnd_limited = 1;
    if (l4s != NULL && l4s->ce != 0) {
        if (b->prev_probe_precautionary)
            b->prev_probe_too_high = 1;
    } else if (b->ack_max_pn != UINT64_MAX && b->ecn_ce_end_pn != UINT64_MAX && b->ack_max_pn >= b->ecn_ce_end_pn) {
        b->ecn_cwnd = UINT64_MAX;
        b->ecn_bw = UINT64_MAX;
        b->ecn_ce_end_pn = UINT64_MAX;
    }
    quicly_bbr_apply_persistent_congestion(cc);
    sampler_finish_ack(b);
    b->ack_cwnd_limited = b->rst.is_cwnd_limited != 0;
    b->ack_lost = b->pending_lost;
    int had_next_round_losses = b->next_round_losses.events != 0;
    bbr_on_ack_recv(b, b->ack_bytes, b->pending_lost, b->rst.rs.prior_delivered, b->ack_largest_sent_at,
                    b->rtt_sample_valid ? b->latest_rtt : UINT64_MAX, b->event_time);
    if (had_next_round_losses && b->loss_round_start) {
        b->undo_epoch = b->next_undo_epoch;
        b->undo_pending = b->next_undo_pending;
        b->undo_was_in_startup = b->state == QUICLY_BBR_STATE_STARTUP;
        b->next_undo_epoch = 0;
        b->next_undo_pending = 0;
        b->next_undo_was_in_startup = 0;
    }
    if (b->ack_congestion_event && b->in_loss_recovery)
        b->round_count_at_recovery = b->round_start ? b->round_count : b->round_count + 1;
    b->in_ack = 0;
    b->ack_congestion_event = 0;
    b->pending_lost = 0;
    b->undo_pending_lost = 0;
    b->next_undo_pending_lost = 0;
    sync_window(cc);
}

static void on_lost(quicly_cc_t *cc, const quicly_loss_t *loss, uint32_t bytes, uint64_t lost_pn, uint64_t next_pn, int64_t now,
                    uint32_t mtu)
{
    quicly_cc_bbr_t *b = &cc->state.bbr;
    b->loss_notified = 0;
    if (bytes != 0 && !b->loss_event_valid)
        return; /* pre-switch packets have no snapshot for this model */
    uint64_t remaining = loss->sentmap.bytes_in_flight;
    if (bytes != 0)
        remaining = remaining >= bytes ? remaining - bytes : 0;
    sync_path(cc, loss, mtu, remaining, now);
    exit_recovery_if_acked(b);
    quicly_cc__update_ecn_episodes(cc, bytes, lost_pn);
    if (lost_pn >= cc->recovery_end) {
        cc->recovery_end = next_pn;
        cc->num_loss_episodes++;
    }
    if (bytes == 0) {
        /* apply a conservative classic-ECN model bound once per recovery flight; L4S is rejected on setup and switch */
        b->ecn_ce_end_pn = next_pn;
        /* a late ACK can disprove packet loss, but cannot undo a subsequent CE mark */
        b->undo_pending = 0;
        b->undo_pending_lost = 0;
        b->next_undo_pending = 0;
        b->next_undo_pending_lost = 0;
        b->next_undo_epoch = 0;
        b->undo_loss_in_round = 0;
        b->undo_state = QUICLY_BBR_STATE_NONE;
        bbr_clear_next_round_undo(b);
        if (b->prev_probe_precautionary)
            b->prev_probe_too_high = 1;
        /* packet loss may already have advanced recovery_end without reducing BBR's model */
        if (lost_pn >= b->ecn_recovery_end) {
            b->ecn_recovery_end = next_pn;
            uint64_t cap = bbr_max(b->cwnd * 7 / 10, min_pipe_cwnd(mtu));
            if (b->ecn_cwnd > cap)
                b->ecn_cwnd = cap;
            b->cwnd = cap;
            if (b->prior_cwnd == 0 || b->prior_cwnd > cap)
                b->prior_cwnd = cap;
            uint64_t bandwidth = b->bw;
            if (bandwidth == 0 && b->pacing_interval_m != 0)
                bandwidth = (QUICLY_BBR_SECONDS << 10) / b->pacing_interval_m;
            uint64_t rate_cap = bandwidth / 10 * 7 + bandwidth % 10 * 7 / 10;
            if (rate_cap == 0 && bandwidth != 0)
                rate_cap = 1;
            if (rate_cap != 0 && b->ecn_bw > rate_cap)
                b->ecn_bw = rate_cap;
            if (b->ecn_bw != UINT64_MAX && (b->bw == 0 || b->bw > b->ecn_bw))
                b->bw = b->ecn_bw;
            if (rate_cap == 0)
                b->pacing_interval_m = b->pacing_interval_m > UINT64_MAX / 10 ? UINT64_MAX : b->pacing_interval_m * 10 / 7;
            if (b->state == QUICLY_BBR_STATE_STARTUP) {
                b->full_bw_reached = 1;
                bbr_enter_drain(b);
            } else if (b->state == QUICLY_BBR_STATE_PROBE_BW_UP || b->state == QUICLY_BBR_STATE_PROBE_BW_REFILL ||
                       b->state == QUICLY_BBR_STATE_PROBE_BW_CRUISE) {
                if (b->state != QUICLY_BBR_STATE_PROBE_BW_CRUISE)
                    b->prev_probe_too_high = 1;
                b->is_bw_probe_sample = 0;
                bbr_enter_probe_bw_down_common(b, b->event_time);
            }
            /* native ECN processing follows the engine's ACK update, so apply new bound and gain now */
            bbr_update_pacing(b);
        }
    }
    int was_in_recovery = b->in_loss_recovery;
    bbr_on_congestion_event(b, bytes != 0 ? b->last_lost_sent_at : b->ack_largest_sent_at, b->event_time);
    if (!was_in_recovery && b->in_loss_recovery && b->in_ack)
        b->ack_congestion_event = 1;
    b->loss_event_valid = 0;
    b->loss_notified = 1;
    sync_window(cc);
}

static void on_sent(quicly_cc_t *cc, const quicly_loss_t *loss, uint32_t bytes, int64_t now)
{
    quicly_cc_bbr_t *b = &cc->state.bbr;
    sync_path(cc, loss, (uint32_t)b->mtu, loss->sentmap.bytes_in_flight, now);
    quicly_bbr_apply_persistent_congestion(cc);
    /* pass prior flight so restart_from_idle recognizes an application-limited idle send */
    uint64_t inflight = b->bytes_in_flight;
    b->bytes_in_flight = inflight >= bytes ? inflight - bytes : 0;
    bbr_handle_restart_from_idle(b, b->event_time);
    b->bytes_in_flight = inflight;
    sync_window(cc);
}

static void reset(quicly_cc_t *cc, const quicly_cc_conf_t *conf, uint32_t cwnd, uint16_t mtu, int64_t now)
{
    if (cwnd > INT32_MAX)
        cwnd = INT32_MAX;
    *cc = (quicly_cc_t){
        .type = &quicly_cc_type_bbr,
        .conf = conf,
        .cwnd = cwnd,
        .cwnd_initial = cwnd,
        .cwnd_minimum = cwnd,
        .cwnd_maximum = cwnd,
        .ssthresh = UINT32_MAX,
        .exit_slow_start_at = INT64_MAX,
    };
    quicly_bbr_configure(cc, mtu, QUICLY_DEFAULT_INITIAL_RTT, 0, (double)now);
}

static void init(quicly_init_cc_t *self, quicly_cc_t *cc, const quicly_cc_conf_t *conf, uint16_t mtu, int64_t now)
{
    (void)self;
    reset(cc, conf, quicly_cc_calc_initial_cwnd(conf->initcwnd_packets, mtu), mtu, now);
}

static int on_switch(quicly_cc_t *cc)
{
    if (cc->type == &quicly_cc_type_bbr)
        return 1;
    if (cc->type != &quicly_cc_type_reno && cc->type != &quicly_cc_type_cubic && cc->type != &quicly_cc_type_cubic_legacy &&
        cc->type != &quicly_cc_type_pico && cc->type != &quicly_cc_type_cuback)
        return 0;
    reset(cc, cc->conf, cc->cwnd_initial, QUICLY_CC_REFERENCE_MTU, 0);
    return 1;
}

quicly_cc_type_t quicly_cc_type_bbr = {
    .name = "bbr",
    .cc_init = &quicly_cc_bbr_init,
    .cc_on_acked = on_acked,
    .cc_on_lost = on_lost,
    .cc_on_sent = on_sent,
    .cc_switch = on_switch,
};
quicly_init_cc_t quicly_cc_bbr_init = {init};
