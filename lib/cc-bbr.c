/* BBRv3 congestion controller for quicly */
#include <assert.h>
#include <float.h>
#include <limits.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include "quicly.h"
#include "cc-bbr.h"

_Static_assert(sizeof(quicly_bbr_packet_times_t) <= sizeof(((quicly_sent_t *)0)->data.cc_data), "sentmap time payload");
_Static_assert(sizeof(quicly_bbr_packet_meta_t) <= sizeof(((quicly_sent_t *)0)->data.cc_data), "sentmap metadata payload");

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
static inline uint64_t min_pipe_cwnd(size_t mtu)
{
    return (uint64_t)mtu * 4;
}
static inline int bbr_is_in_probe_bw(const quicly_cc_bbr_t *b)
{
    return b->state >= QUICLY_BBR_STATE_PROBE_BW_DOWN && b->state <= QUICLY_BBR_STATE_PROBE_BW_UP;
}
static inline int bbr_has_recent_rtt_floor(const quicly_cc_bbr_t *b, unsigned rounds)
{
    return b->rtt_floor_stamp != UINT64_MAX && b->min_rtt != UINT64_MAX && b->min_rtt != 0 && b->event_time >= b->rtt_floor_stamp &&
           (b->min_rtt > UINT64_MAX / rounds || b->event_time - b->rtt_floor_stamp <= b->min_rtt * rounds);
}
static inline int bbr_is_probing_bw(const quicly_cc_bbr_t *b)
{
    return b->state == QUICLY_BBR_STATE_STARTUP || b->state == QUICLY_BBR_STATE_PROBE_BW_REFILL ||
           b->state == QUICLY_BBR_STATE_PROBE_BW_UP;
}
static inline int bbr_is_inflight_too_high(const quicly_bbr_rs_t *rs)
{
    return rs->lost * BBR_LOSS_THRESH_DENOM > rs->tx_in_flight * BBR_LOSS_THRESH_NUMER;
}
static inline int in_congestion_recovery(const quicly_cc_bbr_t *b, uint64_t sent_ts)
{
    return b->congestion_recovery_start_ts != UINT64_MAX && sent_ts <= b->congestion_recovery_start_ts;
}

static const struct {
    uint16_t pacing, cwnd;
} bbr_state_gains[] = {
    [QUICLY_BBR_STATE_STARTUP] = {BBR_STARTUP_PACING_GAIN_H, BBR_DEFAULT_CWND_GAIN_H},
    [QUICLY_BBR_STATE_DRAIN] = {BBR_DRAIN_PACING_GAIN_H, BBR_DEFAULT_CWND_GAIN_H},
    [QUICLY_BBR_STATE_PROBE_BW_DOWN] = {90, BBR_DEFAULT_CWND_GAIN_H},
    [QUICLY_BBR_STATE_PROBE_BW_CRUISE] = {100, BBR_DEFAULT_CWND_GAIN_H},
    [QUICLY_BBR_STATE_PROBE_BW_REFILL] = {100, BBR_DEFAULT_CWND_GAIN_H},
    [QUICLY_BBR_STATE_PROBE_BW_UP] = {125, 225},
    [QUICLY_BBR_STATE_PROBE_RTT] = {100, BBR_PROBE_RTT_CWND_GAIN_H},
};

static inline void bbr_set_state(quicly_cc_bbr_t *b, quicly_bbr_state_t state)
{
    b->state = state;
    b->pacing_gain_h = bbr_state_gains[state].pacing;
    b->cwnd_gain_h = bbr_state_gains[state].cwnd;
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
    static const char *const names[] = {"none",        "startup",  "drain", "probe_bw_down", "probe_bw_cruise", "probe_bw_refill",
                                        "probe_bw_up", "probe_rtt"};
    return (size_t)state < PTLS_ELEMENTSOF(names) ? names[state] : "invalid";
}

const char *quicly_bbr_ack_phase_name(quicly_bbr_ack_phase_t phase)
{
    static const char *const names[] = {"init", "probe_starting", "probe_stopping", "probe_feedback", "refilling"};
    return (size_t)phase < PTLS_ELEMENTSOF(names) ? names[phase] : "invalid";
}

static inline void advance_time(quicly_cc_bbr_t *b, double now)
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
    quicly_bbr_wf_sample_t s = {value, ts};
    if (wf->samples[0].value <= value || ts - wf->samples[2].ts > wf->win) {
        wf->samples[0] = wf->samples[1] = wf->samples[2] = s;
        return;
    }
    if (wf->samples[1].value <= value) {
        wf->samples[1] = wf->samples[2] = s;
    } else if (wf->samples[2].value <= value) {
        wf->samples[2] = s;
    }
    if (ts - wf->samples[1].ts > wf->win) {
        wf->samples[0] = wf->samples[2];
        wf->samples[1] = wf->samples[2] = s;
    } else if (ts - wf->samples[0].ts > wf->win) {
        wf->samples[0] = wf->samples[1];
        wf->samples[1] = wf->samples[2];
        wf->samples[2] = s;
    } else if (wf->samples[0].value == wf->samples[1].value && ts - wf->samples[0].ts > wf->win / 4) {
        wf->samples[1] = wf->samples[2] = s;
    } else if (wf->samples[1].value == wf->samples[2].value && ts - wf->samples[0].ts > wf->win / 2) {
        wf->samples[2] = s;
    }
}

void quicly_bbr_set_app_limited(quicly_cc_t *cc, uint64_t inflight)
{
    quicly_bbr_rst_t *rst = &cc->state.bbr->rst;
    uint64_t marker = rst->delivered > UINT64_MAX - inflight ? UINT64_MAX : rst->delivered + inflight;
    rst->app_limited = marker != 0 ? marker : 1;
}

static inline void bbr_bound_bw_for_model(quicly_cc_bbr_t *b)
{
    b->bw = bbr_min(bbr_min(b->max_bw, b->bw_shortterm), b->ecn_bw);
}

static inline void bbr_reset_shortterm_model(quicly_cc_bbr_t *b)
{
    b->bw_shortterm = b->inflight_shortterm = UINT64_MAX;
    bbr_bound_bw_for_model(b);
}

static inline void bbr_reset_full_bw(quicly_cc_bbr_t *b)
{
    b->full_bw = 0;
    b->full_bw_count = 0;
    b->full_bw_now = 0;
}

static uint64_t bbr_calc_pacing_interval(uint64_t current, uint64_t bw, uint64_t ecn_bw, uint64_t gain_h, int allow_increase,
                                         unsigned margin_percent)
{
    if (bw == 0)
        return current;
    uint64_t interval_m = (QUICLY_BBR_SECONDS << 10) * 100 * 100 / gain_h / bw / (100 - margin_percent);
    if (ecn_bw != UINT64_MAX)
        interval_m = bbr_max(interval_m, (QUICLY_BBR_SECONDS << 10) / ecn_bw);
    interval_m = bbr_max(interval_m, 1);
    return allow_increase || ecn_bw != UINT64_MAX || interval_m < current ? interval_m : current;
}

static void bbr_update_pacing_with_gain(quicly_cc_bbr_t *b, uint64_t gain_h)
{
    /* After loss or CE, back off an UP probe when delay rises by more than a quarter packet. At high rates, allow
     * for the serialization of the other packets released in the same millisecond by the pacer. */
    if (b->state == QUICLY_BBR_STATE_PROBE_BW_UP && gain_h > 100 && quicly_bbr_has_congestion_history(b) && b->bw != 0 &&
        b->rtt_floor_stamp != UINT64_MAX && b->rtt_floor_stamp >= b->cycle_stamp && b->rtt_sample_valid &&
        b->latest_rtt > b->min_rtt) {
        uint64_t packet_time = quicly_bbr_muldiv(b->mtu, QUICLY_BBR_SECONDS, b->bw);
        uint64_t burst_delay = packet_time < QUICLY_BBR_MILLISECONDS ? QUICLY_BBR_MILLISECONDS - packet_time : 0;
        if (b->latest_rtt - b->min_rtt > burst_delay + packet_time / 4)
            gain_h = 100;
    }
    /* Once the queue drains, cruise at the measured rate for one RTT to avoid leaving the link idle. */
    unsigned margin = BBR_PACING_MARGIN_PERCENT;
    if (b->state == QUICLY_BBR_STATE_PROBE_BW_CRUISE && !b->idle_restart && b->ecn_cwnd == UINT64_MAX &&
        bbr_has_recent_rtt_floor(b, 1))
        margin = 0;
    b->pacing_interval_m = bbr_calc_pacing_interval(b->pacing_interval_m, b->bw, b->ecn_bw, gain_h,
                                                    b->full_bw_reached || bbr_is_in_probe_bw(b), margin);
    size_t quantum = 64 * 1024;
    if (b->pacing_interval_m != 0)
        quantum = (size_t)bbr_min(quantum, (QUICLY_BBR_MILLISECONDS << 10) / b->pacing_interval_m);
    b->send_quantum = (size_t)bbr_max(quantum, 2 * b->mtu);
}

static uint64_t bbr_calc_bdp(uint64_t bw, uint64_t min_rtt)
{
    return min_rtt != 0 && bw > BBR_MAX_BDP * QUICLY_BBR_SECONDS / min_rtt ? BBR_MAX_BDP
                                                                           : bbr_max(bw * min_rtt / QUICLY_BBR_SECONDS, 1);
}

static uint64_t bbr_bdp_multiple(quicly_cc_bbr_t *b, uint64_t gain_h)
{
    if (b->min_rtt == UINT64_MAX)
        return b->initial_cwnd;
    b->bdp = bbr_calc_bdp(b->bw, b->min_rtt);
    return b->bdp * gain_h / 100;
}

static uint64_t bbr_quantization_budget(const quicly_cc_bbr_t *b, uint64_t inflight)
{
    inflight = bbr_max(bbr_max(inflight, 3 * b->send_quantum), min_pipe_cwnd(b->mtu));
    return b->state == QUICLY_BBR_STATE_PROBE_BW_UP ? inflight + 2 * b->mtu : inflight;
}

static uint64_t bbr_inflight_with_headroom(const quicly_cc_bbr_t *b)
{
    if (b->inflight_longterm == UINT64_MAX)
        return UINT64_MAX;
    uint64_t headroom = bbr_max(b->mtu, b->inflight_longterm * BBR_HEADROOM_NUMER / BBR_HEADROOM_DENOM);
    uint64_t mpcwnd = min_pipe_cwnd(b->mtu);
    return b->inflight_longterm > headroom ? bbr_max(b->inflight_longterm - headroom, mpcwnd) : mpcwnd;
}

static inline uint64_t bbr_probe_rtt_cwnd(quicly_cc_bbr_t *b)
{
    return bbr_max(bbr_bdp_multiple(b, BBR_PROBE_RTT_CWND_GAIN_H), min_pipe_cwnd(b->mtu));
}

static inline void bbr_save_cwnd(quicly_cc_bbr_t *b)
{
    b->prior_cwnd = (!b->in_loss_recovery && b->state != QUICLY_BBR_STATE_PROBE_RTT) ? b->cwnd : bbr_max(b->prior_cwnd, b->cwnd);
}

static void bbr_bound_cwnd_for_model(quicly_cc_bbr_t *b)
{
    uint64_t cap = UINT64_MAX;
    if (bbr_is_in_probe_bw(b) && b->state != QUICLY_BBR_STATE_PROBE_BW_CRUISE)
        cap = b->inflight_longterm;
    else if (b->state == QUICLY_BBR_STATE_PROBE_RTT || b->state == QUICLY_BBR_STATE_PROBE_BW_CRUISE)
        cap = bbr_inflight_with_headroom(b);
    cap = bbr_max(bbr_min(bbr_min(cap, b->inflight_shortterm), b->ecn_cwnd), min_pipe_cwnd(b->mtu));
    b->cwnd = bbr_min(b->cwnd, cap);
}

static void bbr_set_cwnd(quicly_cc_bbr_t *b, uint64_t bytes_delivered)
{
    uint64_t max_inflight = bbr_quantization_budget(b, bbr_bdp_multiple(b, b->cwnd_gain_h) + b->extra_acked);
    if (b->full_bw_reached)
        b->cwnd = bbr_min(b->cwnd + bytes_delivered, max_inflight);
    else if (b->cwnd < max_inflight || b->rst.delivered < b->initial_cwnd)
        b->cwnd += bytes_delivered;
    b->cwnd = bbr_max(b->cwnd, min_pipe_cwnd(b->mtu));
    if (b->state == QUICLY_BBR_STATE_PROBE_RTT)
        b->cwnd = bbr_min(b->cwnd, bbr_probe_rtt_cwnd(b));
    bbr_bound_cwnd_for_model(b);
}

static void bbr_enter_drain(quicly_cc_bbr_t *b)
{
    bbr_set_state(b, QUICLY_BBR_STATE_DRAIN);
    b->drain_start_round = b->round_count;
}

static void bbr_enter_probe_bw_down(quicly_cc_bbr_t *b, uint64_t ts, int reset_signals)
{
    if (reset_signals) {
        b->is_loss_in_round = 0;
        b->bw_latest = b->inflight_latest = 0;
    }
    b->probe_up_acked_per_inc = UINT64_MAX;
    b->rounds_since_probe_up = bbr_rand_n(&b->rng, 2);
    b->bw_probe_wait = 2 * QUICLY_BBR_SECONDS + bbr_rand_n(&b->rng, QUICLY_BBR_SECONDS + 1);
    b->cycle_stamp = ts;
    b->ack_phase = QUICLY_BBR_ACK_PHASE_PROBE_STOPPING;
    b->next_round_delivered = b->rst.delivered;
    bbr_set_state(b, QUICLY_BBR_STATE_PROBE_BW_DOWN);
}

static void bbr_start_probe_bw_refill(quicly_cc_bbr_t *b)
{
    bbr_reset_shortterm_model(b);
    b->bw_probe_up_rounds = 0;
    b->bw_probe_up_acked = 0;
    b->prev_probe_precautionary = 0;
    b->cycle_stamp = b->event_time;
    b->ack_phase = QUICLY_BBR_ACK_PHASE_REFILLING;
    b->next_round_delivered = b->rst.delivered;
    bbr_set_state(b, QUICLY_BBR_STATE_PROBE_BW_REFILL);
}

static void bbr_raise_inflight_longterm_slope(quicly_cc_bbr_t *b)
{
    uint64_t growth = 1ULL << b->bw_probe_up_rounds;
    b->bw_probe_up_rounds = (size_t)bbr_min(b->bw_probe_up_rounds + 1, 30);
    b->probe_up_acked_per_inc = bbr_max(b->cwnd / growth, b->mtu);
}

static void bbr_start_probe_bw_up(quicly_cc_bbr_t *b)
{
    b->probe_up_first_pn = (uint64_t)b->rst.pkt_id + 1;
    b->ack_phase = QUICLY_BBR_ACK_PHASE_PROBE_STARTING;
    b->next_round_delivered = b->rst.delivered;
    bbr_reset_full_bw(b);
    b->full_bw = b->delivery_rate_sec;
    bbr_set_state(b, QUICLY_BBR_STATE_PROBE_BW_UP);
    bbr_raise_inflight_longterm_slope(b);
}

static inline void bbr_reset_loss_batch(quicly_bbr_loss_batch_t *batch)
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
            b->is_loss_in_round = 1;
        }
        b->bytes_lost_in_round += bytes_lost;
        ++b->loss_events_in_round;
        b->last_lost_pkt_num = -1;
    }
}

static int bbr_is_next_loss_round_pkt(const quicly_cc_bbr_t *b, int64_t pn)
{
    /* entering DOWN clears the congestion signal, but must not split an already queued batch */
    return (b->is_loss_in_round || b->next_round_losses.events != 0) && b->loss_round_max_pkt_id >= 0 &&
           pn > b->loss_round_max_pkt_id;
}

static void bbr_save_loss_model(quicly_cc_bbr_t *b)
{
    b->undo_cwnd = b->in_loss_recovery ? b->cwnd : b->prior_cwnd;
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
    b->undo_loss_in_round = 1;
}

static void bbr_promote_next_round_losses(quicly_cc_bbr_t *b)
{
    if (b->next_round_losses.events == 0) {
        b->loss_round_max_pkt_id = -1;
        return;
    }
    b->loss_round_delivered = b->rst.delivered;
    b->loss_round_max_pkt_id = b->rst.pkt_id;
    b->is_loss_in_round = 1;
    if (b->in_loss_recovery)
        b->loss_round_in_recovery = 1;
    /* the previous episode may still receive late ACKs, but must not undo the promoted round's model */
    quicly_bbr_loss_epoch_t previous = b->undo;
    b->undo = b->adjacent;
    b->adjacent = previous;
    bbr_save_cwnd(b);
    bbr_save_loss_model(b);
    if (b->undo.probe_up && !b->undo.ce)
        b->undo_state = QUICLY_BBR_STATE_PROBE_BW_UP;
    if (b->undo.probe_inflight != 0)
        b->undo_inflight_longterm = b->undo.probe_inflight;
    bbr_apply_loss_batch(b, &b->next_round_losses);
}

static void bbr_on_spurious_congestion(quicly_cc_bbr_t *b)
{
    int same = b->loss_round_count == b->undo_round_count;
    b->cwnd = bbr_min(bbr_max(b->cwnd, b->undo_cwnd), b->ecn_cwnd);
    b->prior_cwnd = bbr_min(bbr_max(b->prior_cwnd, b->undo_cwnd), b->ecn_cwnd);
    if (same) {
        b->undo_loss_in_round = 0;
        b->saw_pkt_loss = b->pending_lost != 0;
        bbr_reset_loss_batch(&b->pending_losses);
        b->bytes_lost_in_round = b->undo_bytes_lost_in_round;
        b->loss_events_in_round = b->undo_loss_events_in_round;
        b->last_lost_pkt_num = b->undo_last_lost_pkt_num;
        b->loss_round_max_inflight = b->undo_loss_round_max_inflight;
        b->loss_round_in_recovery = b->undo_loss_round_in_recovery && (b->in_loss_recovery || b->loss_events_in_round != 0);
        b->is_loss_in_round = b->loss_events_in_round != 0;
    }

    if (!b->full_bw_reached || b->undo_state == QUICLY_BBR_STATE_STARTUP || b->undo_state == QUICLY_BBR_STATE_PROBE_BW_UP)
        bbr_reset_full_bw(b);
    b->bw_shortterm = bbr_max(b->bw_shortterm, b->undo_bw_shortterm);
    b->inflight_shortterm = bbr_max(b->inflight_shortterm, b->undo_inflight_shortterm);
    b->inflight_longterm = bbr_max(b->inflight_longterm, b->undo_inflight_longterm);

    if (b->undo_state == QUICLY_BBR_STATE_STARTUP && b->state != QUICLY_BBR_STATE_STARTUP) {
        b->full_bw_reached = 0;
        if (b->state != QUICLY_BBR_STATE_PROBE_RTT)
            bbr_set_state(b, QUICLY_BBR_STATE_STARTUP);
    } else if (b->undo_state == QUICLY_BBR_STATE_PROBE_BW_UP && b->state != QUICLY_BBR_STATE_PROBE_BW_UP &&
               b->state != QUICLY_BBR_STATE_PROBE_RTT) {
        bbr_start_probe_bw_refill(b);
    }
    b->undo_state = QUICLY_BBR_STATE_NONE;
    bbr_bound_bw_for_model(b);

    if (!b->is_loss_in_round)
        bbr_promote_next_round_losses(b);
}

static void bbr_handle_lost_packet(quicly_cc_bbr_t *b, int64_t pn, size_t pktlen, uint64_t lost, uint64_t tx_in_flight,
                                   int is_app_limited, int sent_in_probe_up, uint64_t ts)
{
    int is_next_round = bbr_is_next_loss_round_pkt(b, pn);
    b->saw_pkt_loss = 1;
    if (is_next_round) {
        bbr_record_loss_batch(&b->next_round_losses, pn, pktlen, tx_in_flight);
    } else {
        if (!b->is_loss_in_round) {
            b->loss_round_delivered = b->rst.delivered;
            b->loss_round_max_pkt_id = b->rst.pkt_id;
        }
        if (!b->undo_loss_in_round) {
            bbr_apply_loss_batch(b, &b->pending_losses);
            bbr_save_cwnd(b);
            bbr_save_loss_model(b);
        }
        b->is_loss_in_round = 1;
        if (b->in_loss_recovery)
            b->loss_round_in_recovery = 1;
        bbr_record_loss_batch(&b->pending_losses, pn, pktlen, tx_in_flight);
    }
    /* feedback can arrive in DOWN; only packets sent by this bandwidth probe can establish its inflight limit */
    if (!b->is_bw_probe_sample || !sent_in_probe_up || (uint64_t)pn < b->probe_up_first_pn)
        return;

    assert(b->rst.lost >= lost);
    quicly_bbr_rs_t rs = {.tx_in_flight = tx_in_flight, .lost = b->rst.lost - lost, .is_app_limited = is_app_limited};
    if (!bbr_is_inflight_too_high(&rs))
        return;
    assert(rs.tx_in_flight >= pktlen && rs.lost >= pktlen);
    uint64_t inflight_prev = rs.tx_in_flight - pktlen, lost_prev = rs.lost - pktlen;
    rs.tx_in_flight = inflight_prev;
    if (inflight_prev * BBR_LOSS_THRESH_NUMER >= lost_prev * BBR_LOSS_THRESH_DENOM)
        rs.tx_in_flight += (inflight_prev * BBR_LOSS_THRESH_NUMER - lost_prev * BBR_LOSS_THRESH_DENOM) /
                           (BBR_LOSS_THRESH_DENOM - BBR_LOSS_THRESH_NUMER);
    if (is_next_round) {
        b->adjacent.probe_up = b->state == QUICLY_BBR_STATE_PROBE_BW_UP;
        b->adjacent.probe_inflight = b->inflight_longterm;
    }
    b->prev_probe_too_high = 1;
    b->is_bw_probe_sample = 0;
    if (!rs.is_app_limited) {
        b->inflight_longterm = bbr_max(rs.tx_in_flight, bbr_min(b->bdp, b->cwnd) * BBR_BETA_NUMER / BBR_BETA_DENOM);
        if (is_next_round)
            b->undo_inflight_longterm = bbr_min(b->undo_inflight_longterm, b->inflight_longterm);
    }
    if (b->state == QUICLY_BBR_STATE_PROBE_BW_UP) {
        if (!is_next_round)
            b->undo_state = QUICLY_BBR_STATE_PROBE_BW_UP;
        bbr_enter_probe_bw_down(b, ts, 1);
    }
    bbr_update_pacing_with_gain(b, b->pacing_gain_h);
    bbr_bound_cwnd_for_model(b);
}

static void bbr_update_congestion_signals(quicly_cc_bbr_t *b, uint64_t pkt_delivered, uint64_t bytes_lost)
{
    if (pkt_delivered >= b->next_round_delivered) {
        b->next_round_delivered = b->rst.delivered;
        ++b->round_count;
        ++b->rounds_since_probe_up;
        b->round_start = 1;
    } else {
        b->round_start = 0;
    }
    if (b->delivery_rate_sec != 0 && (b->delivery_rate_sec >= b->max_bw || !b->rst.rs.is_app_limited)) {
        uint64_t prev_max_bw = b->max_bw;
        quicly_bbr_wf_update(&b->max_bw_filter, b->delivery_rate_sec, b->cycle_count);
        b->max_bw = b->max_bw_filter.samples[0].value;
        /* a low-loss delivery-rate record at low delay allows probing above a previous loss bound */
        if (bbr_is_in_probe_bw(b) && b->inflight_longterm != UINT64_MAX && b->ecn_cwnd == UINT64_MAX && !b->rst.rs.is_app_limited &&
            !bbr_is_inflight_too_high(&b->rst.rs) && prev_max_bw != 0 && b->max_bw > prev_max_bw &&
            bbr_has_recent_rtt_floor(b, 2)) {
            uint64_t gain = bbr_state_gains[QUICLY_BBR_STATE_PROBE_BW_UP].pacing;
            uint64_t target = bbr_calc_bdp(b->max_bw, b->min_rtt) * gain / 100 + b->send_quantum;
            if (target > b->inflight_longterm)
                b->inflight_longterm +=
                    bbr_min(target - b->inflight_longterm, quicly_bbr_muldiv(b->inflight_longterm, gain - 100, 100));
        }
    }
    bbr_merge_pending_losses(b, bytes_lost);
    if (!b->loss_round_start) {
        if (b->is_loss_in_round)
            b->loss_round_max_inflight = bbr_max(b->loss_round_max_inflight, b->rst.rs.tx_in_flight);
        bbr_bound_bw_for_model(b);
        return;
    }
    if (b->is_loss_in_round && b->loss_round_max_inflight == 0)
        b->loss_round_max_inflight = b->rst.rs.tx_in_flight;
    if (!bbr_is_probing_bw(b) && b->is_loss_in_round) {
        if (b->bw_shortterm == UINT64_MAX)
            b->bw_shortterm = b->max_bw;
        if (b->inflight_shortterm == UINT64_MAX)
            b->inflight_shortterm = b->cwnd;
        b->bw_shortterm = bbr_max(b->bw_latest, quicly_bbr_muldiv(b->bw_shortterm, BBR_BETA_NUMER, BBR_BETA_DENOM));
        b->inflight_shortterm = bbr_max(b->inflight_latest, b->inflight_shortterm * BBR_BETA_NUMER / BBR_BETA_DENOM);
        /* loss evidence predating this undo epoch independently justifies the short-term reduction */
        if (b->loss_round_count != b->undo_round_count || b->undo_loss_events_in_round != 0) {
            b->undo_bw_shortterm = bbr_min(b->undo_bw_shortterm, b->bw_shortterm);
            b->undo_inflight_shortterm = bbr_min(b->undo_inflight_shortterm, b->inflight_shortterm);
        }
    }
    bbr_bound_bw_for_model(b);
    b->is_loss_in_round = 0;
    b->undo_loss_in_round = 0;
}

static void bbr_update_ack_aggregation(quicly_cc_bbr_t *b, uint64_t bytes_delivered, uint64_t ts)
{
    uint64_t expected = quicly_bbr_muldiv(b->bw, ts - b->extra_acked_interval_start, QUICLY_BBR_SECONDS);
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
    if (b->inflight_longterm != UINT64_MAX) {
        const quicly_bbr_rs_t *rs = &b->rst.rs;
        if (bbr_is_inflight_too_high(rs)) {
            /* a lossy sample can still show delivery above the old limit; leave speculative growth to low-loss samples */
            if (b->delivery_rate_sec != 0 && !rs->is_app_limited && rs->lost < rs->tx_in_flight) {
                uint64_t delivered = bbr_min(rs->delivered, rs->tx_in_flight - rs->lost);
                b->inflight_longterm = bbr_max(b->inflight_longterm, delivered);
            }
            return 0;
        }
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
    uint64_t reno_rounds = bbr_min(b->bdp, b->cwnd) / b->mtu;
    /* after loss has bounded the flight, two low-delay rounds suffice to try another probe */
    if (b->inflight_longterm != UINT64_MAX && b->ecn_cwnd == UINT64_MAX && bbr_has_recent_rtt_floor(b, 1))
        reno_rounds = bbr_min(reno_rounds, 2);
    /* On very small paths the round threshold can be zero. Let STOPPING age the bandwidth filter before refilling. */
    if (ts > b->cycle_stamp + b->bw_probe_wait ||
        (b->ack_phase != QUICLY_BBR_ACK_PHASE_PROBE_STOPPING && b->rounds_since_probe_up >= bbr_min(reno_rounds, 63))) {
        bbr_start_probe_bw_refill(b);
        return 1;
    }
    return 0;
}

static int bbr_probe_has_filled_pipe(quicly_cc_bbr_t *b)
{
    if (b->ack_phase != QUICLY_BBR_ACK_PHASE_PROBE_FEEDBACK || b->min_rtt == UINT64_MAX || b->bw == 0)
        return 0;
    uint64_t target = bbr_bdp_multiple(b, b->pacing_gain_h);
    if (b->inflight_longterm != UINT64_MAX) {
        /* when the RTT floor has been observed since REFILL, allow one packet of growth above BDP plus quantization */
        if (b->rtt_floor_stamp == UINT64_MAX || b->rtt_floor_stamp < b->cycle_stamp)
            return 0;
        target = bbr_min(target, b->bdp + b->mtu);
    }
    return b->bytes_in_flight > bbr_quantization_budget(b, target);
}

static void bbr_update_probe_bw_cycle_phase(quicly_cc_bbr_t *b, uint64_t bytes_delivered, uint64_t ts)
{
    if (!b->full_bw_reached || bbr_adapt_longterm_model(b, bytes_delivered) || !bbr_is_in_probe_bw(b))
        return;
    switch (b->state) {
    case QUICLY_BBR_STATE_PROBE_BW_DOWN: {
        if (bbr_is_time_to_probe_bw(b, ts))
            break;
        /* inflight changes in packets; draining below a fractional-packet BDP can leave the bottleneck idle */
        uint64_t bdp = bbr_bdp_multiple(b, 100);
        uint64_t target = bbr_quantization_budget(b, (bdp + b->mtu - 1) / b->mtu * b->mtu);
        if (b->bytes_in_flight <= bbr_min(bbr_inflight_with_headroom(b), target))
            bbr_set_state(b, QUICLY_BBR_STATE_PROBE_BW_CRUISE);
    } break;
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
        } else if (!bbr_probe_has_filled_pipe(b)) {
            if (b->rst.is_cwnd_limited && b->cwnd >= b->inflight_longterm) {
                bbr_reset_full_bw(b);
                b->full_bw = b->delivery_rate_sec;
                break;
            }
            if (!b->full_bw_now)
                break;
        }
        b->prev_probe_too_high = 0;
        bbr_enter_probe_bw_down(b, ts, 1);
        break;
    default:
        break;
    }
}

static void bbr_check_probe_rtt_done(quicly_cc_bbr_t *b, uint64_t ts)
{
    if (b->probe_rtt_done_stamp == UINT64_MAX || ts <= b->probe_rtt_done_stamp)
        return;
    b->probe_rtt_min_stamp = ts;
    b->rtt_floor_stamp = UINT64_MAX; /* restarting the ProbeRTT timer supplies no RTT measurement */
    b->cwnd = bbr_max(b->cwnd, b->prior_cwnd);
    bbr_reset_shortterm_model(b);
    b->probe_rtt_done_stamp = UINT64_MAX;
    b->probe_rtt_round_done = 0;
    b->probe_rtt_expired = 0;
    if (b->full_bw_reached) {
        bbr_enter_probe_bw_down(b, ts, 1);
        bbr_set_state(b, QUICLY_BBR_STATE_PROBE_BW_CRUISE);
    } else {
        bbr_set_state(b, QUICLY_BBR_STATE_STARTUP);
    }
}

static int bbr_arm_probe_rtt_timer(quicly_cc_bbr_t *b, uint64_t ts)
{
    if (b->probe_rtt_done_stamp != UINT64_MAX || b->bytes_in_flight > bbr_probe_rtt_cwnd(b))
        return 0;
    b->probe_rtt_done_stamp = ts + BBR_PROBE_RTT_DURATION;
    b->probe_rtt_round_done = 0;
    b->next_round_delivered = b->rst.delivered;
    return 1;
}

static void bbr_update_min_rtt_and_probe(quicly_cc_bbr_t *b, uint64_t rtt, uint64_t ts)
{
    b->probe_rtt_expired =
        b->min_rtt != UINT64_MAX && ts > b->probe_rtt_min_stamp && ts - b->probe_rtt_min_stamp > b->probe_rtt_interval;
    if (rtt != UINT64_MAX) {
        /* a sample within one packet's serialization time confirms the floor; bound tolerance to 5% on slow links */
        int near_floor =
            rtt <= b->min_rtt ||
            (b->bw != 0 && rtt - b->min_rtt <= bbr_min(b->min_rtt / 20, quicly_bbr_muldiv(b->mtu, QUICLY_BBR_SECONDS, b->bw)));
        if (rtt < b->probe_rtt_min_delay || b->probe_rtt_expired) {
            b->probe_rtt_min_delay = rtt;
            b->probe_rtt_min_stamp = ts;
            b->rtt_floor_stamp = near_floor ? ts : UINT64_MAX;
        } else if (b->bw != 0 && b->min_rtt != UINT64_MAX && rtt >= b->min_rtt && near_floor) {
            b->rtt_floor_stamp = ts;
            /* An actual repeat of the minimum refreshes ProbeRTT. Converting two timestamps to integer nanoseconds
             * can give the same interval a one-nanosecond difference. Larger near-floor samples only guide probing. */
            if (rtt - b->min_rtt <= 1)
                b->probe_rtt_min_stamp = ts;
        }
    }
    if (b->probe_rtt_min_delay < b->min_rtt ||
        (b->min_rtt_filterlen != UINT64_MAX && ts > b->min_rtt_stamp && ts - b->min_rtt_stamp > b->min_rtt_filterlen)) {
        b->min_rtt = b->probe_rtt_min_delay;
        b->min_rtt_stamp = b->probe_rtt_min_stamp;
    }
    if (b->state != QUICLY_BBR_STATE_PROBE_RTT && b->probe_rtt_expired && !b->idle_restart) {
        bbr_set_state(b, QUICLY_BBR_STATE_PROBE_RTT);
        b->prev_probe_precautionary = 0;
        bbr_save_cwnd(b);
        b->probe_rtt_done_stamp = UINT64_MAX;
        b->ack_phase = QUICLY_BBR_ACK_PHASE_PROBE_STOPPING;
        b->next_round_delivered = b->rst.delivered;
    }
    if (b->state == QUICLY_BBR_STATE_PROBE_RTT) {
        b->rst.app_limited = bbr_max(b->rst.delivered + b->bytes_in_flight, 1);
        if (!bbr_arm_probe_rtt_timer(b, ts) && b->probe_rtt_done_stamp != UINT64_MAX) {
            if (b->round_start)
                b->probe_rtt_round_done = 1;
            if (b->probe_rtt_round_done)
                bbr_check_probe_rtt_done(b, ts);
        }
    }
    if (b->rst.rs.delivered != 0)
        b->idle_restart = 0;
}

static void bbr_on_ack_recv(quicly_cc_bbr_t *b, uint64_t bytes_delivered, uint64_t bytes_lost, uint64_t pkt_delivered,
                            uint64_t largest_sent_ts, uint64_t rtt, uint64_t ts)
{
    if (b->in_loss_recovery)
        b->loss_round_in_recovery = 1;
    if (b->in_loss_recovery && largest_sent_ts != UINT64_MAX && !in_congestion_recovery(b, largest_sent_ts)) {
        b->in_loss_recovery = 0;
        b->cwnd = bbr_max(b->cwnd, b->prior_cwnd);
    }
    if (bytes_delivered == 0) {
        b->round_start = b->loss_round_start = 0;
        bbr_merge_pending_losses(b, bytes_lost);
        return;
    }

    b->loss_round_start = 0;
    b->bw_latest = bbr_max(b->bw_latest, b->delivery_rate_sec);
    b->inflight_latest = bbr_max(b->inflight_latest, b->rst.rs.delivered);
    if (b->rst.rs.prior_delivered >= b->loss_round_delivered) {
        b->loss_round_delivered = b->rst.delivered;
        b->loss_round_start = 1;
    }
    bbr_update_congestion_signals(b, pkt_delivered, bytes_lost);
    bbr_update_ack_aggregation(b, bytes_delivered, ts);

    if (!b->full_bw_now && b->round_start && !b->rst.rs.is_app_limited) {
        uint64_t growth = b->full_bw / 4 + (b->full_bw % 4 != 0);
        if (b->full_bw <= UINT64_MAX - growth && b->delivery_rate_sec >= b->full_bw + growth) {
            bbr_reset_full_bw(b);
            b->full_bw = b->delivery_rate_sec;
        } else if (++b->full_bw_count >= 3) {
            b->full_bw_now = b->full_bw_reached = 1;
        }
    }
    if (!b->full_bw_reached && b->loss_round_start && b->loss_round_in_recovery &&
        b->loss_events_in_round >= BBR_STARTUP_FULL_LOSS_CNT) {
        quicly_bbr_rs_t round_rs = {.tx_in_flight = b->loss_round_max_inflight, .lost = b->bytes_lost_in_round};
        if (bbr_is_inflight_too_high(&round_rs)) {
            quicly_bbr_rs_t prior_rs = {.tx_in_flight = b->undo_loss_round_max_inflight, .lost = b->undo_bytes_lost_in_round};
            int prior_high_loss = b->undo_loss_round_in_recovery && b->undo_loss_events_in_round >= BBR_STARTUP_FULL_LOSS_CNT &&
                                  bbr_is_inflight_too_high(&prior_rs);
            int is_undo_round = b->undo.pending != 0 && b->loss_round_count == b->undo_round_count && !prior_high_loss;
            if (is_undo_round)
                b->undo_state = QUICLY_BBR_STATE_STARTUP;
            b->full_bw_reached = 1;
            b->inflight_longterm = bbr_max(bbr_bdp_multiple(b, b->cwnd_gain_h), b->inflight_latest);
            if (!is_undo_round)
                b->undo_inflight_longterm = bbr_min(b->undo_inflight_longterm, b->inflight_longterm);
        }
    }
    if (b->state == QUICLY_BBR_STATE_STARTUP && b->full_bw_reached)
        bbr_enter_drain(b);
    if (b->state == QUICLY_BBR_STATE_DRAIN && (b->bytes_in_flight <= bbr_quantization_budget(b, bbr_bdp_multiple(b, 100)) ||
                                               b->round_count > b->drain_start_round + BBR_MAX_DRAIN_ROUNDS))
        bbr_enter_probe_bw_down(b, ts, 1);

    bbr_update_probe_bw_cycle_phase(b, bytes_delivered, ts);
    bbr_update_min_rtt_and_probe(b, rtt, ts);

    if (b->loss_round_start) {
        b->bw_latest = b->delivery_rate_sec;
        b->inflight_latest = b->rst.rs.delivered;
        ++b->loss_round_count;
        b->bytes_lost_in_round = 0;
        b->loss_events_in_round = 0;
        b->last_lost_pkt_num = -1;
        b->loss_round_max_inflight = 0;
        b->loss_round_in_recovery = b->in_loss_recovery;
        bbr_promote_next_round_losses(b);
    }
    bbr_bound_bw_for_model(b);
    bbr_update_pacing_with_gain(b, b->pacing_gain_h);
    bbr_set_cwnd(b, bytes_delivered);
    /* keep the completed round's evidence through ProbeBW model updates */
    if (b->round_start)
        b->rst.is_cwnd_limited = 0;
}

static void sync_window(quicly_cc_t *cc)
{
    quicly_cc_bbr_t *b = cc->state.bbr;
    b->cwnd = bbr_min(bbr_max(b->cwnd, min_pipe_cwnd(b->mtu)), INT32_MAX);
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
    quicly_cc_bbr_t *b = cc->state.bbr;
    advance_time(b, (double)now);
    b->mtu = mtu;
    b->bytes_in_flight = inflight;
    b->latest_rtt = b->rtt_sample_valid && b->ack_rtt != UINT64_MAX ? b->ack_rtt : quicly_bbr_time(loss->rtt.latest);
    if (loss->rtt.minimum == FLT_MAX) {
        b->raw_min_rtt = UINT64_MAX;
    } else {
        uint64_t loss_min = quicly_bbr_time(loss->rtt.minimum);
        if (b->raw_min_rtt == UINT64_MAX || loss_min + 100 < b->raw_min_rtt)
            b->raw_min_rtt = loss_min;
    }
}

static void exit_recovery_if_acked(quicly_cc_bbr_t *b)
{
    if (b->in_ack && b->in_loss_recovery && b->ack_largest_sent_at != UINT64_MAX &&
        !in_congestion_recovery(b, b->ack_largest_sent_at)) {
        b->in_loss_recovery = 0;
        b->cwnd = bbr_max(b->cwnd, b->prior_cwnd);
    }
}

void quicly_bbr_configure(quicly_cc_t *cc, uint16_t mtu, double initial_rtt, uint64_t start_pn, double now,
                          void (*random_bytes)(void *, size_t))
{
    quicly_cc_bbr_t *b = cc->state.bbr;
    uint64_t now_ns = quicly_bbr_time(now);

    *b = (quicly_cc_bbr_t){
        .rst = {.pkt_id = -1, .rs = {.interval = UINT64_MAX, .prior_ts = UINT64_MAX, .last_acked_pkt_id = -1}},
        .max_bw_filter = {.win = BBR_MAX_BW_FILTERLEN},
        .extra_acked_filter = {.win = BBR_EXTRA_ACKED_FILTERLEN},
        .pending_losses = {.first_pn = -1, .last_pn = -1},
        .next_round_losses = {.first_pn = -1, .last_pn = -1},
        .rng = now_ns ^ (start_pn << 32),
        .start_pn = start_pn,
        .initial_cwnd = cc->cwnd,
        .cwnd = cc->cwnd,
        .mtu = mtu,
        .send_quantum = (size_t)mtu * 10,
        .raw_min_rtt = UINT64_MAX,
        .congestion_recovery_start_ts = UINT64_MAX,
        .min_rtt = UINT64_MAX,
        .min_rtt_stamp = now_ns,
        .probe_rtt_done_stamp = UINT64_MAX,
        .probe_rtt_min_delay = UINT64_MAX,
        .probe_rtt_min_stamp = now_ns,
        .rtt_floor_stamp = UINT64_MAX,
        .probe_rtt_interval = 5 * QUICLY_BBR_SECONDS,
        .min_rtt_filterlen = BBR_MIN_RTT_FILTERLEN,
        .extra_acked_interval_start = now_ns,
        .bw_shortterm = UINT64_MAX,
        .inflight_shortterm = UINT64_MAX,
        .inflight_longterm = UINT64_MAX,
        .ecn_bw = UINT64_MAX,
        .ecn_cwnd = UINT64_MAX,
        .cycle_stamp = UINT64_MAX,
        .probe_up_acked_per_inc = UINT64_MAX,
        .undo_last_lost_pkt_num = -1,
        .last_lost_pkt_num = -1,
        .loss_round_max_pkt_id = -1,
        .event_time = now_ns,
        .ack_largest_sent_at = UINT64_MAX,
        .ack_rtt = UINT64_MAX,
        .ack_max_pn = UINT64_MAX,
        .ecn_ce_end_pn = UINT64_MAX,
    };
    /* use the connection's random source to keep seeded simulations reproducible */
    if (random_bytes != NULL)
        random_bytes(&b->rng, sizeof(b->rng));
    bbr_set_state(b, QUICLY_BBR_STATE_STARTUP);
    uint64_t rtt = quicly_bbr_time(initial_rtt);
    uint64_t cwnd = bbr_max(cc->cwnd, 1);
    uint64_t interval = quicly_bbr_muldiv(rtt != 0 ? rtt : QUICLY_BBR_MILLISECONDS, UINT64_C(102400), UINT64_C(277) * cwnd);
    b->pacing_interval_m = interval != 0 ? interval : 1;
}

void quicly_bbr_begin_ack(quicly_cc_t *cc, double now)
{
    quicly_cc_bbr_t *b = cc->state.bbr;
    advance_time(b, now);
    b->rst.rs = (quicly_bbr_rs_t){.interval = UINT64_MAX, .prior_ts = UINT64_MAX, .last_acked_pkt_id = -1};
    b->rst.selected_lost = 0;
    b->rtt_sample_valid = b->ack_times_valid = b->ack_cwnd_limited = b->ack_undone = b->ack_ce = 0;
    b->in_ack = 1;
    b->ack_bytes = b->ack_lost = 0;
    b->ack_largest_sent_at = b->ack_rtt = b->ack_max_pn = UINT64_MAX;
}

void quicly_bbr_update_rtt(quicly_cc_t *cc, float latest_rtt, double sent_at, double now)
{
    float raw_rtt = (float)(now - sent_at);
    uint64_t precise_rtt = quicly_bbr_time(now) - quicly_bbr_time(sent_at);
    /* preserve native ACK-delay correction and the zero-duration floor; otherwise retain nanosecond precision */
    cc->state.bbr->rtt_sample_valid = 1;
    cc->state.bbr->ack_rtt =
        (precise_rtt != 0 && latest_rtt == (raw_rtt >= 0.001f ? raw_rtt : 0.001f)) ? precise_rtt : quicly_bbr_time(latest_rtt);
}

int quicly_bbr_packet_sent(quicly_cc_t *cc, quicly_bbr_packet_t *packet, uint16_t bytes, uint32_t inflight, uint64_t pn, double now)
{
    quicly_cc_bbr_t *b = cc->state.bbr;
    quicly_bbr_rst_t *rst = &b->rst;
    advance_time(b, now);
    if (bytes == 0 || inflight < bytes || pn < b->start_pn || pn > INT64_MAX || (int64_t)pn <= rst->pkt_id ||
        b->event_time < rst->first_sent_ts || b->event_time < rst->delivered_ts)
        return 0;
    if (rst->pkt_id == -1 || inflight == bytes)
        rst->first_sent_ts = rst->delivered_ts = b->event_time;
    *packet = (quicly_bbr_packet_t){
        .times = {rst->delivered, rst->delivered_ts, rst->first_sent_ts},
        .meta = {.lost = rst->lost,
                 .inflight = inflight,
                 .bytes = bytes,
                 .app_limited = rst->app_limited != 0,
                 .flags = b->state == QUICLY_BBR_STATE_PROBE_BW_UP ? QUICLY_BBR_PACKET_PROBE_UP : 0},
    };
    rst->pkt_id = (int64_t)pn;
    return 1;
}

static void bbr_ack_lost_packet(quicly_cc_t *cc, uint32_t id)
{
    quicly_cc_bbr_t *b = cc->state.bbr;
    quicly_bbr_loss_epoch_t *epoch = &b->undo, *other = &b->adjacent;
    if (id != epoch->id) {
        epoch = &b->adjacent;
        other = &b->undo;
    }
    if (id != epoch->id || epoch->pending == 0 || --epoch->pending != 0)
        return;

    b->pending_lost -= epoch->pending_lost;
    epoch->pending_lost = 0;
    if (epoch->reclassified_episodes != 0) {
        /* a probe in the adjacent round can still account for the loss in this CE episode */
        if (other->pending != 0 && !other->counted_episodes && other->num_loss_episodes == epoch->num_loss_episodes) {
            other->reclassified_episodes += epoch->reclassified_episodes;
        } else {
            cc->num_ecn_loss_episodes += epoch->reclassified_episodes;
            if (cc->num_loss_episodes == epoch->num_loss_episodes)
                cc->episode_by_ecn = 1;
            if (other->pending != 0 && other->counted_episodes && other->num_loss_episodes == epoch->num_loss_episodes)
                other->previous_episode_by_ecn = 1;
        }
    }
    if (epoch->counted_episodes) {
        /* a later epoch can share this recovery boundary or have saved it as its predecessor */
        if (other->pending != 0 && other->num_loss_episodes > epoch->num_loss_episodes + epoch->counted_episodes) {
            /* a later CE boundary survives the removal of these loss-only episodes */
            other->num_loss_episodes -= epoch->counted_episodes;
        } else if (other->pending != 0 && other->num_loss_episodes == epoch->num_loss_episodes + epoch->counted_episodes) {
            other->num_loss_episodes = epoch->num_loss_episodes;
            other->recovery_end = epoch->recovery_end;
            other->previous_episode_by_ecn = epoch->previous_episode_by_ecn;
            if (!other->counted_episodes) {
                other->counted_episodes = epoch->counted_episodes;
                epoch->counted_episodes = 0;
            }
        }
        if (epoch->counted_episodes) {
            if (epoch->was_in_startup)
                cc->num_loss_episodes_undone_in_startup += epoch->counted_episodes;
            cc->num_loss_episodes_undone += epoch->counted_episodes;
            assert(cc->num_loss_episodes >= epoch->counted_episodes);
            if ((cc->num_loss_episodes -= epoch->counted_episodes) == epoch->num_loss_episodes) {
                cc->recovery_end = epoch->recovery_end;
                cc->episode_by_ecn = epoch->previous_episode_by_ecn;
            }
        }
    }
    /* both batches can support one recovery timer, independently of the public episode boundary */
    if (!epoch->ce && b->in_loss_recovery && epoch->recovery_start_ts == b->congestion_recovery_start_ts &&
        !(other->pending != 0 && other->recovery_start_ts == epoch->recovery_start_ts)) {
        b->congestion_recovery_start_ts = UINT64_MAX;
        b->in_loss_recovery = 0;
        if (b->loss_events_in_round == 0)
            b->loss_round_in_recovery = 0;
    }
    if (epoch == &b->adjacent && epoch->ce_barrier) {
        if (b->loss_round_count == b->undo_round_count) {
            b->bytes_lost_in_round -= b->ce_losses.bytes - b->undo_bytes_lost_in_round;
            b->loss_events_in_round -= b->ce_losses.events - b->undo_loss_events_in_round;
            /* an event spanning the CE mark still has losses after it */
            if (b->undo.pending != 0 && epoch->ce_contiguous)
                ++b->loss_events_in_round;
            if (b->last_lost_pkt_num == b->ce_losses.last_pn)
                b->last_lost_pkt_num = b->undo_last_lost_pkt_num;
            b->is_loss_in_round = b->loss_events_in_round != 0;
        }
        epoch->ce_barrier = 0;
        if (b->undo.pending != 0)
            return;
    } else if (epoch == &b->adjacent) {
        if (b->next_round_losses.events != 0) {
            /* ACK-only feedback can leave the probe loss queued until its own late ACK */
            b->inflight_longterm = bbr_max(b->inflight_longterm, epoch->probe_inflight);
            if (epoch->probe_up && !epoch->ce && b->state == QUICLY_BBR_STATE_PROBE_BW_DOWN)
                bbr_start_probe_bw_refill(b);
            bbr_reset_loss_batch(&b->next_round_losses);
        }
        return;
    }
    if (epoch == &b->undo && b->adjacent.pending != 0 && b->adjacent.ce_barrier) {
        if (b->loss_round_count == b->undo_round_count) {
            b->bytes_lost_in_round = b->ce_losses.bytes;
            b->loss_events_in_round = b->ce_losses.events;
            b->last_lost_pkt_num = b->ce_losses.last_pn;
            b->loss_round_max_inflight = b->ce_losses.max_inflight;
            b->is_loss_in_round = b->loss_events_in_round != 0;
        }
        return;
    }
    if (epoch->ce)
        b->undo_state = QUICLY_BBR_STATE_NONE;
    bbr_on_spurious_congestion(b);
    if (!b->full_bw_reached) {
        cc->cwnd_exiting_slow_start = 0;
        cc->exit_slow_start_at = INT64_MAX;
    }
    b->ack_undone = 1;
    sync_window(cc);
}

void quicly_bbr_packet_acked(quicly_cc_t *cc, quicly_bbr_packet_t *packet, uint64_t pn, double sent_at, double now)
{
    quicly_cc_bbr_t *b = cc->state.bbr;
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
    if (packet->meta.flags & QUICLY_BBR_PACKET_LOST)
        bbr_ack_lost_packet(cc, packet->meta.loss_epoch);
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
    quicly_cc_bbr_t *b = cc->state.bbr;
    advance_time(b, now);
    b->loss_event_valid = 0;
    if (pn < b->start_pn || packet->bytes == 0 || (packet->flags & (QUICLY_BBR_PACKET_LOST | QUICLY_BBR_PACKET_ACKED)) ||
        b->rst.lost > UINT64_MAX - packet->bytes)
        return;
    packet->flags |= QUICLY_BBR_PACKET_LOST;
    b->rst.lost += packet->bytes;

    exit_recovery_if_acked(b);
    b->last_lost_sent_at = quicly_bbr_time(sent_at);
    int queued = bbr_is_next_loss_round_pkt(b, (int64_t)pn);
    int split_ce = !queued && b->undo.ce && b->undo.pending != 0 && b->adjacent.pending == 0 && b->next_round_losses.events == 0 &&
                   b->loss_round_count == b->undo_round_count;
    if (split_ce) {
        /* keep the overall undo snapshot, and retain CE's boundary for a late post-CE suffix */
        b->adjacent = b->undo;
        b->adjacent.ce_barrier = 1;
        b->adjacent.ce_contiguous = b->last_lost_pkt_num >= 0 && pn == (uint64_t)b->last_lost_pkt_num + 1;
        b->ce_losses = (quicly_bbr_loss_batch_t){.last_pn = b->last_lost_pkt_num,
                                                 .bytes = b->bytes_lost_in_round,
                                                 .max_inflight = b->loss_round_max_inflight,
                                                 .events = b->loss_events_in_round};
    }
    quicly_bbr_loss_epoch_t *epoch = queued ? &b->adjacent : &b->undo;
    if (queued ? b->next_round_losses.events == 0 : (!b->undo_loss_in_round || split_ce)) {
        if (!queued && b->next_round_losses.events == 0 && !split_ce)
            b->adjacent.pending = 0;
        if (++b->undo_epoch_seq == 0)
            ++b->undo_epoch_seq;
        *epoch = (quicly_bbr_loss_epoch_t){.id = b->undo_epoch_seq,
                                           .was_in_startup = b->state == QUICLY_BBR_STATE_STARTUP,
                                           .num_loss_episodes = cc->num_loss_episodes,
                                           .recovery_end = cc->recovery_end,
                                           .previous_episode_by_ecn = cc->episode_by_ecn,
                                           .recovery_start_ts = UINT64_MAX};
    }
    packet->loss_epoch = epoch->id;
    epoch->pending++;
    epoch->pending_lost += packet->bytes;
    b->last_loss_queued = queued;
    b->pending_lost += packet->bytes;
    b->bytes_in_flight = inflight >= packet->bytes ? inflight - packet->bytes : 0;
    b->last_lost_since_sent = b->rst.lost - packet->lost;
    b->last_lost_tx_in_flight = packet->inflight;
    b->last_lost_app_limited = packet->app_limited != 0;
    b->loss_event_valid = 1;
    bbr_handle_lost_packet(b, (int64_t)pn, packet->bytes, packet->lost, packet->inflight, packet->app_limited,
                           (packet->flags & QUICLY_BBR_PACKET_PROBE_UP) != 0, b->event_time);
}

static inline uint32_t bbr_pacing_rate_from_interval(uint64_t interval)
{
    uint64_t rate = interval != 0 ? (QUICLY_BBR_MILLISECONDS << 10) / interval : 0;
    return rate > UINT32_MAX ? UINT32_MAX : rate != 0 ? (uint32_t)rate : 1;
}

/* both records share packet lifetime; metadata survives loss so a late ACK can undo with its epoch */
static quicly_error_t on_ack_times(quicly_sentmap_t *map, const quicly_sent_packet_t *packet, int acked, quicly_sent_t *sent)
{
    double now;
    quicly_cc_t *cc;
    if (acked && (cc = quicly_cc_for_sent_packet(map, packet->packet_number, &now)) != NULL && cc->type == &quicly_cc_type_bbr) {
        quicly_cc_bbr_t *b = cc->state.bbr;
        memcpy(&b->ack_times, sent->data.cc_data, sizeof(b->ack_times));
        b->ack_packet_id = packet->packet_number;
        b->ack_times_valid = 1;
    }
    return 0;
}

static quicly_error_t on_ack_meta(quicly_sentmap_t *map, const quicly_sent_packet_t *packet, int acked, quicly_sent_t *sent)
{
    double now;
    quicly_cc_t *cc;
    if (acked && (cc = quicly_cc_for_sent_packet(map, packet->packet_number, &now)) != NULL && cc->type == &quicly_cc_type_bbr) {
        quicly_cc_bbr_t *b = cc->state.bbr;
        if (b->ack_times_valid && b->ack_packet_id == packet->packet_number) {
            quicly_bbr_packet_t sample = {.times = b->ack_times};
            memcpy(&sample.meta, sent->data.cc_data, sizeof(sample.meta));
            quicly_bbr_packet_acked(cc, &sample, packet->packet_number, packet->sent_at, now);
        }
        b->ack_times_valid = 0;
    }
    return 0;
}

quicly_error_t quicly_bbr_record_packet(quicly_cc_t *cc, quicly_sentmap_t *map, uint16_t bytes, uint64_t pn, double now,
                                        int app_blocked)
{
    quicly_bbr_rst_t saved_rst = cc->state.bbr->rst;
    quicly_bbr_packet_t sample;
    if (!quicly_bbr_packet_sent(cc, &sample, bytes, (uint32_t)(map->bytes_in_flight + bytes), pn, now))
        return QUICLY_TRANSPORT_ERROR_INTERNAL;
    /* before application keys exist, handshake packets can underfill the pipe without idle restart */
    if (app_blocked && sample.meta.inflight < cc->cwnd)
        sample.meta.app_limited = 1;
    quicly_sent_t *times = quicly_sentmap_allocate(map, on_ack_times);
    if (times == NULL) {
        cc->state.bbr->rst = saved_rst;
        return PTLS_ERROR_NO_MEMORY;
    }
    memcpy(times->data.cc_data, &sample.times, sizeof(sample.times));
    quicly_sent_t *meta = quicly_sentmap_allocate(map, on_ack_meta);
    if (meta == NULL) {
        cc->state.bbr->rst = saved_rst;
        return PTLS_ERROR_NO_MEMORY;
    }
    memcpy(meta->data.cc_data, &sample.meta, sizeof(sample.meta));
    return 0;
}

quicly_sent_t *quicly_bbr_find_meta(const quicly_sentmap_iter_t *iter)
{
    return quicly_sentmap_find_frame(iter, on_ack_meta);
}

static void record_loss(quicly_cc_t *cc, const quicly_loss_t *loss, uint64_t pn)
{
    cc->state.bbr->loss_event_valid = 0;
    if (pn < cc->state.bbr->start_pn)
        return;
    /* Only connection-owned sentmaps carry our private records. Resolve the fractional clock
     * after finding the record, and preserve the loss epoch for a possible late ACK. */
    quicly_sent_t *sent = quicly_bbr_find_meta(loss->on_loss_iter);
    double now;
    if (sent == NULL || quicly_cc_for_sent_packet(&loss->sentmap, pn, &now) != cc)
        return;
    quicly_sentmap_iter_t iter = *loss->on_loss_iter;
    const quicly_sent_packet_t *packet = quicly_sentmap_get(&iter);
    quicly_bbr_packet_meta_t meta;
    memcpy(&meta, sent->data.cc_data, sizeof(meta));
    quicly_bbr_packet_lost(cc, &meta, pn, packet->sent_at, (uint32_t)loss->sentmap.bytes_in_flight, now);
    memcpy(sent->data.cc_data, &meta, sizeof(meta));
}

uint32_t quicly_bbr_pacing_rate(const quicly_cc_t *cc)
{
    return bbr_pacing_rate_from_interval(cc->state.bbr->pacing_interval_m);
}

uint32_t quicly_bbr_effective_pacing_rate(const quicly_cc_t *cc, uint64_t bytes_in_flight, double now)
{
    const quicly_cc_bbr_t *b = cc->state.bbr;
    uint64_t interval = b->pacing_interval_m;
    if (quicly_bbr_restarting_from_idle(cc, bytes_in_flight)) {
        if (bbr_is_in_probe_bw(b)) {
            interval = bbr_calc_pacing_interval(interval, b->bw, b->ecn_bw, 100, 1, BBR_PACING_MARGIN_PERCENT);
        } else if (b->state == QUICLY_BBR_STATE_PROBE_RTT && b->probe_rtt_done_stamp != UINT64_MAX &&
                   bbr_max(b->event_time, quicly_bbr_time(now)) > b->probe_rtt_done_stamp) {
            interval = bbr_calc_pacing_interval(interval, bbr_min(b->max_bw, b->ecn_bw), b->ecn_bw,
                                                b->full_bw_reached ? 100 : BBR_STARTUP_PACING_GAIN_H, b->full_bw_reached,
                                                BBR_PACING_MARGIN_PERCENT);
        }
    }
    return bbr_pacing_rate_from_interval(interval);
}

static quicly_cc_pacing_t get_pacing(const quicly_cc_t *cc, uint64_t inflight, double now)
{
    const quicly_cc_bbr_t *b = cc->state.bbr;
    quicly_cc_pacing_t policy = {
        .bytes_per_msec = quicly_bbr_effective_pacing_rate(cc, inflight, now),
        /* retain catch-up capacity when ACK batches exceed the rounded send quantum */
        .limit_burst = b->full_bw_reached && quicly_bbr_has_congestion_history(b) && b->extra_acked <= b->send_quantum + b->mtu,
        .next_change_at = INT64_MAX,
    };
    if (quicly_bbr_restarting_from_idle(cc, inflight) && b->state == QUICLY_BBR_STATE_PROBE_RTT &&
        b->probe_rtt_done_stamp != UINT64_MAX && bbr_max(b->event_time, quicly_bbr_time(now)) <= b->probe_rtt_done_stamp)
        policy.next_change_at = (int64_t)(b->probe_rtt_done_stamp / QUICLY_BBR_MILLISECONDS) + 1;
    return policy;
}

void quicly_bbr_sync_mtu(quicly_cc_t *cc, uint16_t mtu)
{
    quicly_cc_bbr_t *b = cc->state.bbr;
    if (b->mtu == mtu)
        return;
    b->mtu = mtu;
    bbr_update_pacing_with_gain(b, b->pacing_gain_h);
    sync_window(cc);
}

static void on_acked(quicly_cc_t *cc, const quicly_loss_t *loss, uint32_t bytes, uint64_t largest_acked, uint32_t inflight,
                     int cc_limited, uint64_t next_pn, int64_t now, uint32_t mtu, const quicly_cc_ecn_counts_t *l4s)
{
    quicly_cc_bbr_t *b = cc->state.bbr;
    (void)bytes;
    (void)largest_acked;
    (void)inflight;
    (void)next_pn;
    (void)l4s;
    sync_path(cc, loss, mtu, loss->sentmap.bytes_in_flight, now);
    if (cc_limited)
        b->rst.is_cwnd_limited = 1;
    if (b->ack_ce) {
        if (b->prev_probe_precautionary)
            b->prev_probe_too_high = 1;
    } else if (b->ack_max_pn != UINT64_MAX && b->ecn_ce_end_pn != UINT64_MAX && b->ack_max_pn >= b->ecn_ce_end_pn) {
        b->ecn_cwnd = b->ecn_bw = b->ecn_ce_end_pn = UINT64_MAX;
    }

    quicly_bbr_rs_t *rs = &b->rst.rs;
    b->delivery_rate_sec = 0;
    if (rs->prior_ts != UINT64_MAX) {
        rs->interval = bbr_max(rs->send_elapsed, rs->ack_elapsed);
        rs->delivered = b->rst.delivered - rs->prior_delivered;
        rs->lost = b->rst.lost - b->rst.selected_lost;
        if (rs->interval != 0 && rs->interval >= b->raw_min_rtt)
            b->delivery_rate_sec = quicly_bbr_muldiv(rs->delivered, QUICLY_BBR_SECONDS, rs->interval);
    }
    b->ack_cwnd_limited = b->rst.is_cwnd_limited != 0;
    b->ack_lost = b->pending_lost;
    /* a new CE cap is applied after this callback; prior floor evidence cannot accelerate this ACK's probe */
    if (b->ack_ce)
        b->rtt_floor_stamp = UINT64_MAX;
    bbr_on_ack_recv(b, b->ack_bytes, b->pending_lost, rs->prior_delivered, b->ack_largest_sent_at,
                    b->rtt_sample_valid ? b->latest_rtt : UINT64_MAX, b->event_time);
    b->in_ack = 0;
    b->pending_lost = b->undo.pending_lost = b->adjacent.pending_lost = 0;
    sync_window(cc);
}

/* CE independently sustains this episode; a late ACK can change its classification, but cannot undo the CE cap */
static void bbr_on_ecn_epoch(quicly_bbr_loss_epoch_t *epoch, const quicly_cc_t *cc, int new_episode)
{
    if (epoch->pending == 0)
        return;
    if (new_episode) {
        epoch->pending = 0;
    } else if (epoch->counted_episodes && epoch->num_loss_episodes + epoch->counted_episodes == cc->num_loss_episodes &&
               epoch->recovery_end != cc->recovery_end) {
        /* keep the most recent CE boundary even if other episodes in the same batch prove spurious */
        --epoch->counted_episodes;
        ++epoch->reclassified_episodes;
        ++epoch->num_loss_episodes;
        epoch->recovery_end = cc->recovery_end;
        epoch->previous_episode_by_ecn = 1;
    }
    epoch->ce = 1;
}

static void on_lost(quicly_cc_t *cc, const quicly_loss_t *loss, uint32_t bytes, uint64_t lost_pn, uint64_t next_pn, int64_t now,
                    uint32_t mtu)
{
    quicly_cc_bbr_t *b = cc->state.bbr;
    b->loss_notified = 0;
    if (bytes != 0 && loss->on_loss_iter != NULL)
        record_loss(cc, loss, lost_pn);
    if (bytes != 0 && !b->loss_event_valid)
        return; /* pre-switch packets have no snapshot for this model */
    uint64_t remaining = loss->sentmap.bytes_in_flight;
    if (bytes != 0)
        remaining = remaining >= bytes ? remaining - bytes : 0;
    sync_path(cc, loss, mtu, remaining, now);
    exit_recovery_if_acked(b);
    quicly_bbr_loss_epoch_t *epoch = b->last_loss_queued ? &b->adjacent : &b->undo;
    int new_episode = lost_pn >= cc->recovery_end;
    if (bytes != 0 && !new_episode && cc->episode_by_ecn)
        ++epoch->reclassified_episodes;
    quicly_cc__update_ecn_episodes(cc, bytes, lost_pn);
    if (new_episode) {
        cc->recovery_end = next_pn;
        cc->num_loss_episodes++;
        if (bytes != 0)
            ++epoch->counted_episodes;
    }
    if (bytes == 0) {
        b->ecn_ce_end_pn = next_pn;
        bbr_on_ecn_epoch(&b->undo, cc, new_episode);
        bbr_on_ecn_epoch(&b->adjacent, cc, new_episode);
        if (new_episode)
            b->undo_loss_in_round = 0;
        b->undo_state = QUICLY_BBR_STATE_NONE;
        if (b->prev_probe_precautionary)
            b->prev_probe_too_high = 1;
        if (lost_pn >= b->ecn_recovery_end) {
            b->ecn_recovery_end = next_pn;
            uint64_t cap = bbr_max(b->cwnd * 7 / 10, min_pipe_cwnd(mtu));
            b->ecn_cwnd = bbr_min(b->ecn_cwnd, cap);
            b->cwnd = bbr_min(b->cwnd, b->ecn_cwnd);
            b->undo_cwnd = bbr_min(b->undo_cwnd, b->ecn_cwnd);
            if (b->prior_cwnd == 0 || b->prior_cwnd > b->ecn_cwnd)
                b->prior_cwnd = b->ecn_cwnd;
            uint64_t bw = b->bw != 0 ? b->bw : (b->pacing_interval_m != 0 ? (QUICLY_BBR_SECONDS << 10) / b->pacing_interval_m : 0);
            uint64_t rate_cap = bw / 10 * 7 + bw % 10 * 7 / 10;
            if (rate_cap == 0 && bw != 0)
                rate_cap = 1;
            if (rate_cap != 0)
                b->ecn_bw = bbr_min(b->ecn_bw, rate_cap);
            else
                b->pacing_interval_m = b->pacing_interval_m > UINT64_MAX / 10 ? UINT64_MAX : b->pacing_interval_m * 10 / 7;
            if (b->ecn_bw != UINT64_MAX && (b->bw == 0 || b->bw > b->ecn_bw))
                b->bw = b->ecn_bw;
            if (b->state == QUICLY_BBR_STATE_STARTUP) {
                b->full_bw_reached = 1;
                bbr_enter_drain(b);
            } else if (b->state == QUICLY_BBR_STATE_PROBE_BW_UP || b->state == QUICLY_BBR_STATE_PROBE_BW_REFILL ||
                       b->state == QUICLY_BBR_STATE_PROBE_BW_CRUISE) {
                if (b->state != QUICLY_BBR_STATE_PROBE_BW_CRUISE)
                    b->prev_probe_too_high = 1;
                b->is_bw_probe_sample = 0;
                bbr_enter_probe_bw_down(b, b->event_time, 0);
            }
            bbr_update_pacing_with_gain(b, b->pacing_gain_h);
        }
    }
    uint64_t sent_ts = bytes != 0 ? b->last_lost_sent_at : b->ack_largest_sent_at;
    if (!b->in_loss_recovery && !in_congestion_recovery(b, sent_ts)) {
        b->in_loss_recovery = 1;
        b->loss_round_in_recovery = 1;
        b->congestion_recovery_start_ts = b->event_time;
        if (bytes != 0)
            epoch->recovery_start_ts = b->event_time;
    } else if (b->last_loss_queued && epoch->pending == 1 && !b->undo.ce && b->undo.pending != 0) {
        epoch->recovery_start_ts = b->undo.recovery_start_ts;
    }
    b->loss_event_valid = 0;
    b->last_loss_queued = 0;
    b->loss_notified = 1;
    sync_window(cc);
}

static void on_sent(quicly_cc_t *cc, const quicly_loss_t *loss, uint32_t bytes, int64_t now)
{
    quicly_cc_bbr_t *b = cc->state.bbr;
    sync_path(cc, loss, (uint32_t)b->mtu, loss->sentmap.bytes_in_flight, now);
    /* pass prior flight so restart_from_idle recognizes an application-limited idle send */
    uint64_t inflight = b->bytes_in_flight;
    b->bytes_in_flight = inflight >= bytes ? inflight - bytes : 0;
    if (quicly_bbr_restarting_from_idle(cc, b->bytes_in_flight)) {
        b->idle_restart = 1;
        b->extra_acked_interval_start = b->event_time;
        b->extra_acked_delivered = 0;
        if (bbr_is_in_probe_bw(b)) {
            bbr_update_pacing_with_gain(b, 100);
        } else if (b->state == QUICLY_BBR_STATE_PROBE_RTT && !bbr_arm_probe_rtt_timer(b, b->event_time)) {
            bbr_check_probe_rtt_done(b, b->event_time);
            if (b->state != QUICLY_BBR_STATE_PROBE_RTT) {
                bbr_update_pacing_with_gain(b, b->pacing_gain_h);
                bbr_bound_cwnd_for_model(b);
            }
        }
    }
    b->bytes_in_flight = inflight;
    sync_window(cc);
}

#if PTLS_HAVE_LOG
static const char *bbr_log_event_name(quicly_bbr_log_event_t event)
{
    static const char *const names[] = {"ack", "loss", "ecn_ce", "idle_restart"};
    return (size_t)event < PTLS_ELEMENTSOF(names) ? names[event] : "invalid";
}

void quicly_bbr_log_fields(const quicly_cc_t *cc, quicly_bbr_log_event_t event, uint64_t pn, uint64_t bytes_lost, double now,
                           double smoothed_rtt)
{
    const quicly_cc_bbr_t *b = cc->state.bbr;
    int is_ack = event == QUICLY_BBR_LOG_ACK;
    uint64_t bytes_acked = is_ack ? b->ack_bytes : 0;
    if (is_ack)
        bytes_lost = b->ack_lost;
    int is_loss = event == QUICLY_BBR_LOG_LOSS;
    int is_idle = event == QUICLY_BBR_LOG_IDLE_RESTART;
    int has_ack_sample = is_ack && b->rst.rs.prior_ts != UINT64_MAX;
    PTLS_LOG_ELEMENT_NUMBER(now_ns, quicly_bbr_time(now));
    PTLS_LOG_ELEMENT_SAFESTR(event, bbr_log_event_name(event));
    PTLS_LOG_ELEMENT_NUMBER(pn, pn);
    PTLS_LOG_ELEMENT_NUMBER(bytes_acked, bytes_acked);
    PTLS_LOG_ELEMENT_NUMBER(bytes_lost, bytes_lost);
    PTLS_LOG_ELEMENT_NUMBER(sample_bw, is_ack ? b->delivery_rate_sec : 0);
    PTLS_LOG_ELEMENT_NUMBER(bw, b->bw);
    PTLS_LOG_ELEMENT_NUMBER(max_bw, b->max_bw);
    PTLS_LOG_ELEMENT_NUMBER(rtt_ns, is_ack ? (b->rtt_sample_valid ? b->latest_rtt : 0) : b->latest_rtt);
    PTLS_LOG_ELEMENT_NUMBER(smoothed_rtt_ns, quicly_bbr_time(smoothed_rtt));
    PTLS_LOG_ELEMENT_NUMBER(min_rtt_ns, b->min_rtt != UINT64_MAX ? b->min_rtt : 0);
    PTLS_LOG_ELEMENT_NUMBER(delivered, b->rst.delivered);
    PTLS_LOG_ELEMENT_NUMBER(delivered_since_sent, has_ack_sample ? b->rst.rs.delivered : 0);
    PTLS_LOG_ELEMENT_NUMBER(lost_since_sent, has_ack_sample ? b->rst.rs.lost : (is_loss ? b->last_lost_since_sent : 0));
    PTLS_LOG_ELEMENT_NUMBER(inflight_prior, has_ack_sample ? b->rst.rs.tx_in_flight : (is_loss ? b->last_lost_tx_in_flight : 0));
    PTLS_LOG_ELEMENT_BOOL(is_app_limited, has_ack_sample ? b->rst.rs.is_app_limited
                                          : is_loss      ? b->last_lost_app_limited
                                          : is_idle      ? 1
                                                         : b->rst.app_limited != 0);
    PTLS_LOG_ELEMENT_BOOL(is_cwnd_limited, is_ack ? b->ack_cwnd_limited : 0);
    PTLS_LOG_ELEMENT_SAFESTR(state, quicly_bbr_state_name(b->state));
    PTLS_LOG_ELEMENT_SAFESTR(ack_phase, quicly_bbr_ack_phase_name(b->ack_phase));
    PTLS_LOG_ELEMENT_NUMBER(round_count, b->round_count);
    PTLS_LOG_ELEMENT_BOOL(round_start, is_ack && bytes_acked != 0 ? b->round_start : 0);
    PTLS_LOG_ELEMENT_BOOL(full_bw_reached, b->full_bw_reached);
    PTLS_LOG_ELEMENT_BOOL(in_recovery, b->in_loss_recovery);
    PTLS_LOG_ELEMENT_BOOL(idle_restart, b->idle_restart);
    PTLS_LOG_ELEMENT_BOOL(loss_undone, is_ack ? b->ack_undone : 0);
    PTLS_LOG_ELEMENT_NUMBER(bdp, b->bdp);
    PTLS_LOG_ELEMENT_NUMBER(extra_acked, b->extra_acked);
    PTLS_LOG_ELEMENT_NUMBER(cwnd, cc->cwnd);
    PTLS_LOG_ELEMENT_NUMBER(inflight, b->bytes_in_flight);
    PTLS_LOG_ELEMENT_NUMBER(pacing_rate, quicly_bbr_pacing_rate(cc));
    /* nominal phase gain; pacing rate includes the RTT guard and any ECN cap */
    PTLS_LOG_ELEMENT_NUMBER(pacing_gain_h, b->pacing_gain_h);
    PTLS_LOG_ELEMENT_NUMBER(cwnd_gain_h, b->cwnd_gain_h);
    PTLS_LOG_ELEMENT_NUMBER(send_quantum, b->send_quantum);
    PTLS_LOG_ELEMENT_NUMBER(loss_events_in_round, b->loss_events_in_round);
    if (b->inflight_longterm != UINT64_MAX)
        PTLS_LOG_ELEMENT_NUMBER(inflight_hi, b->inflight_longterm);
    if (b->inflight_shortterm != UINT64_MAX)
        PTLS_LOG_ELEMENT_NUMBER(inflight_lo, b->inflight_shortterm);
    if (b->bw_shortterm != UINT64_MAX)
        PTLS_LOG_ELEMENT_NUMBER(bw_lo, b->bw_shortterm);
    if (b->ecn_bw != UINT64_MAX)
        PTLS_LOG_ELEMENT_NUMBER(ecn_bw, b->ecn_bw);
    if (b->ecn_cwnd != UINT64_MAX)
        PTLS_LOG_ELEMENT_NUMBER(ecn_cwnd, b->ecn_cwnd);
}

#endif

static void reset(quicly_cc_t *cc, const quicly_cc_conf_t *conf, uint32_t cwnd, uint16_t mtu, int64_t now)
{
    if (cwnd > INT32_MAX)
        cwnd = INT32_MAX;
    quicly_cc_bbr_t *state = cc->state.bbr;
    *cc = (quicly_cc_t){
        .type = &quicly_cc_type_bbr,
        .state.bbr = state,
        .conf = conf,
        .cwnd = cwnd,
        .cwnd_initial = cwnd,
        .cwnd_minimum = cwnd,
        .cwnd_maximum = cwnd,
        .ssthresh = UINT32_MAX,
        .exit_slow_start_at = INT64_MAX,
    };
    quicly_bbr_configure(cc, mtu, QUICLY_DEFAULT_INITIAL_RTT, 0, (double)now, NULL);
}

static void init(quicly_init_cc_t *self, quicly_cc_t *cc, const quicly_cc_conf_t *conf, uint16_t mtu, int64_t now)
{
    (void)self;
    cc->state.bbr = malloc(sizeof(*cc->state.bbr));
    if (cc->state.bbr == NULL) {
        cc->type = NULL;
        return;
    }
    reset(cc, conf, quicly_cc_calc_initial_cwnd(conf->initcwnd_packets, mtu), mtu, now);
}

static int on_switch(quicly_cc_t *cc)
{
    if (cc->type == &quicly_cc_type_bbr)
        return 1;
    if (cc->type != &quicly_cc_type_reno && cc->type != &quicly_cc_type_cubic && cc->type != &quicly_cc_type_cubic_legacy &&
        cc->type != &quicly_cc_type_pico && cc->type != &quicly_cc_type_cuback)
        return 0;
    quicly_cc_bbr_t *state = malloc(sizeof(*state));
    if (state == NULL)
        return 0;
    cc->state.bbr = state;
    reset(cc, cc->conf, cc->cwnd_initial, QUICLY_CC_REFERENCE_MTU, 0);
    return 1;
}

void quicly_bbr_reset_path(quicly_cc_t *cc, const quicly_cc_conf_t *conf, uint16_t mtu, int64_t now)
{
    reset(cc, conf, quicly_cc_calc_initial_cwnd(conf->initcwnd_packets, mtu), mtu, now);
}

static void dispose(quicly_cc_t *cc)
{
    free(cc->state.bbr);
    cc->state.bbr = NULL;
}

quicly_cc_type_t quicly_cc_type_bbr = {
    .name = "bbr",
    .cc_init = &quicly_cc_bbr_init,
    .cc_on_acked = on_acked,
    .cc_on_lost = on_lost,
    .cc_on_sent = on_sent,
    .cc_switch = on_switch,
    .cc_dispose = dispose,
    .cc_get_pacing = get_pacing,
};
quicly_init_cc_t quicly_cc_bbr_init = {init};
