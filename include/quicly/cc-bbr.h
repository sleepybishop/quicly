/* internal state and packet hooks for the BBRv3 congestion controller */
#ifndef quicly_cc_bbr_h
#define quicly_cc_bbr_h

#include <stddef.h>
#include <stdint.h>

#define QUICLY_BBR_SECONDS UINT64_C(1000000000)
#define QUICLY_BBR_MILLISECONDS UINT64_C(1000000)
#define QUICLY_BBR_PACKET_ACKED 1U
#define QUICLY_BBR_PACKET_LOST 2U

struct st_quicly_cc_t;
struct quicly_loss_t;

/* return min(floor(a * b / divisor), UINT64_MAX); divisor must be nonzero */
static inline uint64_t quicly_bbr_muldiv(uint64_t a, uint64_t b, uint64_t divisor)
{
#if defined(__SIZEOF_INT128__) && !defined(QUICLY_BBR_FORCE_PORTABLE_MATH)
    __uint128_t q = (__uint128_t)a * b / divisor;
    return q > UINT64_MAX ? UINT64_MAX : (uint64_t)q;
#else
    uint64_t low = (uint64_t)(uint32_t)a * (uint32_t)b;
    uint64_t cross1 = (a >> 32) * (uint32_t)b, cross2 = (uint32_t)a * (b >> 32);
    uint64_t high = (a >> 32) * (b >> 32) + (cross1 >> 32) + (cross2 >> 32);
    uint64_t prev = low;
    low += cross1 << 32;
    high += low < prev;
    prev = low;
    low += cross2 << 32;
    high += low < prev;
    if (high >= divisor)
        return UINT64_MAX;
    if (high == 0)
        return low / divisor;
    uint64_t q = 0, rem = high;
    for (unsigned bit = 64; bit-- != 0;) {
        int carry = (rem >> 63) != 0;
        rem = (rem << 1) | ((low >> bit) & 1);
        if (carry || rem >= divisor) {
            rem -= divisor;
            q |= UINT64_C(1) << bit;
        }
    }
    return q;
#endif
}

/* each half fits one 24-byte sentmap payload */
typedef struct st_quicly_bbr_packet_times_t {
    uint64_t delivered, delivered_at, first_sent_at;
} quicly_bbr_packet_times_t;

typedef struct st_quicly_bbr_packet_meta_t {
    uint64_t lost;
    uint32_t inflight, loss_epoch;
    uint16_t bytes;
    uint8_t app_limited, flags;
} quicly_bbr_packet_meta_t;

typedef struct st_quicly_bbr_packet_t {
    quicly_bbr_packet_times_t times;
    quicly_bbr_packet_meta_t meta;
} quicly_bbr_packet_t;

typedef struct st_quicly_bbr_wf_t {
    uint64_t win;
    struct {
        uint64_t value, ts;
    } samples[3];
} quicly_bbr_wf_t;

typedef struct st_quicly_bbr_rs_t {
    uint64_t interval, delivered, prior_delivered, prior_ts, tx_in_flight, lost;
    uint64_t send_elapsed, ack_elapsed;
    int64_t last_acked_pkt_id;
    int is_app_limited;
} quicly_bbr_rs_t;

typedef struct st_quicly_bbr_rst_t {
    quicly_bbr_rs_t rs;
    uint64_t delivered, delivered_ts, first_sent_ts, app_limited, lost, selected_lost;
    int64_t pkt_id;
    int is_cwnd_limited;
} quicly_bbr_rst_t;

typedef enum en_quicly_bbr_state_t {
    QUICLY_BBR_STATE_NONE,
    QUICLY_BBR_STATE_STARTUP,
    QUICLY_BBR_STATE_DRAIN,
    QUICLY_BBR_STATE_PROBE_BW_DOWN,
    QUICLY_BBR_STATE_PROBE_BW_CRUISE,
    QUICLY_BBR_STATE_PROBE_BW_REFILL,
    QUICLY_BBR_STATE_PROBE_BW_UP,
    QUICLY_BBR_STATE_PROBE_RTT
} quicly_bbr_state_t;

typedef enum en_quicly_bbr_ack_phase_t {
    QUICLY_BBR_ACK_PHASE_INIT,
    QUICLY_BBR_ACK_PHASE_PROBE_STARTING,
    QUICLY_BBR_ACK_PHASE_PROBE_STOPPING,
    QUICLY_BBR_ACK_PHASE_PROBE_FEEDBACK,
    QUICLY_BBR_ACK_PHASE_REFILLING
} quicly_bbr_ack_phase_t;

typedef struct st_quicly_bbr_loss_batch_t {
    int64_t first_pn, last_pn;
    uint64_t bytes, max_inflight;
    size_t events;
} quicly_bbr_loss_batch_t;

typedef struct st_quicly_cc_bbr_t {
    quicly_bbr_rst_t rst;
    quicly_bbr_wf_t max_bw_filter, extra_acked_filter;
    quicly_bbr_packet_times_t ack_times;
    quicly_bbr_loss_batch_t pending_losses, next_round_losses, next_undo_losses;
    uint64_t rng, start_pn, initial_cwnd, cwnd, bytes_in_flight, delivery_rate_sec, pacing_interval_m;
    size_t mtu, send_quantum;
    uint64_t latest_rtt, raw_min_rtt, smoothed_rtt, initial_rtt, first_rtt_sample_ts, congestion_recovery_start_ts;
    uint64_t min_rtt, min_rtt_stamp, probe_rtt_done_stamp, probe_rtt_min_delay, probe_rtt_min_stamp;
    uint64_t probe_rtt_interval, min_rtt_filterlen;
    uint64_t prior_cwnd, extra_acked_interval_start, extra_acked_delivered, extra_acked;
    uint64_t bw_latest, inflight_latest, bw_shortterm, inflight_shortterm, inflight_longterm, ecn_bw, ecn_cwnd;
    uint64_t next_round_delivered, round_count, round_count_at_recovery, drain_start_round, rounds_since_probe_up;
    uint64_t full_bw, max_bw, bw, cycle_count, cycle_stamp, bw_probe_wait, bw_probe_up_acked;
    uint64_t offload_budget, probe_up_acked_per_inc, max_inflight, bdp, pacing_gain_h, cwnd_gain_h;
    size_t full_bw_count, bw_probe_up_rounds, loss_events_in_round, undo_loss_events_in_round;
    quicly_bbr_state_t state, undo_state, next_undo_state;
    quicly_bbr_ack_phase_t ack_phase;
    uint64_t undo_bw_shortterm, undo_inflight_shortterm, undo_inflight_longterm, undo_round_count;
    uint64_t undo_bytes_lost_in_round, undo_loss_round_max_inflight;
    int64_t undo_last_lost_pkt_num, loss_round_max_pkt_id, last_lost_pkt_num;
    uint64_t next_undo_prior_cwnd, next_undo_bw_shortterm, next_undo_inflight_shortterm, next_undo_inflight_longterm;
    uint64_t loss_round_delivered, loss_round_count, loss_round_start_ts, loss_round_start_lost, loss_round_max_inflight;
    uint64_t bytes_lost_in_round;
    uint64_t event_time, ack_packet_id, ack_bytes, ack_largest_sent_at, ack_rtt, pending_lost, last_lost_sent_at;
    uint64_t ack_max_pn, ecn_ce_end_pn, ecn_recovery_end;
    uint64_t undo_pending, next_undo_pending, undo_pending_lost, next_undo_pending_lost;
    uint64_t loss_first_pn, loss_last_pn, loss_first_sent_at, persistent_events;
    uint64_t loss_scan_first_pn, loss_scan_last_pn, persistent_notified_pn;
    uint64_t ack_lost, last_lost_since_sent, last_lost_tx_in_flight;
    uint32_t undo_epoch, next_undo_epoch, undo_epoch_seq;
    unsigned probe_rtt_round_done : 1;
    unsigned idle_restart : 1;
    unsigned is_loss_in_round : 1;
    unsigned round_start : 1;
    unsigned full_bw_reached : 1;
    unsigned full_bw_now : 1;
    unsigned undo_loss_in_round : 1;
    unsigned undo_loss_round_in_recovery : 1;
    unsigned loss_round_start : 1;
    unsigned loss_round_in_recovery : 1;
    unsigned saw_pkt_loss : 1;
    unsigned next_undo_valid : 1;
    unsigned next_undo_probing_bw : 1;
    unsigned next_undo_adapted_longterm : 1;
    unsigned is_bw_probe_sample : 1;
    unsigned probe_rtt_expired : 1;
    unsigned in_loss_recovery : 1;
    unsigned prev_probe_too_high : 1;
    unsigned prev_probe_precautionary : 1;
    unsigned persistent_pending : 1;
    unsigned persistent_notified : 1;
    unsigned loss_run_valid : 1;
    unsigned rtt_sample_valid : 1;
    unsigned ack_times_valid : 1;
    unsigned loss_event_valid : 1;
    unsigned loss_notified : 1;
    unsigned last_lost_app_limited : 1;
    unsigned in_ack : 1;
    unsigned ack_congestion_event : 1;
    unsigned ack_cwnd_limited : 1;
    unsigned ack_undone : 1;
    unsigned undo_was_in_startup : 1;
    unsigned next_undo_was_in_startup : 1;
} quicly_cc_bbr_t;

const char *quicly_bbr_state_name(quicly_bbr_state_t state);
const char *quicly_bbr_ack_phase_name(quicly_bbr_ack_phase_t phase);

uint64_t quicly_bbr_time(double ms);
void quicly_bbr_wf_update(quicly_bbr_wf_t *wf, uint64_t value, uint64_t ts);
void quicly_bbr_configure(struct st_quicly_cc_t *cc, uint16_t mtu, double initial_rtt, uint64_t start_pn, double now);
void quicly_bbr_begin_ack(struct st_quicly_cc_t *cc, double now);
void quicly_bbr_update_rtt(struct st_quicly_cc_t *cc, float latest_rtt, double sent_at, double now);
int quicly_bbr_packet_sent(struct st_quicly_cc_t *cc, quicly_bbr_packet_t *packet, uint16_t bytes, uint32_t inflight, uint64_t pn,
                           double now);
void quicly_bbr_packet_acked(struct st_quicly_cc_t *cc, quicly_bbr_packet_t *packet, uint64_t pn, double sent_at, double now);
void quicly_bbr_packet_lost(struct st_quicly_cc_t *cc, quicly_bbr_packet_meta_t *packet, uint64_t pn, double sent_at,
                            uint32_t inflight, double now);
void quicly_bbr_acknowledge_packet(struct st_quicly_cc_t *cc, uint64_t pn);
void quicly_bbr_track_persistent_loss(struct st_quicly_cc_t *cc, const struct quicly_loss_t *loss, uint64_t pn, double sent_at);
uint32_t quicly_bbr_pacing_rate(const struct st_quicly_cc_t *cc);
uint32_t quicly_bbr_effective_pacing_rate(const struct st_quicly_cc_t *cc, uint64_t bytes_in_flight, double now);
void quicly_bbr_set_app_limited(struct st_quicly_cc_t *cc, uint64_t inflight);
void quicly_bbr_apply_persistent_congestion(struct st_quicly_cc_t *cc);
void quicly_bbr_sync_mtu(struct st_quicly_cc_t *cc, uint16_t mtu);

#endif
