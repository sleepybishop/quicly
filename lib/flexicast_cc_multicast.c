/* built-in multicast congestion controller for flexicast */
#include "quicly/flexicast.h"
#include "flexicast_member_map.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

#define MULTICAST_SENT_RING_SIZE QUICLY_FLEXICAST_SENT_WINDOW
#define MULTICAST_NO_SLOT UINT32_MAX

enum { HEAP_RATE = 0, HEAP_TIMEOUT = 1, HEAP_PENDING = 2, HEAP_COUNT };
enum { GROUP_CLOCK_RING, GROUP_CLOCK_CACHED };

typedef struct st_multicast_member_t {
    uint64_t id, rate, growth_remainder, next_unacked_pn, last_feedback_epoch;
    /* A positive explicit time overrides the group time, even after the latter leaves the ring. */
    int64_t explicit_sent_at, cached_group_sent_at, last_feedback, last_timeout_probe, last_loss_reduction, last_ecn_reduction,
        last_rtt_reduction;
    int64_t first_probe_cutoff; /* send cutoff for the older of two pending probes */
    uint32_t minimum_rtt, smoothed_rtt, unanswered_feedback_probes, inactive_prev, inactive_next;
    uint8_t has_minimum_rtt, has_smoothed_rtt, rtt_congested;
    int active, group_clock;
    size_t heap_pos[HEAP_COUNT];
} multicast_member_t;

typedef struct st_multicast_clock_t {
    uint64_t pn;
    int64_t at;
} multicast_clock_t;

typedef struct st_multicast_state_t {
    quicly_flexicast_cc_t super;
    multicast_member_t *members;
    size_t *heaps[HEAP_COUNT];
    size_t num_members, member_capacity;
    uint64_t first_sent_pn, next_expected_pn;
    uint64_t max_member_pending_pn; /* conservative upper bound, including caught-up cursors */
    uint32_t inactive_head, inactive_tail;
    int64_t first_send_at, fallback_send_at, max_event_at;
    multicast_clock_t *evicted;
    int64_t *sent_at;
    size_t sent_capacity;
    int has_sent_packets;
    int has_evicted_group_clocks;
    int latest_has_explicit_submission; /* reset with each newly queued packet */
    flexicast_member_map_t member_map;
} multicast_state_t;

static inline uint64_t scale_rate(uint64_t rate, uint32_t num, uint32_t den)
{
    return rate / den * num + rate % den * num / den;
}

static inline uint64_t increase_rate(uint64_t rate, uint64_t inc)
{
    return UINT64_MAX - rate < inc ? UINT64_MAX : rate + inc;
}

/* compute floor((delivered * gain + *remainder) / window) without 64-bit overflow */
static uint64_t proportional_rate_increase(uint64_t delivered, uint64_t gain, uint64_t window, uint64_t *remainder)
{
    uint64_t whole = delivered / window, rem_d = delivered % window;
    if (whole != 0 && gain > UINT64_MAX / whole) {
        *remainder = 0;
        return UINT64_MAX;
    }
    uint64_t base_inc = whole * gain;
#ifdef __SIZEOF_INT128__
    __uint128_t numer = (__uint128_t)rem_d * gain + *remainder;
    uint64_t sub_inc = (uint64_t)(numer / window);
    *remainder = (uint64_t)(numer % window);
#else
    uint64_t q = gain / window, r = gain % window;
    uint64_t sub_inc = increase_rate(rem_d * q, *remainder / window);
    uint64_t prod_q = 0, prod_r = *remainder % window, a = rem_d, b = r;
    while (a != 0 && b != 0) {
        if (b & 1) {
            if (window - prod_r <= a) {
                ++prod_q;
                prod_r = a - (window - prod_r);
            } else {
                prod_r += a;
            }
        }
        if ((b >>= 1) != 0) {
            if (window - a <= a) {
                prod_q += b;
                a -= window - a;
            } else {
                a += a;
            }
        }
    }
    sub_inc = increase_rate(sub_inc, prod_q);
    *remainder = prod_r;
#endif
    return increase_rate(base_inc, sub_inc);
}

static inline void note_event_time(multicast_state_t *state, int64_t now)
{
    if (now > state->max_event_at)
        state->max_event_at = now;
}

static inline int64_t get_sent_at(const multicast_state_t *state, uint64_t pn)
{
    size_t index = (pn - state->first_sent_pn) % MULTICAST_SENT_RING_SIZE;
    return index < state->sent_capacity ? state->sent_at[index] : state->fallback_send_at;
}

static void set_sent_at(multicast_state_t *state, uint64_t pn, int64_t now)
{
    size_t index = (pn - state->first_sent_pn) % MULTICAST_SENT_RING_SIZE;
    if (index >= state->sent_capacity) {
        size_t capacity = state->sent_capacity != 0 ? state->sent_capacity : 64;
        while (capacity <= index)
            capacity *= 2;
        int64_t *times = realloc(state->sent_at, capacity * sizeof(*times));
        if (times == NULL)
            return;
        state->sent_at = times;
        for (size_t i = state->sent_capacity; i != capacity; ++i)
            times[i] = state->fallback_send_at;
        state->sent_capacity = capacity;
    }
    state->sent_at[index] = now;
}

/* A standalone controller may advance to an already evicted packet. Keep a
 * bounded second window for these late lookups. A flow's own send window
 * prevents this lag, so normal bound controllers need no additional storage. */
static void remember_evicted_clock(multicast_state_t *state, uint64_t pn, int64_t at)
{
    if (state->super.bound_flow != NULL || pn <= state->first_sent_pn)
        return;
    if (state->evicted == NULL && (state->evicted = calloc(MULTICAST_SENT_RING_SIZE, sizeof(*state->evicted))) == NULL)
        return;
    if (state->evicted[pn % MULTICAST_SENT_RING_SIZE].pn <= pn)
        state->evicted[pn % MULTICAST_SENT_RING_SIZE] = (multicast_clock_t){pn, at};
}

static void inactive_list_push(multicast_state_t *state, size_t slot)
{
    multicast_member_t *m = state->members + slot;
    m->inactive_prev = state->inactive_tail;
    m->inactive_next = MULTICAST_NO_SLOT;
    if (state->inactive_tail != MULTICAST_NO_SLOT)
        state->members[state->inactive_tail].inactive_next = (uint32_t)slot;
    else
        state->inactive_head = (uint32_t)slot;
    state->inactive_tail = (uint32_t)slot;
}

static void inactive_list_unlink(multicast_state_t *state, size_t slot)
{
    multicast_member_t *m = state->members + slot;
    if (m->inactive_prev != MULTICAST_NO_SLOT)
        state->members[m->inactive_prev].inactive_next = m->inactive_next;
    else if (state->inactive_head == (uint32_t)slot)
        state->inactive_head = m->inactive_next;
    if (m->inactive_next != MULTICAST_NO_SLOT)
        state->members[m->inactive_next].inactive_prev = m->inactive_prev;
    else if (state->inactive_tail == (uint32_t)slot)
        state->inactive_tail = m->inactive_prev;
    m->inactive_prev = m->inactive_next = MULTICAST_NO_SLOT;
}

static void clear_member_clocks(multicast_member_t *m)
{
    m->explicit_sent_at = 0;
    m->group_clock = GROUP_CLOCK_RING;
}

/* Members attached before the first send start with a zero cursor, even in an epoch with nonzero packet numbers. */
static uint64_t member_pending_pn(const multicast_state_t *state, const multicast_member_t *m)
{
    return m->next_unacked_pn < state->first_sent_pn ? state->first_sent_pn : m->next_unacked_pn;
}

static int64_t member_group_sent_at(const multicast_state_t *state, const multicast_member_t *m)
{
    if (m->group_clock != GROUP_CLOCK_RING)
        return m->cached_group_sent_at;
    if (m->next_unacked_pn <= state->first_sent_pn)
        return state->first_send_at;
    if (m->next_unacked_pn >= state->next_expected_pn)
        return state->fallback_send_at;
    if (state->next_expected_pn - m->next_unacked_pn > MULTICAST_SENT_RING_SIZE) {
        if (state->evicted != NULL) {
            const multicast_clock_t *clock = state->evicted + m->next_unacked_pn % MULTICAST_SENT_RING_SIZE;
            if (clock->pn == m->next_unacked_pn)
                return clock->at;
        }
        return state->fallback_send_at;
    }
    return get_sent_at(state, m->next_unacked_pn);
}

static int64_t member_pkt_sent_at(const multicast_state_t *state, const multicast_member_t *m)
{
    return m->explicit_sent_at > 0 ? m->explicit_sent_at : member_group_sent_at(state, m);
}

static inline int64_t member_timeout_base(const multicast_member_t *m)
{
    return m->last_feedback > m->last_timeout_probe ? m->last_feedback : m->last_timeout_probe;
}

static inline int member_awaiting_feedback(const multicast_state_t *state, const multicast_member_t *m)
{
    return m->active && state->has_sent_packets && m->next_unacked_pn < state->next_expected_pn;
}

static inline int64_t member_effective_base(const multicast_state_t *state, const multicast_member_t *m)
{
    int64_t base = member_timeout_base(m), sent_at = member_pkt_sent_at(state, m);
    return sent_at > base ? sent_at : base;
}

/* caught-up members return INT64_MAX so idle groups schedule zero timer wakeups */
static int64_t member_deadline(const multicast_state_t *state, const multicast_member_t *m)
{
    if (!member_awaiting_feedback(state, m))
        return INT64_MAX;
    int64_t base = member_effective_base(state, m);
    return base > INT64_MAX - state->super.config.feedback_timeout_msec ? INT64_MAX
                                                                        : base + state->super.config.feedback_timeout_msec;
}

static int heap_less(const multicast_state_t *state, int h, size_t a_slot, size_t b_slot)
{
    const multicast_member_t *a = state->members + a_slot, *b = state->members + b_slot;
    if (a->active != b->active)
        return a->active;
    if (h == HEAP_PENDING) {
        int a_pending = a->group_clock == GROUP_CLOCK_RING, b_pending = b->group_clock == GROUP_CLOCK_RING;
        if (a_pending != b_pending)
            return a_pending;
        if (a->next_unacked_pn != b->next_unacked_pn)
            return a->next_unacked_pn < b->next_unacked_pn;
    } else if (h == HEAP_RATE) {
        if (a->rate != b->rate)
            return a->rate < b->rate;
    } else if (a->active) {
        int a_wait = member_awaiting_feedback(state, a), b_wait = member_awaiting_feedback(state, b);
        if (a_wait != b_wait)
            return a_wait;
        if (a_wait) {
            int64_t a_eff = member_effective_base(state, a), b_eff = member_effective_base(state, b);
            if (a_eff != b_eff)
                return a_eff < b_eff;
        }
        if (a->next_unacked_pn != b->next_unacked_pn)
            return a->next_unacked_pn < b->next_unacked_pn;
        int64_t a_base = member_timeout_base(a), b_base = member_timeout_base(b);
        if (a_base != b_base)
            return a_base < b_base;
    }
    return a->id < b->id;
}

static inline void heap_swap(multicast_state_t *state, int h, size_t i, size_t j)
{
    size_t *heap = state->heaps[h], tmp = heap[i];
    heap[i] = heap[j];
    heap[j] = tmp;
    state->members[heap[i]].heap_pos[h] = i;
    state->members[heap[j]].heap_pos[h] = j;
}

static void heap_sift_up(multicast_state_t *state, int h, size_t i)
{
    while (i != 0) {
        size_t p = (i - 1) / 2;
        if (!heap_less(state, h, state->heaps[h][i], state->heaps[h][p]))
            break;
        heap_swap(state, h, i, p);
        i = p;
    }
}

static void heap_sift_down(multicast_state_t *state, int h, size_t i, size_t len)
{
    while (1) {
        size_t l = i * 2 + 1, r = l + 1, best = i;
        if (l < len && heap_less(state, h, state->heaps[h][l], state->heaps[h][best]))
            best = l;
        if (r < len && heap_less(state, h, state->heaps[h][r], state->heaps[h][best]))
            best = r;
        if (best == i)
            break;
        heap_swap(state, h, i, best);
        i = best;
    }
}

static void heap_fix(multicast_state_t *state, int h, size_t slot)
{
    size_t i = state->members[slot].heap_pos[h];
    heap_sift_up(state, h, i);
    heap_sift_down(state, h, state->members[slot].heap_pos[h], state->num_members);
}

static void heap_rebuild(multicast_state_t *state, int h)
{
    for (size_t i = state->num_members / 2; i != 0; --i)
        heap_sift_down(state, h, i - 1, state->num_members);
}

static multicast_member_t *find_member(multicast_state_t *state, uint64_t id)
{
    int slot = flexicast_member_map_find(&state->member_map, id);
    return slot >= 0 ? state->members + slot : NULL;
}

static void remove_member_slot(multicast_state_t *state, multicast_member_t *m)
{
    clear_member_clocks(m);
    size_t slot = (size_t)(m - state->members), last = state->num_members - 1;
    size_t removed_pos[HEAP_COUNT] = {m->heap_pos[0], m->heap_pos[1], m->heap_pos[2]};
    if (!m->active)
        inactive_list_unlink(state, slot);
    for (int h = 0; h != HEAP_COUNT; ++h) {
        if (removed_pos[h] != last) {
            state->heaps[h][removed_pos[h]] = state->heaps[h][last];
            state->members[state->heaps[h][removed_pos[h]]].heap_pos[h] = removed_pos[h];
        }
    }
    flexicast_member_map_remove(&state->member_map, m->id);
    if (slot != last) {
        state->members[slot] = state->members[last];
        flexicast_member_map_set(&state->member_map, state->members[slot].id, slot);
        for (int h = 0; h != HEAP_COUNT; ++h)
            state->heaps[h][state->members[slot].heap_pos[h]] = slot;
        if (!state->members[slot].active) {
            multicast_member_t *moved = state->members + slot;
            if (moved->inactive_prev != MULTICAST_NO_SLOT)
                state->members[moved->inactive_prev].inactive_next = (uint32_t)slot;
            else if (state->inactive_head == (uint32_t)last)
                state->inactive_head = (uint32_t)slot;
            if (moved->inactive_next != MULTICAST_NO_SLOT)
                state->members[moved->inactive_next].inactive_prev = (uint32_t)slot;
            else if (state->inactive_tail == (uint32_t)last)
                state->inactive_tail = (uint32_t)slot;
        }
    }
    memset(state->members + last, 0, sizeof(state->members[last]));
    --state->num_members;
    for (int h = 0; h != HEAP_COUNT; ++h) {
        if (removed_pos[h] < state->num_members)
            heap_fix(state, h, state->heaps[h][removed_pos[h]]);
    }
}

static multicast_member_t *add_member(multicast_state_t *state, uint64_t id, int64_t now)
{
    multicast_member_t *m = find_member(state, id);
    note_event_time(state, now);
    if (m != NULL) {
        if (!m->active) {
            size_t slot = (size_t)(m - state->members);
            inactive_list_unlink(state, slot);
            m->active = 1;
            m->next_unacked_pn = state->next_expected_pn;
            if (m->next_unacked_pn > state->max_member_pending_pn)
                state->max_member_pending_pn = m->next_unacked_pn;
            clear_member_clocks(m);
            m->last_feedback = m->last_timeout_probe = now;
            m->unanswered_feedback_probes = 0;
            heap_fix(state, HEAP_RATE, slot);
            heap_fix(state, HEAP_TIMEOUT, slot);
            heap_fix(state, HEAP_PENDING, slot);
        }
        return m;
    }
    if (state->num_members == state->super.config.maximum_members) {
        /* evict oldest inactive member (FIFO) */
        if (state->inactive_head == MULTICAST_NO_SLOT)
            return NULL;
        remove_member_slot(state, state->members + state->inactive_head);
    } else if (state->num_members == state->member_capacity) {
        size_t cap = state->member_capacity != 0 ? state->member_capacity * 2 : 8;
        if (cap > state->super.config.maximum_members)
            cap = state->super.config.maximum_members;
        if (flexicast_member_map_reserve(&state->member_map, cap) != 0)
            return NULL;
        multicast_member_t *members = realloc(state->members, cap * sizeof(*members));
        if (members == NULL)
            return NULL;
        state->members = members;
        for (int h = 0; h != HEAP_COUNT; ++h) {
            size_t *heap = realloc(state->heaps[h], cap * sizeof(*heap));
            if (heap == NULL)
                return NULL;
            state->heaps[h] = heap;
        }
        state->member_capacity = cap;
    }
    if (state->next_expected_pn > state->max_member_pending_pn)
        state->max_member_pending_pn = state->next_expected_pn;
    size_t slot = state->num_members++;
    flexicast_member_map_set(&state->member_map, id, slot);
    m = state->members + slot;
    *m = (multicast_member_t){
        .id = id,
        .active = 1,
        .next_unacked_pn = state->next_expected_pn,
        .rate = quicly_flexicast_cc_clamp_rate(&state->super.config, state->super.config.startup_rate_bytes_per_second),
        .last_feedback = now,
        .last_timeout_probe = now,
        .last_loss_reduction = INT64_MIN,
        .last_ecn_reduction = INT64_MIN,
        .last_rtt_reduction = INT64_MIN,
        .inactive_prev = MULTICAST_NO_SLOT,
        .inactive_next = MULTICAST_NO_SLOT,
        .heap_pos = {slot, slot, slot},
    };
    for (int h = 0; h != HEAP_COUNT; ++h) {
        state->heaps[h][slot] = slot;
        heap_sift_up(state, h, slot);
    }
    return m;
}

static uint32_t member_rtt(const multicast_member_t *m)
{
    /* Fresh zero / sub-millisecond estimates use the same positive floor for
     * growth and inflight. Only absent estimates use the startup default. */
    return m == NULL || !m->has_smoothed_rtt ? 100 : m->smoothed_rtt != 0 ? m->smoothed_rtt : 1;
}

static void update_output(multicast_state_t *state, int64_t now, uint32_t reason)
{
    quicly_flexicast_cc_output_t *output = &state->super.output;
    const quicly_flexicast_cc_config_t *cfg = &state->super.config;
    multicast_member_t *limiting = state->num_members != 0 ? state->members + state->heaps[HEAP_RATE][0] : NULL;
    if (limiting != NULL && !limiting->active)
        limiting = NULL;
    int64_t next_timeout =
        state->num_members != 0 ? member_deadline(state, state->members + state->heaps[HEAP_TIMEOUT][0]) : INT64_MAX;

    uint64_t rate = limiting != NULL          ? limiting->rate
                    : state->num_members != 0 ? output->rate_bytes_per_second
                                              : cfg->startup_rate_bytes_per_second;
    rate = quicly_flexicast_cc_clamp_rate(cfg, rate);
    uint64_t min_burst = (uint64_t)cfg->maximum_datagram_size * 4;
    uint64_t max_burst = (uint64_t)cfg->maximum_datagram_size * 10;
    uint64_t burst = rate / 20;
    burst = burst < min_burst ? min_burst : burst > max_burst ? max_burst : burst;
    uint32_t rtt = member_rtt(limiting);
    uint64_t inflight = rate > UINT64_MAX / rtt ? UINT64_MAX : rate * rtt / 1000;
    if (inflight < min_burst)
        inflight = min_burst;
    output->rate_bytes_per_second = rate;
    output->burst_bytes = burst;
    output->inflight_bytes = inflight;
    output->limiting_member_id = limiting != NULL ? limiting->id : 0;
    output->next_timeout = next_timeout == INT64_MAX ? INT64_MAX : (next_timeout > now ? next_timeout : now);
    output->reason = reason;
}

static int multicast_on_member_added(quicly_flexicast_cc_t *cc, uint64_t member_id, int64_t now)
{
    multicast_state_t *state = (multicast_state_t *)cc;
    multicast_member_t *m = add_member(state, member_id, now);
    update_output(state, now, QUICLY_FLEXICAST_CC_REASON_NONE);
    return m != NULL ? 0 : -1;
}

static void multicast_on_member_removed(quicly_flexicast_cc_t *cc, uint64_t member_id, int64_t now)
{
    multicast_state_t *state = (multicast_state_t *)cc;
    multicast_member_t *m = find_member(state, member_id);
    if (m != NULL)
        remove_member_slot(state, m);
    update_output(state, now, QUICLY_FLEXICAST_CC_REASON_NONE);
}

static void multicast_on_member_suspended(quicly_flexicast_cc_t *cc, uint64_t member_id, int64_t now)
{
    multicast_state_t *state = (multicast_state_t *)cc;
    multicast_member_t *m = find_member(state, member_id);
    if (m != NULL && m->active) {
        size_t slot = (size_t)(m - state->members);
        m->active = 0;
        clear_member_clocks(m);
        inactive_list_push(state, slot);
        heap_fix(state, HEAP_RATE, slot);
        heap_fix(state, HEAP_TIMEOUT, slot);
        heap_fix(state, HEAP_PENDING, slot);
    }
    update_output(state, now, QUICLY_FLEXICAST_CC_REASON_NONE);
}

static void multicast_on_epoch_reset(quicly_flexicast_cc_t *cc, int64_t now)
{
    multicast_state_t *state = (multicast_state_t *)cc;
    free(state->sent_at);
    state->sent_at = NULL;
    state->sent_capacity = 0;
    state->has_sent_packets = state->latest_has_explicit_submission = state->has_evicted_group_clocks = 0;
    state->first_sent_pn = state->next_expected_pn = state->max_member_pending_pn = 0;
    state->first_send_at = state->fallback_send_at = 0;
    free(state->evicted);
    state->evicted = NULL;
    state->max_event_at = now;
    for (size_t i = 0; i != state->num_members; ++i) {
        multicast_member_t *m = state->members + i;
        m->growth_remainder = m->next_unacked_pn = m->last_feedback_epoch = 0;
        clear_member_clocks(m);
        m->last_loss_reduction = m->last_ecn_reduction = m->last_rtt_reduction = INT64_MIN;
        m->last_feedback = m->last_timeout_probe = now;
        m->rtt_congested = 0;
        m->unanswered_feedback_probes = 0;
    }
    heap_rebuild(state, HEAP_TIMEOUT);
    heap_rebuild(state, HEAP_PENDING);
    update_output(state, now, QUICLY_FLEXICAST_CC_REASON_NONE);
}

/* The pending heap orders all ring users before cached clocks. Prune unaffected
 * subtrees and repair each affected subtree once, from the leaves up. */
static void evict_group_clocks(multicast_state_t *state, size_t pos, uint64_t new_start, int64_t send_at)
{
    if (pos >= state->num_members)
        return;
    size_t slot = state->heaps[HEAP_PENDING][pos];
    multicast_member_t *m = state->members + slot;
    uint64_t pn = member_pending_pn(state, m);
    if (!m->active || m->group_clock != GROUP_CLOCK_RING || pn >= new_start)
        return;
    evict_group_clocks(state, 2 * pos + 1, new_start, send_at);
    evict_group_clocks(state, 2 * pos + 2, new_start, send_at);
    /* Even an explicit submission may later be withdrawn. */
    m->cached_group_sent_at = pn >= state->next_expected_pn ? send_at : member_group_sent_at(state, m);
    m->group_clock = GROUP_CLOCK_CACHED;
    if (member_awaiting_feedback(state, m))
        state->has_evicted_group_clocks = 1;
    heap_sift_down(state, HEAP_PENDING, pos, state->num_members);
}

static void multicast_on_packet_sent(quicly_flexicast_cc_t *cc, uint64_t packet_number, size_t packet_size, int64_t now)
{
    multicast_state_t *state = (multicast_state_t *)cc;
    int rearm = !state->has_sent_packets || state->super.output.next_timeout == INT64_MAX;
    int64_t send_at = now >= state->max_event_at ? now : state->max_event_at;
    (void)packet_size;
    state->max_event_at = send_at;
    if (!state->has_sent_packets || packet_number >= state->next_expected_pn)
        state->latest_has_explicit_submission = 0;
    if (!state->has_sent_packets) {
        state->has_sent_packets = 1;
        state->first_sent_pn = packet_number;
        if (packet_number > state->max_member_pending_pn)
            state->max_member_pending_pn = packet_number;
        state->first_send_at = state->fallback_send_at = send_at;
        set_sent_at(state, packet_number, send_at);
        state->next_expected_pn = packet_number < UINT64_MAX ? packet_number + 1 : UINT64_MAX;
    } else if (packet_number >= state->next_expected_pn) {
        /* Preserve timestamps before overwriting ring slots. The packet-number heap
         * visits each affected member once, rather than scanning the membership. */
        uint64_t new_start = packet_number >= MULTICAST_SENT_RING_SIZE ? packet_number - MULTICAST_SENT_RING_SIZE + 1 : 0;
        evict_group_clocks(state, 0, new_start, send_at);
        /* Ordinary delayed ACKs stay inside the ring. Only a member that has
         * actually fallen outside it can advance to an evicted clock later. */
        int retain_evictions = cc->bound_flow == NULL && state->has_evicted_group_clocks;
        if (retain_evictions && state->evicted == NULL && packet_number >= MULTICAST_SENT_RING_SIZE) {
            /* Before the first allocation, verify that a laggard still needs a
             * clock being overwritten. It may have caught up since its eviction. */
            retain_evictions = 0;
            for (size_t i = 0; i != state->num_members; ++i) {
                multicast_member_t *m = state->members + i;
                if (member_awaiting_feedback(state, m) && member_pending_pn(state, m) <= packet_number - MULTICAST_SENT_RING_SIZE) {
                    retain_evictions = 1;
                    break;
                }
            }
            state->has_evicted_group_clocks = retain_evictions;
        }
        uint64_t fill_from = state->next_expected_pn;
        if (packet_number - fill_from >= MULTICAST_SENT_RING_SIZE)
            fill_from = packet_number - (MULTICAST_SENT_RING_SIZE - 1);
        for (uint64_t pn = fill_from;; ++pn) {
            if (retain_evictions && pn >= MULTICAST_SENT_RING_SIZE) {
                uint64_t old_pn = pn - MULTICAST_SENT_RING_SIZE;
                if (old_pn < state->next_expected_pn)
                    remember_evicted_clock(state, old_pn, get_sent_at(state, old_pn));
            }
            set_sent_at(state, pn, send_at);
            if (pn == packet_number)
                break;
        }
        state->next_expected_pn = packet_number < UINT64_MAX ? packet_number + 1 : UINT64_MAX;
    }
    if (rearm)
        update_output(state, now, state->super.output.reason);
}

static void apply_member_pending_state(multicast_state_t *state, multicast_member_t *m, int has_pending, uint64_t oldest_pending_pn,
                                       int64_t oldest_sent_at)
{
    uint64_t cursor = has_pending ? oldest_pending_pn : state->next_expected_pn;
    if (cursor > state->max_member_pending_pn)
        state->max_member_pending_pn = cursor;
    if (!has_pending) {
        m->next_unacked_pn = state->next_expected_pn;
        clear_member_clocks(m);
        m->unanswered_feedback_probes = 0;
        return;
    }
    int same_packet = oldest_pending_pn == member_pending_pn(state, m);
    if (!same_packet)
        m->group_clock = GROUP_CLOCK_RING;
    m->next_unacked_pn = oldest_pending_pn;
    /* Pin the timestamp before another late correction can reuse its history slot. */
    if (!same_packet && oldest_pending_pn >= state->first_sent_pn && oldest_pending_pn < state->next_expected_pn &&
        state->next_expected_pn - oldest_pending_pn > MULTICAST_SENT_RING_SIZE) {
        m->cached_group_sent_at = member_group_sent_at(state, m);
        m->group_clock = GROUP_CLOCK_CACHED;
    }
    if (m->active && oldest_pending_pn < state->next_expected_pn &&
        state->next_expected_pn - oldest_pending_pn > MULTICAST_SENT_RING_SIZE)
        state->has_evicted_group_clocks = 1;
    m->explicit_sent_at = oldest_sent_at;
    if (oldest_sent_at > 0) {
        note_event_time(state, oldest_sent_at);
        if (oldest_pending_pn + 1 == state->next_expected_pn)
            state->latest_has_explicit_submission = 1;
    }
    if (!same_packet)
        m->unanswered_feedback_probes = 0;
}

static void multicast_on_member_pending_updated(quicly_flexicast_cc_t *cc, uint64_t member_id, int has_pending,
                                                uint64_t oldest_pending_pn, int64_t oldest_sent_at, int64_t now)
{
    multicast_state_t *state = (multicast_state_t *)cc;
    if (member_id == 0) {
        int64_t prev_max_event_at = state->max_event_at;
        if (!state->has_sent_packets || oldest_pending_pn >= state->next_expected_pn)
            return;
        if (now != INT64_MIN)
            note_event_time(state, now);
        if (has_pending && oldest_sent_at > 0) {
            note_event_time(state, oldest_sent_at);
            int in_ring = oldest_pending_pn >= state->first_sent_pn &&
                          state->next_expected_pn - oldest_pending_pn <= MULTICAST_SENT_RING_SIZE;
            int64_t prev_ring_at = oldest_pending_pn == state->first_sent_pn ? state->first_send_at
                                   : in_ring                                 ? get_sent_at(state, oldest_pending_pn)
                                                                             : state->first_send_at;
            if (oldest_pending_pn == state->first_sent_pn)
                state->first_send_at = oldest_sent_at;
            if (in_ring)
                set_sent_at(state, oldest_pending_pn, oldest_sent_at);
            else
                remember_evicted_clock(state, oldest_pending_pn, oldest_sent_at);

            int corrected_cache = 0;
            if (!in_ring && oldest_pending_pn <= state->max_member_pending_pn) {
                int cache_installed = 0;
                for (size_t i = 0; i != state->num_members; ++i) {
                    multicast_member_t *m = state->members + i;
                    if (!m->active || member_pending_pn(state, m) != oldest_pending_pn)
                        continue;
                    cache_installed |= m->group_clock == GROUP_CLOCK_RING;
                    corrected_cache |= m->group_clock != GROUP_CLOCK_CACHED || m->cached_group_sent_at != oldest_sent_at;
                    m->cached_group_sent_at = oldest_sent_at;
                    m->group_clock = GROUP_CLOCK_CACHED;
                }
                if (cache_installed)
                    heap_rebuild(state, HEAP_PENDING);
            }
            /* Increasing the latest group timestamp preserves ordering when every prior
             * event (including explicit member submissions) is at or before its queue time.
             * An explicit clock on this packet can split its formerly tied members.
             * Cached timestamps for laggards do not invalidate that fast path. */
            /* Reports above every observed member cursor cannot change any
             * current timeout key. Preserve the clock for a later cursor advance. */
            if (oldest_pending_pn <= state->max_member_pending_pn && (oldest_sent_at != prev_ring_at || corrected_cache) &&
                (oldest_pending_pn + 1 != state->next_expected_pn || prev_max_event_at > prev_ring_at ||
                 oldest_sent_at < prev_ring_at || state->latest_has_explicit_submission))
                heap_rebuild(state, HEAP_TIMEOUT);
        }
    } else {
        multicast_member_t *m = find_member(state, member_id);
        if (m == NULL)
            return;
        if (now != INT64_MIN)
            note_event_time(state, now);
        apply_member_pending_state(state, m, has_pending, oldest_pending_pn, oldest_sent_at);
        heap_fix(state, HEAP_TIMEOUT, (size_t)(m - state->members));
        heap_fix(state, HEAP_PENDING, (size_t)(m - state->members));
    }
    update_output(state, now != INT64_MIN && now > state->max_event_at ? now : state->max_event_at, state->super.output.reason);
}

static inline int reduction_epoch_ready(const multicast_state_t *state, int64_t prev, int64_t now)
{
    return prev == INT64_MIN || now < prev || (uint64_t)now - (uint64_t)prev >= state->super.config.feedback_timeout_msec;
}

static void multicast_on_feedback(quicly_flexicast_cc_t *cc, const quicly_flexicast_feedback_t *fb)
{
    multicast_state_t *state = (multicast_state_t *)cc;
    multicast_member_t *m = find_member(state, fb->member_id);
    uint32_t reason = QUICLY_FLEXICAST_CC_REASON_NONE;
    /* Reject replayed feedback before add_member can reactivate a suspended member. */
    if (m != NULL && fb->epoch != 0 && fb->epoch <= m->last_feedback_epoch) {
        update_output(state, fb->now, QUICLY_FLEXICAST_CC_REASON_NONE);
        return;
    }
    if ((m == NULL || !m->active) && (m = add_member(state, fb->member_id, fb->now)) == NULL)
        return;
    if (fb->epoch != 0)
        m->last_feedback_epoch = fb->epoch;
    if (fb->pending_valid) {
        apply_member_pending_state(state, m, fb->has_pending, fb->oldest_pending_pn, fb->oldest_pending_sent_at);
    } else if (cc->bound_flow == NULL && (fb->acked_packets != 0 || fb->lost_packets != 0 || fb->ecn_ce_count != 0)) {
        uint64_t next_pn = fb->largest_acknowledged < UINT64_MAX ? fb->largest_acknowledged + 1 : UINT64_MAX;
        if (next_pn > m->next_unacked_pn)
            apply_member_pending_state(state, m, 1, next_pn, 0);
    }
    /* Explicit fresh observations can establish a zero baseline. Unspecified
     * producers retain the legacy zero-means-unavailable convention. */
    if (fb->minimum_rtt_msec != 0 || fb->rtt_sample_status == QUICLY_FLEXICAST_RTT_FRESH) {
        m->minimum_rtt = fb->minimum_rtt_msec;
        m->has_minimum_rtt = 1;
    }
    if (fb->smoothed_rtt_msec != 0 || fb->rtt_sample_status == QUICLY_FLEXICAST_RTT_FRESH) {
        m->smoothed_rtt = fb->smoothed_rtt_msec;
        m->has_smoothed_rtt = 1;
    }
    m->last_feedback = fb->now;
    note_event_time(state, fb->now);
    m->unanswered_feedback_probes = 0;
    uint32_t margin = m->minimum_rtt / 4 < 5 ? 5 : m->minimum_rtt / 4;
    /* Recovery belongs to the RTT episode, independent of CE / loss priority. */
    int fresh_rtt = fb->rtt_sample_status != QUICLY_FLEXICAST_RTT_STALE;
    int high_rtt = fresh_rtt && m->has_minimum_rtt && (uint64_t)fb->latest_rtt_msec > (uint64_t)m->minimum_rtt + margin;
    int entering_high_rtt = high_rtt && !m->rtt_congested;
    if (high_rtt)
        m->rtt_congested = 1;
    else if (fresh_rtt && (fb->rtt_sample_status == QUICLY_FLEXICAST_RTT_FRESH || fb->latest_rtt_msec != 0 ||
                           (fb->acked_packets != 0 && fb->ecn_ce_count == 0 && fb->lost_packets == 0)))
        m->rtt_congested = 0;
    if (fb->ecn_ce_count != 0) {
        if (reduction_epoch_ready(state, m->last_ecn_reduction, fb->now)) {
            m->rate -= scale_rate(m->rate, 15, 100);
            m->growth_remainder = 0;
            m->last_ecn_reduction = fb->now;
        }
        reason |= QUICLY_FLEXICAST_CC_REASON_ECN;
    } else if (fb->lost_packets != 0) {
        if (reduction_epoch_ready(state, m->last_loss_reduction, fb->now)) {
            m->rate = scale_rate(m->rate, 7, 10);
            m->growth_remainder = 0;
            m->last_loss_reduction = fb->now;
        }
        reason |= QUICLY_FLEXICAST_CC_REASON_LOSS;
    } else if (high_rtt) {
        if (entering_high_rtt && reduction_epoch_ready(state, m->last_rtt_reduction, fb->now)) {
            m->rate = scale_rate(m->rate, 7, 10);
            m->growth_remainder = 0;
            m->last_rtt_reduction = fb->now;
        }
        reason |= QUICLY_FLEXICAST_CC_REASON_RTT;
    } else if (fb->acked_packets != 0 && !m->rtt_congested) {
        uint64_t mss = state->super.config.maximum_datagram_size;
        uint64_t delivered = fb->acked_bytes != 0                   ? fb->acked_bytes
                             : fb->acked_packets > UINT64_MAX / mss ? UINT64_MAX
                                                                    : fb->acked_packets * mss;
        int sample_limited =
            fb->delivery_rate_sample_epoch != 0 &&
            (fb->delivery_sample_flags & (QUICLY_FLEXICAST_SAMPLE_APP_LIMITED | QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED)) != 0 &&
            ((fb->delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_VALID) == 0 || fb->delivery_rate_bytes_per_second < m->rate);
        if (delivered != 0 && !sample_limited) {
            uint32_t rtt = member_rtt(m);
            uint64_t window = m->rate > UINT64_MAX / rtt ? UINT64_MAX : m->rate * rtt / 1000;
            if (window < mss * 4)
                window = mss * 4;
            uint64_t gain = mss * 1000 / rtt;
            if (gain < m->rate / 20)
                gain = m->rate / 20;
            m->rate = increase_rate(m->rate, proportional_rate_increase(delivered, gain, window, &m->growth_remainder));
        }
        reason |= QUICLY_FLEXICAST_CC_REASON_ACK;
    }
    m->rate = quicly_flexicast_cc_clamp_rate(&state->super.config, m->rate);
    heap_fix(state, HEAP_RATE, (size_t)(m - state->members));
    heap_fix(state, HEAP_TIMEOUT, (size_t)(m - state->members));
    heap_fix(state, HEAP_PENDING, (size_t)(m - state->members));
    update_output(state, fb->now, reason);
}

static void multicast_on_timeout(quicly_flexicast_cc_t *cc, int64_t now)
{
    multicast_state_t *state = (multicast_state_t *)cc;
    int reduced = 0;
    if (!state->has_sent_packets) {
        update_output(state, now, QUICLY_FLEXICAST_CC_REASON_NONE);
        return;
    }
    note_event_time(state, now);
    while (state->num_members != 0) {
        size_t slot = state->heaps[HEAP_TIMEOUT][0];
        multicast_member_t *m = state->members + slot;
        int64_t dl = member_deadline(state, m);
        if (dl == INT64_MAX || dl > now)
            break;
        /* A provisional group time can move in either direction before the next timeout.
         * Keep the last two probe times for this packet and test the older one only when
         * considering backoff. If it was due, both later probes were due as well. */
        if (m->unanswered_feedback_probes == 2 && member_pkt_sent_at(state, m) <= m->first_probe_cutoff) {
            m->rate = quicly_flexicast_cc_clamp_rate(&state->super.config, m->rate / 2);
            m->growth_remainder = 0;
            m->unanswered_feedback_probes = 0;
            reduced = 1;
            heap_fix(state, HEAP_RATE, slot);
        } else {
            if (m->unanswered_feedback_probes != 0)
                m->first_probe_cutoff = m->last_timeout_probe - state->super.config.feedback_timeout_msec;
            if (m->unanswered_feedback_probes < 2)
                ++m->unanswered_feedback_probes;
        }
        m->last_timeout_probe = now;
        heap_fix(state, HEAP_TIMEOUT, slot);
    }
    update_output(state, now, reduced ? QUICLY_FLEXICAST_CC_REASON_TIMEOUT : QUICLY_FLEXICAST_CC_REASON_NONE);
}

static quicly_flexicast_cc_type_t quicly_flexicast_cc_type_multicast = {
    .name = "multicast",
    .on_member_added = multicast_on_member_added,
    .on_member_removed = multicast_on_member_removed,
    .on_member_suspended = multicast_on_member_suspended,
    .on_epoch_reset = multicast_on_epoch_reset,
    .on_packet_sent = multicast_on_packet_sent,
    .on_feedback = multicast_on_feedback,
    .on_timeout = multicast_on_timeout,
    .on_member_pending_updated = multicast_on_member_pending_updated,
};

quicly_flexicast_cc_t *quicly_flexicast_cc_new_multicast(const quicly_flexicast_cc_config_t *config, int64_t now)
{
    multicast_state_t *state;
    if ((state = calloc(1, sizeof(*state))) == NULL)
        return NULL;
    state->max_event_at = now;
    state->inactive_head = state->inactive_tail = MULTICAST_NO_SLOT;
    if (quicly_flexicast_cc_init(&state->super, &quicly_flexicast_cc_type_multicast, config) != 0) {
        quicly_flexicast_cc_free_multicast(&state->super);
        return NULL;
    }
    update_output(state, now, QUICLY_FLEXICAST_CC_REASON_NONE);
    return &state->super;
}

void quicly_flexicast_cc_free_multicast(quicly_flexicast_cc_t *cc)
{
    if (cc == NULL)
        return;
    multicast_state_t *state = (multicast_state_t *)cc;
    free(state->sent_at);
    free(state->evicted);
    flexicast_member_map_dispose(&state->member_map);
    free(state->heaps[0]);
    free(state->heaps[1]);
    free(state->heaps[2]);
    free(state->members);
    free(state);
}
