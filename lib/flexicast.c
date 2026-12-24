#include "quicly/flexicast.h"
#include "quicly/defaults.h"
#include "flexicast_internal.h"
#include "flexicast_member_map.h"

#include <limits.h>
#include <stdlib.h>

#define FLEXICAST_NO_SLOT UINT32_MAX
#define MAX_SUBMISSION_TIMESTAMPS 4096
/* Near-ties can temporarily need extra owner indices for the same clocks.
 * Use the slack in the existing 2x hash table, up to the swap margin. */
#define SUBMISSION_SWAP_DIVISOR 8
#define MAX_SUBMISSION_OWNERS (MAX_SUBMISSION_TIMESTAMPS + MAX_SUBMISSION_TIMESTAMPS / SUBMISSION_SWAP_DIVISOR)
#define MAX_RETIRED_SECRETS QUICLY_FLEXICAST_MAX_RETIRED_KEYS
#define FLEXICAST_SENT_BLOCK_SIZE 64U
#define FLEXICAST_SENT_BLOCK_COUNT (QUICLY_FLEXICAST_SENT_WINDOW / FLEXICAST_SENT_BLOCK_SIZE)
#define SUBMISSION_BITS 3
#define SUBMISSION_SHARED_SLOTS ((1U << (SUBMISSION_BITS - 1)) - 1)
#define FLEXICAST_SENT_MEMBER_ROWS (1 + SUBMISSION_BITS)

/* Even states select the group or a shared explicit clock. Odd states use the
 * sparse table, retaining limitation bits if there is no room for a clock. */
enum { SUBMISSION_GROUP = 0, SUBMISSION_SPARSE = 1 };
#define SUBMISSION_SHARED(slot) (2 * ((slot) + 1))
#define SUBMISSION_SLOT(state) ((state) / 2 - 1)

typedef struct st_flexicast_shared_submission_t {
    int64_t submitted_at;
    quicly_flexicast_send_context_t context;
    uint32_t count;
} flexicast_shared_submission_t;

/* Exact sparse-value counts, indexed by value. The AVL subtree maximum makes
 * the most popular outstanding exception available without a membership scan. */
typedef struct st_flexicast_submission_group_t {
    struct st_flexicast_submission_group_t *child[2];
    int64_t submitted_at;
    quicly_flexicast_send_context_t context;
    uint32_t count, maximum, first_member_plus_one;
    unsigned height;
} flexicast_submission_group_t;

typedef struct st_quicly_flexicast_sent_t {
    uint64_t packet_number;
    uint64_t checked_suspend_epoch;
    uint32_t pending_count;
    flexicast_submission_group_t *sparse_groups;
    size_t packet_size;
    int64_t queued_at, sent_at;
    quicly_flexicast_send_context_t context;
} quicly_flexicast_sent_t;

typedef struct st_flexicast_sent_block_t {
    quicly_flexicast_sent_t packets[FLEXICAST_SENT_BLOCK_SIZE];
    /* Only flows with explicit per-member reports need the three shared clocks. */
    flexicast_shared_submission_t (*shared)[SUBMISSION_SHARED_SLOTS];
    /* Lower bound on queue and submission times in a complete block. A nonpositive
     * value requires looking up the clocks of the member's own pending packets. */
    int64_t earliest_at;
    uint64_t lim_revision;   /* group clock corrections invalidate cached member bounds */
    uint64_t deferred_swaps; /* one bit per packet with a potentially profitable near-tie */
    /* Pending rows followed by one row per submission bit, one word per 64 members. */
    uint64_t pending[];
} flexicast_sent_block_t;

typedef struct st_flexicast_submission_t {
    uint64_t packet_number;
    uint32_t member_slot_plus_one;
    uint32_t prev_member_plus_one, next_member_plus_one;
    flexicast_submission_group_t *group;
} flexicast_submission_t;

typedef struct st_flexicast_delivery_sample_t {
    uint64_t bytes;
    uint64_t rate;
    int64_t sent_at_start, sent_at_end;
    int64_t next_sent_at;
    int64_t acked_at_start, acked_at_end;
    quicly_flexicast_send_context_t context;
    int timestamps_valid;
    int end_timestamp_valid;
} flexicast_delivery_sample_t;

typedef struct st_flexicast_lim_history_t {
    quicly_ranges_t ranges;
    quicly_range_t older; /* conservative fallback for clocks corrected into compacted history */
} flexicast_lim_history_t;

/* Complete blocks are immutable except for explicitly reported clock corrections.
 * Retired clocks can remain in a cached minimum: they only postpone compaction. */
typedef struct st_flexicast_lim_bound_t {
    uint64_t first_pn_plus_one, revision;
    int64_t earliest_at;
} flexicast_lim_bound_t;

typedef struct st_quicly_flexicast_member_t {
    uint64_t loss_cursor;
    uint64_t cc_pending_cursor;
    uint64_t path_sample_floor;
    uint64_t active_since_pn;
    uint64_t suspended_at_pn;
    uint64_t excluded_packets;
    uint64_t retired_packets;
    uint64_t membership_start_sent;
    uint64_t next_lim_prune;
    uint64_t lim_prune_blocked_pn; /* packet number plus one, zero when unblocked */
    flexicast_lim_bound_t *lim_bounds;
    quicly_ranges_t ecn_unreported_retired;
    flexicast_lim_history_t lim_times[2];
    flexicast_delivery_sample_t rate_sample;
    flexicast_delivery_sample_t published_rate_sample;
    uint64_t rate_sample_epoch;
    uint32_t inactive_prev;
    uint32_t inactive_next;
    quicly_flexicast_member_stats_t stats;
    int8_t smoothed_rtt_fraction; /* residual from rounding to whole milliseconds, in units of 1/256 ms */
    uint8_t has_rtt_sample;
    uint8_t has_rtt_baseline; /* retained across rekey; zero is a valid learned minimum */
    uint8_t cc_registered;
    int active;
} quicly_flexicast_member_t;

struct st_quicly_flexicast_flow_t {
    quicly_flexicast_flow_id_t flow_id;
    ptls_cipher_suite_t *cipher_suite;
    quicly_flexicast_egress_t egress;
    struct {
        ptls_cipher_context_t *header_protection;
        ptls_aead_context_t *aead;
    } ingress;
    struct {
        uint8_t secret_hash[PTLS_MAX_DIGEST_SIZE];
        uint8_t (*retired_hashes)[PTLS_MAX_DIGEST_SIZE];
        size_t num_retired_hashes;
        size_t retired_hash_capacity;
        uint64_t encrypted_packets;
        uint64_t max_packets_per_key;
        uint64_t decryption_attempts;
        uint64_t max_decryption_attempts;
        uint64_t authentication_failures;
        uint64_t max_authentication_failures;
        int has_key;
    } crypto;
    uint64_t next_packet_number;
    uint64_t first_packet_number;
    uint64_t total_packets_sent;
    uint64_t suspend_epoch;
    size_t max_packet_size;
    uint16_t packet_reordering_threshold;
    struct {
        uint64_t largest;
        uint64_t history_lower_bound;
        uint64_t bootstrap_floor;
        uint64_t mask;
        quicly_ranges_t ack_ranges;
        size_t ack_eliciting_since_ack;
        size_t ack_ranges_since_ack;
        uint64_t ack_frames_sent;
        uint64_t ecn_counts[3];
        int64_t ack_pending_since;
        int64_t largest_received_at;
        uint32_t ack_delay_msec;
        uint16_t ack_frequency;
        int initialized;
    } received;
    quicly_flexicast_cc_t *cc;
    size_t max_members;
    size_t member_capacity;
    size_t member_word_count;
    /* sender-side structures allocated lazily on first attach */
    flexicast_sent_block_t **sent;
    quicly_flexicast_member_t *members;
    uint32_t *free_member_slots;
    size_t num_free_member_slots;
    size_t member_slot_watermark;
    size_t num_members;
    uint32_t inactive_head;
    uint32_t inactive_tail;
    flexicast_lim_history_t lim_times[2];
    flexicast_member_map_t member_map;
    uint64_t *active_member_words;
    flexicast_submission_t *submissions;
    size_t submission_capacity;
    size_t num_submissions;
    size_t num_submission_groups;
};

static size_t submission_hash(uint64_t packet_number, uint32_t member_slot_plus_one)
{
    return flexicast_member_hash(packet_number ^ (UINT64_C(0x9e3779b97f4a7c15) * member_slot_plus_one));
}

static flexicast_submission_t *find_submission(quicly_flexicast_flow_t *flow, uint64_t packet_number, size_t member_slot)
{
    if (flow->num_submissions == 0)
        return NULL;
    uint32_t key = (uint32_t)member_slot + 1;
    size_t slot = submission_hash(packet_number, key) & (flow->submission_capacity - 1);
    while (flow->submissions[slot].member_slot_plus_one != 0) {
        flexicast_submission_t *entry = flow->submissions + slot;
        if (entry->packet_number == packet_number && entry->member_slot_plus_one == key)
            return entry;
        slot = (slot + 1) & (flow->submission_capacity - 1);
    }
    return NULL;
}

static void insert_submission(flexicast_submission_t *entries, size_t capacity, flexicast_submission_t entry)
{
    size_t slot = submission_hash(entry.packet_number, entry.member_slot_plus_one) & (capacity - 1);
    while (entries[slot].member_slot_plus_one != 0)
        slot = (slot + 1) & (capacity - 1);
    entries[slot] = entry;
}

static int compare_submission_value(int64_t at, const quicly_flexicast_send_context_t *context,
                                    const flexicast_submission_group_t *group)
{
#define COMPARE_FIELD(a, b)                                                                                                        \
    if ((a) != (b))                                                                                                                \
    return (a) < (b) ? -1 : 1
    COMPARE_FIELD(at, group->submitted_at);
    COMPARE_FIELD(context->pacing_rate_bytes_per_second, group->context.pacing_rate_bytes_per_second);
    COMPARE_FIELD(context->physical_fanout, group->context.physical_fanout);
    COMPARE_FIELD(context->flags, group->context.flags);
#undef COMPARE_FIELD
    return 0;
}

static unsigned submission_group_height(flexicast_submission_group_t *group)
{
    return group != NULL ? group->height : 0;
}

static void update_submission_group(flexicast_submission_group_t *group)
{
    unsigned left = submission_group_height(group->child[0]), right = submission_group_height(group->child[1]);
    group->height = 1 + (left > right ? left : right);
    group->maximum = group->count;
    for (unsigned i = 0; i != 2; ++i)
        if (group->child[i] != NULL && group->child[i]->maximum > group->maximum)
            group->maximum = group->child[i]->maximum;
}

static flexicast_submission_group_t *rotate_submission_group(flexicast_submission_group_t *root, unsigned side)
{
    flexicast_submission_group_t *next = root->child[side];
    root->child[side] = next->child[!side];
    next->child[!side] = root;
    update_submission_group(root);
    update_submission_group(next);
    return next;
}

static flexicast_submission_group_t *balance_submission_group(flexicast_submission_group_t *root)
{
    update_submission_group(root);
    for (unsigned side = 0; side != 2; ++side) {
        flexicast_submission_group_t *child = root->child[side];
        if (submission_group_height(child) > submission_group_height(root->child[!side]) + 1) {
            if (submission_group_height(child->child[!side]) > submission_group_height(child->child[side]))
                root->child[side] = rotate_submission_group(child, !side);
            return rotate_submission_group(root, side);
        }
    }
    return root;
}

/* Insert, refresh a changed count, or remove an empty node. Node addresses stay
 * stable because sparse entries refer to their group directly. */
static flexicast_submission_group_t *change_submission_group(flexicast_submission_group_t *root,
                                                             flexicast_submission_group_t *group)
{
    if (root == NULL) {
        update_submission_group(group);
        return group;
    }
    int cmp = compare_submission_value(group->submitted_at, &group->context, root);
    if (cmp != 0) {
        unsigned side = cmp > 0;
        root->child[side] = change_submission_group(root->child[side], group);
    } else if (group->count == 0) {
        if (root->child[0] == NULL || root->child[1] == NULL)
            return root->child[root->child[0] == NULL];
        /* Rotate the empty node down, preserving all other node identities. */
        unsigned side = submission_group_height(root->child[1]) > submission_group_height(root->child[0]);
        root = rotate_submission_group(root, side);
        root->child[!side] = change_submission_group(root->child[!side], group);
    }
    return balance_submission_group(root);
}

static flexicast_submission_group_t *find_submission_group(quicly_flexicast_sent_t *sent, int64_t at,
                                                           const quicly_flexicast_send_context_t *context)
{
    flexicast_submission_group_t *group = sent->sparse_groups;
    while (group != NULL) {
        int cmp = compare_submission_value(at, context, group);
        if (cmp == 0)
            break;
        group = group->child[cmp > 0];
    }
    return group;
}

static flexicast_submission_group_t *largest_submission_group(quicly_flexicast_sent_t *sent)
{
    flexicast_submission_group_t *group = sent->sparse_groups;
    while (group != NULL && group->count != group->maximum)
        group = group->child[group->child[0] == NULL || group->child[0]->maximum != group->maximum];
    return group;
}

static void detach_submission_group(quicly_flexicast_flow_t *flow, quicly_flexicast_sent_t *sent, flexicast_submission_t *entry)
{
    flexicast_submission_group_t *group = entry->group;
    if (entry->prev_member_plus_one != 0)
        find_submission(flow, sent->packet_number, entry->prev_member_plus_one - 1)->next_member_plus_one =
            entry->next_member_plus_one;
    else
        group->first_member_plus_one = entry->next_member_plus_one;
    if (entry->next_member_plus_one != 0)
        find_submission(flow, sent->packet_number, entry->next_member_plus_one - 1)->prev_member_plus_one =
            entry->prev_member_plus_one;
    --group->count;
    sent->sparse_groups = change_submission_group(sent->sparse_groups, group);
    if (group->count == 0) {
        --flow->num_submission_groups;
        free(group);
    }
}

static void attach_submission_group(quicly_flexicast_flow_t *flow, quicly_flexicast_sent_t *sent, flexicast_submission_t *entry,
                                    flexicast_submission_group_t *group)
{
    entry->group = group;
    entry->prev_member_plus_one = 0;
    entry->next_member_plus_one = group->first_member_plus_one;
    if (group->first_member_plus_one != 0)
        find_submission(flow, sent->packet_number, group->first_member_plus_one - 1)->prev_member_plus_one =
            entry->member_slot_plus_one;
    group->first_member_plus_one = entry->member_slot_plus_one;
    if (++group->count == 1)
        ++flow->num_submission_groups;
    sent->sparse_groups = change_submission_group(sent->sparse_groups, group);
}

static int save_submission(quicly_flexicast_flow_t *flow, quicly_flexicast_sent_t *sent, size_t member_slot, int64_t now,
                           const quicly_flexicast_send_context_t *context)
{
    uint64_t packet_number = sent->packet_number;
    flexicast_submission_t *existing = find_submission(flow, packet_number, member_slot);
    flexicast_submission_group_t *group = find_submission_group(sent, now, context);
    if (existing != NULL && existing->group == group)
        return 1;
    if (existing == NULL && flow->num_submissions == MAX_SUBMISSION_OWNERS)
        return 0;
    if (group == NULL) {
        if (flow->num_submission_groups == MAX_SUBMISSION_TIMESTAMPS && (existing == NULL || existing->group->count > 1))
            return 0;
        if ((group = calloc(1, sizeof(*group))) == NULL)
            return 0;
        group->submitted_at = now;
        group->context = *context;
    }
    if (existing != NULL) {
        detach_submission_group(flow, sent, existing);
        attach_submission_group(flow, sent, existing, group);
        return 1;
    }
    if (flow->submission_capacity < 2 * MAX_SUBMISSION_TIMESTAMPS && flow->num_submissions * 2 >= flow->submission_capacity) {
        size_t capacity = flow->submission_capacity != 0 ? flow->submission_capacity * 2 : 32;
        flexicast_submission_t *entries = calloc(capacity, sizeof(*entries));
        if (entries == NULL) {
            if (group->count == 0)
                free(group);
            return 0;
        }
        for (size_t i = 0; i != flow->submission_capacity; ++i)
            if (flow->submissions[i].member_slot_plus_one != 0)
                insert_submission(entries, capacity, flow->submissions[i]);
        free(flow->submissions);
        flow->submissions = entries;
        flow->submission_capacity = capacity;
    }
    insert_submission(flow->submissions, flow->submission_capacity,
                      (flexicast_submission_t){.packet_number = packet_number, .member_slot_plus_one = (uint32_t)member_slot + 1});
    ++flow->num_submissions;
    attach_submission_group(flow, sent, find_submission(flow, packet_number, member_slot), group);
    return 1;
}

static void remove_submission(quicly_flexicast_flow_t *flow, quicly_flexicast_sent_t *sent, size_t member_slot)
{
    uint64_t packet_number = sent->packet_number;
    flexicast_submission_t *entry = find_submission(flow, packet_number, member_slot);
    if (entry == NULL)
        return;
    detach_submission_group(flow, sent, entry);
    size_t mask = flow->submission_capacity - 1, hole = (size_t)(entry - flow->submissions);
    for (size_t i = (hole + 1) & mask; flow->submissions[i].member_slot_plus_one != 0; i = (i + 1) & mask) {
        size_t home = submission_hash(flow->submissions[i].packet_number, flow->submissions[i].member_slot_plus_one) & mask;
        if (((hole - home) & mask) < ((i - home) & mask)) {
            flow->submissions[hole] = flow->submissions[i];
            hole = i;
        }
    }
    flow->submissions[hole] = (flexicast_submission_t){0};
    --flow->num_submissions;
}

static size_t sent_block_index(uint64_t pn)
{
    return pn % QUICLY_FLEXICAST_SENT_WINDOW / FLEXICAST_SENT_BLOCK_SIZE;
}

static size_t sent_block_size(size_t member_words)
{
    return sizeof(flexicast_sent_block_t) +
           FLEXICAST_SENT_MEMBER_ROWS * FLEXICAST_SENT_BLOCK_SIZE * member_words * sizeof(uint64_t);
}

static quicly_flexicast_sent_t *get_sent(const quicly_flexicast_flow_t *flow, uint64_t pn)
{
    flexicast_sent_block_t *block = flow->sent[sent_block_index(pn)];
    return block != NULL ? &block->packets[pn % FLEXICAST_SENT_BLOCK_SIZE] : NULL;
}

static flexicast_shared_submission_t *sent_shared(const quicly_flexicast_flow_t *flow, const quicly_flexicast_sent_t *sent)
{
    flexicast_sent_block_t *block = flow->sent[sent_block_index(sent->packet_number)];
    return block->shared != NULL ? block->shared[sent->packet_number % FLEXICAST_SENT_BLOCK_SIZE] : NULL;
}

static uint64_t *sent_member_words(quicly_flexicast_flow_t *flow, const quicly_flexicast_sent_t *sent)
{
    uint64_t pn = sent->packet_number;
    return flow->sent[sent_block_index(pn)]->pending + pn % FLEXICAST_SENT_BLOCK_SIZE * flow->member_word_count;
}

static uint64_t *sent_submission_words(quicly_flexicast_flow_t *flow, const quicly_flexicast_sent_t *sent)
{
    return sent_member_words(flow, sent) + FLEXICAST_SENT_BLOCK_SIZE * flow->member_word_count;
}

static unsigned sent_submission_state(quicly_flexicast_flow_t *flow, const quicly_flexicast_sent_t *sent, size_t member_index)
{
    const uint64_t *words = sent_submission_words(flow, sent) + member_index / 64;
    uint64_t bit = UINT64_C(1) << (member_index % 64);
    unsigned state = 0;
    for (size_t i = 0; i != SUBMISSION_BITS; ++i)
        if (words[i * FLEXICAST_SENT_BLOCK_SIZE * flow->member_word_count] & bit)
            state |= 1U << i;
    return state;
}

static void set_submission_state(quicly_flexicast_flow_t *flow, quicly_flexicast_sent_t *sent, size_t member_index, unsigned state)
{
    unsigned old = sent_submission_state(flow, sent, member_index);
    if (old == state)
        return;
    if (old == SUBMISSION_SPARSE)
        remove_submission(flow, sent, member_index);
    if (old != SUBMISSION_GROUP && !(old & SUBMISSION_SPARSE)) {
        flexicast_shared_submission_t *slot = sent_shared(flow, sent) + SUBMISSION_SLOT(old);
        assert(slot->count != 0);
        --slot->count;
    }
    if (state != SUBMISSION_GROUP && !(state & SUBMISSION_SPARSE)) {
        flexicast_shared_submission_t *slot = sent_shared(flow, sent) + SUBMISSION_SLOT(state);
        ++slot->count;
    }
    uint64_t *words = sent_submission_words(flow, sent) + member_index / 64;
    uint64_t bit = UINT64_C(1) << (member_index % 64);
    for (size_t i = 0; i != SUBMISSION_BITS; ++i)
        if ((old ^ state) & (1U << i))
            words[i * FLEXICAST_SENT_BLOCK_SIZE * flow->member_word_count] ^= bit;
}

static int64_t get_submission_context(quicly_flexicast_flow_t *flow, const quicly_flexicast_sent_t *sent, size_t member_index,
                                      quicly_flexicast_send_context_t *context)
{
    unsigned state = sent_submission_state(flow, sent, member_index);
    if (state == SUBMISSION_GROUP) {
        *context = sent->context;
        return sent->sent_at;
    }
    if (state & SUBMISSION_SPARSE) {
        const flexicast_submission_t *submission;
        if (state == SUBMISSION_SPARSE && (submission = find_submission(flow, sent->packet_number, member_index)) != NULL) {
            *context = submission->group->context;
            return submission->group->submitted_at;
        }
        *context = (quicly_flexicast_send_context_t){.flags = (state & ~SUBMISSION_SPARSE) | QUICLY_FLEXICAST_SAMPLE_MIXED};
        return 0;
    }
    const flexicast_shared_submission_t *slot = sent_shared(flow, sent) + SUBMISSION_SLOT(state);
    *context = slot->context;
    return slot->submitted_at;
}

static int sent_has_member(quicly_flexicast_flow_t *flow, const quicly_flexicast_sent_t *sent, size_t member_index)
{
    return (sent_member_words(flow, sent)[member_index / 64] & (UINT64_C(1) << (member_index % 64))) != 0;
}

static void rebalance_submissions(quicly_flexicast_flow_t *flow, quicly_flexicast_sent_t *sent, int force);

static int sent_clear_member(quicly_flexicast_flow_t *flow, quicly_flexicast_sent_t *sent, size_t member_index)
{
    uint64_t *word = sent_member_words(flow, sent) + member_index / 64;
    uint64_t bit = UINT64_C(1) << (member_index % 64);
    if ((*word & bit) == 0)
        return 0;
    *word &= ~bit;
    set_submission_state(flow, sent, member_index, SUBMISSION_GROUP);
    /* Counts track all outstanding sparse values, including interleaved groups.
     * A retirement can make a still-occupied shared slot worth replacing. */
    rebalance_submissions(flow, sent, 0);
    --sent->pending_count;
    ++flow->members[member_index].retired_packets;
    return 1;
}

static uint64_t member_pending_packets(const quicly_flexicast_flow_t *flow, const quicly_flexicast_member_t *member)
{
    uint64_t active_end = member->active ? flow->next_packet_number : member->suspended_at_pn;
    uint64_t sent_while_attached = active_end - flow->first_packet_number;
    uint64_t total_assigned = sent_while_attached - member->excluded_packets;
    return total_assigned > member->retired_packets ? total_assigned - member->retired_packets : 0;
}

static void dispose_ranges(quicly_ranges_t *ranges)
{
    if (ranges->ranges != NULL)
        quicly_ranges_clear(ranges);
    *ranges = (quicly_ranges_t){0};
}

static void dispose_limitations(flexicast_lim_history_t history[2])
{
    for (size_t i = 0; i != 2; ++i) {
        dispose_ranges(&history[i].ranges);
        history[i].older = (quicly_range_t){0};
    }
}

static void dispose_member_ranges(quicly_flexicast_member_t *member)
{
    dispose_ranges(&member->ecn_unreported_retired);
    dispose_limitations(member->lim_times);
    free(member->lim_bounds);
    member->lim_bounds = NULL;
    member->lim_prune_blocked_pn = 0;
}

/* find the first range whose end exceeds cutoff */
static size_t lim_range_index(const quicly_ranges_t *r, uint64_t cutoff)
{
    size_t lo = 0, hi = r->num_ranges;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (r->ranges[mid].end <= cutoff)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}

static void compact_lim_history(flexicast_lim_history_t *h, size_t count)
{
    assert(count != 0 && count <= h->ranges.num_ranges);
    uint64_t start = h->ranges.ranges[0].start, end = h->ranges.ranges[count - 1].end;
    if (h->older.end == 0 || start < h->older.start)
        h->older.start = start;
    if (end > h->older.end)
        h->older.end = end;
    quicly_ranges_drop_by_range_indices(&h->ranges, 0, count);
}

static void record_lim_time(flexicast_lim_history_t *h, uint64_t at)
{
    if (h->older.end != 0 && at >= h->older.start && at < h->older.end)
        return;
    if (h->ranges.ranges == NULL)
        quicly_ranges_init(&h->ranges);
    if (quicly_ranges_add(&h->ranges, at, at + 1) != 0) {
        /* never lose evidence of a limitation if the history cannot grow */
        if (h->older.end == 0 || at < h->older.start)
            h->older.start = at;
        if (at >= h->older.end)
            h->older.end = at + 1;
        return;
    }
    if (h->ranges.num_ranges >= 2 * QUICLY_FLEXICAST_SENT_WINDOW - 1)
        compact_lim_history(h, QUICLY_FLEXICAST_SENT_WINDOW);
}

static void record_lim_flags(flexicast_lim_history_t history[2], int64_t at, uint32_t flags)
{
    if (at <= 0)
        return;
    if (flags & QUICLY_FLEXICAST_SAMPLE_APP_LIMITED)
        record_lim_time(history, at);
    if (flags & QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED)
        record_lim_time(history + 1, at);
}

/* both ends of the delivery sample are inclusive */
static int limitation_overlaps(const flexicast_lim_history_t *h, uint64_t start, uint64_t end)
{
    if (start < h->older.end && end >= h->older.start)
        return 1;
    size_t i = lim_range_index(&h->ranges, start);
    return i != h->ranges.num_ranges && h->ranges.ranges[i].start <= end;
}

static void inactive_list_push(quicly_flexicast_flow_t *flow, size_t index)
{
    quicly_flexicast_member_t *member = flow->members + index;
    member->inactive_prev = flow->inactive_tail;
    member->inactive_next = FLEXICAST_NO_SLOT;
    if (flow->inactive_tail != FLEXICAST_NO_SLOT)
        flow->members[flow->inactive_tail].inactive_next = (uint32_t)index;
    else
        flow->inactive_head = (uint32_t)index;
    flow->inactive_tail = (uint32_t)index;
}

static void inactive_list_unlink(quicly_flexicast_flow_t *flow, size_t index)
{
    quicly_flexicast_member_t *member = flow->members + index;
    if (member->inactive_prev != FLEXICAST_NO_SLOT)
        flow->members[member->inactive_prev].inactive_next = member->inactive_next;
    else if (flow->inactive_head == (uint32_t)index)
        flow->inactive_head = member->inactive_next;
    if (member->inactive_next != FLEXICAST_NO_SLOT)
        flow->members[member->inactive_next].inactive_prev = member->inactive_prev;
    else if (flow->inactive_tail == (uint32_t)index)
        flow->inactive_tail = member->inactive_prev;
    member->inactive_prev = member->inactive_next = FLEXICAST_NO_SLOT;
}

static void record_ecn_unreported_retirement(quicly_flexicast_member_t *member, uint64_t start_pn, uint64_t end_pn)
{
    if (start_pn >= end_pn)
        return;
    if (member->ecn_unreported_retired.ranges == NULL)
        quicly_ranges_init(&member->ecn_unreported_retired);
    (void)quicly_ranges_add(&member->ecn_unreported_retired, start_pn, end_pn);
    if (member->ecn_unreported_retired.num_ranges > 64) {
        quicly_ranges_drop_by_range_indices(&member->ecn_unreported_retired, 0, member->ecn_unreported_retired.num_ranges - 64);
    }
}

static uint64_t count_ecn_unreported_overlap(const quicly_ranges_t *retired, uint64_t lo, uint64_t hi_excl)
{
    uint64_t count = 0;
    if (lo >= hi_excl)
        return 0;
    for (size_t i = 0; i != retired->num_ranges; ++i) {
        if (retired->ranges[i].end <= lo)
            continue;
        if (retired->ranges[i].start >= hi_excl)
            break;
        uint64_t s = retired->ranges[i].start > lo ? retired->ranges[i].start : lo;
        uint64_t e = retired->ranges[i].end < hi_excl ? retired->ranges[i].end : hi_excl;
        count += e - s;
    }
    return count;
}

static void set_member_active(quicly_flexicast_flow_t *flow, size_t member_index, int active)
{
    uint64_t *word = flow->active_member_words + member_index / 64;
    uint64_t bit = UINT64_C(1) << (member_index % 64);
    if (active)
        *word |= bit;
    else
        *word &= ~bit;
}

static void free_submission_groups(flexicast_submission_group_t *group)
{
    if (group != NULL) {
        free_submission_groups(group->child[0]);
        free_submission_groups(group->child[1]);
        free(group);
    }
}

static void clear_sent_blocks(quicly_flexicast_flow_t *flow)
{
    flow->num_submission_groups = 0;
    for (size_t i = 0; i != FLEXICAST_SENT_BLOCK_COUNT; ++i) {
        if (flow->sent[i] != NULL) {
            for (size_t p = 0; p != FLEXICAST_SENT_BLOCK_SIZE; ++p)
                free_submission_groups(flow->sent[i]->packets[p].sparse_groups);
            free(flow->sent[i]->shared);
            free(flow->sent[i]);
            flow->sent[i] = NULL;
        }
    }
}

static void free_sender_state(quicly_flexicast_flow_t *flow)
{
    if (flow->members != NULL) {
        for (size_t i = 0; i != flow->member_slot_watermark; ++i)
            dispose_member_ranges(flow->members + i);
    }
    dispose_limitations(flow->lim_times);
    flexicast_member_map_dispose(&flow->member_map);
    if (flow->sent != NULL) {
        clear_sent_blocks(flow);
        free(flow->sent);
        flow->sent = NULL;
    }
    free(flow->members);
    flow->members = NULL;
    free(flow->free_member_slots);
    flow->free_member_slots = NULL;
    free(flow->active_member_words);
    flow->active_member_words = NULL;
    free(flow->submissions);
    flow->submissions = NULL;
    flow->member_capacity = 0;
    flow->member_word_count = 0;
    flow->num_free_member_slots = 0;
    flow->member_slot_watermark = 0;
    flow->num_members = 0;
    flow->inactive_head = FLEXICAST_NO_SLOT;
    flow->inactive_tail = FLEXICAST_NO_SLOT;
    flow->submission_capacity = 0;
    flow->num_submissions = 0;
}

static int grow_sent_member_words(quicly_flexicast_flow_t *flow, size_t words)
{
    flexicast_sent_block_t *blocks[FLEXICAST_SENT_BLOCK_COUNT] = {0};
    for (size_t i = 0; i != FLEXICAST_SENT_BLOCK_COUNT; ++i) {
        flexicast_sent_block_t *old = flow->sent[i];
        if (old == NULL)
            continue;
        if ((blocks[i] = calloc(1, sent_block_size(words))) == NULL) {
            for (size_t j = 0; j != i; ++j)
                free(blocks[j]);
            return QUICLY_FLEXICAST_ERROR_NO_MEMORY;
        }
        memcpy(blocks[i], old, sizeof(*old));
        for (size_t p = 0; p != FLEXICAST_SENT_MEMBER_ROWS * FLEXICAST_SENT_BLOCK_SIZE; ++p)
            memcpy(blocks[i]->pending + p * words, old->pending + p * flow->member_word_count,
                   flow->member_word_count * sizeof(*old->pending));
    }
    /* The new block headers now own the shared clocks. */
    for (size_t i = 0; i != FLEXICAST_SENT_BLOCK_COUNT; ++i)
        free(flow->sent[i]);
    memcpy(flow->sent, blocks, sizeof(blocks));
    return QUICLY_FLEXICAST_OK;
}

static int grow_flow_members(quicly_flexicast_flow_t *flow)
{
    size_t old_capacity = flow->member_capacity, capacity = old_capacity != 0 ? old_capacity * 2 : 8;
    if (capacity > flow->max_members)
        capacity = flow->max_members;
    size_t old_words = flow->member_word_count, words = (capacity + 63) / 64;
    quicly_flexicast_member_t *members = calloc(capacity, sizeof(*members));
    uint32_t *free_slots = malloc(capacity * sizeof(*free_slots));
    uint64_t *active = words != old_words ? calloc(words, sizeof(*active)) : flow->active_member_words;
    if (members == NULL || free_slots == NULL || active == NULL || flexicast_member_map_reserve(&flow->member_map, capacity) != 0 ||
        (words != old_words && grow_sent_member_words(flow, words) != QUICLY_FLEXICAST_OK)) {
        free(members);
        free(free_slots);
        if (words != old_words)
            free(active);
        return QUICLY_FLEXICAST_ERROR_NO_MEMORY;
    }

    for (size_t i = 0; i != flow->member_slot_watermark; ++i) {
        members[i] = flow->members[i];
        if (members[i].ecn_unreported_retired.ranges == &flow->members[i].ecn_unreported_retired._initial)
            members[i].ecn_unreported_retired.ranges = &members[i].ecn_unreported_retired._initial;
        for (size_t j = 0; j != 2; ++j)
            if (members[i].lim_times[j].ranges.ranges == &flow->members[i].lim_times[j].ranges._initial)
                members[i].lim_times[j].ranges.ranges = &members[i].lim_times[j].ranges._initial;
    }
    /* Push newly allocated slots in reverse order. Repeat attachments still prefer previously freed slots. */
    size_t added = capacity - old_capacity;
    for (size_t i = 0; i != added; ++i)
        free_slots[i] = (uint32_t)(capacity - 1 - i);
    if (flow->num_free_member_slots != 0)
        memcpy(free_slots + added, flow->free_member_slots, flow->num_free_member_slots * sizeof(*free_slots));
    flow->num_free_member_slots += added;
    free(flow->members);
    free(flow->free_member_slots);
    flow->members = members;
    flow->free_member_slots = free_slots;
    flow->member_capacity = capacity;

    if (words != old_words) {
        if (old_words != 0)
            memcpy(active, flow->active_member_words, old_words * sizeof(*active));
        free(flow->active_member_words);
        flow->active_member_words = active;
        flow->member_word_count = words;
    }
    return QUICLY_FLEXICAST_OK;
}

static int ensure_sender_state(quicly_flexicast_flow_t *flow)
{
    if (flow->sent != NULL)
        return QUICLY_FLEXICAST_OK;
    if ((flow->sent = calloc(FLEXICAST_SENT_BLOCK_COUNT, sizeof(*flow->sent))) == NULL)
        return QUICLY_FLEXICAST_ERROR_NO_MEMORY;
    int ret = grow_flow_members(flow);
    if (ret != QUICLY_FLEXICAST_OK)
        free_sender_state(flow);
    return ret;
}

static void dispose_cipher(ptls_cipher_context_t **hp, ptls_aead_context_t **aead)
{
    if (*hp != NULL) {
        ptls_cipher_free(*hp);
        *hp = NULL;
    }
    if (*aead != NULL) {
        ptls_aead_free(*aead);
        *aead = NULL;
    }
}

static int has_flexicast_aead_parameters(const ptls_aead_algorithm_t *aead)
{
    return aead != NULL && aead->tag_size == QUICLY_AEAD_TAG_SIZE && aead->iv_size == 12 && aead->ctr_cipher != NULL &&
           aead->ctr_cipher->iv_size == 16;
}

static int has_flexicast_cipher_contexts(const quicly_crypto_engine_t *engine, const ptls_cipher_context_t *hp,
                                         const ptls_aead_context_t *aead, int is_enc)
{
    if (engine == NULL || hp == NULL || hp->algo == NULL || hp->algo->iv_size != 16 || aead == NULL ||
        !has_flexicast_aead_parameters(aead->algo))
        return 0;
    if (is_enc && engine->encrypt_packet == quicly_default_crypto_engine.encrypt_packet && hp->algo != aead->algo->ctr_cipher)
        return 0;
    return 1;
}

static int get_aead_limits(const quicly_flexicast_config_t *config, uint64_t *packets, uint64_t *failures, uint64_t *attempts)
{
    const ptls_aead_algorithm_t *aead = config->cipher_suite->aead;
    if (!has_flexicast_aead_parameters(aead) || aead->confidentiality_limit == 0 || aead->integrity_limit == 0)
        return 0;
    /* RFC 9001 section 6.6 limits */
    switch (config->cipher_suite->id) {
    case PTLS_CIPHER_SUITE_AES_128_GCM_SHA256:
    case PTLS_CIPHER_SUITE_AES_256_GCM_SHA384:
        *packets = UINT64_C(1) << 23;
        *failures = UINT64_C(1) << 52;
        break;
    case PTLS_CIPHER_SUITE_CHACHA20_POLY1305_SHA256:
        *packets = PTLS_QUICINT_MAX + UINT64_C(1);
        *failures = UINT64_C(1) << 36;
        break;
    case 0x1304: /* TLS_AES_128_CCM_SHA256 */
        *packets = *failures = UINT64_C(2965820);
        break;
    default:
        return 0;
    }
    if (*packets > aead->confidentiality_limit)
        *packets = aead->confidentiality_limit;
    if (*failures > aead->integrity_limit)
        *failures = aead->integrity_limit;
    *attempts = *failures;
    if (config->max_decryption_attempts > *attempts || config->max_packets_per_key > *packets ||
        config->max_authentication_failures > *failures)
        return 0;
    if (config->max_decryption_attempts != 0)
        *attempts = config->max_decryption_attempts;
    if (config->max_packets_per_key != 0)
        *packets = config->max_packets_per_key;
    if (config->max_authentication_failures != 0)
        *failures = config->max_authentication_failures;
    return 1;
}

int quicly_flexicast_flow_create(quicly_flexicast_flow_t **flow, const quicly_flexicast_config_t *config)
{
    quicly_flexicast_flow_t *new_flow;
    uint64_t max_packets_per_key, max_authentication_failures, max_decryption_attempts;
    size_t max_members;
    int ret;

    if (flow == NULL || config == NULL || !quicly_flexicast_flow_id_is_valid(&config->flow_id) ||
        config->first_packet_number > PTLS_QUICINT_MAX || config->packet_reordering_threshold >= QUICLY_FLEXICAST_SENT_WINDOW ||
        config->cipher_suite == NULL || config->cipher_suite->hash == NULL || config->cipher_suite->hash->create == NULL ||
        config->cipher_suite->hash->digest_size == 0 || config->cipher_suite->hash->digest_size > PTLS_MAX_DIGEST_SIZE ||
        config->cipher_suite->aead == NULL || config->crypto_engine == NULL || config->crypto_engine->setup_cipher == NULL ||
        config->crypto_engine->encrypt_packet == NULL || config->traffic_secret.base == NULL ||
        config->traffic_secret.len != config->cipher_suite->hash->digest_size ||
        config->max_packet_size > QUICLY_FLEXICAST_MAX_PACKET_SIZE ||
        (config->max_packet_size != 0 && config->max_packet_size < QUICLY_FLEXICAST_DEFAULT_MAX_PACKET_SIZE))
        return QUICLY_FLEXICAST_ERROR_INVALID;
    if (config->cc != NULL && (config->cc->type == NULL || config->cc->bound_flow != NULL))
        return QUICLY_FLEXICAST_ERROR_INVALID;
    if (!get_aead_limits(config, &max_packets_per_key, &max_authentication_failures, &max_decryption_attempts))
        return QUICLY_FLEXICAST_ERROR_INVALID;
    max_members = config->max_members != 0 ? config->max_members : QUICLY_FLEXICAST_DEFAULT_MAX_MEMBERS;
    if (max_members > QUICLY_FLEXICAST_HARD_MAX_MEMBERS || (config->cc != NULL && config->cc->config.maximum_members < max_members))
        return QUICLY_FLEXICAST_ERROR_MEMBER_LIMIT;
    *flow = NULL;
    if ((new_flow = calloc(1, sizeof(*new_flow))) == NULL)
        return QUICLY_FLEXICAST_ERROR_NO_MEMORY;
    new_flow->flow_id = config->flow_id;
    new_flow->cipher_suite = config->cipher_suite;
    new_flow->egress.crypto_engine = config->crypto_engine;
    new_flow->egress.crypto_conn = config->crypto_conn;
    new_flow->crypto.max_packets_per_key = max_packets_per_key;
    new_flow->crypto.max_authentication_failures = max_authentication_failures;
    new_flow->crypto.max_decryption_attempts = max_decryption_attempts;
    new_flow->max_packet_size = config->max_packet_size != 0 ? config->max_packet_size : QUICLY_FLEXICAST_DEFAULT_MAX_PACKET_SIZE;
    new_flow->packet_reordering_threshold = config->packet_reordering_threshold != 0 ? config->packet_reordering_threshold : 3;
    new_flow->max_members = max_members;
    new_flow->inactive_head = FLEXICAST_NO_SLOT;
    new_flow->inactive_tail = FLEXICAST_NO_SLOT;
    uint32_t ack_delay_msec = config->ack_delay_msec != 0 ? config->ack_delay_msec : QUICLY_LOCAL_MAX_ACK_DELAY;
    if (ack_delay_msec > QUICLY_LOCAL_MAX_ACK_DELAY)
        ack_delay_msec = QUICLY_LOCAL_MAX_ACK_DELAY;
    new_flow->received.ack_delay_msec = ack_delay_msec;
    new_flow->received.ack_frequency = config->ack_frequency != 0 ? config->ack_frequency : QUICLY_FLEXICAST_DEFAULT_ACK_FREQUENCY;
    quicly_ranges_init(&new_flow->received.ack_ranges);

    new_flow->cc = config->cc;
    if (new_flow->cc != NULL)
        new_flow->cc->bound_flow = new_flow;
    if ((ret = quicly_flexicast_flow_rekey(new_flow, config->traffic_secret, config->first_packet_number, config->now)) != 0) {
        quicly_flexicast_flow_free(new_flow);
        return ret;
    }
    *flow = new_flow;
    return QUICLY_FLEXICAST_OK;
}

int quicly_flexicast_flow_has_sender_state(const quicly_flexicast_flow_t *flow)
{
    return flow != NULL && flow->sent != NULL;
}

int quicly_flexicast_get_crypto_usage(const quicly_flexicast_flow_t *flow, quicly_flexicast_crypto_usage_t *usage)
{
    if (flow == NULL || usage == NULL || !flow->crypto.has_key)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    *usage = (quicly_flexicast_crypto_usage_t){.encrypted_packets = flow->crypto.encrypted_packets,
                                               .max_packets_per_key = flow->crypto.max_packets_per_key,
                                               .decryption_attempts = flow->crypto.decryption_attempts,
                                               .max_decryption_attempts = flow->crypto.max_decryption_attempts,
                                               .authentication_failures = flow->crypto.authentication_failures,
                                               .max_authentication_failures = flow->crypto.max_authentication_failures};
    return QUICLY_FLEXICAST_OK;
}

int quicly_flexicast_set_decryption_attempts(quicly_flexicast_flow_t *flow, uint64_t attempts)
{
    if (flow == NULL || !flow->crypto.has_key || attempts < flow->crypto.decryption_attempts ||
        attempts > flow->crypto.max_decryption_attempts)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    flow->crypto.decryption_attempts = attempts;
    return QUICLY_FLEXICAST_OK;
}

int quicly_flexicast_check_receive_floor(const quicly_flexicast_flow_t *flow, uint64_t next_unallocated)
{
    return flow == NULL || next_unallocated > PTLS_QUICINT_MAX || next_unallocated < flow->first_packet_number ||
                   next_unallocated < flow->received.bootstrap_floor || flow->received.initialized
               ? QUICLY_FLEXICAST_ERROR_INVALID
               : QUICLY_FLEXICAST_OK;
}

int quicly_flexicast_install_receive_floor(quicly_flexicast_flow_t *flow, uint64_t next_unallocated)
{
    int ret = quicly_flexicast_check_receive_floor(flow, next_unallocated);
    if (ret != QUICLY_FLEXICAST_OK)
        return ret;
    flow->received.bootstrap_floor = next_unallocated;
    flow->received.history_lower_bound = next_unallocated;
    return QUICLY_FLEXICAST_OK;
}

static void suspend_member_in_cc(quicly_flexicast_flow_t *flow, quicly_flexicast_member_t *member, int64_t now)
{
    quicly_flexicast_cc_on_member_suspended(flow->cc, member->stats.member_id, now);
    /* controllers without a suspend callback receive a removal instead */
    member->cc_registered = flow->cc != NULL && flow->cc->type->on_member_suspended != NULL;
}

static void remove_member_from_cc(quicly_flexicast_flow_t *flow, quicly_flexicast_member_t *member, int64_t now)
{
    if (member->cc_registered) {
        member->cc_registered = 0;
        quicly_flexicast_cc_on_member_removed(flow->cc, member->stats.member_id, now);
    }
}

int quicly_flexicast_flow_rekey(quicly_flexicast_flow_t *flow, ptls_iovec_t traffic_secret, uint64_t first_packet_number,
                                int64_t now)
{
    ptls_cipher_context_t *egress_hp = NULL, *ingress_hp = NULL;
    ptls_aead_context_t *egress_aead = NULL, *ingress_aead = NULL;
    uint8_t secret_hash[PTLS_MAX_DIGEST_SIZE];
    size_t digest_size;
    int same_secret = 0;

    if (flow == NULL || traffic_secret.base == NULL || traffic_secret.len != flow->cipher_suite->hash->digest_size ||
        first_packet_number > PTLS_QUICINT_MAX)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    digest_size = flow->cipher_suite->hash->digest_size;
    if (flow->crypto.authentication_failures >= flow->crypto.max_authentication_failures)
        return QUICLY_FLEXICAST_ERROR_AEAD_LIMIT_REACHED;
    /* keep packet numbers unique across rekeys to avoid AEAD nonce reuse */
    if (flow->crypto.has_key &&
        (first_packet_number < flow->next_packet_number || first_packet_number < flow->received.bootstrap_floor ||
         (flow->received.initialized && first_packet_number <= flow->received.largest)))
        return QUICLY_FLEXICAST_ERROR_INVALID;
    if (ptls_calc_hash(flow->cipher_suite->hash, secret_hash, traffic_secret.base, traffic_secret.len) != 0)
        return QUICLY_FLEXICAST_ERROR_NO_MEMORY;
    int ret = QUICLY_FLEXICAST_ERROR_CRYPTO;
    if (flow->crypto.has_key && ptls_mem_equal(flow->crypto.secret_hash, secret_hash, digest_size)) {
        same_secret = 1;
        if (flow->crypto.encrypted_packets >= flow->crypto.max_packets_per_key) {
            ret = QUICLY_FLEXICAST_ERROR_KEY_UPDATE_REQUIRED;
            goto Exit;
        }
        if (flow->crypto.decryption_attempts >= flow->crypto.max_decryption_attempts) {
            ret = QUICLY_FLEXICAST_ERROR_AEAD_LIMIT_REACHED;
            goto Exit;
        }
    } else {
        for (size_t i = 0; i != flow->crypto.num_retired_hashes; ++i) {
            if (ptls_mem_equal(flow->crypto.retired_hashes[i], secret_hash, digest_size)) {
                ret = QUICLY_FLEXICAST_ERROR_KEY_UPDATE_REQUIRED;
                goto Exit;
            }
        }
        if (flow->crypto.has_key && flow->crypto.num_retired_hashes >= MAX_RETIRED_SECRETS) {
            ret = QUICLY_FLEXICAST_ERROR_STATE_EXHAUSTION;
            goto Exit;
        }
        if (flow->crypto.has_key && flow->crypto.num_retired_hashes == flow->crypto.retired_hash_capacity) {
            size_t new_cap = flow->crypto.retired_hash_capacity != 0 ? flow->crypto.retired_hash_capacity * 2 : 8;
            if (new_cap > MAX_RETIRED_SECRETS)
                new_cap = MAX_RETIRED_SECRETS;
            uint8_t (*new_hashes)[PTLS_MAX_DIGEST_SIZE] = realloc(flow->crypto.retired_hashes, new_cap * sizeof(*new_hashes));
            if (new_hashes == NULL) {
                ret = QUICLY_FLEXICAST_ERROR_NO_MEMORY;
                goto Exit;
            }
            flow->crypto.retired_hashes = new_hashes;
            flow->crypto.retired_hash_capacity = new_cap;
        }
    }
    if (flow->egress.crypto_engine->setup_cipher(flow->egress.crypto_engine, flow->egress.crypto_conn, QUICLY_EPOCH_1RTT, 1,
                                                 &egress_hp, &egress_aead, flow->cipher_suite->aead, flow->cipher_suite->hash,
                                                 traffic_secret.base) != 0 ||
        !has_flexicast_cipher_contexts(flow->egress.crypto_engine, egress_hp, egress_aead, 1))
        goto Exit;
    if (flow->egress.crypto_engine->setup_cipher(flow->egress.crypto_engine, flow->egress.crypto_conn, QUICLY_EPOCH_1RTT, 0,
                                                 &ingress_hp, &ingress_aead, flow->cipher_suite->aead, flow->cipher_suite->hash,
                                                 traffic_secret.base) != 0 ||
        !has_flexicast_cipher_contexts(flow->egress.crypto_engine, ingress_hp, ingress_aead, 0))
        goto Exit;

    dispose_cipher(&flow->egress.header_protection, &flow->egress.aead);
    dispose_cipher(&flow->ingress.header_protection, &flow->ingress.aead);
    flow->egress.header_protection = egress_hp;
    flow->egress.aead = egress_aead;
    flow->ingress.header_protection = ingress_hp;
    flow->ingress.aead = ingress_aead;
    egress_hp = ingress_hp = NULL;
    egress_aead = ingress_aead = NULL;
    if (!same_secret) {
        if (flow->crypto.has_key)
            memcpy(flow->crypto.retired_hashes[flow->crypto.num_retired_hashes++], flow->crypto.secret_hash, digest_size);
        memcpy(flow->crypto.secret_hash, secret_hash, digest_size);
        flow->crypto.encrypted_packets = 0;
        flow->crypto.decryption_attempts = 0;
    }
    flow->crypto.has_key = 1;
    flow->first_packet_number = first_packet_number;
    flow->next_packet_number = first_packet_number;
    flow->suspend_epoch = 1;
    flow->received.history_lower_bound = first_packet_number;
    flow->received.bootstrap_floor = first_packet_number;
    flow->received.largest = 0;
    flow->received.mask = 0;
    flow->received.initialized = 0;
    flow->received.ack_ranges.num_ranges = 0;
    flow->received.ack_eliciting_since_ack = 0;
    flow->received.ack_ranges_since_ack = 0;
    flow->received.ack_frames_sent = 0;
    flow->received.ack_pending_since = 0;
    flow->received.largest_received_at = 0;
    if (flow->sent != NULL) {
        clear_sent_blocks(flow);
        dispose_limitations(flow->lim_times);
        if (flow->submissions != NULL && flow->num_submissions != 0)
            memset(flow->submissions, 0, flow->submission_capacity * sizeof(*flow->submissions));
        flow->num_submissions = 0;
        memset(flow->active_member_words, 0, flow->member_word_count * sizeof(*flow->active_member_words));
        flow->num_members = 0;
        flow->inactive_head = FLEXICAST_NO_SLOT;
        flow->inactive_tail = FLEXICAST_NO_SLOT;
        for (size_t i = 0; i != flow->member_slot_watermark; ++i) {
            if (flow->members[i].stats.member_id == 0)
                continue;
            if (flow->members[i].active)
                suspend_member_in_cc(flow, &flow->members[i], now);
            flow->members[i].active = 0;
            flow->members[i].inactive_prev = flow->members[i].inactive_next = FLEXICAST_NO_SLOT;
            inactive_list_push(flow, i);
            flow->members[i].loss_cursor = first_packet_number;
            flow->members[i].cc_pending_cursor = first_packet_number;
            flow->members[i].path_sample_floor = first_packet_number;
            flow->members[i].active_since_pn = first_packet_number;
            flow->members[i].suspended_at_pn = first_packet_number;
            flow->members[i].excluded_packets = 0;
            flow->members[i].retired_packets = 0;
            flow->members[i].next_lim_prune = 0;
            dispose_member_ranges(flow->members + i);
            flow->members[i].stats.largest_acknowledged = 0;
            flow->members[i].stats.last_feedback_at = 0;
            flow->members[i].rate_sample = (flexicast_delivery_sample_t){0};
            flow->members[i].published_rate_sample = (flexicast_delivery_sample_t){0};
            flow->members[i].rate_sample_epoch = 0;
            flow->members[i].has_rtt_sample = 0;
            /* ECN counters accumulate monotonically across FC_KEY rotations */
        }
    }
    /* preserve learned path rates and reset controller liveness on rekey */
    quicly_flexicast_cc_on_epoch_reset(flow->cc, now);
    ret = QUICLY_FLEXICAST_OK;

Exit:
    ptls_clear_memory(secret_hash, sizeof(secret_hash));
    dispose_cipher(&egress_hp, &egress_aead);
    dispose_cipher(&ingress_hp, &ingress_aead);
    return ret;
}

void quicly_flexicast_flow_free(quicly_flexicast_flow_t *flow)
{
    if (flow == NULL)
        return;
    if (flow->cc != NULL) {
        if (flow->members != NULL) {
            for (size_t i = 0; i != flow->member_slot_watermark; ++i)
                remove_member_from_cc(flow, &flow->members[i], 0);
        }
        quicly_flexicast_cc_on_epoch_reset(flow->cc, 0);
        if (flow->cc->bound_flow == flow)
            flow->cc->bound_flow = NULL;
    }
    quicly_ranges_clear(&flow->received.ack_ranges);
    dispose_cipher(&flow->egress.header_protection, &flow->egress.aead);
    dispose_cipher(&flow->ingress.header_protection, &flow->ingress.aead);
    free_sender_state(flow);
    if (flow->crypto.retired_hashes != NULL) {
        ptls_clear_memory(flow->crypto.retired_hashes, flow->crypto.num_retired_hashes * sizeof(*flow->crypto.retired_hashes));
        free(flow->crypto.retired_hashes);
    }
    ptls_clear_memory(flow->crypto.secret_hash, sizeof(flow->crypto.secret_hash));
    free(flow);
}

const quicly_flexicast_flow_id_t *quicly_flexicast_get_flow_id(const quicly_flexicast_flow_t *flow)
{
    return flow != NULL ? &flow->flow_id : NULL;
}

uint64_t quicly_flexicast_get_next_packet_number(const quicly_flexicast_flow_t *flow)
{
    return flow != NULL ? flow->next_packet_number : 0;
}

uint64_t quicly_flexicast_get_total_packets_sent(const quicly_flexicast_flow_t *flow)
{
    return flow != NULL ? flow->total_packets_sent : 0;
}

static int find_member(const quicly_flexicast_flow_t *flow, uint64_t member_id)
{
    if (flow->members == NULL)
        return -1;
    int index = flexicast_member_map_find(&flow->member_map, member_id);
    return index >= 0 && flow->members[index].active ? index : -1;
}

static int find_known_member(const quicly_flexicast_flow_t *flow, uint64_t member_id)
{
    if (flow->members == NULL)
        return -1;
    return flexicast_member_map_find(&flow->member_map, member_id);
}

static uint64_t sent_window_start(const quicly_flexicast_flow_t *flow)
{
    return flow->next_packet_number - flow->first_packet_number > QUICLY_FLEXICAST_SENT_WINDOW
               ? flow->next_packet_number - QUICLY_FLEXICAST_SENT_WINDOW
               : flow->first_packet_number;
}

static void clear_member_pending_slots(quicly_flexicast_flow_t *flow, size_t member_index, uint64_t from_pn)
{
    uint64_t window_start = sent_window_start(flow);
    if (from_pn < window_start)
        from_pn = window_start;
    for (uint64_t cursor = from_pn; cursor < flow->next_packet_number; ++cursor) {
        quicly_flexicast_sent_t *sent = get_sent(flow, cursor);
        if (sent != NULL && sent->pending_count != 0 && sent->packet_number == cursor)
            (void)sent_clear_member(flow, sent, member_index);
    }
}

static const quicly_flexicast_sent_t *advance_member_pending_cursor(quicly_flexicast_flow_t *flow, size_t member_index)
{
    quicly_flexicast_member_t *member = flow->members + member_index;
    if (member_pending_packets(flow, member) == 0) {
        member->cc_pending_cursor = flow->next_packet_number;
        return NULL;
    }
    uint64_t cursor = member->cc_pending_cursor;
    uint64_t floor = sent_window_start(flow);
    if (floor < member->path_sample_floor)
        floor = member->path_sample_floor;
    if (cursor < floor)
        cursor = floor;
    while (cursor < flow->next_packet_number) {
        const quicly_flexicast_sent_t *sent = get_sent(flow, cursor);
        if (sent != NULL && sent->pending_count != 0 && sent->packet_number == cursor &&
            sent_has_member(flow, sent, member_index)) {
            member->cc_pending_cursor = cursor;
            return sent;
        }
        ++cursor;
    }
    member->cc_pending_cursor = flow->next_packet_number;
    return NULL;
}

static void compute_member_cc_pending(quicly_flexicast_flow_t *flow, size_t member_index, int *has_pending, uint64_t *oldest_pn,
                                      int64_t *oldest_sent_at)
{
    const quicly_flexicast_sent_t *sent = advance_member_pending_cursor(flow, member_index);
    *has_pending = sent != NULL;
    *oldest_pn = sent != NULL ? sent->packet_number : 0;
    *oldest_sent_at = 0;
    /* Zero keeps queued/group clocks under the controller's group timestamp tracking. */
    if (sent != NULL && sent_submission_state(flow, sent, member_index) != SUBMISSION_GROUP) {
        quicly_flexicast_send_context_t context;
        *oldest_sent_at = get_submission_context(flow, sent, member_index, &context);
    }
}

static void sync_member_cc_pending(quicly_flexicast_flow_t *flow, size_t member_index, int64_t now)
{
    quicly_flexicast_member_t *member = flow->members + member_index;
    int has_pending;
    uint64_t oldest_pn;
    int64_t oldest_sent_at;
    if (!member->active || flow->cc == NULL)
        return;
    compute_member_cc_pending(flow, member_index, &has_pending, &oldest_pn, &oldest_sent_at);
    quicly_flexicast_cc_on_member_pending_updated(flow->cc, member->stats.member_id, has_pending, oldest_pn, oldest_sent_at, now);
}

static void deactivate_member(quicly_flexicast_flow_t *flow, size_t index)
{
    quicly_flexicast_member_t *member = flow->members + index;
    member->active = 0;
    member->suspended_at_pn = flow->next_packet_number;
    set_member_active(flow, index, 0);
    --flow->num_members;
    ++flow->suspend_epoch;
    inactive_list_push(flow, index);
}

static void reactivate_member(quicly_flexicast_flow_t *flow, size_t index)
{
    quicly_flexicast_member_t *member = flow->members + index;
    inactive_list_unlink(flow, index);
    member->excluded_packets += flow->next_packet_number - member->suspended_at_pn;
    member->active_since_pn = flow->next_packet_number;
    member->active = 1;
    set_member_active(flow, index, 1);
    ++flow->num_members;
}

int quicly_flexicast_attach_with_ecn_history(quicly_flexicast_flow_t *flow, uint64_t member_id, uint64_t membership_start_sent,
                                             int64_t now)
{
    int index, ret;
    if (flow == NULL || member_id == 0)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    if ((ret = ensure_sender_state(flow)) != QUICLY_FLEXICAST_OK)
        return ret;
    index = find_known_member(flow, member_id);
    if (index >= 0) {
        if (!flow->members[index].active) {
            if (quicly_flexicast_cc_on_member_added(flow->cc, member_id, now) != 0)
                return QUICLY_FLEXICAST_ERROR_MEMBER_LIMIT;
            flow->members[index].cc_registered = flow->cc != NULL;
            reactivate_member(flow, (size_t)index);
            sync_member_cc_pending(flow, (size_t)index, now);
        }
        return QUICLY_FLEXICAST_OK;
    }
    /* only the ECN allowance includes packets received between FC_KEY and LISTEN;
     * delivery obligations and sampling cursors still start at this attachment */
    if (membership_start_sent > flow->total_packets_sent)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    if (flow->num_members >= flow->max_members)
        return QUICLY_FLEXICAST_ERROR_MEMBER_LIMIT;
    if (flow->num_free_member_slots == 0 && flow->member_capacity < flow->max_members &&
        (ret = grow_flow_members(flow)) != QUICLY_FLEXICAST_OK)
        return ret;
    if (flow->num_free_member_slots != 0) {
        if (quicly_flexicast_cc_on_member_added(flow->cc, member_id, now) != 0)
            return QUICLY_FLEXICAST_ERROR_MEMBER_LIMIT;
        index = (int)flow->free_member_slots[--flow->num_free_member_slots];
    } else {
        /* reclaim the oldest inactive suspended slot (FIFO) */
        uint32_t reclaimed = flow->inactive_head;
        if (reclaimed == FLEXICAST_NO_SLOT)
            return QUICLY_FLEXICAST_ERROR_MEMBER_LIMIT;
        inactive_list_unlink(flow, reclaimed);
        uint64_t old_id = flow->members[reclaimed].stats.member_id;
        uint64_t old_cursor = flow->members[reclaimed].loss_cursor;
        remove_member_from_cc(flow, &flow->members[reclaimed], now);
        flexicast_member_map_remove(&flow->member_map, old_id);
        clear_member_pending_slots(flow, reclaimed, old_cursor);
        dispose_member_ranges(flow->members + reclaimed);
        memset(&flow->members[reclaimed], 0, sizeof(flow->members[reclaimed]));
        if (quicly_flexicast_cc_on_member_added(flow->cc, member_id, now) != 0) {
            flow->free_member_slots[flow->num_free_member_slots++] = reclaimed;
            return QUICLY_FLEXICAST_ERROR_MEMBER_LIMIT;
        }
        index = (int)reclaimed;
    }
    if ((size_t)index + 1 > flow->member_slot_watermark)
        flow->member_slot_watermark = (size_t)index + 1;
    flow->members[index].stats.member_id = member_id;
    flow->members[index].cc_registered = flow->cc != NULL;
    flow->members[index].loss_cursor = flow->next_packet_number;
    flow->members[index].cc_pending_cursor = flow->next_packet_number;
    flow->members[index].path_sample_floor = flow->first_packet_number;
    flow->members[index].active_since_pn = flow->next_packet_number;
    flow->members[index].suspended_at_pn = flow->next_packet_number;
    flow->members[index].excluded_packets = flow->next_packet_number - flow->first_packet_number;
    flow->members[index].retired_packets = 0;
    flow->members[index].membership_start_sent = membership_start_sent;
    flow->members[index].inactive_prev = FLEXICAST_NO_SLOT;
    flow->members[index].inactive_next = FLEXICAST_NO_SLOT;
    flow->members[index].active = 1;
    flexicast_member_map_set(&flow->member_map, member_id, (size_t)index);
    set_member_active(flow, (size_t)index, 1);
    ++flow->num_members;
    return QUICLY_FLEXICAST_OK;
}

int quicly_flexicast_attach_at(quicly_flexicast_flow_t *flow, uint64_t member_id, uint64_t first_receive_pn, int64_t now)
{
    if (flow == NULL || first_receive_pn < flow->first_packet_number || first_receive_pn > flow->next_packet_number ||
        flow->next_packet_number - first_receive_pn > flow->total_packets_sent)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    return quicly_flexicast_attach_with_ecn_history(flow, member_id,
                                                    flow->total_packets_sent - (flow->next_packet_number - first_receive_pn), now);
}

int quicly_flexicast_attach(quicly_flexicast_flow_t *flow, uint64_t member_id, int64_t now)
{
    return quicly_flexicast_attach_at(flow, member_id, flow != NULL ? flow->next_packet_number : 0, now);
}

int quicly_flexicast_detach(quicly_flexicast_flow_t *flow, uint64_t member_id, int64_t now)
{
    int member_index;
    uint64_t old_cursor;
    if (flow == NULL || member_id == 0)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    if ((member_index = find_known_member(flow, member_id)) < 0)
        return QUICLY_FLEXICAST_ERROR_NOT_FOUND;
    remove_member_from_cc(flow, &flow->members[member_index], now);
    if (flow->members[member_index].active) {
        set_member_active(flow, (size_t)member_index, 0);
        --flow->num_members;
    } else {
        inactive_list_unlink(flow, (size_t)member_index);
    }
    old_cursor = flow->members[member_index].loss_cursor;
    flexicast_member_map_remove(&flow->member_map, member_id);
    clear_member_pending_slots(flow, (size_t)member_index, old_cursor);
    dispose_member_ranges(flow->members + member_index);
    memset(&flow->members[member_index], 0, sizeof(flow->members[member_index]));
    flow->free_member_slots[flow->num_free_member_slots++] = (uint32_t)member_index;
    return QUICLY_FLEXICAST_OK;
}

size_t quicly_flexicast_num_members(const quicly_flexicast_flow_t *flow)
{
    return flow != NULL ? flow->num_members : 0;
}

int quicly_flexicast_get_member_stats(const quicly_flexicast_flow_t *flow, uint64_t member_id,
                                      quicly_flexicast_member_stats_t *stats)
{
    int member_index;
    if (flow == NULL || stats == NULL || (member_index = find_known_member(flow, member_id)) < 0)
        return QUICLY_FLEXICAST_ERROR_NOT_FOUND;
    *stats = flow->members[member_index].stats;
    return QUICLY_FLEXICAST_OK;
}

size_t quicly_flexicast_datagram_packet_size(const quicly_flexicast_egress_t *egress, const quicly_flexicast_flow_id_t *flow_id,
                                             size_t packet_number_length, size_t payload_size)
{
    if (!quicly_flexicast_flow_id_is_valid(flow_id) || (packet_number_length != 2 && packet_number_length != QUICLY_MAX_PN_SIZE) ||
        payload_size > QUICLY_FLEXICAST_MAX_DATAGRAM_SIZE || egress == NULL || egress->crypto_engine == NULL ||
        egress->crypto_engine->encrypt_packet == NULL ||
        !has_flexicast_cipher_contexts(egress->crypto_engine, egress->header_protection, egress->aead, 1))
        return 0;
    size_t pn_offset = 1 + flow_id->len;
    size_t size = pn_offset + packet_number_length + quicly_datagram_frame_capacity(ptls_iovec_init(NULL, payload_size)) +
                  QUICLY_AEAD_TAG_SIZE;
    if (size > QUICLY_FLEXICAST_MAX_PACKET_SIZE || size - pn_offset - QUICLY_MAX_PN_SIZE < egress->header_protection->algo->iv_size)
        return 0;
    return size;
}

static void encode_datagram_packet(const quicly_flexicast_egress_t *egress, const quicly_flexicast_flow_id_t *flow_id,
                                   uint64_t packet_number, size_t packet_number_length, ptls_iovec_t payload, uint8_t *packet,
                                   size_t packet_size)
{
    packet[0] = QUICLY_QUIC_BIT | (packet_number_length - 1);
    memcpy(packet + 1, flow_id->bytes, flow_id->len);
    size_t pn_offset = 1 + flow_id->len;
    if (packet_number_length == QUICLY_MAX_PN_SIZE) {
        quicly_encode32(packet + pn_offset, (uint32_t)packet_number);
    } else {
        quicly_encode16(packet + pn_offset, (uint16_t)packet_number);
    }
    size_t payload_from = pn_offset + packet_number_length;
    quicly_encode_datagram_frame(packet + payload_from, payload);
    egress->crypto_engine->encrypt_packet(egress->crypto_engine, egress->crypto_conn, egress->header_protection, egress->aead,
                                          ptls_iovec_init(packet, packet_size), 0, payload_from, packet_number, 0);
}

int quicly_flexicast_encode_datagram_packet(const quicly_flexicast_egress_t *egress, const quicly_flexicast_flow_id_t *flow_id,
                                            uint64_t packet_number, size_t packet_number_length, ptls_iovec_t payload,
                                            uint8_t *packet, size_t packet_capacity, size_t *packet_size)
{
    if (packet == NULL || packet_size == NULL || (payload.len != 0 && payload.base == NULL) || packet_number > PTLS_QUICINT_MAX)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    size_t size = quicly_flexicast_datagram_packet_size(egress, flow_id, packet_number_length, payload.len);
    if (size == 0 || size > packet_capacity)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    encode_datagram_packet(egress, flow_id, packet_number, packet_number_length, payload, packet, size);
    *packet_size = size;
    return QUICLY_FLEXICAST_OK;
}

size_t quicly_flexicast_datagram_size(const quicly_flexicast_flow_t *flow, size_t payload_size)
{
    if (flow == NULL)
        return 0;
    /* other listeners can advance the flow by more than half a 16-bit PN space between FC_KEY and LISTEN */
    size_t size = quicly_flexicast_datagram_packet_size(&flow->egress, &flow->flow_id, QUICLY_MAX_PN_SIZE, payload_size);
    return size <= flow->max_packet_size ? size : 0;
}

static void prune_member_limitations(quicly_flexicast_flow_t *flow, size_t member_index)
{
    quicly_flexicast_member_t *member = flow->members + member_index;
    if (member->lim_times[0].ranges.num_ranges <= 4 && member->lim_times[1].ranges.num_ranges <= 4)
        return;
    int64_t oldest = member->rate_sample.sent_at_start;
    if (member_pending_packets(flow, member) != 0) {
        if (member->lim_prune_blocked_pn != 0) {
            uint64_t pn = member->lim_prune_blocked_pn - 1;
            const quicly_flexicast_sent_t *sent = get_sent(flow, pn);
            if (pn >= member->path_sample_floor && sent != NULL && sent->packet_number == pn &&
                sent_has_member(flow, sent, member_index)) {
                quicly_flexicast_send_context_t context;
                if (get_submission_context(flow, sent, member_index, &context) <= 0 ||
                    (sent->queued_at <= 0 && sent_submission_state(flow, sent, member_index) == SUBMISSION_GROUP))
                    return;
            }
            /* Retry immediately when the unresolved obligation retires or its
             * first explicit clock arrives, independent of the batching phase. */
            member->lim_prune_blocked_pn = 0;
            member->next_lim_prune = member->retired_packets;
        }
        if (member->next_lim_prune == 0)
            member->next_lim_prune = member->retired_packets + member_index % FLEXICAST_SENT_BLOCK_SIZE;
        if (member->retired_packets < member->next_lim_prune)
            return;
        /* Resolve a few blocks at a time. Include retirements past the target
         * so a large ACK cannot advance the window faster than the cache warms. */
        uint64_t scan_budget = 4 * FLEXICAST_SENT_BLOCK_SIZE + (member->retired_packets - member->next_lim_prune);
        member->next_lim_prune = member->retired_packets + FLEXICAST_SENT_BLOCK_SIZE;
        /* This cursor is also needed with caller-owned pacing, where controller
         * synchronization does not advance it. */
        advance_member_pending_cursor(flow, member_index);
        uint64_t cursor = member->cc_pending_cursor;
        while (cursor < flow->next_packet_number) {
            uint64_t first = cursor, end = cursor + FLEXICAST_SENT_BLOCK_SIZE - cursor % FLEXICAST_SENT_BLOCK_SIZE;
            int complete = cursor % FLEXICAST_SENT_BLOCK_SIZE == 0 && end <= flow->next_packet_number;
            flexicast_sent_block_t *block = flow->sent[sent_block_index(cursor)];
            if (complete && block->earliest_at <= 0 && member->lim_bounds == NULL)
                member->lim_bounds = calloc(FLEXICAST_SENT_BLOCK_COUNT, sizeof(*member->lim_bounds));
            flexicast_lim_bound_t *bound = member->lim_bounds != NULL ? member->lim_bounds + sent_block_index(cursor) : NULL;
            int64_t earliest = 0;
            if (complete && block->earliest_at > 0) {
                earliest = block->earliest_at;
                cursor = end;
            } else if (complete && bound != NULL && bound->first_pn_plus_one == cursor + 1 &&
                       bound->revision == block->lim_revision) {
                earliest = bound->earliest_at;
                cursor = end;
            } else {
                if (end > flow->next_packet_number)
                    end = flow->next_packet_number;
                if (end - cursor > scan_budget) {
                    member->next_lim_prune = member->retired_packets;
                    return;
                }
                scan_budget -= end - cursor;
                for (; cursor < end; ++cursor) {
                    const quicly_flexicast_sent_t *sent = get_sent(flow, cursor);
                    if (sent == NULL || sent->packet_number != cursor || sent->pending_count == 0 ||
                        !sent_has_member(flow, sent, member_index))
                        continue;
                    quicly_flexicast_send_context_t context;
                    int64_t at = get_submission_context(flow, sent, member_index, &context);
                    /* Group clocks without queue times can still be replaced by
                     * a late first report. Preserve all reachable gaps. */
                    if (at <= 0 || (sent->queued_at <= 0 && sent_submission_state(flow, sent, member_index) == SUBMISSION_GROUP)) {
                        member->lim_prune_blocked_pn = cursor + 1;
                        return;
                    }
                    if (sent->queued_at > 0 && at > sent->queued_at)
                        at = sent->queued_at;
                    if (earliest <= 0 || at < earliest)
                        earliest = at;
                }
                if (complete && bound != NULL)
                    *bound = (flexicast_lim_bound_t){first + 1, block->lim_revision, earliest};
            }
            if (earliest > 0 && (oldest <= 0 || earliest < oldest))
                oldest = earliest;
        }
    } else {
        member->lim_prune_blocked_pn = 0;
    }
    for (size_t i = 0; i != 2; ++i) {
        flexicast_lim_history_t *h = member->lim_times + i;
        if (h->ranges.num_ranges <= 4)
            continue;
        /* keep the preceding window as well so small clock corrections preserve exact gaps */
        uint64_t floor = oldest > 64 ? ((uint64_t)oldest & ~UINT64_C(63)) - 64 : 0;
        size_t n = oldest > 0 ? lim_range_index(&h->ranges, floor) : h->ranges.num_ranges;
        if (n > h->ranges.num_ranges - 4)
            n = h->ranges.num_ranges - 4;
        if (n == 0)
            continue;
        compact_lim_history(h, n);
        if (h->ranges.ranges != &h->ranges._initial && h->ranges.capacity > 4 && h->ranges.num_ranges <= h->ranges.capacity / 4) {
            size_t capacity = h->ranges.capacity / 2;
            while (capacity > 4 && h->ranges.num_ranges <= capacity / 4)
                capacity /= 2;
            quicly_range_t *ranges = realloc(h->ranges.ranges, capacity * sizeof(*ranges));
            if (ranges != NULL) {
                h->ranges.ranges = ranges;
                h->ranges.capacity = capacity;
            }
        }
    }
}

static void retire_inactive_slot_obligations(quicly_flexicast_flow_t *flow, quicly_flexicast_sent_t *sent, int64_t now)
{
    size_t word_limit = (flow->member_slot_watermark + 63) / 64;
    uint64_t *words = sent_member_words(flow, sent);
    for (size_t wi = 0; wi < word_limit && sent->pending_count != 0; ++wi) {
        uint64_t w = words[wi];
        while (w != 0) {
#if defined(__GNUC__) || defined(__clang__)
            unsigned bit_idx = (unsigned)__builtin_ctzll(w);
#else
            unsigned bit_idx = 0;
            uint64_t low = w & (~w + 1);
            while ((low >> bit_idx) > 1)
                ++bit_idx;
#endif
            w &= w - 1;
            size_t slot = wi * 64 + bit_idx;
            if (slot >= flow->member_slot_watermark)
                continue;
            quicly_flexicast_member_t *m = flow->members + slot;
            if (m->stats.member_id == 0 || !m->active || sent->packet_number < m->active_since_pn ||
                sent->packet_number < m->path_sample_floor) {
                if (sent_clear_member(flow, sent, slot) && m->stats.member_id != 0) {
                    prune_member_limitations(flow, slot);
                    ++m->stats.lost_packets;
                    m->stats.lost_bytes += sent->packet_size;
                    record_ecn_unreported_retirement(m, sent->packet_number, sent->packet_number + 1);
                    if (m->loss_cursor <= sent->packet_number)
                        m->loss_cursor = sent->packet_number + 1;
                    sync_member_cc_pending(flow, slot, now);
                }
            }
        }
    }
}

int quicly_flexicast_send_datagram(quicly_flexicast_flow_t *flow, ptls_iovec_t payload, uint8_t *packet, size_t packet_capacity,
                                   size_t *packet_size, uint64_t *packet_number, int64_t now)
{
    if (flow == NULL || packet == NULL || packet_size == NULL || packet_number == NULL ||
        (payload.len != 0 && payload.base == NULL) || payload.len > QUICLY_FLEXICAST_MAX_DATAGRAM_SIZE ||
        flow->next_packet_number > PTLS_QUICINT_MAX)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    if (flow->crypto.authentication_failures >= flow->crypto.max_authentication_failures)
        return QUICLY_FLEXICAST_ERROR_AEAD_LIMIT_REACHED;
    if (flow->num_members == 0)
        return QUICLY_FLEXICAST_ERROR_NO_MEMBERS;
    if (flow->crypto.encrypted_packets >= flow->crypto.max_packets_per_key)
        return QUICLY_FLEXICAST_ERROR_KEY_UPDATE_REQUIRED;
    size_t required = quicly_flexicast_datagram_size(flow, payload.len);
    if (required == 0 || required > packet_capacity)
        return QUICLY_FLEXICAST_ERROR_INVALID;

    uint64_t pn = flow->next_packet_number;
    flexicast_sent_block_t **block = &flow->sent[sent_block_index(pn)];
    if (*block == NULL && (*block = calloc(1, sent_block_size(flow->member_word_count))) == NULL)
        return QUICLY_FLEXICAST_ERROR_NO_MEMORY;
    quicly_flexicast_sent_t *sent = &(*block)->packets[pn % FLEXICAST_SENT_BLOCK_SIZE];
    if (sent->pending_count != 0 && sent->packet_number != pn) {
        if (sent->checked_suspend_epoch != flow->suspend_epoch) {
            retire_inactive_slot_obligations(flow, sent, now);
            sent->checked_suspend_epoch = flow->suspend_epoch;
        }
        if (sent->pending_count != 0)
            return QUICLY_FLEXICAST_ERROR_SEND_WINDOW;
    }

    encode_datagram_packet(&flow->egress, &flow->flow_id, pn, QUICLY_MAX_PN_SIZE, payload, packet, required);
    ++flow->crypto.encrypted_packets;

    size_t active_words = (flow->member_slot_watermark + 63) / 64;
    size_t offset = pn % FLEXICAST_SENT_BLOCK_SIZE;
    sent->packet_number = pn;
    sent->checked_suspend_epoch = flow->suspend_epoch;
    memcpy(sent_member_words(flow, sent), flow->active_member_words, active_words * sizeof(*flow->active_member_words));
    sent->pending_count = (uint32_t)flow->num_members;
    assert(sent->sparse_groups == NULL);
    (*block)->deferred_swaps &= ~(UINT64_C(1) << offset);
    if ((*block)->shared != NULL)
        memset((*block)->shared[offset], 0, sizeof((*block)->shared[offset]));
    sent->packet_size = required;
    sent->queued_at = sent->sent_at = now;
    if (offset == 0 || now < (*block)->earliest_at)
        (*block)->earliest_at = now;
    sent->context = (quicly_flexicast_send_context_t){0};
    for (size_t i = 0; i != SUBMISSION_BITS; ++i)
        memset(sent_submission_words(flow, sent) + i * FLEXICAST_SENT_BLOCK_SIZE * flow->member_word_count, 0,
               flow->member_word_count * sizeof(uint64_t));
    ++flow->next_packet_number;
    ++flow->total_packets_sent;
    quicly_flexicast_cc_on_packet_sent(flow->cc, pn, required, now);
    *packet_size = required;
    *packet_number = pn;
    return QUICLY_FLEXICAST_OK;
}

static int same_send_context(const quicly_flexicast_send_context_t *a, const quicly_flexicast_send_context_t *b)
{
    return a->pacing_rate_bytes_per_second == b->pacing_rate_bytes_per_second && a->physical_fanout == b->physical_fanout &&
           a->flags == b->flags;
}

static uint64_t submission_mask(quicly_flexicast_flow_t *flow, const quicly_flexicast_sent_t *sent, size_t wi, unsigned state)
{
    const uint64_t *words = sent_submission_words(flow, sent) + wi;
    uint64_t mask = UINT64_MAX;
    for (size_t i = 0; i != SUBMISSION_BITS; ++i) {
        uint64_t bits = words[i * FLEXICAST_SENT_BLOCK_SIZE * flow->member_word_count];
        mask &= (state & (1U << i)) ? bits : ~bits;
    }
    return mask;
}

/* Move exactly the selected value's owners; no scan of unrelated exceptions. */
static void share_matching_submissions(quicly_flexicast_flow_t *flow, quicly_flexicast_sent_t *sent,
                                       flexicast_shared_submission_t *slot, int64_t at,
                                       const quicly_flexicast_send_context_t *context)
{
    flexicast_submission_group_t *group;
    while ((group = find_submission_group(sent, at, context)) != NULL)
        set_submission_state(flow, sent, group->first_member_plus_one - 1, SUBMISSION_SHARED(slot - sent_shared(flow, sent)));
}

/* Count the incoming report once and reserve the displaced group before
 * changing any ownership. */
static int replace_shared_submission(quicly_flexicast_flow_t *flow, quicly_flexicast_sent_t *sent,
                                     flexicast_shared_submission_t *slot, size_t member_index, int64_t now,
                                     const quicly_flexicast_send_context_t *context, int force)
{
    flexicast_submission_group_t *group = find_submission_group(sent, now, context);
    if (group == NULL)
        return 0;
    const flexicast_submission_t *incoming =
        member_index != SIZE_MAX ? find_submission(flow, sent->packet_number, member_index) : NULL;
    unsigned state = SUBMISSION_SHARED(slot - sent_shared(flow, sent));
    size_t displaced_count = slot->count - (member_index != SIZE_MAX && sent_submission_state(flow, sent, member_index) == state);
    size_t count = group->count + (member_index != SIZE_MAX && (incoming == NULL || incoming->group != group));
    if (count <= displaced_count)
        return 0;
    /* Trading two large groups on every one-member lead is quadratic. Keep
     * near-ties stable until an explicit clock would otherwise be dropped. */
    if (!force && count - displaced_count < displaced_count / SUBMISSION_SWAP_DIVISOR) {
        if (member_index == SIZE_MAX)
            flow->sent[sent_block_index(sent->packet_number)]->deferred_swaps |=
                UINT64_C(1) << (sent->packet_number % FLEXICAST_SENT_BLOCK_SIZE);
        return 0;
    }

    flexicast_submission_group_t *displaced = NULL;
    if (displaced_count != 0 && find_submission_group(sent, slot->submitted_at, &slot->context) == NULL) {
        if ((displaced = calloc(1, sizeof(*displaced))) == NULL)
            return 0;
        displaced->submitted_at = slot->submitted_at;
        displaced->context = slot->context;
        sent->sparse_groups = change_submission_group(sent->sparse_groups, displaced);
    }

    uint64_t owners[(QUICLY_FLEXICAST_HARD_MAX_MEMBERS + 63) / 64];
    size_t words = (flow->member_slot_watermark + 63) / 64;
    for (size_t wi = 0; wi != words; ++wi)
        owners[wi] = submission_mask(flow, sent, wi, state);
    share_matching_submissions(flow, sent, slot, now, context);
    for (size_t wi = 0; wi != words; ++wi) {
        for (uint64_t bits = owners[wi]; bits != 0; bits &= bits - 1) {
            size_t owner = wi * 64 + __builtin_ctzll(bits);
            if (owner == member_index)
                continue;
            int saved = save_submission(flow, sent, owner, slot->submitted_at, &slot->context);
            assert(saved); /* matches freed at least as many entries; group is reserved */
            (void)saved;
            set_submission_state(flow, sent, owner, SUBMISSION_SPARSE);
        }
    }
    slot->submitted_at = now;
    slot->context = *context;
    if (member_index != SIZE_MAX)
        set_submission_state(flow, sent, member_index, state);
    return 1;
}

static void rebalance_submissions(quicly_flexicast_flow_t *flow, quicly_flexicast_sent_t *sent, int force)
{
    flexicast_shared_submission_t *shared = sent_shared(flow, sent);
    for (size_t attempt = 0; shared != NULL && attempt != SUBMISSION_SHARED_SLOTS; ++attempt) {
        flexicast_submission_group_t *group = largest_submission_group(sent);
        flexicast_shared_submission_t *least = shared;
        for (size_t i = 1; i != SUBMISSION_SHARED_SLOTS; ++i)
            if (shared[i].count < least->count)
                least = shared + i;
        if (group == NULL || group->count <= least->count)
            break;
        /* The source group is freed as its last owner joins the shared slot. */
        int64_t at = group->submitted_at;
        quicly_flexicast_send_context_t context = group->context;
        if (!replace_shared_submission(flow, sent, least, SIZE_MAX, at, &context, force))
            break;
    }
}

static void submission_top_count(uint32_t top[SUBMISSION_SHARED_SLOTS], uint32_t count)
{
    for (size_t i = 0; i != SUBMISSION_SHARED_SLOTS; ++i) {
        if (count > top[i]) {
            uint32_t prev = top[i];
            top[i] = count;
            count = prev;
        }
    }
}

static void submission_top_groups(const flexicast_submission_group_t *group, uint32_t top[SUBMISSION_SHARED_SLOTS])
{
    if (group == NULL || group->maximum <= top[SUBMISSION_SHARED_SLOTS - 1])
        return;
    submission_top_count(top, group->count);
    unsigned first = group->child[1] != NULL && (group->child[0] == NULL || group->child[1]->maximum > group->child[0]->maximum);
    submission_top_groups(group->child[first], top);
    submission_top_groups(group->child[!first], top);
}

/* The best assignment shares the three largest groups. A new owner of
 * a group tied for the last slot adds one to that optimal coverage. */
static size_t submission_savings(quicly_flexicast_flow_t *flow, quicly_flexicast_sent_t *sent,
                                 const flexicast_submission_group_t *incoming)
{
    flexicast_shared_submission_t *shared = sent_shared(flow, sent);
    if (shared == NULL || sent->sparse_groups == NULL)
        return 0;
    uint32_t top[SUBMISSION_SHARED_SLOTS] = {0};
    size_t shared_count = 0;
    for (size_t i = 0; i != SUBMISSION_SHARED_SLOTS; ++i) {
        submission_top_count(top, shared[i].count);
        shared_count += shared[i].count;
    }
    submission_top_groups(sent->sparse_groups, top);
    size_t best_count = incoming != NULL && incoming->count >= top[SUBMISSION_SHARED_SLOTS - 1];
    for (size_t i = 0; i != SUBMISSION_SHARED_SLOTS; ++i)
        best_count += top[i];
    return best_count - shared_count;
}

/* The spare owner indices represent deferred savings, not extra distinct
 * clocks. Count every profitable exchange before forcing any near-tie. */
static int submission_can_borrow(quicly_flexicast_flow_t *flow, quicly_flexicast_sent_t *current,
                                 const flexicast_submission_group_t *incoming)
{
    if (flow->num_submissions >= MAX_SUBMISSION_OWNERS ||
        (incoming == NULL && flow->num_submission_groups >= MAX_SUBMISSION_TIMESTAMPS))
        return 0;
    size_t needed = flow->num_submissions + 1 - MAX_SUBMISSION_TIMESTAMPS;
    size_t savings = submission_savings(flow, current, incoming);
    if (savings >= needed)
        return 1;
    for (size_t i = 0; i != FLEXICAST_SENT_BLOCK_COUNT; ++i) {
        flexicast_sent_block_t *block = flow->sent[i];
        if (block == NULL)
            continue;
        for (uint64_t bits = block->deferred_swaps; bits != 0; bits &= bits - 1) {
            size_t offset = __builtin_ctzll(bits);
            quicly_flexicast_sent_t *sent = block->packets + offset;
            if (sent == current)
                continue;
            /* Retirements can erase a lead. Stop revisiting that packet
             * until a later rebalance defers another exchange. */
            size_t gain = submission_savings(flow, sent, NULL);
            if (gain == 0)
                block->deferred_swaps &= ~(UINT64_C(1) << offset);
            savings += gain;
            if (savings >= needed)
                return 1;
        }
    }
    return 0;
}

static void save_sparse_submission(quicly_flexicast_flow_t *flow, quicly_flexicast_sent_t *sent, size_t member_index, int64_t now,
                                   const quicly_flexicast_send_context_t *context)
{
    /* Only recoverable near-ties may borrow indices. Real owner pressure
     * still forces exchanges before allocating a new sparse record. */
    int need_record =
        flow->num_submissions >= MAX_SUBMISSION_TIMESTAMPS && find_submission(flow, sent->packet_number, member_index) == NULL;
    /* Account for the departing shared owner before measuring savings. */
    if (need_record)
        set_submission_state(flow, sent, member_index, SUBMISSION_GROUP);
    int borrow = need_record && submission_can_borrow(flow, sent, find_submission_group(sent, now, context));
    if (need_record && !borrow) {
        rebalance_submissions(flow, sent, 1);
        /* Recovery may have promoted the incoming clock itself. */
        flexicast_shared_submission_t *shared = sent_shared(flow, sent);
        for (size_t i = 0; shared != NULL && i != SUBMISSION_SHARED_SLOTS; ++i) {
            if (shared[i].count != 0 && shared[i].submitted_at == now && same_send_context(context, &shared[i].context)) {
                set_submission_state(flow, sent, member_index, SUBMISSION_SHARED(i));
                return;
            }
        }
        /* A packet elsewhere in the window may be holding the last few free
         * records. Recheck each deferred candidate once using its current owners. */
        for (size_t i = 0; i < FLEXICAST_SENT_BLOCK_COUNT && flow->num_submissions >= MAX_SUBMISSION_TIMESTAMPS; ++i) {
            flexicast_sent_block_t *block = flow->sent[i];
            if (block == NULL)
                continue;
            while (block->deferred_swaps != 0 && flow->num_submissions >= MAX_SUBMISSION_TIMESTAMPS) {
                size_t offset = __builtin_ctzll(block->deferred_swaps);
                block->deferred_swaps &= block->deferred_swaps - 1;
                rebalance_submissions(flow, block->packets + offset, 1);
            }
        }
    }
    unsigned state = SUBMISSION_SPARSE;
    if ((need_record && !borrow && flow->num_submissions >= MAX_SUBMISSION_TIMESTAMPS) ||
        !save_submission(flow, sent, member_index, now, context)) {
        /* A failed correction must discard the previous explicit value too. */
        set_submission_state(flow, sent, member_index, SUBMISSION_GROUP);
        flow->sent[sent_block_index(sent->packet_number)]->earliest_at = 0;
        state |= context->flags & (QUICLY_FLEXICAST_SAMPLE_APP_LIMITED | QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED);
    }
    set_submission_state(flow, sent, member_index, state);
}

static void save_member_submission(quicly_flexicast_flow_t *flow, quicly_flexicast_sent_t *sent, size_t member_index, int64_t now,
                                   const quicly_flexicast_send_context_t *context)
{
    flexicast_sent_block_t *block = flow->sent[sent_block_index(sent->packet_number)];
    if (block->shared == NULL && (block->shared = calloc(FLEXICAST_SENT_BLOCK_SIZE, sizeof(*block->shared))) == NULL) {
        save_sparse_submission(flow, sent, member_index, now, context);
        return;
    }
    flexicast_shared_submission_t *shared = sent_shared(flow, sent);
    unsigned old = sent_submission_state(flow, sent, member_index);
    flexicast_shared_submission_t *released =
        old != SUBMISSION_GROUP && !(old & SUBMISSION_SPARSE) ? shared + SUBMISSION_SLOT(old) : NULL;

    /* Explicit clocks survive later changes to the group clock. */
    flexicast_shared_submission_t *available = NULL, *least = shared;
    for (size_t i = 0; i != SUBMISSION_SHARED_SLOTS; ++i) {
        flexicast_shared_submission_t *slot = shared + i;
        if (slot->count != 0 && slot->submitted_at == now && same_send_context(context, &slot->context)) {
            set_submission_state(flow, sent, member_index, SUBMISSION_SHARED(i));
            share_matching_submissions(flow, sent, slot, now, context);
            rebalance_submissions(flow, sent, 0);
            return;
        }
        if (slot->count == 0 || (slot->count == 1 && slot == released))
            available = slot;
        if (slot->count - (slot == released) < least->count - (least == released))
            least = slot;
    }
    if (available != NULL) {
        available->submitted_at = now;
        available->context = *context;
        set_submission_state(flow, sent, member_index, SUBMISSION_SHARED(available - shared));
        share_matching_submissions(flow, sent, available, now, context);
    } else if (!replace_shared_submission(flow, sent, least, member_index, now, context, 0)) {
        save_sparse_submission(flow, sent, member_index, now, context);
    }
    rebalance_submissions(flow, sent, 0);
}

int quicly_flexicast_mark_submitted(quicly_flexicast_flow_t *flow, uint64_t member_id, uint64_t packet_number, int64_t now,
                                    const quicly_flexicast_send_context_t *context)
{
    if (flow == NULL)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    if (flow->sent == NULL)
        return QUICLY_FLEXICAST_ERROR_NOT_FOUND;
    quicly_flexicast_sent_t *sent = get_sent(flow, packet_number);
    if (sent == NULL || sent->pending_count == 0 || sent->packet_number != packet_number)
        return QUICLY_FLEXICAST_ERROR_NOT_FOUND;
    int member_index = member_id != 0 ? find_member(flow, member_id) : -1;
    if (member_id != 0 && (member_index < 0 || !sent_has_member(flow, sent, (size_t)member_index)))
        return QUICLY_FLEXICAST_ERROR_NOT_FOUND;
    quicly_flexicast_send_context_t normalized = context != NULL ? *context : (quicly_flexicast_send_context_t){0};
    if (normalized.pacing_rate_bytes_per_second == 0 || normalized.physical_fanout == 0 || now <= 0)
        normalized.flags &= ~QUICLY_FLEXICAST_SAMPLE_VALID;
    flexicast_sent_block_t *block = flow->sent[sent_block_index(packet_number)];
    if (now < block->earliest_at)
        block->earliest_at = now;
    if (member_id == 0) {
        /* Without a positive queue time the scan stops at any pending group
         * clock. A cached bound therefore uses only individual reports for
         * that packet. Otherwise group clocks are clamped to the queue time. */
        if (sent->queued_at > 0 && sent->sent_at != now && (sent->sent_at < sent->queued_at || now < sent->queued_at))
            ++block->lim_revision;
        sent->sent_at = now;
        sent->context = normalized;
        record_lim_flags(flow->lim_times, now, normalized.flags);
        quicly_flexicast_cc_on_member_pending_updated(flow->cc, 0, now > 0, packet_number, now > 0 ? now : 0, now);
    } else {
        /* A pre-reset packet can still be retired, but its clock and limitations
         * belong to the old path and cannot contribute to new samples. */
        if (packet_number < flow->members[member_index].path_sample_floor)
            return QUICLY_FLEXICAST_OK;
        save_member_submission(flow, sent, (size_t)member_index, now, &normalized);
        /* A cached minimum already includes the positive queue time or an
         * earlier clock. Check the stored value so a failed save invalidates it. */
        if (flow->members[member_index].lim_bounds != NULL) {
            flexicast_lim_bound_t *bound = flow->members[member_index].lim_bounds + sent_block_index(packet_number);
            quicly_flexicast_send_context_t stored;
            if (bound->first_pn_plus_one != 0 &&
                (sent->queued_at <= 0 || get_submission_context(flow, sent, (size_t)member_index, &stored) < sent->queued_at))
                bound->first_pn_plus_one = 0;
        }
        record_lim_flags(flow->members[member_index].lim_times, now, normalized.flags);
        uint64_t min_cur = flow->members[member_index].cc_pending_cursor;
        uint64_t win_start = sent_window_start(flow);
        if (min_cur < win_start)
            min_cur = win_start;
        if (min_cur < flow->members[member_index].path_sample_floor)
            min_cur = flow->members[member_index].path_sample_floor;
        if (packet_number == min_cur)
            sync_member_cc_pending(flow, (size_t)member_index, now);
    }
    return QUICLY_FLEXICAST_OK;
}

static int decode_header(quicly_flexicast_flow_t *flow, uint8_t *packet, size_t packet_size, uint64_t *packet_number,
                         size_t *payload_from)
{
    size_t pn_offset = 1 + flow->flow_id.len, pn_length, i, plaintext_size;
    uint8_t mask[5] = {0};
    uint32_t truncated = 0;
    uint64_t expected;

    if (flow->crypto.authentication_failures >= flow->crypto.max_authentication_failures)
        return QUICLY_FLEXICAST_ERROR_AEAD_LIMIT_REACHED;
    if (packet_size > QUICLY_FLEXICAST_MAX_PACKET_SIZE ||
        packet_size < pn_offset + QUICLY_MAX_PN_SIZE + flow->ingress.header_protection->algo->iv_size ||
        (packet[0] & (QUICLY_LONG_HEADER_BIT | QUICLY_QUIC_BIT)) != QUICLY_QUIC_BIT)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    if (memcmp(packet + 1, flow->flow_id.bytes, flow->flow_id.len) != 0)
        return QUICLY_FLEXICAST_ERROR_WRONG_FLOW;
    if (flow->crypto.decryption_attempts >= flow->crypto.max_decryption_attempts)
        return QUICLY_FLEXICAST_ERROR_AEAD_LIMIT_REACHED;

    ptls_cipher_init(flow->ingress.header_protection, packet + pn_offset + QUICLY_MAX_PN_SIZE);
    ptls_cipher_encrypt(flow->ingress.header_protection, mask, mask, sizeof(mask));
    packet[0] ^= mask[0] & 0x1f;
    pn_length = (packet[0] & 0x3) + 1;
    for (i = 0; i != pn_length; ++i) {
        packet[pn_offset + i] ^= mask[i + 1];
        truncated = (truncated << 8) | packet[pn_offset + i];
    }
    expected = flow->received.initialized ? flow->received.largest + 1 : flow->first_packet_number;
    if (expected < flow->received.bootstrap_floor)
        expected = flow->received.bootstrap_floor;
    *packet_number = quicly_determine_packet_number(truncated, pn_length * 8, expected);
    if (*packet_number > PTLS_QUICINT_MAX)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    *payload_from = pn_offset + pn_length;
    ++flow->crypto.decryption_attempts;
    plaintext_size = ptls_aead_decrypt(flow->ingress.aead, packet + *payload_from, packet + *payload_from,
                                       packet_size - *payload_from, *packet_number, packet, *payload_from);
    if (plaintext_size == SIZE_MAX) {
        if (++flow->crypto.authentication_failures >= flow->crypto.max_authentication_failures ||
            flow->crypto.decryption_attempts >= flow->crypto.max_decryption_attempts)
            return QUICLY_FLEXICAST_ERROR_AEAD_LIMIT_REACHED;
        return QUICLY_FLEXICAST_ERROR_CRYPTO;
    }
    /* check authenticated reserved header bits */
    if ((packet[0] & 0x18) != 0)
        return QUICLY_FLEXICAST_ERROR_PROTOCOL_VIOLATION;
    return (int)plaintext_size;
}

static int is_replayed_packet(const quicly_flexicast_flow_t *flow, uint64_t packet_number)
{
    if (!flow->received.initialized || packet_number > flow->received.largest)
        return 0;
    uint64_t distance = flow->received.largest - packet_number;
    return distance >= QUICLY_FLEXICAST_REPLAY_WINDOW || (flow->received.mask & (UINT64_C(1) << distance)) != 0;
}

static void update_replay_window(quicly_flexicast_flow_t *flow, uint64_t packet_number)
{
    uint64_t distance;
    if (!flow->received.initialized) {
        flow->received.initialized = 1;
        flow->received.largest = packet_number;
        flow->received.mask = 1;
        return;
    }
    if (packet_number > flow->received.largest) {
        distance = packet_number - flow->received.largest;
        flow->received.mask = distance >= QUICLY_FLEXICAST_REPLAY_WINDOW ? 1 : (flow->received.mask << distance) | 1;
        flow->received.largest = packet_number;
        return;
    }
    distance = flow->received.largest - packet_number;
    flow->received.mask |= (uint64_t)1 << distance;
}

static int decode_next_multicast_frame(const uint8_t **src, const uint8_t *end, ptls_iovec_t *payload, int *is_datagram,
                                       int *ack_eliciting)
{
    uint64_t frame_type;
    quicly_datagram_frame_t frame;

    *is_datagram = 0;
    if ((frame_type = quicly_decodev(src, end)) == UINT64_MAX)
        return QUICLY_FLEXICAST_ERROR_FRAME_ENCODING;
    switch (frame_type) {
    case QUICLY_FRAME_TYPE_PADDING:
        return QUICLY_FLEXICAST_OK;
    case QUICLY_FRAME_TYPE_PING:
        *ack_eliciting = 1;
        return QUICLY_FLEXICAST_OK;
    case QUICLY_FRAME_TYPE_DATAGRAM_NOLEN:
    case QUICLY_FRAME_TYPE_DATAGRAM_WITHLEN:
        if (quicly_decode_datagram_frame(frame_type, src, end, &frame) != 0)
            return QUICLY_FLEXICAST_ERROR_FRAME_ENCODING;
        *payload = frame.payload;
        *is_datagram = 1;
        *ack_eliciting = 1;
        return QUICLY_FLEXICAST_OK;
    case QUICLY_FRAME_TYPE_FC_ANNOUNCE:
    case QUICLY_FRAME_TYPE_FC_STATE:
    case QUICLY_FRAME_TYPE_FC_KEY:
    case QUICLY_FRAME_TYPE_PATH_ACK:
    case QUICLY_FRAME_TYPE_PATH_ACK_ECN:
    case QUICLY_FRAME_TYPE_ACK:
    case QUICLY_FRAME_TYPE_ACK_ECN:
        return QUICLY_FLEXICAST_ERROR_PROTOCOL_VIOLATION;
    default:
        return QUICLY_FLEXICAST_ERROR_FRAME_ENCODING;
    }
}

/* validate packet frames before exposing payloads or committing receive state */
static int decode_datagrams(const uint8_t *src, const uint8_t *end, ptls_iovec_t *payloads, size_t capacity, size_t *count,
                            int *ack_eliciting)
{
    ptls_iovec_t payload;
    int ret, is_datagram;

    *count = 0;
    *ack_eliciting = 0;
    if (src == end)
        return QUICLY_FLEXICAST_ERROR_PROTOCOL_VIOLATION;
    while (src != end) {
        if ((ret = decode_next_multicast_frame(&src, end, &payload, &is_datagram, ack_eliciting)) != QUICLY_FLEXICAST_OK)
            return ret;
        if (is_datagram) {
            if (*count < capacity)
                payloads[*count] = payload;
            ++*count;
        }
    }
    return QUICLY_FLEXICAST_OK;
}

static int decrypt_and_check_replay(quicly_flexicast_flow_t *flow, uint8_t *packet, size_t packet_size, uint64_t *packet_number,
                                    const uint8_t **src, const uint8_t **end)
{
    size_t payload_from;
    int plaintext_size = decode_header(flow, packet, packet_size, packet_number, &payload_from);
    if (plaintext_size < 0)
        return plaintext_size;
    /* filter replays after authenticating packet numbers */
    if (*packet_number < flow->first_packet_number || *packet_number < flow->received.bootstrap_floor ||
        is_replayed_packet(flow, *packet_number))
        return QUICLY_FLEXICAST_ERROR_REPLAY;
    *src = packet + payload_from;
    *end = *src + plaintext_size;
    return QUICLY_FLEXICAST_OK;
}

static int commit_received_packet(quicly_flexicast_flow_t *flow, uint64_t packet_number, int ack_eliciting, uint8_t ecn,
                                  int64_t now)
{
    int is_pending_largest = flow->received.ack_ranges.num_ranges == 0 ||
                             packet_number >= flow->received.ack_ranges.ranges[flow->received.ack_ranges.num_ranges - 1].end;
    size_t previous_num_ranges = flow->received.ack_ranges.num_ranges;
    if (quicly_ranges_add(&flow->received.ack_ranges, packet_number, packet_number + 1) != 0)
        return QUICLY_FLEXICAST_ERROR_NO_MEMORY;
    if (flow->received.ack_ranges.num_ranges > previous_num_ranges && flow->received.ack_ranges_since_ack < QUICLY_MAX_ACK_BLOCKS)
        ++flow->received.ack_ranges_since_ack;
    /* bound receive history to the newest ranges */
    if (flow->received.ack_ranges.num_ranges > QUICLY_FLEXICAST_SENT_WINDOW) {
        quicly_ranges_drop_by_range_indices(&flow->received.ack_ranges, 0,
                                            flow->received.ack_ranges.num_ranges - QUICLY_FLEXICAST_SENT_WINDOW);
        flow->received.history_lower_bound = flow->received.ack_ranges.ranges[0].start;
    }
    /* update replay window only after ACK range allocation succeeds */
    update_replay_window(flow, packet_number);
    if (is_pending_largest)
        flow->received.largest_received_at = now;
    if ((ecn &= 3) != 0) {
        size_t index = ecn == 2 ? 0 : ecn == 1 ? 1 : 2;
        if (flow->received.ecn_counts[index] < PTLS_QUICINT_MAX)
            ++flow->received.ecn_counts[index];
    }
    if (ack_eliciting && flow->received.ack_eliciting_since_ack++ == 0)
        flow->received.ack_pending_since = now;
    return QUICLY_FLEXICAST_OK;
}

int quicly_flexicast_receive_packet(quicly_flexicast_flow_t *flow, uint8_t *packet, size_t packet_size,
                                    quicly_flexicast_decrypted_t *decrypted, uint8_t ecn, int64_t now)
{
    const uint8_t *src, *end;
    uint64_t pn;
    size_t count;
    int ret, ack_eliciting;

    if (flow == NULL || packet == NULL || decrypted == NULL)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    if ((ret = decrypt_and_check_replay(flow, packet, packet_size, &pn, &src, &end)) != 0)
        return ret;
    if ((ret = decode_datagrams(src, end, NULL, 0, &count, &ack_eliciting)) != 0)
        return ret;
    if ((ret = commit_received_packet(flow, pn, ack_eliciting, ecn, now)) != 0)
        return ret;
    *decrypted = (quicly_flexicast_decrypted_t){.src = src, .end = end, .packet_number = pn, .num_datagrams = count};
    return QUICLY_FLEXICAST_OK;
}

int quicly_flexicast_next_datagram(quicly_flexicast_decrypted_t *decrypted, ptls_iovec_t *payload)
{
    int ret, is_datagram, ack_eliciting = 0;

    if (decrypted == NULL || payload == NULL || (decrypted->src == NULL && decrypted->end != NULL) ||
        decrypted->src > decrypted->end)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    const uint8_t *src = decrypted->src, *end = decrypted->end;
    while (src != end) {
        if ((ret = decode_next_multicast_frame(&src, end, payload, &is_datagram, &ack_eliciting)) != QUICLY_FLEXICAST_OK)
            return ret;
        if (is_datagram) {
            decrypted->src = src;
            if (decrypted->num_datagrams != 0)
                --decrypted->num_datagrams;
            return 1;
        }
    }
    decrypted->src = src;
    *payload = ptls_iovec_init(NULL, 0);
    return 0;
}

int quicly_flexicast_receive_datagrams(quicly_flexicast_flow_t *flow, uint8_t *packet, size_t packet_size, ptls_iovec_t *payloads,
                                       size_t *num_payloads, uint64_t *packet_number, uint8_t ecn, int64_t now)
{
    const uint8_t *src, *end;
    size_t count, capacity;
    int ret, ack_eliciting;

    if (flow == NULL || packet == NULL || num_payloads == NULL || packet_number == NULL || (payloads == NULL && *num_payloads != 0))
        return QUICLY_FLEXICAST_ERROR_INVALID;
    if ((ret = decrypt_and_check_replay(flow, packet, packet_size, packet_number, &src, &end)) != 0)
        return ret;
    capacity = *num_payloads;
    if ((ret = decode_datagrams(src, end, NULL, 0, &count, &ack_eliciting)) != 0)
        return ret;
    *num_payloads = count;
    if (count > capacity)
        return QUICLY_FLEXICAST_ERROR_BUFFER_TOO_SMALL;
    if (count != 0)
        (void)decode_datagrams(src, end, payloads, capacity, &count, &ack_eliciting);
    return commit_received_packet(flow, *packet_number, ack_eliciting, ecn, now);
}

int quicly_flexicast_set_ack_delay(quicly_flexicast_flow_t *flow, uint64_t ack_delay_msec)
{
    if (flow == NULL)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    flow->received.ack_delay_msec =
        ack_delay_msec > QUICLY_LOCAL_MAX_ACK_DELAY ? QUICLY_LOCAL_MAX_ACK_DELAY : (uint32_t)ack_delay_msec;
    return QUICLY_FLEXICAST_OK;
}

int64_t quicly_flexicast_get_ack_deadline(const quicly_flexicast_flow_t *flow)
{
    if (flow == NULL || flow->received.ack_ranges.num_ranges == 0 || flow->received.ack_eliciting_since_ack == 0)
        return INT64_MAX;
    if (flow->received.ack_frames_sent == 0 || flow->received.ack_eliciting_since_ack >= flow->received.ack_frequency ||
        flow->received.ack_ranges_since_ack >= QUICLY_MAX_ACK_BLOCKS)
        return flow->received.ack_pending_since;
    if (flow->received.ack_pending_since > INT64_MAX - (int64_t)flow->received.ack_delay_msec)
        return INT64_MAX;
    return flow->received.ack_pending_since + (int64_t)flow->received.ack_delay_msec;
}

int quicly_flexicast_ack_is_due(const quicly_flexicast_flow_t *flow, int64_t now)
{
    int64_t deadline = quicly_flexicast_get_ack_deadline(flow);
    if (deadline == INT64_MAX)
        return 0;
    if (flow->received.ack_frames_sent == 0 || flow->received.ack_eliciting_since_ack >= flow->received.ack_frequency ||
        flow->received.ack_ranges_since_ack >= QUICLY_MAX_ACK_BLOCKS)
        return 1;
    return now >= deadline;
}

int quicly_flexicast_encode_pending_ack(quicly_flexicast_flow_t *flow, uint64_t ack_path_id, uint8_t *dst, size_t capacity,
                                        int64_t now, size_t *encoded_size)
{
    uint8_t *end;
    uint64_t ack_delay = 0;
    quicly_ranges_t ranges;
    if (flow == NULL || ack_path_id == 0 || ack_path_id > PTLS_QUICINT_MAX || dst == NULL || encoded_size == NULL ||
        flow->received.ack_ranges.num_ranges == 0 || capacity < 2)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    ranges = flow->received.ack_ranges;
    /* prioritize recent packets when ranges exceed the block limit */
    if (ranges.num_ranges > QUICLY_MAX_ACK_BLOCKS) {
        ranges.ranges += ranges.num_ranges - QUICLY_MAX_ACK_BLOCKS;
        ranges.num_ranges = QUICLY_MAX_ACK_BLOCKS;
    }
    if (now > flow->received.largest_received_at)
        ack_delay = (uint64_t)now - (uint64_t)flow->received.largest_received_at;
    /* scale ACK delay using the local ACK delay exponent */
    const uint64_t units_per_msec = 1000 >> QUICLY_LOCAL_ACK_DELAY_EXPONENT;
    ack_delay = ack_delay > PTLS_QUICINT_MAX / units_per_msec ? PTLS_QUICINT_MAX : ack_delay * units_per_msec;
    if ((end = quicly_encode_path_ack_frame(dst, dst + capacity - 1, ack_path_id, &ranges, flow->received.ecn_counts, ack_delay)) ==
        NULL)
        return QUICLY_FLEXICAST_ERROR_BUFFER_TOO_SMALL;
    *end++ = QUICLY_FRAME_TYPE_PING;
    *encoded_size = (size_t)(end - dst);
    return QUICLY_FLEXICAST_OK;
}

void quicly_flexicast_ack_sent(quicly_flexicast_flow_t *flow)
{
    if (flow == NULL)
        return;
    ++flow->received.ack_frames_sent;
    /* retain only the newest ACK blocks */
    if (flow->received.ack_ranges.num_ranges > QUICLY_MAX_ACK_BLOCKS) {
        quicly_ranges_drop_by_range_indices(&flow->received.ack_ranges, 0,
                                            flow->received.ack_ranges.num_ranges - QUICLY_MAX_ACK_BLOCKS);
        flow->received.history_lower_bound = flow->received.ack_ranges.ranges[0].start;
    }
    flow->received.ack_eliciting_since_ack = 0;
    flow->received.ack_ranges_since_ack = 0;
    flow->received.ack_pending_since = 0;
}

int quicly_flexicast_send_pending_ack(quicly_flexicast_flow_t *flow, quicly_conn_t *conn, int64_t now, int force)
{
    uint64_t ack_delay_msec = 0;
    quicly_error_t err;

    if (flow == NULL || conn == NULL)
        return QUICLY_FLEXICAST_ERROR_PROTOCOL_VIOLATION;
    if (quicly_flexicast_get_ack_deadline(flow) == INT64_MAX || (!force && !quicly_flexicast_ack_is_due(flow, now)))
        return QUICLY_FLEXICAST_OK;
    if (now > flow->received.largest_received_at)
        ack_delay_msec = (uint64_t)now - (uint64_t)flow->received.largest_received_at;
    err = quicly_flexicast_send_path_ack(conn, &flow->flow_id, &flow->received.ack_ranges, flow->received.ecn_counts,
                                         ack_delay_msec, now);
    if (err != 0) {
        if (err == QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION)
            return QUICLY_FLEXICAST_ERROR_PROTOCOL_VIOLATION;
        if (err == QUICLY_ERROR_STATE_EXHAUSTION)
            return QUICLY_FLEXICAST_ERROR_SEND_WINDOW;
        if (err == PTLS_ERROR_NO_MEMORY)
            return QUICLY_FLEXICAST_ERROR_NO_MEMORY;
        return QUICLY_FLEXICAST_ERROR_INVALID;
    }
    quicly_flexicast_ack_sent(flow);
    return QUICLY_FLEXICAST_OK;
}

static uint32_t clamp_msec(uint64_t value)
{
    return value > UINT32_MAX ? UINT32_MAX : (uint32_t)value;
}

static int update_rtt(quicly_flexicast_member_t *member, int64_t submitted_at, int64_t now, uint32_t ack_delay_msec)
{
    quicly_flexicast_member_stats_t *stats = &member->stats;
    uint32_t sample;
    if (now <= 0 || submitted_at <= 0 || now < submitted_at)
        return 0;
    sample = clamp_msec((uint64_t)(now - submitted_at));
    if (!member->has_rtt_baseline || sample < stats->minimum_rtt_msec)
        stats->minimum_rtt_msec = sample;
    if ((uint64_t)sample >= (uint64_t)stats->minimum_rtt_msec + ack_delay_msec)
        sample -= ack_delay_msec;
    stats->latest_rtt_msec = sample;
    /* Keep the rounding residual so repeated small samples can lift a zero estimate. */
    int64_t smoothed = (int64_t)sample * 256;
    if (member->has_rtt_baseline) {
        int64_t previous = (int64_t)stats->smoothed_rtt_msec * 256 + member->smoothed_rtt_fraction;
        smoothed = (previous * 7 + smoothed + 4) / 8;
    }
    stats->smoothed_rtt_msec = (uint32_t)((smoothed + 128) / 256);
    member->smoothed_rtt_fraction = (int8_t)(smoothed - (int64_t)stats->smoothed_rtt_msec * 256);
    member->has_rtt_sample = member->has_rtt_baseline = 1;
    return 1;
}

static void merge_send_context(quicly_flexicast_send_context_t *dst, const quicly_flexicast_send_context_t *src, int first)
{
    if (first) {
        *dst = *src;
        return;
    }
    uint32_t flags = dst->flags | src->flags;
    if (!(dst->flags & QUICLY_FLEXICAST_SAMPLE_VALID) || !(src->flags & QUICLY_FLEXICAST_SAMPLE_VALID))
        flags &= ~QUICLY_FLEXICAST_SAMPLE_VALID;
    if (dst->pacing_rate_bytes_per_second != src->pacing_rate_bytes_per_second || dst->physical_fanout != src->physical_fanout)
        flags = (flags | QUICLY_FLEXICAST_SAMPLE_MIXED) & ~QUICLY_FLEXICAST_SAMPLE_VALID;
    dst->flags = flags;
}

static int acknowledge_packet(quicly_flexicast_flow_t *flow, int member_index, uint64_t packet_number, int64_t now,
                              quicly_flexicast_feedback_t *feedback, flexicast_delivery_sample_t *observation,
                              size_t *num_completed, unsigned flags, size_t *total_acked)
{
    quicly_flexicast_sent_t *sent = get_sent(flow, packet_number);
    quicly_flexicast_member_t *member = flow->members + member_index;
    quicly_flexicast_member_stats_t *stats = &member->stats;

    if (sent == NULL || sent->pending_count == 0 || sent->packet_number != packet_number ||
        !sent_has_member(flow, sent, (size_t)member_index))
        return 0;
    if (packet_number >= member->path_sample_floor) {
        quicly_flexicast_send_context_t context;
        int64_t submitted_at = get_submission_context(flow, sent, (size_t)member_index, &context);
        int timestamp_valid = submitted_at > 0 && now >= submitted_at;
        if (!timestamp_valid)
            context.flags &= ~QUICLY_FLEXICAST_SAMPLE_VALID;
        merge_send_context(&observation->context, &context, observation->bytes == 0);
        observation->timestamps_valid =
            observation->bytes == 0 ? timestamp_valid : observation->timestamps_valid && timestamp_valid;
        if (timestamp_valid && (observation->sent_at_start == 0 || submitted_at < observation->sent_at_start))
            observation->sent_at_start = submitted_at;
        if (timestamp_valid && submitted_at > observation->sent_at_end)
            observation->sent_at_end = submitted_at;
        observation->bytes += sent->packet_size;
        /* exclude pre-reset packets from current-route CC ACK counts */
        ++feedback->acked_packets;
        feedback->acked_bytes += sent->packet_size;
        /* update RTT only for the frame's largest PN */
        if (packet_number == feedback->largest_acknowledged && !(flags & QUICLY_FLEXICAST_ACK_OMIT_RTT) &&
            update_rtt(member, submitted_at, now, feedback->ack_delay_msec))
            feedback->rtt_sample_status = QUICLY_FLEXICAST_RTT_FRESH;
    }
    (void)sent_clear_member(flow, sent, (size_t)member_index);
    ++*total_acked;
    ++stats->delivered_packets;
    stats->delivered_bytes += sent->packet_size;
    if (sent->pending_count == 0)
        ++*num_completed;
    return 1;
}

/* Missing clocks invalidate the rate measurement but leave the known portion of its send interval intact. */
static void record_sample_limitations(const quicly_flexicast_flow_t *flow, quicly_flexicast_member_t *member)
{
    flexicast_delivery_sample_t *bucket = &member->rate_sample;
    if (bucket->sent_at_start <= 0 || bucket->sent_at_end < bucket->sent_at_start)
        return;
    static const uint32_t bits[] = {QUICLY_FLEXICAST_SAMPLE_APP_LIMITED, QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED};
    for (size_t i = 0; i != PTLS_ELEMENTSOF(bits); ++i)
        if (!(bucket->context.flags & bits[i]) &&
            (limitation_overlaps(&flow->lim_times[i], bucket->sent_at_start, bucket->sent_at_end) ||
             limitation_overlaps(&member->lim_times[i], bucket->sent_at_start, bucket->sent_at_end)))
            bucket->context.flags |= bits[i];
}

static void sample_delivery_rate(const quicly_flexicast_flow_t *flow, quicly_flexicast_member_t *member,
                                 const flexicast_delivery_sample_t *observation, int64_t now)
{
    flexicast_delivery_sample_t *bucket = &member->rate_sample;
    if (observation->bytes == 0 || now <= 0)
        return;
    if (bucket->acked_at_end == 0 || now < bucket->acked_at_end) {
        /* use the first ACK to establish the clock without counting its bytes */
        int64_t sent_at = observation->sent_at_end;
        *bucket = (flexicast_delivery_sample_t){.acked_at_start = now,
                                                .acked_at_end = now,
                                                .sent_at_start = sent_at,
                                                .sent_at_end = sent_at,
                                                .next_sent_at = sent_at,
                                                .timestamps_valid = observation->timestamps_valid,
                                                .end_timestamp_valid = observation->timestamps_valid};
        return;
    }
    if (now > bucket->acked_at_end) {
        /* publish only completed receive-time buckets */
        uint64_t elapsed = (uint64_t)(bucket->acked_at_end - bucket->acked_at_start);
        if (elapsed != 0 && bucket->bytes != 0) {
            if (!bucket->timestamps_valid || bucket->sent_at_start <= 0 || bucket->sent_at_end < bucket->sent_at_start) {
                bucket->context.flags &= ~QUICLY_FLEXICAST_SAMPLE_VALID;
            }
            if (bucket->sent_at_start > 0 && bucket->sent_at_end >= bucket->sent_at_start &&
                (uint64_t)(bucket->sent_at_end - bucket->sent_at_start) > elapsed) {
                /* clamp elapsed interval to actual send interval against ACK compression */
                elapsed = (uint64_t)(bucket->sent_at_end - bucket->sent_at_start);
            }
            /* Include submissions reported since the last ACK. */
            record_sample_limitations(flow, member);
            uint64_t bytes = bucket->bytes;
            uint64_t sample = bytes > UINT64_MAX / 1000 ? UINT64_MAX : bytes * 1000 / elapsed;
            bucket->rate = sample;
            member->published_rate_sample = *bucket;
            quicly_flexicast_member_stats_t *stats = &member->stats;
            if (stats->delivery_rate_bytes_per_second == 0)
                stats->delivery_rate_bytes_per_second = sample;
            else
                stats->delivery_rate_bytes_per_second =
                    stats->delivery_rate_bytes_per_second - stats->delivery_rate_bytes_per_second / 8 + sample / 8;
            ++member->rate_sample_epoch;
        }
        /* advance to the next interval boundary */
        int64_t sent_at = bucket->next_sent_at;
        int start_valid = bucket->end_timestamp_valid && sent_at > 0;
        *bucket = (flexicast_delivery_sample_t){.acked_at_start = bucket->acked_at_end,
                                                .acked_at_end = now,
                                                .sent_at_start = sent_at,
                                                .sent_at_end = sent_at,
                                                .timestamps_valid = start_valid,
                                                .end_timestamp_valid = 1};
    }
    merge_send_context(&bucket->context, &observation->context, bucket->bytes == 0);
    bucket->timestamps_valid = bucket->timestamps_valid && observation->timestamps_valid;
    bucket->end_timestamp_valid = bucket->end_timestamp_valid && observation->timestamps_valid;
    /* include send time of reordered older packets */
    if (observation->sent_at_start > 0 && (bucket->sent_at_start == 0 || observation->sent_at_start < bucket->sent_at_start))
        bucket->sent_at_start = observation->sent_at_start;
    if (observation->sent_at_end > bucket->sent_at_end)
        bucket->sent_at_end = observation->sent_at_end;
    if (observation->sent_at_end > bucket->next_sent_at)
        bucket->next_sent_at = observation->sent_at_end;
    bucket->bytes = UINT64_MAX - bucket->bytes < observation->bytes ? UINT64_MAX : bucket->bytes + observation->bytes;
    /* Keep the evidence even if publication is delayed past a history rollover. */
    record_sample_limitations(flow, member);
}

static void finish_feedback(quicly_flexicast_flow_t *flow, int member_index, quicly_flexicast_feedback_t *feedback,
                            const flexicast_delivery_sample_t *observation, unsigned flags, int has_member_event)
{
    quicly_flexicast_member_t *member = flow->members + member_index;
    quicly_flexicast_member_stats_t *stats = &member->stats;
    int has_route_event = feedback->acked_packets != 0 || feedback->lost_packets != 0 || feedback->ecn_ce_count != 0;
    if (!has_member_event && !has_route_event)
        return;
    if (flags & QUICLY_FLEXICAST_ACK_OMIT_DELIVERY_RATE) {
        if (observation->bytes != 0)
            member->rate_sample = (flexicast_delivery_sample_t){0};
    } else {
        sample_delivery_rate(flow, member, observation, feedback->now);
    }
    prune_member_limitations(flow, (size_t)member_index);
    if (feedback->now > 0)
        stats->last_feedback_at = feedback->now;
    feedback->epoch = ++stats->feedback_epoch;
    if (!has_route_event) {
        sync_member_cc_pending(flow, (size_t)member_index, feedback->now);
        return;
    }
    if (feedback->rtt_sample_status != QUICLY_FLEXICAST_RTT_FRESH)
        feedback->rtt_sample_status = QUICLY_FLEXICAST_RTT_STALE;
    feedback->delivered_bytes = stats->delivered_bytes;
    int has_rate_sample = !(flags & QUICLY_FLEXICAST_ACK_OMIT_DELIVERY_RATE) && member->published_rate_sample.acked_at_end != 0;
    feedback->delivery_rate_sample_epoch = has_rate_sample ? member->rate_sample_epoch : 0;
    feedback->delivery_rate_bytes_per_second = has_rate_sample ? member->published_rate_sample.rate : 0;
    feedback->delivery_sample_flags = has_rate_sample ? member->published_rate_sample.context.flags : 0;
    if ((flags & QUICLY_FLEXICAST_ACK_OMIT_RTT) || !member->has_rtt_sample) {
        feedback->latest_rtt_msec = feedback->minimum_rtt_msec = feedback->smoothed_rtt_msec = 0;
    } else {
        feedback->latest_rtt_msec = stats->latest_rtt_msec;
        feedback->minimum_rtt_msec = stats->minimum_rtt_msec;
        feedback->smoothed_rtt_msec = stats->smoothed_rtt_msec;
    }
    if (member->active && flow->cc != NULL) {
        int has_pending;
        uint64_t oldest_pn;
        int64_t oldest_sent_at;
        compute_member_cc_pending(flow, (size_t)member_index, &has_pending, &oldest_pn, &oldest_sent_at);
        feedback->pending_valid = 1;
        feedback->has_pending = (uint8_t)has_pending;
        feedback->oldest_pending_pn = oldest_pn;
        feedback->oldest_pending_sent_at = oldest_sent_at;
        quicly_flexicast_cc_on_feedback(flow->cc, feedback);
    }
}

static size_t retire_loss_range(quicly_flexicast_flow_t *flow, int member_index, uint64_t start_pn, uint64_t end_pn,
                                quicly_flexicast_feedback_t *feedback, size_t *num_completed)
{
    size_t retired = 0;
    for (uint64_t packet_number = start_pn;; ++packet_number) {
        quicly_flexicast_sent_t *sent = get_sent(flow, packet_number);
        if (sent != NULL && sent->pending_count != 0 && sent->packet_number == packet_number &&
            sent_clear_member(flow, sent, (size_t)member_index)) {
            ++retired;
            ++flow->members[member_index].stats.lost_packets;
            flow->members[member_index].stats.lost_bytes += sent->packet_size;
            record_ecn_unreported_retirement(&flow->members[member_index], packet_number, packet_number + 1);
            if (packet_number >= flow->members[member_index].path_sample_floor) {
                ++feedback->lost_packets;
                feedback->lost_bytes += sent->packet_size;
            }
            if (sent->pending_count == 0)
                ++*num_completed;
        }
        if (packet_number == end_pn)
            break;
    }
    return retired;
}

static size_t retire_lost_packets(quicly_flexicast_flow_t *flow, int member_index, uint64_t largest_acknowledged,
                                  quicly_flexicast_feedback_t *feedback, size_t *num_completed)
{
    uint64_t threshold = flow->packet_reordering_threshold;
    uint64_t last_lost, cursor, window_start;
    size_t retired;

    if (largest_acknowledged < threshold)
        return 0;
    last_lost = largest_acknowledged - threshold;
    cursor = flow->members[member_index].loss_cursor;
    window_start = sent_window_start(flow);
    if (cursor < window_start)
        cursor = window_start;
    if (cursor > last_lost)
        return 0;
    retired = retire_loss_range(flow, member_index, cursor, last_lost, feedback, num_completed);
    flow->members[member_index].loss_cursor = last_lost + 1;
    return retired;
}

int quicly_flexicast_ack_packet(quicly_flexicast_flow_t *flow, uint64_t member_id, uint64_t packet_number, int *complete,
                                int64_t now)
{
    quicly_flexicast_feedback_t feedback = {.member_id = member_id, .largest_acknowledged = packet_number, .now = now};
    flexicast_delivery_sample_t observation = {0};
    int member_index;
    size_t num_completed = 0, total_acked = 0, retired_lost;
    quicly_flexicast_sent_t *sent;

    if (flow == NULL || complete == NULL || flow->sent == NULL || (member_index = find_known_member(flow, member_id)) < 0)
        return QUICLY_FLEXICAST_ERROR_NOT_FOUND;
    sent = get_sent(flow, packet_number);
    if (sent == NULL || sent->pending_count == 0 || sent->packet_number != packet_number)
        return QUICLY_FLEXICAST_ERROR_NOT_FOUND;
    if (!sent_has_member(flow, sent, (size_t)member_index))
        return QUICLY_FLEXICAST_ERROR_REPLAY;
    unsigned flags = packet_number < flow->members[member_index].path_sample_floor
                         ? QUICLY_FLEXICAST_ACK_OMIT_RTT | QUICLY_FLEXICAST_ACK_OMIT_DELIVERY_RATE
                         : 0;
    (void)acknowledge_packet(flow, member_index, packet_number, now, &feedback, &observation, &num_completed, flags, &total_acked);
    if (total_acked != 0)
        record_ecn_unreported_retirement(&flow->members[member_index], packet_number, packet_number + 1);
    *complete = num_completed != 0;
    retired_lost = retire_lost_packets(flow, member_index, packet_number, &feedback, &num_completed);
    if (packet_number > flow->members[member_index].stats.largest_acknowledged)
        flow->members[member_index].stats.largest_acknowledged = packet_number;
    finish_feedback(flow, member_index, &feedback, &observation, flags, total_acked != 0 || retired_lost != 0);
    return QUICLY_FLEXICAST_OK;
}

static int validate_ack_frame(const quicly_ack_frame_t *frame)
{
    uint64_t largest;
    if (frame == NULL || frame->num_gaps > QUICLY_ACK_MAX_GAPS)
        return 0;
    largest = frame->largest_acknowledged;
    for (uint64_t i = 0; i <= frame->num_gaps; ++i) {
        uint64_t length = frame->ack_block_lengths[i];
        uint64_t smallest;
        if (length == 0 || length - 1 > largest)
            return 0;
        smallest = largest - (length - 1);
        if (i == frame->num_gaps)
            return smallest == frame->smallest_acknowledged;
        if (frame->gaps[i] >= smallest)
            return 0;
        largest = smallest - frame->gaps[i] - 1;
    }
    return 0;
}

static void acknowledge_range(quicly_flexicast_flow_t *flow, int member_index, uint64_t smallest, uint64_t largest, int64_t now,
                              quicly_flexicast_feedback_t *feedback, flexicast_delivery_sample_t *observation,
                              size_t *num_completed, unsigned flags, size_t *total_acked)
{
    uint64_t window_start;
    if (flow->next_packet_number == flow->first_packet_number)
        return;
    window_start = sent_window_start(flow);
    if (window_start < flow->members[member_index].loss_cursor)
        window_start = flow->members[member_index].loss_cursor;
    if (largest >= flow->next_packet_number)
        largest = flow->next_packet_number - 1;
    if (smallest < window_start)
        smallest = window_start;
    if (smallest > largest)
        return;
    for (uint64_t packet_number = largest;; --packet_number) {
        (void)acknowledge_packet(flow, member_index, packet_number, now, feedback, observation, num_completed, flags, total_acked);
        if (packet_number == smallest)
            break;
    }
}

int quicly_flexicast_ack_frame(quicly_flexicast_flow_t *flow, uint64_t member_id, const quicly_ack_frame_t *frame, unsigned flags,
                               size_t *num_acked, size_t *num_lost, size_t *num_completed, int64_t now)
{
    quicly_flexicast_feedback_t feedback = {
        .member_id = member_id, .largest_acknowledged = frame != NULL ? frame->largest_acknowledged : 0, .now = now};
    flexicast_delivery_sample_t observation = {0};
    int member_index;
    uint64_t largest;
    size_t total_acked = 0, retired_lost = 0, completed = 0;

    if (num_acked != NULL)
        *num_acked = 0;
    if (num_lost != NULL)
        *num_lost = 0;
    if (num_completed != NULL)
        *num_completed = 0;
    if (flow == NULL || flow->sent == NULL)
        return QUICLY_FLEXICAST_ERROR_NOT_FOUND;
    if (flags & ~(QUICLY_FLEXICAST_ACK_OMIT_RTT | QUICLY_FLEXICAST_ACK_OMIT_DELIVERY_RATE | QUICLY_FLEXICAST_ACK_DEFER_LOSS))
        return QUICLY_FLEXICAST_ERROR_INVALID;
    /* permit known suspended members to retire pre-suspension packets */
    if ((member_index = find_known_member(flow, member_id)) < 0)
        return QUICLY_FLEXICAST_ERROR_NOT_FOUND;
    if (!validate_ack_frame(frame) || frame->largest_acknowledged >= flow->next_packet_number)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    /* ignore stale feedback from previous key epochs */
    if (frame->largest_acknowledged < flow->first_packet_number)
        return QUICLY_FLEXICAST_OK;
    /* reject implausible ECN totals exceeding packets sent since this membership started */
    uint64_t sent_since_join = flow->total_packets_sent - flow->members[member_index].membership_start_sent;
    if (frame->ecn_counts[0] > sent_since_join || frame->ecn_counts[1] > sent_since_join - frame->ecn_counts[0] ||
        frame->ecn_counts[2] > sent_since_join - frame->ecn_counts[0] - frame->ecn_counts[1])
        return QUICLY_FLEXICAST_ERROR_INVALID;
    /* receipt credit survives a route reset while samples from the old route do not */
    if (frame->largest_acknowledged < flow->members[member_index].path_sample_floor)
        flags |= QUICLY_FLEXICAST_ACK_OMIT_RTT | QUICLY_FLEXICAST_ACK_OMIT_DELIVERY_RATE;
    feedback.ack_delay_msec = clamp_msec(frame->ack_delay);
    uint64_t spurious_old = 0;
    int has_unreported_retired = flow->members[member_index].ecn_unreported_retired.num_ranges != 0;
    uint64_t old_floor_excl = flow->members[member_index].path_sample_floor;
    largest = frame->largest_acknowledged;
    for (uint64_t i = 0; i <= frame->num_gaps; ++i) {
        uint64_t smallest = largest - (frame->ack_block_lengths[i] - 1);
        if (has_unreported_retired && largest >= flow->first_packet_number) {
            uint64_t lo = smallest < flow->first_packet_number ? flow->first_packet_number : smallest;
            uint64_t hi_excl = largest + 1;
            if (lo < old_floor_excl) {
                uint64_t old_hi = hi_excl < old_floor_excl ? hi_excl : old_floor_excl;
                spurious_old += count_ecn_unreported_overlap(&flow->members[member_index].ecn_unreported_retired, lo, old_hi);
            }
            (void)quicly_ranges_subtract(&flow->members[member_index].ecn_unreported_retired, lo, hi_excl);
            has_unreported_retired = flow->members[member_index].ecn_unreported_retired.num_ranges != 0;
        }
        acknowledge_range(flow, member_index, smallest, largest, now, &feedback, &observation, &completed, flags, &total_acked);
        if (i != frame->num_gaps)
            largest = smallest - frame->gaps[i] - 1;
    }
    if (!(flags & QUICLY_FLEXICAST_ACK_DEFER_LOSS))
        retired_lost = retire_lost_packets(flow, member_index, frame->largest_acknowledged, &feedback, &completed);
    if (frame->largest_acknowledged > flow->members[member_index].stats.largest_acknowledged)
        flow->members[member_index].stats.largest_acknowledged = frame->largest_acknowledged;
    if (frame->ecn_counts[2] > flow->members[member_index].stats.ecn_ce_count) {
        uint64_t ce_delta = frame->ecn_counts[2] - flow->members[member_index].stats.ecn_ce_count;
        flow->members[member_index].stats.ecn_ce_count = frame->ecn_counts[2];
        /* absorb old-route CE marks on old-only and route-straddling ACKs */
        if (frame->largest_acknowledged >= flow->members[member_index].path_sample_floor) {
            uint64_t old_acked = total_acked - feedback.acked_packets + spurious_old;
            feedback.ecn_ce_count = ce_delta > old_acked ? ce_delta - old_acked : 0;
        }
    }
    if (total_acked != 0 && observation.bytes == 0 && feedback.lost_packets == 0 && feedback.ecn_ce_count == 0)
        flags |= QUICLY_FLEXICAST_ACK_OMIT_RTT | QUICLY_FLEXICAST_ACK_OMIT_DELIVERY_RATE;
    if (num_acked != NULL)
        *num_acked = total_acked;
    if (num_lost != NULL)
        *num_lost = retired_lost;
    if (num_completed != NULL)
        *num_completed = completed;
    finish_feedback(flow, member_index, &feedback, &observation, flags,
                    total_acked != 0 || retired_lost != 0 || feedback.ecn_ce_count != 0);
    return QUICLY_FLEXICAST_OK;
}

int quicly_flexicast_get_pending_members(const quicly_flexicast_flow_t *flow, uint64_t packet_number, size_t *pending)
{
    const quicly_flexicast_sent_t *sent;
    if (flow == NULL || pending == NULL)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    if (flow->sent == NULL)
        return QUICLY_FLEXICAST_ERROR_NOT_FOUND;
    sent = get_sent(flow, packet_number);
    if (sent == NULL || sent->pending_count == 0 || sent->packet_number != packet_number)
        return QUICLY_FLEXICAST_ERROR_NOT_FOUND;
    *pending = sent->pending_count;
    return QUICLY_FLEXICAST_OK;
}

int quicly_flexicast_abandon_datagram(quicly_flexicast_flow_t *flow, uint64_t member_id, uint64_t packet_number, int *complete)
{
    int member_index;
    quicly_flexicast_sent_t *sent;
    if (flow == NULL || complete == NULL || flow->sent == NULL || (member_index = find_known_member(flow, member_id)) < 0)
        return QUICLY_FLEXICAST_ERROR_NOT_FOUND;
    sent = get_sent(flow, packet_number);
    if (sent == NULL || sent->pending_count == 0 || sent->packet_number != packet_number)
        return QUICLY_FLEXICAST_ERROR_NOT_FOUND;
    if (!sent_has_member(flow, sent, (size_t)member_index))
        return QUICLY_FLEXICAST_ERROR_REPLAY;
    (void)sent_clear_member(flow, sent, (size_t)member_index);
    prune_member_limitations(flow, (size_t)member_index);
    record_ecn_unreported_retirement(&flow->members[member_index], packet_number, packet_number + 1);
    *complete = sent->pending_count == 0;
    if (flow->members[member_index].active)
        sync_member_cc_pending(flow, (size_t)member_index, INT64_MIN);
    return QUICLY_FLEXICAST_OK;
}

void quicly_flexicast_cc_on_flow_timeout(quicly_flexicast_flow_t *flow, int64_t now)
{
    if (flow != NULL)
        quicly_flexicast_cc_on_timeout(flow->cc, now);
}

void quicly_flexicast_cc_get_flow_output(const quicly_flexicast_flow_t *flow, quicly_flexicast_cc_output_t *output)
{
    quicly_flexicast_cc_get_output(flow != NULL ? flow->cc : NULL, output);
}

int quicly_flexicast_suspend(quicly_flexicast_flow_t *flow, uint64_t member_id, int64_t now)
{
    int index;
    if (flow == NULL || (index = find_known_member(flow, member_id)) < 0)
        return QUICLY_FLEXICAST_ERROR_NOT_FOUND;
    if (flow->members[index].active) {
        deactivate_member(flow, (size_t)index);
        suspend_member_in_cc(flow, &flow->members[index], now);
    }
    return QUICLY_FLEXICAST_OK;
}

int quicly_flexicast_note_member_feedback(quicly_flexicast_flow_t *flow, uint64_t member_id, int64_t now)
{
    int index;
    if (flow == NULL || now < 0)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    if ((index = find_member(flow, member_id)) < 0)
        return QUICLY_FLEXICAST_ERROR_NOT_FOUND;
    quicly_flexicast_member_stats_t *stats = &flow->members[index].stats;
    if (now <= stats->last_feedback_at)
        return QUICLY_FLEXICAST_OK;
    if (stats->feedback_epoch == UINT64_MAX)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    stats->last_feedback_at = now;
    quicly_flexicast_feedback_t feedback = {.member_id = member_id,
                                            .epoch = ++stats->feedback_epoch,
                                            .rtt_sample_status = QUICLY_FLEXICAST_RTT_STALE,
                                            .largest_acknowledged = stats->largest_acknowledged,
                                            .delivered_bytes = stats->delivered_bytes,
                                            .now = now};
    quicly_flexicast_cc_on_feedback(flow->cc, &feedback);
    return QUICLY_FLEXICAST_OK;
}

static int reset_member_path_internal(quicly_flexicast_flow_t *flow, int index, int64_t now)
{
    quicly_flexicast_member_t *member = flow->members + index;
    uint64_t member_id = member->stats.member_id;
    /* release this member's old-path clocks without retiring its ACK obligations
     * or disturbing clocks still needed by other members */
    uint64_t cursor = member->cc_pending_cursor, window_start = sent_window_start(flow);
    if (cursor < window_start)
        cursor = window_start;
    if (cursor < member->path_sample_floor)
        cursor = member->path_sample_floor;
    for (; cursor < flow->next_packet_number; ++cursor) {
        quicly_flexicast_sent_t *sent = get_sent(flow, cursor);
        if (sent != NULL && sent->packet_number == cursor && sent_has_member(flow, sent, (size_t)index) &&
            sent_submission_state(flow, sent, (size_t)index) != SUBMISSION_GROUP) {
            set_submission_state(flow, sent, (size_t)index, SUBMISSION_GROUP);
            rebalance_submissions(flow, sent, 0);
        }
    }
    member->path_sample_floor = flow->next_packet_number;
    member->cc_pending_cursor = flow->next_packet_number;
    /* allow window rollover to reclaim old-route obligations hidden from CC */
    ++flow->suspend_epoch;
    member->next_lim_prune = 0;
    member->lim_prune_blocked_pn = 0;
    free(member->lim_bounds);
    member->lim_bounds = NULL;
    member->stats.latest_rtt_msec = member->stats.minimum_rtt_msec = member->stats.smoothed_rtt_msec = 0;
    member->smoothed_rtt_fraction = 0;
    member->stats.delivery_rate_bytes_per_second = 0;
    member->rate_sample = member->published_rate_sample = (flexicast_delivery_sample_t){0};
    dispose_limitations(member->lim_times);
    member->has_rtt_sample = 0;
    member->has_rtt_baseline = 0;
    /* recreate active CC membership to clear cached RTT and rate baselines */
    remove_member_from_cc(flow, member, now);
    if (member->active) {
        if (quicly_flexicast_cc_on_member_added(flow->cc, member_id, now) != 0) {
            deactivate_member(flow, (size_t)index);
            return QUICLY_FLEXICAST_ERROR_MEMBER_LIMIT;
        }
        member->cc_registered = flow->cc != NULL;
    }
    return QUICLY_FLEXICAST_OK;
}

int quicly_flexicast_reset_member_path(quicly_flexicast_flow_t *flow, uint64_t member_id, int64_t now)
{
    int index;
    if (flow == NULL || (index = find_known_member(flow, member_id)) < 0)
        return QUICLY_FLEXICAST_ERROR_NOT_FOUND;
    return reset_member_path_internal(flow, index, now);
}

int quicly_flexicast_resume(quicly_flexicast_flow_t *flow, uint64_t member_id, int64_t now)
{
    int index;
    if (flow == NULL || (index = find_known_member(flow, member_id)) < 0)
        return QUICLY_FLEXICAST_ERROR_NOT_FOUND;
    if (!flow->members[index].active) {
        reactivate_member(flow, (size_t)index);
        return reset_member_path_internal(flow, index, now);
    }
    return QUICLY_FLEXICAST_OK;
}

void quicly_flexicast_copy_received_ecn(quicly_flexicast_flow_t *dst, const quicly_flexicast_flow_t *src)
{
    if (dst == NULL || src == NULL)
        return;
    memcpy(dst->received.ecn_counts, src->received.ecn_counts, sizeof(dst->received.ecn_counts));
}

int quicly_flexicast_get_receive_state(const quicly_flexicast_flow_t *flow, const quicly_range_t **ranges, size_t *num_ranges,
                                       uint64_t *history_lower_bound, int64_t *largest_received_at, uint64_t ecn_counts[3])
{
    if (flow == NULL || ranges == NULL || num_ranges == NULL || history_lower_bound == NULL || largest_received_at == NULL ||
        ecn_counts == NULL)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    *ranges = flow->received.ack_ranges.ranges;
    *num_ranges = flow->received.ack_ranges.num_ranges;
    *history_lower_bound = flow->received.history_lower_bound;
    *largest_received_at = flow->received.largest_received_at;
    memcpy(ecn_counts, flow->received.ecn_counts, sizeof(flow->received.ecn_counts));
    return QUICLY_FLEXICAST_OK;
}

int quicly_flexicast_commit_ack_loss(quicly_flexicast_flow_t *flow, uint64_t member_id, uint64_t coverage_lower_bound,
                                     uint64_t largest_received, size_t *num_lost, size_t *num_completed, int64_t now)
{
    int index;
    size_t completed = 0, retired;

    if (num_lost != NULL)
        *num_lost = 0;
    if (num_completed != NULL)
        *num_completed = 0;
    if (flow == NULL || flow->sent == NULL || (index = find_known_member(flow, member_id)) < 0)
        return QUICLY_FLEXICAST_ERROR_NOT_FOUND;
    if (coverage_lower_bound > largest_received || coverage_lower_bound < flow->first_packet_number ||
        largest_received >= flow->next_packet_number)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    uint64_t threshold = flow->packet_reordering_threshold;
    if (largest_received < threshold)
        return QUICLY_FLEXICAST_OK;
    uint64_t end = largest_received - threshold, start = sent_window_start(flow);
    if (start < flow->members[index].loss_cursor)
        start = flow->members[index].loss_cursor;
    if (start < coverage_lower_bound)
        start = coverage_lower_bound;
    if (start > end)
        return QUICLY_FLEXICAST_OK;
    quicly_flexicast_feedback_t feedback = {.member_id = member_id, .largest_acknowledged = largest_received, .now = now};
    retired = retire_loss_range(flow, index, start, end, &feedback, &completed);
    /* keep loss_cursor conservative when unresolved holes remain below coverage */
    if (coverage_lower_bound <= flow->members[index].loss_cursor && end >= flow->members[index].loss_cursor)
        flow->members[index].loss_cursor = end + 1;
    if (num_lost != NULL)
        *num_lost = retired;
    if (num_completed != NULL)
        *num_completed = completed;
    const flexicast_delivery_sample_t observation = {0};
    finish_feedback(flow, index, &feedback, &observation, QUICLY_FLEXICAST_ACK_OMIT_RTT | QUICLY_FLEXICAST_ACK_OMIT_DELIVERY_RATE,
                    retired != 0);
    return QUICLY_FLEXICAST_OK;
}

/* compute capped refill credit; discard fractional credit when the bucket fills */
static uint64_t pacer_credit(uint64_t rate, uint64_t elapsed, uint64_t remainder, uint64_t divisor, uint64_t cap,
                             uint64_t *residual)
{
    *residual = 0;
#if defined(__SIZEOF_INT128__)
    __uint128_t credit = (__uint128_t)rate * elapsed + remainder;
    __uint128_t whole = credit / divisor;
    if (whole >= cap)
        return cap;
    *residual = (uint64_t)(credit % divisor);
    return (uint64_t)whole;
#else
    /* ordinary rates and refill intervals need one multiply and divide */
    if (elapsed == 0 || rate <= (UINT64_MAX - remainder) / elapsed) {
        uint64_t credit = rate * elapsed + remainder, whole = credit / divisor;
        if (whole >= cap)
            return cap;
        *residual = credit % divisor;
        return whole;
    }
    /* large products use capped long multiplication; divisor <= UINT32_MAX * 1000 so doubling and adding r cannot overflow */
    uint64_t whole = 0, fraction = 0, q = rate / divisor, r = rate % divisor;
    for (int bit = 63; bit >= 0; --bit) {
        if (whole > cap / 2)
            return cap;
        whole *= 2;
        fraction *= 2;
        if ((elapsed >> bit) & 1) {
            if (q > cap - whole)
                return cap;
            whole += q;
            fraction += r;
        }
        uint64_t carry = fraction / divisor;
        if (carry >= cap - whole)
            return cap;
        whole += carry;
        fraction %= divisor;
    }
    fraction += remainder;
    uint64_t carry = fraction / divisor;
    if (carry >= cap - whole)
        return cap;
    *residual = fraction % divisor;
    return whole + carry;
#endif
}

static void refill_pacer_tokens(quicly_flexicast_pacer_t *pacer, int64_t now)
{
    if (pacer->rate_divisor == 0 || now <= pacer->last_refill_at)
        return;
    uint64_t elapsed = (uint64_t)now - (uint64_t)pacer->last_refill_at;
    pacer->last_refill_at = now;
    uint64_t room = pacer->tokens < pacer->burst_bytes ? pacer->burst_bytes - pacer->tokens : 0;
    uint64_t residual = 0;
    uint64_t added =
        pacer_credit(pacer->rate_numerator, elapsed, pacer->remainder, (uint64_t)pacer->rate_divisor * 1000, room, &residual);
    pacer->tokens += added;
    pacer->remainder = residual;
}

static uint64_t pacer_deficit_delay_msec(const quicly_flexicast_pacer_t *pacer, size_t cost, int64_t now)
{
    if (pacer == NULL)
        return 0;
    if (cost > pacer->burst_bytes || pacer->rate_divisor == 0)
        return UINT64_MAX;
    quicly_flexicast_pacer_t tmp = *pacer;
    refill_pacer_tokens(&tmp, now);
    if (cost <= tmp.tokens)
        return 0;
    if (tmp.rate_numerator == 0)
        return UINT64_MAX;
    uint64_t deficit = cost - tmp.tokens;
    uint64_t divisor = (uint64_t)tmp.rate_divisor * 1000;
#if defined(__SIZEOF_INT128__)
    __uint128_t needed = (__uint128_t)deficit * divisor - tmp.remainder;
    __uint128_t delay = needed / tmp.rate_numerator + (needed % tmp.rate_numerator != 0);
    return delay > UINT64_MAX ? UINT64_MAX : (uint64_t)delay;
#else
    if (deficit <= UINT64_MAX / divisor) {
        uint64_t needed = deficit * divisor - tmp.remainder;
        return needed / tmp.rate_numerator + (needed % tmp.rate_numerator != 0);
    }
    /* only extreme deficits require a bounded search through large products */
    uint64_t ignored, lo = 1, hi = UINT64_MAX;
    if (pacer_credit(tmp.rate_numerator, hi, tmp.remainder, divisor, deficit, &ignored) < deficit)
        return UINT64_MAX;
    while (lo < hi) {
        uint64_t mid = lo + (hi - lo) / 2;
        if (pacer_credit(tmp.rate_numerator, mid, tmp.remainder, divisor, deficit, &ignored) >= deficit)
            hi = mid;
        else
            lo = mid + 1;
    }
    return lo;
#endif
}

void quicly_flexicast_pacer_init(quicly_flexicast_pacer_t *pacer)
{
    if (pacer != NULL)
        *pacer = (quicly_flexicast_pacer_t){0};
}

uint64_t quicly_flexicast_pacer_calc_burst(uint64_t rate_bytes_per_second, uint64_t suggested_burst, size_t max_datagram_size,
                                           size_t max_burst_bytes)
{
    if (max_datagram_size == 0)
        max_datagram_size = QUICLY_FLEXICAST_DEFAULT_MAX_PACKET_SIZE;
    uint64_t minimum = (uint64_t)max_datagram_size * 4U;
    uint64_t burst = suggested_burst < minimum ? minimum : suggested_burst;
    uint64_t traditional_maximum = (uint64_t)max_datagram_size * 10U;
    if (burst > traditional_maximum)
        burst = traditional_maximum;
    uint64_t millisecond = rate_bytes_per_second / 1000U + (rate_bytes_per_second % 1000U != 0);
    if (burst < millisecond)
        burst = millisecond;
    if (max_burst_bytes != 0) {
        uint64_t maximum = max_burst_bytes < max_datagram_size ? (uint64_t)max_datagram_size : (uint64_t)max_burst_bytes;
        if (burst > maximum)
            burst = maximum;
    }
    return burst;
}

void quicly_flexicast_pacer_update(quicly_flexicast_pacer_t *pacer, uint64_t rate_numerator, uint32_t rate_divisor,
                                   uint64_t burst_bytes, int64_t now)
{
    if (pacer == NULL)
        return;
    if (rate_divisor == 0)
        rate_divisor = 1;
    refill_pacer_tokens(pacer, now);
    if (pacer->rate_divisor == 0) {
        pacer->tokens = burst_bytes;
        pacer->last_refill_at = now;
    }
    if (pacer->rate_divisor != 0 && pacer->rate_divisor != rate_divisor) {
        /* split before multiplying; fractional denominator is divisor * 1000 */
        uint64_t whole = pacer->remainder / pacer->rate_divisor;
        uint64_t fraction = pacer->remainder % pacer->rate_divisor;
        pacer->remainder = whole * rate_divisor + fraction * rate_divisor / pacer->rate_divisor;
    }
    pacer->rate_numerator = rate_numerator;
    pacer->rate_divisor = rate_divisor;
    pacer->rate_bytes_per_second = rate_numerator / rate_divisor + (rate_numerator % rate_divisor != 0);
    pacer->burst_bytes = burst_bytes;
    if (pacer->tokens >= burst_bytes) {
        pacer->tokens = burst_bytes;
        pacer->remainder = 0;
    }
}

void quicly_flexicast_pacer_consume(quicly_flexicast_pacer_t *pacer, size_t bytes)
{
    if (pacer == NULL)
        return;
    pacer->tokens = bytes <= pacer->tokens ? pacer->tokens - bytes : 0;
}

uint64_t quicly_flexicast_pacer_available(const quicly_flexicast_pacer_t *pacer, const quicly_flexicast_pacer_t *aggregate)
{
    if (pacer == NULL)
        return 0;
    uint64_t available = pacer->tokens;
    if (aggregate != NULL && aggregate->burst_bytes != 0 && available > aggregate->tokens)
        available = aggregate->tokens;
    return available;
}

int64_t quicly_flexicast_pacer_ready_at(const quicly_flexicast_pacer_t *pacer, const quicly_flexicast_pacer_t *aggregate,
                                        size_t cost, int64_t now)
{
    if (pacer == NULL)
        return INT64_MAX;
    uint64_t delay = pacer_deficit_delay_msec(pacer, cost, now);
    uint64_t agg_delay = aggregate != NULL && aggregate->burst_bytes != 0 ? pacer_deficit_delay_msec(aggregate, cost, now) : 0;
    if (agg_delay > delay)
        delay = agg_delay;
    uint64_t max_delay = (uint64_t)INT64_MAX - (uint64_t)now;
    if (delay == UINT64_MAX || delay > max_delay)
        return INT64_MAX;
    /* negative timestamps can accommodate delays larger than INT64_MAX */
    return delay > INT64_MAX ? INT64_MAX - (int64_t)(max_delay - delay) : now + (int64_t)delay;
}

static int bytes_all_zero(const uint8_t *bytes, size_t len)
{
    uint8_t acc = 0;
    for (size_t i = 0; i != len; ++i)
        acc |= bytes[i];
    return acc == 0;
}

int quicly_flexicast_addr_is_multicast(uint8_t ip_version, const uint8_t *addr)
{
    if (addr == NULL)
        return 0;
    if (ip_version == 4)
        return (addr[0] & 0xf0U) == 0xe0U;
    if (ip_version == 6)
        return addr[0] == 0xffU;
    return 0;
}

int quicly_flexicast_addr_is_ssm(uint8_t ip_version, const uint8_t *addr)
{
    if (addr == NULL)
        return 0;
    if (ip_version == 4)
        return addr[0] == 232U;
    if (ip_version == 6) {
        /* RFC 4607 section 4: ff3x::/96 with valid IPv6 multicast scope */
        uint8_t scope = addr[1] & 0x0fU;
        if (addr[0] != 0xffU || (addr[1] & 0xf0U) != 0x30U || !bytes_all_zero(addr + 2, 10))
            return 0;
        return scope == 1 || scope == 2 || scope == 3 || scope == 4 || scope == 5 || scope == 8 || scope == 14;
    }
    return 0;
}

static int addr_is_valid_unicast_source(uint8_t ip_version, const uint8_t *addr)
{
    if (ip_version == 4)
        return addr[0] != 0 && !quicly_flexicast_addr_is_multicast(4, addr);
    if (ip_version == 6)
        return !bytes_all_zero(addr, 16) && !quicly_flexicast_addr_is_multicast(6, addr);
    return 0;
}

quicly_flexicast_announce_kind_t quicly_flexicast_classify_announce(const quicly_flexicast_announce_frame_t *frame)
{
    if (frame == NULL || !quicly_flexicast_flow_id_is_valid(&frame->flow_id) || (frame->ip_version != 4 && frame->ip_version != 6))
        return QUICLY_FLEXICAST_ANNOUNCE_INVALID;
    size_t addr_len = frame->ip_version == 4 ? 4 : 16;
    if (bytes_all_zero(frame->source_ip, addr_len) && bytes_all_zero(frame->group_ip, addr_len))
        return QUICLY_FLEXICAST_ANNOUNCE_WITHDRAW;
    if (frame->udp_port == 0 || !addr_is_valid_unicast_source(frame->ip_version, frame->source_ip))
        return QUICLY_FLEXICAST_ANNOUNCE_INVALID;
    if (quicly_flexicast_addr_is_multicast(frame->ip_version, frame->group_ip))
        return quicly_flexicast_addr_is_ssm(frame->ip_version, frame->group_ip) ? QUICLY_FLEXICAST_ANNOUNCE_SSM
                                                                                : QUICLY_FLEXICAST_ANNOUNCE_INVALID;
    return bytes_all_zero(frame->group_ip, addr_len) ? QUICLY_FLEXICAST_ANNOUNCE_INVALID : QUICLY_FLEXICAST_ANNOUNCE_UNICAST;
}

int quicly_flexicast_fill_announce_endpoints(quicly_flexicast_announce_frame_t *announce, const struct sockaddr *group_addr,
                                             const struct sockaddr *source_addr)
{
    if (announce == NULL || group_addr == NULL || source_addr == NULL || group_addr->sa_family != source_addr->sa_family)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    if (group_addr->sa_family == AF_INET) {
        const struct sockaddr_in *group = (const struct sockaddr_in *)group_addr;
        const struct sockaddr_in *source = (const struct sockaddr_in *)source_addr;
        announce->ip_version = 4;
        memset(announce->source_ip, 0, sizeof(announce->source_ip));
        memset(announce->group_ip, 0, sizeof(announce->group_ip));
        memcpy(announce->source_ip, &source->sin_addr, 4);
        memcpy(announce->group_ip, &group->sin_addr, 4);
        announce->udp_port = ntohs(group->sin_port);
        return QUICLY_FLEXICAST_OK;
    }
    if (group_addr->sa_family == AF_INET6) {
        const struct sockaddr_in6 *group = (const struct sockaddr_in6 *)group_addr;
        const struct sockaddr_in6 *source = (const struct sockaddr_in6 *)source_addr;
        announce->ip_version = 6;
        memcpy(announce->source_ip, &source->sin6_addr, 16);
        memcpy(announce->group_ip, &group->sin6_addr, 16);
        announce->udp_port = ntohs(group->sin6_port);
        return QUICLY_FLEXICAST_OK;
    }
    return QUICLY_FLEXICAST_ERROR_INVALID;
}

int quicly_flexicast_validate_native_ingress(const quicly_flexicast_flow_id_t *flow_id,
                                             const quicly_flexicast_announce_frame_t *announce, uint32_t expected_interface_index,
                                             const uint8_t *packet, size_t packet_size,
                                             const quicly_flexicast_ingress_meta_t *ingress)
{
    if (!quicly_flexicast_flow_id_is_valid(flow_id) || announce == NULL || packet == NULL || ingress == NULL ||
        ingress->truncated || ingress->interface_index == 0 || (announce->ip_version != 4 && announce->ip_version != 6))
        return 0;
    if (packet_size < (size_t)1 + flow_id->len || (packet[0] & (QUICLY_LONG_HEADER_BIT | QUICLY_QUIC_BIT)) != QUICLY_QUIC_BIT ||
        memcmp(packet + 1, flow_id->bytes, flow_id->len) != 0)
        return 0;
    if (ingress->ip_version != announce->ip_version || ingress->destination_port != announce->udp_port ||
        (expected_interface_index != 0 && expected_interface_index != ingress->interface_index))
        return 0;
    size_t addr_len = announce->ip_version == 4 ? 4 : 16;
    return memcmp(ingress->source_ip, announce->source_ip, addr_len) == 0 &&
           memcmp(ingress->group_ip, announce->group_ip, addr_len) == 0;
}

int quicly_flexicast_is_validated_unicast_source(quicly_conn_t *conn, const struct sockaddr *peer)
{
    if (conn == NULL || peer == NULL || (peer->sa_family != AF_INET && peer->sa_family != AF_INET6))
        return 0;
    for (size_t i = 0; i < QUICLY_MAX_PATHS; ++i) {
        quicly_path_stats_t path;
        if (quicly_get_path_stats(conn, i, &path) != 0 || path.abandoned || !path.validated ||
            peer->sa_family != path.remote.sa.sa_family)
            continue;
        if (peer->sa_family == AF_INET) {
            const struct sockaddr_in *remote = (const struct sockaddr_in *)peer;
            if (remote->sin_port == path.remote.sin.sin_port && remote->sin_addr.s_addr == path.remote.sin.sin_addr.s_addr)
                return 1;
        } else {
            const struct sockaddr_in6 *remote = (const struct sockaddr_in6 *)peer;
            if (remote->sin6_port == path.remote.sin6.sin6_port &&
                memcmp(&remote->sin6_addr, &path.remote.sin6.sin6_addr, 16) == 0 &&
                remote->sin6_scope_id == path.remote.sin6.sin6_scope_id)
                return 1;
        }
    }
    return 0;
}
