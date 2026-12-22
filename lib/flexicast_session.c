#include <assert.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include "quicly/defaults.h"
#include "quicly/flexicast_session.h"
#include "flexicast_member_map.h"
#include "flexicast_internal.h"

#define FLEXICAST_SESSION_RETRY_INTERVAL_MSEC 10
#define FLEXICAST_SESSION_CHURN_WINDOW_MSEC 1000
#define FLEXICAST_SESSION_MAX_TRACKED_IDS 65536

static int map_quicly_error(quicly_error_t err)
{
    if (err == 0)
        return QUICLY_FLEXICAST_OK;
    if (err == QUICLY_ERROR_STATE_EXHAUSTION)
        return QUICLY_FLEXICAST_ERROR_STATE_EXHAUSTION;
    if (err == PTLS_ERROR_NO_MEMORY)
        return QUICLY_FLEXICAST_ERROR_NO_MEMORY;
    if (err == QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION)
        return QUICLY_FLEXICAST_ERROR_PROTOCOL_VIOLATION;
    return QUICLY_FLEXICAST_ERROR_INVALID;
}

/* receiver implementation */

typedef struct st_receiver_flow_entry_t {
    quicly_flexicast_flow_id_t flow_id;
    quicly_flexicast_receiver_state_t state;
    quicly_flexicast_announce_frame_t announce;
    quicly_flexicast_announce_kind_t announce_kind;
    uint64_t ack_path_id;
    int ack_path_bound;
    int network_ready;
    uint64_t highest_announce_seq;
    int has_announce_seq;
    uint64_t highest_key_seq;
    int has_key_seq;
    uint64_t highest_peer_state_seq;
    int has_peer_state_seq;
    uint64_t next_local_state_seq;
    uint8_t secret[PTLS_MAX_DIGEST_SIZE];
    size_t secret_len;
    uint64_t key_algorithm;
    uint64_t first_packet_number;
    int has_key;
    quicly_flexicast_flow_t *flow;
    void *appdata;
    int64_t ack_retry_at;
    int pending_state;
    quicly_flexicast_state_frame_t pending_state_frame;
    int pending_listen;
    quicly_flexicast_state_frame_t pending_listen_frame;
    int64_t next_retry_at;
} receiver_flow_entry_t;

typedef struct st_receiver_retired_entry_t {
    quicly_flexicast_flow_id_t flow_id;
    uint64_t highest_announce_seq;
    uint64_t highest_key_seq;
    int has_key_seq;
    uint64_t highest_peer_state_seq;
    int has_peer_state_seq;
    uint64_t next_local_state_seq;
} receiver_retired_entry_t;

struct st_quicly_flexicast_receiver_t {
    quicly_conn_t *conn;
    ptls_cipher_suite_t *const *cipher_suites;
    quicly_crypto_engine_t *crypto_engine;
    quicly_conn_t *crypto_conn;
    size_t max_flows;
    size_t max_packet_size;
    uint16_t ack_frequency;
    quicly_flexicast_receiver_callbacks_t callbacks;
    void *cb_ctx;
    receiver_flow_entry_t *flows;
    size_t num_flows;
    receiver_retired_entry_t *retired;
    size_t num_retired;
    size_t retired_capacity;
};

static receiver_flow_entry_t *receiver_find_flow(const quicly_flexicast_receiver_t *receiver,
                                                 const quicly_flexicast_flow_id_t *flow_id)
{
    for (size_t i = 0; i != receiver->num_flows; ++i) {
        if (quicly_flexicast_flow_id_equal(&receiver->flows[i].flow_id, flow_id))
            return receiver->flows + i;
    }
    return NULL;
}

static int receiver_find_retired(const quicly_flexicast_receiver_t *receiver, const quicly_flexicast_flow_id_t *flow_id)
{
    for (size_t i = 0; i != receiver->num_retired; ++i) {
        if (quicly_flexicast_flow_id_equal(&receiver->retired[i].flow_id, flow_id))
            return (int)i;
    }
    return -1;
}

static quicly_error_t receiver_record_retired(quicly_flexicast_receiver_t *receiver, const receiver_retired_entry_t *tombstone)
{
    int idx = receiver_find_retired(receiver, &tombstone->flow_id);
    if (idx >= 0) {
        receiver->retired[idx] = *tombstone;
        return 0;
    }
    /* Preserve lifetime history independently of concurrent flow capacity. */
    if (receiver->num_retired == receiver->retired_capacity) {
        if (receiver->num_retired == FLEXICAST_SESSION_MAX_TRACKED_IDS)
            return QUICLY_ERROR_STATE_EXHAUSTION;
        size_t capacity = receiver->retired_capacity ? receiver->retired_capacity * 2 : 16;
        receiver_retired_entry_t *entries = realloc(receiver->retired, capacity * sizeof(*receiver->retired));
        if (entries == NULL)
            return PTLS_ERROR_NO_MEMORY;
        receiver->retired = entries;
        receiver->retired_capacity = capacity;
    }
    receiver->retired[receiver->num_retired++] = *tombstone;
    return 0;
}

static void receiver_remove_retired(quicly_flexicast_receiver_t *receiver, size_t idx)
{
    if (idx + 1 != receiver->num_retired)
        receiver->retired[idx] = receiver->retired[receiver->num_retired - 1];
    --receiver->num_retired;
}

static void receiver_fill_flow_info(const receiver_flow_entry_t *entry, quicly_flexicast_receiver_flow_info_t *info)
{
    memset(info, 0, sizeof(*info));
    info->flow_id = entry->flow_id;
    info->state = entry->state;
    info->announce = entry->announce;
    info->announce_kind = entry->announce_kind;
    info->ack_path_id = entry->ack_path_id;
    info->highest_key_sequence = entry->highest_key_seq;
    info->has_key = entry->has_key;
    info->flow = entry->flow;
    info->appdata = entry->appdata;
}

static void receiver_drop_key_state(receiver_flow_entry_t *entry)
{
    if (entry->flow != NULL) {
        quicly_flexicast_flow_free(entry->flow);
        entry->flow = NULL;
    }
    ptls_clear_memory(entry->secret, sizeof(entry->secret));
    entry->secret_len = 0;
    entry->key_algorithm = 0;
    entry->first_packet_number = 0;
    entry->has_key = 0;
    entry->network_ready = 0;
    entry->ack_retry_at = 0;
}

static int receiver_send_state(quicly_flexicast_receiver_t *receiver, receiver_flow_entry_t *entry, uint64_t action, int64_t now)
{
    quicly_flexicast_state_frame_t frame = {.flow_id = entry->flow_id, .sequence = entry->next_local_state_seq++, .action = action};
    if (action == QUICLY_FLEXICAST_STATE_LISTEN && entry->pending_state) {
        /* defer LISTEN behind backpressured JOIN so JOIN is never clobbered */
        entry->pending_listen = 1;
        entry->pending_listen_frame = frame;
        if (entry->next_retry_at == 0 && now > 0)
            entry->next_retry_at = now + FLEXICAST_SESSION_RETRY_INTERVAL_MSEC;
        return QUICLY_FLEXICAST_OK;
    }
    quicly_error_t err = quicly_flexicast_send_state(receiver->conn, &frame);
    if (err == 0) {
        if (action == QUICLY_FLEXICAST_STATE_LISTEN) {
            entry->pending_listen = 0;
        } else {
            entry->pending_state = 0;
            entry->pending_listen = 0;
        }
        if (!entry->pending_state && !entry->pending_listen)
            entry->next_retry_at = 0;
        return QUICLY_FLEXICAST_OK;
    }
    if (err == QUICLY_ERROR_STATE_EXHAUSTION || err == PTLS_ERROR_NO_MEMORY) {
        if (action == QUICLY_FLEXICAST_STATE_LISTEN) {
            entry->pending_listen = 1;
            entry->pending_listen_frame = frame;
        } else {
            entry->pending_state = 1;
            entry->pending_state_frame = frame;
            entry->pending_listen = 0;
        }
        entry->next_retry_at = now > 0 ? now + FLEXICAST_SESSION_RETRY_INTERVAL_MSEC : 0;
        return QUICLY_FLEXICAST_OK;
    }
    --entry->next_local_state_seq;
    return map_quicly_error(err);
}

static ptls_cipher_suite_t *receiver_resolve_cipher_suite(const quicly_flexicast_receiver_t *receiver, uint64_t algorithm)
{
    if (algorithm > UINT16_MAX)
        return NULL;
    ptls_cipher_suite_t *const *suites = receiver->cipher_suites;
    if (suites == NULL) {
        quicly_context_t *ctx = quicly_get_context(receiver->conn);
        if (ctx != NULL && ctx->tls != NULL)
            suites = ctx->tls->cipher_suites;
    }
    if (suites == NULL)
        return NULL;
    for (size_t i = 0; suites[i] != NULL; ++i) {
        if (suites[i]->id == (uint16_t)algorithm)
            return suites[i];
    }
    return NULL;
}

static int receiver_supports_ip_version(const quicly_flexicast_receiver_t *receiver, uint8_t ip_version)
{
    return quicly_flexicast_supports_ip_version(receiver->conn, ip_version);
}

static quicly_error_t receiver_handle_announce(quicly_flexicast_receiver_t *receiver, const quicly_flexicast_announce_frame_t *ann)
{
    if (!quicly_flexicast_flow_id_is_valid(&ann->flow_id))
        return QUICLY_TRANSPORT_ERROR_FRAME_ENCODING;

    quicly_flexicast_announce_kind_t kind = quicly_flexicast_classify_announce(ann);
    receiver_flow_entry_t *entry = receiver_find_flow(receiver, &ann->flow_id);

    if (entry != NULL) {
        if (entry->has_announce_seq && ann->sequence <= entry->highest_announce_seq)
            return 0;
        if (kind == QUICLY_FLEXICAST_ANNOUNCE_INVALID)
            return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
        if (kind == QUICLY_FLEXICAST_ANNOUNCE_WITHDRAW) {
            quicly_flexicast_flow_id_t flow_id = entry->flow_id;
            receiver_retired_entry_t tombstone = {.flow_id = flow_id,
                                                  .highest_announce_seq = ann->sequence,
                                                  .highest_key_seq = entry->highest_key_seq,
                                                  .has_key_seq = entry->has_key_seq,
                                                  .highest_peer_state_seq = entry->highest_peer_state_seq,
                                                  .has_peer_state_seq = entry->has_peer_state_seq,
                                                  .next_local_state_seq = entry->next_local_state_seq};
            quicly_error_t retire_err = receiver_record_retired(receiver, &tombstone);
            if (retire_err != 0)
                return retire_err;
            receiver_drop_key_state(entry);
            quicly_flexicast_cancel_state(receiver->conn, &flow_id);
            if (entry->ack_path_bound)
                (void)quicly_flexicast_unbind_ack_path(receiver->conn, &flow_id);
            size_t idx = (size_t)(entry - receiver->flows);
            if (idx + 1 != receiver->num_flows)
                receiver->flows[idx] = receiver->flows[receiver->num_flows - 1];
            memset(receiver->flows + receiver->num_flows - 1, 0, sizeof(*entry));
            --receiver->num_flows;
            if (receiver->callbacks.on_withdraw != NULL)
                receiver->callbacks.on_withdraw(receiver, &flow_id, receiver->cb_ctx);
            return 0;
        }
        entry->highest_announce_seq = ann->sequence;
        entry->has_announce_seq = 1;
        if (!receiver_supports_ip_version(receiver, ann->ip_version))
            return 0;
        entry->announce = *ann;
        entry->announce_kind = kind;
        if (entry->flow != NULL)
            (void)quicly_flexicast_set_ack_delay(entry->flow, ann->ack_delay_msec);
        if (receiver->callbacks.on_announce != NULL) {
            quicly_flexicast_receiver_flow_info_t info;
            receiver_fill_flow_info(entry, &info);
            receiver->callbacks.on_announce(receiver, &info, 1, receiver->cb_ctx);
        }
        return 0;
    }

    int retired_idx = receiver_find_retired(receiver, &ann->flow_id);
    if (retired_idx >= 0) {
        receiver_retired_entry_t *tomb = receiver->retired + retired_idx;
        if (ann->sequence <= tomb->highest_announce_seq)
            return 0;
        if (kind == QUICLY_FLEXICAST_ANNOUNCE_INVALID)
            return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
        if (kind == QUICLY_FLEXICAST_ANNOUNCE_WITHDRAW) {
            tomb->highest_announce_seq = ann->sequence;
            return 0;
        }
        if (!receiver_supports_ip_version(receiver, ann->ip_version)) {
            tomb->highest_announce_seq = ann->sequence;
            return 0;
        }
        if (receiver->num_flows >= receiver->max_flows)
            return QUICLY_ERROR_STATE_EXHAUSTION;
        receiver_retired_entry_t saved = *tomb;
        receiver_remove_retired(receiver, (size_t)retired_idx);
        entry = receiver->flows + receiver->num_flows++;
        memset(entry, 0, sizeof(*entry));
        entry->flow_id = ann->flow_id;
        entry->state = QUICLY_FLEXICAST_RECEIVER_AWARE;
        entry->announce = *ann;
        entry->announce_kind = kind;
        entry->highest_announce_seq = ann->sequence;
        entry->has_announce_seq = 1;
        entry->highest_key_seq = saved.highest_key_seq;
        entry->has_key_seq = saved.has_key_seq;
        entry->highest_peer_state_seq = saved.highest_peer_state_seq;
        entry->has_peer_state_seq = saved.has_peer_state_seq;
        entry->next_local_state_seq = saved.next_local_state_seq;
        if (receiver->callbacks.on_announce != NULL) {
            quicly_flexicast_receiver_flow_info_t info;
            receiver_fill_flow_info(entry, &info);
            receiver->callbacks.on_announce(receiver, &info, 0, receiver->cb_ctx);
        }
        return 0;
    }

    if (kind == QUICLY_FLEXICAST_ANNOUNCE_INVALID)
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    if (kind == QUICLY_FLEXICAST_ANNOUNCE_WITHDRAW) {
        receiver_retired_entry_t tombstone = {.flow_id = ann->flow_id, .highest_announce_seq = ann->sequence};
        return receiver_record_retired(receiver, &tombstone);
    }
    if (!receiver_supports_ip_version(receiver, ann->ip_version)) {
        receiver_retired_entry_t tombstone = {.flow_id = ann->flow_id, .highest_announce_seq = ann->sequence};
        return receiver_record_retired(receiver, &tombstone);
    }
    if (receiver->num_flows >= receiver->max_flows)
        return QUICLY_ERROR_STATE_EXHAUSTION;

    entry = receiver->flows + receiver->num_flows++;
    memset(entry, 0, sizeof(*entry));
    entry->flow_id = ann->flow_id;
    entry->state = QUICLY_FLEXICAST_RECEIVER_AWARE;
    entry->announce = *ann;
    entry->announce_kind = kind;
    entry->highest_announce_seq = ann->sequence;
    entry->has_announce_seq = 1;
    if (receiver->callbacks.on_announce != NULL) {
        quicly_flexicast_receiver_flow_info_t info;
        receiver_fill_flow_info(entry, &info);
        receiver->callbacks.on_announce(receiver, &info, 0, receiver->cb_ctx);
    }
    return 0;
}

static quicly_error_t receiver_handle_state(quicly_flexicast_receiver_t *receiver, const quicly_flexicast_state_frame_t *st,
                                            int64_t now)
{
    if (!quicly_flexicast_flow_id_is_valid(&st->flow_id))
        return QUICLY_TRANSPORT_ERROR_FRAME_ENCODING;

    receiver_flow_entry_t *entry = receiver_find_flow(receiver, &st->flow_id);
    if (entry == NULL) {
        int idx = receiver_find_retired(receiver, &st->flow_id);
        if (idx >= 0) {
            receiver_retired_entry_t *tomb = receiver->retired + idx;
            if (st->action != QUICLY_FLEXICAST_STATE_LEAVE)
                return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
            if (!tomb->has_peer_state_seq || st->sequence > tomb->highest_peer_state_seq) {
                tomb->highest_peer_state_seq = st->sequence;
                tomb->has_peer_state_seq = 1;
            }
            return 0;
        }
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    }
    if (st->action != QUICLY_FLEXICAST_STATE_LEAVE)
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    if (entry->has_peer_state_seq && st->sequence <= entry->highest_peer_state_seq)
        return 0;
    entry->highest_peer_state_seq = st->sequence;
    entry->has_peer_state_seq = 1;

    if (entry->state == QUICLY_FLEXICAST_RECEIVER_AWARE)
        return 0;

    quicly_flexicast_flow_id_t flow_id = entry->flow_id;
    receiver_drop_key_state(entry);
    entry->state = QUICLY_FLEXICAST_RECEIVER_AWARE;
    /* draft section 11.2: receiver must acknowledge source leave with a higher-sequence FC_STATE(LEAVE) */
    (void)receiver_send_state(receiver, entry, QUICLY_FLEXICAST_STATE_LEAVE, now);
    if (receiver->callbacks.on_leave != NULL)
        receiver->callbacks.on_leave(receiver, &flow_id, QUICLY_FLEXICAST_LEAVE_SOURCE, receiver->cb_ctx);
    return 0;
}

static quicly_error_t receiver_handle_key(quicly_flexicast_receiver_t *receiver, const quicly_flexicast_key_frame_t *key,
                                          int64_t now)
{
    if (!quicly_flexicast_flow_id_is_valid(&key->flow_id))
        return QUICLY_TRANSPORT_ERROR_FRAME_ENCODING;

    receiver_flow_entry_t *entry = receiver_find_flow(receiver, &key->flow_id);
    if (entry == NULL) {
        if (receiver_find_retired(receiver, &key->flow_id) >= 0)
            return 0;
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    }
    if (entry->state == QUICLY_FLEXICAST_RECEIVER_AWARE)
        return 0;

    if (entry->has_key_seq) {
        if (key->sequence < entry->highest_key_seq)
            return 0;
        if (key->sequence == entry->highest_key_seq) {
            if (!entry->has_key)
                return 0;
            if (key->algorithm == entry->key_algorithm && key->first_packet_number == entry->first_packet_number &&
                key->key.len == entry->secret_len && ptls_mem_equal(key->key.base, entry->secret, entry->secret_len))
                return 0;
            return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
        }
    }

    /* higher-sequence identical offer requests fresh confirmation without resetting PN, replay, or cipher state */
    if (entry->has_key && key->algorithm == entry->key_algorithm && key->first_packet_number == entry->first_packet_number &&
        key->key.len == entry->secret_len && ptls_mem_equal(key->key.base, entry->secret, entry->secret_len)) {
        entry->highest_key_seq = key->sequence;
        if (entry->state == QUICLY_FLEXICAST_RECEIVER_READY_TO_LISTEN)
            (void)receiver_send_state(receiver, entry, QUICLY_FLEXICAST_STATE_LISTEN, now);
        return 0;
    }

    ptls_cipher_suite_t *suite = receiver_resolve_cipher_suite(receiver, key->algorithm);
    if (suite == NULL) {
        /* draft section 11.3.1: leave on permitted-but-unimplemented suite without advancing highest_key_seq */
        quicly_flexicast_flow_id_t flow_id = entry->flow_id;
        receiver_drop_key_state(entry);
        entry->state = QUICLY_FLEXICAST_RECEIVER_AWARE;
        (void)receiver_send_state(receiver, entry, QUICLY_FLEXICAST_STATE_LEAVE, now);
        if (receiver->callbacks.on_leave != NULL)
            receiver->callbacks.on_leave(receiver, &flow_id, QUICLY_FLEXICAST_LEAVE_UNSUPPORTED_SUITE, receiver->cb_ctx);
        return 0;
    }
    if (key->key.len != suite->hash->digest_size || key->key.len > sizeof(entry->secret))
        return QUICLY_TRANSPORT_ERROR_FRAME_ENCODING;

    if (entry->flow != NULL && entry->state == QUICLY_FLEXICAST_RECEIVER_READY_TO_LISTEN)
        (void)quicly_flexicast_send_pending_ack(entry->flow, receiver->conn, now, 1);

    int is_rekey = entry->has_key;
    int ret;
    if (entry->flow != NULL && entry->key_algorithm == key->algorithm) {
        ret = quicly_flexicast_flow_rekey(entry->flow, key->key, key->first_packet_number, now);
        if (ret != QUICLY_FLEXICAST_OK) {
            if (ret == QUICLY_FLEXICAST_ERROR_INVALID || ret == QUICLY_FLEXICAST_ERROR_KEY_UPDATE_REQUIRED)
                return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
            if (ret == QUICLY_FLEXICAST_ERROR_STATE_EXHAUSTION)
                return QUICLY_ERROR_STATE_EXHAUSTION;
            if (ret == QUICLY_FLEXICAST_ERROR_NO_MEMORY)
                return PTLS_ERROR_NO_MEMORY;
            return QUICLY_TRANSPORT_ERROR_INTERNAL;
        }
    } else {
        if (entry->flow != NULL) {
            const quicly_range_t *ranges = NULL;
            size_t num_ranges = 0;
            uint64_t lower_bound = 0, ecn_counts[3];
            int64_t largest_received_at;
            if (quicly_flexicast_get_receive_state(entry->flow, &ranges, &num_ranges, &lower_bound, &largest_received_at,
                                                   ecn_counts) != QUICLY_FLEXICAST_OK)
                return QUICLY_TRANSPORT_ERROR_INTERNAL;
            if (key->first_packet_number < lower_bound ||
                (num_ranges != 0 && key->first_packet_number < ranges[num_ranges - 1].end))
                return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
        }
        quicly_flexicast_config_t fcfg = {
            .flow_id = entry->flow_id,
            .first_packet_number = key->first_packet_number,
            .cipher_suite = suite,
            .crypto_engine = receiver->crypto_engine,
            .crypto_conn = receiver->crypto_conn,
            .traffic_secret = key->key,
            .ack_delay_msec = entry->announce.ack_delay_msec > UINT32_MAX ? UINT32_MAX : (uint32_t)entry->announce.ack_delay_msec,
            .ack_frequency = receiver->ack_frequency,
            .max_packet_size = receiver->max_packet_size,
            .now = now};
        quicly_flexicast_flow_t *new_flow = NULL;
        ret = quicly_flexicast_flow_create(&new_flow, &fcfg);
        if (ret != QUICLY_FLEXICAST_OK) {
            if (ret == QUICLY_FLEXICAST_ERROR_NO_MEMORY)
                return PTLS_ERROR_NO_MEMORY;
            return QUICLY_TRANSPORT_ERROR_INTERNAL;
        }
        if (entry->flow != NULL)
            quicly_flexicast_copy_received_ecn(new_flow, entry->flow);
        quicly_flexicast_flow_free(entry->flow);
        entry->flow = new_flow;
        (void)quicly_flexicast_set_ack_delay(entry->flow, entry->announce.ack_delay_msec);
    }

    memcpy(entry->secret, key->key.base, key->key.len);
    entry->secret_len = key->key.len;
    entry->key_algorithm = key->algorithm;
    entry->first_packet_number = key->first_packet_number;
    entry->has_key = 1;
    entry->highest_key_seq = key->sequence;
    entry->has_key_seq = 1;

    if (entry->state == QUICLY_FLEXICAST_RECEIVER_JOINED_NEEDS_KEY) {
        if (entry->network_ready) {
            entry->state = QUICLY_FLEXICAST_RECEIVER_READY_TO_LISTEN;
            (void)receiver_send_state(receiver, entry, QUICLY_FLEXICAST_STATE_LISTEN, now);
        } else {
            entry->state = QUICLY_FLEXICAST_RECEIVER_JOINED;
        }
    } else if (entry->state == QUICLY_FLEXICAST_RECEIVER_READY_TO_LISTEN) {
        /* confirm new key installation so source reactivates this member after rekey */
        (void)receiver_send_state(receiver, entry, QUICLY_FLEXICAST_STATE_LISTEN, now);
    }

    if (receiver->callbacks.on_key != NULL) {
        quicly_flexicast_receiver_flow_info_t info;
        receiver_fill_flow_info(entry, &info);
        receiver->callbacks.on_key(receiver, &info, is_rekey, receiver->cb_ctx);
    }
    return 0;
}

int quicly_flexicast_receiver_create(quicly_flexicast_receiver_t **receiver, const quicly_flexicast_receiver_config_t *config)
{
    if (receiver == NULL || config == NULL || config->conn == NULL)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    size_t max_flows = config->max_flows != 0 ? config->max_flows : QUICLY_FLEXICAST_SESSION_DEFAULT_MAX_FLOWS;
    if (max_flows > QUICLY_FLEXICAST_SESSION_HARD_MAX_FLOWS)
        return QUICLY_FLEXICAST_ERROR_INVALID;

    quicly_flexicast_receiver_t *r = calloc(1, sizeof(*r));
    if (r == NULL)
        return QUICLY_FLEXICAST_ERROR_NO_MEMORY;
    r->flows = calloc(max_flows, sizeof(*r->flows));
    if (r->flows == NULL) {
        free(r);
        return QUICLY_FLEXICAST_ERROR_NO_MEMORY;
    }

    r->conn = config->conn;
    r->cipher_suites = config->cipher_suites;
    r->crypto_engine = config->crypto_engine;
    if (r->crypto_engine == NULL) {
        quicly_context_t *ctx = quicly_get_context(config->conn);
        r->crypto_engine = ctx != NULL && ctx->crypto_engine != NULL ? ctx->crypto_engine : &quicly_default_crypto_engine;
    }
    r->crypto_conn = config->crypto_conn;
    r->max_flows = max_flows;
    r->max_packet_size = config->max_packet_size;
    r->ack_frequency = config->ack_frequency;
    r->callbacks = config->callbacks;
    r->cb_ctx = config->cb_ctx;
    *receiver = r;
    return QUICLY_FLEXICAST_OK;
}

void quicly_flexicast_receiver_free(quicly_flexicast_receiver_t *receiver)
{
    if (receiver == NULL)
        return;
    for (size_t i = 0; i != receiver->num_flows; ++i) {
        receiver_flow_entry_t *entry = receiver->flows + i;
        quicly_flexicast_cancel_flow_control(receiver->conn, &entry->flow_id);
        if (entry->ack_path_bound)
            (void)quicly_flexicast_unbind_ack_path(receiver->conn, &entry->flow_id);
        receiver_drop_key_state(entry);
    }
    free(receiver->flows);
    free(receiver->retired);
    free(receiver);
}

quicly_error_t quicly_flexicast_receiver_on_frame(quicly_flexicast_receiver_t *receiver, const quicly_flexicast_frame_t *frame,
                                                  int64_t now)
{
    if (receiver == NULL || frame == NULL)
        return QUICLY_TRANSPORT_ERROR_INTERNAL;
    switch (frame->type) {
    case QUICLY_FRAME_TYPE_FC_ANNOUNCE:
        return receiver_handle_announce(receiver, &frame->data.announce);
    case QUICLY_FRAME_TYPE_FC_STATE:
        return receiver_handle_state(receiver, &frame->data.state, now);
    case QUICLY_FRAME_TYPE_FC_KEY:
        return receiver_handle_key(receiver, &frame->data.key, now);
    default:
        return QUICLY_TRANSPORT_ERROR_FRAME_ENCODING;
    }
}

int quicly_flexicast_receiver_join(quicly_flexicast_receiver_t *receiver, const quicly_flexicast_flow_id_t *flow_id,
                                   uint64_t ack_path_id, int network_ready)
{
    if (receiver == NULL || flow_id == NULL || !quicly_flexicast_flow_id_is_valid(flow_id))
        return QUICLY_FLEXICAST_ERROR_INVALID;
    receiver_flow_entry_t *entry = receiver_find_flow(receiver, flow_id);
    if (entry == NULL)
        return QUICLY_FLEXICAST_ERROR_NOT_FOUND;
    if (entry->state != QUICLY_FLEXICAST_RECEIVER_AWARE)
        return QUICLY_FLEXICAST_ERROR_INVALID;

    if (entry->ack_path_bound) {
        if (ack_path_id != 0 && ack_path_id != entry->ack_path_id)
            return QUICLY_FLEXICAST_ERROR_INVALID;
    } else {
        if (ack_path_id <= UINT32_MAX && ack_path_id > quicly_get_remote_max_path_id(receiver->conn))
            return QUICLY_FLEXICAST_ERROR_SEND_WINDOW;
        quicly_error_t err = quicly_flexicast_bind_ack_path(receiver->conn, ack_path_id, &entry->flow_id);
        if (err != 0)
            return map_quicly_error(err);
        entry->ack_path_id = ack_path_id;
        entry->ack_path_bound = 1;
    }

    entry->state = QUICLY_FLEXICAST_RECEIVER_JOINED_NEEDS_KEY;
    entry->network_ready = network_ready != 0;
    int ret = receiver_send_state(receiver, entry, QUICLY_FLEXICAST_STATE_JOIN, 0);
    if (ret != QUICLY_FLEXICAST_OK) {
        entry->state = QUICLY_FLEXICAST_RECEIVER_AWARE;
        entry->network_ready = 0;
        return ret;
    }
    return QUICLY_FLEXICAST_OK;
}

int quicly_flexicast_receiver_set_ready(quicly_flexicast_receiver_t *receiver, const quicly_flexicast_flow_id_t *flow_id)
{
    if (receiver == NULL || flow_id == NULL || !quicly_flexicast_flow_id_is_valid(flow_id))
        return QUICLY_FLEXICAST_ERROR_INVALID;
    receiver_flow_entry_t *entry = receiver_find_flow(receiver, flow_id);
    if (entry == NULL)
        return QUICLY_FLEXICAST_ERROR_NOT_FOUND;
    if (entry->state == QUICLY_FLEXICAST_RECEIVER_AWARE)
        return QUICLY_FLEXICAST_ERROR_INVALID;

    entry->network_ready = 1;
    if (entry->state == QUICLY_FLEXICAST_RECEIVER_JOINED) {
        entry->state = QUICLY_FLEXICAST_RECEIVER_READY_TO_LISTEN;
        int ret = receiver_send_state(receiver, entry, QUICLY_FLEXICAST_STATE_LISTEN, 0);
        if (ret != QUICLY_FLEXICAST_OK) {
            entry->state = QUICLY_FLEXICAST_RECEIVER_JOINED;
            return ret;
        }
    }
    return QUICLY_FLEXICAST_OK;
}

int quicly_flexicast_receiver_leave(quicly_flexicast_receiver_t *receiver, const quicly_flexicast_flow_id_t *flow_id)
{
    if (receiver == NULL || flow_id == NULL || !quicly_flexicast_flow_id_is_valid(flow_id))
        return QUICLY_FLEXICAST_ERROR_INVALID;
    receiver_flow_entry_t *entry = receiver_find_flow(receiver, flow_id);
    if (entry == NULL)
        return QUICLY_FLEXICAST_ERROR_NOT_FOUND;
    if (entry->state == QUICLY_FLEXICAST_RECEIVER_AWARE)
        return QUICLY_FLEXICAST_OK;

    quicly_flexicast_flow_id_t saved_id = entry->flow_id;
    receiver_drop_key_state(entry);
    entry->state = QUICLY_FLEXICAST_RECEIVER_AWARE;
    int ret = receiver_send_state(receiver, entry, QUICLY_FLEXICAST_STATE_LEAVE, 0);
    if (receiver->callbacks.on_leave != NULL)
        receiver->callbacks.on_leave(receiver, &saved_id, QUICLY_FLEXICAST_LEAVE_LOCAL, receiver->cb_ctx);
    return ret;
}

int quicly_flexicast_receiver_get_flow(const quicly_flexicast_receiver_t *receiver, const quicly_flexicast_flow_id_t *flow_id,
                                       quicly_flexicast_receiver_flow_info_t *info)
{
    if (receiver == NULL || flow_id == NULL || info == NULL || !quicly_flexicast_flow_id_is_valid(flow_id))
        return QUICLY_FLEXICAST_ERROR_INVALID;
    receiver_flow_entry_t *entry = receiver_find_flow(receiver, flow_id);
    if (entry == NULL)
        return QUICLY_FLEXICAST_ERROR_NOT_FOUND;
    receiver_fill_flow_info(entry, info);
    return QUICLY_FLEXICAST_OK;
}

int quicly_flexicast_receiver_set_appdata(quicly_flexicast_receiver_t *receiver, const quicly_flexicast_flow_id_t *flow_id,
                                          void *appdata)
{
    if (receiver == NULL || flow_id == NULL || !quicly_flexicast_flow_id_is_valid(flow_id))
        return QUICLY_FLEXICAST_ERROR_INVALID;
    receiver_flow_entry_t *entry = receiver_find_flow(receiver, flow_id);
    if (entry == NULL)
        return QUICLY_FLEXICAST_ERROR_NOT_FOUND;
    entry->appdata = appdata;
    return QUICLY_FLEXICAST_OK;
}

size_t quicly_flexicast_receiver_num_flows(const quicly_flexicast_receiver_t *receiver)
{
    return receiver != NULL ? receiver->num_flows : 0;
}

void quicly_flexicast_receiver_tick(quicly_flexicast_receiver_t *receiver, int64_t now)
{
    if (receiver == NULL)
        return;
    for (size_t i = 0; i != receiver->num_flows; ++i) {
        receiver_flow_entry_t *entry = receiver->flows + i;
        if (entry->pending_state && now >= entry->next_retry_at) {
            quicly_error_t err = quicly_flexicast_send_state(receiver->conn, &entry->pending_state_frame);
            if (err == 0) {
                entry->pending_state = 0;
                if (!entry->pending_listen)
                    entry->next_retry_at = 0;
            } else if (err == QUICLY_ERROR_STATE_EXHAUSTION || err == PTLS_ERROR_NO_MEMORY) {
                entry->next_retry_at = now + FLEXICAST_SESSION_RETRY_INTERVAL_MSEC;
            } else {
                entry->pending_state = 0;
                entry->pending_listen = 0;
                entry->next_retry_at = 0;
            }
        }
        if (!entry->pending_state && entry->pending_listen && now >= entry->next_retry_at) {
            quicly_error_t err = quicly_flexicast_send_state(receiver->conn, &entry->pending_listen_frame);
            if (err == 0) {
                entry->pending_listen = 0;
                entry->next_retry_at = 0;
            } else if (err == QUICLY_ERROR_STATE_EXHAUSTION || err == PTLS_ERROR_NO_MEMORY) {
                entry->next_retry_at = now + FLEXICAST_SESSION_RETRY_INTERVAL_MSEC;
            } else {
                entry->pending_listen = 0;
                entry->next_retry_at = 0;
            }
        }
        if (entry->flow != NULL && entry->state == QUICLY_FLEXICAST_RECEIVER_READY_TO_LISTEN && now >= entry->ack_retry_at &&
            quicly_flexicast_ack_is_due(entry->flow, now)) {
            int ret = quicly_flexicast_send_pending_ack(entry->flow, receiver->conn, now, 0);
            entry->ack_retry_at = ret == QUICLY_FLEXICAST_OK ? 0 : now + FLEXICAST_SESSION_RETRY_INTERVAL_MSEC;
        }
    }
}

int64_t quicly_flexicast_receiver_get_first_timeout(const quicly_flexicast_receiver_t *receiver, int64_t now)
{
    if (receiver == NULL)
        return INT64_MAX;
    int64_t timeout = INT64_MAX;
    for (size_t i = 0; i != receiver->num_flows; ++i) {
        const receiver_flow_entry_t *entry = receiver->flows + i;
        if (entry->pending_state || entry->pending_listen) {
            int64_t retry_at = entry->next_retry_at != 0 ? entry->next_retry_at : now;
            if (retry_at < timeout)
                timeout = retry_at;
        }
        if (entry->flow != NULL && entry->state == QUICLY_FLEXICAST_RECEIVER_READY_TO_LISTEN) {
            int64_t ack_at = quicly_flexicast_get_ack_deadline(entry->flow);
            if (ack_at < entry->ack_retry_at)
                ack_at = entry->ack_retry_at;
            if (ack_at < timeout)
                timeout = ack_at;
        }
    }
    return timeout;
}

/* source implementation */

typedef struct st_source_member_t {
    quicly_conn_t *conn;
    uint64_t member_id;
    uint64_t ack_path_id;
    uint8_t ip_version;
    quicly_flexicast_member_state_t state;
    uint64_t next_announce_seq;
    uint64_t next_local_state_seq;
    uint64_t highest_peer_state_seq;
    int has_peer_state_seq;
    int retired;
    int withdraw_callback;
    quicly_flexicast_member_state_t withdraw_old_state;
    int announce_pending;
    quicly_flexicast_announce_frame_t pending_announce;
    int state_pending;
    quicly_flexicast_state_frame_t pending_state;
    int key_pending;
    int key_retry;
    uint64_t sent_key_sequence;
    uint64_t sent_key_generation;
    int confirm_again;
    int interrupted_offer;
    uint64_t sent_key_first_pn;
    uint64_t sent_key_start_sent;
    uint64_t join_start_sent;
    int has_join_key;
    int awaiting_listen;
    int listen_pending;
    int has_sent_key;
    int64_t next_retry_at;
    int64_t ready_deadline;
    int64_t churn_window_start;
    uint16_t churn_count;
} source_member_t;

struct st_quicly_flexicast_source_t {
    quicly_flexicast_flow_id_t flow_id;
    ptls_cipher_suite_t *cipher_suite;
    void (*random_bytes)(void *buf, size_t len);
    quicly_flexicast_flow_t *flow;
    uint8_t secret[PTLS_MAX_DIGEST_SIZE];
    size_t secret_len;
    uint64_t key_sequence;
    quicly_flexicast_source_policy_t policy;
    quicly_flexicast_source_callbacks_t callbacks;
    void *cb_ctx;
    size_t max_members;
    source_member_t *members;
    size_t num_members;
    size_t capacity;
    size_t num_listening;
    flexicast_member_map_t conn_map;
    int rekey_pending;
    int withdrawn_key;
    int64_t rekey_deadline;
};

static uint64_t source_conn_key(const quicly_conn_t *conn)
{
    return (uint64_t)(uintptr_t)conn;
}

static source_member_t *source_find_member(const quicly_flexicast_source_t *source, const quicly_conn_t *conn)
{
    int idx = flexicast_member_map_find(&source->conn_map, source_conn_key(conn));
    return idx >= 0 ? source->members + idx : NULL;
}

static int source_grow_members(quicly_flexicast_source_t *source)
{
    size_t next_cap = source->capacity != 0 ? source->capacity * 2 : 8;
    if (next_cap > FLEXICAST_SESSION_MAX_TRACKED_IDS)
        return QUICLY_FLEXICAST_ERROR_STATE_EXHAUSTION;
    if (flexicast_member_map_reserve(&source->conn_map, next_cap) != 0)
        return QUICLY_FLEXICAST_ERROR_NO_MEMORY;
    source_member_t *grown = realloc(source->members, next_cap * sizeof(*grown));
    if (grown == NULL)
        return QUICLY_FLEXICAST_ERROR_NO_MEMORY;
    source->members = grown;
    source->capacity = next_cap;
    return QUICLY_FLEXICAST_OK;
}

static int source_send_announce(source_member_t *member, const quicly_flexicast_announce_frame_t *frame, int64_t now)
{
    quicly_error_t err = quicly_flexicast_send_announce(member->conn, frame);
    if (err == 0) {
        member->announce_pending = 0;
        return QUICLY_FLEXICAST_OK;
    }
    if (err == QUICLY_ERROR_STATE_EXHAUSTION) {
        member->announce_pending = 1;
        member->pending_announce = *frame;
        member->next_retry_at = now > 0 ? now + FLEXICAST_SESSION_RETRY_INTERVAL_MSEC : 0;
        return QUICLY_FLEXICAST_OK;
    }
    return map_quicly_error(err);
}

static int source_send_leave(quicly_flexicast_source_t *source, source_member_t *member, int64_t now)
{
    quicly_flexicast_state_frame_t frame = {
        .flow_id = source->flow_id, .sequence = member->next_local_state_seq++, .action = QUICLY_FLEXICAST_STATE_LEAVE};
    quicly_error_t err = quicly_flexicast_send_state(member->conn, &frame);
    if (err == 0) {
        member->state_pending = 0;
        return QUICLY_FLEXICAST_OK;
    }
    if (err == QUICLY_ERROR_STATE_EXHAUSTION) {
        member->state_pending = 1;
        member->pending_state = frame;
        member->next_retry_at = now > 0 ? now + FLEXICAST_SESSION_RETRY_INTERVAL_MSEC : 0;
        return QUICLY_FLEXICAST_OK;
    }
    --member->next_local_state_seq;
    return map_quicly_error(err);
}

static int source_send_current_key(quicly_flexicast_source_t *source, source_member_t *member, int64_t now)
{
    /* retries, including confirmation challenges, retain the offer floor */
    if (!member->has_sent_key || member->sent_key_generation != source->key_sequence) {
        if (!member->has_sent_key)
            member->sent_key_sequence = source->key_sequence;
        else if (member->sent_key_generation != source->key_sequence)
            member->sent_key_sequence =
                member->sent_key_sequence >= source->key_sequence ? member->sent_key_sequence + 1 : source->key_sequence;
        member->sent_key_generation = source->key_sequence;
        member->sent_key_first_pn = quicly_flexicast_get_next_packet_number(source->flow);
        member->sent_key_start_sent = quicly_flexicast_get_total_packets_sent(source->flow);
        if (!member->has_join_key) {
            member->join_start_sent = member->sent_key_start_sent;
            member->has_join_key = 1;
        }
        member->has_sent_key = 1;
    }
    quicly_flexicast_key_frame_t frame = {.flow_id = source->flow_id,
                                          .sequence = member->sent_key_sequence,
                                          .first_packet_number = member->sent_key_first_pn,
                                          .algorithm = source->cipher_suite->id,
                                          .key = ptls_iovec_init(source->secret, source->secret_len)};
    quicly_error_t err = quicly_flexicast_send_key(member->conn, &frame);
    if (err == 0) {
        member->key_pending = 0;
        member->key_retry = 0;
        member->awaiting_listen = 1;
        member->listen_pending = 0;
        member->ready_deadline = 0;
        return QUICLY_FLEXICAST_OK;
    }
    if (err == QUICLY_ERROR_STATE_EXHAUSTION) {
        member->key_pending = 1;
        member->key_retry = 1;
        member->next_retry_at = now + FLEXICAST_SESSION_RETRY_INTERVAL_MSEC;
        return QUICLY_FLEXICAST_OK;
    }
    return map_quicly_error(err);
}

static void source_schedule_rekey(quicly_flexicast_source_t *source, int64_t now)
{
    if (source->policy.rekey_holdoff_msec == 0) {
        (void)quicly_flexicast_source_rotate_key(source, now);
        return;
    }
    if (!source->rekey_pending) {
        source->rekey_pending = 1;
        source->rekey_deadline = now + (int64_t)source->policy.rekey_holdoff_msec;
    }
}

static int source_check_churn(quicly_flexicast_source_t *source, source_member_t *member, int64_t now)
{
    if (source->policy.max_transitions_per_sec == 0)
        return 1;
    if (member->churn_count == 0 || now - member->churn_window_start >= FLEXICAST_SESSION_CHURN_WINDOW_MSEC) {
        member->churn_window_start = now;
        member->churn_count = 1;
        return 1;
    }
    if (member->churn_count >= source->policy.max_transitions_per_sec)
        return 0;
    ++member->churn_count;
    return 1;
}

static void source_evict_member(quicly_flexicast_source_t *source, source_member_t *member, quicly_flexicast_member_event_t reason,
                                int schedule_rekey, int64_t now)
{
    quicly_flexicast_member_state_t old_state = member->state;
    if (old_state == QUICLY_FLEXICAST_MEMBER_OFFERED)
        return;
    quicly_conn_t *conn = member->conn;
    uint64_t member_id = member->member_id;
    if (old_state != QUICLY_FLEXICAST_MEMBER_OFFERED)
        (void)quicly_flexicast_detach(source->flow, member_id, now);
    if (old_state == QUICLY_FLEXICAST_MEMBER_LISTENING)
        --source->num_listening;
    member->interrupted_offer |= member->awaiting_listen || member->confirm_again;
    member->state = QUICLY_FLEXICAST_MEMBER_OFFERED;
    member->key_pending = 0;
    member->key_retry = 0;
    member->has_join_key = 0;
    member->awaiting_listen = 0;
    member->listen_pending = 0;
    member->ready_deadline = 0;
    (void)source_send_leave(source, member, now);
    if (source->callbacks.on_member_state != NULL)
        source->callbacks.on_member_state(source, conn, member_id, old_state, QUICLY_FLEXICAST_MEMBER_OFFERED, reason,
                                          source->cb_ctx);
    if (schedule_rekey && !source->withdrawn_key)
        source_schedule_rekey(source, now);
}

int quicly_flexicast_source_create(quicly_flexicast_source_t **source, const quicly_flexicast_source_config_t *config)
{
    if (source == NULL || config == NULL || !quicly_flexicast_flow_id_is_valid(&config->flow_id) || config->cipher_suite == NULL ||
        config->random_bytes == NULL)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    size_t secret_len = config->cipher_suite->hash->digest_size;
    if (secret_len == 0 || secret_len > PTLS_MAX_DIGEST_SIZE)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    if (config->initial_secret.base != NULL && config->initial_secret.len != secret_len)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    size_t max_members = config->max_members != 0 ? config->max_members : QUICLY_FLEXICAST_DEFAULT_MAX_MEMBERS;
    if (max_members > QUICLY_FLEXICAST_HARD_MAX_MEMBERS)
        return QUICLY_FLEXICAST_ERROR_INVALID;

    quicly_flexicast_source_t *s = calloc(1, sizeof(*s));
    if (s == NULL)
        return QUICLY_FLEXICAST_ERROR_NO_MEMORY;

    s->flow_id = config->flow_id;
    s->cipher_suite = config->cipher_suite;
    s->random_bytes = config->random_bytes;
    s->secret_len = secret_len;
    if (config->initial_secret.base != NULL)
        memcpy(s->secret, config->initial_secret.base, secret_len);
    else
        config->random_bytes(s->secret, secret_len);
    s->key_sequence = 0;
    s->policy = config->policy;
    s->callbacks = config->callbacks;
    s->cb_ctx = config->cb_ctx;
    s->max_members = max_members;

    quicly_flexicast_config_t fcfg = {.flow_id = config->flow_id,
                                      .first_packet_number = config->first_packet_number,
                                      .cipher_suite = config->cipher_suite,
                                      .crypto_engine =
                                          config->crypto_engine != NULL ? config->crypto_engine : &quicly_default_crypto_engine,
                                      .crypto_conn = config->crypto_conn,
                                      .traffic_secret = ptls_iovec_init(s->secret, secret_len),
                                      .max_members = max_members,
                                      .cc = config->cc,
                                      .packet_reordering_threshold = config->packet_reordering_threshold,
                                      .now = config->now,
                                      .max_packets_per_key = config->max_packets_per_key,
                                      .max_authentication_failures = config->max_authentication_failures,
                                      .max_packet_size = config->max_packet_size,
                                      .max_decryption_attempts = config->max_decryption_attempts};
    int ret = quicly_flexicast_flow_create(&s->flow, &fcfg);
    if (ret != QUICLY_FLEXICAST_OK) {
        ptls_clear_memory(s->secret, sizeof(s->secret));
        free(s);
        return ret;
    }

    *source = s;
    return QUICLY_FLEXICAST_OK;
}

void quicly_flexicast_source_free(quicly_flexicast_source_t *source)
{
    if (source == NULL)
        return;
    for (size_t i = 0; i != source->num_members; ++i) {
        if (source->members[i].retired)
            continue; /* The connection owns retransmission of its queued withdrawal. */
        quicly_conn_t *conn = source->members[i].conn;
        quicly_flexicast_cancel_flow_control(conn, &source->flow_id);
        (void)quicly_flexicast_unbind_ack_path(conn, &source->flow_id);
    }
    ptls_clear_memory(source->secret, sizeof(source->secret));
    quicly_flexicast_flow_free(source->flow);
    flexicast_member_map_dispose(&source->conn_map);
    free(source->members);
    free(source);
}

quicly_flexicast_flow_t *quicly_flexicast_source_get_flow(quicly_flexicast_source_t *source)
{
    return source != NULL ? source->flow : NULL;
}

uint64_t quicly_flexicast_source_get_key_sequence(const quicly_flexicast_source_t *source)
{
    return source != NULL ? source->key_sequence : 0;
}

size_t quicly_flexicast_source_num_members(const quicly_flexicast_source_t *source)
{
    size_t count = 0;
    if (source != NULL)
        for (size_t i = 0; i != source->num_members; ++i)
            count += !source->members[i].retired;
    return count;
}

size_t quicly_flexicast_source_num_listening(const quicly_flexicast_source_t *source)
{
    return source != NULL ? source->num_listening : 0;
}

int quicly_flexicast_source_offer(quicly_flexicast_source_t *source, quicly_conn_t *conn, uint64_t member_id,
                                  const quicly_flexicast_announce_frame_t *announce, uint64_t *ack_path_id)
{
    if (source == NULL || conn == NULL || member_id == 0 || announce == NULL || !quicly_flexicast_is_negotiated(conn))
        return QUICLY_FLEXICAST_ERROR_INVALID;
    quicly_flexicast_announce_frame_t check = *announce;
    check.flow_id = source->flow_id;
    quicly_flexicast_announce_kind_t kind = quicly_flexicast_classify_announce(&check);
    if (kind != QUICLY_FLEXICAST_ANNOUNCE_SSM && kind != QUICLY_FLEXICAST_ANNOUNCE_UNICAST)
        return QUICLY_FLEXICAST_ERROR_INVALID;

    source_member_t *existing = source_find_member(source, conn);
    if (existing != NULL) {
        if (existing->member_id != member_id)
            return QUICLY_FLEXICAST_ERROR_INVALID;
        if (existing->retired)
            for (size_t i = 0; i != source->num_members; ++i)
                if (&source->members[i] != existing && !source->members[i].retired && source->members[i].member_id == member_id)
                    return QUICLY_FLEXICAST_ERROR_INVALID;
        if (existing->retired && (existing->announce_pending || quicly_flexicast_has_pending_announce(conn, &source->flow_id)))
            return QUICLY_FLEXICAST_ERROR_SEND_WINDOW;
        if (existing->retired && quicly_flexicast_source_num_members(source) >= source->max_members)
            return QUICLY_FLEXICAST_ERROR_MEMBER_LIMIT;
        if (existing->retired) {
            quicly_error_t err = quicly_flexicast_reserve_ack_path(conn, &source->flow_id, &existing->ack_path_id);
            if (err != 0)
                return map_quicly_error(err);
        }
        quicly_flexicast_announce_frame_t frame = *announce;
        frame.flow_id = source->flow_id;
        frame.sequence = existing->next_announce_seq++;
        int ret = source_send_announce(existing, &frame, 0);
        if (ret != QUICLY_FLEXICAST_OK) {
            --existing->next_announce_seq;
            if (existing->retired)
                (void)quicly_flexicast_unbind_ack_path(conn, &source->flow_id);
            return ret;
        }
        int was_retired = existing->retired;
        existing->retired = 0;
        existing->ip_version = frame.ip_version;
        if (ack_path_id != NULL)
            *ack_path_id = existing->ack_path_id;
        if (was_retired && source->callbacks.on_member_state != NULL)
            source->callbacks.on_member_state(source, conn, member_id, QUICLY_FLEXICAST_MEMBER_OFFERED,
                                              QUICLY_FLEXICAST_MEMBER_OFFERED, QUICLY_FLEXICAST_MEMBER_EVENT_OFFERED,
                                              source->cb_ctx);
        return QUICLY_FLEXICAST_OK;
    }

    uint64_t next_ann_seq = 0, next_state_seq = 0, next_key_seq = 0;
    quicly_flexicast_get_sent_sequences(conn, &source->flow_id, &next_ann_seq, &next_state_seq, &next_key_seq);
    if (next_ann_seq != 0 && quicly_flexicast_has_pending_announce(conn, &source->flow_id))
        return QUICLY_FLEXICAST_ERROR_SEND_WINDOW;

    if (quicly_flexicast_source_num_members(source) >= source->max_members)
        return QUICLY_FLEXICAST_ERROR_MEMBER_LIMIT;
    for (size_t i = 0; i != source->num_members; ++i) {
        if (!source->members[i].retired && source->members[i].member_id == member_id)
            return QUICLY_FLEXICAST_ERROR_INVALID;
    }
    if (source->num_members == source->capacity) {
        int ret = source_grow_members(source);
        if (ret != QUICLY_FLEXICAST_OK)
            return ret;
    }

    uint64_t reserved_pid = 0;
    quicly_error_t err = quicly_flexicast_reserve_ack_path(conn, &source->flow_id, &reserved_pid);
    if (err != 0)
        return map_quicly_error(err);

    size_t slot = source->num_members;
    source_member_t *member = source->members + slot;
    memset(member, 0, sizeof(*member));
    member->conn = conn;
    member->member_id = member_id;
    member->ack_path_id = reserved_pid;
    member->ip_version = announce->ip_version;
    member->state = QUICLY_FLEXICAST_MEMBER_OFFERED;
    member->next_announce_seq = next_ann_seq;
    member->next_local_state_seq = next_state_seq;
    if (next_key_seq != 0) {
        member->has_sent_key = 1;
        member->sent_key_sequence = next_key_seq - 1;
        member->sent_key_generation = source->key_sequence;
    }

    quicly_flexicast_announce_frame_t frame = *announce;
    frame.flow_id = source->flow_id;
    frame.sequence = member->next_announce_seq++;
    int ret = source_send_announce(member, &frame, 0);
    if (ret != QUICLY_FLEXICAST_OK) {
        (void)quicly_flexicast_unbind_ack_path(conn, &source->flow_id);
        return ret;
    }

    ++source->num_members;
    flexicast_member_map_set(&source->conn_map, source_conn_key(conn), slot);
    if (ack_path_id != NULL)
        *ack_path_id = reserved_pid;
    if (source->callbacks.on_member_state != NULL)
        source->callbacks.on_member_state(source, conn, member_id, QUICLY_FLEXICAST_MEMBER_OFFERED, QUICLY_FLEXICAST_MEMBER_OFFERED,
                                          QUICLY_FLEXICAST_MEMBER_EVENT_OFFERED, source->cb_ctx);
    return QUICLY_FLEXICAST_OK;
}

static void source_confirm_listen(quicly_flexicast_source_t *source, source_member_t *member, int64_t now)
{
    quicly_conn_t *conn = member->conn;
    int ret = quicly_flexicast_attach_with_ecn_history(source->flow, member->member_id, member->join_start_sent, now);
    if (ret != QUICLY_FLEXICAST_OK) {
        source_evict_member(source, member, QUICLY_FLEXICAST_MEMBER_EVENT_EVICTED, 1, now);
        return;
    }
    member->state = QUICLY_FLEXICAST_MEMBER_LISTENING;
    member->ready_deadline = 0;
    ++source->num_listening;
    if (source->callbacks.on_member_state != NULL)
        source->callbacks.on_member_state(source, conn, member->member_id, QUICLY_FLEXICAST_MEMBER_JOINED,
                                          QUICLY_FLEXICAST_MEMBER_LISTENING, QUICLY_FLEXICAST_MEMBER_EVENT_LISTENING,
                                          source->cb_ctx);
}

static void source_process_listen(quicly_flexicast_source_t *source, source_member_t *member, int64_t now)
{
    if (!member->listen_pending || !quicly_flexicast_is_key_acked(member->conn, &source->flow_id, member->sent_key_sequence))
        return;
    member->awaiting_listen = 0;
    member->listen_pending = 0;
    if (member->confirm_again) {
        /* crossed JOIN can alias confirmation of the prior offer; a fresh wire sequence requests another response */
        member->confirm_again = 0;
        ++member->sent_key_sequence;
        if (source_send_current_key(source, member, now) != QUICLY_FLEXICAST_OK)
            source_evict_member(source, member, QUICLY_FLEXICAST_MEMBER_EVENT_REKEY_FAILED, 0, now);
        return;
    }
    if (member->sent_key_generation != source->key_sequence) {
        if (source_send_current_key(source, member, now) != QUICLY_FLEXICAST_OK)
            source_evict_member(source, member, QUICLY_FLEXICAST_MEMBER_EVENT_REKEY_FAILED, 0, now);
        return;
    }
    source_confirm_listen(source, member, now);
}

quicly_error_t quicly_flexicast_source_on_state(quicly_flexicast_source_t *source, quicly_conn_t *conn,
                                                const quicly_flexicast_state_frame_t *state, int64_t now)
{
    if (source == NULL || conn == NULL || state == NULL)
        return QUICLY_TRANSPORT_ERROR_INTERNAL;
    if (!quicly_flexicast_flow_id_equal(&state->flow_id, &source->flow_id))
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;

    source_member_t *member = source_find_member(source, conn);
    if (member == NULL)
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    if (member->retired) {
        if (!member->has_peer_state_seq || state->sequence > member->highest_peer_state_seq) {
            member->highest_peer_state_seq = state->sequence;
            member->has_peer_state_seq = 1;
        }
        return 0;
    }
    if (member->has_peer_state_seq && state->sequence <= member->highest_peer_state_seq)
        return 0;
    /* unsolicited LISTEN must not supersede a JOIN still in flight */
    if (state->action == QUICLY_FLEXICAST_STATE_LISTEN && member->state == QUICLY_FLEXICAST_MEMBER_OFFERED)
        return 0;
    member->highest_peer_state_seq = state->sequence;
    member->has_peer_state_seq = 1;

    switch (state->action) {
    case QUICLY_FLEXICAST_STATE_JOIN: {
        member->confirm_again =
            member->interrupted_offer || (member->state == QUICLY_FLEXICAST_MEMBER_JOINED && member->awaiting_listen);
        member->interrupted_offer = 0;
        int needs_rekey = member->has_sent_key && member->sent_key_generation == source->key_sequence;
        /* draft section 11.2: receiver JOIN supersedes any pending source LEAVE */
        quicly_flexicast_cancel_state(conn, &source->flow_id);
        member->state_pending = 0;

        if (member->state != QUICLY_FLEXICAST_MEMBER_OFFERED) {
            /* draft section 11.2: JOIN while already joined first applies LEAVE */
            quicly_flexicast_member_state_t old_state = member->state;
            uint64_t member_id = member->member_id;
            if (old_state != QUICLY_FLEXICAST_MEMBER_OFFERED)
                (void)quicly_flexicast_detach(source->flow, member_id, now);
            if (old_state == QUICLY_FLEXICAST_MEMBER_LISTENING)
                --source->num_listening;
            member->state = QUICLY_FLEXICAST_MEMBER_OFFERED;
            member->key_pending = 0;
            member->key_retry = 0;
            member->has_join_key = 0;
            member->awaiting_listen = 0;
            member->listen_pending = 0;
            member->ready_deadline = 0;
            needs_rekey = 1;
            if (source->callbacks.on_member_state != NULL)
                source->callbacks.on_member_state(source, conn, member_id, old_state, QUICLY_FLEXICAST_MEMBER_OFFERED,
                                                  QUICLY_FLEXICAST_MEMBER_EVENT_LEFT, source->cb_ctx);
            member = source_find_member(source, conn);
            if (member == NULL || member->retired) {
                if (!source->withdrawn_key)
                    source_schedule_rekey(source, now);
                return 0;
            }
        }

        if (!source_check_churn(source, member, now)) {
            uint64_t member_id = member->member_id;
            (void)source_send_leave(source, member, now);
            if (source->callbacks.on_member_state != NULL)
                source->callbacks.on_member_state(source, conn, member_id, QUICLY_FLEXICAST_MEMBER_OFFERED,
                                                  QUICLY_FLEXICAST_MEMBER_OFFERED, QUICLY_FLEXICAST_MEMBER_EVENT_THROTTLED,
                                                  source->cb_ctx);
            if (needs_rekey && !source->withdrawn_key)
                source_schedule_rekey(source, now);
            return 0;
        }

        if (member->confirm_again && member->has_sent_key) {
            /* delayed FC_KEY from the interrupted offer may arrive during rekey holdoff */
            member->join_start_sent = member->sent_key_start_sent;
            member->has_join_key = 1;
        } else {
            member->join_start_sent = quicly_flexicast_get_total_packets_sent(source->flow);
            member->has_join_key = 0;
        }
        member->awaiting_listen = 0;
        member->listen_pending = 0;
        uint64_t member_id = member->member_id;
        member->state = QUICLY_FLEXICAST_MEMBER_JOINED;
        member->ready_deadline = 0;
        if (source->callbacks.on_member_state != NULL)
            source->callbacks.on_member_state(source, conn, member_id, QUICLY_FLEXICAST_MEMBER_OFFERED,
                                              QUICLY_FLEXICAST_MEMBER_JOINED, QUICLY_FLEXICAST_MEMBER_EVENT_JOINED, source->cb_ctx);
        member = source_find_member(source, conn);
        if (member == NULL || member->retired || member->state != QUICLY_FLEXICAST_MEMBER_JOINED) {
            if (needs_rekey && !source->withdrawn_key)
                source_schedule_rekey(source, now);
            return 0;
        }

        if (needs_rekey || source->withdrawn_key || source->policy.rekey_on_join || source->rekey_pending) {
            member->key_pending = 1;
            member->key_retry = 0;
            source_schedule_rekey(source, now);
        } else if (source_send_current_key(source, member, now) != QUICLY_FLEXICAST_OK) {
            source_evict_member(source, member, QUICLY_FLEXICAST_MEMBER_EVENT_REKEY_FAILED, 0, now);
        }
        return 0;
    }

    case QUICLY_FLEXICAST_STATE_LISTEN: {
        int64_t sent_at;
        if (member->state != QUICLY_FLEXICAST_MEMBER_JOINED || member->key_pending || !member->awaiting_listen ||
            !quicly_flexicast_get_key_sent_at(conn, &source->flow_id, member->sent_key_sequence, &sent_at))
            return 0;
        /* LISTEN may precede the transport ACK; retain it until JOIN, LEAVE, or the next offer clears it */
        member->listen_pending = 1;
        source_process_listen(source, member, now);
        return 0;
    }

    case QUICLY_FLEXICAST_STATE_LEAVE: {
        if (member->state == QUICLY_FLEXICAST_MEMBER_OFFERED)
            return 0;
        (void)source_check_churn(source, member, now);
        quicly_flexicast_member_state_t old_state = member->state;
        uint64_t member_id = member->member_id;
        if (old_state != QUICLY_FLEXICAST_MEMBER_OFFERED)
            (void)quicly_flexicast_detach(source->flow, member_id, now);
        if (old_state == QUICLY_FLEXICAST_MEMBER_LISTENING)
            --source->num_listening;
        member->interrupted_offer |= member->awaiting_listen || member->confirm_again;
        member->state = QUICLY_FLEXICAST_MEMBER_OFFERED;
        member->key_pending = 0;
        member->key_retry = 0;
        member->has_join_key = 0;
        member->awaiting_listen = 0;
        member->listen_pending = 0;
        member->ready_deadline = 0;
        if (source->callbacks.on_member_state != NULL)
            source->callbacks.on_member_state(source, conn, member_id, old_state, QUICLY_FLEXICAST_MEMBER_OFFERED,
                                              QUICLY_FLEXICAST_MEMBER_EVENT_LEFT, source->cb_ctx);
        if (!source->withdrawn_key)
            source_schedule_rekey(source, now);
        return 0;
    }

    default:
        return QUICLY_TRANSPORT_ERROR_FRAME_ENCODING;
    }
}

int quicly_flexicast_source_on_path_ack(quicly_flexicast_source_t *source, quicly_conn_t *conn, const quicly_ack_frame_t *ack,
                                        unsigned flags, size_t *num_acked, size_t *num_lost, size_t *num_completed, int64_t now)
{
    if (num_acked != NULL)
        *num_acked = 0;
    if (num_lost != NULL)
        *num_lost = 0;
    if (num_completed != NULL)
        *num_completed = 0;
    if (source == NULL || conn == NULL || ack == NULL)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    source_member_t *member = source_find_member(source, conn);
    if (member == NULL || member->state != QUICLY_FLEXICAST_MEMBER_LISTENING)
        return QUICLY_FLEXICAST_OK;
    return quicly_flexicast_ack_frame(source->flow, member->member_id, ack, flags, num_acked, num_lost, num_completed, now);
}

int quicly_flexicast_source_evict(quicly_flexicast_source_t *source, quicly_conn_t *conn, int64_t now)
{
    if (source == NULL || conn == NULL)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    source_member_t *member = source_find_member(source, conn);
    if (member == NULL)
        return QUICLY_FLEXICAST_ERROR_NOT_FOUND;
    source_evict_member(source, member, QUICLY_FLEXICAST_MEMBER_EVENT_EVICTED, 1, now);
    return QUICLY_FLEXICAST_OK;
}

int quicly_flexicast_source_remove_member(quicly_flexicast_source_t *source, quicly_conn_t *conn, int64_t now)
{
    if (source == NULL || conn == NULL)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    int idx = flexicast_member_map_find(&source->conn_map, source_conn_key(conn));
    if (idx < 0)
        return QUICLY_FLEXICAST_ERROR_NOT_FOUND;

    source_member_t saved = source->members[idx];
    if (!saved.retired) {
        (void)quicly_flexicast_detach(source->flow, saved.member_id, now);
        if (saved.state == QUICLY_FLEXICAST_MEMBER_LISTENING)
            --source->num_listening;
        quicly_flexicast_cancel_flow_control(conn, &source->flow_id);
        (void)quicly_flexicast_unbind_ack_path(conn, &source->flow_id);
    }

    flexicast_member_map_remove(&source->conn_map, source_conn_key(conn));
    size_t last = --source->num_members;
    if ((size_t)idx != last) {
        source->members[idx] = source->members[last];
        flexicast_member_map_set(&source->conn_map, source_conn_key(source->members[idx].conn), (size_t)idx);
    }

    if (source->callbacks.on_member_state != NULL)
        source->callbacks.on_member_state(source, conn, saved.member_id, saved.state, QUICLY_FLEXICAST_MEMBER_OFFERED,
                                          QUICLY_FLEXICAST_MEMBER_EVENT_REMOVED, source->cb_ctx);
    if (saved.state != QUICLY_FLEXICAST_MEMBER_OFFERED)
        source_schedule_rekey(source, now);
    return QUICLY_FLEXICAST_OK;
}

void quicly_flexicast_source_withdraw(quicly_flexicast_source_t *source, int64_t now)
{
    if (source == NULL)
        return;
    source->withdrawn_key = 1;
    source->rekey_pending = 0;
    source->rekey_deadline = 0;

    /* keep per-connection sequence history and pending withdrawals */
    size_t count = source->num_members;
    for (size_t i = 0; i < count && i < source->num_members; ++i) {
        source_member_t *m = source->members + i;
        if (m->retired)
            continue;
        quicly_conn_t *conn = m->conn;
        uint64_t member_id = m->member_id;
        quicly_flexicast_member_state_t old_state = m->state;
        if (old_state != QUICLY_FLEXICAST_MEMBER_OFFERED)
            (void)quicly_flexicast_detach(source->flow, member_id, now);
        if (old_state == QUICLY_FLEXICAST_MEMBER_LISTENING)
            --source->num_listening;
        m->withdraw_callback = 1;
        m->withdraw_old_state = old_state;
        m->retired = 1;
        m->state = QUICLY_FLEXICAST_MEMBER_OFFERED;
        m->state_pending = m->key_pending = m->key_retry = 0;
        m->has_join_key = 0;
        m->awaiting_listen = 0;
        m->listen_pending = 0;
        m->confirm_again = 0;
        m->interrupted_offer = 0;
        m->ready_deadline = 0;
        quicly_flexicast_cancel_flow_control(conn, &source->flow_id);
        quicly_flexicast_announce_frame_t frame = {
            .flow_id = source->flow_id, .sequence = m->next_announce_seq++, .ip_version = m->ip_version};
        if (source_send_announce(m, &frame, now) != QUICLY_FLEXICAST_OK) {
            m->announce_pending = 1;
            m->pending_announce = frame;
            m->next_retry_at = now + FLEXICAST_SESSION_RETRY_INTERVAL_MSEC;
        }
        (void)quicly_flexicast_unbind_ack_path(conn, &source->flow_id);
    }
    /* mutations precede callbacks; restart only if a callback mutates the array */
    for (size_t i = 0; i < source->num_members;) {
        source_member_t *m = source->members + i;
        size_t previous_count = source->num_members;
        if (m->withdraw_callback) {
            m->withdraw_callback = 0;
            if (source->callbacks.on_member_state != NULL)
                source->callbacks.on_member_state(source, m->conn, m->member_id, m->withdraw_old_state,
                                                  QUICLY_FLEXICAST_MEMBER_OFFERED, QUICLY_FLEXICAST_MEMBER_EVENT_WITHDRAWN,
                                                  source->cb_ctx);
        }
        i = previous_count != source->num_members ? 0 : i + 1;
    }
}

int quicly_flexicast_source_rotate_key(quicly_flexicast_source_t *source, int64_t now)
{
    if (source == NULL)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    source->rekey_pending = 0;
    source->rekey_deadline = 0;

    uint8_t next_secret[PTLS_MAX_DIGEST_SIZE];
    source->random_bytes(next_secret, source->secret_len);
    uint64_t first_pn = quicly_flexicast_get_next_packet_number(source->flow);

    int ret = quicly_flexicast_flow_rekey(source->flow, ptls_iovec_init(next_secret, source->secret_len), first_pn, now);
    if (ret != QUICLY_FLEXICAST_OK) {
        ptls_clear_memory(next_secret, sizeof(next_secret));
        /* automatic fallback: detach and evict all joined/listening members on rekey failure */
        size_t i = 0;
        while (i < source->num_members) {
            source_member_t *m = source->members + i;
            if (m->state != QUICLY_FLEXICAST_MEMBER_OFFERED) {
                quicly_conn_t *conn = m->conn;
                source_evict_member(source, m, QUICLY_FLEXICAST_MEMBER_EVENT_REKEY_FAILED, 0, now);
                if (source_find_member(source, conn) == NULL)
                    continue;
            }
            ++i;
        }
        return ret;
    }

    memcpy(source->secret, next_secret, source->secret_len);
    ptls_clear_memory(next_secret, sizeof(next_secret));
    ++source->key_sequence;
    source->withdrawn_key = 0;

    /* flow_rekey deactivates all attached members until they confirm with FC_STATE(LISTEN) */
    source->num_listening = 0;
    for (size_t i = 0; i != source->num_members; ++i) {
        if (source->members[i].state == QUICLY_FLEXICAST_MEMBER_LISTENING)
            source->members[i].state = QUICLY_FLEXICAST_MEMBER_JOINED;
    }

    if (source->callbacks.on_rekey != NULL)
        source->callbacks.on_rekey(source, source->key_sequence, first_pn, source->cb_ctx);

    size_t i = 0;
    while (i < source->num_members) {
        source_member_t *m = source->members + i;
        if (m->state == QUICLY_FLEXICAST_MEMBER_JOINED && !m->awaiting_listen) {
            quicly_conn_t *conn = m->conn;
            if (source_send_current_key(source, m, now) != QUICLY_FLEXICAST_OK) {
                source_evict_member(source, m, QUICLY_FLEXICAST_MEMBER_EVENT_REKEY_FAILED, 0, now);
                if (source_find_member(source, conn) == NULL)
                    continue;
            }
        }
        ++i;
    }
    return QUICLY_FLEXICAST_OK;
}

int quicly_flexicast_source_get_member_state(const quicly_flexicast_source_t *source, const quicly_conn_t *conn,
                                             quicly_flexicast_member_state_t *state, uint64_t *ack_path_id)
{
    if (source == NULL || conn == NULL)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    source_member_t *member = source_find_member(source, conn);
    if (member == NULL || member->retired)
        return QUICLY_FLEXICAST_ERROR_NOT_FOUND;
    if (state != NULL)
        *state = member->state;
    if (ack_path_id != NULL)
        *ack_path_id = member->ack_path_id;
    return QUICLY_FLEXICAST_OK;
}

static int64_t source_ready_deadline(const quicly_flexicast_source_t *source, const source_member_t *member)
{
    int64_t sent_at;
    if (source->policy.ready_timeout_msec == 0 ||
        !quicly_flexicast_get_key_sent_at(member->conn, &source->flow_id, member->sent_key_sequence, &sent_at))
        return 0;
    return sent_at > INT64_MAX - source->policy.ready_timeout_msec ? INT64_MAX : sent_at + source->policy.ready_timeout_msec;
}

void quicly_flexicast_source_tick(quicly_flexicast_source_t *source, int64_t now)
{
    if (source == NULL)
        return;
    if (source->rekey_pending && now >= source->rekey_deadline)
        (void)quicly_flexicast_source_rotate_key(source, now);

    int evicted_any = 0;
    size_t i = 0;
    while (i < source->num_members) {
        source_member_t *m = source->members + i;
        if (now >= m->next_retry_at) {
            if (m->announce_pending) {
                quicly_error_t err = quicly_flexicast_send_announce(m->conn, &m->pending_announce);
                if (err == 0)
                    m->announce_pending = 0;
                else if (err == QUICLY_ERROR_STATE_EXHAUSTION || m->retired)
                    m->next_retry_at = now + FLEXICAST_SESSION_RETRY_INTERVAL_MSEC;
                else
                    m->announce_pending = 0;
            }
            if (m->state_pending) {
                quicly_error_t err = quicly_flexicast_send_state(m->conn, &m->pending_state);
                if (err == 0)
                    m->state_pending = 0;
                else if (err == QUICLY_ERROR_STATE_EXHAUSTION)
                    m->next_retry_at = now + FLEXICAST_SESSION_RETRY_INTERVAL_MSEC;
                else
                    m->state_pending = 0;
            }
            if (m->key_retry && m->state == QUICLY_FLEXICAST_MEMBER_JOINED && !source->rekey_pending) {
                quicly_conn_t *conn = m->conn;
                if (source_send_current_key(source, m, now) != QUICLY_FLEXICAST_OK) {
                    source_evict_member(source, m, QUICLY_FLEXICAST_MEMBER_EVENT_REKEY_FAILED, 0, now);
                    if (source_find_member(source, conn) == NULL)
                        continue;
                }
            }
        }
        if (m->state == QUICLY_FLEXICAST_MEMBER_JOINED && m->awaiting_listen) {
            m->ready_deadline = source_ready_deadline(source, m);
            quicly_conn_t *conn = m->conn;
            source_process_listen(source, m, now);
            m = source_find_member(source, conn);
            if (m == NULL)
                continue;
        }
        if (m->state == QUICLY_FLEXICAST_MEMBER_JOINED && !m->key_pending && m->ready_deadline != 0 && now >= m->ready_deadline) {
            quicly_conn_t *conn = m->conn;
            /* defer rekey until loop completes so multiple timed-out members batch into one rotation */
            source_evict_member(source, m, QUICLY_FLEXICAST_MEMBER_EVENT_READY_TIMEOUT, 0, now);
            evicted_any = 1;
            if (source_find_member(source, conn) == NULL)
                continue;
        }
        ++i;
    }

    if (evicted_any)
        source_schedule_rekey(source, now);

    quicly_flexicast_cc_on_flow_timeout(source->flow, now);
}

int64_t quicly_flexicast_source_get_first_timeout(const quicly_flexicast_source_t *source, int64_t now)
{
    if (source == NULL)
        return INT64_MAX;
    int64_t timeout = INT64_MAX;
    if (source->rekey_pending && source->rekey_deadline < timeout)
        timeout = source->rekey_deadline;
    for (size_t i = 0; i != source->num_members; ++i) {
        const source_member_t *m = source->members + i;
        if (m->announce_pending || m->state_pending || (m->key_retry && !source->rekey_pending)) {
            int64_t retry_at = m->next_retry_at != 0 ? m->next_retry_at : now;
            if (retry_at < timeout)
                timeout = retry_at;
        }
        if (m->state == QUICLY_FLEXICAST_MEMBER_JOINED && m->awaiting_listen) {
            int64_t deadline = source_ready_deadline(source, m);
            if (deadline != 0 && deadline < timeout)
                timeout = deadline;
            if (m->listen_pending && quicly_flexicast_is_key_acked(m->conn, &source->flow_id, m->sent_key_sequence))
                timeout = now;
        }
    }
    quicly_flexicast_cc_output_t cc_out;
    quicly_flexicast_cc_get_flow_output(source->flow, &cc_out);
    if (cc_out.next_timeout > 0 && cc_out.next_timeout < timeout)
        timeout = cc_out.next_timeout;
    return timeout;
}
