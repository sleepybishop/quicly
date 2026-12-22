#ifndef quicly_flexicast_session_h
#define quicly_flexicast_session_h

#include "quicly/flexicast.h"

#ifdef __cplusplus
extern "C" {
#endif

#if QUICLY_HAVE_FLEXICAST

#define QUICLY_FLEXICAST_SESSION_DEFAULT_MAX_FLOWS 64
#define QUICLY_FLEXICAST_SESSION_HARD_MAX_FLOWS 256
#define QUICLY_FLEXICAST_SESSION_DEFAULT_REKEY_HOLDOFF_MSEC 250
#define QUICLY_FLEXICAST_SESSION_DEFAULT_READY_TIMEOUT_MSEC 3000
#define QUICLY_FLEXICAST_SESSION_DEFAULT_MAX_TRANSITIONS_PER_SEC 16

typedef struct st_quicly_flexicast_receiver_t quicly_flexicast_receiver_t;
typedef struct st_quicly_flexicast_source_t quicly_flexicast_source_t;

typedef enum en_quicly_flexicast_receiver_state_t {
    QUICLY_FLEXICAST_RECEIVER_AWARE = 0,
    QUICLY_FLEXICAST_RECEIVER_JOINED_NEEDS_KEY = 1,
    QUICLY_FLEXICAST_RECEIVER_JOINED = 2,
    QUICLY_FLEXICAST_RECEIVER_READY_TO_LISTEN = 3
} quicly_flexicast_receiver_state_t;

typedef enum en_quicly_flexicast_receiver_leave_reason_t {
    QUICLY_FLEXICAST_LEAVE_LOCAL = 0,
    QUICLY_FLEXICAST_LEAVE_SOURCE = 1,
    QUICLY_FLEXICAST_LEAVE_UNSUPPORTED_SUITE = 2
} quicly_flexicast_receiver_leave_reason_t;

typedef struct st_quicly_flexicast_receiver_flow_info_t {
    quicly_flexicast_flow_id_t flow_id;
    quicly_flexicast_receiver_state_t state;
    quicly_flexicast_announce_frame_t announce;
    quicly_flexicast_announce_kind_t announce_kind;
    uint64_t ack_path_id;
    /* per-member wire offer sequence; confirmation challenges can advance it without a group rekey */
    uint64_t highest_key_sequence;
    int has_key;
    quicly_flexicast_flow_t *flow;
    void *appdata;
} quicly_flexicast_receiver_flow_info_t;

typedef struct st_quicly_flexicast_receiver_callbacks_t {
    /* invoked when a new or updated non-withdraw FC_ANNOUNCE is accepted */
    void (*on_announce)(quicly_flexicast_receiver_t *receiver, const quicly_flexicast_receiver_flow_info_t *info, int is_update,
                        void *cb_ctx);
    /* invoked when FC_KEY installs or rotates the active decryption flow */
    void (*on_key)(quicly_flexicast_receiver_t *receiver, const quicly_flexicast_receiver_flow_info_t *info, int is_rekey,
                   void *cb_ctx);
    /* invoked when a flow leaves JOINED_NEEDS_KEY / JOINED / READY_TO_LISTEN back to AWARE */
    void (*on_leave)(quicly_flexicast_receiver_t *receiver, const quicly_flexicast_flow_id_t *flow_id,
                     quicly_flexicast_receiver_leave_reason_t reason, void *cb_ctx);
    /* invoked when a null-IP FC_ANNOUNCE withdraws an announced flow */
    void (*on_withdraw)(quicly_flexicast_receiver_t *receiver, const quicly_flexicast_flow_id_t *flow_id, void *cb_ctx);
} quicly_flexicast_receiver_callbacks_t;

typedef struct st_quicly_flexicast_receiver_config_t {
    quicly_conn_t *conn;
    /* optional override; NULL uses quicly_get_context(conn)->tls->cipher_suites */
    ptls_cipher_suite_t *const *cipher_suites;
    quicly_crypto_engine_t *crypto_engine;
    quicly_conn_t *crypto_conn;
    /* maximum simultaneously announced flows; zero selects QUICLY_FLEXICAST_SESSION_DEFAULT_MAX_FLOWS */
    size_t max_flows;
    size_t max_packet_size;
    uint16_t ack_frequency;
    quicly_flexicast_receiver_callbacks_t callbacks;
    void *cb_ctx;
} quicly_flexicast_receiver_config_t;

int quicly_flexicast_receiver_create(quicly_flexicast_receiver_t **receiver, const quicly_flexicast_receiver_config_t *config);
/* Releases this session's control frames and ACK bindings. The connection must still be alive. */
void quicly_flexicast_receiver_free(quicly_flexicast_receiver_t *receiver);

/* processes an incoming FC_ANNOUNCE, FC_STATE, or FC_KEY frame; returns QUICLY_TRANSPORT_ERROR_* on connection error */
quicly_error_t quicly_flexicast_receiver_on_frame(quicly_flexicast_receiver_t *receiver, const quicly_flexicast_frame_t *frame,
                                                  int64_t now);
/* ACK path association is application signaling: send the pair (flow_id, ack_path_id)
 * returned by source_offer over a reliable authenticated application stream before joining.
 * Match by the complete flow_id, never announcement arrival order (concurrent offers may
 * reorder). FC_ANNOUNCE and MAX_PATH_ID do not convey this association. After withdrawal,
 * discard the old pair and obtain the new offer's pair before rejoining. Serialize
 * withdrawal/reoffer signaling on that stream: the receiver acknowledges observing
 * withdrawal before the source reoffers and sends the replacement pair. Include an
 * application offer generation and reject older records if multiple streams are used.
 * This signaling is outside the draft transport wire format.
 *
 * transitions AWARE -> JOINED_NEEDS_KEY, binds ack_path_id (if not yet bound), and queues FC_STATE(JOIN);
 * when network_ready is nonzero, receiving FC_KEY automatically transitions to READY_TO_LISTEN and queues FC_STATE(LISTEN).
 * If the announcement arrives ahead of its path credit, returns ERROR_SEND_WINDOW. Retry when the peer's MAX_PATH_ID arrives. */
int quicly_flexicast_receiver_join(quicly_flexicast_receiver_t *receiver, const quicly_flexicast_flow_id_t *flow_id,
                                   uint64_t ack_path_id, int network_ready);
/* marks the underlying multicast path ready; if FC_KEY is already installed, transitions JOINED -> READY_TO_LISTEN */
int quicly_flexicast_receiver_set_ready(quicly_flexicast_receiver_t *receiver, const quicly_flexicast_flow_id_t *flow_id);
/* leaves a joined/joining/listening flow back to AWARE, dropping key/PN/replay/ECN state while retaining ack_path_id */
int quicly_flexicast_receiver_leave(quicly_flexicast_receiver_t *receiver, const quicly_flexicast_flow_id_t *flow_id);

int quicly_flexicast_receiver_get_flow(const quicly_flexicast_receiver_t *receiver, const quicly_flexicast_flow_id_t *flow_id,
                                       quicly_flexicast_receiver_flow_info_t *info);
int quicly_flexicast_receiver_set_appdata(quicly_flexicast_receiver_t *receiver, const quicly_flexicast_flow_id_t *flow_id,
                                          void *appdata);
size_t quicly_flexicast_receiver_num_flows(const quicly_flexicast_receiver_t *receiver);

/* retries backpressured FC_STATE frames and flushes due PATH_ACKs for listening flows */
void quicly_flexicast_receiver_tick(quicly_flexicast_receiver_t *receiver, int64_t now);
int64_t quicly_flexicast_receiver_get_first_timeout(const quicly_flexicast_receiver_t *receiver, int64_t now);

typedef enum en_quicly_flexicast_member_state_t {
    QUICLY_FLEXICAST_MEMBER_OFFERED = 0,
    QUICLY_FLEXICAST_MEMBER_JOINED = 1,
    QUICLY_FLEXICAST_MEMBER_LISTENING = 2
} quicly_flexicast_member_state_t;

typedef enum en_quicly_flexicast_member_event_t {
    QUICLY_FLEXICAST_MEMBER_EVENT_OFFERED = 0,
    QUICLY_FLEXICAST_MEMBER_EVENT_JOINED = 1,
    QUICLY_FLEXICAST_MEMBER_EVENT_LISTENING = 2,
    QUICLY_FLEXICAST_MEMBER_EVENT_LEFT = 3,
    QUICLY_FLEXICAST_MEMBER_EVENT_EVICTED = 4,
    QUICLY_FLEXICAST_MEMBER_EVENT_READY_TIMEOUT = 5,
    QUICLY_FLEXICAST_MEMBER_EVENT_THROTTLED = 6,
    QUICLY_FLEXICAST_MEMBER_EVENT_REKEY_FAILED = 7,
    QUICLY_FLEXICAST_MEMBER_EVENT_REMOVED = 8,
    QUICLY_FLEXICAST_MEMBER_EVENT_WITHDRAWN = 9
} quicly_flexicast_member_event_t;

typedef struct st_quicly_flexicast_source_policy_t {
    /* delay before executing a scheduled key rotation to batch concurrent joins/leaves; zero rotates immediately */
    uint32_t rekey_holdoff_msec;
    /* if nonzero, rotate keys when a member joins (backward secrecy); if zero, send the current key immediately */
    int rekey_on_join;
    /* maximum wait for FC_STATE(LISTEN) from the first transmission of FC_KEY before eviction; zero disables */
    uint32_t ready_timeout_msec;
    /* maximum JOIN/LEAVE transitions per member per 1000 ms window before throttling; zero disables */
    uint16_t max_transitions_per_sec;
} quicly_flexicast_source_policy_t;

static inline quicly_flexicast_source_policy_t quicly_flexicast_source_default_policy(void)
{
    return (quicly_flexicast_source_policy_t){.rekey_holdoff_msec = QUICLY_FLEXICAST_SESSION_DEFAULT_REKEY_HOLDOFF_MSEC,
                                              .rekey_on_join = 0,
                                              .ready_timeout_msec = QUICLY_FLEXICAST_SESSION_DEFAULT_READY_TIMEOUT_MSEC,
                                              .max_transitions_per_sec = QUICLY_FLEXICAST_SESSION_DEFAULT_MAX_TRANSITIONS_PER_SEC};
}

typedef struct st_quicly_flexicast_source_callbacks_t {
    void (*on_member_state)(quicly_flexicast_source_t *source, quicly_conn_t *conn, uint64_t member_id,
                            quicly_flexicast_member_state_t old_state, quicly_flexicast_member_state_t new_state,
                            quicly_flexicast_member_event_t reason, void *cb_ctx);
    void (*on_rekey)(quicly_flexicast_source_t *source, uint64_t key_sequence, uint64_t first_packet_number, void *cb_ctx);
} quicly_flexicast_source_callbacks_t;

typedef struct st_quicly_flexicast_source_config_t {
    quicly_flexicast_flow_id_t flow_id;
    uint64_t first_packet_number;
    ptls_cipher_suite_t *cipher_suite;
    quicly_crypto_engine_t *crypto_engine;
    quicly_conn_t *crypto_conn;
    /* required to generate fresh group secrets on create (when initial_secret.base == NULL) and on rekey */
    void (*random_bytes)(void *buf, size_t len);
    ptls_iovec_t initial_secret;
    size_t max_members;
    quicly_flexicast_cc_t *cc;
    size_t max_packet_size;
    uint16_t packet_reordering_threshold;
    uint64_t max_packets_per_key;
    uint64_t max_authentication_failures;
    uint64_t max_decryption_attempts;
    int64_t now;
    quicly_flexicast_source_policy_t policy;
    quicly_flexicast_source_callbacks_t callbacks;
    void *cb_ctx;
} quicly_flexicast_source_config_t;

int quicly_flexicast_source_create(quicly_flexicast_source_t **source, const quicly_flexicast_source_config_t *config);
/* Releases this source's active controls and ACK bindings. Remove each member before freeing its connection.
 * After a withdrawal, continue ticking until pending control retries have completed before freeing the source. */
void quicly_flexicast_source_free(quicly_flexicast_source_t *source);

quicly_flexicast_flow_t *quicly_flexicast_source_get_flow(quicly_flexicast_source_t *source);
/* Group key generation; per-member wire offer sequences may advance independently. */
uint64_t quicly_flexicast_source_get_key_sequence(const quicly_flexicast_source_t *source);
size_t quicly_flexicast_source_num_members(const quicly_flexicast_source_t *source);
size_t quicly_flexicast_source_num_listening(const quicly_flexicast_source_t *source);

/* Offers or updates this flow, reserving an ack_path_id and queueing FC_ANNOUNCE. When re-offering a withdrawn flow,
 * returns QUICLY_FLEXICAST_ERROR_SEND_WINDOW until the peer acknowledges the withdrawal. */
int quicly_flexicast_source_offer(quicly_flexicast_source_t *source, quicly_conn_t *conn, uint64_t member_id,
                                  const quicly_flexicast_announce_frame_t *announce, uint64_t *ack_path_id);
/* processes an incoming receiver FC_STATE frame for this source's flow_id */
quicly_error_t quicly_flexicast_source_on_state(quicly_flexicast_source_t *source, quicly_conn_t *conn,
                                                const quicly_flexicast_state_frame_t *state, int64_t now);
/* routes PATH_ACK feedback for this flow; silently ignores feedback while the member is not listening */
int quicly_flexicast_source_on_path_ack(quicly_flexicast_source_t *source, quicly_conn_t *conn, const quicly_ack_frame_t *ack,
                                        unsigned flags, size_t *num_acked, size_t *num_lost, size_t *num_completed, int64_t now);
/* unilaterally removes a member from the multicast flow (sends FC_STATE(LEAVE) and schedules rekey) */
int quicly_flexicast_source_evict(quicly_flexicast_source_t *source, quicly_conn_t *conn, int64_t now);
/* removes a connection from the source, detaching and unbinding its ack_path_id */
int quicly_flexicast_source_remove_member(quicly_flexicast_source_t *source, quicly_conn_t *conn, int64_t now);
/* withdraws the flow from all offered members with null-IP FC_ANNOUNCE and unbinds all ack_path_ids */
void quicly_flexicast_source_withdraw(quicly_flexicast_source_t *source, int64_t now);
/* rotates the group secret immediately and distributes FC_KEY to all joined/listening members */
int quicly_flexicast_source_rotate_key(quicly_flexicast_source_t *source, int64_t now);
int quicly_flexicast_source_get_member_state(const quicly_flexicast_source_t *source, const quicly_conn_t *conn,
                                             quicly_flexicast_member_state_t *state, uint64_t *ack_path_id);

/* runs scheduled rekeys, retries backpressured control frames, enforces readiness deadlines, and ticks CC */
void quicly_flexicast_source_tick(quicly_flexicast_source_t *source, int64_t now);
int64_t quicly_flexicast_source_get_first_timeout(const quicly_flexicast_source_t *source, int64_t now);

#endif /* QUICLY_HAVE_FLEXICAST */

#ifdef __cplusplus
}
#endif

#endif
