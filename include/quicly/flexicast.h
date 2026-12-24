#ifndef quicly_flexicast_h
#define quicly_flexicast_h

#include "quicly.h"
#if !QUICLY_HAVE_FLEXICAST
#error "flexicast support is disabled in this build"
#endif

#include "quicly/flexicast_cc.h"

#ifdef __cplusplus
extern "C" {
#endif

/* standalone multicast flow engine scoped to DATAGRAM, PING, and PADDING frames;
 * stream and control frames on multicast packets are rejected by design */

#define QUICLY_FLEXICAST_DEFAULT_MAX_MEMBERS QUICLY_FLEXICAST_CC_DEFAULT_MAX_MEMBERS
#define QUICLY_FLEXICAST_HARD_MAX_MEMBERS QUICLY_FLEXICAST_CC_HARD_MAX_MEMBERS
#define QUICLY_FLEXICAST_SENT_WINDOW 2048
#define QUICLY_FLEXICAST_REPLAY_WINDOW 64
/* Maximum retired keys per flow; further rekeys fail with QUICLY_FLEXICAST_ERROR_STATE_EXHAUSTION. */
#define QUICLY_FLEXICAST_MAX_RETIRED_KEYS 4096
#define QUICLY_FLEXICAST_MAX_DATAGRAM_SIZE 65535
#define QUICLY_FLEXICAST_DEFAULT_MAX_PACKET_SIZE 1200
/* maximum UDP payload that fits both IPv4 and IPv6 packets */
#define QUICLY_FLEXICAST_MAX_PACKET_SIZE 65507
#define QUICLY_FLEXICAST_DEFAULT_ACK_FREQUENCY 8
#define QUICLY_FLEXICAST_MAX_ACK_ENCODED_SIZE 2048

typedef struct st_quicly_flexicast_flow_t quicly_flexicast_flow_t;

typedef struct st_quicly_flexicast_config_t {
    /* 1..20 byte flexicast flow ID encoded verbatim as the multicast short-header DCID */
    quicly_flexicast_flow_id_t flow_id;
    /* initial egress PN and expected first ingress PN from FC_KEY */
    uint64_t first_packet_number;
    ptls_cipher_suite_t *cipher_suite;
    quicly_crypto_engine_t *crypto_engine;
    /* passed through to crypto-engine callbacks; NULL is allowed for default engine */
    quicly_conn_t *crypto_conn;
    ptls_iovec_t traffic_secret;
    /* maximum simultaneously known members; zero selects QUICLY_FLEXICAST_DEFAULT_MAX_MEMBERS */
    size_t max_members;
    /* optional borrowed multicast congestion controller; NULL keeps caller-owned pacing */
    quicly_flexicast_cc_t *cc;
    uint32_t ack_delay_msec;
    uint16_t ack_frequency;
    /* packet reordering threshold (< QUICLY_FLEXICAST_SENT_WINDOW); zero selects 3 */
    uint16_t packet_reordering_threshold;
    int64_t now;
    /* optional lower cryptographic usage limits; zero selects suite-specific QUIC defaults */
    uint64_t max_packets_per_key;
    uint64_t max_authentication_failures;
    /* maximum outgoing protected UDP payload in [1200, 65507]; zero selects 1200 */
    size_t max_packet_size;
    /* counts every ingress AEAD call including successes and replays; zero selects suite integrity limit */
    uint64_t max_decryption_attempts;
} quicly_flexicast_config_t;

typedef struct st_quicly_flexicast_member_stats_t {
    uint64_t member_id;
    uint64_t feedback_epoch;
    uint64_t largest_acknowledged;
    uint64_t delivered_packets;
    uint64_t delivered_bytes;
    uint64_t lost_packets;
    uint64_t lost_bytes;
    uint64_t delivery_rate_bytes_per_second;
    /* cumulative CE count across the uninterrupted membership */
    uint64_t ecn_ce_count;
    uint32_t latest_rtt_msec;
    uint32_t minimum_rtt_msec;
    uint32_t smoothed_rtt_msec;
    int64_t last_feedback_at;
} quicly_flexicast_member_stats_t;

typedef struct st_quicly_flexicast_crypto_usage_t {
    uint64_t encrypted_packets, max_packets_per_key;
    uint64_t decryption_attempts, max_decryption_attempts;
    /* cumulative failure count across the entire flow */
    uint64_t authentication_failures, max_authentication_failures;
} quicly_flexicast_crypto_usage_t;

typedef struct st_quicly_flexicast_send_context_t {
    uint64_t pacing_rate_bytes_per_second;
    uint32_t physical_fanout;
    /* QUICLY_FLEXICAST_SAMPLE_VALID plus APP_LIMITED / HOST_LIMITED interval flags */
    uint32_t flags;
} quicly_flexicast_send_context_t;

typedef struct st_quicly_flexicast_decrypted_t {
    const uint8_t *src;
    const uint8_t *end;
    uint64_t packet_number;
    size_t num_datagrams;
} quicly_flexicast_decrypted_t;

/* borrowed QUIC 1-RTT encryption contexts initialized for the flexicast traffic secret */
typedef struct st_quicly_flexicast_egress_t {
    quicly_crypto_engine_t *crypto_engine;
    /* passed through to the crypto engine; NULL is allowed for the default engine */
    quicly_conn_t *crypto_conn;
    ptls_cipher_context_t *header_protection;
    ptls_aead_context_t *aead;
} quicly_flexicast_egress_t;

/* returns protected UDP payload size or zero if unencodable; packet_number_length is 2 or 4 */
size_t quicly_flexicast_datagram_packet_size(const quicly_flexicast_egress_t *egress, const quicly_flexicast_flow_id_t *flow_id,
                                             size_t packet_number_length, size_t payload_size);
/* encodes and protects one flexicast DATAGRAM; caller owns keys, PN allocation (no nonce reuse), and per-key limits;
 * payload must not overlap packet; INVALID leaves packet and packet_size unchanged */
int quicly_flexicast_encode_datagram_packet(const quicly_flexicast_egress_t *egress, const quicly_flexicast_flow_id_t *flow_id,
                                            uint64_t packet_number, size_t packet_number_length, ptls_iovec_t payload,
                                            uint8_t *packet, size_t packet_capacity, size_t *packet_size);

int quicly_flexicast_flow_create(quicly_flexicast_flow_t **flow, const quicly_flexicast_config_t *config);
/* rotates traffic keys and resets packet-number epoch state */
int quicly_flexicast_flow_rekey(quicly_flexicast_flow_t *flow, ptls_iovec_t traffic_secret, uint64_t first_packet_number,
                                int64_t now);
void quicly_flexicast_flow_free(quicly_flexicast_flow_t *flow);

const quicly_flexicast_flow_id_t *quicly_flexicast_get_flow_id(const quicly_flexicast_flow_t *flow);
uint64_t quicly_flexicast_get_next_packet_number(const quicly_flexicast_flow_t *flow);
uint64_t quicly_flexicast_get_total_packets_sent(const quicly_flexicast_flow_t *flow);
int quicly_flexicast_flow_has_sender_state(const quicly_flexicast_flow_t *flow);

int quicly_flexicast_get_crypto_usage(const quicly_flexicast_flow_t *flow, quicly_flexicast_crypto_usage_t *usage);
int quicly_flexicast_set_decryption_attempts(quicly_flexicast_flow_t *flow, uint64_t attempts);
int quicly_flexicast_check_receive_floor(const quicly_flexicast_flow_t *flow, uint64_t next_unallocated);
int quicly_flexicast_install_receive_floor(quicly_flexicast_flow_t *flow, uint64_t next_unallocated);

/* member IDs are nonzero; attach is idempotent and reactivates known members after rekey */
int quicly_flexicast_attach(quicly_flexicast_flow_t *flow, uint64_t member_id, int64_t now);
/* Fresh members may count ECN from FC_KEY's receive floor in the current epoch, up to the current next PN.
 * Existing members retain their cumulative ECN baseline; delivery begins at actual attachment. */
int quicly_flexicast_attach_at(quicly_flexicast_flow_t *flow, uint64_t member_id, uint64_t first_receive_pn, int64_t now);
/* Attach with cumulative ECN history using a total_packets_sent snapshot from join / first key offer. */
int quicly_flexicast_attach_with_ecn_history(quicly_flexicast_flow_t *flow, uint64_t member_id, uint64_t membership_start_sent,
                                             int64_t now);
int quicly_flexicast_detach(quicly_flexicast_flow_t *flow, uint64_t member_id, int64_t now);
int quicly_flexicast_suspend(quicly_flexicast_flow_t *flow, uint64_t member_id, int64_t now);
int quicly_flexicast_resume(quicly_flexicast_flow_t *flow, uint64_t member_id, int64_t now);
int quicly_flexicast_reset_member_path(quicly_flexicast_flow_t *flow, uint64_t member_id, int64_t now);
int quicly_flexicast_note_member_feedback(quicly_flexicast_flow_t *flow, uint64_t member_id, int64_t now);
size_t quicly_flexicast_num_members(const quicly_flexicast_flow_t *flow);
int quicly_flexicast_get_member_stats(const quicly_flexicast_flow_t *flow, uint64_t member_id,
                                      quicly_flexicast_member_stats_t *stats);

size_t quicly_flexicast_datagram_size(const quicly_flexicast_flow_t *flow, size_t payload_size);
/* requires at least one active member and records ACK obligations for all active members */
int quicly_flexicast_send_datagram(quicly_flexicast_flow_t *flow, ptls_iovec_t payload, uint8_t *packet, size_t packet_capacity,
                                   size_t *packet_size, uint64_t *packet_number, int64_t now);
/* Member zero records the group submission. An individual member's submission takes precedence
 * for that member, including when the group timestamp is corrected later. */
int quicly_flexicast_mark_submitted(quicly_flexicast_flow_t *flow, uint64_t member_id, uint64_t packet_number, int64_t now,
                                    const quicly_flexicast_send_context_t *context);

/* decrypts in place, validates all frames, commits receive state, and prepares zero-copy iteration */
int quicly_flexicast_receive_packet(quicly_flexicast_flow_t *flow, uint8_t *packet, size_t packet_size,
                                    quicly_flexicast_decrypted_t *decrypted, uint8_t ecn, int64_t now);
/* yields 1 with the next DATAGRAM view, 0 at end of packet, or a negative error on invalid cursor */
int quicly_flexicast_next_datagram(quicly_flexicast_decrypted_t *decrypted, ptls_iovec_t *payload);

/* decrypts in place and outputs all DATAGRAM payload views; note that packet bytes are already decrypted in place on
 * BUFFER_TOO_SMALL, so callers with unknown frame counts should prefer quicly_flexicast_receive_packet + next_datagram */
int quicly_flexicast_receive_datagrams(quicly_flexicast_flow_t *flow, uint8_t *packet, size_t packet_size, ptls_iovec_t *payloads,
                                       size_t *num_payloads, uint64_t *packet_number, uint8_t ecn, int64_t now);

static inline int quicly_flexicast_receive_datagram(quicly_flexicast_flow_t *flow, uint8_t *packet, size_t packet_size,
                                                    ptls_iovec_t *payload, uint64_t *packet_number, uint8_t ecn, int64_t now)
{
    if (payload == NULL)
        return QUICLY_FLEXICAST_ERROR_INVALID;
    size_t count = 1;
    int ret = quicly_flexicast_receive_datagrams(flow, packet, packet_size, payload, &count, packet_number, ecn, now);
    if (ret == 0 && count == 0)
        *payload = ptls_iovec_init(NULL, 0);
    return ret;
}

/* updates receiver ACK timer delay in place; zero sets immediate ACK (0 ms) and clamps to QUICLY_LOCAL_MAX_ACK_DELAY */
int quicly_flexicast_set_ack_delay(quicly_flexicast_flow_t *flow, uint64_t ack_delay_msec);
int64_t quicly_flexicast_get_ack_deadline(const quicly_flexicast_flow_t *flow);
int quicly_flexicast_ack_is_due(const quicly_flexicast_flow_t *flow, int64_t now);
int quicly_flexicast_send_pending_ack(quicly_flexicast_flow_t *flow, quicly_conn_t *conn, int64_t now, int force);
int quicly_flexicast_encode_pending_ack(quicly_flexicast_flow_t *flow, uint64_t ack_path_id, uint8_t *dst, size_t capacity,
                                        int64_t now, size_t *encoded_size);
void quicly_flexicast_ack_sent(quicly_flexicast_flow_t *flow);
int quicly_flexicast_get_receive_state(const quicly_flexicast_flow_t *flow, const quicly_range_t **ranges, size_t *num_ranges,
                                       uint64_t *history_lower_bound, int64_t *largest_received_at, uint64_t ecn_counts[3]);

#define QUICLY_FLEXICAST_ACK_OMIT_RTT 1u
#define QUICLY_FLEXICAST_ACK_OMIT_DELIVERY_RATE 2u
#define QUICLY_FLEXICAST_ACK_DEFER_LOSS 4u

int quicly_flexicast_ack_packet(quicly_flexicast_flow_t *flow, uint64_t member_id, uint64_t packet_number, int *complete,
                                int64_t now);
int quicly_flexicast_ack_frame(quicly_flexicast_flow_t *flow, uint64_t member_id, const quicly_ack_frame_t *frame, unsigned flags,
                               size_t *num_acked, size_t *num_lost, size_t *num_completed, int64_t now);
int quicly_flexicast_commit_ack_loss(quicly_flexicast_flow_t *flow, uint64_t member_id, uint64_t coverage_lower_bound,
                                     uint64_t largest_received, size_t *num_lost, size_t *num_completed, int64_t now);

int quicly_flexicast_get_pending_members(const quicly_flexicast_flow_t *flow, uint64_t packet_number, size_t *pending);
int quicly_flexicast_abandon_datagram(quicly_flexicast_flow_t *flow, uint64_t member_id, uint64_t packet_number, int *complete);

void quicly_flexicast_cc_on_flow_timeout(quicly_flexicast_flow_t *flow, int64_t now);
void quicly_flexicast_cc_get_flow_output(const quicly_flexicast_flow_t *flow, quicly_flexicast_cc_output_t *output);

/* token-bucket pacer for flexicast flows with fractional fair-share rate support */
typedef struct st_quicly_flexicast_pacer_t {
    uint64_t rate_bytes_per_second;
    /* exact rate is rate_numerator / rate_divisor bytes per second */
    uint64_t rate_numerator;
    uint32_t rate_divisor;
    uint64_t tokens;
    uint64_t burst_bytes;
    uint64_t remainder;
    int64_t last_refill_at;
} quicly_flexicast_pacer_t;

void quicly_flexicast_pacer_init(quicly_flexicast_pacer_t *pacer);
uint64_t quicly_flexicast_pacer_calc_burst(uint64_t rate_bytes_per_second, uint64_t suggested_burst, size_t max_datagram_size,
                                           size_t max_burst_bytes);
void quicly_flexicast_pacer_update(quicly_flexicast_pacer_t *pacer, uint64_t rate_numerator, uint32_t rate_divisor,
                                   uint64_t burst_bytes, int64_t now);
void quicly_flexicast_pacer_consume(quicly_flexicast_pacer_t *pacer, size_t bytes);
uint64_t quicly_flexicast_pacer_available(const quicly_flexicast_pacer_t *pacer, const quicly_flexicast_pacer_t *aggregate);
int64_t quicly_flexicast_pacer_ready_at(const quicly_flexicast_pacer_t *pacer, const quicly_flexicast_pacer_t *aggregate,
                                        size_t cost, int64_t now);

/* address classification, announcement helpers, and ingress validation */
typedef enum en_quicly_flexicast_announce_kind_t {
    QUICLY_FLEXICAST_ANNOUNCE_INVALID = 0,
    QUICLY_FLEXICAST_ANNOUNCE_WITHDRAW = 1,
    QUICLY_FLEXICAST_ANNOUNCE_UNICAST = 2,
    QUICLY_FLEXICAST_ANNOUNCE_SSM = 3
} quicly_flexicast_announce_kind_t;

typedef struct st_quicly_flexicast_ingress_meta_t {
    uint8_t ip_version;
    uint8_t source_ip[16];
    uint8_t group_ip[16];
    uint16_t destination_port;
    uint32_t interface_index;
    int truncated;
} quicly_flexicast_ingress_meta_t;

int quicly_flexicast_addr_is_multicast(uint8_t ip_version, const uint8_t *addr);
int quicly_flexicast_addr_is_ssm(uint8_t ip_version, const uint8_t *addr);
quicly_flexicast_announce_kind_t quicly_flexicast_classify_announce(const quicly_flexicast_announce_frame_t *frame);
int quicly_flexicast_fill_announce_endpoints(quicly_flexicast_announce_frame_t *announce, const struct sockaddr *group_addr,
                                             const struct sockaddr *source_addr);
int quicly_flexicast_validate_native_ingress(const quicly_flexicast_flow_id_t *flow_id,
                                             const quicly_flexicast_announce_frame_t *announce, uint32_t expected_interface_index,
                                             const uint8_t *packet, size_t packet_size,
                                             const quicly_flexicast_ingress_meta_t *ingress);
int quicly_flexicast_is_validated_unicast_source(quicly_conn_t *conn, const struct sockaddr *peer);

#ifdef __cplusplus
}
#endif

#endif
