/*
 * Copyright (c) 2017 Fastly, Kazuho Oku
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to
 * deal in the Software without restriction, including without limitation the
 * rights to use, copy, modify, merge, publish, distribute, sublicense, and/or
 * sell copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
 * IN THE SOFTWARE.
 */
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <arpa/inet.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/time.h>
#include "khash.h"
#include "quicly.h"
#include "quicly/defaults.h"
#include "quicly/sentmap.h"
#include "quicly/pacer.h"
#include "quicly/frame.h"
#include "quicly/streambuf.h"
#include "quicly/cc.h"
#include "cc-bbr.h"
#if QUICLY_USE_DTRACE
#include "quicly-probes.h"
#endif

#define QUICLY_TLS_EXTENSION_TYPE_TRANSPORT_PARAMETERS_FINAL 0x39
#define QUICLY_TLS_EXTENSION_TYPE_TRANSPORT_PARAMETERS_DRAFT 0xffa5
#define QUICLY_TRANSPORT_PARAMETER_ID_ORIGINAL_CONNECTION_ID 0
#define QUICLY_TRANSPORT_PARAMETER_ID_MAX_IDLE_TIMEOUT 1
#define QUICLY_TRANSPORT_PARAMETER_ID_STATELESS_RESET_TOKEN 2
#define QUICLY_TRANSPORT_PARAMETER_ID_MAX_UDP_PAYLOAD_SIZE 3
#define QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_MAX_DATA 4
#define QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL 5
#define QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE 6
#define QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_MAX_STREAM_DATA_UNI 7
#define QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_MAX_STREAMS_BIDI 8
#define QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_MAX_STREAMS_UNI 9
#define QUICLY_TRANSPORT_PARAMETER_ID_ACK_DELAY_EXPONENT 10
#define QUICLY_TRANSPORT_PARAMETER_ID_MAX_ACK_DELAY 11
#define QUICLY_TRANSPORT_PARAMETER_ID_DISABLE_ACTIVE_MIGRATION 12
#define QUICLY_TRANSPORT_PARAMETER_ID_PREFERRED_ADDRESS 13
#define QUICLY_TRANSPORT_PARAMETER_ID_ACTIVE_CONNECTION_ID_LIMIT 14
#define QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_SOURCE_CONNECTION_ID 15
#define QUICLY_TRANSPORT_PARAMETER_ID_RETRY_SOURCE_CONNECTION_ID 16
#define QUICLY_TRANSPORT_PARAMETER_ID_VERSION_INFORMATION 0x11
#define QUICLY_TRANSPORT_PARAMETER_ID_RESET_STREAM_AT 29
#define QUICLY_TRANSPORT_PARAMETER_ID_MAX_DATAGRAM_FRAME_SIZE 32
#define QUICLY_TRANSPORT_PARAMETER_ID_MAX_RECEIVE_TIMESTAMPS_PER_ACK 0x1fed5311
#define QUICLY_TRANSPORT_PARAMETER_ID_RECEIVE_TIMESTAMPS_EXPONENT 0x1fed5312
#define QUICLY_TRANSPORT_PARAMETER_ID_MIN_ACK_DELAY 0xff04de1b
#define QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_MAX_PATH_ID 0x3e
#define QUICLY_TRANSPORT_PARAMETER_ID_GREASE_QUIC_BIT 0x2ab2
#if QUICLY_HAVE_FLEXICAST
#define QUICLY_TRANSPORT_PARAMETER_ID_FLEXICAST_SUPPORT 0xedf3
#endif

/**
 * maximum size of token that quicly accepts
 */
#define QUICLY_MAX_TOKEN_LEN 512
/**
 * Sends ACK bundled with PING, when number of gaps in the ack queue reaches or exceeds this threshold. This value should be much
 * smaller than QUICLY_MAX_RANGES.
 */
#define QUICLY_NUM_ACK_BLOCKS_TO_INDUCE_ACKACK 8
/**
 * maximum number of undecryptable packets to buffer
 */
#define QUICLY_MAX_DELAYED_PACKETS 10

/* path spaces own protocol state; address slots within each space may be reused by RFC 9000 migration;
 * flat indices place active addresses first, followed by candidate slots */
#define QUICLY_MAX_PATH_SPACES QUICLY_MAX_PATHS
#define QUICLY_MAX_PATH_INDICES (QUICLY_MAX_PATH_SPACES * QUICLY_MAX_PATH_ADDRESSES)

KHASH_MAP_INIT_INT64(quicly_stream_t, quicly_stream_t *)

#if QUICLY_USE_TRACER
#define QUICLY_TRACER(label, conn, ...) QUICLY_TRACER_##label(conn, __VA_ARGS__)
#else
#define QUICLY_TRACER(...)
#endif

#if QUICLY_USE_DTRACE
#define QUICLY_PROBE(label, conn, ...)                                                                                             \
    do {                                                                                                                           \
        quicly_conn_t *_conn = (conn);                                                                                             \
        if (PTLS_UNLIKELY(QUICLY_##label##_ENABLED()))                                                                             \
            QUICLY_##label(_conn, __VA_ARGS__);                                                                                    \
        QUICLY_TRACER(label, _conn, __VA_ARGS__);                                                                                  \
    } while (0)
#define QUICLY_PROBE_ENABLED(label) QUICLY_##label##_ENABLED()
#else
#define QUICLY_PROBE(label, conn, ...) QUICLY_TRACER(label, conn, __VA_ARGS__)
#define QUICLY_PROBE_ENABLED(label) 0
#endif
#define QUICLY_PROBE_HEXDUMP(s, l)                                                                                                 \
    ({                                                                                                                             \
        size_t _l = (l);                                                                                                           \
        ptls_hexdump(alloca(_l * 2 + 1), (s), _l);                                                                                 \
    })
#define QUICLY_PROBE_ESCAPE_UNSAFE_STRING(s, l)                                                                                    \
    ({                                                                                                                             \
        size_t _l = (l);                                                                                                           \
        quicly_escape_unsafe_string(alloca(_l * 4 + 1), (s), _l);                                                                  \
    })

struct st_quicly_cipher_context_t {
    ptls_aead_context_t *aead;
    ptls_cipher_context_t *header_protection;
};

struct st_quicly_pn_space_t {
    /**
     * acks to be sent to remote peer
     */
    quicly_ranges_t ack_queue;
    /**
     * time at when the largest pn in the ack_queue has been received (or INFINITY if none)
     */
    double largest_pn_received_at;
    /**
     *
     */
    uint64_t next_expected_packet_number;
    /**
     * receipt time of the first ACK-eliciting packet since the last ACK (valid when unacked_count != 0)
     */
    double first_unacked_received_at;
    /**
     * number of ACK-eliciting packets that have not been ACKed yet
     */
    uint32_t unacked_count;
    /**
     * when an ACK for this packet-number space should be sent
     */
    int64_t send_ack_at;
    /**
     * The previously received packet's ecn value
     */
    uint8_t prior_ecn : 2;
    /**
     * ECN in the order of ECT(0), ECT(1), CE
     */
    uint64_t ecn_counts[3];
    /**
     * maximum delay before sending an ACK, in milliseconds
     */
    double max_ack_delay;
    /**
     * maximum number of ACK-eliciting packets to be queued before sending an ACK
     */
    uint32_t packet_tolerance;
    /**
     * Maximum packet reordering before eliciting an immediate ACK. Zero disables immediate ACKS on out of order packets.
     */
    uint32_t reordering_threshold;
    /**
     * max(acked packet number, unacked ack-eliciting packet number).
     */
    uint64_t largest_acked_unacked;
    /**
     * smallest missing packet number within the packet reordering window.
     */
    uint64_t smallest_unreported_missing;
};

struct st_quicly_handshake_space_t {
    struct st_quicly_pn_space_t super;
    struct {
        struct st_quicly_cipher_context_t ingress;
        struct st_quicly_cipher_context_t egress;
    } cipher;
    uint16_t largest_ingress_udp_payload_size;
};

struct st_quicly_application_space_t {
    struct st_quicly_pn_space_t super;
    struct {
        struct {
            struct {
                ptls_cipher_context_t *zero_rtt, *one_rtt;
            } header_protection;
            ptls_aead_context_t *aead[2]; /* 0-RTT uses aead[1], 1-RTT uses aead[key_phase] */
            ptls_aead_context_t *next_aead;
            uint8_t secret[PTLS_MAX_DIGEST_SIZE];
            uint8_t next_secret[PTLS_MAX_DIGEST_SIZE];
            struct {
                uint64_t prepared;
                uint64_t decrypted;
            } key_phase;
        } ingress;
        struct {
            struct st_quicly_cipher_context_t key;
            uint8_t secret[PTLS_MAX_DIGEST_SIZE];
            uint64_t key_phase;
            struct {
                /**
                 * aggregate number of 1-RTT packets at which key update should be initiated, or UINT64_MAX if disabled
                 */
                uint64_t next;
                /**
                 * earliest time `next` may trigger key update (retains old keys for 3 * max PTO across paths)
                 */
                int64_t next_at;
                uint8_t acked_before_confirmation;
            } key_update_pn;
            /** aggregate number of packets protected with 1-RTT keys */
            uint64_t packets_sent;
        } egress;
    } cipher;
    int one_rtt_writable;
};

struct st_quicly_conn_path_t {
    struct {
        /**
         * remote address (must not be AF_UNSPEC)
         */
        quicly_address_t remote;
        /**
         * local address (may be AF_UNSPEC)
         */
        quicly_address_t local;
    } address;
    /**
     * Maximum number of packets being received by the connection when a packet was last received on this path. This value is used
     * to determine the least-recently-used path which will be recycled.
     */
    uint64_t packet_last_received;

    struct st_quicly_path_space_t *path_space;
    /**
     * `send_at` indicates when a PATH_CHALLENGE frame should be sent, or if the value is INT64_MAX the address and the reachability
     * of a full-size packet are validated.
     */
    struct {
        int64_t send_at;
        uint64_t num_sent;
        uint8_t address_validated : 1;
        uint8_t sent_full_size : 1;
        uint8_t timing_valid : 1;
        uint8_t data[QUICLY_PATH_CHALLENGE_DATA_LEN];
    } path_challenge;
    /**
     * path response to be sent, if `send_` is set
     */
    struct {
        uint8_t send_;
        uint8_t data[QUICLY_PATH_CHALLENGE_DATA_LEN];
    } path_response;
    /**
     * if this path is the initial path (i.e., the one on which handshake is done)
     */
    uint8_t initial : 1;
    /**
     * if only probe packets have been received (and hence have been sent) on the path
     */
    uint8_t probe_only : 1;
    /**
     * if the path was abandoned
     */
    uint8_t abandoned : 1;
    /**
     * if the path has completed address and MTU validation
     */
    uint8_t validated : 1;
    /* application requested an ACK-eliciting liveness probe on this path */
    uint8_t probe_requested : 1;
    /**
     * when the path was abandoned, or INT64_MAX if not abandoned
     */
    int64_t abandoned_at;
    /** datagram-level byte counts used for per-path anti-amplification */
    uint64_t bytes_received;
    uint64_t bytes_sent;
    uint64_t dcid;
    uint32_t path_id;
};

typedef struct st_quicly_datagram_entry_t {
    ptls_iovec_t payload;
    uint8_t consumed;
} quicly_datagram_entry_t;

typedef struct st_quicly_datagram_queue_t {
    quicly_datagram_entry_t *entries;
    size_t count;
    size_t head;
    size_t capacity;
} quicly_datagram_queue_t;

typedef struct st_quicly_pmtud_t {
    enum { QUICLY_PMTUD_STATE_SEARCHING, QUICLY_PMTUD_STATE_SEARCH_COMPLETE } state;
    uint16_t current_mtu;
    uint16_t lower_bound;
    uint16_t upper_bound;
    uint16_t probe_size;
    uint16_t blackhole_min_lost_size;
    uint16_t blackhole_confirmed_size;
    uint64_t probe_pn;
    uint8_t lost_probes;
    uint8_t lost_datagrams;
    uint64_t blackhole_start_pn;
    uint64_t blackhole_last_lost_pn;
    uint64_t blackhole_next_loss_pn;
    uint64_t blackhole_confirmed_pn;
    int64_t next_search_at;
} quicly_pmtud_t;

typedef struct st_quicly_path_recovery_t {
    struct st_quicly_path_space_t *path_space;
    quicly_pmtud_t pmtud;
    /* ingress PN space for 1-RTT application epoch */
    struct st_quicly_pn_space_t *pn_space;
    /* loss recovery state */
    quicly_loss_t loss;
    /* congestion control state */
    quicly_cc_t cc;
    /* pacer state */
    quicly_pacer_t *pacer;
    /* last transport decision; stats never call the controller or scheduler */
    int64_t stats_pacer_send_at;
    int64_t stats_pacer_observed_at;
    uint8_t stats_has_sendable_data;
    /* egress PN space */
    uint64_t packet_number;
    uint64_t next_pn_to_skip;
    uint64_t pn_path_start;
    /**
     * ACKs for packets with PN below this value count as CC-limited. The value is UINT64_MAX while the sender is CC-limited,
     * and is set to the next PN when the sender has room to send but nothing to send. See `enter_cc_limited` and `exit_cc_limited`.
     */
    uint64_t cc_limited_end_pn;
    uint64_t key_update_pn;
    double last_retransmittable_sent_at[QUICLY_NUM_EPOCHS];
    /* last serviced recovery timer, including attempts without an eligible socket or output credit */
    double last_recovery_at;
    quicly_datagram_queue_t datagram_frame_payloads;
    struct {
        int64_t probing_started_at;
        enum en_quicly_ecn_state { QUICLY_ECN_OFF, QUICLY_ECN_ON, QUICLY_ECN_PROBING } state;
    } ecn;
    uint64_t ecn_acked_counts[3];
    ptls_aead_context_t *egress_aead;
    quicly_ratemeter_t ratemeter;
    uint8_t is_cc_limited : 1;
    /* cumulative packet and byte totals for this logical path across rebinding */
    struct {
        uint64_t sent;
        uint64_t received;
        uint64_t acked;
        uint64_t lost;
        uint64_t bytes_sent;
        uint64_t bytes_received;
        uint64_t bytes_acked;
        uint64_t acked_ecn_counts[3];
    } num_packets;
    struct {
        uint64_t prev_rate;
        uint32_t prev_rtt;
        uint32_t new_rtt;
        uint32_t cwnd;
    } jumpstart;
    uint16_t max_udp_payload_size;
    uint8_t try_jumpstart : 1;
    struct {
        quicly_receive_timestamp_t *buf;
        size_t cap;
        size_t head;
        size_t count;
        uint64_t last_timestamp;
    } receive_timestamps;
    quicly_ranges_t sent_pns;
    uint64_t first_sent_pn;
    uint64_t sent_pns_pruned_below;
} quicly_path_recovery_t;

typedef struct st_quicly_path_space_t {
    /* CID and path-control frames can be exchanged before a path carries packets. */
    quicly_local_cid_set_t local_cid_set;
    quicly_remote_cid_set_t remote_cid_set;
    uint64_t next_expected_cid_seq;
    uint64_t peer_status_seq;
    struct {
        uint64_t error_code;
        quicly_sender_state_t sender;
    } path_abandon;
    struct {
        uint64_t sequence;
        quicly_sender_state_t sender;
        uint8_t is_backup : 1;
        uint8_t has_value : 1;
    } path_status;
    struct {
        uint64_t sequence;
        quicly_sender_state_t sender;
    } path_cids_blocked;
    /* address tuples list */
    struct st_quicly_conn_path_t *addrs[QUICLY_MAX_PATH_ADDRESSES];
    /* back-pointer to connection */
    quicly_conn_t *conn;
    /* monotonic path_id, never reused */
    uint32_t path_id;
    uint8_t is_backup : 1;
    uint8_t peer_status_known : 1;
    uint8_t peer_abandon_received : 1;
    uint8_t abandon_deferred : 1;
    /* Allocated when the first address is attached and retained for the lifetime of this path ID. */
    quicly_path_recovery_t *recovery;
} quicly_path_space_t;

struct st_quicly_delayed_packet_t {
    struct st_quicly_delayed_packet_t *next;
    double at;
    quicly_address_t dest_addr;
    quicly_address_t src_addr;
    quicly_decoded_packet_t packet;
    uint8_t bytes[1];
};

#if QUICLY_HAVE_FLEXICAST
typedef struct st_quicly_flexicast_control_t {
    struct st_quicly_flexicast_control_t *next;
    uint64_t id;
    uint64_t generation;
    uint64_t type;
    uint64_t key_sequence;
    size_t encoded_size;
    quicly_flexicast_flow_id_t flow_id;
    struct {
        uint64_t ack_path_id;
        int64_t queued_at;
        uint64_t delay;
        size_t offset;
    } ack;
    quicly_sender_state_t sender;
    uint8_t state_action;
    uint8_t encoded[1];
} quicly_flexicast_control_t;

typedef struct st_quicly_flexicast_ack_binding_t {
    struct st_quicly_flexicast_ack_binding_t *next;
    uint64_t ack_path_id;
    uint64_t first_control_id;
    uint64_t largest_sent_key_sequence;
    int64_t key_sent_at;
    uint64_t largest_acked_key_sequence;
    quicly_flexicast_flow_id_t flow_id;
} quicly_flexicast_ack_binding_t;

typedef struct st_quicly_flexicast_flow_seq_t {
    struct st_quicly_flexicast_flow_seq_t *next;
    quicly_flexicast_flow_id_t flow_id;
    uint64_t next_announce_seq;
    uint64_t next_state_seq;
    uint64_t next_key_seq;
} quicly_flexicast_flow_seq_t;

typedef struct st_quicly_flexicast_control_state_t {
    quicly_flexicast_control_t *head;
    quicly_flexicast_control_t **tail_ref;
    quicly_flexicast_ack_binding_t *bindings;
    quicly_flexicast_flow_seq_t *flow_seqs;
    quicly_ranges_t retired_ack_paths;
    uint64_t next_id;
    size_t count;
    size_t num_bindings;
    size_t num_flow_seqs;
} quicly_flexicast_control_state_t;
#endif

struct st_quicly_conn_t {
    struct _st_quicly_conn_public_t super;
    quicly_path_space_t path_space_0;
    quicly_path_recovery_t path_recovery_0;
    quicly_path_space_t *path_spaces[QUICLY_MAX_PATH_SPACES];
    quicly_ranges_t abandoned_paths;
    quicly_address_t peer_handshake_address;
    quicly_address_t local_handshake_address;
    quicly_local_cid_alloc_t cid_tag_alloc;
    uint8_t local_cid_limit;
    uint8_t local_multipath_enabled : 1;
    /* handshake tuple selection ends at the first authenticated Handshake packet, independently of TLS completion */
    unsigned handshake_address_locked : 1;
#if QUICLY_HAVE_FLEXICAST
    uint8_t local_flexicast_ipv4 : 1;
    uint8_t local_flexicast_ipv6 : 1;
#endif
    /**
     * the initial context
     */
    struct st_quicly_handshake_space_t *initial;
    /**
     * the handshake context
     */
    struct st_quicly_handshake_space_t *handshake;
    /**
     * 0-RTT and 1-RTT context
     */
    struct st_quicly_application_space_t *application;
    /**
     * hashtable of streams
     */
    khash_t(quicly_stream_t) * streams;
    /**
     *
     */
    struct {
        /**
         *
         */
        struct {
            /**
             * sum of max(offset + len) for all the streams; used for checking if the peer stays in its flow control limit
             */
            uint64_t bytes_consumed;
            /**
             * sum of bytes shifted (read out) from the receive buffers, by calling `quicly_stream_sync_recvbuf`; as bytes are
             * shifted, additional connection-level flow control credits are provided to the peer
             */
            uint64_t bytes_shifted;
            quicly_maxsender_t sender;
        } max_data;
        /**
         *
         */
        struct {
            quicly_maxsender_t uni, bidi;
        } max_streams;
        /**
         *
         */
        struct {
            uint64_t next_sequence;
            uint64_t min_delay_usec; /* local transport parameter advertised during the handshake */
        } ack_frequency;
        struct {
            uint64_t max_per_ack;
            uint8_t exponent;
        } receive_timestamps;
    } ingress;
    /**
     *
     */
    struct {
        /* additional ceiling negotiated after handshake */
        uint16_t max_udp_payload_size;
        /**
         *
         */
        struct {
            uint64_t permitted;
            uint64_t sent;
        } max_data;
        /**
         *
         */
        struct {
            struct st_quicly_max_streams_t {
                uint64_t count;
                quicly_maxsender_t blocked_sender;
            } uni, bidi;
        } max_streams;
        /**
         *
         */
        struct {
            uint64_t generation;
            uint64_t max_acked;
            uint32_t num_inflight;
        } new_token;
        /**
         *
         */
        struct {
            int64_t update_at;
            uint64_t sequence;
        } ack_frequency;
        /**
         * when a PATH_CHALLENGE or PATH_RESPONSE frame is to be sent on any path
         */
        int64_t send_probe_at;

        /**
         * ECN
         */
        struct {
            enum en_quicly_ecn_state state;
            quicly_path_space_t *last_ps;
            uint64_t counts[QUICLY_NUM_EPOCHS][3];
        } ecn;
        /**
         * things to be sent at the stream-level, that are not governed by the stream scheduler
         */
        struct {
            /**
             * list of blocked streams (sorted in ascending order of stream_ids)
             */
            struct {
                quicly_linklist_t uni;
                quicly_linklist_t bidi;
            } blocked;
            /**
             * list of streams with pending control data (e.g., RESET_STREAM)
             */
            quicly_linklist_t control;
        } pending_streams;
        /**
         * send state for DATA_BLOCKED frame that corresponds to the current value of `conn->egress.max_data.permitted`
         */
        quicly_sender_state_t data_blocked;
        /**
         * send state for MAX_PATH_ID frame
         */
        quicly_sender_state_t max_path_id;
        struct {
            quicly_sender_state_t sender;
            uint64_t max_path_id;
        } paths_blocked;
#if QUICLY_HAVE_FLEXICAST
        quicly_flexicast_control_state_t *flexicast_control;
#endif
        /**
         * bit vector indicating if there's any pending crypto data (the insignificant 4 bits), or other non-stream data
         */
        uint8_t pending_flows;
/* The flags below indicate if the respective frames have to be sent or not. There are no false positives. */
#define QUICLY_PENDING_FLOW_NEW_TOKEN_BIT (1 << 4)
#define QUICLY_PENDING_FLOW_HANDSHAKE_DONE_BIT (1 << 5)
/* Indicates that MAX_STREAMS, MAX_DATA, DATA_BLOCKED, STREAMS_BLOCKED, NEW_CONNECTION_ID _might_ have to be sent. There could be
 * false positives; logic for sending each of these frames have the capability of detecting such false positives. The purpose of
 * this bit is to consolidate information as an optimization. */
#define QUICLY_PENDING_FLOW_OTHERS_BIT (1 << 6)
        /**
         * the chosen entry of `quicly_context_t::egress[]`
         */
        uint8_t alt_ctx;
        quicly_path_space_t *sending_ps;
        quicly_datagram_queue_t datagram_frame_payloads;
    } egress;
    /**
     * close reason
     */
    struct {
        quicly_error_t err;
        uint64_t frame_type; /* UINT64_MAX if application close */
        char *reason_phrase;
        uint8_t is_remote : 1;
        unsigned long num_packets_received;
        int64_t send_close_at;
        int64_t close_end_at;
    } connection_close;
    /**
     * crypto data
     */
    struct {
        ptls_t *tls;
        ptls_handshake_properties_t handshake_properties;
        ptls_handshake_properties_t initial_handshake_properties;
        struct {
            ptls_raw_extension_t ext[2];
            ptls_buffer_t buf;
        } transport_params;
        unsigned async_in_progress : 1;
    } crypto;
    /**
     * token (if the token is a Retry token can be determined by consulting the length of retry_scid)
     */
    ptls_iovec_t token;
    /**
     * len=UINT8_MAX if Retry was not used, use client_received_retry() to check
     */
    quicly_cid_t retry_scid;
    /**
     *
     */
    struct {
        /**
         * The moment when the idle timeout fires (including the additional 3 PTO). The value is set to INT64_MAX while the
         * handshake is in progress.
         */
        int64_t at;
        /**
         * idle timeout
         */
        uint8_t should_rearm_on_send : 1;
    } idle_timeout;
    /**
     * records the time when this connection was created
     */
    int64_t created_at;
    /**
     *
     */
    struct {
        union {
            struct {
                struct st_quicly_delayed_packet_linklist_t {
                    struct st_quicly_delayed_packet_t *head, **tail;
                } zero_rtt, handshake, one_rtt;
            };
            struct st_quicly_delayed_packet_linklist_t as_array[3];
        };
        size_t num_packets;
        unsigned slots_newly_processible;
    } delayed_packets;
    /**
     * structure to hold various data used internally
     */
    struct {
        /**
         * This value holds current time that remains constant while quicly functions that deal with time are running. Only
         * available when the lock is held using `lock_now`. `now_double` retains fractional milliseconds.
         */
        int64_t now;
        double now_double;
        /**
         *
         */
        uint8_t lock_count;
        uint8_t reading_clock;
        uint8_t cc_switched;
        struct {
            /**
             * This cache is used to concatenate acked ranges of streams before processing them, reducing the frequency of function
             * calls to `quicly_sendstate_t` and to the application-level send window management callbacks. This approach works,
             * because in most cases acks will contain contiguous ranges of a single stream.
             */
            struct {
                /**
                 * set to INT64_MIN when the cache is invalid
                 */
                quicly_stream_id_t stream_id;
                quicly_sendstate_sent_t args;
            } active_acked_cache;
        } on_ack_stream;
    } stash;
    struct {
        /* version used by the first connection attempt */
        uint32_t original;
        /* aggregate Initial / Handshake packet count at the start of the current conceptual connection */
        uint64_t handshake_packets_sent_at_start;
        /* true after acting on an incompatible Version Negotiation packet */
        uint8_t received : 1;
    } version_negotiation;
};

/* accessors for connection and path state */
static inline void decode_flat_path_index(size_t path_index, size_t *ps_index, size_t *cand_index)
{
    PTLS_BUILD_ASSERT(QUICLY_MAX_PATH_SPACES >= 1);
    PTLS_BUILD_ASSERT(QUICLY_MAX_PATH_ADDRESSES >= 2);
    if (path_index < QUICLY_MAX_PATH_SPACES) {
        *ps_index = path_index;
        *cand_index = 0;
    } else {
        *ps_index = (path_index - QUICLY_MAX_PATH_SPACES) / (QUICLY_MAX_PATH_ADDRESSES - 1);
        *cand_index = 1 + (path_index - QUICLY_MAX_PATH_SPACES) % (QUICLY_MAX_PATH_ADDRESSES - 1);
    }
}

static inline struct st_quicly_conn_path_t *get_path(quicly_conn_t *conn, size_t path_index)
{
    if (path_index < QUICLY_MAX_PATH_SPACES)
        return conn->path_spaces[path_index] != NULL ? conn->path_spaces[path_index]->addrs[0] : NULL;
    if (path_index >= QUICLY_MAX_PATH_INDICES)
        return NULL;
    size_t ps_index = (path_index - QUICLY_MAX_PATH_SPACES) / (QUICLY_MAX_PATH_ADDRESSES - 1);
    size_t cand_index = 1 + (path_index - QUICLY_MAX_PATH_SPACES) % (QUICLY_MAX_PATH_ADDRESSES - 1);
    return conn->path_spaces[ps_index] != NULL ? conn->path_spaces[ps_index]->addrs[cand_index] : NULL;
}

static inline int path_is_validated(const struct st_quicly_conn_path_t *path)
{
    return path->initial || path->validated;
}

static int has_application_path_eligibility(quicly_conn_t *conn)
{
    return conn->super.ctx->path_scheduler != NULL && conn->super.ctx->path_scheduler->is_path_eligible != NULL;
}

static int has_application_data_policy(quicly_conn_t *conn)
{
    return conn->super.ctx->path_scheduler != NULL && conn->super.ctx->path_scheduler->can_send_data != NULL;
}

static int application_path_is_eligible(quicly_conn_t *conn, size_t path_index)
{
    quicly_path_scheduler_t *sched = conn->super.ctx->path_scheduler;
    return sched == NULL || sched->is_path_eligible == NULL || sched->is_path_eligible(sched, conn, path_index);
}

static int resolve_local_cid_path_id(quicly_conn_t *conn, const quicly_decoded_packet_t *packet, uint32_t *path_id)
{
    uint8_t tag = packet->cid.dest.plaintext.path_id;
    uint32_t gen = packet->cid.dest.plaintext.cid_gen;
    if (tag >= QUICLY_MAX_PATH_ID)
        return 0;
    for (size_t p = 0; p < PTLS_ELEMENTSOF(conn->path_spaces); ++p) {
        const quicly_path_space_t *ps = conn->path_spaces[p];
        if (ps == NULL)
            continue;
        for (size_t i = 0; i < PTLS_ELEMENTSOF(ps->local_cid_set.cids); ++i) {
            const quicly_local_cid_t *c = &ps->local_cid_set.cids[i];
            if (c->state != QUICLY_LOCAL_CID_STATE_IDLE && c->cid_tag == tag && c->cid_gen == gen) {
                *path_id = ps->path_id;
                return 1;
            }
        }
    }
    return 0;
}

static inline quicly_path_space_t *find_path_space_by_id(quicly_conn_t *conn, uint32_t path_id)
{
    for (size_t i = 0; i < PTLS_ELEMENTSOF(conn->path_spaces); ++i) {
        if (conn->path_spaces[i] != NULL && conn->path_spaces[i]->path_id == path_id)
            return conn->path_spaces[i];
    }
    return NULL;
}

static inline size_t find_path_space_slot(quicly_conn_t *conn, const quicly_path_space_t *ps)
{
    for (size_t i = 0; i < PTLS_ELEMENTSOF(conn->path_spaces); ++i)
        if (conn->path_spaces[i] == ps)
            return i;
    return SIZE_MAX;
}

static size_t find_free_path_space_slot(quicly_conn_t *conn)
{
    for (size_t i = 1; i < PTLS_ELEMENTSOF(conn->path_spaces); ++i)
        if (conn->path_spaces[i] == NULL)
            return i;
    return SIZE_MAX;
}

static int path_id_is_abandoned(quicly_conn_t *conn, uint32_t path_id)
{
    size_t lo = 0, hi = conn->abandoned_paths.num_ranges;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        const quicly_range_t *r = &conn->abandoned_paths.ranges[mid];
        if ((uint64_t)path_id < r->start) {
            hi = mid;
        } else if ((uint64_t)path_id >= r->end) {
            lo = mid + 1;
        } else {
            return 1;
        }
    }
    return 0;
}

static quicly_error_t mark_path_id_abandoned(quicly_conn_t *conn, uint32_t path_id)
{
    if (quicly_ranges_add(&conn->abandoned_paths, path_id, (uint64_t)path_id + 1) != 0)
        return PTLS_ERROR_NO_MEMORY;
    return 0;
}

static uint64_t skip_range_ids(const quicly_ranges_t *ranges, uint64_t path_id, size_t *range_idx)
{
    while (*range_idx < ranges->num_ranges) {
        const quicly_range_t *r = &ranges->ranges[*range_idx];
        if (path_id < r->start)
            break;
        if (path_id < r->end) {
            path_id = r->end;
            ++(*range_idx);
            break;
        }
        ++(*range_idx);
    }
    return path_id;
}

static uint64_t skip_abandoned_path_ids(const quicly_conn_t *conn, uint64_t path_id, size_t *range_idx)
{
    return skip_range_ids(&conn->abandoned_paths, path_id, range_idx);
}

static inline int local_multipath_enabled(const quicly_transport_parameters_t *params)
{
    return params->enable_multipath || params->initial_max_path_id != 0;
}

int quicly_is_multipath(quicly_conn_t *conn)
{
    return conn->local_multipath_enabled && conn->super.remote.transport_params.enable_multipath &&
           conn->super.version == QUICLY_PROTOCOL_VERSION_1;
}

#if QUICLY_HAVE_FLEXICAST
int quicly_flexicast_supports_ip_version(quicly_conn_t *conn, uint8_t ip_version)
{
    if (conn == NULL || !quicly_is_multipath(conn))
        return 0;
    switch (ip_version) {
    case 4:
        return conn->local_flexicast_ipv4 && conn->super.remote.transport_params.flexicast_support.ipv4;
    case 6:
        return conn->local_flexicast_ipv6 && conn->super.remote.transport_params.flexicast_support.ipv6;
    default:
        return 0;
    }
}

int quicly_flexicast_is_negotiated(quicly_conn_t *conn)
{
    return conn != NULL && quicly_is_multipath(conn) &&
           ((conn->local_flexicast_ipv4 && conn->super.remote.transport_params.flexicast_support.ipv4) ||
            (conn->local_flexicast_ipv6 && conn->super.remote.transport_params.flexicast_support.ipv6));
}

#define QUICLY_MAX_FLEXICAST_CONTROL_PAYLOAD                                                                                       \
    (QUICLY_MIN_CLIENT_INITIAL_SIZE - (1 + QUICLY_MAX_CID_LEN_V1 + QUICLY_SEND_PN_SIZE + QUICLY_AEAD_TAG_SIZE))

static quicly_error_t ensure_flexicast_control_state(quicly_conn_t *conn)
{
    if (conn->egress.flexicast_control == NULL) {
        if ((conn->egress.flexicast_control = calloc(1, sizeof(*conn->egress.flexicast_control))) == NULL)
            return PTLS_ERROR_NO_MEMORY;
        quicly_ranges_init(&conn->egress.flexicast_control->retired_ack_paths);
    }
    return 0;
}

static quicly_flexicast_control_t *flexicast_control_head(const quicly_conn_t *conn)
{
    return conn->egress.flexicast_control != NULL ? conn->egress.flexicast_control->head : NULL;
}

static quicly_flexicast_ack_binding_t *find_flexicast_ack_binding_by_path_id(const quicly_conn_t *conn, uint64_t ack_path_id)
{
    if (conn->egress.flexicast_control == NULL)
        return NULL;
    for (quicly_flexicast_ack_binding_t *b = conn->egress.flexicast_control->bindings; b != NULL; b = b->next) {
        if (b->ack_path_id == ack_path_id)
            return b;
    }
    return NULL;
}

static quicly_flexicast_ack_binding_t *find_flexicast_ack_binding_by_flow_id(const quicly_conn_t *conn,
                                                                             const quicly_flexicast_flow_id_t *flow_id)
{
    if (conn->egress.flexicast_control == NULL)
        return NULL;
    for (quicly_flexicast_ack_binding_t *b = conn->egress.flexicast_control->bindings; b != NULL; b = b->next) {
        if (quicly_flexicast_flow_id_equal(&b->flow_id, flow_id))
            return b;
    }
    return NULL;
}

static size_t find_retired_ack_slot(const quicly_ranges_t *r, uint64_t path_id)
{
    size_t lo = 0, hi = r->num_ranges;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (r->ranges[mid].start <= path_id)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}

static int is_retired_flexicast_ack_path(const quicly_conn_t *conn, uint64_t path_id)
{
    if (conn->egress.flexicast_control == NULL)
        return 0;
    const quicly_ranges_t *r = &conn->egress.flexicast_control->retired_ack_paths;
    size_t slot = find_retired_ack_slot(r, path_id);
    return slot > 0 && path_id < r->ranges[slot - 1].end;
}

static int retired_ack_path_merges(const quicly_ranges_t *r, uint64_t path_id)
{
    size_t slot = find_retired_ack_slot(r, path_id);
    return (slot > 0 && r->ranges[slot - 1].end == path_id) || (slot < r->num_ranges && path_id + 1 == r->ranges[slot].start);
}

/* a path adjoining a retired range can only extend or merge ranges, regardless of
 * unbind order; reserve for remaining bindings and never shrink on a merge */
static quicly_error_t reserve_retired_flexicast_ack_paths(quicly_flexicast_control_state_t *state, uint64_t candidate_id)
{
    quicly_ranges_t *r = &state->retired_ack_paths;
    size_t needed = r->num_ranges + !retired_ack_path_merges(r, candidate_id);
    for (const quicly_flexicast_ack_binding_t *b = state->bindings; b != NULL; b = b->next)
        needed += !retired_ack_path_merges(r, b->ack_path_id);
    if (needed > QUICLY_MAX_FLEXICAST_RETIRED_ACK_RANGES)
        return QUICLY_ERROR_STATE_EXHAUSTION;
    if (r->capacity >= needed)
        return 0;
    size_t capacity = r->capacity * 2;
    if (capacity < needed)
        capacity = needed;
    if (capacity > QUICLY_MAX_FLEXICAST_RETIRED_ACK_RANGES)
        capacity = QUICLY_MAX_FLEXICAST_RETIRED_ACK_RANGES;
    quicly_range_t *ranges = malloc(capacity * sizeof(*ranges));
    if (ranges == NULL)
        return PTLS_ERROR_NO_MEMORY;
    memcpy(ranges, r->ranges, r->num_ranges * sizeof(*ranges));
    if (r->ranges != &r->_initial)
        free(r->ranges);
    r->ranges = ranges;
    r->capacity = capacity;
    return 0;
}

static void retire_flexicast_ack_path(quicly_ranges_t *r, uint64_t path_id)
{
    size_t slot = find_retired_ack_slot(r, path_id);
    int left = slot > 0 && r->ranges[slot - 1].end == path_id;
    int right = slot < r->num_ranges && path_id + 1 == r->ranges[slot].start;
    if (left) {
        r->ranges[slot - 1].end = right ? r->ranges[slot].end : path_id + 1;
        if (right) {
            memmove(r->ranges + slot, r->ranges + slot + 1, (r->num_ranges - slot - 1) * sizeof(*r->ranges));
            --r->num_ranges;
        }
    } else if (right) {
        r->ranges[slot].start = path_id;
    } else {
        assert(r->num_ranges < r->capacity);
        memmove(r->ranges + slot + 1, r->ranges + slot, (r->num_ranges - slot) * sizeof(*r->ranges));
        r->ranges[slot] = (quicly_range_t){path_id, path_id + 1};
        ++r->num_ranges;
    }
}

static inline int is_flexicast_ack_path(const quicly_conn_t *conn, uint64_t path_id)
{
    return find_flexicast_ack_binding_by_path_id(conn, path_id) != NULL || is_retired_flexicast_ack_path(conn, path_id);
}

static void free_flexicast_control(quicly_flexicast_control_t *control)
{
    if (control == NULL)
        return;
    if (control->type == QUICLY_FRAME_TYPE_FC_KEY)
        ptls_clear_memory(control->encoded, control->encoded_size);
    free(control);
}

static void free_flexicast_control_state(quicly_flexicast_control_state_t *state)
{
    if (state == NULL)
        return;
    while (state->head != NULL) {
        quicly_flexicast_control_t *control = state->head;
        state->head = control->next;
        free_flexicast_control(control);
    }
    while (state->bindings != NULL) {
        quicly_flexicast_ack_binding_t *binding = state->bindings;
        state->bindings = binding->next;
        free(binding);
    }
    while (state->flow_seqs != NULL) {
        quicly_flexicast_flow_seq_t *seq = state->flow_seqs;
        state->flow_seqs = seq->next;
        free(seq);
    }
    quicly_ranges_clear(&state->retired_ack_paths);
    free(state);
}

static void arm_flexicast_control_send(quicly_conn_t *conn)
{
    if (conn->application != NULL && conn->application->one_rtt_writable)
        conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
}

static int has_flexicast_control(const quicly_conn_t *conn, const quicly_flexicast_flow_id_t *flow_id, uint64_t type)
{
    if (conn == NULL || conn->egress.flexicast_control == NULL || !quicly_flexicast_flow_id_is_valid(flow_id))
        return 0;
    for (const quicly_flexicast_control_t *c = conn->egress.flexicast_control->head; c != NULL; c = c->next) {
        if (c->type == type && quicly_flexicast_flow_id_equal(&c->flow_id, flow_id))
            return 1;
    }
    return 0;
}

static quicly_error_t alloc_flexicast_control(quicly_conn_t *conn, uint64_t type, size_t encoded_size, int replacing,
                                              quicly_flexicast_control_t **control)
{
    if (conn == NULL || !quicly_flexicast_is_negotiated(conn))
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    if (encoded_size == 0 || encoded_size > QUICLY_MAX_FLEXICAST_CONTROL_PAYLOAD)
        return PTLS_ERROR_LIBRARY;
    quicly_error_t ret = ensure_flexicast_control_state(conn);
    if (ret != 0)
        return ret;
    if ((!replacing && conn->egress.flexicast_control->count >= 256) || conn->egress.flexicast_control->next_id == UINT64_MAX)
        return QUICLY_ERROR_STATE_EXHAUSTION;
    if ((*control = malloc(offsetof(quicly_flexicast_control_t, encoded) + encoded_size)) == NULL)
        return PTLS_ERROR_NO_MEMORY;
    (*control)->type = type;
    (*control)->encoded_size = encoded_size;
    memset(&(*control)->flow_id, 0, sizeof((*control)->flow_id));
    memset(&(*control)->ack, 0, sizeof((*control)->ack));
    return 0;
}

static quicly_error_t enqueue_flexicast_control(quicly_conn_t *conn, quicly_flexicast_control_t *control)
{
    control->next = NULL;
    control->id = conn->egress.flexicast_control->next_id++;
    control->generation = 0;
    control->sender = QUICLY_SENDER_STATE_SEND;
    if (conn->egress.flexicast_control->tail_ref == NULL)
        conn->egress.flexicast_control->tail_ref = &conn->egress.flexicast_control->head;
    *conn->egress.flexicast_control->tail_ref = control;
    conn->egress.flexicast_control->tail_ref = &control->next;
    ++conn->egress.flexicast_control->count;
    arm_flexicast_control_send(conn);
    return 0;
}

static void replenish_local_max_path_id(quicly_conn_t *conn);

static quicly_error_t add_flexicast_ack_binding(quicly_conn_t *conn, uint64_t ack_path_id,
                                                const quicly_flexicast_flow_id_t *flow_id)
{
    quicly_error_t ret;
    if ((ret = ensure_flexicast_control_state(conn)) != 0)
        return ret;
    quicly_flexicast_control_state_t *state = conn->egress.flexicast_control;
    if (state->num_bindings >= QUICLY_MAX_FLEXICAST_ACK_BINDINGS)
        return QUICLY_ERROR_STATE_EXHAUSTION;
    if ((ret = reserve_retired_flexicast_ack_paths(state, ack_path_id)) != 0)
        return ret;
    quicly_flexicast_ack_binding_t *binding = malloc(sizeof(*binding));
    if (binding == NULL)
        return PTLS_ERROR_NO_MEMORY;
    *binding = (quicly_flexicast_ack_binding_t){.next = state->bindings,
                                                .ack_path_id = ack_path_id,
                                                .first_control_id = state->next_id,
                                                .largest_sent_key_sequence = UINT64_MAX,
                                                .largest_acked_key_sequence = UINT64_MAX,
                                                .flow_id = *flow_id};
    state->bindings = binding;
    ++state->num_bindings;
    return 0;
}

quicly_error_t quicly_flexicast_bind_ack_path(quicly_conn_t *conn, uint64_t ack_path_id, const quicly_flexicast_flow_id_t *flow_id)
{
    quicly_error_t ret;

    if (conn == NULL || !quicly_flexicast_is_negotiated(conn))
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    uint64_t limit = quicly_is_client(conn) ? conn->super.remote.max_path_id : conn->super.local.max_path_id;
    if (ack_path_id == 0 || ack_path_id > UINT32_MAX || ack_path_id > limit || !quicly_flexicast_flow_id_is_valid(flow_id))
        return PTLS_ERROR_LIBRARY;
    if ((ack_path_id <= UINT32_MAX && find_path_space_by_id(conn, (uint32_t)ack_path_id) != NULL) ||
        path_id_is_abandoned(conn, (uint32_t)ack_path_id) || is_retired_flexicast_ack_path(conn, ack_path_id))
        return PTLS_ERROR_LIBRARY;
    quicly_flexicast_ack_binding_t *by_path = find_flexicast_ack_binding_by_path_id(conn, ack_path_id);
    quicly_flexicast_ack_binding_t *by_flow = find_flexicast_ack_binding_by_flow_id(conn, flow_id);
    if (by_path != NULL || by_flow != NULL)
        return by_path == by_flow ? 0 : PTLS_ERROR_LIBRARY;
    if ((ret = add_flexicast_ack_binding(conn, ack_path_id, flow_id)) != 0)
        return ret;
    /* binding an ID inside local.max_path_id consumes a unicast slot; replenish client credit */
    if (quicly_is_client(conn) && ack_path_id <= conn->super.local.max_path_id)
        replenish_local_max_path_id(conn);
    return 0;
}

quicly_error_t quicly_flexicast_reserve_ack_path(quicly_conn_t *conn, const quicly_flexicast_flow_id_t *flow_id,
                                                 uint64_t *ack_path_id)
{
    quicly_error_t ret;

    if (conn == NULL || quicly_is_client(conn) || !quicly_flexicast_is_negotiated(conn))
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    if (ack_path_id == NULL || !quicly_flexicast_flow_id_is_valid(flow_id))
        return PTLS_ERROR_LIBRARY;
    quicly_flexicast_ack_binding_t *existing = find_flexicast_ack_binding_by_flow_id(conn, flow_id);
    if (existing != NULL) {
        *ack_path_id = existing->ack_path_id;
        return 0;
    }

    /* reuse an unclaimed path_id within local.max_path_id when available, else allocate local.max_path_id + 1 */
    uint64_t limit = conn->super.local.max_path_id > UINT32_MAX ? UINT32_MAX : conn->super.local.max_path_id;
    uint64_t candidate = 0;
    size_t abandoned_idx = 0, retired_idx = 0;
    const quicly_ranges_t *retired =
        conn->egress.flexicast_control != NULL ? &conn->egress.flexicast_control->retired_ack_paths : NULL;
    for (uint64_t pid = 1; pid <= limit; ++pid) {
        for (;;) {
            uint64_t next = skip_abandoned_path_ids(conn, pid, &abandoned_idx);
            if (retired != NULL)
                next = skip_range_ids(retired, next, &retired_idx);
            if (next == pid)
                break;
            pid = next;
            if (pid > limit)
                break;
        }
        if (pid > limit)
            break;
        if (find_path_space_by_id(conn, (uint32_t)pid) == NULL && find_flexicast_ack_binding_by_path_id(conn, pid) == NULL) {
            candidate = pid;
            break;
        }
    }
    if (candidate == 0) {
        if (limit >= UINT32_MAX)
            return QUICLY_ERROR_STATE_EXHAUSTION;
        candidate = limit + 1;
        /* local.max_path_id bounds all prior unicast/flexicast path IDs */
        assert(find_path_space_by_id(conn, (uint32_t)candidate) == NULL && !is_flexicast_ack_path(conn, candidate) &&
               !path_id_is_abandoned(conn, (uint32_t)candidate));
    }

    if ((ret = add_flexicast_ack_binding(conn, candidate, flow_id)) != 0)
        return ret;

    if (candidate > conn->super.local.max_path_id) {
        conn->super.local.max_path_id = candidate;
        conn->egress.max_path_id = QUICLY_SENDER_STATE_SEND;
        arm_flexicast_control_send(conn);
    } else {
        /* reserving an ID inside local.max_path_id consumes a unicast slot; replenish server credit */
        uint64_t prev = conn->super.local.max_path_id;
        replenish_local_max_path_id(conn);
        if (conn->super.local.max_path_id != prev)
            arm_flexicast_control_send(conn);
    }
    *ack_path_id = candidate;
    return 0;
}

static uint64_t count_flexicast_secondary_paths(const quicly_conn_t *conn, uint64_t max_path_id)
{
    if (conn->egress.flexicast_control == NULL || max_path_id == 0)
        return 0;
    uint64_t count = 0;
    for (const quicly_flexicast_ack_binding_t *b = conn->egress.flexicast_control->bindings; b != NULL; b = b->next) {
        if (b->ack_path_id >= 1 && b->ack_path_id <= max_path_id)
            ++count;
    }
    const quicly_ranges_t *retired = &conn->egress.flexicast_control->retired_ack_paths;
    for (size_t i = 0; i < retired->num_ranges; ++i) {
        uint64_t s = retired->ranges[i].start < 1 ? 1 : retired->ranges[i].start;
        uint64_t e = retired->ranges[i].end > max_path_id + 1 ? max_path_id + 1 : retired->ranges[i].end;
        if (s < e)
            count += e - s;
    }
    return count;
}

static void cancel_flexicast_control(quicly_conn_t *conn, const quicly_flexicast_flow_id_t *flow_id, uint64_t type)
{
    if (conn == NULL || conn->egress.flexicast_control == NULL || !quicly_flexicast_flow_id_is_valid(flow_id))
        return;
    quicly_flexicast_control_state_t *state = conn->egress.flexicast_control;
    for (quicly_flexicast_control_t **ref = &state->head; *ref != NULL;) {
        quicly_flexicast_control_t *control = *ref;
        if ((type == UINT64_MAX || control->type == type) && quicly_flexicast_flow_id_equal(&control->flow_id, flow_id)) {
            *ref = control->next;
            if (*ref == NULL)
                state->tail_ref = ref;
            --state->count;
            free_flexicast_control(control);
        } else {
            ref = &control->next;
        }
    }
}

quicly_error_t quicly_flexicast_unbind_ack_path(quicly_conn_t *conn, const quicly_flexicast_flow_id_t *flow_id)
{
    if (conn == NULL || conn->egress.flexicast_control == NULL || !quicly_flexicast_flow_id_is_valid(flow_id))
        return PTLS_ERROR_LIBRARY;
    quicly_flexicast_ack_binding_t **bref = &conn->egress.flexicast_control->bindings;
    while (*bref != NULL && !quicly_flexicast_flow_id_equal(&(*bref)->flow_id, flow_id))
        bref = &(*bref)->next;
    if (*bref == NULL)
        return PTLS_ERROR_LIBRARY;
    quicly_flexicast_ack_binding_t *binding = *bref;
    uint64_t ack_path_id = binding->ack_path_id;
    retire_flexicast_ack_path(&conn->egress.flexicast_control->retired_ack_paths, ack_path_id);
    *bref = binding->next;
    --conn->egress.flexicast_control->num_bindings;
    cancel_flexicast_control(conn, &binding->flow_id, QUICLY_FRAME_TYPE_PATH_ACK);
    free(binding);
    return 0;
}

static quicly_flexicast_flow_seq_t *find_flexicast_flow_seq(const quicly_conn_t *conn, const quicly_flexicast_flow_id_t *flow_id)
{
    if (conn == NULL || conn->egress.flexicast_control == NULL || !quicly_flexicast_flow_id_is_valid(flow_id))
        return NULL;
    for (quicly_flexicast_flow_seq_t *s = conn->egress.flexicast_control->flow_seqs; s != NULL; s = s->next) {
        if (quicly_flexicast_flow_id_equal(&s->flow_id, flow_id))
            return s;
    }
    return NULL;
}

static quicly_error_t ensure_flexicast_flow_seq(quicly_conn_t *conn, const quicly_flexicast_flow_id_t *flow_id,
                                                quicly_flexicast_flow_seq_t **out)
{
    quicly_flexicast_flow_seq_t *entry = find_flexicast_flow_seq(conn, flow_id);
    if (entry != NULL) {
        *out = entry;
        return 0;
    }
    if (conn->egress.flexicast_control->num_flow_seqs >= QUICLY_MAX_FLEXICAST_FLOW_SEQS)
        return QUICLY_ERROR_STATE_EXHAUSTION;
    entry = calloc(1, sizeof(*entry));
    if (entry == NULL)
        return PTLS_ERROR_NO_MEMORY;
    entry->flow_id = *flow_id;
    entry->next = conn->egress.flexicast_control->flow_seqs;
    conn->egress.flexicast_control->flow_seqs = entry;
    ++conn->egress.flexicast_control->num_flow_seqs;
    *out = entry;
    return 0;
}

static void record_flexicast_sent_seq(quicly_flexicast_flow_seq_t *entry, uint64_t type, uint64_t seq)
{
    uint64_t next_seq = seq < UINT64_MAX ? seq + 1 : UINT64_MAX;
    if (type == QUICLY_FRAME_TYPE_FC_ANNOUNCE && next_seq > entry->next_announce_seq)
        entry->next_announce_seq = next_seq;
    else if (type == QUICLY_FRAME_TYPE_FC_STATE && next_seq > entry->next_state_seq)
        entry->next_state_seq = next_seq;
    else if (type == QUICLY_FRAME_TYPE_FC_KEY && next_seq > entry->next_key_seq)
        entry->next_key_seq = next_seq;
}

void quicly_flexicast_get_sent_sequences(const quicly_conn_t *conn, const quicly_flexicast_flow_id_t *flow_id,
                                         uint64_t *next_announce_seq, uint64_t *next_state_seq, uint64_t *next_key_seq)
{
    const quicly_flexicast_flow_seq_t *entry = find_flexicast_flow_seq(conn, flow_id);
    if (next_announce_seq != NULL)
        *next_announce_seq = entry != NULL ? entry->next_announce_seq : 0;
    if (next_state_seq != NULL)
        *next_state_seq = entry != NULL ? entry->next_state_seq : 0;
    if (next_key_seq != NULL)
        *next_key_seq = entry != NULL ? entry->next_key_seq : 0;
}

quicly_error_t quicly_flexicast_send_announce(quicly_conn_t *conn, const quicly_flexicast_announce_frame_t *frame)
{
    quicly_flexicast_control_t *control;
    quicly_flexicast_flow_seq_t *seq_entry;
    quicly_error_t ret;

    if (conn == NULL || frame == NULL || quicly_is_client(conn))
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    if ((frame->ip_version == 4 && (!conn->local_flexicast_ipv4 || !conn->super.remote.transport_params.flexicast_support.ipv4)) ||
        (frame->ip_version == 6 && (!conn->local_flexicast_ipv6 || !conn->super.remote.transport_params.flexicast_support.ipv6)))
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    if ((ret = alloc_flexicast_control(conn, QUICLY_FRAME_TYPE_FC_ANNOUNCE, quicly_fc_announce_frame_capacity(frame), 0,
                                       &control)) != 0)
        return ret;
    if ((ret = ensure_flexicast_flow_seq(conn, &frame->flow_id, &seq_entry)) != 0) {
        free_flexicast_control(control);
        return ret;
    }
    control->flow_id = frame->flow_id;
    uint8_t *end = quicly_encode_fc_announce_frame(control->encoded, frame);
    control->encoded_size = (size_t)(end - control->encoded);
    record_flexicast_sent_seq(seq_entry, QUICLY_FRAME_TYPE_FC_ANNOUNCE, frame->sequence);
    return enqueue_flexicast_control(conn, control);
}

void quicly_flexicast_cancel_state(quicly_conn_t *conn, const quicly_flexicast_flow_id_t *flow_id)
{
    cancel_flexicast_control(conn, flow_id, QUICLY_FRAME_TYPE_FC_STATE);
}

void quicly_flexicast_cancel_flow_control(quicly_conn_t *conn, const quicly_flexicast_flow_id_t *flow_id)
{
    cancel_flexicast_control(conn, flow_id, UINT64_MAX);
}

int quicly_flexicast_has_pending_announce(const quicly_conn_t *conn, const quicly_flexicast_flow_id_t *flow_id)
{
    return has_flexicast_control(conn, flow_id, QUICLY_FRAME_TYPE_FC_ANNOUNCE);
}

int quicly_flexicast_get_key_sent_at(const quicly_conn_t *conn, const quicly_flexicast_flow_id_t *flow_id, uint64_t sequence,
                                     int64_t *sent_at)
{
    if (conn == NULL || !quicly_flexicast_flow_id_is_valid(flow_id) || sequence > PTLS_QUICINT_MAX || sent_at == NULL)
        return 0;
    const quicly_flexicast_ack_binding_t *binding = find_flexicast_ack_binding_by_flow_id(conn, flow_id);
    if (binding == NULL || binding->largest_sent_key_sequence != sequence)
        return 0;
    *sent_at = binding->key_sent_at;
    return 1;
}

int quicly_flexicast_is_key_acked(const quicly_conn_t *conn, const quicly_flexicast_flow_id_t *flow_id, uint64_t sequence)
{
    if (conn == NULL || !quicly_flexicast_flow_id_is_valid(flow_id))
        return 0;
    const quicly_flexicast_ack_binding_t *binding = find_flexicast_ack_binding_by_flow_id(conn, flow_id);
    return binding != NULL && binding->largest_acked_key_sequence != UINT64_MAX && binding->largest_acked_key_sequence >= sequence;
}

static int has_flexicast_state_action(const quicly_conn_t *conn, const quicly_flexicast_flow_id_t *flow_id, uint8_t action)
{
    if (conn == NULL || conn->egress.flexicast_control == NULL || !quicly_flexicast_flow_id_is_valid(flow_id))
        return 0;
    for (const quicly_flexicast_control_t *c = conn->egress.flexicast_control->head; c != NULL; c = c->next) {
        if (c->type == QUICLY_FRAME_TYPE_FC_STATE && c->state_action == action &&
            quicly_flexicast_flow_id_equal(&c->flow_id, flow_id))
            return 1;
    }
    return 0;
}

static void cancel_flexicast_state_action(quicly_conn_t *conn, const quicly_flexicast_flow_id_t *flow_id, uint8_t action)
{
    if (conn == NULL || conn->egress.flexicast_control == NULL || !quicly_flexicast_flow_id_is_valid(flow_id))
        return;
    quicly_flexicast_control_state_t *state = conn->egress.flexicast_control;
    for (quicly_flexicast_control_t **ref = &state->head; *ref != NULL;) {
        quicly_flexicast_control_t *control = *ref;
        if (control->type == QUICLY_FRAME_TYPE_FC_STATE && control->state_action == action &&
            quicly_flexicast_flow_id_equal(&control->flow_id, flow_id)) {
            *ref = control->next;
            if (*ref == NULL)
                state->tail_ref = ref;
            --state->count;
            free_flexicast_control(control);
        } else {
            ref = &control->next;
        }
    }
}

quicly_error_t quicly_flexicast_send_state(quicly_conn_t *conn, const quicly_flexicast_state_frame_t *frame)
{
    quicly_flexicast_control_t *control;
    quicly_flexicast_flow_seq_t *seq_entry = NULL;
    quicly_error_t ret;

    if (conn == NULL || frame == NULL || (!quicly_is_client(conn) && frame->action != QUICLY_FLEXICAST_STATE_LEAVE))
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    int replacing = frame->action == QUICLY_FLEXICAST_STATE_LISTEN
                        ? has_flexicast_state_action(conn, &frame->flow_id, QUICLY_FLEXICAST_STATE_LISTEN)
                        : has_flexicast_control(conn, &frame->flow_id, QUICLY_FRAME_TYPE_FC_STATE);
    if ((ret = alloc_flexicast_control(conn, QUICLY_FRAME_TYPE_FC_STATE, quicly_fc_state_frame_capacity(frame), replacing,
                                       &control)) != 0)
        return ret;
    if (!quicly_is_client(conn) && (ret = ensure_flexicast_flow_seq(conn, &frame->flow_id, &seq_entry)) != 0) {
        free_flexicast_control(control);
        return ret;
    }
    control->flow_id = frame->flow_id;
    control->state_action = (uint8_t)frame->action;
    uint8_t *end = quicly_encode_fc_state_frame(control->encoded, frame);
    control->encoded_size = (size_t)(end - control->encoded);
    /* LISTEN coalesces only with earlier LISTENs so a queued JOIN is preserved */
    if (frame->action == QUICLY_FLEXICAST_STATE_LISTEN)
        cancel_flexicast_state_action(conn, &frame->flow_id, QUICLY_FLEXICAST_STATE_LISTEN);
    else
        quicly_flexicast_cancel_state(conn, &frame->flow_id);
    if (seq_entry != NULL)
        record_flexicast_sent_seq(seq_entry, QUICLY_FRAME_TYPE_FC_STATE, frame->sequence);
    return enqueue_flexicast_control(conn, control);
}

quicly_error_t quicly_flexicast_send_key(quicly_conn_t *conn, const quicly_flexicast_key_frame_t *frame)
{
    quicly_flexicast_control_t *control;
    quicly_flexicast_flow_seq_t *seq_entry;
    quicly_error_t ret;

    if (conn == NULL || frame == NULL || quicly_is_client(conn))
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    if ((ret = alloc_flexicast_control(conn, QUICLY_FRAME_TYPE_FC_KEY, quicly_fc_key_frame_capacity(frame), 0, &control)) != 0)
        return ret;
    if ((ret = ensure_flexicast_flow_seq(conn, &frame->flow_id, &seq_entry)) != 0) {
        free_flexicast_control(control);
        return ret;
    }
    control->flow_id = frame->flow_id;
    control->key_sequence = frame->sequence;
    uint8_t *end = quicly_encode_fc_key_frame(control->encoded, frame);
    control->encoded_size = (size_t)(end - control->encoded);
    record_flexicast_sent_seq(seq_entry, QUICLY_FRAME_TYPE_FC_KEY, frame->sequence);
    return enqueue_flexicast_control(conn, control);
}

quicly_error_t quicly_flexicast_send_path_ack(quicly_conn_t *conn, const quicly_flexicast_flow_id_t *flow_id,
                                              const quicly_ranges_t *ranges, const uint64_t ecn_counts[3], uint64_t ack_delay_msec,
                                              int64_t now)
{
    static const uint64_t zero_ecn[3] = {0};
    const uint64_t *ecn = ecn_counts != NULL ? ecn_counts : zero_ecn;
    uint8_t buf[QUICLY_MAX_FLEXICAST_CONTROL_PAYLOAD];
    quicly_ranges_t slice;
    quicly_flexicast_ack_binding_t *binding;

    if (conn == NULL || !quicly_is_client(conn) || !quicly_flexicast_is_negotiated(conn))
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    if (!quicly_flexicast_flow_id_is_valid(flow_id) || ranges == NULL || ranges->num_ranges == 0 || ranges->ranges == NULL ||
        ecn[0] > PTLS_QUICINT_MAX || ecn[1] > PTLS_QUICINT_MAX || ecn[2] > PTLS_QUICINT_MAX)
        return PTLS_ERROR_LIBRARY;
    if ((binding = find_flexicast_ack_binding_by_flow_id(conn, flow_id)) == NULL)
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;

    slice = *ranges;
    if (slice.num_ranges > QUICLY_MAX_ACK_BLOCKS) {
        slice.ranges += slice.num_ranges - QUICLY_MAX_ACK_BLOCKS;
        slice.num_ranges = QUICLY_MAX_ACK_BLOCKS;
    }
    for (size_t i = 0; i != slice.num_ranges; ++i) {
        if (slice.ranges[i].start >= slice.ranges[i].end || slice.ranges[i].end - 1 > PTLS_QUICINT_MAX ||
            (i != 0 && slice.ranges[i - 1].end >= slice.ranges[i].start))
            return PTLS_ERROR_LIBRARY;
    }

    const uint64_t units_per_msec = 1000 >> QUICLY_LOCAL_ACK_DELAY_EXPONENT;
    uint64_t scaled_delay = ack_delay_msec > PTLS_QUICINT_MAX / units_per_msec ? PTLS_QUICINT_MAX : ack_delay_msec * units_per_msec;
    uint64_t ack_path_id = binding->ack_path_id;
    uint64_t ecn_copy[3] = {ecn[0], ecn[1], ecn[2]};
    /* reserve an 8-byte varint slot for ack_delay so refreshes overwrite in place */
    uint8_t *end = quicly_encode_path_ack_frame(buf, buf + sizeof(buf) - 1, ack_path_id, &slice, ecn_copy, PTLS_QUICINT_MAX);
    if (end == NULL)
        return PTLS_ERROR_LIBRARY;
    *end++ = QUICLY_FRAME_TYPE_PING;
    size_t encoded_size = (size_t)(end - buf);
    uint64_t largest_ack = slice.ranges[slice.num_ranges - 1].end - 1;
    size_t ack_offset = 1 + quicly_encodev_capacity(ack_path_id) + quicly_encodev_capacity(largest_ack);
    assert(ack_offset + 8 <= encoded_size);
    quicly_encode64(buf + ack_offset, scaled_delay | UINT64_C(0xc000000000000000));

    if (now <= 0) {
        double d = conn->stash.now;
        if (conn->stash.now == 0 && conn->super.ctx->now != NULL)
            conn->super.ctx->now->cb(conn->super.ctx->now, &d);
        now = (int64_t)d;
    }

    /* coalesce at most one pending PATH_ACK per bound flow so unicast stalls cannot starve FC_* frames */
    for (quicly_flexicast_control_t **ref = &conn->egress.flexicast_control->head; *ref != NULL; ref = &(*ref)->next) {
        quicly_flexicast_control_t *existing = *ref;
        if (existing->type != QUICLY_FRAME_TYPE_PATH_ACK || existing->ack.ack_path_id != ack_path_id)
            continue;
        if (conn->egress.flexicast_control->next_id == UINT64_MAX)
            return QUICLY_ERROR_STATE_EXHAUSTION;
        if (existing->encoded_size < encoded_size) {
            quicly_flexicast_control_t *replacement = malloc(offsetof(quicly_flexicast_control_t, encoded) + encoded_size);
            if (replacement == NULL)
                return PTLS_ERROR_NO_MEMORY;
            replacement->next = existing->next;
            replacement->type = QUICLY_FRAME_TYPE_PATH_ACK;
            *ref = replacement;
            if (replacement->next == NULL)
                conn->egress.flexicast_control->tail_ref = &replacement->next;
            free(existing);
            existing = replacement;
        }
        memcpy(existing->encoded, buf, encoded_size);
        existing->flow_id = *flow_id;
        existing->encoded_size = encoded_size;
        existing->id = conn->egress.flexicast_control->next_id++;
        existing->generation = 0;
        existing->sender = QUICLY_SENDER_STATE_SEND;
        existing->ack.ack_path_id = ack_path_id;
        existing->ack.queued_at = now;
        existing->ack.delay = scaled_delay;
        existing->ack.offset = ack_offset;
        arm_flexicast_control_send(conn);
        return 0;
    }

    quicly_flexicast_control_t *control;
    quicly_error_t ret = alloc_flexicast_control(conn, QUICLY_FRAME_TYPE_PATH_ACK, encoded_size, 0, &control);
    if (ret != 0)
        return ret;
    memcpy(control->encoded, buf, encoded_size);
    control->flow_id = *flow_id;
    control->ack.ack_path_id = ack_path_id;
    control->ack.queued_at = now;
    control->ack.delay = scaled_delay;
    control->ack.offset = ack_offset;
    return enqueue_flexicast_control(conn, control);
}
#else
static inline int is_flexicast_ack_path(const quicly_conn_t *conn, uint64_t path_id)
{
    (void)conn;
    (void)path_id;
    return 0;
}

static inline uint64_t count_flexicast_secondary_paths(const quicly_conn_t *conn, uint64_t max_path_id)
{
    (void)conn;
    (void)max_path_id;
    return 0;
}
#endif

static inline int multipath_is_ready(quicly_conn_t *conn)
{
    return quicly_is_multipath(conn) && conn->application != NULL && conn->application->one_rtt_writable &&
           conn->application->cipher.ingress.aead[0] != NULL && ptls_handshake_is_complete(conn->crypto.tls);
}

#if QUICLY_USE_TRACER
#include "quicly-tracer.h"
#endif

struct st_quicly_handle_payload_state_t {
    const uint8_t *src, *const end;
    size_t epoch;
    size_t path_index;
    uint64_t frame_type;
    const quicly_decoded_packet_t *packet;
};

static void crypto_stream_receive(quicly_stream_t *stream, size_t off, const void *src, size_t len);

static const quicly_stream_callbacks_t crypto_stream_callbacks = {quicly_streambuf_destroy, quicly_streambuf_egress_shift,
                                                                  quicly_streambuf_egress_emit, NULL, crypto_stream_receive};

static int update_traffic_key_cb(ptls_update_traffic_key_t *self, ptls_t *tls, int is_enc, size_t epoch, const void *secret);
static quicly_error_t initiate_close(quicly_conn_t *conn, quicly_error_t err, uint64_t frame_type, const char *reason_phrase);
static quicly_error_t handle_close(quicly_conn_t *conn, quicly_error_t err, uint64_t frame_type, ptls_iovec_t reason_phrase);
static quicly_error_t discard_sentmap_by_epoch(quicly_conn_t *conn, unsigned ack_epochs);

quicly_cid_plaintext_t quicly_cid_plaintext_invalid = {.node_id = UINT64_MAX, .thread_id = 0xffffff};

static const quicly_transport_parameters_t default_transport_params = {.max_udp_payload_size = QUICLY_DEFAULT_MAX_UDP_PAYLOAD_SIZE,
                                                                       .ack_delay_exponent = QUICLY_DEFAULT_ACK_DELAY_EXPONENT,
                                                                       .max_ack_delay = QUICLY_DEFAULT_MAX_ACK_DELAY,
                                                                       .min_ack_delay_usec = UINT64_MAX,
                                                                       .active_connection_id_limit =
                                                                           QUICLY_DEFAULT_ACTIVE_CONNECTION_ID_LIMIT};

const quicly_salt_t *quicly_get_salt(uint32_t protocol_version)
{
    static const quicly_salt_t
        v1 = {.initial = {0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
                          0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a},
              .retry = {.key = {0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e},
                        .iv = {0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb}}},
        draft29 = {.initial = {0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97,
                               0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0, 0x43, 0x90, 0xa8, 0x99},
                   .retry = {.key = {0xcc, 0xce, 0x18, 0x7e, 0xd0, 0x9a, 0x09, 0xd0, 0x57, 0x28, 0x15, 0x5a, 0x6c, 0xb9, 0x6b,
                                     0xe1},
                             .iv = {0xe5, 0x49, 0x30, 0xf9, 0x7f, 0x21, 0x36, 0xf0, 0x53, 0x0a, 0x8c, 0x1c}}},
        draft27 = {
            .initial = {0xc3, 0xee, 0xf7, 0x12, 0xc7, 0x2e, 0xbb, 0x5a, 0x11, 0xa7,
                        0xd2, 0x43, 0x2b, 0xb4, 0x63, 0x65, 0xbe, 0xf9, 0xf5, 0x02},
            .retry = {.key = {0x4d, 0x32, 0xec, 0xdb, 0x2a, 0x21, 0x33, 0xc8, 0x41, 0xe4, 0x04, 0x3d, 0xf2, 0x7d, 0x44, 0x30},
                      .iv = {0x4d, 0x16, 0x11, 0xd0, 0x55, 0x13, 0xa5, 0x52, 0xc5, 0x87, 0xd5, 0x75}}};

    switch (protocol_version) {
    case QUICLY_PROTOCOL_VERSION_1:
        return &v1;
    case QUICLY_PROTOCOL_VERSION_DRAFT29:
        return &draft29;
    case QUICLY_PROTOCOL_VERSION_DRAFT27:
        return &draft27;
    default:
        return NULL;
    }
}

static size_t do_select_with_ratio255(const uint8_t *ratios, size_t num_ratios, uint8_t r)
{
    assert(r < 255);

    unsigned acc = 0;
    for (size_t i = 0; i < num_ratios; ++i) {
        acc += ratios[i];
        assert(acc <= 255 || !"sum of quicly_context_t::alt_egress_ratio[] must not exceed 255");
        if (r < acc)
            return i + 1;
    }
    return 0;
}

/**
 * Given `num_ratios` probabilities each multiplied by 255, returns `i + 1` with the probability of `ratios[i]`, or 0 with the
 * remaining probability. The sum of `ratios` must not exceed 255.
 */
static size_t select_with_ratio255(const uint8_t *ratios, size_t num_ratios, void (*random_bytes)(void *, size_t))
{
    uint16_t r;
    random_bytes(&r, sizeof(r));
    return do_select_with_ratio255(ratios, num_ratios, r * 255u >> 16); /* normalize to [0, 255) */
}

static void lock_now(quicly_conn_t *conn, int is_reentrant)
{
    if (conn->stash.now == 0) {
        assert(conn->stash.lock_count == 0);
        assert(!conn->stash.reading_clock);
        conn->stash.reading_clock = 1;
        conn->super.ctx->now->cb(conn->super.ctx->now, &conn->stash.now_double);
        conn->stash.reading_clock = 0;
        conn->stash.now = conn->stash.now_double;
    } else {
        assert(is_reentrant && "caller must be reentrant");
        assert(conn->stash.lock_count != 0);
    }

    ++conn->stash.lock_count;
}

static void unlock_now(quicly_conn_t *conn)
{
    assert(conn->stash.now != 0);

    if (--conn->stash.lock_count == 0) {
        conn->stash.now = 0;
        conn->stash.now_double = NAN;
    }
}

static void set_address(quicly_address_t *addr, struct sockaddr *sa)
{
    if (sa == NULL) {
        addr->sa.sa_family = AF_UNSPEC;
        return;
    }

    switch (sa->sa_family) {
    case AF_UNSPEC:
        addr->sa.sa_family = AF_UNSPEC;
        break;
    case AF_INET:
        addr->sin = *(struct sockaddr_in *)sa;
        break;
    case AF_INET6:
        addr->sin6 = *(struct sockaddr_in6 *)sa;
        break;
    default:
        memset(addr, 0xff, sizeof(*addr));
        assert(!"unexpected address type");
        break;
    }
}

static ptls_cipher_suite_t *get_aes128gcmsha256(quicly_context_t *ctx)
{
    ptls_cipher_suite_t **cs;

    for (cs = ctx->tls->cipher_suites;; ++cs) {
        assert(*cs != NULL);
        if ((*cs)->id == PTLS_CIPHER_SUITE_AES_128_GCM_SHA256)
            break;
    }
    return *cs;
}

static inline uint8_t get_epoch(uint8_t first_byte)
{
    if (!QUICLY_PACKET_IS_LONG_HEADER(first_byte))
        return QUICLY_EPOCH_1RTT;

    switch ((first_byte | QUICLY_QUIC_BIT) & QUICLY_PACKET_TYPE_BITMASK) {
    case QUICLY_PACKET_TYPE_INITIAL:
        return QUICLY_EPOCH_INITIAL;
    case QUICLY_PACKET_TYPE_HANDSHAKE:
        return QUICLY_EPOCH_HANDSHAKE;
    case QUICLY_PACKET_TYPE_0RTT:
        return QUICLY_EPOCH_0RTT;
    default:
        assert(!"FIXME");
    }
}

static ptls_aead_context_t *create_retry_aead(quicly_context_t *ctx, uint32_t protocol_version, int is_enc)
{
    const quicly_salt_t *salt = quicly_get_salt(protocol_version);
    assert(salt != NULL);

    ptls_cipher_suite_t *algo = get_aes128gcmsha256(ctx);
    ptls_aead_context_t *aead = ptls_aead_new_direct(algo->aead, is_enc, salt->retry.key, salt->retry.iv);
    assert(aead != NULL);
    return aead;
}

static void dispose_cipher(struct st_quicly_cipher_context_t *ctx)
{
    ptls_aead_free(ctx->aead);
    ptls_cipher_free(ctx->header_protection);
}

static void clear_datagram_queue(quicly_datagram_queue_t *q)
{
    if (q->entries != NULL) {
        for (size_t i = 0; i != q->count; ++i) {
            size_t idx = (q->head + i) % q->capacity;
            if (q->entries[idx].payload.len != 0)
                free(q->entries[idx].payload.base);
        }
        free(q->entries);
        q->entries = NULL;
    }
    q->count = 0;
    q->head = 0;
    q->capacity = 0;
}

static void consume_marked_datagrams(quicly_datagram_queue_t *q)
{
    size_t kept = 0;
    for (size_t i = 0; i != q->count; ++i) {
        size_t src = (q->head + i) % q->capacity;
        if (q->entries[src].consumed) {
            if (q->entries[src].payload.len != 0)
                free(q->entries[src].payload.base);
            q->entries[src] = (quicly_datagram_entry_t){0};
        } else {
            size_t dst = (q->head + kept) % q->capacity;
            if (dst != src) {
                q->entries[dst] = q->entries[src];
                q->entries[src] = (quicly_datagram_entry_t){0};
            }
            ++kept;
        }
    }
    q->count = kept;
    if (q->count == 0)
        q->head = 0;
}

static void unmark_datagram_queue(quicly_datagram_queue_t *q)
{
    for (size_t i = 0; i != q->count; ++i)
        q->entries[(q->head + i) % q->capacity].consumed = 0;
}

static size_t datagram_queue_limit(quicly_conn_t *conn)
{
    size_t limit = conn->super.ctx->max_datagram_frame_payloads;
    return limit != 0 ? limit : QUICLY_DEFAULT_MAX_DATAGRAM_FRAME_PAYLOADS;
}

static size_t enqueue_datagram_queue(quicly_conn_t *conn, quicly_datagram_queue_t *q, ptls_iovec_t *datagrams, size_t num_datagrams)
{
    size_t limit = datagram_queue_limit(conn);
    if (limit > SIZE_MAX / sizeof(q->entries[0]) || q->count >= limit || num_datagrams == 0)
        return 0;
    if (num_datagrams > limit - q->count)
        num_datagrams = limit - q->count;

    size_t needed = q->count + num_datagrams;
    if (needed > q->capacity) {
        size_t capacity = q->capacity != 0 ? q->capacity * 2 : 8;
        while (capacity < needed)
            capacity *= 2;
        if (capacity > limit)
            capacity = limit;
        quicly_datagram_entry_t *entries = malloc(sizeof(*entries) * capacity);
        if (entries != NULL) {
            for (size_t i = 0; i != q->count; ++i)
                entries[i] = q->entries[(q->head + i) % q->capacity];
            free(q->entries);
            q->entries = entries;
            q->capacity = capacity;
            q->head = 0;
        }
    }
    size_t enqueued = 0;
    for (size_t i = 0; i != num_datagrams; ++i) {
        if (q->count == q->capacity)
            break;
        void *copied = (void *)"";
        if (datagrams[i].len != 0) {
            if (datagrams[i].base == NULL || (copied = malloc(datagrams[i].len)) == NULL)
                break;
            memcpy(copied, datagrams[i].base, datagrams[i].len);
        }
        size_t slot = (q->head + q->count) % q->capacity;
        q->entries[slot] = (quicly_datagram_entry_t){.payload = ptls_iovec_init(copied, datagrams[i].len)};
        ++q->count;
        ++enqueued;
    }
    return enqueued;
}

/**
 * changes the raw bytes being referred to by `packet` to `octets`
 */
static void adjust_pointers_of_decoded_packet(quicly_decoded_packet_t *packet, uint8_t *octets)
{
    uint8_t *orig = packet->octets.base;
    uintptr_t diff = (uintptr_t)octets - (uintptr_t)packet->octets.base;

#define ADJUST(memb, nullable)                                                                                                     \
    do {                                                                                                                           \
        if (!(nullable && packet->memb == NULL)) {                                                                                 \
            assert(orig <= packet->memb && packet->memb <= orig + packet->octets.len);                                             \
            packet->memb = (void *)((uintptr_t)packet->memb + diff);                                                               \
        }                                                                                                                          \
    } while (0)
    ADJUST(octets.base, 0);
    ADJUST(cid.dest.encrypted.base, 1);
    ADJUST(cid.src.base, 1);
    ADJUST(token.base, 1);
#undef ADJUST
}

static int is_retry(quicly_conn_t *conn)
{
    return conn->retry_scid.len != UINT8_MAX;
}

static int needs_cid_auth(quicly_conn_t *conn)
{
    switch (conn->super.version) {
    case QUICLY_PROTOCOL_VERSION_1:
    case QUICLY_PROTOCOL_VERSION_DRAFT29:
        return 1;
    default:
        return 0;
    }
}

static double get_max_sentmap_expiration_time(quicly_conn_t *conn)
{
    double expiration = 0;
    size_t max_ps = quicly_is_multipath(conn) ? PTLS_ELEMENTSOF(conn->path_spaces) : 1;

    for (size_t i = 0; i < max_ps; ++i) {
        quicly_path_space_t *ps = conn->path_spaces[i];
        if (ps != NULL && ps->recovery != NULL) {
            /* Include recovery for any bound address, with path zero as the fallback. */
            int bound = i == 0;
            for (size_t a = 0; !bound && a < PTLS_ELEMENTSOF(ps->addrs); ++a)
                bound = ps->addrs[a] != NULL;
            if (!bound)
                continue;
            double candidate =
                quicly_loss_get_sentmap_expiration_time(&ps->recovery->loss, conn->super.remote.transport_params.max_ack_delay);
            if (expiration < candidate)
                expiration = candidate;
        }
    }

    return expiration;
}

static double get_max_pto(quicly_conn_t *conn)
{
    double max_pto = 0;
    size_t max_ps = quicly_is_multipath(conn) ? PTLS_ELEMENTSOF(conn->path_spaces) : 1;

    for (size_t i = 0; i < max_ps; ++i) {
        quicly_path_space_t *ps = conn->path_spaces[i];
        if (ps == NULL || ps->addrs[0] == NULL || ps->addrs[0]->abandoned)
            continue;
        double pto = quicly_rtt_get_pto(&ps->recovery->loss.rtt, conn->super.remote.transport_params.max_ack_delay,
                                        ps->recovery->loss.conf->min_pto);
        if (max_pto < pto)
            max_pto = pto;
    }

    return max_pto;
}

static int64_t add_three_max_pto(quicly_conn_t *conn, double at)
{
    double deadline = ceil(at + 3 * get_max_pto(conn));
    return deadline < (double)INT64_MAX ? (int64_t)deadline : INT64_MAX;
}

/**
 * converts ECN bits to index in the order of ACK-ECN field (i.e., ECT(0) -> 0, ECT(1) -> 1, CE -> 2)
 */
static size_t get_ecn_index_from_bits(uint8_t bits)
{
    assert(1 <= bits && bits <= 3);
    return (18 >> bits) & 3;
}

static void update_ecn_state(quicly_conn_t *conn, quicly_path_space_t *ps, enum en_quicly_ecn_state new_state)
{
    assert(new_state == QUICLY_ECN_ON || new_state == QUICLY_ECN_OFF);

    ps->recovery->ecn.state = new_state;
    if (ps == conn->path_spaces[0])
        conn->egress.ecn.state = new_state;
    if (new_state == QUICLY_ECN_ON) {
        ++conn->super.stats.num_paths.ecn_validated;
    } else {
        ++conn->super.stats.num_paths.ecn_failed;
    }

    QUICLY_PROBE(ECN_VALIDATION, conn, conn->stash.now, (int)new_state);
    QUICLY_LOG_CONN(ecn_validation, conn, { PTLS_LOG_ELEMENT_NUMBER(state, (int)new_state); });
}

static struct st_quicly_context_egress_t *get_egress_context(quicly_conn_t *conn)
{
    return &conn->super.ctx->egress[conn->egress.alt_ctx];
}

static int is_l4s(quicly_conn_t *conn)
{
    return get_egress_context(conn)->ecn == QUICLY_ECN_MODE_L4S;
}

static void ack_frequency_set_next_update_at(quicly_conn_t *conn)
{
    if (conn->super.remote.transport_params.min_ack_delay_usec != UINT64_MAX)
        conn->egress.ack_frequency.update_at = ceil(conn->stash.now_double + get_max_sentmap_expiration_time(conn));
}

size_t quicly_decode_packet(quicly_context_t *ctx, quicly_decoded_packet_t *packet, const uint8_t *datagram, size_t datagram_size,
                            size_t *off)
{
    const uint8_t *src = datagram, *src_end = datagram + datagram_size;

    assert(*off <= datagram_size);

    packet->octets = ptls_iovec_init(src + *off, datagram_size - *off);
    if (packet->octets.len < 2)
        goto Error;
    packet->datagram_size = datagram_size;
    packet->first_packet = *off == 0;
    packet->token = ptls_iovec_init(NULL, 0);
    packet->decrypted.pn = UINT64_MAX;
    packet->receive_delay = 0;
    packet->ecn = 0; /* non-ECT */
    packet->path_id = 0;
    packet->inferior_path = 0; /* applications that know better set this explicitly after decoding */

    /* move the cursor to the second byte */
    src += *off + 1;

    if (QUICLY_PACKET_IS_LONG_HEADER(packet->octets.base[0])) {
        /* long header */
        uint64_t rest_length;
        if (src_end - src < 5)
            goto Error;
        packet->version = quicly_decode32(&src);
        packet->cid.dest.encrypted.len = *src++;
        if (src_end - src < packet->cid.dest.encrypted.len + 1)
            goto Error;
        packet->cid.dest.encrypted.base = (uint8_t *)src;
        src += packet->cid.dest.encrypted.len;
        packet->cid.src.len = *src++;
        if (src_end - src < packet->cid.src.len)
            goto Error;
        packet->cid.src.base = (uint8_t *)src;
        src += packet->cid.src.len;
        switch (packet->version) {
        case QUICLY_PROTOCOL_VERSION_1:
        case QUICLY_PROTOCOL_VERSION_DRAFT29:
        case QUICLY_PROTOCOL_VERSION_DRAFT27:
            /* these are the recognized versions, and they share the same packet header format */
            if ((packet->octets.base[0] & QUICLY_QUIC_BIT) == 0 && !ctx->transport_params.grease_quic_bit)
                goto Error;
            if (packet->cid.dest.encrypted.len > QUICLY_MAX_CID_LEN_V1 || packet->cid.src.len > QUICLY_MAX_CID_LEN_V1)
                goto Error;
            if (((packet->octets.base[0] | QUICLY_QUIC_BIT) & QUICLY_PACKET_TYPE_BITMASK) == QUICLY_PACKET_TYPE_RETRY) {
                /* retry */
                if (src_end - src <= PTLS_AESGCM_TAG_SIZE)
                    goto Error;
                packet->token = ptls_iovec_init(src, src_end - src - PTLS_AESGCM_TAG_SIZE);
                src += packet->token.len;
                packet->encrypted_off = src - packet->octets.base;
            } else {
                /* coalescible long header packet */
                if (((packet->octets.base[0] | QUICLY_QUIC_BIT) & QUICLY_PACKET_TYPE_BITMASK) == QUICLY_PACKET_TYPE_INITIAL) {
                    /* initial has a token */
                    uint64_t token_len;
                    if ((token_len = quicly_decodev(&src, src_end)) == UINT64_MAX)
                        goto Error;
                    if (src_end - src < token_len)
                        goto Error;
                    packet->token = ptls_iovec_init(src, token_len);
                    src += token_len;
                }
                if ((rest_length = quicly_decodev(&src, src_end)) == UINT64_MAX)
                    goto Error;
                if (rest_length < 1)
                    goto Error;
                if (src_end - src < rest_length)
                    goto Error;
                packet->encrypted_off = src - packet->octets.base;
                packet->octets.len = packet->encrypted_off + rest_length;
            }
            switch ((packet->octets.base[0] | QUICLY_QUIC_BIT) & QUICLY_PACKET_TYPE_BITMASK) {
            case QUICLY_PACKET_TYPE_INITIAL:
            case QUICLY_PACKET_TYPE_0RTT:
                packet->cid.dest.plaintext = (quicly_cid_plaintext_t){0};
                if (ctx->cid_encryptor == NULL || packet->cid.dest.encrypted.len == 0 ||
                    ctx->cid_encryptor->decrypt_cid(ctx->cid_encryptor, &packet->cid.dest.plaintext,
                                                    packet->cid.dest.encrypted.base, packet->cid.dest.encrypted.len) == SIZE_MAX)
                    packet->cid.dest.plaintext = quicly_cid_plaintext_invalid;
                packet->cid.dest.might_be_client_generated = 1;
                break;
            default:
                if (ctx->cid_encryptor != NULL) {
                    if (packet->cid.dest.encrypted.len == 0)
                        goto Error;
                    packet->cid.dest.plaintext = (quicly_cid_plaintext_t){0};
                    if (ctx->cid_encryptor->decrypt_cid(ctx->cid_encryptor, &packet->cid.dest.plaintext,
                                                        packet->cid.dest.encrypted.base,
                                                        packet->cid.dest.encrypted.len) == SIZE_MAX)
                        goto Error;
                } else {
                    packet->cid.dest.plaintext = quicly_cid_plaintext_invalid;
                }
                packet->cid.dest.might_be_client_generated = 0;
                break;
            }
            break;
        default:
            /* VN packet or packets of unknown version cannot be parsed. `encrypted_off` is set to the first byte after SCID. */
            packet->cid.dest.plaintext = (quicly_cid_plaintext_t){0};
            if (ctx->cid_encryptor == NULL || packet->cid.dest.encrypted.len == 0 ||
                ctx->cid_encryptor->decrypt_cid(ctx->cid_encryptor, &packet->cid.dest.plaintext, packet->cid.dest.encrypted.base,
                                                packet->cid.dest.encrypted.len) == SIZE_MAX)
                packet->cid.dest.plaintext = quicly_cid_plaintext_invalid;
            packet->cid.dest.might_be_client_generated = 1;
            packet->encrypted_off = src - packet->octets.base;
            break;
        }
        packet->_is_stateless_reset_cached = QUICLY__DECODED_PACKET_CACHED_NOT_STATELESS_RESET;
    } else {
        /* short header */
        if ((packet->octets.base[0] & QUICLY_QUIC_BIT) == 0 && !ctx->transport_params.grease_quic_bit)
            goto Error;
        if (ctx->cid_encryptor != NULL) {
            if (src_end - src < QUICLY_MAX_CID_LEN_V1)
                goto Error;
            packet->cid.dest.plaintext = (quicly_cid_plaintext_t){0};
            size_t local_cidl = ctx->cid_encryptor->decrypt_cid(ctx->cid_encryptor, &packet->cid.dest.plaintext, src, 0);
            if (local_cidl == SIZE_MAX)
                goto Error;

            packet->cid.dest.encrypted = ptls_iovec_init(src, local_cidl);
            src += local_cidl;
        } else {
            packet->cid.dest.encrypted = ptls_iovec_init(NULL, 0);
            packet->cid.dest.plaintext = quicly_cid_plaintext_invalid;
        }
        packet->cid.dest.might_be_client_generated = 0;
        packet->cid.src = ptls_iovec_init(NULL, 0);
        packet->version = 0;
        packet->encrypted_off = src - packet->octets.base;
        packet->_is_stateless_reset_cached = QUICLY__DECODED_PACKET_CACHED_MAYBE_STATELESS_RESET;
    }

    *off += packet->octets.len;
    return packet->octets.len;

Error:
    return SIZE_MAX;
}

uint64_t quicly_determine_packet_number(uint32_t truncated, size_t num_bits, uint64_t expected)
{
    uint64_t win = (uint64_t)1 << num_bits, candidate = (expected & ~(win - 1)) | truncated;

    if (candidate + win / 2 <= expected)
        return candidate + win;
    if (candidate > expected + win / 2 && candidate >= win)
        return candidate - win;
    return candidate;
}

static unsigned get_pto_outstanding_epochs(quicly_conn_t *conn, quicly_path_space_t *ps);

static void assert_consistency(quicly_conn_t *conn, quicly_path_space_t *serviced_path)
{
    if (conn->super.state >= QUICLY_STATE_CLOSING) {
        assert(serviced_path == NULL || conn->stash.now < quicly_get_first_timeout(conn));
        return;
    }

    size_t max_ps = quicly_is_multipath(conn) ? PTLS_ELEMENTSOF(conn->path_spaces) : 1;
    for (size_t i = 0; i < max_ps; ++i) {
        if (conn->path_spaces[i] != NULL && conn->path_spaces[i]->recovery != NULL) {
            quicly_loss_t *loss = &conn->path_spaces[i]->recovery->loss;
            if (loss->loss_time != INT64_MAX || get_pto_outstanding_epochs(conn, conn->path_spaces[i]) != 0) {
                assert(loss->alarm_at != INT64_MAX);
            } else {
                assert(loss->loss_time == INT64_MAX);
            }
            /* other paths may still have due alarms; also allow due timers before address validation */
            if (serviced_path == conn->path_spaces[i] && conn->super.remote.address_validation.validated)
                assert(conn->stash.now < loss->alarm_at);
        }
    }
}

static quicly_error_t on_invalid_ack(quicly_sentmap_t *map, const quicly_sent_packet_t *packet, int acked, quicly_sent_t *sent)
{
    if (acked)
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    return 0;
}

/**
 * callback of a sentmap entry that has been allocated but carries nothing (e.g., a frame being dropped after allocating the entry)
 */
static quicly_error_t on_ack_noop(quicly_sentmap_t *map, const quicly_sent_packet_t *packet, int acked, quicly_sent_t *sent)
{
    return 0;
}

static int next_grease_quic_bit(ptls_context_t *tlsctx)
{
    static __thread struct {
        uint64_t bits;
        unsigned remaining;
        void (*random_bytes)(void *, size_t);
    } cached_rand;

    /* consume every random bit, amortizing the RNG call across 64 packets */
    if (cached_rand.remaining == 0 || cached_rand.random_bytes != tlsctx->random_bytes) {
        cached_rand.random_bytes = tlsctx->random_bytes;
        tlsctx->random_bytes(&cached_rand.bits, sizeof(cached_rand.bits));
        cached_rand.remaining = sizeof(cached_rand.bits) * 8;
    }
    int bit = cached_rand.bits & 1;
    cached_rand.bits >>= 1;
    --cached_rand.remaining;
    return bit;
}

static uint64_t calc_next_pn_to_skip(ptls_context_t *tlsctx, uint64_t next_pn, uint32_t cwnd, uint64_t mtu)
{
    static __thread struct {
        uint32_t values[8];
        size_t off;
    } cached_rand;

    if (cached_rand.off == 0) {
        tlsctx->random_bytes(cached_rand.values, sizeof(cached_rand.values));
        cached_rand.off = PTLS_ELEMENTSOF(cached_rand.values);
    }

    /* on average, skip one PN per every min(256 packets, 8 * CWND) */
    uint32_t packet_cwnd = cwnd / mtu;
    if (packet_cwnd < 32)
        packet_cwnd = 32;
    uint64_t skip_after = cached_rand.values[--cached_rand.off] % (16 * packet_cwnd);
    return next_pn + 1 + skip_after;
}

static void init_max_streams(struct st_quicly_max_streams_t *m)
{
    m->count = 0;
    quicly_maxsender_init(&m->blocked_sender, -1);
}

static quicly_error_t update_max_streams(struct st_quicly_max_streams_t *m, uint64_t count)
{
    if (count > (uint64_t)1 << 60)
        return QUICLY_TRANSPORT_ERROR_STREAM_LIMIT;

    if (m->count < count)
        m->count = count;

    return 0;
}

int quicly_connection_is_ready(quicly_conn_t *conn)
{
    return conn->application != NULL;
}

quicly_error_t quicly_get_close_reason(quicly_conn_t *conn, uint64_t *offending_frame_type, const char **reason_phrase,
                                       int *is_remote)
{
    assert(conn->super.state >= QUICLY_STATE_CLOSING);
    if (offending_frame_type != NULL)
        *offending_frame_type = conn->connection_close.frame_type;
    if (reason_phrase != NULL)
        *reason_phrase = conn->connection_close.reason_phrase;
    if (is_remote != NULL)
        *is_remote = conn->connection_close.is_remote;
    return conn->connection_close.err;
}

static int stream_is_destroyable(quicly_stream_t *stream)
{
    if (!quicly_recvstate_transfer_complete(&stream->recvstate))
        return 0;
    if (!quicly_sendstate_transfer_complete(&stream->sendstate))
        return 0;
    /* check delivery of ordinary RESET_STREAM; it is not covered by quicly_sendstate_transfer_complete */
    return stream->sendstate.eos_state == QUICLY_SENDSTATE_EOS_STATE_DELIVERED;
}

static void sched_stream_control(quicly_stream_t *stream)
{
    assert(stream->stream_id >= 0);

    if (!quicly_linklist_is_linked(&stream->_send_aux.pending_link.control))
        quicly_linklist_insert(stream->conn->egress.pending_streams.control.prev, &stream->_send_aux.pending_link.control);
}

static void resched_stream_data(quicly_stream_t *stream)
{
    if (stream->stream_id < 0) {
        assert(-4 <= stream->stream_id);
        uint8_t mask = 1 << -(1 + stream->stream_id);
        assert((mask & (QUICLY_PENDING_FLOW_NEW_TOKEN_BIT | QUICLY_PENDING_FLOW_HANDSHAKE_DONE_BIT |
                        QUICLY_PENDING_FLOW_OTHERS_BIT)) == 0);
        if (stream->sendstate.pending.num_ranges != 0) {
            stream->conn->egress.pending_flows |= mask;
        } else {
            stream->conn->egress.pending_flows &= ~mask;
        }
        return;
    }

    /* do nothing if blocked */
    if (stream->streams_blocked)
        return;

    quicly_stream_scheduler_t *scheduler = stream->conn->super.ctx->stream_scheduler;
    scheduler->update_state(scheduler, stream);
}

static int should_send_max_data(quicly_conn_t *conn)
{
    return quicly_maxsender_should_send_max(&conn->ingress.max_data.sender, conn->ingress.max_data.bytes_shifted,
                                            conn->ingress.max_data.bytes_consumed,
                                            (uint32_t)conn->super.ctx->transport_params.max_data, 512);
}

static int should_send_max_stream_data(quicly_stream_t *stream)
{
    if (stream->recvstate.eos != UINT64_MAX)
        return 0;
    return quicly_maxsender_should_send_max(&stream->_send_aux.max_stream_data_sender, stream->recvstate.data_off,
                                            stream->recvstate.received.last->end, stream->_recv_aux.window, 512);
}

int quicly_stream_sync_sendbuf(quicly_stream_t *stream, int activate)
{
    int ret;

    if (activate) {
        if ((ret = quicly_sendstate_activate(&stream->sendstate)) != 0)
            return ret;
    }

    resched_stream_data(stream);
    return 0;
}

static void release_ingress_credit(quicly_conn_t *conn, uint64_t bytes)
{
    if (bytes == 0)
        return;

    conn->ingress.max_data.bytes_shifted += bytes;
    if (should_send_max_data(conn))
        conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
}

void quicly_stream_sync_recvbuf(quicly_stream_t *stream, size_t shift_amount)
{
    uint64_t bytes_allocated = quicly_recvstate_bytes_allocated(&stream->recvstate),
             bytes_released = bytes_allocated > stream->recvstate.data_off ? bytes_allocated - stream->recvstate.data_off : 0;
    if (bytes_released > shift_amount)
        bytes_released = shift_amount;

    stream->recvstate.data_off += shift_amount;

    if (stream->stream_id < 0)
        return;

    release_ingress_credit(stream->conn, bytes_released);
    if (should_send_max_stream_data(stream))
        sched_stream_control(stream);
}

/* calculate the active_connection_id_limit we advertise and enforce locally */
static size_t local_active_cid_limit(const quicly_context_t *ctx)
{
    PTLS_BUILD_ASSERT(QUICLY_LOCAL_ACTIVE_CONNECTION_ID_LIMIT >= QUICLY_MIN_ACTIVE_CONNECTION_ID_LIMIT);
    PTLS_BUILD_ASSERT(QUICLY_LOCAL_ACTIVE_CONNECTION_ID_LIMIT <= UINT8_MAX);

    uint64_t limit = ctx->transport_params.active_connection_id_limit;
    if (limit == 0 || limit > QUICLY_LOCAL_ACTIVE_CONNECTION_ID_LIMIT)
        return QUICLY_LOCAL_ACTIVE_CONNECTION_ID_LIMIT;
    if (limit < QUICLY_MIN_ACTIVE_CONNECTION_ID_LIMIT)
        return QUICLY_MIN_ACTIVE_CONNECTION_ID_LIMIT;
    return (size_t)limit;
}

static inline size_t conn_local_active_cid_limit(const quicly_conn_t *conn)
{
    return conn->local_cid_limit != 0 ? conn->local_cid_limit : local_active_cid_limit(conn->super.ctx);
}

/**
 * calculate how many CIDs we provide to the remote peer
 */
static size_t local_cid_size(const quicly_conn_t *conn)
{
    PTLS_BUILD_ASSERT(QUICLY_LOCAL_ACTIVE_CONNECTION_ID_LIMIT < SIZE_MAX / sizeof(uint64_t));
    PTLS_BUILD_ASSERT(QUICLY_MP_LOCAL_CID_LIMIT >= QUICLY_MIN_ACTIVE_CONNECTION_ID_LIMIT);
    PTLS_BUILD_ASSERT(QUICLY_MP_LOCAL_CID_LIMIT <= QUICLY_LOCAL_ACTIVE_CONNECTION_ID_LIMIT);

    /* if we don't have an encryptor, the only CID we issue is the one we send during handshake */
    if (conn->super.ctx->cid_encryptor == NULL)
        return 1;

    uint64_t limit =
        quicly_is_multipath((quicly_conn_t *)conn) ? QUICLY_MP_LOCAL_CID_LIMIT : QUICLY_LOCAL_ACTIVE_CONNECTION_ID_LIMIT;
    uint64_t capacity = conn->super.remote.transport_params.active_connection_id_limit;
    if (capacity > limit)
        capacity = limit;

    return (size_t)capacity;
}

/**
 * Resets CIDs associated to paths if they are being retired. To maximize the chance of having enough number of CIDs to run all
 * paths when new CIDs are provided through multiple NCID frames possibly scattered over multiple packets, CIDs are reassigned to
 * the paths lazily.
 */
static void dissociate_cid(quicly_conn_t *conn, uint32_t path_id, uint64_t sequence)
{
    quicly_path_space_t *ps = find_path_space_by_id(conn, path_id);
    if (ps == NULL)
        return;
    for (size_t i = 0; i < PTLS_ELEMENTSOF(ps->addrs); ++i) {
        if (ps->addrs[i] != NULL && ps->addrs[i]->dcid == sequence)
            ps->addrs[i]->dcid = UINT64_MAX;
    }
}

static int write_crypto_data(quicly_conn_t *conn, ptls_buffer_t *tlsbuf, size_t epoch_offsets[5])
{
    size_t epoch;
    int ret;

    if (tlsbuf->off == 0)
        return 0;

    for (epoch = 0; epoch < 4; ++epoch) {
        size_t len = epoch_offsets[epoch + 1] - epoch_offsets[epoch];
        if (len == 0)
            continue;
        quicly_stream_t *stream = quicly_get_stream(conn, -(quicly_stream_id_t)(1 + epoch));
        assert(stream != NULL);
        if ((ret = quicly_streambuf_egress_write(stream, tlsbuf->base + epoch_offsets[epoch], len)) != 0)
            return ret;
    }

    return 0;
}

/**
 * compresses a quicly error code into an int, converting QUIC transport error codes into negative ints
 */
static int compress_handshake_result(quicly_error_t quicly_err)
{
    if (QUICLY_ERROR_IS_QUIC_TRANSPORT(quicly_err)) {
        assert(QUICLY_ERROR_GET_ERROR_CODE(quicly_err) <= INT32_MAX);
        return (int)-QUICLY_ERROR_GET_ERROR_CODE(quicly_err);
    } else {
        assert(0 <= quicly_err && quicly_err < INT_MAX);
        return (int)quicly_err;
    }
}

static quicly_error_t expand_handshake_result(int compressed_err)
{
    if (compressed_err < 0) {
        return QUICLY_ERROR_FROM_TRANSPORT_ERROR_CODE(-compressed_err);
    } else {
        return compressed_err;
    }
}

static void crypto_handshake(quicly_conn_t *conn, size_t in_epoch, ptls_iovec_t input)
{
    ptls_buffer_t output;
    size_t epoch_offsets[5] = {0};

    assert(!conn->crypto.async_in_progress);

    ptls_buffer_init(&output, "", 0);

    quicly_error_t handshake_result = expand_handshake_result(ptls_handle_message(
        conn->crypto.tls, &output, epoch_offsets, in_epoch, input.base, input.len, &conn->crypto.handshake_properties));

    QUICLY_PROBE(CRYPTO_HANDSHAKE, conn, conn->stash.now, handshake_result);
    QUICLY_LOG_CONN(crypto_handshake, conn, { PTLS_LOG_ELEMENT_NUMBER(ret, handshake_result); });
    switch (handshake_result) {
    case 0:
    case PTLS_ERROR_IN_PROGRESS:
        break;
    case PTLS_ERROR_ASYNC_OPERATION:
        assert(conn->super.ctx->async_handshake != NULL &&
               "async handshake is used but the quicly_context_t::async_handshake is NULL");
        conn->crypto.async_in_progress = 1;
        conn->super.ctx->async_handshake->cb(conn->super.ctx->async_handshake, conn->crypto.tls);
        break;
    default:
        initiate_close(conn,
                       QUICLY_ERROR_IS_QUIC_TRANSPORT(handshake_result) ||
                               PTLS_ERROR_GET_CLASS(handshake_result) == PTLS_ERROR_CLASS_SELF_ALERT
                           ? handshake_result
                           : QUICLY_TRANSPORT_ERROR_INTERNAL,
                       QUICLY_FRAME_TYPE_CRYPTO, NULL);
        goto Exit;
    }
    /* drop 0-RTT write key if 0-RTT is rejected by remote peer */
    if (conn->application != NULL && !conn->application->one_rtt_writable && conn->application->cipher.egress.key.aead != NULL) {
        assert(quicly_is_client(conn));
        if (conn->crypto.handshake_properties.client.early_data_acceptance == PTLS_EARLY_DATA_REJECTED) {
            dispose_cipher(&conn->application->cipher.egress.key);
            conn->application->cipher.egress.key = (struct st_quicly_cipher_context_t){NULL};
            /* retire all packets with ack_epoch == 3; they are all 0-RTT packets */
            quicly_error_t ret;
            if ((ret = discard_sentmap_by_epoch(conn, 1u << QUICLY_EPOCH_1RTT)) != 0) {
                initiate_close(conn, ret, QUICLY_FRAME_TYPE_CRYPTO, NULL);
                goto Exit;
            }
        }
    }

    write_crypto_data(conn, &output, epoch_offsets);

Exit:
    ptls_buffer_dispose(&output);
}

void crypto_stream_receive(quicly_stream_t *stream, size_t off, const void *src, size_t len)
{
    quicly_conn_t *conn = stream->conn;
    ptls_iovec_t input;

    /* store input */
    if (quicly_streambuf_ingress_receive(stream, off, src, len) != 0)
        return;

    /* While the server generates the handshake signature asynchronously, clients would not send additional messages. They cannot
     * generate Finished. They would not send Certificate / CertificateVerify before authenticating the server identity. */
    if (conn->crypto.async_in_progress) {
        initiate_close(conn, PTLS_ALERT_UNEXPECTED_MESSAGE, QUICLY_FRAME_TYPE_CRYPTO, NULL);
        return;
    }

    /* feed the input into TLS, send result */
    if ((input = quicly_streambuf_ingress_get(stream)).len != 0) {
        size_t in_epoch = -(1 + stream->stream_id);
        crypto_handshake(conn, in_epoch, input);
        quicly_streambuf_ingress_shift(stream, input.len);
    }
}

quicly_conn_t *quicly_resume_handshake(ptls_t *tls)
{
    quicly_conn_t *conn;

    if ((conn = *ptls_get_data_ptr(tls)) == NULL) {
        /* QUIC connection has been closed while TLS async operation was inflight. */
        ptls_free(tls);
        return NULL;
    }

    assert(conn->crypto.async_in_progress);
    conn->crypto.async_in_progress = 0;

    if (conn->super.state >= QUICLY_STATE_CLOSING)
        return conn;

    crypto_handshake(conn, 0, ptls_iovec_init(NULL, 0));
    return conn;
}

static void init_stream_properties(quicly_stream_t *stream, uint32_t initial_max_stream_data_local,
                                   uint64_t initial_max_stream_data_remote)
{
    int is_client = quicly_is_client(stream->conn);

    if (quicly_stream_has_send_side(is_client, stream->stream_id)) {
        quicly_sendstate_init(&stream->sendstate);
    } else {
        quicly_sendstate_init_closed(&stream->sendstate);
    }
    if (quicly_stream_has_receive_side(is_client, stream->stream_id)) {
        quicly_recvstate_init(&stream->recvstate);
    } else {
        quicly_recvstate_init_closed(&stream->recvstate);
    }
    stream->streams_blocked = 0;

    stream->_send_aux.max_stream_data = initial_max_stream_data_remote;
    stream->_send_aux.stop_sending.sender_state = QUICLY_SENDER_STATE_NONE;
    stream->_send_aux.stop_sending.error_code = 0;
    quicly_maxsender_init(&stream->_send_aux.max_stream_data_sender, initial_max_stream_data_local);
    stream->_send_aux.blocked = QUICLY_SENDER_STATE_NONE;
    quicly_linklist_init(&stream->_send_aux.pending_link.control);
    quicly_linklist_init(&stream->_send_aux.pending_link.default_scheduler);

    stream->_recv_aux.window = initial_max_stream_data_local;
}

static void dispose_stream_properties(quicly_stream_t *stream)
{
    quicly_sendstate_dispose(&stream->sendstate);
    quicly_recvstate_dispose(&stream->recvstate);
    quicly_maxsender_dispose(&stream->_send_aux.max_stream_data_sender);
    quicly_linklist_unlink(&stream->_send_aux.pending_link.control);
    quicly_linklist_unlink(&stream->_send_aux.pending_link.default_scheduler);
}

static quicly_stream_t *open_stream(quicly_conn_t *conn, uint64_t stream_id, uint32_t initial_max_stream_data_local,
                                    uint64_t initial_max_stream_data_remote)
{
    quicly_stream_t *stream;

    if ((stream = malloc(sizeof(*stream))) == NULL)
        return NULL;
    stream->conn = conn;
    stream->stream_id = stream_id;
    stream->callbacks = NULL;
    stream->data = NULL;

    int r;
    khiter_t iter = kh_put(quicly_stream_t, conn->streams, stream_id, &r);
    assert(iter != kh_end(conn->streams));
    kh_val(conn->streams, iter) = stream;

    init_stream_properties(stream, initial_max_stream_data_local, initial_max_stream_data_remote);

    return stream;
}

static struct st_quicly_conn_streamgroup_state_t *get_streamgroup_state(quicly_conn_t *conn, quicly_stream_id_t stream_id)
{
    if (quicly_is_client(conn) == quicly_stream_is_client_initiated(stream_id)) {
        return quicly_stream_is_unidirectional(stream_id) ? &conn->super.local.uni : &conn->super.local.bidi;
    } else {
        return quicly_stream_is_unidirectional(stream_id) ? &conn->super.remote.uni : &conn->super.remote.bidi;
    }
}

static int should_send_max_streams(quicly_conn_t *conn, int uni)
{
    uint64_t concurrency;
    quicly_maxsender_t *maxsender;
    struct st_quicly_conn_streamgroup_state_t *group;

#define INIT_VARS(type)                                                                                                            \
    do {                                                                                                                           \
        concurrency = conn->super.ctx->transport_params.max_streams_##type;                                                        \
        maxsender = &conn->ingress.max_streams.type;                                                                               \
        group = &conn->super.remote.type;                                                                                          \
    } while (0)
    if (uni) {
        INIT_VARS(uni);
    } else {
        INIT_VARS(bidi);
    }
#undef INIT_VARS

    if (concurrency == 0)
        return 0;

    /* the value being advertised is the number of streams that have been closed plus the concurrency */
    if (!quicly_maxsender_should_send_max(maxsender, group->next_stream_id / 4 - group->num_streams, group->next_stream_id / 4,
                                          (uint32_t)concurrency, 768))
        return 0;

    return 1;
}

static void destroy_stream(quicly_stream_t *stream, quicly_error_t err)
{
    quicly_conn_t *conn = stream->conn;

    QUICLY_PROBE(STREAM_ON_DESTROY, conn, conn->stash.now, stream, err);
    QUICLY_LOG_CONN(stream_on_destroy, conn, {
        PTLS_LOG_ELEMENT_NUMBER(stream_id, stream->stream_id);
        PTLS_LOG_ELEMENT_NUMBER(err, err);
    });

    if (stream->callbacks != NULL)
        stream->callbacks->on_destroy(stream, err);

    /* Return the connection-level credit of the bytes that the receive buffer still holds, the application having left them unread.
     * Doing so here rather than earlier is what keeps the credit tied to the memory; see GHSA-f7qr-4p37-9gx9. */
    if (stream->stream_id >= 0) {
        uint64_t allocated = quicly_recvstate_bytes_allocated(&stream->recvstate);
        assert(stream->recvstate.data_off <= allocated);
        release_ingress_credit(conn, allocated - stream->recvstate.data_off);
    }

    khiter_t iter = kh_get(quicly_stream_t, conn->streams, stream->stream_id);
    assert(iter != kh_end(conn->streams));
    kh_del(quicly_stream_t, conn->streams, iter);

    if (stream->stream_id < 0) {
        size_t epoch = -(1 + stream->stream_id);
        stream->conn->egress.pending_flows &= ~(uint8_t)(1 << epoch);
    } else {
        struct st_quicly_conn_streamgroup_state_t *group = get_streamgroup_state(conn, stream->stream_id);
        --group->num_streams;
    }

    dispose_stream_properties(stream);

    if (conn->application != NULL && should_send_max_streams(conn, quicly_stream_is_unidirectional(stream->stream_id)))
        conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;

    free(stream);
}

static void destroy_all_streams(quicly_conn_t *conn, quicly_error_t err, int including_crypto_streams)
{
    quicly_stream_t *stream;
    kh_foreach_value(conn->streams, stream, {
        /* TODO do we need to send reset signals to open streams? */
        if (including_crypto_streams || stream->stream_id >= 0)
            destroy_stream(stream, err);
    });
    assert(quicly_num_streams(conn) == 0);
}

int64_t quicly_foreach_stream(quicly_conn_t *conn, void *thunk, int64_t (*cb)(void *thunk, quicly_stream_t *stream))
{
    quicly_stream_t *stream;
    kh_foreach_value(conn->streams, stream, {
        if (stream->stream_id >= 0) {
            int64_t ret = cb(thunk, stream);
            if (ret != 0)
                return ret;
        }
    });
    return 0;
}

quicly_stream_t *quicly_get_stream(quicly_conn_t *conn, quicly_stream_id_t stream_id)
{
    khiter_t iter = kh_get(quicly_stream_t, conn->streams, stream_id);
    if (iter != kh_end(conn->streams))
        return kh_val(conn->streams, iter);
    return NULL;
}

ptls_t *quicly_get_tls(quicly_conn_t *conn)
{
    return conn->crypto.tls;
}

uint32_t quicly_num_streams_by_group(quicly_conn_t *conn, int uni, int locally_initiated)
{
    int server_initiated = quicly_is_client(conn) != locally_initiated;
    struct st_quicly_conn_streamgroup_state_t *state = get_streamgroup_state(conn, uni * 2 + server_initiated);
    return state->num_streams;
}

struct sockaddr *quicly_get_sockname(quicly_conn_t *conn)
{
    return &get_path(conn, 0)->address.local.sa;
}

struct sockaddr *quicly_get_peername(quicly_conn_t *conn)
{
    return &get_path(conn, 0)->address.remote.sa;
}

quicly_error_t quicly_get_stats(quicly_conn_t *conn, quicly_stats_t *stats)
{
    quicly_path_space_t *ps = conn->path_spaces[0];

    /* copy the pre-built stats fields */
    memcpy(stats, &conn->super.stats, sizeof(conn->super.stats));

    /* set or generate the non-pre-built stats fields here */
    stats->rtt = ps->recovery->loss.rtt;
    stats->loss_thresholds = ps->recovery->loss.thresholds;
    stats->cc = ps->recovery->cc;
    /* statistics are a value snapshot and never own controller allocations */
    if (stats->cc.type->cc_dispose != NULL)
        memset(&stats->cc.state, 0, sizeof(stats->cc.state));
    stats->jumpstart.prev_rate = ps->recovery->jumpstart.prev_rate;
    stats->jumpstart.prev_rtt = ps->recovery->jumpstart.prev_rtt;
    stats->jumpstart.new_rtt = ps->recovery->jumpstart.new_rtt;
    stats->jumpstart.cwnd = ps->recovery->jumpstart.cwnd;
    /* convert `exit_slow_start_at` to time spent since the connection was created */
    if (stats->cc.exit_slow_start_at != INT64_MAX) {
        assert(stats->cc.exit_slow_start_at >= conn->created_at);
        stats->cc.exit_slow_start_at -= conn->created_at;
    }
    quicly_ratemeter_report(&ps->recovery->ratemeter, &stats->delivery_rate);
    stats->num_sentmap_packets_largest = ps->recovery->loss.sentmap.num_packets_largest;

    return 0;
}

quicly_error_t quicly_get_delivery_rate(quicly_conn_t *conn, quicly_rate_t *delivery_rate)
{
    quicly_ratemeter_report(&conn->path_spaces[0]->recovery->ratemeter, delivery_rate);
    return 0;
}

quicly_stream_id_t quicly_get_ingress_max_streams(quicly_conn_t *conn, int uni)
{
    quicly_maxsender_t *maxsender = uni ? &conn->ingress.max_streams.uni : &conn->ingress.max_streams.bidi;
    return maxsender->committed;
}

void quicly_get_max_data(quicly_conn_t *conn, uint64_t *send_permitted, uint64_t *sent, uint64_t *consumed, uint64_t *shifted)
{
    if (send_permitted != NULL)
        *send_permitted = conn->egress.max_data.permitted;
    if (sent != NULL)
        *sent = conn->egress.max_data.sent;
    if (consumed != NULL)
        *consumed = conn->ingress.max_data.bytes_consumed;
    if (shifted != NULL)
        *shifted = conn->ingress.max_data.bytes_shifted;
}

static void update_idle_timeout(quicly_conn_t *conn, int is_in_receive)
{
    quicly_path_space_t *ps = conn->path_spaces[0];

    if (!is_in_receive && !conn->idle_timeout.should_rearm_on_send)
        return;

    /* calculate the minimum of the two max_idle_timeout */
    int64_t idle_msec = INT64_MAX;
    if (conn->initial == NULL && conn->handshake == NULL && conn->super.remote.transport_params.max_idle_timeout != 0)
        idle_msec = conn->super.remote.transport_params.max_idle_timeout;
    if (conn->super.ctx->transport_params.max_idle_timeout != 0 && conn->super.ctx->transport_params.max_idle_timeout < idle_msec)
        idle_msec = conn->super.ctx->transport_params.max_idle_timeout;

    if (idle_msec == INT64_MAX)
        return;

    double pto = get_max_pto(conn);
    if (pto == 0)
        pto = quicly_rtt_get_pto(&ps->recovery->loss.rtt, conn->super.remote.transport_params.max_ack_delay,
                                 ps->recovery->loss.conf->min_pto);
    double three_pto = 3 * pto;
    conn->idle_timeout.at = ceil(conn->stash.now_double + (idle_msec > three_pto ? idle_msec : three_pto));
    conn->idle_timeout.should_rearm_on_send = is_in_receive;
}

static int has_application_egress_keys(quicly_conn_t *conn)
{
    return conn->application != NULL && conn->application->cipher.egress.key.aead != NULL;
}

static int scheduler_can_send(quicly_conn_t *conn)
{
    /* invoke the scheduler only when we are able to send stream data; skipping STATE_ACCEPTING is important as the application
     * would not have setup data pointer. */
    switch (conn->super.state) {
    case QUICLY_STATE_FIRSTFLIGHT:
    case QUICLY_STATE_CONNECTED:
        break;
    default:
        return 0;
    }

    /* scheduler would never have data to send, until application keys become available */
    if (!has_application_egress_keys(conn))
        return 0;

    int conn_is_saturated = !(conn->egress.max_data.sent < conn->egress.max_data.permitted);
    return conn->super.ctx->stream_scheduler->can_send(conn->super.ctx->stream_scheduler, conn, conn_is_saturated);
}

static int in_recovery(const quicly_path_space_t *ps)
{
    uint64_t largest_acked_plus1 = ps->recovery->loss.largest_acked_packet_plus1.all_;
    return largest_acked_plus1 != 0 && largest_acked_plus1 - 1 < ps->recovery->cc.recovery_end;
}

static int may_send_initial_probe(quicly_conn_t *conn)
{
    if (conn->initial == NULL)
        return 0;
    if (conn->handshake == NULL)
        return 1;
    if (quicly_is_client(conn))
        return 0;
    /* server: once the client has received ServerHello, stop bundling Initial probes with Handshake probes. Otherwise, a client
     * waiting for an offloaded key derivation to complete and cannot make progress might ACK the Initial probes. The ACK resets
     * the PTO count and triggers another probe without backing off. */
    quicly_stream_t *initial_stream = quicly_get_stream(conn, (quicly_stream_id_t)-1 - QUICLY_EPOCH_INITIAL);
    return initial_stream != NULL && initial_stream->sendstate.acked.ranges[0].end < initial_stream->sendstate.size_inflight;
}

static unsigned get_pto_outstanding_epochs(quicly_conn_t *conn, quicly_path_space_t *ps)
{
    int handshake_confirmed = conn->super.stats.handshake_confirmed_msec != UINT64_MAX;
    unsigned outstanding_epochs = 0;

    for (size_t epoch = 0; epoch != QUICLY_NUM_EPOCHS; ++epoch)
        if (ps->recovery->loss.sentmap.bytes_in_flight_by_epoch[epoch] != 0)
            outstanding_epochs |= 1u << epoch;
    if (ps == conn->path_spaces[0] && conn->super.remote.address_validation.send_probe) {
        if (conn->initial != NULL && ps->recovery->last_retransmittable_sent_at[QUICLY_EPOCH_INITIAL] != INFINITY)
            outstanding_epochs |= 1u << QUICLY_EPOCH_INITIAL;
        else if (conn->handshake != NULL && ps->recovery->last_retransmittable_sent_at[QUICLY_EPOCH_HANDSHAKE] != INFINITY)
            outstanding_epochs |= 1u << QUICLY_EPOCH_HANDSHAKE;
    }
    if (ps == conn->path_spaces[0] && !may_send_initial_probe(conn))
        outstanding_epochs &= ~(1u << QUICLY_EPOCH_INITIAL);
    if (!handshake_confirmed)
        outstanding_epochs &= ~(1u << QUICLY_EPOCH_1RTT);
    return outstanding_epochs;
}

static void update_send_alarm(quicly_conn_t *conn, int can_send_stream_data, quicly_path_space_t *sent_ps)
{
    size_t max_ps = quicly_is_multipath(conn) ? PTLS_ELEMENTSOF(conn->path_spaces) : 1;
    for (size_t i = 0; i < max_ps; ++i) {
        quicly_path_space_t *ps = conn->path_spaces[i];
        if (ps != NULL && ps->recovery != NULL) {
            quicly_loss_t *loss = &ps->recovery->loss;
            int path_can_send_data = ps->addrs[0] != NULL && !ps->addrs[0]->abandoned && !ps->addrs[0]->probe_only;
            /* during recovery, the alarm respects time-threshold loss detection only if bytes in flight is below CWND plus one
             * packet; i.e., when the detection causes a packet to be sent (see `do_allocate_frame`). Otherwise, the loss is
             * detected when the next ACK is processed. Outside of recovery, the alarm always respects time-threshold loss
             * detection. */
            int use_loss_time = !in_recovery(ps) || loss->sentmap.bytes_in_flight <
                                                        (uint64_t)ps->recovery->cc.cwnd + ps->recovery->max_udp_payload_size;
            double sent_at[QUICLY_NUM_EPOCHS];
            for (size_t epoch = 0; epoch != QUICLY_NUM_EPOCHS; ++epoch)
                sent_at[epoch] = ps->recovery->last_retransmittable_sent_at[epoch] == INFINITY
                                     ? INFINITY
                                     : fmax(ps->recovery->last_retransmittable_sent_at[epoch], ps->recovery->last_recovery_at);
            quicly_loss_update_alarm(
                loss, conn->stash.now, sent_at, get_pto_outstanding_epochs(conn, ps), can_send_stream_data && path_can_send_data,
                conn->super.stats.handshake_confirmed_msec != UINT64_MAX, conn->egress.max_data.sent, sent_ps == ps, use_loss_time);
        }
    }
}

int quicly_has_pending_stream_data(quicly_conn_t *conn)
{
    return scheduler_can_send(conn);
}

static unsigned preferred_path_rank(quicly_conn_t *conn);
static int application_path_can_send_data(quicly_conn_t *conn, size_t path_index, unsigned preferred_rank);
static int should_send_datagram_scheduler(quicly_conn_t *conn, size_t path_index);
static int unbound_datagram_check_path(quicly_conn_t *conn, size_t path_index, unsigned preferred_rank, int can_send_data,
                                       int include_droppable);

static int path_has_sendable_datagrams(quicly_conn_t *conn, quicly_path_space_t *ps)
{
    struct st_quicly_conn_path_t *path = ps->addrs[0];
    if (path == NULL || path->probe_only || path->abandoned || ps->abandon_deferred || !path_is_validated(path))
        return 0;
    if (ps->recovery->datagram_frame_payloads.count != 0)
        return 1;
    size_t slot = find_path_space_slot(conn, ps);
    if (slot == SIZE_MAX)
        return 0;
    if (should_send_datagram_scheduler(conn, slot))
        return 1;
    if (conn->egress.datagram_frame_payloads.count == 0)
        return 0;
    unsigned preferred_rank = quicly_is_multipath(conn) && !has_application_data_policy(conn) ? preferred_path_rank(conn) : 0;
    return unbound_datagram_check_path(conn, slot, preferred_rank, -1, 0);
}

static int path_has_application_backlog(quicly_conn_t *conn, quicly_path_space_t *ps, int stream_ready)
{
    /* DATAGRAMs waiting for congestion credit also count as sendable work. */
    return stream_ready || path_has_sendable_datagrams(conn, ps);
}

static void update_ratemeter(quicly_conn_t *conn, quicly_path_space_t *ps, int has_sendable_data, int sendbuf_full,
                             int pacer_limited)
{
    has_sendable_data =
        path_has_application_backlog(conn, ps, has_sendable_data) && conn->super.remote.address_validation.validated;
    int is_cwnd_limited = has_sendable_data && ps->recovery->loss.sentmap.bytes_in_flight >= ps->recovery->cc.cwnd,
        is_ratemeter_limited = has_sendable_data && (sendbuf_full || is_cwnd_limited || pacer_limited);

    if (!is_ratemeter_limited)
        quicly_ratemeter_on_app_limited(&ps->recovery->ratemeter);
    if (ps->recovery->is_cc_limited != is_ratemeter_limited) {
        ps->recovery->is_cc_limited = is_ratemeter_limited;
        if (is_ratemeter_limited) {
            QUICLY_PROBE(ENTER_CC_LIMITED, conn, conn->stash.now, ps->recovery->packet_number);
            QUICLY_LOG_CONN(enter_cc_limited, conn, { PTLS_LOG_ELEMENT_NUMBER(pn, ps->recovery->packet_number); });
        } else {
            QUICLY_PROBE(EXIT_CC_LIMITED, conn, conn->stash.now, ps->recovery->packet_number);
            QUICLY_LOG_CONN(exit_cc_limited, conn, { PTLS_LOG_ELEMENT_NUMBER(pn, ps->recovery->packet_number); });
        }
    }
    if (ps->recovery->cc.type->cc_update_cc_limited != NULL) {
        /* Pacing or exhausting the output batch retains CC-limited state after the sender has filled CWND, but does not establish
         * that state by itself. This keeps Cubic's clock running while a bulk sender refills the window without letting small paced
         * bursts advance the clock. */
        if (!get_egress_context(conn)->respect_app_limited || is_cwnd_limited) {
            ps->recovery->cc.type->cc_update_cc_limited(&ps->recovery->cc, 1, conn->stash.now);
        } else if (!is_ratemeter_limited) {
            ps->recovery->cc.type->cc_update_cc_limited(&ps->recovery->cc, 0, conn->stash.now);
        }
    }
}

/**
 * Called when a send leaves bytes in flight at or above CWND. Packets that are in flight or sent from now on count as CC-limited,
 * including those sent before CWND became full, as they are part of the flight that filled CWND. This also applies to packets sent
 * at a low rate after the sender became app-limited, if CWND becomes full before they are acknowledged; distinguishing them would
 * require tracking each period separately.
 */
static void enter_cc_limited(quicly_path_space_t *ps)
{
    ps->recovery->cc_limited_end_pn = UINT64_MAX;
}

/**
 * Called when there is room to send but nothing to send. Packets already sent remain CC-limited (as they were sent or remained in
 * flight while CC-limited), but those sent from now on do not, until CWND becomes full again.
 */
static void exit_cc_limited(quicly_conn_t *conn, quicly_path_space_t *ps, int can_send_stream_data)
{
    if (ps->recovery->loss.sentmap.bytes_in_flight >= ps->recovery->cc.cwnd)
        return;

    int check_backlog = ps->recovery->cc.type == &quicly_cc_type_bbr ||
                        (ps->recovery->cc_limited_end_pn == UINT64_MAX && conn->super.remote.address_validation.validated);
    int app_limited = check_backlog && !path_has_application_backlog(conn, ps, can_send_stream_data);
    if (ps->recovery->cc.type == &quicly_cc_type_bbr && app_limited)
        quicly_bbr_set_app_limited(&ps->recovery->cc, ps->recovery->loss.sentmap.bytes_in_flight);
    if (ps->recovery->cc_limited_end_pn == UINT64_MAX && (!conn->super.remote.address_validation.validated || app_limited))
        ps->recovery->cc_limited_end_pn = ps->recovery->packet_number;
}

/**
 * Updates the send alarm and adjusts the delivery rate estimator. This function is called from the receive path. From the sendp
 * path, `update_send_alarm` is called directly.
 */
static void setup_next_send(quicly_conn_t *conn)
{
    int can_send_stream_data = scheduler_can_send(conn);

    update_send_alarm(conn, can_send_stream_data, NULL);

    /* When the flow becomes application-limited due to receiving some information, stop collecting delivery rate samples. */
    int is_mp = quicly_is_multipath(conn);
    size_t max_ps = is_mp ? QUICLY_MAX_PATH_SPACES : 1;
    unsigned pref_rank = is_mp && can_send_stream_data ? preferred_path_rank(conn) : 0;
    uint8_t path_can_send_stream[QUICLY_MAX_PATH_SPACES] = {0};
    for (size_t i = 0; i < max_ps; ++i) {
        quicly_path_space_t *ps = conn->path_spaces[i];
        if (ps == NULL || ps->recovery == NULL)
            continue;
        path_can_send_stream[i] =
            can_send_stream_data &&
            (!is_mp || (ps->addrs[0] != NULL && !ps->addrs[0]->abandoned && !ps->addrs[0]->probe_only &&
                        path_is_validated(ps->addrs[0]) && application_path_can_send_data(conn, i, pref_rank)));
    }
    for (size_t i = 0; i < max_ps; ++i) {
        quicly_path_space_t *ps = conn->path_spaces[i];
        if (ps == NULL || ps->recovery == NULL)
            continue;
        ps->recovery->stats_has_sendable_data = path_can_send_stream[i] && conn->super.remote.address_validation.validated;
        if (!path_can_send_stream[i] &&
            (!conn->super.remote.address_validation.validated || !path_has_application_backlog(conn, ps, 0)))
            update_ratemeter(conn, ps, 0, 0, 0);
        exit_cc_limited(conn, ps, path_can_send_stream[i]);
    }
}

static int create_handshake_flow(quicly_conn_t *conn, size_t epoch)
{
    quicly_stream_t *stream;
    int ret;

    if ((stream = open_stream(conn, -(quicly_stream_id_t)(1 + epoch), conn->super.ctx->max_crypto_bytes,
                              16777216 /* CRYPTO streams are not flow controlled; set the remote threshold to a huge value that we'd
                                        * never hit */)) == NULL)
        return PTLS_ERROR_NO_MEMORY;
    if ((ret = quicly_streambuf_create(stream, sizeof(quicly_streambuf_t))) != 0) {
        destroy_stream(stream, ret);
        return ret;
    }
    stream->callbacks = &crypto_stream_callbacks;

    return 0;
}

static void destroy_handshake_flow(quicly_conn_t *conn, size_t epoch)
{
    quicly_stream_t *stream = quicly_get_stream(conn, -(quicly_stream_id_t)(1 + epoch));
    if (stream != NULL)
        destroy_stream(stream, 0);
}

static void init_pn_space(struct st_quicly_pn_space_t *space, uint32_t packet_tolerance)
{
    quicly_ranges_init(&space->ack_queue);
    space->largest_pn_received_at = INFINITY;
    space->next_expected_packet_number = 0;
    space->first_unacked_received_at = NAN;
    space->unacked_count = 0;
    space->send_ack_at = INT64_MAX;
    space->prior_ecn = 0;
    for (size_t i = 0; i < PTLS_ELEMENTSOF(space->ecn_counts); ++i)
        space->ecn_counts[i] = 0;
    space->max_ack_delay = QUICLY_DELAYED_ACK_TIMEOUT;
    space->packet_tolerance = packet_tolerance;
    space->reordering_threshold = 1;
    space->largest_acked_unacked = 0;
    space->smallest_unreported_missing = 0;
}

static struct st_quicly_pn_space_t *alloc_pn_space(size_t sz, uint32_t packet_tolerance)
{
    struct st_quicly_pn_space_t *space = malloc(sz);
    if (space == NULL)
        return NULL;
    init_pn_space(space, packet_tolerance);
    if (sz != sizeof(*space))
        memset((uint8_t *)space + sizeof(*space), 0, sz - sizeof(*space));

    return space;
}

static void do_free_pn_space(struct st_quicly_pn_space_t *space)
{
    quicly_ranges_clear(&space->ack_queue);
    free(space);
}

static void update_smallest_unreported_missing_on_send_ack(quicly_ranges_t *ranges, uint64_t *largest_acked_unacked,
                                                           uint64_t *smallest_unreported_missing, uint32_t reordering_threshold)
{
    assert(ranges->num_ranges != 0 && "on_send_ack is never called until the first packet is received");

    uint64_t largest_acked = ranges->ranges[ranges->num_ranges - 1].end - 1;
    if (largest_acked <= *largest_acked_unacked)
        return;
    *largest_acked_unacked = largest_acked;

    if (reordering_threshold <= 1) {
        /* For these cases simply set the smallest_unreported missing to the next expected PN. When reordering_threshold is 0,
         * smallest_unreported_missing isn't used, but it's convenient to keep its state consistent if the threshold changes. */
        *smallest_unreported_missing = largest_acked + 1;
    } else {
        uint64_t largest_pn_outside_reorder_window = largest_acked - (uint64_t)reordering_threshold;
        if (largest_pn_outside_reorder_window >= *smallest_unreported_missing)
            *smallest_unreported_missing = quicly_ranges_next_missing(ranges, largest_pn_outside_reorder_window + 1, NULL);
    }
}

static int change_outside_reorder_window(quicly_ranges_t *ranges, uint64_t largest_acked_unacked,
                                         uint64_t *smallest_unreported_missing, uint64_t received_pn, uint32_t reordering_threshold)
{
    /* as this function is called after `record_pn`, `received_pn` will be registered */
    assert(ranges->num_ranges != 0);
    if (reordering_threshold == 0) {
        /* We don't use this when the reordering_threshold is 0, but by
         * maintaining it, we avoid having to do extra work if the
         * reordering_threshold changes. */
        *smallest_unreported_missing = largest_acked_unacked + 1;
        return 0;
    }

    uint64_t prev_smallest_unreported_missing = *smallest_unreported_missing;
    size_t slots_traversed_for_next_missing = 0;

    if (received_pn == prev_smallest_unreported_missing) {
        if (received_pn == largest_acked_unacked) {
            // fast path. We received the packets in order.
            *smallest_unreported_missing = largest_acked_unacked + 1;
        } else {
            *smallest_unreported_missing = quicly_ranges_next_missing(ranges, received_pn + 1, &slots_traversed_for_next_missing);
        }
    }

    if (largest_acked_unacked < reordering_threshold)
        return 0;

    uint64_t largest_pn_outside_reorder_window = largest_acked_unacked - (uint64_t)reordering_threshold;

    if (*smallest_unreported_missing <= largest_pn_outside_reorder_window)
        *smallest_unreported_missing =
            quicly_ranges_next_missing(ranges, largest_pn_outside_reorder_window + 1, &slots_traversed_for_next_missing);

    return (prev_smallest_unreported_missing <= largest_pn_outside_reorder_window) ||
           received_pn <= largest_pn_outside_reorder_window ||
           // Send an ack if the next smallest unreported missing is past 1/4 of
           // our max ranges to make sure all ack ranges get reported to the
           // peer.
           slots_traversed_for_next_missing > QUICLY_MAX_ACK_BLOCKS / 4;
}

/**
 * Returns if the packet number has already been processed, or if it is too old for us to tell, as specified in RFC 9000 Section
 * 12.3. `ack_queue` is pruned by ACK-ACKs, therefore packets arriving more than a round-trip late could be misidentified.
 */
static int is_duplicate_pn(quicly_ranges_t *ack_queue, uint64_t pn, uint64_t next_expected_pn)
{
    /* fast path that is taken when we receive a packet in-order */
    if (pn >= next_expected_pn)
        return 0;

    /* fast rejection for PNs too small */
    if (ack_queue->num_ranges == 0 || pn < ack_queue->ranges[0].start)
        return 1;

    /* The PN is no less than `ranges[0].start`. Scan the ranges in descending order, as the packet number in question is likely to
     * be close to the ones received most recently. */
    size_t i = ack_queue->num_ranges;
    while (pn < ack_queue->ranges[--i].start)
        ;
    return pn < ack_queue->ranges[i].end;
}

static int ranges_contains_range(const quicly_ranges_t *ranges, uint64_t start, uint64_t end)
{
    assert(start < end);
    if (ranges->num_ranges == 0 || start < ranges->ranges[0].start || end > ranges->ranges[ranges->num_ranges - 1].end)
        return 0;
    size_t i = ranges->num_ranges;
    while (start < ranges->ranges[--i].start)
        ;
    return end <= ranges->ranges[i].end;
}

static quicly_error_t record_application_sent_pn(quicly_path_recovery_t *recovery, uint64_t pn)
{
    quicly_error_t ret;

    if (recovery->first_sent_pn == UINT64_MAX)
        recovery->first_sent_pn = pn;
    if (recovery->sent_pns.num_ranges != 0 && recovery->sent_pns.ranges[recovery->sent_pns.num_ranges - 1].end == pn) {
        recovery->sent_pns.ranges[recovery->sent_pns.num_ranges - 1].end = pn + 1;
        return 0;
    }
    if ((ret = quicly_ranges_add(&recovery->sent_pns, pn, pn + 1)) != 0)
        return ret;
    if (recovery->sent_pns.num_ranges > QUICLY_ACK_MAX_GAPS + 1) {
        size_t drop = recovery->sent_pns.num_ranges - (QUICLY_ACK_MAX_GAPS + 1);
        recovery->sent_pns_pruned_below = recovery->sent_pns.ranges[drop].start;
        quicly_ranges_drop_by_range_indices(&recovery->sent_pns, 0, drop);
    }
    return 0;
}

static void record_receive_timestamp(quicly_conn_t *conn, quicly_path_recovery_t *recovery, uint64_t pn, double received_at)
{
    uint64_t remote_max = conn->super.remote.transport_params.max_receive_timestamps_per_ack;
    if (remote_max == 0)
        return;
    if (recovery->receive_timestamps.buf == NULL) {
        size_t cap = remote_max < QUICLY_MAX_RECEIVE_TIMESTAMPS ? (size_t)remote_max : QUICLY_MAX_RECEIVE_TIMESTAMPS;
        if ((recovery->receive_timestamps.buf = malloc(cap * sizeof(*recovery->receive_timestamps.buf))) == NULL)
            return;
        recovery->receive_timestamps.cap = cap;
    }

    double elapsed_ms = received_at - (double)conn->created_at;
    /* shift basis back by 2^20 usec so timestamps are positive for every valid exponent */
    uint64_t ts_usec = (elapsed_ms > 0 ? (uint64_t)llround(elapsed_ms * 1000.0) : 0) + (UINT64_C(1) << 20);
    if (ts_usec < recovery->receive_timestamps.last_timestamp)
        ts_usec = recovery->receive_timestamps.last_timestamp;
    recovery->receive_timestamps.last_timestamp = ts_usec;

    size_t slot;
    if (recovery->receive_timestamps.count < recovery->receive_timestamps.cap) {
        slot = (recovery->receive_timestamps.head + recovery->receive_timestamps.count++) % recovery->receive_timestamps.cap;
    } else {
        slot = recovery->receive_timestamps.head;
        recovery->receive_timestamps.head = (recovery->receive_timestamps.head + 1) % recovery->receive_timestamps.cap;
    }
    recovery->receive_timestamps.buf[slot] = (quicly_receive_timestamp_t){.packet_number = pn, .timestamp = ts_usec};
}

static quicly_error_t record_pn(quicly_ranges_t *ranges, uint64_t pn, int *is_out_of_order)
{
    quicly_error_t ret;

    *is_out_of_order = 0;

    if (ranges->num_ranges != 0) {
        /* fast path that is taken when we receive a packet in-order */
        if (ranges->ranges[ranges->num_ranges - 1].end == pn) {
            ranges->ranges[ranges->num_ranges - 1].end = pn + 1;
            return 0;
        }
        *is_out_of_order = 1;
    }

    /* slow path; we add, then remove the oldest ranges when the number of ranges exceed the maximum */
    if ((ret = quicly_ranges_add(ranges, pn, pn + 1)) != 0)
        return ret;
    if (ranges->num_ranges > QUICLY_MAX_ACK_BLOCKS)
        quicly_ranges_drop_by_range_indices(ranges, 0, ranges->num_ranges - QUICLY_MAX_ACK_BLOCKS);

    return 0;
}

static quicly_error_t record_receipt(struct st_quicly_pn_space_t *space, uint64_t pn, uint8_t ecn, int is_ack_only,
                                     double received_at, int64_t *send_ack_at, uint64_t *received_out_of_order)
{
    int ack_now, is_out_of_order;
    quicly_error_t ret;

    if ((ret = record_pn(&space->ack_queue, pn, &is_out_of_order)) != 0)
        goto Exit;
    if (is_out_of_order)
        *received_out_of_order += 1;
    if (!is_ack_only && space->largest_acked_unacked < pn)
        space->largest_acked_unacked = pn;

    if (space->reordering_threshold == 1) {
        // Keep previous code paths when using RFC 9000 reordering_threshold.
        ack_now = !is_ack_only && (is_out_of_order || ecn == IPTOS_ECN_CE);
        space->smallest_unreported_missing = space->largest_acked_unacked + 1;
    } else {
        ack_now = change_outside_reorder_window(&space->ack_queue, space->largest_acked_unacked,
                                                &space->smallest_unreported_missing, pn, space->reordering_threshold);
        /* Only ack a change outside the reordering window if the packet is
         * ack-eliciting.
         *
         * Note that we must still call `change_outside_reorder_window` to maintain
         * the correct `smallest_unreported_missing` value. */
        ack_now = !is_ack_only && ack_now;
        // https://datatracker.ietf.org/doc/html/draft-ietf-quic-ack-frequency-11#section-6.4-1
        ack_now = ack_now || (ecn == IPTOS_ECN_CE && space->prior_ecn != IPTOS_ECN_CE);
    }

    /* update largest_pn_received_at (TODO implement deduplication at an earlier moment?) */
    if (space->ack_queue.ranges[space->ack_queue.num_ranges - 1].end == pn + 1)
        space->largest_pn_received_at = received_at;

    /* increment ecn counters */
    if (ecn != 0)
        space->ecn_counts[get_ecn_index_from_bits(ecn)] += 1;

    /* if the received packet is ack-eliciting, update / schedule transmission of ACK */
    if (!is_ack_only) {
        if (space->unacked_count++ == 0)
            space->first_unacked_received_at = received_at;
        if (space->unacked_count >= space->packet_tolerance)
            ack_now = 1;
    }

    if (ack_now) {
        *send_ack_at = received_at;
    } else if (*send_ack_at == INT64_MAX && space->unacked_count != 0) {
        *send_ack_at = received_at + space->max_ack_delay;
    }

    space->prior_ecn = ecn;
    ret = 0;
Exit:
    return ret;
}

static void free_handshake_space(struct st_quicly_handshake_space_t **space)
{
    if (*space != NULL) {
        if ((*space)->cipher.ingress.aead != NULL)
            dispose_cipher(&(*space)->cipher.ingress);
        if ((*space)->cipher.egress.aead != NULL)
            dispose_cipher(&(*space)->cipher.egress);
        do_free_pn_space(&(*space)->super);
        *space = NULL;
    }
}

static int setup_cipher(quicly_conn_t *conn, size_t epoch, int is_enc, ptls_cipher_context_t **hp_ctx,
                        ptls_aead_context_t **aead_ctx, ptls_aead_algorithm_t *aead, ptls_hash_algorithm_t *hash,
                        const void *secret)
{
    /* quicly_accept builds cipher before instantiating a connection. In such case, we use the default crypto engine */
    quicly_crypto_engine_t *engine = conn != NULL ? conn->super.ctx->crypto_engine : &quicly_default_crypto_engine;

    return engine->setup_cipher(engine, conn, epoch, is_enc, hp_ctx, aead_ctx, aead, hash, secret);
}

static int setup_handshake_space_and_flow(quicly_conn_t *conn, size_t epoch)
{
    struct st_quicly_handshake_space_t **space = epoch == QUICLY_EPOCH_INITIAL ? &conn->initial : &conn->handshake;
    if ((*space = (void *)alloc_pn_space(sizeof(struct st_quicly_handshake_space_t), 1)) == NULL)
        return PTLS_ERROR_NO_MEMORY;
    return create_handshake_flow(conn, epoch);
}

static void free_application_space(struct st_quicly_application_space_t **space)
{
    if (*space != NULL) {
#define DISPOSE_INGRESS(label, func)                                                                                               \
    if ((*space)->cipher.ingress.label != NULL)                                                                                    \
    func((*space)->cipher.ingress.label)
        DISPOSE_INGRESS(header_protection.zero_rtt, ptls_cipher_free);
        DISPOSE_INGRESS(header_protection.one_rtt, ptls_cipher_free);
        DISPOSE_INGRESS(aead[0], ptls_aead_free);
        DISPOSE_INGRESS(aead[1], ptls_aead_free);
        DISPOSE_INGRESS(next_aead, ptls_aead_free);
#undef DISPOSE_INGRESS
        ptls_clear_memory((*space)->cipher.ingress.secret, sizeof((*space)->cipher.ingress.secret));
        ptls_clear_memory((*space)->cipher.ingress.next_secret, sizeof((*space)->cipher.ingress.next_secret));
        if ((*space)->cipher.egress.key.aead != NULL)
            dispose_cipher(&(*space)->cipher.egress.key);
        ptls_clear_memory((*space)->cipher.egress.secret, sizeof((*space)->cipher.egress.secret));
        do_free_pn_space(&(*space)->super);
        *space = NULL;
    }
}

static int setup_application_space(quicly_conn_t *conn)
{
    if ((conn->application =
             (void *)alloc_pn_space(sizeof(struct st_quicly_application_space_t), QUICLY_DEFAULT_PACKET_TOLERANCE)) == NULL)
        return PTLS_ERROR_NO_MEMORY;
    if (conn->path_spaces[0] != NULL)
        conn->path_spaces[0]->recovery->pn_space = &conn->application->super;

    /* prohibit key-update until receiving an ACK for an 1-RTT packet */
    conn->application->cipher.egress.key_update_pn.next = UINT64_MAX;
    conn->application->cipher.egress.key_update_pn.next_at = 0;
    conn->application->cipher.egress.packets_sent = 0;

    return create_handshake_flow(conn, QUICLY_EPOCH_1RTT);
}

static void schedule_next_key_update(quicly_conn_t *conn)
{
    struct st_quicly_application_space_t *space = conn->application;

    space->cipher.egress.key_update_pn.next = space->cipher.egress.packets_sent + conn->super.ctx->max_packets_per_key;
    space->cipher.egress.key_update_pn.next_at = quicly_is_multipath(conn) ? add_three_max_pto(conn, conn->stash.now_double) : 0;
    QUICLY_PROBE(CRYPTO_SEND_KEY_UPDATE_CONFIRMED, conn, conn->stash.now, space->cipher.egress.key_update_pn.next);
    QUICLY_LOG_CONN(crypto_send_key_update_confirmed, conn,
                    { PTLS_LOG_ELEMENT_NUMBER(next_pn, space->cipher.egress.key_update_pn.next); });
}

static void confirm_handshake(quicly_conn_t *conn)
{
    assert(conn->super.stats.handshake_confirmed_msec == UINT64_MAX);
    assert(conn->stash.now != 0);
    conn->super.stats.handshake_confirmed_msec = conn->stash.now - conn->created_at;
    /* A client might receive an ACK for 1-RTT data before HANDSHAKE_DONE. Unlock key updates only after both events. */
    if (conn->application != NULL && conn->application->cipher.egress.key_update_pn.acked_before_confirmation)
        schedule_next_key_update(conn);
}

static quicly_error_t discard_handshake_context(quicly_conn_t *conn, size_t epoch)
{
    quicly_error_t ret;

    assert(epoch == QUICLY_EPOCH_INITIAL || epoch == QUICLY_EPOCH_HANDSHAKE);

    if ((ret = discard_sentmap_by_epoch(conn, 1u << epoch)) != 0)
        return ret;
    destroy_handshake_flow(conn, epoch);
    if (epoch == QUICLY_EPOCH_HANDSHAKE) {
        confirm_handshake(conn);
        if (conn->application != NULL && conn->handshake->super.send_ack_at < conn->application->super.send_ack_at)
            conn->application->super.send_ack_at = conn->handshake->super.send_ack_at;
    } else if (conn->handshake != NULL &&
               conn->path_spaces[0]->recovery->last_retransmittable_sent_at[QUICLY_EPOCH_HANDSHAKE] == INFINITY) {
        /* ensure anti-deadlock Handshake PTO is armed when discarding Initial before sending any Handshake packet */
        conn->path_spaces[0]->recovery->last_retransmittable_sent_at[QUICLY_EPOCH_HANDSHAKE] = conn->stash.now_double;
    }
    free_handshake_space(epoch == QUICLY_EPOCH_INITIAL ? &conn->initial : &conn->handshake);

    return 0;
}

static int is_multipath_cipher_compatible(ptls_cipher_suite_t *cipher)
{
    return cipher != NULL && 12 <= cipher->aead->iv_size && cipher->aead->iv_size <= PTLS_MAX_IV_SIZE;
}

static quicly_error_t validate_multipath_params(quicly_conn_t *conn)
{
    /* endpoints that advertise initial_max_path_id must not use zero-length connection IDs in either direction */
    const quicly_cid_t *carrying_dcid =
        quicly_is_client(conn) ? &conn->path_spaces[0]->local_cid_set.cids[0].cid : &conn->super.original_dcid;
    if (conn->super.remote.transport_params.enable_multipath &&
        (conn->path_spaces[0]->remote_cid_set.cids[0].cid.len == 0 || carrying_dcid->len == 0))
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    if (quicly_is_multipath(conn) && !is_multipath_cipher_compatible(ptls_get_cipher(conn->crypto.tls)))
        return QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
    return 0;
}

static int version_information_contains(const quicly_version_information_t *vi, uint32_t version)
{
    for (const uint32_t *v = vi->available_versions; *v != 0; ++v)
        if (*v == version)
            return 1;
    return 0;
}

static uint32_t select_version_from_server_information(quicly_conn_t *conn, const quicly_version_information_t *vi,
                                                       uint32_t negotiated_version)
{
    const uint32_t *preference = conn->super.ctx->client_version_preference;

    if (preference == NULL)
        return 0;
    for (const uint32_t *v = preference; *v != 0; ++v)
        if (quicly_is_supported_version(*v) && (*v == negotiated_version || version_information_contains(vi, *v)))
            return *v;
    return 0;
}

static quicly_error_t apply_remote_transport_params(quicly_conn_t *conn)
{
    quicly_error_t ret;

    conn->egress.max_data.permitted = conn->super.remote.transport_params.max_data;
    if ((ret = update_max_streams(&conn->egress.max_streams.uni, conn->super.remote.transport_params.max_streams_uni)) != 0)
        return ret;
    if ((ret = update_max_streams(&conn->egress.max_streams.bidi, conn->super.remote.transport_params.max_streams_bidi)) != 0)
        return ret;
    for (size_t i = 0; i < PTLS_ELEMENTSOF(conn->path_spaces); ++i) {
        if (conn->path_spaces[i] != NULL && conn->path_spaces[i]->recovery != NULL &&
            conn->path_spaces[i]->recovery->max_udp_payload_size > conn->super.remote.transport_params.max_udp_payload_size)
            conn->path_spaces[i]->recovery->max_udp_payload_size = conn->super.remote.transport_params.max_udp_payload_size;
    }
    if (quicly_is_client(conn) && !conn->super.remote.transport_params.reset_stream_at) {
        const struct {
            quicly_stream_id_t first;
            uint64_t end;
        } local_stream_groups[] = {{0, conn->super.local.bidi.next_stream_id}, {2, conn->super.local.uni.next_stream_id}};
        for (size_t group_index = 0; group_index != PTLS_ELEMENTSOF(local_stream_groups); ++group_index) {
            for (quicly_stream_id_t stream_id = local_stream_groups[group_index].first;
                 stream_id < local_stream_groups[group_index].end; stream_id += 4) {
                quicly_stream_t *stream = quicly_get_stream(conn, stream_id);
                if (stream != NULL && quicly_sendstate_eos_type(&stream->sendstate) == QUICLY_SENDSTATE_EOS_TYPE_RESET_AT)
                    return QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
            }
        }
    }

    quicly_version_information_t *vi = &conn->super.remote.transport_params.version_information;

    /* A client that negotiated QUIC v1 through a VN packet treats a missing Version Information parameter as (v1, [v1]). For all
     * other negotiated versions, authenticated Version Information is mandatory after acting on VN. */
    if (vi->chosen_version == 0 && quicly_is_client(conn) && conn->version_negotiation.received) {
        if (conn->super.version != QUICLY_PROTOCOL_VERSION_1)
            return QUICLY_TRANSPORT_ERROR_VERSION_NEGOTIATION_ERROR;
        vi->chosen_version = QUICLY_PROTOCOL_VERSION_1;
        vi->available_versions[0] = QUICLY_PROTOCOL_VERSION_1;
        vi->available_versions[1] = 0;
        vi->num_available_versions = 1;
    }

    if (vi->chosen_version != 0) {
        if (vi->chosen_version != conn->super.version)
            return QUICLY_TRANSPORT_ERROR_VERSION_NEGOTIATION_ERROR;

        if (!quicly_is_client(conn)) {
            /* A client's Chosen Version is required to occur in its Available Versions. */
            if (!version_information_contains(vi, vi->chosen_version))
                return QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
        } else if (conn->version_negotiation.received) {
            /* quicly advertises only the client's Chosen Version until compatible first-flight conversion is implemented.
             * Therefore the equality check above also proves that the server selected a version offered by the client. */
            if (vi->num_available_versions == 0 || version_information_contains(vi, conn->version_negotiation.original) ||
                select_version_from_server_information(conn, vi, conn->super.version) != conn->super.version)
                return QUICLY_TRANSPORT_ERROR_VERSION_NEGOTIATION_ERROR;
        }
    }

    return validate_multipath_params(conn);
}

static int update_1rtt_key(quicly_conn_t *conn, ptls_cipher_suite_t *cipher, int is_enc, ptls_aead_context_t **aead,
                           uint8_t *secret)
{
    uint8_t new_secret[PTLS_MAX_DIGEST_SIZE];
    ptls_aead_context_t *new_aead = NULL;
    int ret;

    /* generate next AEAD key */
    if ((ret = ptls_hkdf_expand_label(cipher->hash, new_secret, cipher->hash->digest_size,
                                      ptls_iovec_init(secret, cipher->hash->digest_size), "quic ku", ptls_iovec_init(NULL, 0),
                                      NULL)) != 0)
        goto Exit;
    if ((ret = setup_cipher(conn, QUICLY_EPOCH_1RTT, is_enc, NULL, &new_aead, cipher->aead, cipher->hash, new_secret)) != 0)
        goto Exit;

    /* success! update AEAD and secret */
    if (*aead != NULL)
        ptls_aead_free(*aead);
    *aead = new_aead;
    new_aead = NULL;
    memcpy(secret, new_secret, cipher->hash->digest_size);

    ret = 0;
Exit:
    if (new_aead != NULL)
        ptls_aead_free(new_aead);
    ptls_clear_memory(new_secret, cipher->hash->digest_size);
    return ret;
}

static int update_1rtt_egress_key(quicly_conn_t *conn)
{
    struct st_quicly_application_space_t *space = conn->application;
    ptls_cipher_suite_t *cipher = ptls_get_cipher(conn->crypto.tls);
    int ret;

    /* generate next AEAD key, and increment key phase if it succeeds */
    if ((ret = update_1rtt_key(conn, cipher, 1, &space->cipher.egress.key.aead, space->cipher.egress.secret)) != 0)
        return ret;
    ++space->cipher.egress.key_phase;

    /* signal that we are waiting for an ACK */
    space->cipher.egress.key_update_pn.next = UINT64_MAX;
    for (size_t i = 0; i < PTLS_ELEMENTSOF(conn->path_spaces); ++i) {
        if (conn->path_spaces[i] != NULL && conn->path_spaces[i]->recovery != NULL) {
            conn->path_spaces[i]->recovery->key_update_pn = conn->path_spaces[i]->recovery->packet_number;
            if (conn->path_spaces[i]->recovery->egress_aead != NULL) {
                ptls_aead_free(conn->path_spaces[i]->recovery->egress_aead);
                conn->path_spaces[i]->recovery->egress_aead = NULL;
            }
        }
    }

    QUICLY_PROBE(CRYPTO_SEND_KEY_UPDATE, conn, conn->stash.now, space->cipher.egress.key_phase,
                 QUICLY_PROBE_HEXDUMP(space->cipher.egress.secret, cipher->hash->digest_size));
    QUICLY_LOG_CONN(crypto_send_key_update, conn, {
        PTLS_LOG_ELEMENT_NUMBER(phase, space->cipher.egress.key_phase);
        PTLS_LOG_APPDATA_ELEMENT_HEXDUMP(secret, space->cipher.egress.secret, cipher->hash->digest_size);
    });

    return 0;
}

static int received_key_update(quicly_conn_t *conn, uint64_t newly_decrypted_key_phase)
{
    struct st_quicly_application_space_t *space = conn->application;

    assert(space->cipher.ingress.key_phase.decrypted < newly_decrypted_key_phase);
    assert(newly_decrypted_key_phase <= space->cipher.ingress.key_phase.prepared);

    space->cipher.ingress.key_phase.decrypted = newly_decrypted_key_phase;

    QUICLY_PROBE(CRYPTO_RECEIVE_KEY_UPDATE, conn, conn->stash.now, space->cipher.ingress.key_phase.decrypted,
                 QUICLY_PROBE_HEXDUMP(space->cipher.ingress.secret, ptls_get_cipher(conn->crypto.tls)->hash->digest_size));
    QUICLY_LOG_CONN(crypto_receive_key_update, conn, {
        PTLS_LOG_ELEMENT_NUMBER(phase, space->cipher.ingress.key_phase.decrypted);
        PTLS_LOG_APPDATA_ELEMENT_HEXDUMP(secret, space->cipher.ingress.secret,
                                         ptls_get_cipher(conn->crypto.tls)->hash->digest_size);
    });

    if (space->cipher.egress.key_phase < space->cipher.ingress.key_phase.decrypted) {
        return update_1rtt_egress_key(conn);
    } else {
        return 0;
    }
}

static void calc_resume_sendrate(quicly_path_space_t *ps, uint64_t *rate, uint32_t *rtt)
{
    quicly_rate_t reported;

    quicly_ratemeter_report(&ps->recovery->ratemeter, &reported);

    /* use the latest sample, which is the rate over the last round trip; the smoothed rate follows a drop of capacity only over
     * several samples */
    if (reported.latest != 0) {
        *rate = reported.latest;
        /* Resume RTTs use integer milliseconds; round up so sub-ms samples do not become the zero (unavailable) sentinel. */
        *rtt = ceil(ps->recovery->loss.rtt.minimum);
    } else {
        *rate = 0;
        *rtt = 0;
    }
}

static inline void update_open_count(quicly_context_t *ctx, ssize_t delta)
{
    if (ctx->update_open_count != NULL)
        ctx->update_open_count->cb(ctx->update_open_count, delta);
}

#define LONGEST_ADDRESS_STR "[0000:1111:2222:3333:4444:5555:6666:7777]:12345"
static void stringify_address(char *buf, struct sockaddr *sa)
{
    char *p = buf;
    uint16_t port = 0;

    switch (sa->sa_family) {
    case AF_INET:
        inet_ntop(AF_INET, &((struct sockaddr_in *)sa)->sin_addr, p, sizeof(LONGEST_ADDRESS_STR));
        p += strlen(p);
        port = ntohs(((struct sockaddr_in *)sa)->sin_port);
        break;
    case AF_INET6:
        *p++ = '[';
        inet_ntop(AF_INET6, &((struct sockaddr_in6 *)sa)->sin6_addr, p, sizeof(LONGEST_ADDRESS_STR));
        p += strlen(p);
        *p++ = ']';
        port = ntohs(((struct sockaddr_in *)sa)->sin_port);
        break;
    default:
        assert(!"unexpected address family");
        break;
    }

    *p++ = ':';
    sprintf(p, "%" PRIu16, port);
}

static int cc_supports_ecn(quicly_conn_t *conn, const quicly_cc_type_t *type)
{
    return type != &quicly_cc_type_bbr || !is_l4s(conn);
}

static void configure_bbr_path(quicly_path_space_t *ps)
{
    if (ps->recovery->cc.type != &quicly_cc_type_bbr)
        return;
    /* a controller switch can originate inside a protocol callback or from the application */
    lock_now(ps->conn, 1);
    quicly_bbr_configure(&ps->recovery->cc, ps->recovery->max_udp_payload_size, ps->recovery->loss.rtt.smoothed,
                         ps->recovery->packet_number, ps->conn->stash.now_double, ps->conn->super.ctx->tls->random_bytes);
    unlock_now(ps->conn);
}

static uint16_t max_udp_payload_size_allowed_by_peer(quicly_conn_t *conn)
{
    uint64_t max_allowed = conn->super.remote.transport_params.max_udp_payload_size;
    if (max_allowed == 0 || max_allowed > UINT16_MAX)
        max_allowed = UINT16_MAX;
    uint16_t local_max = get_egress_context(conn)->max_udp_payload_size;
    if (local_max != 0 && max_allowed > local_max)
        max_allowed = local_max;
    if (conn->egress.max_udp_payload_size != 0 && max_allowed > conn->egress.max_udp_payload_size)
        max_allowed = conn->egress.max_udp_payload_size;
    return (uint16_t)max_allowed;
}

static uint16_t pmtud_max_allowed(quicly_conn_t *conn)
{
    uint16_t max_allowed = max_udp_payload_size_allowed_by_peer(conn);
    return max_allowed < 1472 ? max_allowed : 1472;
}

static void reset_pmtud_blackhole_episode(quicly_pmtud_t *pmtud)
{
    pmtud->lost_datagrams = 0;
    pmtud->blackhole_min_lost_size = 0;
    pmtud->blackhole_last_lost_pn = UINT64_MAX;
    pmtud->blackhole_next_loss_pn = 0;
}

static void reset_pmtud_blackhole_state(quicly_pmtud_t *pmtud, uint64_t start_pn)
{
    reset_pmtud_blackhole_episode(pmtud);
    pmtud->blackhole_start_pn = start_pn;
    pmtud->blackhole_confirmed_pn = UINT64_MAX;
    pmtud->blackhole_confirmed_size = 0;
}

static void reset_pmtud_search(quicly_conn_t *conn, quicly_path_space_t *ps, uint16_t base_mtu, int64_t next_search_at)
{
    uint16_t max_allowed = pmtud_max_allowed(conn);
    if (base_mtu > max_allowed)
        base_mtu = max_allowed;

    ps->recovery->pmtud.state = QUICLY_PMTUD_STATE_SEARCHING;
    ps->recovery->pmtud.current_mtu = base_mtu;
    ps->recovery->pmtud.lower_bound = base_mtu;
    ps->recovery->pmtud.upper_bound = max_allowed;
    ps->recovery->pmtud.probe_size = 0;
    ps->recovery->pmtud.probe_pn = UINT64_MAX;
    ps->recovery->pmtud.lost_probes = 0;
    reset_pmtud_blackhole_state(&ps->recovery->pmtud, ps->recovery->packet_number);
    ps->recovery->pmtud.next_search_at = next_search_at;
    ps->recovery->max_udp_payload_size = base_mtu;
}

static void init_congestion_control(quicly_conn_t *conn, quicly_path_recovery_t *recovery, size_t path_index)
{
    uint16_t mtu = path_index == 0 ? conn->super.ctx->transport_params.max_udp_payload_size : recovery->max_udp_payload_size;
    uint16_t max_allowed = max_udp_payload_size_allowed_by_peer(conn);
    if (mtu > max_allowed)
        mtu = max_allowed;
    quicly_cc_conf_t *conf = &get_egress_context(conn)->cc;
    conf->init_cc->cb(conf->init_cc, &recovery->cc, conf, mtu, conn->stash.now);
}

static quicly_error_t activate_path_recovery(quicly_conn_t *conn, quicly_path_space_t *ps, size_t path_index)
{
    if (ps->recovery != NULL)
        return 0;

    quicly_error_t ret = PTLS_ERROR_NO_MEMORY;
    quicly_path_recovery_t *recovery;
    if (path_index == 0) {
        recovery = &conn->path_recovery_0;
    } else {
        struct {
            quicly_path_recovery_t recovery;
            struct st_quicly_pn_space_t ingress;
        } *extra = calloc(1, sizeof(*extra));
        if (extra == NULL)
            return PTLS_ERROR_NO_MEMORY;
        recovery = &extra->recovery;
        recovery->pn_space = &extra->ingress;
        uint32_t packet_tolerance =
            conn->application != NULL ? conn->application->super.packet_tolerance : QUICLY_DEFAULT_PACKET_TOLERANCE;
        init_pn_space(recovery->pn_space, packet_tolerance);
        if (conn->application != NULL) {
            recovery->pn_space->reordering_threshold = conn->application->super.reordering_threshold;
            recovery->pn_space->max_ack_delay = conn->application->super.max_ack_delay;
        }
    }

    recovery->path_space = ps;
    recovery->first_sent_pn = UINT64_MAX;
    recovery->key_update_pn = conn->application != NULL && conn->application->one_rtt_writable ? 0 : UINT64_MAX;
    recovery->ecn.state = get_egress_context(conn)->ecn != QUICLY_ECN_MODE_OFF ? QUICLY_ECN_PROBING : QUICLY_ECN_OFF;
    recovery->ecn.probing_started_at = path_index == 0 ? conn->stash.now : INT64_MAX;
    quicly_ratemeter_init(&recovery->ratemeter);
    recovery->try_jumpstart = 1;

    float initial_rtt = get_egress_context(conn)->loss.default_initial_rtt;
    if (path_index > 0 && conn->path_spaces[0] != NULL && conn->path_spaces[0]->recovery->loss.rtt.latest != 0)
        initial_rtt = conn->path_spaces[0]->recovery->loss.rtt.smoothed;

    quicly_loss_init(&recovery->loss, &get_egress_context(conn)->loss,
                     initial_rtt /* FIXME remember initial_rtt in session ticket */,
                     &conn->super.remote.transport_params.max_ack_delay, &conn->super.remote.transport_params.ack_delay_exponent);

    for (size_t epoch = 0; epoch != QUICLY_NUM_EPOCHS; ++epoch)
        recovery->last_retransmittable_sent_at[epoch] = INFINITY;

    recovery->max_udp_payload_size = conn->super.ctx->initial_egress_max_udp_payload_size;
    if (path_index > 0 && recovery->max_udp_payload_size > QUICLY_MIN_CLIENT_INITIAL_SIZE)
        recovery->max_udp_payload_size = QUICLY_MIN_CLIENT_INITIAL_SIZE;
    uint16_t max_allowed =
        get_egress_context(conn)->enable_pmtud ? pmtud_max_allowed(conn) : max_udp_payload_size_allowed_by_peer(conn);
    if (recovery->max_udp_payload_size > max_allowed)
        recovery->max_udp_payload_size = max_allowed;
    recovery->pmtud.state = QUICLY_PMTUD_STATE_SEARCHING;
    recovery->pmtud.current_mtu = recovery->max_udp_payload_size;
    recovery->pmtud.lower_bound = recovery->max_udp_payload_size;
    recovery->pmtud.upper_bound = max_allowed;
    recovery->pmtud.probe_pn = UINT64_MAX;
    reset_pmtud_blackhole_state(&recovery->pmtud, 0);
    init_congestion_control(conn, recovery, path_index);
    if (recovery->cc.type == NULL)
        goto Fail;
    if (path_index > 0 && conn->path_spaces[0] != NULL && recovery->cc.type != conn->path_spaces[0]->recovery->cc.type) {
        quicly_cc_t next = recovery->cc;
        if (!conn->path_spaces[0]->recovery->cc.type->cc_switch(&next)) {
            ret = QUICLY_TRANSPORT_ERROR_INTERNAL;
            goto Fail;
        }
        if (recovery->cc.type != next.type && recovery->cc.type->cc_dispose != NULL)
            recovery->cc.type->cc_dispose(&recovery->cc);
        recovery->cc = next;
    }
    if (!cc_supports_ecn(conn, recovery->cc.type)) {
        ret = PTLS_ERROR_NOT_AVAILABLE;
        goto Fail;
    }

    if (get_egress_context(conn)->pacing || recovery->cc.type->cc_get_pacing != NULL) {
        if ((recovery->pacer = malloc(sizeof(*recovery->pacer))) == NULL)
            goto Fail;
        quicly_pacer_reset(recovery->pacer);
    }

    ps->recovery = recovery;
    configure_bbr_path(ps);
    return 0;

Fail:
    if (recovery->cc.type != NULL && recovery->cc.type->cc_dispose != NULL)
        recovery->cc.type->cc_dispose(&recovery->cc);
    quicly_loss_dispose(&recovery->loss);
    if (path_index != 0)
        free(recovery);
    return ret;
}

static quicly_error_t alloc_path_space(quicly_conn_t *conn, size_t path_index, uint32_t path_id)
{
    if (get_egress_context(conn)->max_udp_payload_size != 0 &&
        get_egress_context(conn)->max_udp_payload_size < QUICLY_MIN_CLIENT_INITIAL_SIZE)
        return QUICLY_TRANSPORT_ERROR_INTERNAL;

    quicly_path_space_t *ps;
    if (path_index == 0) {
        ps = &conn->path_space_0;
    } else if ((ps = malloc(sizeof(*ps))) == NULL) {
        return PTLS_ERROR_NO_MEMORY;
    }

    memset(ps, 0, sizeof(*ps));
    ps->path_id = path_id;
    ps->conn = conn;
    if (path_index > 0) {
        quicly_cid_plaintext_t new_cid = {
            .master_id = conn->path_spaces[0]->local_cid_set.plaintext.master_id,
            .path_id = 0,
            .thread_id = conn->path_spaces[0]->local_cid_set.plaintext.thread_id,
            .node_id = conn->path_spaces[0]->local_cid_set.plaintext.node_id,
        };
        quicly_local_cid_init_set_shared(&ps->local_cid_set, conn->super.ctx->cid_encryptor, &new_cid, &conn->cid_tag_alloc, 1);
        if (ps->local_cid_set.cids[0].state != QUICLY_LOCAL_CID_STATE_IDLE)
            ps->local_cid_set.cids[0].state = QUICLY_LOCAL_CID_STATE_PENDING;

        size_t cid_limit = conn_local_active_cid_limit(conn);
        for (size_t i = 0; i < PTLS_ELEMENTSOF(ps->remote_cid_set.cids); i++)
            ps->remote_cid_set.cids[i] = (quicly_remote_cid_t){
                .state = QUICLY_REMOTE_CID_UNAVAILABLE,
                .sequence = i < cid_limit ? i : UINT64_MAX,
            };
        ps->remote_cid_set._largest_sequence_expected = cid_limit - 1;
    }

    conn->path_spaces[path_index] = ps;
    return 0;
}

/* Flexicast clients use only IDs for which the server has signaled unicast intent.
 * Jump between those few slots rather than scanning an arbitrarily large credit range. */
static uint64_t next_unicast_provisioning_id(quicly_conn_t *conn, uint64_t first)
{
#if QUICLY_HAVE_FLEXICAST
    if (quicly_is_client(conn) && quicly_flexicast_is_negotiated(conn)) {
        uint64_t next = UINT64_MAX;
        for (size_t i = 1; i < PTLS_ELEMENTSOF(conn->path_spaces); ++i) {
            quicly_path_space_t *ps = conn->path_spaces[i];
            if (ps != NULL && ps->path_id >= first && ps->path_id < next)
                next = ps->path_id;
        }
        return next;
    }
#else
    (void)conn;
#endif
    return first;
}

static quicly_error_t provision_multipath_cids(quicly_conn_t *conn)
{
    if (!quicly_is_multipath(conn) || conn->application == NULL || !conn->application->one_rtt_writable ||
        conn->application->cipher.ingress.aead[0] == NULL || conn->super.ctx->cid_encryptor == NULL)
        return 0;

    uint64_t max_id = conn->super.local.max_path_id < conn->super.remote.max_path_id ? conn->super.local.max_path_id
                                                                                     : conn->super.remote.max_path_id;
    if (max_id > QUICLY_MAX_MP_PATH_ID)
        max_id = QUICLY_MAX_MP_PATH_ID;

    size_t size = local_cid_size(conn), range_idx = 0;
    for (uint64_t pid = 1; pid <= max_id; ++pid) {
        pid = next_unicast_provisioning_id(conn, skip_abandoned_path_ids(conn, pid, &range_idx));
        if (pid > max_id)
            break;
        uint32_t path_id = (uint32_t)pid;
        if (path_id_is_abandoned(conn, path_id))
            continue;
        if (is_flexicast_ack_path(conn, path_id))
            continue;
        quicly_path_space_t *ps = find_path_space_by_id(conn, path_id);
        if (ps == NULL) {
#if QUICLY_HAVE_FLEXICAST
            /* The server assigns the shared namespace: credit alone does not identify unicast intent.
             * Wait for its PATH_NEW_CONNECTION_ID before claiming a slot on a Flexicast client. */
            if (quicly_is_client(conn) && quicly_flexicast_is_negotiated(conn))
                continue;
#endif
            size_t slot = find_free_path_space_slot(conn);
            if (slot == SIZE_MAX)
                break;
            quicly_error_t ret = alloc_path_space(conn, slot, path_id);
            if (ret != 0)
                return ret;
            ps = conn->path_spaces[slot];
        }
        if (ps->addrs[0] != NULL && quicly_local_cid_get_size(&ps->local_cid_set) < size)
            quicly_local_cid_set_size(&ps->local_cid_set, size);
        if (ps->local_cid_set.cids[0].state == QUICLY_LOCAL_CID_STATE_PENDING)
            conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
    }
    return 0;
}

static void replenish_local_max_path_id(quicly_conn_t *conn)
{
    if (conn->super.local.max_path_id == 0 || conn->super.local.max_path_id >= QUICLY_MAX_MP_PATH_ID)
        return;
    uint64_t committed = 0;
#if QUICLY_HAVE_FLEXICAST
    if (quicly_is_client(conn) && quicly_flexicast_is_negotiated(conn)) {
        /* flexicast clients allocate secondary path spaces only on server unicast intent */
        for (size_t i = 1; i < PTLS_ELEMENTSOF(conn->path_spaces); ++i) {
            if (conn->path_spaces[i] != NULL)
                ++committed;
        }
    } else
#endif
    {
        uint64_t abandoned_sec = 0;
        for (size_t i = 0; i < conn->abandoned_paths.num_ranges; ++i) {
            uint64_t s = conn->abandoned_paths.ranges[i].start < 1 ? 1 : conn->abandoned_paths.ranges[i].start;
            uint64_t e = conn->abandoned_paths.ranges[i].end > (uint64_t)conn->super.local.max_path_id + 1
                             ? (uint64_t)conn->super.local.max_path_id + 1
                             : conn->abandoned_paths.ranges[i].end;
            if (s < e)
                abandoned_sec += e - s;
        }
        uint64_t flexicast_sec = count_flexicast_secondary_paths(conn, conn->super.local.max_path_id);
        committed = conn->super.local.max_path_id - abandoned_sec - flexicast_sec;
        for (size_t i = 1; i < PTLS_ELEMENTSOF(conn->path_spaces); ++i) {
            quicly_path_space_t *ps = conn->path_spaces[i];
            if (ps != NULL && (ps->path_id > conn->super.local.max_path_id || path_id_is_abandoned(conn, ps->path_id)))
                ++committed;
        }
    }
    if (committed < QUICLY_MAX_PATH_SPACES - 1) {
        do {
            conn->super.local.max_path_id++;
        } while (conn->super.local.max_path_id < QUICLY_MAX_MP_PATH_ID &&
                 is_flexicast_ack_path(conn, conn->super.local.max_path_id));
        conn->egress.max_path_id = QUICLY_SENDER_STATE_SEND;
        if (multipath_is_ready(conn))
            conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
    }
}

static quicly_error_t release_abandoned_path_credit(quicly_conn_t *conn)
{
    replenish_local_max_path_id(conn);
    return provision_multipath_cids(conn);
}

static quicly_error_t alloc_peer_path_space(quicly_conn_t *conn, uint32_t path_id, quicly_path_space_t **ps)
{
    *ps = NULL;
    size_t slot = find_free_path_space_slot(conn);
    if (slot == SIZE_MAX)
        return QUICLY_TRANSPORT_ERROR_PATH_RESOURCE_LIMIT_REACHED;
    quicly_error_t ret = alloc_path_space(conn, slot, path_id);
    if (ret == 0) {
        *ps = conn->path_spaces[slot];
        if (path_id <= conn->super.remote.max_path_id && !path_id_is_abandoned(conn, path_id) && multipath_is_ready(conn) &&
            (*ps)->local_cid_set.cids[0].state == QUICLY_LOCAL_CID_STATE_PENDING)
            conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
    }
    return ret;
}

static inline size_t encode_flat_path_index(size_t ps_index, size_t cand_index)
{
    if (cand_index == 0) {
        return ps_index;
    } else {
        return QUICLY_MAX_PATH_SPACES + ps_index * (QUICLY_MAX_PATH_ADDRESSES - 1) + (cand_index - 1);
    }
}

static quicly_error_t new_path(quicly_conn_t *conn, size_t path_index, uint32_t path_id, struct sockaddr *remote_addr,
                               struct sockaddr *local_addr)
{
    struct st_quicly_conn_path_t *path;
    quicly_error_t ret;

    assert(get_path(conn, path_index) == NULL);

    size_t ps_index, cand_index;
    decode_flat_path_index(path_index, &ps_index, &cand_index);

    if ((path = malloc(sizeof(*path))) == NULL)
        return PTLS_ERROR_NO_MEMORY;

    assert(ps_index == 0 || quicly_is_multipath(conn));
    if (conn->path_spaces[ps_index] == NULL) {
        assert(cand_index == 0);
        if ((ret = alloc_path_space(conn, ps_index, path_id)) != 0) {
            free(path);
            return ret;
        }
    }

    quicly_path_space_t *ps = conn->path_spaces[ps_index];
    assert(ps->addrs[cand_index] == NULL);
    assert(ps->path_id == path_id);

    if (ps_index > 0 && cand_index == 0 && conn->application != NULL && conn->application->one_rtt_writable &&
        ps->path_id <= conn->super.remote.max_path_id) {
        size_t size = local_cid_size(conn);
        if (quicly_local_cid_get_size(&ps->local_cid_set) < size && quicly_local_cid_set_size(&ps->local_cid_set, size))
            conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
    }

    if ((ret = activate_path_recovery(conn, ps, ps_index)) != 0) {
        free(path);
        return ret;
    }

    if (path_index == 0) {
        /* default path used for handshake */
        *path = (struct st_quicly_conn_path_t){
            .path_challenge.send_at = INT64_MAX,
            .initial = 1,
            .validated = quicly_is_client(conn),
            .probe_only = 0,
            .dcid = 0,
            .abandoned_at = INT64_MAX,
        };
    } else {
        *path = (struct st_quicly_conn_path_t){
            .path_challenge.send_at = 0,
            .probe_only = 1,
            .dcid = UINT64_MAX,
            .abandoned_at = INT64_MAX,
        };
        conn->super.ctx->tls->random_bytes(path->path_challenge.data, sizeof(path->path_challenge.data));
        conn->super.stats.num_paths.created += 1;
    }
    set_address(&path->address.remote, remote_addr);
    set_address(&path->address.local, local_addr);
    path->path_id = path_id;
    ps->addrs[cand_index] = path;
    path->path_space = ps;

    PTLS_LOG_DEFINE_POINT(quicly, new_path, new_path_logpoint);
    if (QUICLY_PROBE_ENABLED(NEW_PATH) ||
        (ptls_log_point_maybe_active(&new_path_logpoint) &
         ptls_log_conn_maybe_active(ptls_get_log_state(conn->crypto.tls), ptls_log_getsni_ptls(conn->crypto.tls))) != 0) {
        char remote[sizeof(LONGEST_ADDRESS_STR)];
        stringify_address(remote, &path->address.remote.sa);
        QUICLY_PROBE(NEW_PATH, conn, conn->stash.now, path_index, remote);
        QUICLY_LOG_CONN(new_path, conn, {
            PTLS_LOG_ELEMENT_NUMBER(path_index, path_index);
            PTLS_LOG_ELEMENT_SAFESTR(remote, remote);
        });
    }

    return 0;
}

static void free_path_address(struct st_quicly_conn_path_t *path)
{
    free(path);
}

static void free_path_space(quicly_path_space_t *ps)
{
    quicly_conn_t *conn = ps->conn;
    if (conn != NULL && conn->egress.ecn.last_ps == ps)
        conn->egress.ecn.last_ps = NULL;
    quicly_local_cid_clear(&ps->local_cid_set);
    quicly_path_recovery_t *recovery = ps->recovery;
    if (recovery != NULL) {
        if (recovery->egress_aead != NULL)
            ptls_aead_free(recovery->egress_aead);
        clear_datagram_queue(&recovery->datagram_frame_payloads);
        free(recovery->receive_timestamps.buf);
        quicly_ranges_clear(&recovery->sent_pns);
        quicly_loss_dispose(&recovery->loss);
        if (recovery->cc.type != NULL && recovery->cc.type->cc_dispose != NULL)
            recovery->cc.type->cc_dispose(&recovery->cc);
        free(recovery->pacer);
        /* Path 0's ingress PN space is embedded in the application crypto space. */
        if (ps->path_id != 0)
            quicly_ranges_clear(&recovery->pn_space->ack_queue);
        if (conn == NULL || recovery != &conn->path_recovery_0)
            free(recovery);
    }
    for (size_t i = 0; i < PTLS_ELEMENTSOF(ps->addrs); ++i)
        free_path_address(ps->addrs[i]);
    if (conn == NULL || ps != &conn->path_space_0)
        free(ps);
}

static int retire_all_remote_cids(quicly_conn_t *conn, quicly_path_space_t *ps)
{
    uint64_t sequences[PTLS_ELEMENTSOF(ps->remote_cid_set.cids)];
    size_t count = 0;

    /* PATH_ABANDON implicitly retires all CIDs for that path */
    ps->remote_cid_set.retired.count = 0;
    for (size_t i = 0; i < PTLS_ELEMENTSOF(ps->remote_cid_set.cids); ++i)
        if (ps->remote_cid_set.cids[i].state != QUICLY_REMOTE_CID_UNAVAILABLE)
            sequences[count++] = ps->remote_cid_set.cids[i].sequence;
    for (size_t i = 0; i < count; ++i) {
        dissociate_cid(conn, ps->path_id, sequences[i]);
        int ret = quicly_remote_cid_unregister(&ps->remote_cid_set, sequences[i]);
        if (ret != 0)
            return ret;
    }
    ps->remote_cid_set.retired.count = 0;
    return 0;
}

static quicly_error_t retire_path_address_dcid(quicly_conn_t *conn, struct st_quicly_conn_path_t *path)
{
    if (path == NULL || path->dcid == UINT64_MAX)
        return 0;
    quicly_path_space_t *ps = path->path_space;
    uint64_t seq = path->dcid;
    path->dcid = UINT64_MAX;
    for (size_t i = 0; i < PTLS_ELEMENTSOF(ps->remote_cid_set.cids); ++i) {
        if (ps->remote_cid_set.cids[i].sequence == seq && ps->remote_cid_set.cids[i].state != QUICLY_REMOTE_CID_UNAVAILABLE) {
            if (ps->remote_cid_set.cids[i].cid.len == 0)
                return 0;
            dissociate_cid(conn, ps->path_id, seq);
            int ret = quicly_remote_cid_unregister(&ps->remote_cid_set, seq);
            if (ret == 0)
                conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
            return ret;
        }
    }
    return 0;
}

static inline int path_space_has_candidates(const quicly_path_space_t *ps)
{
    for (size_t a = 1; a < PTLS_ELEMENTSOF(ps->addrs); ++a)
        if (ps->addrs[a] != NULL)
            return 1;
    return 0;
}

static void clear_abandoned_pn_space(quicly_path_space_t *ps)
{
    if (ps->recovery != NULL && ps->recovery->pn_space != NULL) {
        struct st_quicly_pn_space_t *space = ps->recovery->pn_space;
        quicly_ranges_clear(&space->ack_queue);
        space->largest_pn_received_at = INFINITY;
        space->unacked_count = 0;
        space->send_ack_at = INT64_MAX;
        ps->recovery->receive_timestamps.head = 0;
        ps->recovery->receive_timestamps.count = 0;
    }
}

static int destroy_path_state(quicly_conn_t *conn, size_t path_index)
{
    struct st_quicly_conn_path_t *path = get_path(conn, path_index);
    if (path == NULL)
        return 0;
    quicly_path_space_t *ps = path->path_space;

    size_t ps_index, cand_index;
    decode_flat_path_index(path_index, &ps_index, &cand_index);

    free_path_address(ps->addrs[cand_index]);
    ps->addrs[cand_index] = NULL;

    if (quicly_is_multipath(conn) && ps->addrs[0] == NULL && !path_space_has_candidates(ps)) {
        /* retain the slot until any pending PATH_ABANDON is acknowledged */
        if (ps->path_abandon.sender == QUICLY_SENDER_STATE_SEND || ps->path_abandon.sender == QUICLY_SENDER_STATE_UNACKED) {
            clear_abandoned_pn_space(ps);
            quicly_local_cid_clear(&ps->local_cid_set);
        } else {
            free_path_space(ps);
            conn->path_spaces[ps_index] = NULL;
        }
    }

    return 0;
}

static int64_t abandoned_path_expires_at(quicly_conn_t *conn, struct st_quicly_conn_path_t *path)
{
    if (!path->abandoned || path->abandoned_at == INT64_MAX)
        return INT64_MAX;
    quicly_path_space_t *ps = path->path_space;
    quicly_loss_t *loss = &ps->recovery->loss;
    unsigned mult = quicly_is_multipath(conn) && path == ps->addrs[0] && !ps->peer_abandon_received ? 9 : 3;
    return ceil(path->abandoned_at +
                mult * quicly_rtt_get_pto(&loss->rtt, conn->super.remote.transport_params.max_ack_delay, loss->conf->min_pto));
}

static quicly_error_t expire_abandoned_path_state(quicly_conn_t *conn, size_t path_index)
{
    struct st_quicly_conn_path_t *path = get_path(conn, path_index);
    assert(path != NULL && path->abandoned && path->abandoned_at != INT64_MAX);

    /* keep slot 0 allocated until connection teardown while clearing its PN state after 3 PTOs */
    if (path_index == 0) {
        clear_abandoned_pn_space(path->path_space);
        path->abandoned_at = INT64_MAX;
    } else {
        return destroy_path_state(conn, path_index);
    }
    return 0;
}

/* apply a lifecycle/recovery event to selected epochs, optionally bounded by byte budget */
static quicly_error_t update_path_sentmap(quicly_conn_t *conn, quicly_path_space_t *ps, quicly_sentmap_event_t event,
                                          unsigned ack_epochs, size_t *bytes_to_mark, int is_closing)
{
    quicly_sentmap_iter_t iter;
    quicly_error_t ret;
    if ((ret = quicly_loss_init_sentmap_iter(&ps->recovery->loss, &iter, conn->stash.now,
                                             conn->super.remote.transport_params.max_ack_delay, is_closing)) != 0)
        return ret;
    const quicly_sent_packet_t *sent;
    while ((sent = quicly_sentmap_get(&iter))->packet_number != UINT64_MAX) {
        if ((ack_epochs & (1u << sent->ack_epoch)) == 0 || (bytes_to_mark != NULL && !sent->frames_in_flight)) {
            quicly_sentmap_skip(&iter);
            continue;
        }
        if (bytes_to_mark != NULL)
            *bytes_to_mark = *bytes_to_mark > sent->cc_bytes_in_flight ? *bytes_to_mark - sent->cc_bytes_in_flight : 0;
        if ((ret = quicly_sentmap_update(&ps->recovery->loss.sentmap, &iter, event)) != 0)
            return ret;
        if (bytes_to_mark != NULL && *bytes_to_mark == 0)
            break;
    }
    return 0;
}

static void abandon_path_address(quicly_conn_t *conn, struct st_quicly_conn_path_t *path)
{
    if (path->abandoned)
        return;
    path->abandoned = 1;
    path->abandoned_at = conn->stash.now;
    path->path_challenge.send_at = INT64_MAX;
    path->path_response.send_ = 0;
}

static quicly_error_t do_delete_path(quicly_conn_t *conn, size_t path_index)
{
    struct st_quicly_conn_path_t *path = get_path(conn, path_index);
    if (path == NULL)
        return 0;

    size_t ps_index, cand_index;
    decode_flat_path_index(path_index, &ps_index, &cand_index);
    (void)ps_index;

    /* repeated PATH_ABANDON must not bypass active path retention; candidate addresses may be freed */
    if (path->abandoned)
        return cand_index == 0 ? 0 : destroy_path_state(conn, path_index);

    if (cand_index == 0 && quicly_is_multipath(conn)) {
        quicly_error_t ret = mark_path_id_abandoned(conn, path->path_id);
        if (ret != 0)
            return ret;
    }

    abandon_path_address(conn, path);

    /* candidate addresses share loss and PN state with the active address, but own their bound DCID */
    if (cand_index != 0)
        return retire_path_address_dcid(conn, path);

    if (quicly_is_multipath(conn)) {
        if (path->path_space->path_abandon.sender == QUICLY_SENDER_STATE_NONE) {
            path->path_space->path_abandon.sender = QUICLY_SENDER_STATE_SEND;
            path->path_space->path_abandon.error_code = 0;
            conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
        }
        for (size_t i = 1; i < PTLS_ELEMENTSOF(path->path_space->addrs); ++i) {
            struct st_quicly_conn_path_t *candidate = path->path_space->addrs[i];
            if (candidate != NULL)
                abandon_path_address(conn, candidate);
        }
        clear_datagram_queue(&path->path_space->recovery->datagram_frame_payloads);
        if (conn->super.ctx->datagram_scheduler != NULL && conn->super.ctx->datagram_scheduler->discard_path != NULL)
            conn->super.ctx->datagram_scheduler->discard_path(conn->super.ctx->datagram_scheduler, conn, path_index);
        quicly_error_t ret = retire_all_remote_cids(conn, path->path_space);
        if (ret != 0)
            return ret;
    } else {
        quicly_error_t ret = retire_path_address_dcid(conn, path);
        if (ret != 0)
            return ret;
    }

    /* keep PN/CID state for retention while making reliable frames pending elsewhere */
    if (quicly_sentmap_is_open(&path->path_space->recovery->loss.sentmap))
        quicly_sentmap_commit(&path->path_space->recovery->loss.sentmap, 0, 0);
    quicly_error_t ret = update_path_sentmap(conn, path->path_space, QUICLY_SENTMAP_EVENT_LOST, ~0u, NULL, 0);
    if (cand_index == 0 && path->path_space->recovery->loss.sentmap.bytes_in_flight == 0 &&
        !(ps_index == 0 && conn->super.remote.address_validation.send_probe)) {
        path->path_space->recovery->loss.loss_time = INT64_MAX;
        path->path_space->recovery->loss.alarm_at = INT64_MAX;
    }
    return ret;
}

static quicly_error_t delete_path(quicly_conn_t *conn, size_t path_index)
{
    QUICLY_PROBE(DELETE_PATH, conn, conn->stash.now, path_index);
    QUICLY_LOG_CONN(delete_path, conn, { PTLS_LOG_ELEMENT_NUMBER(path_index, path_index); });

    struct st_quicly_conn_path_t *path = get_path(conn, path_index);
    if (path != NULL && path->path_challenge.send_at != INT64_MAX)
        conn->super.stats.num_paths.validation_failed += 1;

    return do_delete_path(conn, path_index);
}

static void schedule_path_open_blocked(quicly_conn_t *conn);
static int compare_socket_address(struct sockaddr *x, struct sockaddr *y);

/**
 * paths[0] (the default path) is freed and the path specified by `path_index` is promoted
 */
static quicly_error_t promote_path(quicly_conn_t *conn, size_t path_index)
{
    quicly_error_t ret;

    QUICLY_PROBE(PROMOTE_PATH, conn, conn->stash.now, path_index);
    QUICLY_LOG_CONN(promote_path, conn, { PTLS_LOG_ELEMENT_NUMBER(path_index, path_index); });

    size_t ps_index, cand_index;
    decode_flat_path_index(path_index, &ps_index, &cand_index);
    assert(ps_index < QUICLY_MAX_PATH_SPACES && cand_index != 0);
    quicly_path_space_t *ps = conn->path_spaces[ps_index];
    assert(ps != NULL && ps->addrs[cand_index] != NULL);

    /* requeue frames on the new address while retaining old flight CC accounting until ACK or loss */
    if ((ret = update_path_sentmap(conn, ps, QUICLY_SENTMAP_EVENT_PTO, ~0u, NULL, 0)) != 0)
        goto Exit;

    /* reset CC before publishing the address swap so allocation failure does not leak the old address */
    uint16_t promoted_mtu = ps->recovery->max_udp_payload_size;
    if (get_egress_context(conn)->enable_pmtud) {
        uint16_t max_allowed = pmtud_max_allowed(conn);
        promoted_mtu = 1200 < max_allowed ? 1200 : max_allowed;
    }
    if (ps->recovery->cc.type == &quicly_cc_type_bbr) {
        quicly_bbr_reset_path(&ps->recovery->cc, &get_egress_context(conn)->cc, promoted_mtu, conn->stash.now);
    } else if (ps->recovery->cc.type->cc_dispose != NULL) {
        quicly_cc_t next = {0};
        ps->recovery->cc.type->cc_init->cb(ps->recovery->cc.type->cc_init, &next, &get_egress_context(conn)->cc, promoted_mtu,
                                           conn->stash.now);
        if (next.type == NULL) {
            ret = PTLS_ERROR_NO_MEMORY;
            goto Exit;
        }
        ps->recovery->cc.type->cc_dispose(&ps->recovery->cc);
        ps->recovery->cc = next;
    } else {
        ps->recovery->cc.type->cc_init->cb(ps->recovery->cc.type->cc_init, &ps->recovery->cc, &get_egress_context(conn)->cc,
                                           promoted_mtu, conn->stash.now);
    }
    /* PMTU is a property of the address tuple; start from QUIC's minimum datagram size after migration */
    if (get_egress_context(conn)->enable_pmtud)
        reset_pmtud_search(conn, ps, 1200, conn->stash.now);
    ps->recovery->cc_limited_end_pn = 0;

    if (ps_index == 0) {
        /* set jumpstart target */
        calc_resume_sendrate(ps, &ps->recovery->jumpstart.prev_rate, &ps->recovery->jumpstart.prev_rtt);
    }

    /* reset RTT estimate, adopting SRTT of the original path as initial RTT (TODO calculate RTT based on path challenge RT) */
    quicly_rtt_init(&ps->recovery->loss.rtt, &get_egress_context(conn)->loss,
                    ps->recovery->loss.rtt.smoothed < get_egress_context(conn)->loss.default_initial_rtt
                        ? ps->recovery->loss.rtt.smoothed
                        : get_egress_context(conn)->loss.default_initial_rtt);
    configure_bbr_path(ps);

    if (ps_index == 0) {
        /* reset ratemeter */
        quicly_ratemeter_init(&ps->recovery->ratemeter);
    }

    /* re-probe ECN on the promoted path and remember PN when the path was promoted */
    ps->recovery->ecn.state = get_egress_context(conn)->ecn != QUICLY_ECN_MODE_OFF ? QUICLY_ECN_PROBING : QUICLY_ECN_OFF;
    ps->recovery->ecn.probing_started_at = INT64_MAX;
    if (ps_index == 0)
        conn->egress.ecn.state = ps->recovery->ecn.state;
    ps->recovery->pn_path_start = ps->recovery->packet_number;

    struct st_quicly_conn_path_t *old_active = ps->addrs[0];
    ps->addrs[0] = ps->addrs[cand_index];
    ps->addrs[cand_index] = NULL;
    if (old_active != NULL)
        ps->addrs[0]->path_id = old_active->path_id;

    assert(ps->addrs[0]->path_space == ps);
    conn->super.stats.num_paths.promoted += 1;

    ret = retire_path_address_dcid(conn, old_active);
    free_path_address(old_active);

Exit:
    /* rearm the loss timer, now that the RTT estimate has been changed */
    setup_next_send(conn);

    return ret;
}

static int path_space_has_local_cid(const quicly_path_space_t *ps)
{
    size_t size = PTLS_ELEMENTSOF(ps->local_cid_set.cids);
    for (size_t i = 0; i < size; ++i)
        if (ps->local_cid_set.cids[i].state != QUICLY_LOCAL_CID_STATE_IDLE &&
            ps->local_cid_set.cids[i].sequence >= ps->local_cid_set.retire_prior_to)
            return 1;
    return 0;
}

static quicly_error_t open_path(quicly_conn_t *conn, size_t *path_index, uint64_t path_id, struct sockaddr *remote_addr,
                                struct sockaddr *local_addr)
{
    uint64_t chosen_id = path_id;
    quicly_error_t ret;

    if (chosen_id != UINT64_MAX &&
        (chosen_id > QUICLY_MAX_MP_PATH_ID || chosen_id > conn->super.local.max_path_id || is_flexicast_ack_path(conn, chosen_id)))
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;

    *path_index = SIZE_MAX;
    if (chosen_id == UINT64_MAX) {
        /* pick a peer-issued CID for the lowest path ID that also has a local CID issued */
        for (size_t i = 1; i < PTLS_ELEMENTSOF(conn->path_spaces); ++i) {
            quicly_path_space_t *ps = conn->path_spaces[i];
            if (ps == NULL || ps->addrs[0] != NULL || ps->path_id > conn->super.remote.max_path_id ||
                path_id_is_abandoned(conn, ps->path_id) || is_flexicast_ack_path(conn, ps->path_id) ||
                (conn->super.ctx->cid_encryptor != NULL && !path_space_has_local_cid(ps)))
                continue;
            for (size_t k = 0; k < PTLS_ELEMENTSOF(ps->remote_cid_set.cids); ++k) {
                if (ps->remote_cid_set.cids[k].state == QUICLY_REMOTE_CID_AVAILABLE) {
                    if (ps->path_id < chosen_id) {
                        chosen_id = ps->path_id;
                        *path_index = i;
                    }
                    break;
                }
            }
        }
        if (*path_index == SIZE_MAX) {
            schedule_path_open_blocked(conn);
            return QUICLY_ERROR_PACKET_IGNORED;
        }
    }
    uint32_t resolved_path_id = (uint32_t)chosen_id;
    if (path_id != UINT64_MAX) {
        if (path_id_is_abandoned(conn, resolved_path_id))
            return QUICLY_ERROR_PACKET_IGNORED;
        quicly_path_space_t *ps = find_path_space_by_id(conn, resolved_path_id);
        if (!quicly_is_client(conn) && resolved_path_id != 0 && conn->super.ctx->transport_params.disable_active_migration &&
            (ps == NULL || ps->addrs[0] == NULL)) {
            struct sockaddr *hs_local = conn->local_handshake_address.sa.sa_family != AF_UNSPEC
                                            ? &conn->local_handshake_address.sa
                                            : (get_path(conn, 0)->initial ? &get_path(conn, 0)->address.local.sa : NULL);
            if (local_addr != NULL && local_addr->sa_family != AF_UNSPEC && hs_local != NULL && hs_local->sa_family != AF_UNSPEC &&
                compare_socket_address(local_addr, hs_local) == 0)
                return QUICLY_ERROR_PACKET_IGNORED;
        }
        size_t slot = ps != NULL ? find_path_space_slot(conn, ps) : find_free_path_space_slot(conn);
        /* never evict a path space while delayed packets may still reference its PN, CID, or recovery state */
        if (slot == SIZE_MAX)
            return QUICLY_ERROR_PACKET_IGNORED;
        *path_index = slot;
        if (ps != NULL && ps->addrs[0] != NULL) {
            /* prefer an empty address slot, otherwise replace oldest candidate not awaiting validation */
            size_t candidate = SIZE_MAX;
            for (size_t i = 1; i < PTLS_ELEMENTSOF(ps->addrs); ++i) {
                struct st_quicly_conn_path_t *path = ps->addrs[i];
                if (path == NULL) {
                    candidate = i;
                    break;
                }
                if (path->path_challenge.send_at != INT64_MAX)
                    continue;
                if (candidate == SIZE_MAX || path->packet_last_received < ps->addrs[candidate]->packet_last_received)
                    candidate = i;
            }
            if (candidate == SIZE_MAX)
                return QUICLY_ERROR_PACKET_IGNORED;
            *path_index = encode_flat_path_index(slot, candidate);
        }
    }

    /* free existing path info */
    if (get_path(conn, *path_index) != NULL) {
        if ((ret = delete_path(conn, *path_index)) != 0)
            return ret;
        if (get_path(conn, *path_index) != NULL)
            destroy_path_state(conn, *path_index);
    }

    /* initialize new path info */
    if ((ret = new_path(conn, *path_index, resolved_path_id, remote_addr, local_addr)) != 0)
        return ret;
    if (*path_index > 0 && *path_index < QUICLY_MAX_PATH_SPACES && conn->super.ctx->cid_encryptor != NULL &&
        !path_space_has_local_cid(get_path(conn, *path_index)->path_space)) {
        destroy_path_state(conn, *path_index);
        return QUICLY_ERROR_PACKET_IGNORED;
    }

    /* schedule emission of PATH_CHALLENGE */
    conn->egress.send_probe_at = 0;

    return 0;
}

static void recalc_send_probe_at(quicly_conn_t *conn)
{
    conn->egress.send_probe_at = INT64_MAX;
    size_t max_ps = quicly_is_multipath(conn) ? PTLS_ELEMENTSOF(conn->path_spaces) : 1;

    for (size_t p = 0; p < max_ps; ++p) {
        quicly_path_space_t *ps = conn->path_spaces[p];
        if (ps == NULL)
            continue;
        /* The active primary address sends PATH_RESPONSE with ordinary control frames. */
        for (size_t a = p == 0 ? 1 : 0; a < PTLS_ELEMENTSOF(ps->addrs); ++a) {
            struct st_quicly_conn_path_t *path = ps->addrs[a];
            if (path == NULL || path->abandoned)
                continue;
            if (conn->egress.send_probe_at > path->path_challenge.send_at)
                conn->egress.send_probe_at = path->path_challenge.send_at;
            if (path->path_response.send_) {
                conn->egress.send_probe_at = 0;
                return;
            }
        }
    }
}

static void clear_delayed_packets(quicly_conn_t *conn)
{
    for (size_t i = 0; i != PTLS_ELEMENTSOF(conn->delayed_packets.as_array); ++i) {
        while (conn->delayed_packets.as_array[i].head != NULL) {
            struct st_quicly_delayed_packet_t *delayed = conn->delayed_packets.as_array[i].head;
            conn->delayed_packets.as_array[i].head = delayed->next;
            free(delayed);
        }
        conn->delayed_packets.as_array[i].tail = &conn->delayed_packets.as_array[i].head;
    }
    conn->delayed_packets.num_packets = 0;
    conn->delayed_packets.slots_newly_processible = 0;
}

void quicly_free(quicly_conn_t *conn)
{
    lock_now(conn, 0);

    QUICLY_PROBE(FREE, conn, conn->stash.now);
    QUICLY_LOG_CONN(free, conn, {});

    PTLS_LOG_DEFINE_POINT(quicly, conn_stats, conn_stats_logpoint);
    if (QUICLY_PROBE_ENABLED(CONN_STATS) ||
        (ptls_log_point_maybe_active(&conn_stats_logpoint) &
         ptls_log_conn_maybe_active(ptls_get_log_state(conn->crypto.tls), ptls_log_getsni_ptls(conn->crypto.tls))) != 0) {
        quicly_stats_t stats;
        if (quicly_get_stats(conn, &stats) == 0) {
            QUICLY_PROBE(CONN_STATS, conn, conn->stash.now, conn->egress.alt_ctx, &stats, sizeof(stats));
#define EMIT_FIELD(fld, lit) PTLS_LOG__DO_ELEMENT_NUMBER(lit, stats.fld);
            QUICLY_LOG_CONN(conn_stats, conn, {
                PTLS_LOG_ELEMENT_NUMBER(alt_egress, conn->egress.alt_ctx);
                QUICLY_STATS_FOREACH(EMIT_FIELD);
            });
#undef EMIT_FIELD
        }
    }

    destroy_all_streams(conn, 0, 1);
    update_open_count(conn->super.ctx, -1);
#if QUICLY_HAVE_FLEXICAST
    free_flexicast_control_state(conn->egress.flexicast_control);
#endif

    clear_delayed_packets(conn);

    quicly_maxsender_dispose(&conn->ingress.max_data.sender);
    quicly_maxsender_dispose(&conn->ingress.max_streams.uni);
    quicly_maxsender_dispose(&conn->ingress.max_streams.bidi);

    assert(!quicly_linklist_is_linked(&conn->egress.pending_streams.blocked.uni));
    assert(!quicly_linklist_is_linked(&conn->egress.pending_streams.blocked.bidi));
    assert(!quicly_linklist_is_linked(&conn->egress.pending_streams.control));
    assert(!quicly_linklist_is_linked(&conn->super._default_scheduler.active));
    assert(!quicly_linklist_is_linked(&conn->super._default_scheduler.blocked));

    free_handshake_space(&conn->initial);
    free_handshake_space(&conn->handshake);
    free_application_space(&conn->application);

    ptls_buffer_dispose(&conn->crypto.transport_params.buf);
    clear_datagram_queue(&conn->egress.datagram_frame_payloads);
    if (conn->super.ctx->datagram_scheduler != NULL && conn->super.ctx->datagram_scheduler->discard_path != NULL)
        conn->super.ctx->datagram_scheduler->discard_path(conn->super.ctx->datagram_scheduler, conn, SIZE_MAX);

    /* connection teardown frees path spaces directly without retransmission callbacks */
    for (size_t i = 0; i < PTLS_ELEMENTSOF(conn->path_spaces); ++i) {
        if (conn->path_spaces[i] != NULL) {
            free_path_space(conn->path_spaces[i]);
            conn->path_spaces[i] = NULL;
        }
    }

    kh_destroy(quicly_stream_t, conn->streams);

    /* `crytpo.tls` is disposed late, because logging relies on `ptls_skip_tracing` */
    if (conn->crypto.async_in_progress) {
        /* When async signature generation is inflight, `ptls_free` will be called from `quicly_resume_handshake` laterwards. */
        *ptls_get_data_ptr(conn->crypto.tls) = NULL;
    } else {
        ptls_free(conn->crypto.tls);
    }

    unlock_now(conn);

    if (conn->connection_close.reason_phrase != NULL)
        free(conn->connection_close.reason_phrase);
    quicly_ranges_clear(&conn->abandoned_paths);
    quicly_local_cid_alloc_dispose(&conn->cid_tag_alloc);
    free(conn->token.base);
    free(conn);
}

static int calc_initial_key(ptls_cipher_suite_t *cs, uint8_t *traffic_secret, const void *master_secret, const char *label)
{
    return ptls_hkdf_expand_label(cs->hash, traffic_secret, cs->hash->digest_size,
                                  ptls_iovec_init(master_secret, cs->hash->digest_size), label, ptls_iovec_init(NULL, 0), NULL);
}

int quicly_calc_initial_keys(ptls_cipher_suite_t *cs, uint8_t *ingress, uint8_t *egress, ptls_iovec_t cid, int is_client,
                             ptls_iovec_t salt)
{
    static const char *labels[2] = {"client in", "server in"};
    uint8_t master_secret[PTLS_MAX_DIGEST_SIZE];
    int ret;

    /* extract master secret */
    if ((ret = ptls_hkdf_extract(cs->hash, master_secret, salt, cid)) != 0)
        goto Exit;

    /* calc secrets */
    if (ingress != NULL && (ret = calc_initial_key(cs, ingress, master_secret, labels[is_client])) != 0)
        goto Exit;
    if (egress != NULL && (ret = calc_initial_key(cs, egress, master_secret, labels[!is_client])) != 0)
        goto Exit;

Exit:
    ptls_clear_memory(master_secret, sizeof(master_secret));
    return ret;
}

/**
 * @param conn maybe NULL when called by quicly_accept
 */
static int setup_initial_encryption(ptls_cipher_suite_t *cs, struct st_quicly_cipher_context_t *ingress,
                                    struct st_quicly_cipher_context_t *egress, ptls_iovec_t cid, int is_client, ptls_iovec_t salt,
                                    quicly_conn_t *conn)
{
    struct {
        uint8_t ingress[PTLS_MAX_DIGEST_SIZE];
        uint8_t egress[PTLS_MAX_DIGEST_SIZE];
    } secrets;
    int ret;

    if ((ret = quicly_calc_initial_keys(cs, ingress != NULL ? secrets.ingress : NULL, egress != NULL ? secrets.egress : NULL, cid,
                                        is_client, salt)) != 0)
        goto Exit;

    if (ingress != NULL && (ret = setup_cipher(conn, QUICLY_EPOCH_INITIAL, 0, &ingress->header_protection, &ingress->aead, cs->aead,
                                               cs->hash, secrets.ingress)) != 0)
        goto Exit;
    if (egress != NULL && (ret = setup_cipher(conn, QUICLY_EPOCH_INITIAL, 1, &egress->header_protection, &egress->aead, cs->aead,
                                              cs->hash, secrets.egress)) != 0)
        goto Exit;

Exit:
    ptls_clear_memory(&secrets, sizeof(secrets));
    return ret;
}

static quicly_error_t reinstall_initial_encryption(quicly_conn_t *conn, quicly_error_t err_code_if_unknown_version)
{
    const quicly_salt_t *salt;

    /* get salt */
    if ((salt = quicly_get_salt(conn->super.version)) == NULL)
        return err_code_if_unknown_version;

    /* dispose existing context */
    dispose_cipher(&conn->initial->cipher.ingress);
    conn->initial->cipher.ingress = (struct st_quicly_cipher_context_t){NULL};
    dispose_cipher(&conn->initial->cipher.egress);
    conn->initial->cipher.egress = (struct st_quicly_cipher_context_t){NULL};

    /* setup encryption context */
    quicly_path_space_t *ps = conn->path_spaces[0];
    return setup_initial_encryption(get_aes128gcmsha256(conn->super.ctx), &conn->initial->cipher.ingress,
                                    &conn->initial->cipher.egress,
                                    ptls_iovec_init(ps->remote_cid_set.cids[0].cid.cid, ps->remote_cid_set.cids[0].cid.len), 1,
                                    ptls_iovec_init(salt->initial, sizeof(salt->initial)), NULL);
}

static quicly_error_t apply_stream_frame(quicly_stream_t *stream, quicly_stream_frame_t *frame)
{
    quicly_error_t ret;

    QUICLY_PROBE(STREAM_RECEIVE, stream->conn, stream->conn->stash.now, stream, frame->offset, frame->data.base, frame->data.len,
                 (int)frame->is_fin);
    QUICLY_LOG_CONN(stream_receive, stream->conn, {
        PTLS_LOG_ELEMENT_NUMBER(stream_id, stream->stream_id);
        PTLS_LOG_ELEMENT_NUMBER(off, frame->offset);
        PTLS_LOG_APPDATA_ELEMENT_HEXDUMP(data, frame->data.base, frame->data.len);
        PTLS_LOG_ELEMENT_BOOL(is_fin, frame->is_fin);
    });

    if (quicly_recvstate_transfer_complete(&stream->recvstate))
        return 0;

    /* flow control */
    if (stream->stream_id >= 0) {
        /* STREAMs */
        uint64_t max_stream_data = frame->offset + frame->data.len;
        if ((int64_t)max_stream_data > stream->_send_aux.max_stream_data_sender.committed)
            return QUICLY_TRANSPORT_ERROR_FLOW_CONTROL;
        uint64_t charged = quicly_recvstate_bytes_allocated(&stream->recvstate);
        if (stream->recvstate.app_error_code == UINT64_MAX && charged < max_stream_data) {
            uint64_t newly_received = max_stream_data - charged;
            if (stream->conn->ingress.max_data.bytes_consumed + newly_received > stream->conn->ingress.max_data.sender.committed)
                return QUICLY_TRANSPORT_ERROR_FLOW_CONTROL;
            stream->conn->ingress.max_data.bytes_consumed += newly_received;
            /* FIXME send MAX_DATA if necessary */
        }
    } else {
        /* CRYPTO streams; maybe add different limit for 1-RTT CRYPTO? */
        if (frame->offset + frame->data.len > stream->conn->super.ctx->max_crypto_bytes)
            return QUICLY_TRANSPORT_ERROR_CRYPTO_BUFFER_EXCEEDED;
    }

    /* update recvbuf */
    uint64_t apply_at = frame->offset;
    size_t apply_len = frame->data.len;
    uint64_t max_committed = stream->stream_id >= 0 ? (uint64_t)stream->_send_aux.max_stream_data_sender.committed
                                                    : stream->conn->super.ctx->max_crypto_bytes;
    if ((ret = quicly_recvstate_update(&stream->recvstate, &apply_at, &apply_len, frame->is_fin, max_committed)) != 0)
        return ret;

    if (apply_len != 0 || quicly_recvstate_transfer_complete(&stream->recvstate)) {
        uint64_t buf_offset = apply_len != 0 ? apply_at - stream->recvstate.data_off : 0;
        size_t apply_off = apply_len != 0 ? (size_t)(apply_at - frame->offset) : 0;
        QUICLY_PROBE(STREAM_ON_RECEIVE, stream->conn, stream->conn->stash.now, stream, (size_t)buf_offset, apply_off, apply_len);
        QUICLY_LOG_CONN(stream_on_receive, stream->conn, {
            PTLS_LOG_ELEMENT_NUMBER(stream_id, stream->stream_id);
            PTLS_LOG_ELEMENT_NUMBER(buf_off, buf_offset);
            PTLS_LOG_ELEMENT_NUMBER(apply_off, apply_off);
            PTLS_LOG_ELEMENT_NUMBER(apply_len, apply_len);
        });
        stream->callbacks->on_receive(stream, (size_t)buf_offset, frame->data.base + apply_off, apply_len);
        if (stream->conn->super.state >= QUICLY_STATE_CLOSING)
            return QUICLY_ERROR_IS_CLOSING;
    }

    if (stream->stream_id >= 0 && should_send_max_stream_data(stream))
        sched_stream_control(stream);

    if (stream_is_destroyable(stream))
        destroy_stream(stream, 0);

    return 0;
}

static int set_version_information(quicly_transport_parameters_t *params, uint32_t version, int is_server,
                                   const uint32_t *available_versions)
{
    quicly_version_information_t *vi = &params->version_information;
    size_t count = 0;

    *vi = (quicly_version_information_t){0};
    vi->chosen_version = version;
    if (is_server) {
        /* an empty Fully Deployed Versions list is valid while versions are being removed from a deployment */
        if (available_versions == NULL)
            return 0;
        for (const uint32_t *v = available_versions; *v != 0; ++v) {
            if (!quicly_is_supported_version(*v) || count + 1 >= PTLS_ELEMENTSOF(vi->available_versions))
                return PTLS_ERROR_LIBRARY;
            vi->available_versions[count++] = *v;
        }
    } else {
        /* quicly does not implement conversion between compatible first-flight formats yet. Advertising only the chosen version
         * disables compatible version negotiation while retaining authenticated incompatible version negotiation. */
        vi->available_versions[count++] = version;
    }
    vi->num_available_versions = count;
    return 0;
}

static int encode_transport_parameter_list(ptls_buffer_t *buf, const quicly_transport_parameters_t *params,
                                           const quicly_cid_t *original_dcid, const quicly_cid_t *initial_scid,
                                           const quicly_cid_t *retry_scid, const void *stateless_reset_token, size_t expand_by,
                                           uint64_t *advertised_min_ack_delay_usec,
                                           uint64_t *advertised_max_receive_timestamps_per_ack,
                                           uint8_t *advertised_receive_timestamps_exponent)
{
    int is_handshake = original_dcid != NULL || initial_scid != NULL || retry_scid != NULL || stateless_reset_token != NULL;
    int ret;

    if (params->initial_max_path_id > (is_handshake ? QUICLY_MAX_PATH_SPACES - 1 : UINT32_MAX))
        return PTLS_ERROR_LIBRARY;

#define PUSH_TP(buf, id, block)                                                                                                    \
    do {                                                                                                                           \
        ptls_buffer_push_quicint((buf), (id));                                                                                     \
        ptls_buffer_push_block((buf), -1, block);                                                                                  \
    } while (0)

    PUSH_TP(buf, QUICLY_TRANSPORT_PARAMETER_ID_MAX_UDP_PAYLOAD_SIZE,
            { ptls_buffer_push_quicint(buf, params->max_udp_payload_size); });
    if (params->max_stream_data.bidi_local != 0)
        PUSH_TP(buf, QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
                { ptls_buffer_push_quicint(buf, params->max_stream_data.bidi_local); });
    if (params->max_stream_data.bidi_remote != 0)
        PUSH_TP(buf, QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
                { ptls_buffer_push_quicint(buf, params->max_stream_data.bidi_remote); });
    if (params->max_stream_data.uni != 0)
        PUSH_TP(buf, QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_MAX_STREAM_DATA_UNI,
                { ptls_buffer_push_quicint(buf, params->max_stream_data.uni); });
    if (params->max_data != 0)
        PUSH_TP(buf, QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_MAX_DATA, { ptls_buffer_push_quicint(buf, params->max_data); });
    if (params->max_idle_timeout != 0)
        PUSH_TP(buf, QUICLY_TRANSPORT_PARAMETER_ID_MAX_IDLE_TIMEOUT, { ptls_buffer_push_quicint(buf, params->max_idle_timeout); });
    if (original_dcid != NULL)
        PUSH_TP(buf, QUICLY_TRANSPORT_PARAMETER_ID_ORIGINAL_CONNECTION_ID,
                { ptls_buffer_pushv(buf, original_dcid->cid, original_dcid->len); });
    if (initial_scid != NULL)
        PUSH_TP(buf, QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_SOURCE_CONNECTION_ID,
                { ptls_buffer_pushv(buf, initial_scid->cid, initial_scid->len); });
    if (retry_scid != NULL)
        PUSH_TP(buf, QUICLY_TRANSPORT_PARAMETER_ID_RETRY_SOURCE_CONNECTION_ID,
                { ptls_buffer_pushv(buf, retry_scid->cid, retry_scid->len); });
    if (stateless_reset_token != NULL)
        PUSH_TP(buf, QUICLY_TRANSPORT_PARAMETER_ID_STATELESS_RESET_TOKEN,
                { ptls_buffer_pushv(buf, stateless_reset_token, QUICLY_STATELESS_RESET_TOKEN_LEN); });
    if (params->max_streams_bidi != 0)
        PUSH_TP(buf, QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_MAX_STREAMS_BIDI,
                { ptls_buffer_push_quicint(buf, params->max_streams_bidi); });
    if (params->max_streams_uni != 0)
        PUSH_TP(buf, QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_MAX_STREAMS_UNI,
                { ptls_buffer_push_quicint(buf, params->max_streams_uni); });
    if (QUICLY_LOCAL_ACK_DELAY_EXPONENT != QUICLY_DEFAULT_ACK_DELAY_EXPONENT)
        PUSH_TP(buf, QUICLY_TRANSPORT_PARAMETER_ID_ACK_DELAY_EXPONENT,
                { ptls_buffer_push_quicint(buf, QUICLY_LOCAL_ACK_DELAY_EXPONENT); });
    if (QUICLY_LOCAL_MAX_ACK_DELAY != QUICLY_DEFAULT_MAX_ACK_DELAY)
        PUSH_TP(buf, QUICLY_TRANSPORT_PARAMETER_ID_MAX_ACK_DELAY, { ptls_buffer_push_quicint(buf, QUICLY_LOCAL_MAX_ACK_DELAY); });
    uint64_t min_ack_delay_usec = params->min_ack_delay_usec;
    if (min_ack_delay_usec != UINT64_MAX) {
        /* Historically any finite value enabled the extension, including zero in H2O. */
        if (min_ack_delay_usec == 0)
            min_ack_delay_usec = 1000;
        else if (min_ack_delay_usec > QUICLY_LOCAL_MAX_ACK_DELAY * 1000)
            min_ack_delay_usec = QUICLY_LOCAL_MAX_ACK_DELAY * 1000;
        PUSH_TP(buf, QUICLY_TRANSPORT_PARAMETER_ID_MIN_ACK_DELAY, { ptls_buffer_push_quicint(buf, min_ack_delay_usec); });
    }
    if (advertised_min_ack_delay_usec != NULL)
        *advertised_min_ack_delay_usec = min_ack_delay_usec;
    uint64_t max_receive_timestamps_per_ack = params->max_receive_timestamps_per_ack;
    uint8_t receive_timestamps_exponent = 0;
    if (max_receive_timestamps_per_ack != 0) {
        if (max_receive_timestamps_per_ack > QUICLY_MAX_RECEIVE_TIMESTAMPS)
            max_receive_timestamps_per_ack = QUICLY_MAX_RECEIVE_TIMESTAMPS;
        assert(params->receive_timestamps_exponent <= QUICLY_MAX_RECEIVE_TIMESTAMPS_EXPONENT);
        receive_timestamps_exponent = params->receive_timestamps_exponent;
        PUSH_TP(buf, QUICLY_TRANSPORT_PARAMETER_ID_MAX_RECEIVE_TIMESTAMPS_PER_ACK,
                { ptls_buffer_push_quicint(buf, max_receive_timestamps_per_ack); });
        if (receive_timestamps_exponent != 0)
            PUSH_TP(buf, QUICLY_TRANSPORT_PARAMETER_ID_RECEIVE_TIMESTAMPS_EXPONENT,
                    { ptls_buffer_push_quicint(buf, receive_timestamps_exponent); });
    }
    if (advertised_max_receive_timestamps_per_ack != NULL)
        *advertised_max_receive_timestamps_per_ack = max_receive_timestamps_per_ack;
    if (advertised_receive_timestamps_exponent != NULL)
        *advertised_receive_timestamps_exponent = receive_timestamps_exponent;
    if (params->disable_active_migration)
        PUSH_TP(buf, QUICLY_TRANSPORT_PARAMETER_ID_DISABLE_ACTIVE_MIGRATION, {});
    if (params->reset_stream_at)
        PUSH_TP(buf, QUICLY_TRANSPORT_PARAMETER_ID_RESET_STREAM_AT, {});
    {
        uint64_t active_cid_limit =
            params->active_connection_id_limit != 0 ? params->active_connection_id_limit : QUICLY_LOCAL_ACTIVE_CONNECTION_ID_LIMIT;
        if (active_cid_limit < QUICLY_MIN_ACTIVE_CONNECTION_ID_LIMIT) {
            ret = PTLS_ERROR_LIBRARY;
            goto Exit;
        }
        if (active_cid_limit != QUICLY_DEFAULT_ACTIVE_CONNECTION_ID_LIMIT)
            PUSH_TP(buf, QUICLY_TRANSPORT_PARAMETER_ID_ACTIVE_CONNECTION_ID_LIMIT,
                    { ptls_buffer_push_quicint(buf, active_cid_limit); });
    }
    if (params->max_datagram_frame_size != 0)
        PUSH_TP(buf, QUICLY_TRANSPORT_PARAMETER_ID_MAX_DATAGRAM_FRAME_SIZE,
                { ptls_buffer_push_quicint(buf, params->max_datagram_frame_size); });
    /* RFC 10069 section 2.1 forbids remembering initial_max_path_id for 0-RTT resumption */
    if (is_handshake && local_multipath_enabled(params)) {
        PUSH_TP(buf, QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_MAX_PATH_ID,
                { ptls_buffer_push_quicint(buf, params->initial_max_path_id); });
#if QUICLY_HAVE_FLEXICAST
        if (params->flexicast_support.ipv4 || params->flexicast_support.ipv6) {
            /* draft -03 encodes IPv4 and IPv6 support as two one-byte booleans */
            PUSH_TP(buf, QUICLY_TRANSPORT_PARAMETER_ID_FLEXICAST_SUPPORT,
                    { ptls_buffer_push(buf, params->flexicast_support.ipv4, params->flexicast_support.ipv6); });
        }
#endif
    }
    if (params->grease_quic_bit)
        PUSH_TP(buf, QUICLY_TRANSPORT_PARAMETER_ID_GREASE_QUIC_BIT, {});
    if (params->version_information.chosen_version != 0) {
        PUSH_TP(buf, QUICLY_TRANSPORT_PARAMETER_ID_VERSION_INFORMATION, {
            ptls_buffer_push32(buf, params->version_information.chosen_version);
            for (const uint32_t *v = params->version_information.available_versions; *v != 0; ++v)
                ptls_buffer_push32(buf, *v);
        });
    }
    /* if requested, add a greasing TP of 1 MTU size so that CH spans across multiple packets */
    if (expand_by != 0) {
        PUSH_TP(buf, 31 * 100 + 27, {
            if ((ret = ptls_buffer_reserve(buf, expand_by)) != 0)
                goto Exit;
            memset(buf->base + buf->off, 0, expand_by);
            buf->off += expand_by;
        });
    }

#undef PUSH_TP

    ret = 0;
Exit:
    return ret;
}

int quicly_encode_transport_parameter_list(ptls_buffer_t *buf, const quicly_transport_parameters_t *params,
                                           const quicly_cid_t *original_dcid, const quicly_cid_t *initial_scid,
                                           const quicly_cid_t *retry_scid, const void *stateless_reset_token, size_t expand_by)
{
    return encode_transport_parameter_list(buf, params, original_dcid, initial_scid, retry_scid, stateless_reset_token, expand_by,
                                           NULL, NULL, NULL);
}

/**
 * sentinel used for indicating that the corresponding TP should be ignored
 */
static const quicly_cid_t _tp_cid_ignore;
#define tp_cid_ignore (*(quicly_cid_t *)&_tp_cid_ignore)

quicly_error_t quicly_decode_transport_parameter_list(quicly_transport_parameters_t *params, quicly_cid_t *original_dcid,
                                                      quicly_cid_t *initial_scid, quicly_cid_t *retry_scid,
                                                      void *stateless_reset_token, const uint8_t *src, const uint8_t *end)
{
/* When non-negative, tp_index contains the literal position within the list of transport parameters recognized by this function.
 * That index is being used to find duplicates using a 64-bit bitmap (found_bits). When the transport parameter is being processed,
 * tp_index is set to -1. */
#define DECODE_TP(_id, block)                                                                                                      \
    do {                                                                                                                           \
        if (tp_index >= 0) {                                                                                                       \
            if (id == (_id)) {                                                                                                     \
                if ((found_bits & ((uint64_t)1 << tp_index)) != 0) {                                                               \
                    ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;                                                              \
                    goto Exit;                                                                                                     \
                }                                                                                                                  \
                found_bits |= (uint64_t)1 << tp_index;                                                                             \
                {block} tp_index = -1;                                                                                             \
            } else {                                                                                                               \
                ++tp_index;                                                                                                        \
            }                                                                                                                      \
        }                                                                                                                          \
    } while (0)
#define DECODE_CID_TP(_id, dest)                                                                                                   \
    DECODE_TP(_id, {                                                                                                               \
        size_t cidl = end - src;                                                                                                   \
        if (cidl > QUICLY_MAX_CID_LEN_V1) {                                                                                        \
            ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;                                                                      \
            goto Exit;                                                                                                             \
        }                                                                                                                          \
        if (dest == NULL) {                                                                                                        \
            ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;                                                                      \
            goto Exit;                                                                                                             \
        } else if (dest != &tp_cid_ignore) {                                                                                       \
            quicly_set_cid(dest, ptls_iovec_init(src, cidl));                                                                      \
        }                                                                                                                          \
        src = end;                                                                                                                 \
    })

    uint64_t found_bits = 0, raw_receive_timestamps_exponent = 0;
#if QUICLY_HAVE_FLEXICAST
    ptls_iovec_t flexicast_support = ptls_iovec_init(NULL, 0);
#endif
    quicly_error_t ret;

    /* set parameters to their default values */
    *params = default_transport_params;

    /* Set optional parameters to UINT8_MAX. It is used to as a sentinel for detecting missing TPs. */
    if (original_dcid != NULL && original_dcid != &tp_cid_ignore)
        original_dcid->len = UINT8_MAX;
    if (initial_scid != NULL && initial_scid != &tp_cid_ignore)
        initial_scid->len = UINT8_MAX;
    if (retry_scid != NULL && retry_scid != &tp_cid_ignore)
        retry_scid->len = UINT8_MAX;

    /* decode the parameters block */
    while (src != end) {
        uint64_t id;
        if ((id = quicly_decodev(&src, end)) == UINT64_MAX) {
            ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
            goto Exit;
        }
        int tp_index = 0;
        ptls_decode_open_block(src, end, -1, {
            DECODE_CID_TP(QUICLY_TRANSPORT_PARAMETER_ID_ORIGINAL_CONNECTION_ID, original_dcid);
            DECODE_CID_TP(QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_SOURCE_CONNECTION_ID, initial_scid);
            DECODE_CID_TP(QUICLY_TRANSPORT_PARAMETER_ID_RETRY_SOURCE_CONNECTION_ID, retry_scid);
            DECODE_TP(QUICLY_TRANSPORT_PARAMETER_ID_MAX_UDP_PAYLOAD_SIZE, {
                uint64_t v;
                if ((v = ptls_decode_quicint(&src, end)) == UINT64_MAX) {
                    ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                    goto Exit;
                }
                if (v < 1200) {
                    ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                    goto Exit;
                }
                if (v > UINT16_MAX)
                    v = UINT16_MAX;
                params->max_udp_payload_size = (uint16_t)v;
            });
            DECODE_TP(QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL, {
                if ((params->max_stream_data.bidi_local = ptls_decode_quicint(&src, end)) == UINT64_MAX) {
                    ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                    goto Exit;
                }
            });
            DECODE_TP(QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE, {
                if ((params->max_stream_data.bidi_remote = ptls_decode_quicint(&src, end)) == UINT64_MAX) {
                    ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                    goto Exit;
                }
            });
            DECODE_TP(QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_MAX_STREAM_DATA_UNI, {
                if ((params->max_stream_data.uni = ptls_decode_quicint(&src, end)) == UINT64_MAX) {
                    ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                    goto Exit;
                }
            });
            DECODE_TP(QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_MAX_DATA, {
                if ((params->max_data = ptls_decode_quicint(&src, end)) == UINT64_MAX) {
                    ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                    goto Exit;
                }
            });
            DECODE_TP(QUICLY_TRANSPORT_PARAMETER_ID_STATELESS_RESET_TOKEN, {
                if (!(stateless_reset_token != NULL && end - src == QUICLY_STATELESS_RESET_TOKEN_LEN)) {
                    ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                    goto Exit;
                }
                memcpy(stateless_reset_token, src, QUICLY_STATELESS_RESET_TOKEN_LEN);
                src = end;
            });
            DECODE_TP(QUICLY_TRANSPORT_PARAMETER_ID_MAX_IDLE_TIMEOUT, {
                if ((params->max_idle_timeout = ptls_decode_quicint(&src, end)) == UINT64_MAX) {
                    ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                    goto Exit;
                }
            });
            DECODE_TP(QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_MAX_STREAMS_BIDI, {
                if ((params->max_streams_bidi = ptls_decode_quicint(&src, end)) == UINT64_MAX) {
                    ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                    goto Exit;
                }
                if (params->max_streams_bidi > (uint64_t)1 << 60) { /* RFC 9000 section 4.6 */
                    ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                    goto Exit;
                }
            });
            DECODE_TP(QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_MAX_STREAMS_UNI, {
                if ((params->max_streams_uni = ptls_decode_quicint(&src, end)) == UINT64_MAX) {
                    ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                    goto Exit;
                }
                if (params->max_streams_uni > (uint64_t)1 << 60) { /* RFC 9000 section 4.6 */
                    ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                    goto Exit;
                }
            });
            DECODE_TP(QUICLY_TRANSPORT_PARAMETER_ID_ACK_DELAY_EXPONENT, {
                uint64_t v;
                if ((v = ptls_decode_quicint(&src, end)) == UINT64_MAX) {
                    ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                    goto Exit;
                }
                if (v > 20) {
                    ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                    goto Exit;
                }
                params->ack_delay_exponent = (uint8_t)v;
            });
            DECODE_TP(QUICLY_TRANSPORT_PARAMETER_ID_MAX_ACK_DELAY, {
                uint64_t v;
                if ((v = ptls_decode_quicint(&src, end)) == UINT64_MAX) {
                    ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                    goto Exit;
                }
                if (v >= 16384) { /* "values of 2^14 or greater are invalid" */
                    ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                    goto Exit;
                }
                params->max_ack_delay = (uint16_t)v;
            });
            DECODE_TP(QUICLY_TRANSPORT_PARAMETER_ID_MIN_ACK_DELAY, {
                if ((params->min_ack_delay_usec = ptls_decode_quicint(&src, end)) == UINT64_MAX) {
                    ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                    goto Exit;
                }
            });
            DECODE_TP(QUICLY_TRANSPORT_PARAMETER_ID_ACTIVE_CONNECTION_ID_LIMIT, {
                uint64_t v;
                if ((v = ptls_decode_quicint(&src, end)) == UINT64_MAX) {
                    ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                    goto Exit;
                }
                if (v < QUICLY_MIN_ACTIVE_CONNECTION_ID_LIMIT) {
                    ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                    goto Exit;
                }
                params->active_connection_id_limit = v;
            });
            DECODE_TP(QUICLY_TRANSPORT_PARAMETER_ID_DISABLE_ACTIVE_MIGRATION, { params->disable_active_migration = 1; });
            DECODE_TP(QUICLY_TRANSPORT_PARAMETER_ID_RESET_STREAM_AT, { params->reset_stream_at = 1; });
            DECODE_TP(QUICLY_TRANSPORT_PARAMETER_ID_MAX_DATAGRAM_FRAME_SIZE, {
                uint64_t v;
                if ((v = ptls_decode_quicint(&src, end)) == UINT64_MAX) {
                    ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                    goto Exit;
                }
                if (v > UINT16_MAX)
                    v = UINT16_MAX;
                params->max_datagram_frame_size = (uint16_t)v;
            });
            DECODE_TP(QUICLY_TRANSPORT_PARAMETER_ID_PREFERRED_ADDRESS, {
                /* server-only; `stateless_reset_token` is NULL when decoding the Transport Parameters of a client */
                if (stateless_reset_token == NULL) {
                    ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                    goto Exit;
                }
                src = end;
            });
            DECODE_TP(QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_MAX_PATH_ID, {
                params->enable_multipath = 1;
                if ((params->initial_max_path_id = ptls_decode_quicint(&src, end)) == UINT64_MAX) {
                    ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                    goto Exit;
                }
                /* must not exceed 2^32 - 1 */
                if (params->initial_max_path_id > UINT32_MAX) {
                    ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                    goto Exit;
                }
            });
            DECODE_TP(QUICLY_TRANSPORT_PARAMETER_ID_MAX_RECEIVE_TIMESTAMPS_PER_ACK, {
                if ((params->max_receive_timestamps_per_ack = ptls_decode_quicint(&src, end)) == UINT64_MAX) {
                    ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                    goto Exit;
                }
            });
            DECODE_TP(QUICLY_TRANSPORT_PARAMETER_ID_RECEIVE_TIMESTAMPS_EXPONENT, {
                if ((raw_receive_timestamps_exponent = ptls_decode_quicint(&src, end)) == UINT64_MAX) {
                    ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                    goto Exit;
                }
            });
            DECODE_TP(QUICLY_TRANSPORT_PARAMETER_ID_GREASE_QUIC_BIT, {
                if (src != end) {
                    ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                    goto Exit;
                }
                params->grease_quic_bit = 1;
            });
            DECODE_TP(QUICLY_TRANSPORT_PARAMETER_ID_VERSION_INFORMATION, {
                if (end - src < 4 || (end - src) % 4 != 0) {
                    ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                    goto Exit;
                }
                params->version_information.chosen_version = quicly_decode32(&src);
                if (params->version_information.chosen_version == 0) {
                    ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                    goto Exit;
                }
                size_t i = 0;
                while (src < end) {
                    uint32_t v = quicly_decode32(&src);
                    if (v == 0) {
                        ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                        goto Exit;
                    }
                    ++params->version_information.num_available_versions;
                    if (quicly_is_supported_version(v)) {
                        size_t j;
                        for (j = 0; j != i; ++j)
                            if (params->version_information.available_versions[j] == v)
                                break;
                        if (j == i) {
                            if (i + 1 >= PTLS_ELEMENTSOF(params->version_information.available_versions)) {
                                ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                                goto Exit;
                            }
                            params->version_information.available_versions[i++] = v;
                        }
                    }
                }
                params->version_information.available_versions[i] = 0;
            });
#if QUICLY_HAVE_FLEXICAST
            DECODE_TP(QUICLY_TRANSPORT_PARAMETER_ID_FLEXICAST_SUPPORT, {
                /* parameter order is arbitrary; validate after finding multipath support */
                flexicast_support = ptls_iovec_init(src, end - src);
                src = end;
            });
#endif
            /* skip unknown extension */
            if (tp_index >= 0)
                src = end;
        });
    }

    /* check consistency between the transport parameters */
    if (params->min_ack_delay_usec != UINT64_MAX) {
        if (params->min_ack_delay_usec > params->max_ack_delay * 1000) {
            ret = QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
            goto Exit;
        }
    }
    if (params->max_receive_timestamps_per_ack != 0) {
        if (raw_receive_timestamps_exponent > QUICLY_MAX_RECEIVE_TIMESTAMPS_EXPONENT) {
            ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
            goto Exit;
        }
        params->receive_timestamps_exponent = (uint8_t)raw_receive_timestamps_exponent;
    }
#if QUICLY_HAVE_FLEXICAST
    if (flexicast_support.base != NULL && params->enable_multipath) {
        if (flexicast_support.len != 2 || flexicast_support.base[0] > 1 || flexicast_support.base[1] > 1) {
            ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
            goto Exit;
        }
        params->flexicast_support.ipv4 = flexicast_support.base[0];
        params->flexicast_support.ipv6 = flexicast_support.base[1];
        if (!params->flexicast_support.ipv4 && !params->flexicast_support.ipv6) {
            ret = QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
            goto Exit;
        }
    }
#endif

    /* check the absence of CIDs */
    if ((original_dcid != NULL && original_dcid->len == UINT8_MAX) || (initial_scid != NULL && initial_scid->len == UINT8_MAX) ||
        (retry_scid != NULL && retry_scid->len == UINT8_MAX)) {
        ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
        goto Exit;
    }

    ret = 0;
Exit:
    if (ret == PTLS_ALERT_DECODE_ERROR)
        ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
    return ret;

#undef DECODE_TP
#undef DECODE_CID_TP
}

static int version_is_draft(uint32_t quic_version)
{
    return quic_version == QUICLY_PROTOCOL_VERSION_DRAFT27 || quic_version == QUICLY_PROTOCOL_VERSION_DRAFT29;
}

static uint16_t get_transport_parameters_extension_id(uint32_t quic_version)
{
    return version_is_draft(quic_version) ? QUICLY_TLS_EXTENSION_TYPE_TRANSPORT_PARAMETERS_DRAFT
                                          : QUICLY_TLS_EXTENSION_TYPE_TRANSPORT_PARAMETERS_FINAL;
}

static int collect_transport_parameters(ptls_t *tls, struct st_ptls_handshake_properties_t *properties, uint16_t type)
{
    quicly_conn_t *conn = (void *)((char *)properties - offsetof(quicly_conn_t, crypto.handshake_properties));
    return type == get_transport_parameters_extension_id(conn->super.version);
}

static quicly_error_t validate_local_multipath_config(const quicly_context_t *ctx)
{
    if (ctx->transport_params.initial_max_path_id > QUICLY_MAX_PATH_SPACES - 1 ||
        (local_multipath_enabled(&ctx->transport_params) && ctx->cid_encryptor == NULL))
        return PTLS_ERROR_LIBRARY;
    return 0;
}

static quicly_error_t create_connection(quicly_conn_t **result, quicly_context_t *ctx, uint32_t protocol_version,
                                        const char *server_name, struct sockaddr *remote_addr, struct sockaddr *local_addr,
                                        ptls_iovec_t *remote_cid, const quicly_cid_plaintext_t *local_cid,
                                        ptls_handshake_properties_t *handshake_properties, void *appdata)
{
    ptls_log_conn_state_t log_state_override;
    ptls_t *tls;
    quicly_conn_t *conn = NULL;
    quicly_error_t ret = PTLS_ERROR_NO_MEMORY;

    /* consistency checks */
    assert(remote_addr != NULL && remote_addr->sa_family != AF_UNSPEC);
    if (ctx->transport_params.max_datagram_frame_size != 0)
        assert(ctx->receive_datagram_frame != NULL);

    /* build log state and override, unless already set by the caller */
    if (ptls_log_conn_state_override == NULL) {
        ptls_log_init_conn_state(&log_state_override, ctx->tls->random_bytes, 0, remote_addr);
        ptls_log_conn_state_override = &log_state_override;
    }

    /* create TLS context */
    tls = ptls_new(ctx->tls, server_name == NULL);

    /* clear the override if we had set our own */
    if (ptls_log_conn_state_override == &log_state_override)
        ptls_log_conn_state_override = NULL;

    if (tls == NULL)
        return PTLS_ERROR_NO_MEMORY;
    if (server_name != NULL && ptls_set_server_name(tls, server_name, strlen(server_name)) != 0)
        goto Fail;

    /* allocate memory and start creating QUIC context */
    if ((conn = malloc(sizeof(*conn))) == NULL)
        goto Fail;
    memset(conn, 0, sizeof(*conn));
    quicly_ranges_init(&conn->abandoned_paths);
    conn->super.ctx = ctx;
    conn->super.data = appdata;
    conn->egress.alt_ctx = select_with_ratio255(ctx->alt_egress_ratio, QUICLY_NUM_ALT_EGRESS, ctx->tls->random_bytes);
    set_address(&conn->peer_handshake_address, remote_addr);
    set_address(&conn->local_handshake_address, local_addr);
    lock_now(conn, 0);
    conn->created_at = conn->stash.now;
    conn->super.stats.handshake_confirmed_msec = UINT64_MAX;
    conn->super.stats.num_alt_egress = conn->egress.alt_ctx != 0;
    conn->crypto.tls = tls;
    conn->super.remote.transport_params = default_transport_params;
    if ((ret = new_path(conn, 0, 0, remote_addr, local_addr)) != 0)
        goto Fail;
    quicly_path_space_t *ps = conn->path_spaces[0];
    quicly_cid_plaintext_t initial_cid;
    if (local_cid != NULL) {
        initial_cid = *local_cid;
        initial_cid.path_id = 0;
        local_cid = &initial_cid;
    }
    quicly_local_cid_init_set_shared(&ps->local_cid_set, ctx->cid_encryptor, local_cid, &conn->cid_tag_alloc, 0);
    conn->super.local.cid_set.plaintext = ps->local_cid_set.plaintext;
    conn->super.local.long_header_src_cid = ps->local_cid_set.cids[0].cid;
    {
        ptls_iovec_t remote_cid_val;
        uint8_t remote_cid_buf[QUICLY_MIN_INITIAL_DCID_LEN];
        if (remote_cid == NULL) {
            ctx->tls->random_bytes(remote_cid_buf, sizeof(remote_cid_buf));
            remote_cid_val = ptls_iovec_init(remote_cid_buf, sizeof(remote_cid_buf));
            remote_cid = &remote_cid_val;
        }
        size_t cid_limit = local_active_cid_limit(ctx);
        conn->local_cid_limit = (uint8_t)cid_limit;
        quicly_remote_cid_init_set(&ps->remote_cid_set, remote_cid, ctx->tls->random_bytes);
        ps->remote_cid_set._largest_sequence_expected = cid_limit - 1;
        ps->next_expected_cid_seq = ps->remote_cid_set.cids[0].cid.len != 0 ? 1 : 0;
        for (size_t i = cid_limit; i < PTLS_ELEMENTSOF(ps->remote_cid_set.cids); ++i)
            ps->remote_cid_set.cids[i].sequence = UINT64_MAX;
    }
    assert(get_path(conn, 0)->dcid == 0 && ps->remote_cid_set.cids[0].sequence == 0 &&
           ps->remote_cid_set.cids[0].state == QUICLY_REMOTE_CID_IN_USE && "paths[0].dcid uses cids[0]");
    conn->super.state = QUICLY_STATE_FIRSTFLIGHT;
    if (server_name != NULL) {
        conn->super.local.bidi.next_stream_id = 0;
        conn->super.local.uni.next_stream_id = 2;
        conn->super.remote.bidi.next_stream_id = 1;
        conn->super.remote.uni.next_stream_id = 3;
    } else {
        conn->super.local.bidi.next_stream_id = 1;
        conn->super.local.uni.next_stream_id = 3;
        conn->super.remote.bidi.next_stream_id = 0;
        conn->super.remote.uni.next_stream_id = 2;
    }
    conn->local_multipath_enabled = local_multipath_enabled(&ctx->transport_params) && !version_is_draft(protocol_version) &&
                                    conn->super.local.long_header_src_cid.len != 0;
#if QUICLY_HAVE_FLEXICAST
    conn->local_flexicast_ipv4 = conn->local_multipath_enabled ? (ctx->transport_params.flexicast_support.ipv4 != 0) : 0;
    conn->local_flexicast_ipv6 = conn->local_multipath_enabled ? (ctx->transport_params.flexicast_support.ipv6 != 0) : 0;
#endif
    conn->super.local.max_path_id = conn->local_multipath_enabled ? ctx->transport_params.initial_max_path_id : 0;
    conn->super.remote.max_path_id = default_transport_params.initial_max_path_id;
    conn->super.version = protocol_version;
    conn->version_negotiation.original = protocol_version;
    quicly_linklist_init(&conn->super._default_scheduler.active);
    quicly_linklist_init(&conn->super._default_scheduler.blocked);
    if ((conn->streams = kh_init(quicly_stream_t)) == NULL) {
        ret = PTLS_ERROR_NO_MEMORY;
        goto Fail;
    }
    quicly_maxsender_init(&conn->ingress.max_data.sender, conn->super.ctx->transport_params.max_data);
    quicly_maxsender_init(&conn->ingress.max_streams.uni, conn->super.ctx->transport_params.max_streams_uni);
    quicly_maxsender_init(&conn->ingress.max_streams.bidi, conn->super.ctx->transport_params.max_streams_bidi);
    init_max_streams(&conn->egress.max_streams.uni);
    init_max_streams(&conn->egress.max_streams.bidi);
    conn->egress.ack_frequency.update_at = INT64_MAX;
    conn->egress.send_probe_at = INT64_MAX;
    conn->egress.ecn.state = conn->path_spaces[0]->recovery->ecn.state;
    conn->egress.ecn.last_ps = conn->path_spaces[0];
    conn->connection_close.send_close_at = INT64_MAX;
    conn->connection_close.close_end_at = INT64_MAX;
    quicly_linklist_init(&conn->egress.pending_streams.blocked.uni);
    quicly_linklist_init(&conn->egress.pending_streams.blocked.bidi);
    quicly_linklist_init(&conn->egress.pending_streams.control);
    if (handshake_properties != NULL) {
        assert(handshake_properties->additional_extensions == NULL);
        assert(handshake_properties->collect_extension == NULL);
        assert(handshake_properties->collected_extensions == NULL);
        conn->crypto.handshake_properties = *handshake_properties;
    } else {
        conn->crypto.handshake_properties = (ptls_handshake_properties_t){{{{NULL}}}};
    }
    conn->crypto.initial_handshake_properties = conn->crypto.handshake_properties;
    conn->crypto.handshake_properties.collect_extension = collect_transport_parameters;
    conn->retry_scid.len = UINT8_MAX;
    conn->idle_timeout.at = INT64_MAX;
    conn->idle_timeout.should_rearm_on_send = 1;
    for (size_t i = 0; i != PTLS_ELEMENTSOF(conn->delayed_packets.as_array); ++i)
        conn->delayed_packets.as_array[i].tail = &conn->delayed_packets.as_array[i].head;
    conn->stash.on_ack_stream.active_acked_cache.stream_id = INT64_MIN;

    *ptls_get_data_ptr(tls) = conn;

    update_open_count(conn->super.ctx, 1);

    *result = conn;
    return 0;

Fail:
    if (conn != NULL) {
        unlock_now(conn);
        if (conn->streams != NULL)
            kh_destroy(quicly_stream_t, conn->streams);
        if (conn->path_spaces[0] != NULL)
            free_path_space(conn->path_spaces[0]);
        quicly_ranges_clear(&conn->abandoned_paths);
        quicly_local_cid_alloc_dispose(&conn->cid_tag_alloc);
        free(conn);
    }
    ptls_free(tls);
    return ret;
}

static void clamp_path_max_udp_payload_sizes(quicly_conn_t *conn, int reset_pmtud_search)
{
    int enable_pmtud = get_egress_context(conn)->enable_pmtud;
    uint16_t max_allowed = enable_pmtud ? pmtud_max_allowed(conn) : max_udp_payload_size_allowed_by_peer(conn);

    for (size_t i = 0; i < PTLS_ELEMENTSOF(conn->path_spaces); ++i) {
        quicly_path_space_t *ps = conn->path_spaces[i];
        if (ps == NULL || ps->recovery == NULL)
            continue;
        if (ps->recovery->max_udp_payload_size > max_allowed)
            ps->recovery->max_udp_payload_size = max_allowed;
        if (!enable_pmtud && !reset_pmtud_search)
            continue;
        if (ps->recovery->pmtud.current_mtu > max_allowed) {
            ps->recovery->pmtud.current_mtu = max_allowed;
            reset_pmtud_blackhole_state(&ps->recovery->pmtud, ps->recovery->packet_number);
        }
        if (ps->recovery->pmtud.lower_bound > max_allowed)
            ps->recovery->pmtud.lower_bound = max_allowed;
        if (reset_pmtud_search) {
            if (ps->recovery->pmtud.upper_bound != max_allowed) {
                ps->recovery->pmtud.upper_bound = max_allowed;
                ps->recovery->pmtud.state = ps->recovery->pmtud.upper_bound - ps->recovery->pmtud.lower_bound < 10
                                                ? QUICLY_PMTUD_STATE_SEARCH_COMPLETE
                                                : QUICLY_PMTUD_STATE_SEARCHING;
                ps->recovery->pmtud.lost_probes = 0;
                ps->recovery->pmtud.next_search_at = 0;
            }
        } else {
            ps->recovery->pmtud.upper_bound = max_allowed;
        }
        /* a late ACK of a previous larger probe must not raise the ceiling */
        if (ps->recovery->pmtud.probe_size > max_allowed) {
            ps->recovery->pmtud.probe_pn = UINT64_MAX;
            ps->recovery->pmtud.probe_size = 0;
            ps->recovery->pmtud.lost_probes = 0;
        }
    }
}

static void quicly_pmtud_on_remote_transport_params(quicly_conn_t *conn)
{
    clamp_path_max_udp_payload_sizes(conn, 0);
}

static void pmtud_raise_base_to_current_max(quicly_path_space_t *ps)
{
    if (ps->recovery->max_udp_payload_size > ps->recovery->pmtud.upper_bound)
        ps->recovery->max_udp_payload_size = ps->recovery->pmtud.upper_bound;
    if (ps->recovery->pmtud.current_mtu < ps->recovery->max_udp_payload_size) {
        ps->recovery->pmtud.current_mtu = ps->recovery->max_udp_payload_size;
        reset_pmtud_blackhole_state(&ps->recovery->pmtud, ps->recovery->packet_number);
    }
    if (ps->recovery->pmtud.lower_bound < ps->recovery->max_udp_payload_size)
        ps->recovery->pmtud.lower_bound = ps->recovery->max_udp_payload_size;
}

static int client_collected_extensions(ptls_t *tls, ptls_handshake_properties_t *properties, ptls_raw_extension_t *slots)
{
    quicly_conn_t *conn = (void *)((char *)properties - offsetof(quicly_conn_t, crypto.handshake_properties));
    quicly_error_t ret;

    assert(properties->client.early_data_acceptance != PTLS_EARLY_DATA_ACCEPTANCE_UNKNOWN);

    if (slots[0].type == UINT16_MAX) {
        ret = PTLS_ALERT_MISSING_EXTENSION;
        goto Exit;
    }
    assert(slots[0].type == get_transport_parameters_extension_id(conn->super.version));
    assert(slots[1].type == UINT16_MAX);

    const uint8_t *src = slots[0].data.base, *end = src + slots[0].data.len;
    quicly_transport_parameters_t params;
    quicly_cid_t original_dcid, initial_scid, retry_scid = {};

    /* obtain pointer to initial CID of the peer. It is guaranteed to exist in the first slot, as TP is received before any frame
     * that updates the CID set. */
    quicly_path_space_t *ps = conn->path_spaces[0];
    quicly_remote_cid_t *remote_cid = &ps->remote_cid_set.cids[0];
    assert(remote_cid->sequence == 0);

    /* decode */
    if ((ret = quicly_decode_transport_parameter_list(&params, needs_cid_auth(conn) || is_retry(conn) ? &original_dcid : NULL,
                                                      needs_cid_auth(conn) ? &initial_scid : &tp_cid_ignore,
                                                      needs_cid_auth(conn) ? is_retry(conn) ? &retry_scid : NULL : &tp_cid_ignore,
                                                      remote_cid->stateless_reset_token, src, end)) != 0)
        goto Exit;

    /* validate CIDs */
    if (needs_cid_auth(conn) || is_retry(conn)) {
        if (!quicly_cid_is_equal(&conn->super.original_dcid, ptls_iovec_init(original_dcid.cid, original_dcid.len))) {
            ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
            goto Exit;
        }
    }
    if (needs_cid_auth(conn)) {
        if (!quicly_cid_is_equal(&remote_cid->cid, ptls_iovec_init(initial_scid.cid, initial_scid.len))) {
            ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
            goto Exit;
        }
        if (is_retry(conn)) {
            if (!quicly_cid_is_equal(&conn->retry_scid, ptls_iovec_init(retry_scid.cid, retry_scid.len))) {
                ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;
                goto Exit;
            }
        }
    }

    if (properties->client.early_data_acceptance == PTLS_EARLY_DATA_ACCEPTED) {
#define ZERORTT_VALIDATE(x)                                                                                                        \
    if (params.x < conn->super.remote.transport_params.x) {                                                                        \
        ret = QUICLY_TRANSPORT_ERROR_TRANSPORT_PARAMETER;                                                                          \
        goto Exit;                                                                                                                 \
    }
        ZERORTT_VALIDATE(max_data);
        ZERORTT_VALIDATE(max_stream_data.bidi_local);
        ZERORTT_VALIDATE(max_stream_data.bidi_remote);
        ZERORTT_VALIDATE(max_stream_data.uni);
        ZERORTT_VALIDATE(max_streams_bidi);
        ZERORTT_VALIDATE(max_streams_uni);
        ZERORTT_VALIDATE(active_connection_id_limit);
        ZERORTT_VALIDATE(reset_stream_at);
#undef ZERORTT_VALIDATE
        if (params.max_datagram_frame_size < conn->super.remote.transport_params.max_datagram_frame_size) {
            ret = QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
            goto Exit;
        }
    }

    if (conn->super.version != QUICLY_PROTOCOL_VERSION_1) {
        params.enable_multipath = 0;
        params.initial_max_path_id = 0;
    }

    /* store the results */
    conn->super.remote.transport_params = params;
    conn->super.remote.max_path_id = params.initial_max_path_id;
    quicly_pmtud_on_remote_transport_params(conn);
    ack_frequency_set_next_update_at(conn);

Exit:
    return compress_handshake_result(ret);
}

static void prepare_local_transport_params(quicly_conn_t *conn, uint32_t version, quicly_transport_parameters_t *local_params)
{
    quicly_path_space_t *ps = conn->path_spaces[0];

    *local_params = conn->super.ctx->transport_params;
    local_params->active_connection_id_limit = conn_local_active_cid_limit(conn);
    /* RFC 10069 section 2.1 forbids advertising initial_max_path_id when either endpoint uses zero-length CIDs */
    if (version_is_draft(version) || ps->local_cid_set.cids[0].cid.len == 0 || ps->remote_cid_set.cids[0].cid.len == 0) {
        local_params->enable_multipath = 0;
        local_params->initial_max_path_id = 0;
#if QUICLY_HAVE_FLEXICAST
        local_params->flexicast_support.ipv4 = 0;
        local_params->flexicast_support.ipv6 = 0;
#endif
    }
}

static void apply_local_multipath_params(quicly_conn_t *conn, const quicly_transport_parameters_t *local_params)
{
    conn->local_multipath_enabled = local_multipath_enabled(local_params);
#if QUICLY_HAVE_FLEXICAST
    conn->local_flexicast_ipv4 = conn->local_multipath_enabled ? (local_params->flexicast_support.ipv4 != 0) : 0;
    conn->local_flexicast_ipv6 = conn->local_multipath_enabled ? (local_params->flexicast_support.ipv6 != 0) : 0;
#endif
    conn->super.local.max_path_id = conn->local_multipath_enabled ? local_params->initial_max_path_id : 0;
}

static quicly_error_t encode_client_transport_params(quicly_conn_t *conn, uint32_t version, ptls_buffer_t *tp_buf,
                                                     ptls_raw_extension_t ext[2], quicly_transport_parameters_t *local_params,
                                                     uint64_t *advertised_max_receive_timestamps_per_ack,
                                                     uint8_t *advertised_receive_timestamps_exponent,
                                                     uint64_t *advertised_min_ack_delay_usec)
{
    quicly_error_t ret;

    prepare_local_transport_params(conn, version, local_params);
    if ((ret = set_version_information(local_params, version, 0, NULL)) != 0)
        return ret;
    if ((ret = encode_transport_parameter_list(
             tp_buf, local_params, NULL, &conn->path_spaces[0]->local_cid_set.cids[0].cid, NULL, NULL,
             conn->super.ctx->expand_client_hello ? conn->super.ctx->initial_egress_max_udp_payload_size : 0,
             advertised_min_ack_delay_usec, advertised_max_receive_timestamps_per_ack, advertised_receive_timestamps_exponent)) !=
        0)
        return ret;
    ext[0] = (ptls_raw_extension_t){get_transport_parameters_extension_id(version), {tp_buf->base, tp_buf->off}};
    ext[1] = (ptls_raw_extension_t){UINT16_MAX};
    return 0;
}

quicly_error_t quicly_connect(quicly_conn_t **_conn, quicly_context_t *ctx, const char *server_name, struct sockaddr *dest_addr,
                              struct sockaddr *src_addr, const quicly_cid_plaintext_t *new_cid, ptls_iovec_t address_token,
                              ptls_handshake_properties_t *handshake_properties,
                              const quicly_transport_parameters_t *resumed_transport_params, void *appdata)
{
    const quicly_salt_t *salt;
    quicly_conn_t *conn = NULL;
    const quicly_cid_t *server_cid;
    ptls_buffer_t buf;
    size_t epoch_offsets[5] = {0};
    size_t max_early_data_size = 0;
    quicly_error_t ret;

    if ((salt = quicly_get_salt(ctx->initial_version)) == NULL) {
        if ((ctx->initial_version & 0x0f0f0f0f) == 0x0a0a0a0a) {
            /* greasing version, use our own greasing salt */
            static const quicly_salt_t grease_salt = {.initial = {0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef, 0xde, 0xad,
                                                                  0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef}};
            salt = &grease_salt;
        } else {
            ret = QUICLY_ERROR_INVALID_INITIAL_VERSION;
            goto Exit;
        }
    }

    if ((ret = validate_local_multipath_config(ctx)) != 0)
        goto Exit;
    if ((ret = create_connection(&conn, ctx, ctx->initial_version, server_name, dest_addr, src_addr, NULL, new_cid,
                                 handshake_properties, appdata)) != 0)
        goto Exit;
    conn->super.remote.address_validation.validated = 1;
    conn->super.remote.address_validation.send_probe = 1;
    if (address_token.len != 0) {
        if ((conn->token.base = malloc(address_token.len)) == NULL) {
            ret = PTLS_ERROR_NO_MEMORY;
            goto Exit;
        }
        memcpy(conn->token.base, address_token.base, address_token.len);
        conn->token.len = address_token.len;
    }
    server_cid = quicly_get_remote_cid(conn);
    conn->super.original_dcid = *server_cid;

    QUICLY_PROBE(CONNECT, conn, conn->stash.now, conn->super.version, conn->egress.alt_ctx);
    QUICLY_LOG_CONN(connect, conn, {
        PTLS_LOG_ELEMENT_NUMBER(version, conn->super.version);
        PTLS_LOG_ELEMENT_NUMBER(alt_egress, conn->egress.alt_ctx);
    });

    if ((ret = setup_handshake_space_and_flow(conn, QUICLY_EPOCH_INITIAL)) != 0)
        goto Exit;
    if ((ret = setup_initial_encryption(get_aes128gcmsha256(ctx), &conn->initial->cipher.ingress, &conn->initial->cipher.egress,
                                        ptls_iovec_init(server_cid->cid, server_cid->len), 1,
                                        ptls_iovec_init(salt->initial, sizeof(salt->initial)), conn)) != 0)
        goto Exit;

    /* handshake (we always encode authentication CIDs, as we do not (yet) regenerate ClientHello when receiving Retry) */
    ptls_buffer_init(&conn->crypto.transport_params.buf, "", 0);
    {
        quicly_transport_parameters_t local_params;
        if ((ret = encode_client_transport_params(
                 conn, conn->super.version, &conn->crypto.transport_params.buf, conn->crypto.transport_params.ext, &local_params,
                 &conn->ingress.receive_timestamps.max_per_ack, &conn->ingress.receive_timestamps.exponent,
                 &conn->ingress.ack_frequency.min_delay_usec)) != 0)
            goto Exit;
        apply_local_multipath_params(conn, &local_params);
    }
    conn->crypto.handshake_properties.additional_extensions = conn->crypto.transport_params.ext;
    conn->crypto.handshake_properties.collected_extensions = client_collected_extensions;

    ptls_buffer_init(&buf, "", 0);
    if (resumed_transport_params != NULL)
        conn->crypto.handshake_properties.client.max_early_data_size = &max_early_data_size;
    ret = expand_handshake_result(
        ptls_handle_message(conn->crypto.tls, &buf, epoch_offsets, 0, NULL, 0, &conn->crypto.handshake_properties));
    conn->crypto.handshake_properties.client.max_early_data_size = NULL;
    if (ret != PTLS_ERROR_IN_PROGRESS) {
        assert(ret > 0); /* no QUIC errors */
        ptls_buffer_dispose(&buf);
        goto Exit;
    }
    write_crypto_data(conn, &buf, epoch_offsets);
    ptls_buffer_dispose(&buf);

    if (max_early_data_size != 0) {
        /* when attempting 0-RTT, apply the remembered transport parameters */
#define APPLY(n) conn->super.remote.transport_params.n = resumed_transport_params->n
        APPLY(active_connection_id_limit);
        APPLY(max_data);
        APPLY(max_stream_data.bidi_local);
        APPLY(max_stream_data.bidi_remote);
        APPLY(max_stream_data.uni);
        APPLY(max_streams_bidi);
        APPLY(max_streams_uni);
        APPLY(reset_stream_at);
        APPLY(max_datagram_frame_size);
        if (resumed_transport_params->max_udp_payload_size >= QUICLY_MIN_CLIENT_INITIAL_SIZE) {
            APPLY(max_udp_payload_size);
            quicly_pmtud_on_remote_transport_params(conn);
        }
#undef APPLY
        if ((ret = apply_remote_transport_params(conn)) != 0)
            goto Exit;
    }

    *_conn = conn;
    ret = 0;

Exit:
    if (conn != NULL)
        unlock_now(conn);
    if (ret != 0) {
        if (conn != NULL)
            quicly_free(conn);
    }
    return ret;
}

static int server_collected_extensions(ptls_t *tls, ptls_handshake_properties_t *properties, ptls_raw_extension_t *slots)
{
    quicly_conn_t *conn = (void *)((char *)properties - offsetof(quicly_conn_t, crypto.handshake_properties));
    quicly_cid_t initial_scid;
    quicly_error_t ret;

    if (slots[0].type == UINT16_MAX) {
        ret = PTLS_ALERT_MISSING_EXTENSION;
        goto Exit;
    }
    assert(slots[0].type == get_transport_parameters_extension_id(conn->super.version));
    assert(slots[1].type == UINT16_MAX);

    { /* decode transport_parameters extension */
        const uint8_t *src = slots[0].data.base, *end = src + slots[0].data.len;
        if ((ret = quicly_decode_transport_parameter_list(&conn->super.remote.transport_params,
                                                          needs_cid_auth(conn) ? NULL : &tp_cid_ignore,
                                                          needs_cid_auth(conn) ? &initial_scid : &tp_cid_ignore,
                                                          needs_cid_auth(conn) ? NULL : &tp_cid_ignore, NULL, src, end)) != 0)
            goto Exit;
        quicly_path_space_t *ps = conn->path_spaces[0];
        if (needs_cid_auth(conn) &&
            !quicly_cid_is_equal(&ps->remote_cid_set.cids[0].cid, ptls_iovec_init(initial_scid.cid, initial_scid.len))) {
            ret = QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
            goto Exit;
        }
        if (conn->super.version != QUICLY_PROTOCOL_VERSION_1) {
            conn->super.remote.transport_params.enable_multipath = 0;
            conn->super.remote.transport_params.initial_max_path_id = 0;
        }
        if (conn->super.remote.transport_params.enable_multipath &&
            (conn->super.original_dcid.len == 0 || ps->remote_cid_set.cids[0].cid.len == 0)) {
            ret = QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
            goto Exit;
        }
        conn->super.remote.max_path_id = conn->super.remote.transport_params.initial_max_path_id;
        quicly_pmtud_on_remote_transport_params(conn);
    }

    /* setup ack frequency */
    ack_frequency_set_next_update_at(conn);

    quicly_path_space_t *ps = conn->path_spaces[0];

    /* update UDP max payload size, as described in the doc-comment of
    `quicly_context_t::initial_egress_max_udp_payload_size` */
    assert(conn->initial != NULL);
    if (ps->recovery->max_udp_payload_size < conn->initial->largest_ingress_udp_payload_size) {
        uint16_t size = conn->initial->largest_ingress_udp_payload_size;
        if (size > conn->super.ctx->transport_params.max_udp_payload_size)
            size = conn->super.ctx->transport_params.max_udp_payload_size;
        ps->recovery->max_udp_payload_size = size;
    }
    uint16_t max_allowed = max_udp_payload_size_allowed_by_peer(conn);
    if (ps->recovery->max_udp_payload_size > max_allowed)
        ps->recovery->max_udp_payload_size = max_allowed;
    if (get_egress_context(conn)->enable_pmtud)
        pmtud_raise_base_to_current_max(ps);

    if (ps->recovery->cc.type == &quicly_cc_type_bbr)
        quicly_bbr_sync_mtu(&ps->recovery->cc, ps->recovery->max_udp_payload_size);

    /* set transport_parameters extension to be sent in EE */
    assert(properties->additional_extensions == NULL);
    ptls_buffer_init(&conn->crypto.transport_params.buf, "", 0);
    assert(ps->local_cid_set.cids[0].sequence == 0 && "make sure that local_cid is in expected state before sending SRT");
    {
        quicly_transport_parameters_t local_params;
        prepare_local_transport_params(conn, conn->super.version, &local_params);
        apply_local_multipath_params(conn, &local_params);
        if ((ret = set_version_information(&local_params, conn->super.version, 1,
                                           conn->super.ctx->server_fully_deployed_versions)) != 0)
            goto Exit;
        if ((ret = encode_transport_parameter_list(&conn->crypto.transport_params.buf, &local_params,
                                                   needs_cid_auth(conn) || is_retry(conn) ? &conn->super.original_dcid : NULL,
                                                   needs_cid_auth(conn) ? &ps->local_cid_set.cids[0].cid : NULL,
                                                   needs_cid_auth(conn) && is_retry(conn) ? &conn->retry_scid : NULL,
                                                   conn->super.ctx->cid_encryptor != NULL && ps->local_cid_set.cids[0].cid.len != 0
                                                       ? ps->local_cid_set.cids[0].stateless_reset_token
                                                       : NULL,
                                                   0, &conn->ingress.ack_frequency.min_delay_usec,
                                                   &conn->ingress.receive_timestamps.max_per_ack,
                                                   &conn->ingress.receive_timestamps.exponent)) != 0)
            goto Exit;
    }
    properties->additional_extensions = conn->crypto.transport_params.ext;
    conn->crypto.transport_params.ext[0] =
        (ptls_raw_extension_t){get_transport_parameters_extension_id(conn->super.version),
                               {conn->crypto.transport_params.buf.base, conn->crypto.transport_params.buf.off}};
    conn->crypto.transport_params.ext[1] = (ptls_raw_extension_t){UINT16_MAX};
    conn->crypto.handshake_properties.additional_extensions = conn->crypto.transport_params.ext;

    ret = 0;

Exit:
    return compress_handshake_result(ret);
}

/* permutes the aead iv with the path id as specified by the multipath quic extension.
 * the path id is xored dynamically during encryption and decryption to avoid maintaining
 * duplicate cipher contexts per path. */
static void xor_path_id_iv(ptls_aead_context_t *aead, uint32_t path_id)
{
    uint8_t path_id_bytes[PTLS_MAX_IV_SIZE] = {0};
    assert(12 <= aead->algo->iv_size && aead->algo->iv_size <= sizeof(path_id_bytes));
    quicly_encode32(path_id_bytes + aead->algo->iv_size - 12, path_id);
    ptls_aead_xor_iv(aead, path_id_bytes, aead->algo->iv_size);
}

static size_t aead_decrypt_core(ptls_aead_context_t *aead, uint64_t pn, quicly_decoded_packet_t *packet, size_t aead_off)
{
    uint32_t path_id = packet->path_id;

    /* temporarily permute the iv for this specific path before decryption */
    if (path_id != 0)
        xor_path_id_iv(aead, path_id);

    size_t ret = ptls_aead_decrypt(aead, packet->octets.base + aead_off, packet->octets.base + aead_off,
                                   packet->octets.len - aead_off, pn, packet->octets.base, aead_off);

    /* restore the original iv */
    if (path_id != 0)
        xor_path_id_iv(aead, path_id);

    return ret;
}

static int aead_decrypt_fixed_key(void *ctx, uint64_t pn, quicly_decoded_packet_t *packet, size_t aead_off, size_t *ptlen)
{
    ptls_aead_context_t *aead = ctx;

    if ((*ptlen = aead_decrypt_core(aead, pn, packet, aead_off)) == SIZE_MAX)
        return QUICLY_ERROR_PACKET_IGNORED;
    return 0;
}

static int aead_decrypt_1rtt(void *ctx, uint64_t pn, quicly_decoded_packet_t *packet, size_t aead_off, size_t *ptlen)
{
    quicly_conn_t *conn = ctx;
    struct st_quicly_application_space_t *space = conn->application;
    size_t aead_index = (packet->octets.base[0] & QUICLY_KEY_PHASE_BIT) != 0;
    int ret;

    /* try existing 1-RTT key when available (slot 1 may still hold the 0-RTT key) */
    if (space->cipher.ingress.aead[aead_index] != NULL &&
        !(aead_index == 1 && space->cipher.ingress.header_protection.zero_rtt != NULL)) {
        ptls_aead_context_t *aead = space->cipher.ingress.aead[aead_index];
        if ((*ptlen = aead_decrypt_core(aead, pn, packet, aead_off)) == SIZE_MAX) {
            if (!(space->cipher.ingress.key_phase.decrypted == space->cipher.ingress.key_phase.prepared &&
                  space->cipher.ingress.key_phase.decrypted % 2 != aead_index))
                return QUICLY_ERROR_PACKET_IGNORED;
            /* revert CTR payload in-place before testing next key phase */
            aead_decrypt_core(aead, pn, packet, aead_off);
        }
    } else {
        *ptlen = SIZE_MAX;
    }

    /* stage and cache candidate key update without mutating retained keys until authentication succeeds */
    if (*ptlen == SIZE_MAX) {
        ptls_cipher_suite_t *cipher = ptls_get_cipher(conn->crypto.tls);

        if (space->cipher.ingress.next_aead == NULL) {
            if ((ret = ptls_hkdf_expand_label(cipher->hash, space->cipher.ingress.next_secret, cipher->hash->digest_size,
                                              ptls_iovec_init(space->cipher.ingress.secret, cipher->hash->digest_size), "quic ku",
                                              ptls_iovec_init(NULL, 0), NULL)) != 0)
                return ret;
            if ((ret = setup_cipher(conn, QUICLY_EPOCH_1RTT, 0, NULL, &space->cipher.ingress.next_aead, cipher->aead, cipher->hash,
                                    space->cipher.ingress.next_secret)) != 0) {
                ptls_clear_memory(space->cipher.ingress.next_secret, sizeof(space->cipher.ingress.next_secret));
                return ret;
            }
        }
        if ((*ptlen = aead_decrypt_core(space->cipher.ingress.next_aead, pn, packet, aead_off)) == SIZE_MAX)
            return QUICLY_ERROR_PACKET_IGNORED;
        if (space->cipher.ingress.header_protection.zero_rtt != NULL) {
            ptls_cipher_free(space->cipher.ingress.header_protection.zero_rtt);
            space->cipher.ingress.header_protection.zero_rtt = NULL;
        }
        if (space->cipher.ingress.aead[aead_index] != NULL)
            ptls_aead_free(space->cipher.ingress.aead[aead_index]);
        space->cipher.ingress.aead[aead_index] = space->cipher.ingress.next_aead;
        space->cipher.ingress.next_aead = NULL;
        memcpy(space->cipher.ingress.secret, space->cipher.ingress.next_secret, cipher->hash->digest_size);
        ptls_clear_memory(space->cipher.ingress.next_secret, sizeof(space->cipher.ingress.next_secret));
        ++space->cipher.ingress.key_phase.prepared;
        QUICLY_PROBE(CRYPTO_RECEIVE_KEY_UPDATE_PREPARE, conn, conn->stash.now, space->cipher.ingress.key_phase.prepared,
                     QUICLY_PROBE_HEXDUMP(space->cipher.ingress.secret, cipher->hash->digest_size));
        QUICLY_LOG_CONN(crypto_receive_key_update_prepare, conn, {
            PTLS_LOG_ELEMENT_NUMBER(phase, space->cipher.ingress.key_phase.prepared);
            PTLS_LOG_APPDATA_ELEMENT_HEXDUMP(secret, space->cipher.ingress.secret, cipher->hash->digest_size);
        });
    }

    /* update the confirmed key phase and also the egress key phase, if necessary */
    if (space->cipher.ingress.key_phase.prepared != space->cipher.ingress.key_phase.decrypted &&
        space->cipher.ingress.key_phase.prepared % 2 == aead_index) {
        if ((ret = received_key_update(conn, space->cipher.ingress.key_phase.prepared)) != 0)
            return ret;
    }

    return 0;
}

static quicly_error_t do_decrypt_packet(ptls_cipher_context_t *header_protection,
                                        int (*aead_cb)(void *, uint64_t, quicly_decoded_packet_t *, size_t, size_t *),
                                        void *aead_ctx, uint64_t next_expected_pn, quicly_decoded_packet_t *packet, uint64_t *pn,
                                        ptls_iovec_t *payload)
{
    size_t encrypted_len = packet->octets.len - packet->encrypted_off;
    uint8_t hpmask[5] = {0};
    uint32_t pnbits = 0;
    size_t pnlen, ptlen, i;

    /* decipher the header protection, as well as obtaining pnbits, pnlen */
    if (encrypted_len < header_protection->algo->iv_size + QUICLY_MAX_PN_SIZE) {
        *pn = UINT64_MAX;
        return QUICLY_ERROR_PACKET_IGNORED;
    }
    ptls_cipher_init(header_protection, packet->octets.base + packet->encrypted_off + QUICLY_MAX_PN_SIZE);
    ptls_cipher_encrypt(header_protection, hpmask, hpmask, sizeof(hpmask));
    packet->octets.base[0] ^= hpmask[0] & (QUICLY_PACKET_IS_LONG_HEADER(packet->octets.base[0]) ? 0xf : 0x1f);
    pnlen = (packet->octets.base[0] & 0x3) + 1;
    for (i = 0; i != pnlen; ++i) {
        packet->octets.base[packet->encrypted_off + i] ^= hpmask[i + 1];
        pnbits = (pnbits << 8) | packet->octets.base[packet->encrypted_off + i];
    }

    size_t aead_off = packet->encrypted_off + pnlen;
    *pn = quicly_determine_packet_number(pnbits, pnlen * 8, next_expected_pn);

    /* AEAD decryption */
    int ret;
    if ((ret = (*aead_cb)(aead_ctx, *pn, packet, aead_off, &ptlen)) != 0) {
        return ret;
    }

    *payload = ptls_iovec_init(packet->octets.base + aead_off, ptlen);
    return 0;
}

static quicly_error_t decrypt_packet(ptls_cipher_context_t *header_protection,
                                     int (*aead_cb)(void *, uint64_t, quicly_decoded_packet_t *, size_t, size_t *), void *aead_ctx,
                                     uint64_t next_expected_pn, quicly_decoded_packet_t *packet, uint64_t *pn,
                                     ptls_iovec_t *payload)
{
    quicly_error_t ret;

    /* decrypt ourselves, or use the pre-decrypted input */
    if (packet->decrypted.pn == UINT64_MAX) {
        if ((ret = do_decrypt_packet(header_protection, aead_cb, aead_ctx, next_expected_pn, packet, pn, payload)) != 0)
            return ret;
    } else {
        *payload = ptls_iovec_init(packet->octets.base + packet->encrypted_off, packet->octets.len - packet->encrypted_off);
        *pn = packet->decrypted.pn;
        if (aead_cb == aead_decrypt_1rtt) {
            quicly_conn_t *conn = aead_ctx;
            if (conn->application->cipher.ingress.key_phase.decrypted < packet->decrypted.key_phase) {
                if ((ret = received_key_update(conn, packet->decrypted.key_phase)) != 0)
                    return ret;
            }
        }
    }

    /* check reserved bits after AEAD decryption */
    if ((packet->octets.base[0] & (QUICLY_PACKET_IS_LONG_HEADER(packet->octets.base[0]) ? QUICLY_LONG_HEADER_RESERVED_BITS
                                                                                        : QUICLY_SHORT_HEADER_RESERVED_BITS)) !=
        0) {
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    }
    if (payload->len == 0) {
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    }

    return 0;
}

static quicly_error_t do_on_ack_ack(quicly_conn_t *conn, const quicly_sent_packet_t *packet, uint32_t ack_path_id, uint64_t start,
                                    uint64_t start_length, struct st_quicly_sent_ack_additional_t *additional,
                                    size_t additional_capacity)
{
    /* find the pn space */
    struct st_quicly_pn_space_t *space;
    switch (packet->ack_epoch) {
    case QUICLY_EPOCH_INITIAL:
        space = &conn->initial->super;
        break;
    case QUICLY_EPOCH_HANDSHAKE:
        space = &conn->handshake->super;
        break;
    case QUICLY_EPOCH_1RTT: {
        quicly_path_space_t *ps = find_path_space_by_id(conn, ack_path_id);
        if (ps == NULL || ps->recovery == NULL)
            return 0;
        space = ps->recovery->pn_space;
    } break;
    default:
        assert(!"FIXME");
        return QUICLY_TRANSPORT_ERROR_INTERNAL;
    }

    /* subtract given ACK ranges */
    int ret;
    uint64_t end = start + start_length;
    if ((ret = quicly_ranges_subtract(&space->ack_queue, start, end)) != 0)
        return ret;
    for (size_t i = 0; i < additional_capacity && additional[i].gap != 0; ++i) {
        start = end + additional[i].gap;
        end = start + additional[i].length;
        if ((ret = quicly_ranges_subtract(&space->ack_queue, start, end)) != 0)
            return ret;
    }

    /* make adjustments */
    if (space->ack_queue.num_ranges == 0) {
        space->largest_pn_received_at = INFINITY;
        space->unacked_count = 0;
        space->send_ack_at = INT64_MAX;
    } else if (space->ack_queue.num_ranges > QUICLY_MAX_ACK_BLOCKS) {
        quicly_ranges_drop_by_range_indices(&space->ack_queue, 0, space->ack_queue.num_ranges - QUICLY_MAX_ACK_BLOCKS);
    }

    return 0;
}

static inline quicly_conn_t *get_conn_from_sentmap(quicly_sentmap_t *map)
{
    quicly_path_recovery_t *recovery = (void *)((char *)map - offsetof(quicly_path_recovery_t, loss.sentmap));
    return recovery->path_space->conn;
}

static inline quicly_path_space_t *get_path_space_from_loss(quicly_loss_t *loss)
{
    quicly_path_recovery_t *recovery = (void *)((char *)loss - offsetof(quicly_path_recovery_t, loss));
    return recovery->path_space;
}

quicly_cc_t *quicly_cc_for_sent_packet(const quicly_sentmap_t *map, uint64_t pn, double *now)
{
    quicly_path_recovery_t *recovery = (quicly_path_recovery_t *)((char *)map - offsetof(quicly_path_recovery_t, loss.sentmap));
    *now = recovery->path_space->conn->stash.now_double;
    return pn >= recovery->pn_path_start ? &recovery->cc : NULL;
}

static void log_bbr_event(quicly_conn_t *conn, quicly_path_space_t *ps, quicly_bbr_log_event_t event, uint64_t pn,
                          uint64_t bytes_lost)
{
    QUICLY_LOG_CONN(bbr, conn, {
        PTLS_LOG_ELEMENT_NUMBER(path_id, ps->path_id);
        quicly_bbr_log_fields(&ps->recovery->cc, event, pn, bytes_lost, conn->stash.now_double, ps->recovery->loss.rtt.smoothed);
    });
}

static quicly_error_t on_ack_ack_ranges64(quicly_sentmap_t *map, const quicly_sent_packet_t *packet, int acked, quicly_sent_t *sent)
{
    quicly_conn_t *conn = get_conn_from_sentmap(map);

    /* TODO log */

    return acked ? do_on_ack_ack(conn, packet, sent->data.ack.ranges64.path_id, sent->data.ack.start,
                                 sent->data.ack.ranges64.start_length, sent->data.ack.ranges64.additional,
                                 PTLS_ELEMENTSOF(sent->data.ack.ranges64.additional))
                 : 0;
}

static quicly_error_t on_ack_ack_ranges8(quicly_sentmap_t *map, const quicly_sent_packet_t *packet, int acked, quicly_sent_t *sent)
{
    quicly_conn_t *conn = get_conn_from_sentmap(map);

    /* TODO log */

    return acked ? do_on_ack_ack(conn, packet, sent->data.ack.ranges8.path_id, sent->data.ack.start,
                                 sent->data.ack.ranges8.start_length, sent->data.ack.ranges8.additional,
                                 PTLS_ELEMENTSOF(sent->data.ack.ranges8.additional))
                 : 0;
}

static quicly_error_t on_ack_stream_ack_one(quicly_conn_t *conn, quicly_stream_id_t stream_id, quicly_sendstate_sent_t *sent)
{
    quicly_stream_t *stream;

    if ((stream = quicly_get_stream(conn, stream_id)) == NULL)
        return 0;

    size_t bytes_to_shift;
    int ret;
    if ((ret = quicly_sendstate_acked(&stream->sendstate, sent, &bytes_to_shift)) != 0)
        return ret;
    if (bytes_to_shift != 0) {
        QUICLY_PROBE(STREAM_ON_SEND_SHIFT, stream->conn, stream->conn->stash.now, stream, bytes_to_shift);
        stream->callbacks->on_send_shift(stream, bytes_to_shift);
        QUICLY_LOG_CONN(stream_on_send_shift, stream->conn, {
            PTLS_LOG_ELEMENT_NUMBER(stream_id, stream->stream_id);
            PTLS_LOG_ELEMENT_NUMBER(delta, bytes_to_shift);
        });
    }
    if (stream_is_destroyable(stream)) {
        destroy_stream(stream, 0);
    } else {
        resched_stream_data(stream);
    }

    return 0;
}

static quicly_error_t on_ack_stream_ack_cached(quicly_conn_t *conn)
{
    if (conn->stash.on_ack_stream.active_acked_cache.stream_id == INT64_MIN)
        return 0;
    quicly_error_t ret = on_ack_stream_ack_one(conn, conn->stash.on_ack_stream.active_acked_cache.stream_id,
                                               &conn->stash.on_ack_stream.active_acked_cache.args);
    conn->stash.on_ack_stream.active_acked_cache.stream_id = INT64_MIN;
    return ret;
}

static quicly_error_t on_ack_stream(quicly_sentmap_t *map, const quicly_sent_packet_t *packet, int acked, quicly_sent_t *sent)
{
    quicly_conn_t *conn = get_conn_from_sentmap(map);
    quicly_error_t ret;

    if (acked) {

        QUICLY_PROBE(STREAM_ACKED, conn, conn->stash.now, sent->data.stream.stream_id, sent->data.stream.args.start,
                     sent->data.stream.args.end - sent->data.stream.args.start);
        QUICLY_LOG_CONN(stream_acked, conn, {
            PTLS_LOG_ELEMENT_NUMBER(stream_id, sent->data.stream.stream_id);
            PTLS_LOG_ELEMENT_NUMBER(off, sent->data.stream.args.start);
            PTLS_LOG_ELEMENT_NUMBER(len, sent->data.stream.args.end - sent->data.stream.args.start);
        });

        if (packet->frames_in_flight && conn->stash.on_ack_stream.active_acked_cache.stream_id == sent->data.stream.stream_id &&
            conn->stash.on_ack_stream.active_acked_cache.args.end == sent->data.stream.args.start) {
            /* Fast path: append the newly supplied range to the existing cached range. */
            conn->stash.on_ack_stream.active_acked_cache.args.end = sent->data.stream.args.end;
            if (sent->data.stream.args.eos_type > conn->stash.on_ack_stream.active_acked_cache.args.eos_type)
                conn->stash.on_ack_stream.active_acked_cache.args.eos_type = sent->data.stream.args.eos_type;
        } else {
            /* Slow path: submit the cached range, and if possible, cache the newly supplied range. Else submit the newly supplied
             * range directly. */
            if ((ret = on_ack_stream_ack_cached(conn)) != 0)
                return ret;
            if (packet->frames_in_flight) {
                conn->stash.on_ack_stream.active_acked_cache.stream_id = sent->data.stream.stream_id;
                conn->stash.on_ack_stream.active_acked_cache.args = sent->data.stream.args;
            } else {
                if ((ret = on_ack_stream_ack_one(conn, sent->data.stream.stream_id, &sent->data.stream.args)) != 0)
                    return ret;
            }
        }

    } else {

        QUICLY_PROBE(STREAM_LOST, conn, conn->stash.now, sent->data.stream.stream_id, sent->data.stream.args.start,
                     sent->data.stream.args.end - sent->data.stream.args.start);
        QUICLY_LOG_CONN(stream_lost, conn, {
            PTLS_LOG_ELEMENT_NUMBER(stream_id, sent->data.stream.stream_id);
            PTLS_LOG_ELEMENT_NUMBER(off, sent->data.stream.args.start);
            PTLS_LOG_ELEMENT_NUMBER(len, sent->data.stream.args.end - sent->data.stream.args.start);
        });

        quicly_stream_t *stream;
        if ((stream = quicly_get_stream(conn, sent->data.stream.stream_id)) == NULL)
            return 0;
        /* FIXME handle rto error */
        if ((ret = quicly_sendstate_lost(&stream->sendstate, &sent->data.stream.args)) != 0)
            return ret;
        if (stream->sendstate.eos_state == QUICLY_SENDSTATE_EOS_STATE_UNSENT &&
            quicly_sendstate_eos_type(&stream->sendstate) == QUICLY_SENDSTATE_EOS_TYPE_RESET) {
            sched_stream_control(stream);
        } else {
            resched_stream_data(stream);
        }
    }

    return 0;
}

static quicly_error_t on_ack_max_stream_data(quicly_sentmap_t *map, const quicly_sent_packet_t *packet, int acked,
                                             quicly_sent_t *sent)
{
    quicly_conn_t *conn = get_conn_from_sentmap(map);
    quicly_stream_t *stream;

    if ((stream = quicly_get_stream(conn, sent->data.stream.stream_id)) != NULL &&
        quicly_maxsender_on_ack(&stream->_send_aux.max_stream_data_sender, &sent->data.max_stream_data.args, acked) &&
        should_send_max_stream_data(stream))
        sched_stream_control(stream);

    return 0;
}

static quicly_error_t on_ack_max_data(quicly_sentmap_t *map, const quicly_sent_packet_t *packet, int acked, quicly_sent_t *sent)
{
    quicly_conn_t *conn = get_conn_from_sentmap(map);

    if (quicly_maxsender_on_ack(&conn->ingress.max_data.sender, &sent->data.max_data.args, acked))
        conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;

    return 0;
}

static quicly_error_t on_ack_max_streams(quicly_sentmap_t *map, const quicly_sent_packet_t *packet, int acked, quicly_sent_t *sent)
{
    quicly_conn_t *conn = get_conn_from_sentmap(map);
    quicly_maxsender_t *maxsender = sent->data.max_streams.uni ? &conn->ingress.max_streams.uni : &conn->ingress.max_streams.bidi;
    assert(maxsender != NULL); /* we would only receive an ACK if we have sent the frame */

    if (quicly_maxsender_on_ack(maxsender, &sent->data.max_streams.args, acked))
        conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;

    return 0;
}

static void on_ack_stream_state_sender(quicly_sender_state_t *sender_state, int acked)
{
    *sender_state = acked ? QUICLY_SENDER_STATE_ACKED : QUICLY_SENDER_STATE_SEND;
}

static quicly_error_t on_ack_stop_sending(quicly_sentmap_t *map, const quicly_sent_packet_t *packet, int acked, quicly_sent_t *sent)
{
    quicly_conn_t *conn = get_conn_from_sentmap(map);
    quicly_stream_t *stream;

    if ((stream = quicly_get_stream(conn, sent->data.stream_state_sender.stream_id)) != NULL) {
        on_ack_stream_state_sender(&stream->_send_aux.stop_sending.sender_state, acked);
        if (stream->_send_aux.stop_sending.sender_state != QUICLY_SENDER_STATE_ACKED)
            sched_stream_control(stream);
    }

    return 0;
}

static quicly_error_t on_ack_streams_blocked(quicly_sentmap_t *map, const quicly_sent_packet_t *packet, int acked,
                                             quicly_sent_t *sent)
{
    quicly_conn_t *conn = get_conn_from_sentmap(map);
    struct st_quicly_max_streams_t *m =
        sent->data.streams_blocked.uni ? &conn->egress.max_streams.uni : &conn->egress.max_streams.bidi;
    quicly_linklist_t *blocked_list =
        sent->data.streams_blocked.uni ? &conn->egress.pending_streams.blocked.uni : &conn->egress.pending_streams.blocked.bidi;

    if (quicly_maxsender_on_ack(&m->blocked_sender, &sent->data.streams_blocked.args, acked) &&
        quicly_linklist_is_linked(blocked_list))
        conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;

    return 0;
}

static quicly_error_t on_ack_handshake_done(quicly_sentmap_t *map, const quicly_sent_packet_t *packet, int acked,
                                            quicly_sent_t *sent)
{
    quicly_conn_t *conn = get_conn_from_sentmap(map);

    /* When lost, reschedule for transmission. When acked, suppress retransmission if scheduled. */
    if (acked) {
        conn->egress.pending_flows &= ~QUICLY_PENDING_FLOW_HANDSHAKE_DONE_BIT;
    } else {
        conn->egress.pending_flows |= QUICLY_PENDING_FLOW_HANDSHAKE_DONE_BIT;
    }
    return 0;
}

/* callers validate value/sequence first so an old ACK cannot acknowledge a newer update */
static quicly_sender_state_t on_ack_control(quicly_conn_t *conn, const quicly_sent_packet_t *packet, int acked,
                                            quicly_sender_state_t state)
{
    if (acked)
        return QUICLY_SENDER_STATE_ACKED;
    if (packet->frames_in_flight && state == QUICLY_SENDER_STATE_UNACKED) {
        conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
        return QUICLY_SENDER_STATE_SEND;
    }
    return state;
}

static quicly_error_t on_ack_data_blocked(quicly_sentmap_t *map, const quicly_sent_packet_t *packet, int acked, quicly_sent_t *sent)
{
    quicly_conn_t *conn = get_conn_from_sentmap(map);

    if (conn->egress.max_data.permitted == sent->data.data_blocked.offset) {
        conn->egress.data_blocked = on_ack_control(conn, packet, acked, conn->egress.data_blocked);
    }

    return 0;
}

#if QUICLY_HAVE_FLEXICAST
static quicly_flexicast_ack_binding_t *get_flexicast_key_binding(quicly_conn_t *conn, const quicly_flexicast_control_t *control)
{
    quicly_flexicast_ack_binding_t *binding = find_flexicast_ack_binding_by_flow_id(conn, &control->flow_id);
    /* reliable key frame can outlive its binding and be acked or retransmitted after a rebind */
    return binding != NULL && binding->first_control_id <= control->id ? binding : NULL;
}

static quicly_error_t on_ack_flexicast_control(quicly_sentmap_t *map, const quicly_sent_packet_t *packet, int acked,
                                               quicly_sent_t *sent)
{
    quicly_conn_t *conn = get_conn_from_sentmap(map);
    quicly_flexicast_control_t **ref = &conn->egress.flexicast_control->head;

    while (*ref != NULL && (*ref)->id != sent->data.flexicast_control.id)
        ref = &(*ref)->next;
    if (*ref == NULL)
        return 0;
    quicly_flexicast_control_t *control = *ref;
    if (acked) {
        if (control->type == QUICLY_FRAME_TYPE_FC_KEY) {
            quicly_flexicast_ack_binding_t *binding = get_flexicast_key_binding(conn, control);
            if (binding != NULL &&
                (binding->largest_acked_key_sequence == UINT64_MAX || binding->largest_acked_key_sequence < control->key_sequence))
                binding->largest_acked_key_sequence = control->key_sequence;
        }
        *ref = control->next;
        if (control->next == NULL)
            conn->egress.flexicast_control->tail_ref = ref;
        --conn->egress.flexicast_control->count;
        free_flexicast_control(control);
    } else if (packet->frames_in_flight && control->generation == sent->data.flexicast_control.generation &&
               control->sender == QUICLY_SENDER_STATE_UNACKED) {
        control->sender = QUICLY_SENDER_STATE_SEND;
        arm_flexicast_control_send(conn);
    }
    return 0;
}
#endif

static quicly_error_t on_ack_mp_control(quicly_sentmap_t *map, const quicly_sent_packet_t *packet, int acked, quicly_sent_t *sent)
{
    quicly_conn_t *conn = get_conn_from_sentmap(map);
    uint64_t type = sent->data.mp_control.type, val = sent->data.mp_control.value;
    if (type == QUICLY_FRAME_TYPE_MAX_PATH_ID) {
        if (conn->super.local.max_path_id == val)
            conn->egress.max_path_id = on_ack_control(conn, packet, acked, conn->egress.max_path_id);
        return 0;
    }
    if (type == QUICLY_FRAME_TYPE_PATHS_BLOCKED) {
        if (conn->egress.paths_blocked.max_path_id == val)
            conn->egress.paths_blocked.sender = on_ack_control(conn, packet, acked, conn->egress.paths_blocked.sender);
        return 0;
    }
    quicly_path_space_t *ps = find_path_space_by_id(conn, sent->data.mp_control.path_id);
    if (ps == NULL)
        return 0;
    if (type == QUICLY_FRAME_TYPE_PATH_CIDS_BLOCKED) {
        if (ps->path_cids_blocked.sequence == val)
            ps->path_cids_blocked.sender = on_ack_control(conn, packet, acked, ps->path_cids_blocked.sender);
    } else if (type == QUICLY_FRAME_TYPE_PATH_STATUS_AVAILABLE) {
        if (ps->path_status.sequence == val)
            ps->path_status.sender = on_ack_control(conn, packet, acked, ps->path_status.sender);
    } else if (type == QUICLY_FRAME_TYPE_PATH_ABANDON) {
        ps->path_abandon.sender = on_ack_control(conn, packet, acked, ps->path_abandon.sender);
        if (acked && ps->path_id != 0 && ps->addrs[0] == NULL && !path_space_has_candidates(ps)) {
            size_t slot = find_path_space_slot(conn, ps);
            assert(slot != SIZE_MAX);
            free_path_space(ps);
            conn->path_spaces[slot] = NULL;
            return release_abandoned_path_credit(conn);
        }
    }
    return 0;
}

static quicly_error_t on_ack_stream_data_blocked_frame(quicly_sentmap_t *map, const quicly_sent_packet_t *packet, int acked,
                                                       quicly_sent_t *sent)
{
    quicly_conn_t *conn = get_conn_from_sentmap(map);
    quicly_stream_t *stream;

    if ((stream = quicly_get_stream(conn, sent->data.stream_data_blocked.stream_id)) == NULL)
        return 0;

    if (stream->_send_aux.max_stream_data == sent->data.stream_data_blocked.offset) {
        if (acked) {
            stream->_send_aux.blocked = QUICLY_SENDER_STATE_ACKED;
        } else if (packet->frames_in_flight && stream->_send_aux.blocked == QUICLY_SENDER_STATE_UNACKED) {
            stream->_send_aux.blocked = QUICLY_SENDER_STATE_SEND;
            sched_stream_control(stream);
        }
    }

    return 0;
}

static quicly_error_t on_ack_new_token(quicly_sentmap_t *map, const quicly_sent_packet_t *packet, int acked, quicly_sent_t *sent)
{
    quicly_conn_t *conn = get_conn_from_sentmap(map);

    if (sent->data.new_token.is_inflight) {
        --conn->egress.new_token.num_inflight;
        sent->data.new_token.is_inflight = 0;
    }
    if (acked) {
        QUICLY_PROBE(NEW_TOKEN_ACKED, conn, conn->stash.now, sent->data.new_token.generation);
        QUICLY_LOG_CONN(new_token_acked, conn, { PTLS_LOG_ELEMENT_NUMBER(generation, sent->data.new_token.generation); });
        if (conn->egress.new_token.max_acked < sent->data.new_token.generation)
            conn->egress.new_token.max_acked = sent->data.new_token.generation;
    }

    if (conn->egress.new_token.num_inflight == 0 && conn->egress.new_token.max_acked < conn->egress.new_token.generation)
        conn->egress.pending_flows |= QUICLY_PENDING_FLOW_NEW_TOKEN_BIT;

    return 0;
}

static quicly_error_t on_ack_new_connection_id(quicly_sentmap_t *map, const quicly_sent_packet_t *packet, int acked,
                                               quicly_sent_t *sent)
{
    quicly_conn_t *conn = get_conn_from_sentmap(map);
    uint64_t sequence = sent->data.new_connection_id.sequence;
    quicly_path_space_t *ps = find_path_space_by_id(conn, sent->data.new_connection_id.path_id);

    if (ps != NULL) {
        if (acked) {
            quicly_local_cid_on_acked(&ps->local_cid_set, sequence);
        } else {
            if (quicly_local_cid_on_lost(&ps->local_cid_set, sequence))
                conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
        }
    }

    return 0;
}

static quicly_error_t on_ack_retire_connection_id(quicly_sentmap_t *map, const quicly_sent_packet_t *packet, int acked,
                                                  quicly_sent_t *sent)
{
    quicly_conn_t *conn = get_conn_from_sentmap(map);
    uint32_t path_id = sent->data.retire_connection_id.path_id;
    uint64_t sequence = sent->data.retire_connection_id.sequence;
    int ret;

    if (!acked) {
        quicly_path_space_t *ps = find_path_space_by_id(conn, path_id);
        if (ps != NULL) {
            if ((ret = quicly_remote_cid_push_retired(&ps->remote_cid_set, sequence)) != 0)
                return ret;
            conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
        }
    }

    return 0;
}

static quicly_cc_pacing_t get_pacing(quicly_path_space_t *ps)
{
    if (ps->recovery->cc.type->cc_get_pacing != NULL) {
        lock_now(ps->conn, 1);
        quicly_cc_pacing_t policy = ps->recovery->cc.type->cc_get_pacing(
            &ps->recovery->cc, ps->recovery->loss.sentmap.bytes_in_flight, ps->conn->stash.now_double);
        unlock_now(ps->conn);
        return policy;
    }
    uint32_t multiplier;

    if (ps->recovery->cc.num_loss_episodes == 0) {
        if (quicly_cc_in_jumpstart(&ps->recovery->cc)) {
            multiplier = 1024;
        } else {
            multiplier = quicly_cc_rapid_start_use_3x(&ps->recovery->cc.rapid_start, &ps->recovery->loss.rtt) ? 3072 : 2048;
        }
    } else if (in_recovery(ps)) {
        /* 2x during recovery: when slow start overflows the bottleneck queue, up to half of the packets in the last round are
         * lost. Once inflight falls below the reduced CWND, each delivered packet then frees about two packets of inflight (one
         * acked, one declared lost), so an ACK-clocked sender would transmit at up to 2x the bottleneck rate. Pacing at 2x keeps
         * the sender no slower than that. Losses in congestion avoidance are fewer, so ACK clocking alone does not reach 2x there.
         */
        multiplier = 2048;
    } else {
        struct st_quicly_context_egress_t *ctx = get_egress_context(ps->conn);
        multiplier = is_l4s(ps->conn) ? ctx->pacing_multiplier_l4s : ctx->pacing_multiplier;
    }

    return (quicly_cc_pacing_t){
        .bytes_per_msec = quicly_pacer_calc_send_rate(multiplier, ps->recovery->cc.cwnd, ps->recovery->loss.rtt.smoothed),
        .next_change_at = INT64_MAX,
    };
}

static int should_send_datagram_queue(quicly_conn_t *conn, const quicly_datagram_queue_t *q)
{
    return q->count != 0 && conn->application != NULL && conn->application->cipher.egress.key.aead != NULL;
}

static int should_send_datagram_scheduler(quicly_conn_t *conn, size_t path_index)
{
    quicly_datagram_scheduler_t *sched = conn->super.ctx->datagram_scheduler;
    if (sched == NULL || sched->can_send == NULL)
        return 0;
    size_t max_payload = quicly_get_datagram_frame_mtu(conn, path_index);
    if (max_payload == 0)
        return 0;
    return sched->can_send(sched, conn, path_index, max_payload);
}

static inline uint64_t calc_amplification_limit_allowance(quicly_conn_t *conn, struct st_quicly_conn_path_t *path)
{
    if (quicly_is_client(conn))
        return UINT64_MAX;
    if (path->initial ? conn->super.remote.address_validation.validated
                      : (path->path_challenge.send_at == INT64_MAX || path->path_challenge.address_validated))
        return UINT64_MAX;
    uint16_t limit = conn->super.ctx->pre_validation_amplification_limit;
    if (limit == 0)
        return 0;
    uint64_t budget = path->bytes_received > UINT64_MAX / limit ? UINT64_MAX : path->bytes_received * limit;
    if (budget <= path->bytes_sent)
        return 0;
    return budget - path->bytes_sent;
}

static int path_has_usable_dcid(struct st_quicly_conn_path_t *path)
{
    if (path->dcid != UINT64_MAX)
        return 1;

    quicly_remote_cid_set_t *set = &path->path_space->remote_cid_set;
    for (size_t i = 0; i < PTLS_ELEMENTSOF(set->cids); ++i) {
        if (set->cids[i].state == QUICLY_REMOTE_CID_AVAILABLE)
            return 1;
        /* zero-length CID is reusable only when actually issued (not an unavailable zeroed slot) */
        if (set->cids[i].state != QUICLY_REMOTE_CID_UNAVAILABLE && set->cids[i].cid.len == 0)
            return 1;
    }
    return 0;
}

/* physical eligibility and anti-amplification apply to every packet, including validation and ACKs */
static uint64_t path_send_allowance(quicly_conn_t *conn, size_t path_index)
{
    struct st_quicly_conn_path_t *path = get_path(conn, path_index);
    if (path == NULL || path->abandoned || !application_path_is_eligible(conn, path_index) || !path_has_usable_dcid(path))
        return 0;
    return calc_amplification_limit_allowance(conn, path);
}

static inline int path_validation_ready(const quicly_conn_t *conn)
{
    return conn->application != NULL && conn->application->cipher.egress.key.header_protection != NULL;
}

static int has_any_non_abandoned_path(quicly_conn_t *conn, const quicly_path_space_t *exclude_ps)
{
    for (size_t p = 0; p < PTLS_ELEMENTSOF(conn->path_spaces); ++p) {
        quicly_path_space_t *ps = conn->path_spaces[p];
        if (ps != NULL && ps != exclude_ps && ps->addrs[0] != NULL && !ps->addrs[0]->abandoned)
            return 1;
    }
    return 0;
}

static size_t path_packet_minimum(quicly_conn_t *conn, struct st_quicly_conn_path_t *path)
{
    return !path->initial || quicly_is_multipath(conn) || has_application_path_eligibility(conn)
               ? path->path_space->recovery->max_udp_payload_size
               : 1;
}

static size_t path_validation_minimum(quicly_conn_t *conn, struct st_quicly_conn_path_t *path)
{
    size_t minimum = path_packet_minimum(conn, path);
    if (conn->application == NULL || !conn->application->one_rtt_writable)
        return minimum;
    /* RFC 9000 section 8.2 permits a short validation datagram before amplification credit funds a padded probe */
    size_t frames = (path->path_challenge.send_at != INT64_MAX) + (path->path_response.send_ != 0);
    size_t validation =
        1 + QUICLY_MAX_CID_LEN_V1 + QUICLY_SEND_PN_SIZE + QUICLY_AEAD_TAG_SIZE + frames * QUICLY_PATH_CHALLENGE_FRAME_CAPACITY + 1;
    return frames != 0 && validation < minimum ? validation : minimum;
}

static int path_can_send_packet(quicly_conn_t *conn, size_t path_index)
{
    uint64_t allowance = path_send_allowance(conn, path_index);
    return allowance != 0 && allowance >= path_packet_minimum(conn, get_path(conn, path_index));
}

static int can_send_close_on_path(quicly_conn_t *conn, size_t path_index)
{
    if (path_index != 0 &&
        (path_index >= QUICLY_MAX_PATH_SPACES || conn->application == NULL || conn->application->cipher.egress.key.aead == NULL))
        return 0;
    return path_can_send_packet(conn, path_index);
}

static int path_can_send_validation(quicly_conn_t *conn, size_t path_index)
{
    uint64_t allowance = path_send_allowance(conn, path_index);
    return allowance != 0 && allowance >= path_validation_minimum(conn, get_path(conn, path_index));
}

/* check if another validated, non-abandoned, eligible path is healthy */
static int path_has_healthy_alternative(quicly_conn_t *conn, quicly_path_space_t *excluded)
{
    for (size_t i = 0; i < PTLS_ELEMENTSOF(conn->path_spaces); ++i) {
        quicly_path_space_t *ps = conn->path_spaces[i];
        if (ps == NULL || ps == excluded || ps->recovery == NULL || ps->recovery->loss.pto_count >= 2)
            continue;
        for (size_t j = 0; j < PTLS_ELEMENTSOF(ps->addrs); ++j) {
            struct st_quicly_conn_path_t *path = ps->addrs[j];
            if (path != NULL && !path->abandoned && !path->probe_only && path_is_validated(path) &&
                path_can_send_packet(conn, encode_flat_path_index(i, j)))
                return 1;
        }
    }
    return 0;
}

/* Helper function to compute send window based on:
 * * state of peer validation,
 * * current cwnd,
 * * minimum send requirements in |min_bytes_to_send|, and
 * * if sending is to be restricted to the minimum, indicated in |restrict_sending|
 */
static size_t calc_send_window(quicly_conn_t *conn, quicly_path_space_t *ps, size_t min_bytes_to_send, uint64_t amp_window,
                               uint64_t pacer_window, int restrict_sending)
{
    uint64_t window = 0;
    if (restrict_sending) {
        /* Send min_bytes_to_send on PTO */
        window = min_bytes_to_send;
    } else {
        if (ps->recovery->cc.cwnd > ps->recovery->loss.sentmap.bytes_in_flight) {
            window = ps->recovery->cc.cwnd - ps->recovery->loss.sentmap.bytes_in_flight;
            if (window > pacer_window)
                window = pacer_window;
        }
        /* Allow at least one packet on time-threshold loss detection */
        window = window > min_bytes_to_send ? window : min_bytes_to_send;
    }
    /* Cap the window by the amount allowed by address validation */
    if (amp_window < window)
        window = amp_window;

    return window;
}

static int64_t pacer_can_send_at(quicly_path_space_t *ps)
{
    if (ps->recovery->pacer == NULL)
        return 0;

    uint16_t mtu = ps->recovery->max_udp_payload_size;
    int locked = ps->recovery->cc.type->cc_get_pacing != NULL;
    if (locked)
        lock_now(ps->conn, 1);
    quicly_cc_pacing_t p = get_pacing(ps);
    int64_t at = quicly_pacer_can_send_at_with_burst_limit(ps->recovery->pacer, p.bytes_per_msec, mtu, p.limit_burst);
    /* an idle controller can change its rate before the pacer would otherwise wake up */
    if (p.next_change_at > ps->conn->stash.now && p.next_change_at < at) {
        quicly_cc_pacing_t next = ps->recovery->cc.type->cc_get_pacing(
            &ps->recovery->cc, ps->recovery->loss.sentmap.bytes_in_flight, (double)p.next_change_at);
        int64_t post_at =
            quicly_pacer_can_send_at_with_burst_limit(ps->recovery->pacer, next.bytes_per_msec, mtu, next.limit_burst);
        if (post_at < p.next_change_at)
            post_at = p.next_change_at;
        if (post_at < at)
            at = post_at;
    }
    ps->recovery->stats_pacer_send_at = at;
    if (ps->conn->stash.now != 0)
        ps->recovery->stats_pacer_observed_at = ps->conn->stash.now;
    if (locked)
        unlock_now(ps->conn);
    return at;
}

/* called after physical/CID/amplification checks; ACKs, validation, and PTO probes have separate budgets */
static int64_t path_ordinary_send_at(quicly_conn_t *conn, struct st_quicly_conn_path_t *path)
{
    if (path->probe_only ||
        calc_send_window(conn, path->path_space, 0, calc_amplification_limit_allowance(conn, path), UINT64_MAX, 0) == 0)
        return INT64_MAX;
    return pacer_can_send_at(path->path_space);
}

static int path_has_pending_control(quicly_conn_t *conn, size_t path_index)
{
    int app_writable = path_validation_ready(conn);
    if (path_index == 0 && app_writable && conn->application->one_rtt_writable && get_path(conn, 0)->path_response.send_)
        return 1;
    if (app_writable && get_path(conn, path_index)->probe_requested)
        return 1;
    uint8_t flows = conn->egress.pending_flows;
    if (path_index != 0)
        flows &= ~((1u << QUICLY_EPOCH_INITIAL) | (1u << QUICLY_EPOCH_HANDSHAKE));
    if (flows != 0) {
        if (app_writable) {
            if (conn->application->one_rtt_writable ||
                (flows & ((1u << QUICLY_EPOCH_INITIAL) | (1u << QUICLY_EPOCH_0RTT) | (1u << QUICLY_EPOCH_HANDSHAKE) |
                          QUICLY_PENDING_FLOW_OTHERS_BIT)) != 0)
                return 1;
        } else if ((flows & ((1u << QUICLY_EPOCH_INITIAL) | (1u << QUICLY_EPOCH_HANDSHAKE))) != 0) {
            return 1;
        }
    }
    return app_writable && quicly_linklist_is_linked(&conn->egress.pending_streams.control);
}

static int64_t path_validation_at(struct st_quicly_conn_path_t *path)
{
    return path->path_response.send_ ? 0 : path->path_challenge.send_at;
}

/* a single PTO (including speculative tail probes) does not justify failover. after repeated PTOs, prefer paths with less
 * evidence of failure, using the peer's backup preference to break ties. do not change that preference: an ACK resets the PTO
 * count and naturally restores the regular path. congestion and pacing alone never promote a backup. */
static unsigned path_scheduling_rank(struct st_quicly_conn_path_t *path)
{
    quicly_path_space_t *ps = path->path_space;
    return (ps->recovery->loss.pto_count >= 2 ? (unsigned)ps->recovery->loss.pto_count * 2 : 0) + ps->is_backup;
}

static int application_path_can_send_data(quicly_conn_t *conn, size_t path_index, unsigned preferred_rank)
{
    if (!application_path_is_eligible(conn, path_index))
        return 0;
    quicly_path_scheduler_t *sched = conn->super.ctx->path_scheduler;
    if (sched != NULL && sched->can_send_data != NULL)
        return sched->can_send_data(sched, conn, path_index);
    return !quicly_is_multipath(conn) || path_scheduling_rank(get_path(conn, path_index)) == preferred_rank;
}

static quicly_cid_t *get_dcid(quicly_conn_t *conn, size_t path_index)
{
    struct st_quicly_conn_path_t *path = get_path(conn, path_index);
    quicly_path_space_t *ps = path->path_space;

    assert(path->dcid != UINT64_MAX);

    /* lookup DCID and return */
    for (size_t i = 0; i < PTLS_ELEMENTSOF(ps->remote_cid_set.cids); ++i) {
        if (ps->remote_cid_set.cids[i].sequence == path->dcid && ps->remote_cid_set.cids[i].state != QUICLY_REMOTE_CID_UNAVAILABLE)
            return &ps->remote_cid_set.cids[i].cid;
    }
    assert(!"CID lookup failure");
    return NULL;
}

static size_t path_max_datagram_frame_space(quicly_conn_t *conn, size_t path_index)
{
    struct st_quicly_conn_path_t *path = get_path(conn, path_index);
    if (path == NULL || conn->application == NULL || conn->application->cipher.egress.key.aead == NULL)
        return 0;
    quicly_path_space_t *ps = path->path_space;
    size_t dcid_len = conn->super.original_dcid.len;
    if (path->dcid != UINT64_MAX) {
        const quicly_cid_t *dcid = get_dcid(conn, path_index);
        if (dcid != NULL)
            dcid_len = dcid->len;
    } else if (ps->remote_cid_set.cids[0].state != QUICLY_REMOTE_CID_UNAVAILABLE && ps->remote_cid_set.cids[0].cid.len == 0) {
        dcid_len = 0;
    } else {
        size_t found = SIZE_MAX;
        for (size_t i = 0; i < PTLS_ELEMENTSOF(ps->remote_cid_set.cids); ++i) {
            if (ps->remote_cid_set.cids[i].state == QUICLY_REMOTE_CID_AVAILABLE &&
                (found == SIZE_MAX || ps->remote_cid_set.cids[i].sequence < ps->remote_cid_set.cids[found].sequence))
                found = i;
        }
        if (found != SIZE_MAX)
            dcid_len = ps->remote_cid_set.cids[found].cid.len;
    }
    size_t overhead = 1 + dcid_len + QUICLY_SEND_PN_SIZE + conn->application->cipher.egress.key.aead->algo->tag_size;
    if (!conn->application->one_rtt_writable)
        overhead +=
            4 /* version */ + 1 /* dcid len */ + 1 /* scid len */ + conn->super.local.long_header_src_cid.len + 2 /* length */;
    return ps->recovery->max_udp_payload_size > overhead ? ps->recovery->max_udp_payload_size - overhead : 0;
}

static size_t conn_max_datagram_frame_space(quicly_conn_t *conn)
{
    size_t best = 0;
    size_t max_ps = quicly_is_multipath(conn) ? PTLS_ELEMENTSOF(conn->path_spaces) : 1;
    for (size_t p = 0; p < max_ps; ++p) {
        quicly_path_space_t *ps = conn->path_spaces[p];
        if (ps == NULL || ps->addrs[0] == NULL || ps->addrs[0]->abandoned)
            continue;
        size_t space = path_max_datagram_frame_space(conn, p);
        if (space > best)
            best = space;
    }
    return best;
}

static unsigned preferred_datagram_rank(quicly_conn_t *conn, size_t required_space)
{
    unsigned rank = UINT_MAX;
    for (size_t p = 0; p < PTLS_ELEMENTSOF(conn->path_spaces); ++p) {
        quicly_path_space_t *ps = conn->path_spaces[p];
        if (ps == NULL || ps->addrs[0] == NULL)
            continue;
        if (quicly_is_path_available(conn, p) && application_path_is_eligible(conn, p) &&
            (required_space == 0 || path_max_datagram_frame_space(conn, p) >= required_space) &&
            path_scheduling_rank(ps->addrs[0]) < rank)
            rank = path_scheduling_rank(ps->addrs[0]);
    }
    return rank;
}

static unsigned preferred_path_rank(quicly_conn_t *conn)
{
    return preferred_datagram_rank(conn, 0);
}

static int unbound_datagram_check_path(quicly_conn_t *conn, size_t path_index, unsigned preferred_rank, int can_send_data,
                                       int include_droppable)
{
    const quicly_datagram_queue_t *q = &conn->egress.datagram_frame_payloads;
    if (!should_send_datagram_queue(conn, q))
        return 0;
    size_t max_conn = conn_max_datagram_frame_space(conn);
    size_t path_space = path_max_datagram_frame_space(conn, path_index);
    if (can_send_data < 0)
        can_send_data = application_path_can_send_data(conn, path_index, preferred_rank);
    struct st_quicly_conn_path_t *path = get_path(conn, path_index);
    if (conn->super.state >= QUICLY_STATE_CLOSING || path == NULL || path->abandoned || path->path_space->abandon_deferred)
        return 0;
    int use_policy = has_application_data_policy(conn) || !quicly_is_multipath(conn);
    unsigned path_rank = use_policy ? 0 : path_scheduling_rank(path);
    for (size_t i = 0; i != q->count; ++i) {
        size_t slot = (q->head + i) % q->capacity;
        size_t req = quicly_datagram_frame_capacity(q->entries[slot].payload);
        if (req > conn->super.remote.transport_params.max_datagram_frame_size || req > max_conn) {
            if (include_droppable && can_send_data)
                return 1;
            continue;
        }
        if (req > path_space)
            continue;
        if (use_policy ? can_send_data : (path_rank == preferred_datagram_rank(conn, req)))
            return 1;
    }
    return 0;
}

static int unbound_datagram_ready_on_path(quicly_conn_t *conn, size_t path_index, unsigned preferred_rank, int can_send_data)
{
    return unbound_datagram_check_path(conn, path_index, preferred_rank, can_send_data, 1);
}

static uint64_t count_abandoned_path_ids(const quicly_conn_t *conn)
{
    uint64_t total = 0;
    for (size_t i = 0; i < conn->abandoned_paths.num_ranges; ++i)
        total += conn->abandoned_paths.ranges[i].end - conn->abandoned_paths.ranges[i].start;
    return total;
}

enum send_work { SEND_WORK_NONE, SEND_WORK_PACED, SEND_WORK_IMMEDIATE, SEND_WORK_RESTART };

static enum send_work get_non_stream_send_work(quicly_conn_t *conn, quicly_path_space_t *ps, size_t path_index,
                                               unsigned preferred_rank, int *can_send_data, uint64_t abandoned_before)
{
    if (path_has_pending_control(conn, path_index) || should_send_datagram_queue(conn, &ps->recovery->datagram_frame_payloads))
        return SEND_WORK_PACED;
    if (conn->super.ctx->datagram_scheduler != NULL) {
        int ready = should_send_datagram_scheduler(conn, path_index);
        if (conn->super.state >= QUICLY_STATE_CLOSING || count_abandoned_path_ids(conn) != abandoned_before)
            return SEND_WORK_RESTART;
        if (ready)
            return SEND_WORK_PACED;
    }
    if (should_send_datagram_queue(conn, &conn->egress.datagram_frame_payloads)) {
        *can_send_data = application_path_can_send_data(conn, path_index, preferred_rank);
        if (unbound_datagram_ready_on_path(conn, path_index, preferred_rank, *can_send_data))
            return SEND_WORK_PACED;
    }
    return SEND_WORK_NONE;
}

static int path_can_send_streams(quicly_conn_t *conn, size_t path_index, unsigned preferred_rank, int *scheduler_ready,
                                 int *can_send_data)
{
    if (*scheduler_ready < 0)
        *scheduler_ready = scheduler_can_send(conn);
    if (!*scheduler_ready)
        return 0;
    if (*can_send_data < 0)
        *can_send_data = application_path_can_send_data(conn, path_index, preferred_rank);
    return *can_send_data;
}

static int path_can_send_pmtud_probe(quicly_conn_t *conn, size_t path_index)
{
    if (!get_egress_context(conn)->enable_pmtud || !ptls_handshake_is_complete(conn->crypto.tls) || conn->application == NULL ||
        !conn->application->one_rtt_writable || path_index >= PTLS_ELEMENTSOF(conn->path_spaces))
        return 0;

    quicly_path_space_t *ps = conn->path_spaces[path_index];
    if (ps == NULL || ps->addrs[0] == NULL || ps->addrs[0]->abandoned || ps->addrs[0]->probe_only ||
        !path_can_send_packet(conn, path_index) || (ps->recovery->loss.pto_count >= 2 && path_has_healthy_alternative(conn, ps)) ||
        ps->addrs[0]->path_challenge.send_at != INT64_MAX || ps->addrs[0]->path_response.send_ ||
        ps->recovery->pmtud.probe_pn != UINT64_MAX)
        return 0;

    uint16_t upper =
        ps->recovery->pmtud.state == QUICLY_PMTUD_STATE_SEARCH_COMPLETE ? pmtud_max_allowed(conn) : ps->recovery->pmtud.upper_bound;
    uint16_t lower = ps->recovery->pmtud.state == QUICLY_PMTUD_STATE_SEARCH_COMPLETE ? ps->recovery->pmtud.current_mtu
                                                                                     : ps->recovery->pmtud.lower_bound;
    if (upper < lower || upper - lower < 10)
        return 0;

    if (ps->is_backup) {
        for (size_t i = 0; i < PTLS_ELEMENTSOF(conn->path_spaces); ++i) {
            quicly_path_space_t *other = conn->path_spaces[i];
            if (other != NULL && other->addrs[0] != NULL && !other->addrs[0]->abandoned && !other->addrs[0]->probe_only &&
                path_can_send_packet(conn, i) && other->recovery->loss.pto_count < 2 && !other->is_backup)
                return 0;
        }
    }

    return 1;
}

int64_t quicly_get_first_timeout(quicly_conn_t *conn)
{
Restart:
    if (conn->super.state >= QUICLY_STATE_CLOSING) {
        int64_t at = conn->connection_close.close_end_at;
        if (conn->connection_close.send_close_at < at) {
            size_t max_idx = quicly_is_multipath(conn) ? QUICLY_MAX_PATH_SPACES : 1;
            for (size_t i = 0; i < max_idx; ++i) {
                if (can_send_close_on_path(conn, i)) {
                    at = conn->connection_close.send_close_at;
                    break;
                }
            }
        }
        return at;
    }

    int64_t at = conn->idle_timeout.at;
    int is_mp = quicly_is_multipath(conn), has_elig = has_application_path_eligibility(conn);
    if (has_elig && (conn->initial != NULL || conn->handshake != NULL)) {
        int64_t handshake_at = ceil(conn->created_at + (double)conn->super.ctx->handshake_timeout_rtt_multiplier *
                                                           fmax(1.0, conn->path_spaces[0]->recovery->loss.rtt.smoothed));
        if (handshake_at < at)
            at = handshake_at;
    }

    size_t max_ps = is_mp ? PTLS_ELEMENTSOF(conn->path_spaces) : 1;
    uint64_t abandoned_before = conn->super.ctx->datagram_scheduler != NULL ? count_abandoned_path_ids(conn) : 0;
    int can_return_ack = 0, scheduler_ready = -1, validation_ready = path_validation_ready(conn);
    unsigned preferred_rank = is_mp ? preferred_path_rank(conn) : 0;
    int send_immediately = 0;
    /* publish together so policy callbacks inspecting stats see the previous backlog snapshot */
    uint8_t stats_has_sendable_data[QUICLY_MAX_PATH_SPACES] = {0};
    for (size_t p = 0; p < max_ps; ++p) {
        quicly_path_space_t *ps = conn->path_spaces[p];
        if (ps == NULL)
            continue;
        for (size_t a = 0; a < PTLS_ELEMENTSOF(ps->addrs); ++a) {
            struct st_quicly_conn_path_t *path = ps->addrs[a];
            if (path == NULL)
                continue;
            size_t i = encode_flat_path_index(p, a);
            if (path->abandoned) {
                int64_t cleanup_at = abandoned_path_expires_at(conn, path);
                if (cleanup_at < at)
                    at = cleanup_at;
                continue;
            }
            /* recovery bookkeeping and in-progress validation expiry remain due even without probe credit */
            if ((is_mp || has_elig) && a == 0 && ps->recovery->loss.alarm_at < at)
                at = ps->recovery->loss.alarm_at;
            if (path->path_challenge.num_sent != 0 && path->path_challenge.send_at < at)
                at = path->path_challenge.send_at;
            uint64_t allowance = path_send_allowance(conn, i);
            if (allowance == 0)
                continue;
            if (i != 0 && conn->egress.send_probe_at < at && validation_ready && allowance >= path_validation_minimum(conn, path) &&
                path_validation_at(path) < at)
                at = path_validation_at(path);
            if (allowance < path_packet_minimum(conn, path) || a != 0)
                continue;
            if (!is_mp && !has_elig && ps->recovery->loss.alarm_at < at)
                at = ps->recovery->loss.alarm_at;
            if ((!path->probe_only && path_is_validated(path)) || i == 0)
                can_return_ack = 1;
            if (path->probe_only || !path_is_validated(path))
                continue;
            int can_send_data = -1;
            enum send_work non_stream_work =
                get_non_stream_send_work(conn, ps, i, preferred_rank, &can_send_data, abandoned_before);
            if (non_stream_work == SEND_WORK_RESTART)
                goto Restart;
            if (non_stream_work == SEND_WORK_IMMEDIATE)
                send_immediately = 1;

            int stream_ready = path_can_send_streams(conn, i, preferred_rank, &scheduler_ready, &can_send_data);
            stats_has_sendable_data[p] = stream_ready && conn->super.remote.address_validation.validated && !ps->abandon_deferred;
            if (!send_immediately && (non_stream_work == SEND_WORK_PACED || stream_ready)) {
                int64_t pacer_at = path_ordinary_send_at(conn, path);
                if (pacer_at < at)
                    at = pacer_at;
            }
        }
    }
    for (size_t p = 0; p < PTLS_ELEMENTSOF(conn->path_spaces); ++p)
        if (conn->path_spaces[p] != NULL && conn->path_spaces[p]->recovery != NULL)
            conn->path_spaces[p]->recovery->stats_has_sendable_data = stats_has_sendable_data[p];
    if (send_immediately)
        return 0;

    /* ACKs for unavailable or abandoned paths can still be returned on an eligible path. if none exists, retain the ACK state
     * and wait for the application's eligibility-change wakeup, a recovery deadline, or connection expiration */
    if (can_return_ack && conn->application != NULL && conn->application->one_rtt_writable) {
        for (size_t i = 0; i < max_ps; ++i) {
            quicly_path_space_t *ps = conn->path_spaces[i];
            if (ps != NULL && ps->recovery != NULL && ps->recovery->pn_space != NULL &&
                ps->recovery->pn_space->unacked_count != 0 && ps->recovery->pn_space->send_ack_at < at)
                at = ps->recovery->pn_space->send_ack_at;
        }
    }
    if (path_can_send_packet(conn, 0)) {
        if (conn->initial != NULL && conn->initial->super.unacked_count != 0 && conn->initial->super.send_ack_at < at)
            at = conn->initial->super.send_ack_at;
        if (conn->handshake != NULL && conn->handshake->super.unacked_count != 0 && conn->handshake->super.send_ack_at < at)
            at = conn->handshake->super.send_ack_at;
    }

    if (get_egress_context(conn)->enable_pmtud && ptls_handshake_is_complete(conn->crypto.tls)) {
        for (size_t i = 0; i < PTLS_ELEMENTSOF(conn->path_spaces); ++i) {
            if (path_can_send_pmtud_probe(conn, i) && conn->path_spaces[i]->recovery->pmtud.next_search_at < at)
                at = conn->path_spaces[i]->recovery->pmtud.next_search_at;
        }
    }

    return at;
}

uint64_t quicly_get_next_expected_packet_number(quicly_conn_t *conn)
{
    if (!conn->application)
        return UINT64_MAX;

    return conn->application->super.next_expected_packet_number;
}

static int setup_path_dcid(quicly_conn_t *conn, size_t path_index)
{
    struct st_quicly_conn_path_t *path = get_path(conn, path_index);
    quicly_path_space_t *ps = path->path_space;
    quicly_remote_cid_set_t *set = &ps->remote_cid_set;
    size_t found = SIZE_MAX;

    assert(path->dcid == UINT64_MAX);

    if (set->cids[0].state != QUICLY_REMOTE_CID_UNAVAILABLE && set->cids[0].cid.len == 0) {
        /* if peer CID is zero-length, we can send packets to whatever address without the fear of correlation */
        path->dcid = 0;
        return 1;
    }
    /* find the unused entry with a smallest sequence number */
    for (size_t i = 0; i < PTLS_ELEMENTSOF(set->cids); ++i) {
        if (set->cids[i].state == QUICLY_REMOTE_CID_AVAILABLE &&
            (found == SIZE_MAX || set->cids[i].sequence < set->cids[found].sequence))
            found = i;
    }
    if (found == SIZE_MAX)
        return 0;

    set->cids[found].state = QUICLY_REMOTE_CID_IN_USE;
    path->dcid = set->cids[found].sequence;
    return 1;
}

static void schedule_path_cids_blocked(quicly_conn_t *conn, quicly_path_space_t *ps)
{
    uint64_t sequence = ps->remote_cid_set._largest_sequence_expected + 1 - conn_local_active_cid_limit(conn);
    if (ps->next_expected_cid_seq > sequence)
        sequence = ps->next_expected_cid_seq;

    if (ps->path_cids_blocked.sender == QUICLY_SENDER_STATE_NONE || ps->path_cids_blocked.sequence != sequence) {
        ps->path_cids_blocked.sender = QUICLY_SENDER_STATE_SEND;
        ps->path_cids_blocked.sequence = sequence;
        if (ps->path_id <= conn->super.remote.max_path_id)
            conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
    }
}

static void schedule_path_open_blocked(quicly_conn_t *conn)
{
    uint64_t max_path_id = conn->super.local.max_path_id < conn->super.remote.max_path_id ? conn->super.local.max_path_id
                                                                                          : conn->super.remote.max_path_id;
    if (max_path_id > QUICLY_MAX_MP_PATH_ID)
        max_path_id = QUICLY_MAX_MP_PATH_ID;

    size_t range_idx = 0;
    for (uint64_t pid = 1; pid <= max_path_id; ++pid) {
        pid = next_unicast_provisioning_id(conn, skip_abandoned_path_ids(conn, pid, &range_idx));
        if (pid > max_path_id)
            break;
        uint32_t path_id = (uint32_t)pid;
        if (path_id_is_abandoned(conn, path_id))
            continue;
        if (is_flexicast_ack_path(conn, path_id))
            continue;
        quicly_path_space_t *ps = find_path_space_by_id(conn, path_id);
        if (ps != NULL && ps->addrs[0] != NULL)
            continue;

        if (ps == NULL) {
#if QUICLY_HAVE_FLEXICAST
            if (quicly_is_client(conn) && quicly_flexicast_is_negotiated(conn))
                continue;
#endif
            size_t slot = find_free_path_space_slot(conn);
            if (slot != SIZE_MAX && alloc_path_space(conn, slot, path_id) == 0)
                ps = conn->path_spaces[slot];
        }
        if (ps != NULL)
            schedule_path_cids_blocked(conn, ps);
        return;
    }

    if (conn->super.remote.max_path_id <= conn->super.local.max_path_id &&
        (conn->egress.paths_blocked.sender == QUICLY_SENDER_STATE_NONE ||
         conn->egress.paths_blocked.max_path_id != conn->super.remote.max_path_id)) {
        conn->egress.paths_blocked.sender = QUICLY_SENDER_STATE_SEND;
        conn->egress.paths_blocked.max_path_id = conn->super.remote.max_path_id;
        conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
    }
#if QUICLY_HAVE_FLEXICAST
    /* server may have reserved flexicast IDs the client never bound; jump to remote limit in O(1) */
    if (quicly_is_client(conn) && quicly_flexicast_is_negotiated(conn) && conn->super.local.max_path_id != 0 &&
        conn->super.local.max_path_id < conn->super.remote.max_path_id && find_free_path_space_slot(conn) != SIZE_MAX) {
        uint64_t target =
            conn->super.remote.max_path_id > QUICLY_MAX_MP_PATH_ID ? QUICLY_MAX_MP_PATH_ID : conn->super.remote.max_path_id;
        if (target > conn->super.local.max_path_id) {
            conn->super.local.max_path_id = target;
            conn->egress.max_path_id = QUICLY_SENDER_STATE_SEND;
            if (multipath_is_ready(conn))
                conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
        }
    }
#endif
}

/**
 * data structure that is used during one call through quicly_send()
 */
struct st_quicly_send_context_t {
    /**
     * current encryption context
     */
    struct {
        struct st_quicly_cipher_context_t *cipher;
        uint8_t first_byte;
    } current;
    /**
     * packet under construction
     */
    struct {
        struct st_quicly_cipher_context_t *cipher;
        /**
         * points to the first byte of the target QUIC packet. It will not point to packet->octets.base[0] when the datagram
         * contains multiple QUIC packet.
         */
        uint8_t *first_byte_at;
        /**
         * if the target QUIC packet contains an ack-eliciting frame
         */
        uint8_t ack_eliciting : 1;
        /**
         * if the target datagram should be padded to full size
         */
        uint8_t full_size : 1;
        /**
         * when non-zero, the size to which a full-size datagram is padded instead of the path's current maximum
         */
        uint16_t full_size_value;
    } target;
    /**
     * output buffer into which list of datagrams is written
     */
    struct iovec *datagrams;
    /**
     * max number of datagrams that can be stored in |packets|
     */
    size_t max_datagrams;
    /**
     * number of datagrams currently stored in |packets|
     */
    size_t num_datagrams;
    /** capacity of current datagram, possibly limited by validation amplification credit */
    size_t datagram_capacity;
    /** suppress unbound stream emission when draining datagrams on a non-preferred path */
    uint8_t suppress_streams : 1;
    /** suppress emission of stream and datagram data */
    uint8_t maintenance_only : 1;
    /** only attempt to emit a due PMTUD probe */
    uint8_t pmtud_probe_only : 1;
    /** last ack-eliciting packet in the datagram being coalesced, awaiting its final UDP payload size. */
    quicly_sent_packet_t *pmtud_datagram_packet;
    /**
     * buffer in which packets are built
     */
    struct {
        /**
         * starting position of the current (or next) datagram
         */
        uint8_t *datagram;
        /**
         * end position of the payload buffer
         */
        uint8_t *end;
    } payload_buf;
    /**
     * Currently available window for sending (in bytes); the value becomes negative when the sender uses more space than permitted.
     * That happens because the sender operates at packet-level rather than byte-level.
     */
    ssize_t send_window;
    uint64_t send_window_min;
    uint64_t send_window_cap;
    unsigned restrict_sending : 1;
    /**
     * location where next frame should be written
     */
    uint8_t *dst;
    /**
     * end of the payload area, beyond which frames cannot be written
     */
    uint8_t *dst_end;
    /**
     * address at which payload starts
     */
    uint8_t *dst_payload_from;
    /**
     * flat address index to which we are sending
     */
    size_t path_index;
    /**
     * DCID to be used for the path
     */
    quicly_cid_t *dcid;
    /**
     * if `conn->egress.send_probe_at` should be recalculated
     */
    unsigned recalc_send_probe_at : 1;
    unsigned isolate_pulled_dgram_pkt : 1;
    uint64_t pkt_stream_frames_start;
    uint64_t pkt_dgram_frames_start;
    quicly_datagram_packetized_t pulled_dgrams[64];
    size_t num_pulled_dgrams;
};

static inline struct st_quicly_conn_path_t *get_send_path(quicly_conn_t *conn, quicly_send_context_t *s)
{
    return s != NULL ? get_path(conn, s->path_index) : get_path(conn, 0);
}

static void setup_send_window(quicly_conn_t *conn, struct st_quicly_conn_path_t *path, quicly_path_space_t *ps,
                              quicly_send_context_t *s, uint64_t min_bytes, int restrict_sending)
{
    uint64_t pacer_window = SIZE_MAX, amp_window = calc_amplification_limit_allowance(conn, path);
    if (ps->recovery->pacer != NULL) {
        quicly_cc_pacing_t p = get_pacing(ps);
        pacer_window = quicly_pacer_get_window_with_burst_limit(ps->recovery->pacer, conn->stash.now, p.bytes_per_msec,
                                                                ps->recovery->max_udp_payload_size, p.limit_burst);
    }
    s->send_window_min = min_bytes < amp_window ? min_bytes : amp_window;
    s->send_window_cap = restrict_sending ? 0 : (pacer_window < amp_window ? pacer_window : amp_window);
    s->restrict_sending = restrict_sending != 0;
    s->send_window = calc_send_window(conn, ps, min_bytes, amp_window, pacer_window, restrict_sending);
    conn->stash.cc_switched = 0;
}

static int has_send_window(quicly_conn_t *conn, quicly_send_context_t *s)
{
    /* a callback can replace the controller mid-batch; preserve any remaining probe allowance */
    if (conn->stash.cc_switched && s->send_window > 0) {
        struct st_quicly_conn_path_t *path = get_send_path(conn, s);
        setup_send_window(conn, path, path->path_space, s, s->send_window_min, s->restrict_sending);
    }
    return s->send_window > 0;
}

static quicly_error_t commit_send_packet(quicly_conn_t *conn, quicly_send_context_t *s, int coalesced)
{
    struct st_quicly_conn_path_t *path = get_send_path(conn, s);
    quicly_path_space_t *ps = path->path_space;
    size_t datagram_size, packet_bytes_in_flight;

    assert(s->target.cipher->aead != NULL);

    assert(s->dst != s->dst_payload_from);

    /* pad so that the pn + payload would be at least 4 bytes */
    while (s->dst - s->dst_payload_from < QUICLY_MAX_PN_SIZE - QUICLY_SEND_PN_SIZE)
        *s->dst++ = QUICLY_FRAME_TYPE_PADDING;

    if (!coalesced && s->target.full_size) {
        size_t full_size = s->datagram_capacity;
        if (s->target.full_size_value != 0 && s->target.full_size_value < full_size)
            full_size = s->target.full_size_value;
        assert(conn->super.ctx->allow_variable_datagram_sizes || s->num_datagrams == 0 ||
               s->datagrams[s->num_datagrams - 1].iov_len == full_size);
        const size_t max_size = full_size - QUICLY_AEAD_TAG_SIZE;
        assert(s->dst - s->payload_buf.datagram <= max_size);
        memset(s->dst, QUICLY_FRAME_TYPE_PADDING, s->payload_buf.datagram + max_size - s->dst);
        s->dst = s->payload_buf.datagram + max_size;
    }

    /* encode packet size, packet number, key-phase */
    if (QUICLY_PACKET_IS_LONG_HEADER(*s->target.first_byte_at)) {
        uint16_t length = s->dst - s->dst_payload_from + s->target.cipher->aead->algo->tag_size + QUICLY_SEND_PN_SIZE;
        /* length is always 2 bytes, see _do_prepare_packet */
        length |= 0x4000;
        quicly_encode16(s->dst_payload_from - QUICLY_SEND_PN_SIZE - 2, length);
        switch (*s->target.first_byte_at & QUICLY_PACKET_TYPE_BITMASK) {
        case QUICLY_PACKET_TYPE_INITIAL:
            conn->super.stats.num_packets.initial_sent++;
            break;
        case QUICLY_PACKET_TYPE_0RTT:
            if (conn->super.state < QUICLY_STATE_CLOSING && conn->ingress.receive_timestamps.max_per_ack != 0) {
                quicly_error_t ret;
                if ((ret = record_application_sent_pn(ps->recovery, ps->recovery->packet_number)) != 0)
                    return ret;
            }
            conn->super.stats.num_packets.zero_rtt_sent++;
            break;
        case QUICLY_PACKET_TYPE_HANDSHAKE:
            conn->super.stats.num_packets.handshake_sent++;
            break;
        }
    } else {
        if (conn->application->cipher.egress.packets_sent >= conn->application->cipher.egress.key_update_pn.next &&
            conn->stash.now >= conn->application->cipher.egress.key_update_pn.next_at) {
            int ret;
            if ((ret = update_1rtt_egress_key(conn)) != 0)
                return ret;
        }
        if (conn->super.state < QUICLY_STATE_CLOSING && conn->ingress.receive_timestamps.max_per_ack != 0) {
            quicly_error_t ret;
            if ((ret = record_application_sent_pn(ps->recovery, ps->recovery->packet_number)) != 0)
                return ret;
        }
        if ((conn->application->cipher.egress.key_phase & 1) != 0)
            *s->target.first_byte_at |= QUICLY_KEY_PHASE_BIT;
        if (ps->recovery->ecn.state == QUICLY_ECN_PROBING && ps->recovery->ecn.probing_started_at == INT64_MAX)
            ps->recovery->ecn.probing_started_at = conn->stash.now;
    }
    quicly_encode16(s->dst_payload_from - QUICLY_SEND_PN_SIZE, (uint16_t)ps->recovery->packet_number);

    if (conn->super.remote.transport_params.grease_quic_bit && !next_grease_quic_bit(conn->super.ctx->tls))
        *s->target.first_byte_at &= ~QUICLY_QUIC_BIT;

    /* encrypt the packet */
    s->dst += s->target.cipher->aead->algo->tag_size;
    datagram_size = s->dst - s->payload_buf.datagram;
    assert(datagram_size <= ps->recovery->max_udp_payload_size);

    ptls_aead_context_t *encrypt_aead = s->target.cipher->aead;
    uint32_t path_id = quicly_is_multipath(conn) && !QUICLY_PACKET_IS_LONG_HEADER(*s->target.first_byte_at) ? path->path_id : 0;
    if (path_id != 0 && encrypt_aead != NULL) {
        if (ps->recovery->egress_aead == NULL) {
            ptls_cipher_suite_t *cipher = ptls_get_cipher(conn->crypto.tls);
            ptls_aead_context_t *path_aead = NULL;
            int ret;
            if ((ret = setup_cipher(conn, QUICLY_EPOCH_1RTT, 1, NULL, &path_aead, cipher->aead, cipher->hash,
                                    conn->application->cipher.egress.secret)) != 0)
                return ret;
            xor_path_id_iv(path_aead, path_id);
            ps->recovery->egress_aead = path_aead;
        }
        encrypt_aead = ps->recovery->egress_aead;
    }
    size_t pkt_first_off = (size_t)(s->target.first_byte_at - s->payload_buf.datagram);
    size_t pkt_payload_off = (size_t)(s->dst_payload_from - s->payload_buf.datagram);
    size_t pkt_out_index = s->num_datagrams;
    conn->super.ctx->crypto_engine->encrypt_packet(conn->super.ctx->crypto_engine, conn, s->target.cipher->header_protection,
                                                   encrypt_aead, ptls_iovec_init(s->payload_buf.datagram, datagram_size),
                                                   pkt_first_off, pkt_payload_off, ps->recovery->packet_number, coalesced);

    /* update CC, commit sentmap */
    int on_promoted_path = s->path_index == 0 && !get_path(conn, 0)->initial;
    if (s->target.ack_eliciting) {
        packet_bytes_in_flight = s->dst - s->target.first_byte_at;
        s->send_window -= packet_bytes_in_flight;
        s->send_window_min = s->send_window_min > packet_bytes_in_flight ? s->send_window_min - packet_bytes_in_flight : 0;
    } else {
        packet_bytes_in_flight = 0;
    }
    int bbr_idle_send = 0;
    if (quicly_sentmap_is_open(&ps->recovery->loss.sentmap)) {
        if (packet_bytes_in_flight != 0 && ps->recovery->cc.type == &quicly_cc_type_bbr) {
            bbr_idle_send = quicly_bbr_restarting_from_idle(&ps->recovery->cc, ps->recovery->loss.sentmap.bytes_in_flight);
            quicly_error_t ret =
                quicly_bbr_record_packet(&ps->recovery->cc, &ps->recovery->loss.sentmap, (uint16_t)packet_bytes_in_flight,
                                         ps->recovery->packet_number, conn->stash.now_double, !has_application_egress_keys(conn));
            if (ret != 0)
                return ret;
        }
        ps->recovery->loss.sentmap._pending_packet->data.packet.packet_bytes = (uint16_t)(s->dst - s->target.first_byte_at);
        if (s->target.ack_eliciting) {
            ps->recovery->loss.sentmap._pending_packet->data.packet.ack_eliciting = 1;
            s->pmtud_datagram_packet = &ps->recovery->loss.sentmap._pending_packet->data.packet;
        }
        quicly_sentmap_commit(&ps->recovery->loss.sentmap, (uint16_t)packet_bytes_in_flight, on_promoted_path);
    }

    if (packet_bytes_in_flight != 0) {
        assert((s->path_index == 0 || quicly_is_multipath(conn)) && "CC governs path 0 and data is sent only on that path");
        uint32_t prev_cwnd = ps->recovery->cc.cwnd;
        ps->recovery->cc.type->cc_on_sent(&ps->recovery->cc, &ps->recovery->loss, (uint32_t)packet_bytes_in_flight,
                                          conn->stash.now);
        if (ps->recovery->cc.cwnd < prev_cwnd) {
            uint64_t rem_cwnd = ps->recovery->cc.cwnd > ps->recovery->loss.sentmap.bytes_in_flight
                                    ? ps->recovery->cc.cwnd - ps->recovery->loss.sentmap.bytes_in_flight
                                    : 0;
            /* preserve any remaining PTO or loss-probe allowance */
            if (rem_cwnd < s->send_window_min)
                rem_cwnd = s->send_window_min;
            if (s->send_window > 0 && (uint64_t)s->send_window > rem_cwnd)
                s->send_window = (ssize_t)rem_cwnd;
        }
        if (bbr_idle_send) {
            if (ps->recovery->cc.cwnd > prev_cwnd && s->send_window_cap > packet_bytes_in_flight) {
                uint64_t rem_cwnd = ps->recovery->cc.cwnd - packet_bytes_in_flight;
                uint64_t rem_cap = s->send_window_cap - packet_bytes_in_flight;
                ssize_t expanded = (ssize_t)(rem_cap < rem_cwnd ? rem_cap : rem_cwnd);
                if (expanded > s->send_window)
                    s->send_window = expanded;
            }
            log_bbr_event(conn, ps, QUICLY_BBR_LOG_IDLE_RESTART, ps->recovery->packet_number, 0);
        }
        if (ps->recovery->pacer != NULL)
            quicly_pacer_consume_window(ps->recovery->pacer, packet_bytes_in_flight);
    }

    QUICLY_PROBE(PACKET_SENT, conn, conn->stash.now, ps->recovery->packet_number, s->dst - s->target.first_byte_at,
                 get_epoch(*s->target.first_byte_at), !s->target.ack_eliciting);
    QUICLY_LOG_CONN(packet_sent, conn, {
        PTLS_LOG_ELEMENT_NUMBER(pn, ps->recovery->packet_number);
        PTLS_LOG_ELEMENT_NUMBER(len, s->dst - s->target.first_byte_at);
        PTLS_LOG_ELEMENT_NUMBER(packet_type, get_epoch(*s->target.first_byte_at));
        PTLS_LOG_ELEMENT_BOOL(ack_only, !s->target.ack_eliciting);
    });

    ++ps->recovery->packet_number;
    if (!QUICLY_PACKET_IS_LONG_HEADER(s->current.first_byte))
        ++conn->application->cipher.egress.packets_sent;
    ++conn->super.stats.num_packets.sent;
    ++ps->recovery->num_packets.sent;
    ps->recovery->num_packets.bytes_sent += (s->dst - s->target.first_byte_at);
    if (on_promoted_path)
        ++conn->super.stats.num_packets.sent_promoted_paths;

    if (!coalesced) {
        if (s->pmtud_datagram_packet != NULL) {
            s->pmtud_datagram_packet->pmtud_datagram_size = (uint16_t)datagram_size;
            s->pmtud_datagram_packet = NULL;
        }
        conn->super.stats.num_bytes.sent += datagram_size;
        path->bytes_sent += datagram_size;
        s->datagrams[s->num_datagrams++] = (struct iovec){.iov_base = s->payload_buf.datagram, .iov_len = datagram_size};
        s->payload_buf.datagram += datagram_size;
        s->target.cipher = NULL;
        s->target.first_byte_at = NULL;
    }

    if (s->num_pulled_dgrams != 0) {
        quicly_datagram_scheduler_t *dsched = conn->super.ctx->datagram_scheduler;
        uint8_t has_st = conn->super.stats.num_frames_sent.stream != s->pkt_stream_frames_start ? 1 : 0;
        uint64_t pkt_dgrams = conn->super.stats.num_frames_sent.datagram - s->pkt_dgram_frames_start;
        uint8_t has_other_dg = pkt_dgrams > s->num_pulled_dgrams ? 1 : 0;
        for (size_t i = 0; i < s->num_pulled_dgrams; ++i) {
            s->pulled_dgrams[i].packet_index = pkt_out_index;
            s->pulled_dgrams[i].first_byte_at = pkt_first_off;
            s->pulled_dgrams[i].payload_from = pkt_payload_off;
            s->pulled_dgrams[i].packet_len = datagram_size;
            s->pulled_dgrams[i].has_stream_frames = has_st;
            s->pulled_dgrams[i].has_other_datagram_frames = has_other_dg;
        }
        if (dsched != NULL && dsched->commit != NULL)
            dsched->commit(dsched, conn, s->path_index, s->pulled_dgrams, s->num_pulled_dgrams);
        s->num_pulled_dgrams = 0;
        s->isolate_pulled_dgram_pkt = 0;
    }

    /* insert PN gap if necessary, registering the PN to the ack queue so that we'd close the connection in the event of receiving
     * an ACK for that gap. */
    if (ps->recovery->packet_number >= ps->recovery->next_pn_to_skip && !QUICLY_PACKET_IS_LONG_HEADER(s->current.first_byte) &&
        conn->super.state < QUICLY_STATE_CLOSING) {
        quicly_error_t ret;
        if ((ret = quicly_sentmap_prepare(&ps->recovery->loss.sentmap, ps->recovery->packet_number, conn->stash.now_double,
                                          QUICLY_EPOCH_1RTT)) != 0)
            return ret;
        if (quicly_sentmap_allocate(&ps->recovery->loss.sentmap, on_invalid_ack) == NULL)
            return PTLS_ERROR_NO_MEMORY;
        ps->recovery->loss.sentmap._pending_packet->data.packet.skipped = 1;
        quicly_sentmap_commit(&ps->recovery->loss.sentmap, 0, 0);
        ++ps->recovery->packet_number;
        ps->recovery->next_pn_to_skip = calc_next_pn_to_skip(conn->super.ctx->tls, ps->recovery->packet_number,
                                                             ps->recovery->cc.cwnd, ps->recovery->max_udp_payload_size);
    }

    return 0;
}

static inline uint8_t *emit_cid(uint8_t *dst, const quicly_cid_t *cid)
{
    if (cid->len != 0) {
        memcpy(dst, cid->cid, cid->len);
        dst += cid->len;
    }
    return dst;
}

enum allocate_frame_type {
    ALLOCATE_FRAME_TYPE_NON_ACK_ELICITING,
    ALLOCATE_FRAME_TYPE_ACK_ELICITING,
    ALLOCATE_FRAME_TYPE_PATH_VALIDATION,
};

static int path_can_emit_ack_frequency(quicly_conn_t *conn, quicly_path_space_t *ps)
{
    if (!quicly_is_multipath(conn) || ps->recovery->loss.pto_count == 0)
        return 1;
    for (size_t i = 0; i < PTLS_ELEMENTSOF(conn->path_spaces); ++i) {
        quicly_path_space_t *other = conn->path_spaces[i];
        if (other != NULL && other != ps && other->recovery != NULL && other->recovery->loss.pto_count == 0 &&
            other->addrs[0] != NULL && !other->addrs[0]->abandoned && !other->addrs[0]->probe_only)
            return 0;
    }
    return 1;
}

static size_t calc_packet_overhead(quicly_conn_t *conn, const quicly_send_context_t *s)
{
    size_t overhead = 1 /* type */ + s->dcid->len + QUICLY_SEND_PN_SIZE + s->current.cipher->aead->algo->tag_size;
    if (QUICLY_PACKET_IS_LONG_HEADER(s->current.first_byte)) {
        overhead +=
            4 /* version */ + 1 /* dcid len */ + 1 /* scid len */ + conn->super.local.long_header_src_cid.len + 2 /* length */;
        if (s->current.first_byte == QUICLY_PACKET_TYPE_INITIAL)
            overhead += quicly_encodev_capacity(conn->token.len) + conn->token.len;
    }
    return overhead;
}

static quicly_error_t do_allocate_frame(quicly_conn_t *conn, quicly_send_context_t *s, size_t min_space,
                                        enum allocate_frame_type frame_type)
{
    struct st_quicly_conn_path_t *path = get_send_path(conn, s);
    quicly_path_space_t *ps = path->path_space;
    int coalescible;
    quicly_error_t ret;

    assert((s->current.first_byte & QUICLY_QUIC_BIT) != 0);

    /* allocate and setup the new packet if necessary */
    if (s->dst_end - s->dst < min_space || s->target.first_byte_at == NULL) {
        coalescible = 0;
    } else if (((*s->target.first_byte_at ^ s->current.first_byte) & QUICLY_PACKET_TYPE_BITMASK) != 0) {
        coalescible = QUICLY_PACKET_IS_LONG_HEADER(*s->target.first_byte_at);
    } else {
        /* an ACK may already be open when the scheduler switches controllers */
        if (conn->stash.cc_switched && frame_type == ALLOCATE_FRAME_TYPE_ACK_ELICITING && !has_send_window(conn, s))
            return QUICLY_ERROR_SENDBUF_FULL;
        goto TargetReady;
    }

    /* commit at the same time determining if we will coalesce the packets */
    if (s->target.first_byte_at != NULL) {
        if (coalescible) {
            size_t overhead = calc_packet_overhead(conn, s);
            size_t packet_min_space = QUICLY_MAX_PN_SIZE - QUICLY_SEND_PN_SIZE;
            if (packet_min_space < min_space)
                packet_min_space = min_space;
            if (overhead + packet_min_space > s->dst_end - s->dst)
                coalescible = 0;
        }
        /* close the packet under construction; pad non-terminal datagrams for GSO unless variable datagram sizes are enabled */
        if (!coalescible &&
            (!conn->super.ctx->allow_variable_datagram_sizes || QUICLY_PACKET_IS_INITIAL(s->payload_buf.datagram[0])))
            s->target.full_size = 1;
        int was_open = conn->super.state < QUICLY_STATE_CLOSING;
        if ((ret = commit_send_packet(conn, s, coalescible)) != 0)
            return ret;
        /* a DATAGRAM commit can close the connection and requeue expired controls; the 1-RTT packet ends the datagram, so return it
         * now and let the next send emit CONNECTION_CLOSE */
        if (was_open && conn->super.state >= QUICLY_STATE_CLOSING)
            return QUICLY_ERROR_SENDBUF_FULL;
    } else {
        coalescible = 0;
    }

    /* allocate packet */
    if (coalescible) {
        s->dst_end += s->target.cipher->aead->algo->tag_size; /* restore the AEAD tag size (tag size can differ bet. epochs) */
        s->target.cipher = s->current.cipher;
    } else {
        if (s->num_datagrams >= s->max_datagrams)
            return QUICLY_ERROR_SENDBUF_FULL;
        s->datagram_capacity = ps->recovery->max_udp_payload_size;
        /* a short validation datagram must be last in a GSO batch; ordinary sends still reserve configured size */
        if (!conn->super.ctx->allow_variable_datagram_sizes && s->num_datagrams != 0 &&
            s->datagrams[s->num_datagrams - 1].iov_len != s->datagram_capacity)
            return QUICLY_ERROR_SENDBUF_FULL;
        if (!path->initial || quicly_is_multipath(conn) || has_application_path_eligibility(conn)) {
            uint64_t allowance = calc_amplification_limit_allowance(conn, path);
            if (allowance < s->datagram_capacity) {
                if (frame_type != ALLOCATE_FRAME_TYPE_PATH_VALIDATION || QUICLY_PACKET_IS_LONG_HEADER(s->current.first_byte) ||
                    !path_can_send_validation(conn, s->path_index))
                    return QUICLY_ERROR_SENDBUF_FULL;
                s->datagram_capacity = allowance;
            }
        }
        if (frame_type == ALLOCATE_FRAME_TYPE_ACK_ELICITING && !has_send_window(conn, s))
            return QUICLY_ERROR_SENDBUF_FULL;
        if (s->payload_buf.end - s->payload_buf.datagram < s->datagram_capacity)
            return QUICLY_ERROR_SENDBUF_FULL;
        s->target.cipher = s->current.cipher;
        s->target.full_size = 0;
        s->target.full_size_value = 0;
        s->dst = s->payload_buf.datagram;
        s->dst_end = s->dst + s->datagram_capacity;
    }
    s->target.ack_eliciting = 0;

    QUICLY_PROBE(PACKET_PREPARE, conn, conn->stash.now, s->current.first_byte, QUICLY_PROBE_HEXDUMP(s->dcid->cid, s->dcid->len));
    QUICLY_LOG_CONN(packet_prepare, conn, {
        PTLS_LOG_ELEMENT_NUMBER(first_octet, s->current.first_byte);
        PTLS_LOG_ELEMENT_HEXDUMP(dcid, s->dcid->cid, s->dcid->len);
    });

    /* emit header */
    s->target.first_byte_at = s->dst;
    *s->dst++ = s->current.first_byte | 0x1 /* pnlen == 2 */;
    if (QUICLY_PACKET_IS_LONG_HEADER(s->current.first_byte)) {
        s->dst = quicly_encode32(s->dst, conn->super.version);
        *s->dst++ = s->dcid->len;
        s->dst = emit_cid(s->dst, s->dcid);
        *s->dst++ = conn->super.local.long_header_src_cid.len;
        s->dst = emit_cid(s->dst, &conn->super.local.long_header_src_cid);
        /* token */
        if (s->current.first_byte == QUICLY_PACKET_TYPE_INITIAL) {
            s->dst = quicly_encodev(s->dst, conn->token.len);
            if (conn->token.len != 0) {
                assert(s->dst_end - s->dst > conn->token.len);
                memcpy(s->dst, conn->token.base, conn->token.len);
                s->dst += conn->token.len;
            }
        }
        /* payload length is filled laterwards (see commit_send_packet) */
        *s->dst++ = 0;
        *s->dst++ = 0;
    } else {
        s->dst = emit_cid(s->dst, s->dcid);
    }
    s->dst += QUICLY_SEND_PN_SIZE; /* space for PN bits, filled in at commit time */
    s->dst_payload_from = s->dst;
    s->pkt_stream_frames_start = conn->super.stats.num_frames_sent.stream;
    s->pkt_dgram_frames_start = conn->super.stats.num_frames_sent.datagram;
    assert(s->target.cipher->aead != NULL);
    s->dst_end -= s->target.cipher->aead->algo->tag_size;
    assert(s->dst_end - s->dst >= QUICLY_MAX_PN_SIZE - QUICLY_SEND_PN_SIZE);

    if (conn->super.state < QUICLY_STATE_CLOSING) {
        /* register to sentmap */
        uint8_t ack_epoch = get_epoch(s->current.first_byte);
        if (ack_epoch == QUICLY_EPOCH_0RTT)
            ack_epoch = QUICLY_EPOCH_1RTT;
        if ((ret = quicly_sentmap_prepare(&ps->recovery->loss.sentmap, ps->recovery->packet_number, conn->stash.now_double,
                                          ack_epoch)) != 0)
            return ret;
        /* any healthy sending path can refresh the connection-wide ACK policy, including after path zero is abandoned */
        if (frame_type == ALLOCATE_FRAME_TYPE_ACK_ELICITING && conn->stash.now >= conn->egress.ack_frequency.update_at &&
            path_can_emit_ack_frequency(conn, ps) && s->dst_end - s->dst >= QUICLY_ACK_FREQUENCY_FRAME_CAPACITY + min_space) {
            assert(conn->super.remote.transport_params.min_ack_delay_usec != UINT64_MAX);
            if (conn->initial == NULL && conn->handshake == NULL) {
                uint32_t packet_tolerance = UINT32_MAX;
                uint64_t reordering_threshold = 0;
                size_t limit = quicly_is_multipath(conn) ? PTLS_ELEMENTSOF(conn->path_spaces) : 1;
                for (size_t i = 0; i < limit; ++i) {
                    quicly_path_space_t *cand_ps = conn->path_spaces[i];
                    if (cand_ps == NULL || cand_ps->addrs[0] == NULL || cand_ps->addrs[0]->abandoned ||
                        cand_ps->addrs[0]->probe_only ||
                        cand_ps->recovery->cc.num_loss_episodes < QUICLY_FIRST_ACK_FREQUENCY_LOSS_EPISODE)
                        continue;
                    uint32_t fraction_of_cwnd =
                        (uint32_t)((uint64_t)cand_ps->recovery->cc.cwnd * conn->super.ctx->ack_frequency / 1024);
                    if (fraction_of_cwnd >= cand_ps->recovery->max_udp_payload_size * 3) {
                        uint32_t cand_tolerance = fraction_of_cwnd / cand_ps->recovery->max_udp_payload_size;
                        if (cand_tolerance > QUICLY_MAX_PACKET_TOLERANCE)
                            cand_tolerance = QUICLY_MAX_PACKET_TOLERANCE;
                        if (cand_tolerance < packet_tolerance)
                            packet_tolerance = cand_tolerance;
                        if (cand_ps->recovery->loss.thresholds.use_packet_based)
                            reordering_threshold = QUICLY_LOSS_DEFAULT_PACKET_THRESHOLD;
                    }
                }
                if (packet_tolerance != UINT32_MAX) {
                    /* TODO: Discuss (and possibly test) the strategy for choosing max_ack_delay; note the chosen value should be
                     * passed to quicly_loss_detect_loss too. */
                    uint64_t max_ack_delay = conn->super.remote.transport_params.max_ack_delay * 1000;
                    /* TODO: Adjust the max_ack_delay we use for loss recovery to be consistent with this value */
                    s->dst = quicly_encode_ack_frequency_frame(s->dst, conn->egress.ack_frequency.sequence++, packet_tolerance,
                                                               max_ack_delay, reordering_threshold);
                    ++conn->super.stats.num_frames_sent.ack_frequency;
                }
            }
            ack_frequency_set_next_update_at(conn);
        }
    }

TargetReady:
    if (frame_type == ALLOCATE_FRAME_TYPE_ACK_ELICITING) {
        uint8_t ack_epoch = get_epoch(s->current.first_byte);
        if (ack_epoch == QUICLY_EPOCH_0RTT)
            ack_epoch = QUICLY_EPOCH_1RTT;
        s->target.ack_eliciting = 1;
        if (get_send_path(conn, s) == ps->addrs[0])
            ps->recovery->last_retransmittable_sent_at[ack_epoch] = conn->stash.now_double;
    }
    return 0;
}

static quicly_error_t allocate_ack_eliciting_frame(quicly_conn_t *conn, quicly_send_context_t *s, size_t min_space,
                                                   quicly_sent_t **sent, quicly_sent_acked_cb acked)
{
    quicly_path_space_t *ps = get_send_path(conn, s)->path_space;
    quicly_error_t ret;

    if ((ret = do_allocate_frame(conn, s, min_space, ALLOCATE_FRAME_TYPE_ACK_ELICITING)) != 0)
        return ret;
    if ((*sent = quicly_sentmap_allocate(&ps->recovery->loss.sentmap, acked)) == NULL)
        return PTLS_ERROR_NO_MEMORY;

    return ret;
}

static quicly_error_t send_ack(quicly_conn_t *conn, struct st_quicly_pn_space_t *space, uint32_t path_id, int use_path_ack,
                               quicly_send_context_t *s)
{
    quicly_path_space_t *ps = get_send_path(conn, s)->path_space;
    uint64_t ack_delay;
    size_t ack_capacity;
    quicly_error_t ret;

    if (space->ack_queue.num_ranges == 0)
        return 0;

    /* calc ack_delay */
    if (space->largest_pn_received_at < conn->stash.now_double) {
        ack_delay = (uint64_t)((conn->stash.now_double - space->largest_pn_received_at) * 1000) >> QUICLY_LOCAL_ACK_DELAY_EXPONENT;
    } else {
        ack_delay = 0;
    }

    quicly_path_space_t *ack_ps = conn->application != NULL && conn->application->one_rtt_writable &&
                                          conn->super.remote.transport_params.max_receive_timestamps_per_ack != 0
                                      ? find_path_space_by_id(conn, path_id)
                                      : NULL;
    int use_receive_timestamps = ack_ps != NULL && ack_ps->recovery != NULL && space == ack_ps->recovery->pn_space;
    quicly_receive_timestamp_t ts_linear[QUICLY_MAX_RECEIVE_TIMESTAMPS];
    size_t num_ts = 0;
    if (use_receive_timestamps) {
        quicly_path_recovery_t *ack_rec = ack_ps->recovery;
        num_ts = ack_rec->receive_timestamps.count;
        for (size_t i = 0; i < num_ts; ++i) {
            size_t idx = (ack_rec->receive_timestamps.head + i) % ack_rec->receive_timestamps.cap;
            ts_linear[i] = ack_rec->receive_timestamps.buf[idx];
        }
    }

Emit: /* emit an ACK frame */
    if (use_receive_timestamps) {
        ack_capacity =
            use_path_ack ? QUICLY_PATH_ACK_RECEIVE_TIMESTAMPS_FRAME_CAPACITY : QUICLY_ACK_RECEIVE_TIMESTAMPS_FRAME_CAPACITY;
    } else {
        ack_capacity = use_path_ack ? QUICLY_PATH_ACK_FRAME_CAPACITY : QUICLY_ACK_FRAME_CAPACITY;
    }
    if ((ret = do_allocate_frame(conn, s, ack_capacity, ALLOCATE_FRAME_TYPE_NON_ACK_ELICITING)) != 0)
        return ret;
    uint8_t *dst = s->dst;
    if (use_receive_timestamps) {
        if (use_path_ack) {
            dst = quicly_encode_path_ack_receive_timestamps_frame(
                dst, s->dst_end, path_id, &space->ack_queue, space->ecn_counts, ack_delay, ts_linear, num_ts,
                conn->super.remote.transport_params.max_receive_timestamps_per_ack,
                conn->super.remote.transport_params.receive_timestamps_exponent);
        } else {
            dst = quicly_encode_ack_receive_timestamps_frame(dst, s->dst_end, &space->ack_queue, space->ecn_counts, ack_delay,
                                                             ts_linear, num_ts,
                                                             conn->super.remote.transport_params.max_receive_timestamps_per_ack,
                                                             conn->super.remote.transport_params.receive_timestamps_exponent);
        }
    } else if (use_path_ack) {
        dst = quicly_encode_path_ack_frame(dst, s->dst_end, path_id, &space->ack_queue, space->ecn_counts, ack_delay);
    } else {
        dst = quicly_encode_ack_frame(dst, s->dst_end, &space->ack_queue, space->ecn_counts, ack_delay);
    }

    /* when there's no space, retry with a new MTU-sized packet */
    if (dst == NULL) {
        /* [rare case] A coalesced packet might not have enough space to hold only an ACK. If so, pad it, as that's easier than
         * rolling back. */
        if (s->dst == s->dst_payload_from) {
            assert(s->target.first_byte_at != s->payload_buf.datagram);
            *s->dst++ = QUICLY_FRAME_TYPE_PADDING;
        }
        s->target.full_size = 1;
        if ((ret = commit_send_packet(conn, s, 0)) != 0)
            return ret;
        goto Emit;
    }

    if (use_receive_timestamps) {
        ack_ps->recovery->receive_timestamps.head = 0;
        ack_ps->recovery->receive_timestamps.count = 0;
        if (use_path_ack)
            ++conn->super.stats.num_frames_sent.path_ack_receive_timestamps;
        else
            ++conn->super.stats.num_frames_sent.ack_receive_timestamps;
    } else if (use_path_ack) {
        ++conn->super.stats.num_frames_sent.path_ack;
    } else {
        ++conn->super.stats.num_frames_sent.ack;
    }
    QUICLY_PROBE(ACK_SEND, conn, conn->stash.now, space->ack_queue.ranges[space->ack_queue.num_ranges - 1].end - 1, ack_delay);
    QUICLY_LOG_CONN(ack_send, conn, {
        PTLS_LOG_ELEMENT_NUMBER(largest_acked, space->ack_queue.ranges[space->ack_queue.num_ranges - 1].end - 1);
        PTLS_LOG_ELEMENT_NUMBER(ack_delay, ack_delay);
    });

    /* when there are no less than QUICLY_NUM_ACK_BLOCKS_TO_INDUCE_ACKACK (8) gaps, bundle PING once every 4 packets being sent */
    if (space->ack_queue.num_ranges >= QUICLY_NUM_ACK_BLOCKS_TO_INDUCE_ACKACK && ps->recovery->packet_number % 4 == 0 &&
        dst < s->dst_end) {
        *dst++ = QUICLY_FRAME_TYPE_PING;
        ++conn->super.stats.num_frames_sent.ping;
        QUICLY_PROBE(PING_SEND, conn, conn->stash.now);
        QUICLY_LOG_CONN(ping_send, conn, {});
    }

    s->dst = dst;

    { /* save what's inflight */
        size_t range_index = 0;
        while (range_index < space->ack_queue.num_ranges) {
            quicly_sent_t *sent;
            struct st_quicly_sent_ack_additional_t *additional, *additional_end;
            /* allocate */
            if ((sent = quicly_sentmap_allocate(&ps->recovery->loss.sentmap, on_ack_ack_ranges8)) == NULL)
                return PTLS_ERROR_NO_MEMORY;
            /* store the first range, as well as preparing references to the additional slots */
            sent->data.ack.start = space->ack_queue.ranges[range_index].start;
            uint64_t length = space->ack_queue.ranges[range_index].end - space->ack_queue.ranges[range_index].start;
            if (length <= UINT8_MAX) {
                sent->data.ack.ranges8.path_id = path_id;
                sent->data.ack.ranges8.start_length = length;
                additional = sent->data.ack.ranges8.additional;
                additional_end = additional + PTLS_ELEMENTSOF(sent->data.ack.ranges8.additional);
            } else {
                sent->acked = on_ack_ack_ranges64;
                sent->data.ack.ranges64.path_id = path_id;
                sent->data.ack.ranges64.start_length = length;
                additional = sent->data.ack.ranges64.additional;
                additional_end = additional + PTLS_ELEMENTSOF(sent->data.ack.ranges64.additional);
            }
            /* store additional ranges, if possible */
            for (++range_index; range_index < space->ack_queue.num_ranges && additional < additional_end;
                 ++range_index, ++additional) {
                uint64_t gap = space->ack_queue.ranges[range_index].start - space->ack_queue.ranges[range_index - 1].end;
                uint64_t length = space->ack_queue.ranges[range_index].end - space->ack_queue.ranges[range_index].start;
                if (gap > UINT8_MAX || length > UINT8_MAX)
                    break;
                additional->gap = gap;
                additional->length = length;
            }
            /* additional list is zero-terminated, if not full */
            if (additional < additional_end)
                additional->gap = 0;
        }
    }

    space->unacked_count = 0;
    space->send_ack_at = INT64_MAX;
    update_smallest_unreported_missing_on_send_ack(&space->ack_queue, &space->largest_acked_unacked,
                                                   &space->smallest_unreported_missing, space->reordering_threshold);
    return ret;
}

static quicly_error_t prepare_stream_state_sender(quicly_stream_t *stream, quicly_sender_state_t *sender, quicly_send_context_t *s,
                                                  size_t min_space, quicly_sent_acked_cb ack_cb)
{
    quicly_sent_t *sent;
    quicly_error_t ret;

    if ((ret = allocate_ack_eliciting_frame(stream->conn, s, min_space, &sent, ack_cb)) != 0)
        return ret;
    sent->data.stream_state_sender.stream_id = stream->stream_id;
    *sender = QUICLY_SENDER_STATE_UNACKED;

    return 0;
}

static quicly_error_t send_reset_stream(quicly_stream_t *stream, quicly_send_context_t *s)
{
    quicly_sent_t *sent;
    quicly_error_t ret;

    if ((ret = allocate_ack_eliciting_frame(stream->conn, s, QUICLY_RST_FRAME_CAPACITY, &sent, on_ack_stream)) != 0)
        return ret;
    s->dst = quicly_encode_reset_stream_frame(s->dst, stream->stream_id, stream->sendstate.app_error_code,
                                              stream->sendstate.final_size, stream->sendstate.reliable_size);

    if (stream->sendstate.reliable_size == 0) {
        ++stream->conn->super.stats.num_frames_sent.reset_stream;
        QUICLY_PROBE(RESET_STREAM_SEND, stream->conn, stream->conn->stash.now, stream->stream_id, stream->sendstate.app_error_code,
                     stream->sendstate.final_size);
        QUICLY_LOG_CONN(reset_stream_send, stream->conn, {
            PTLS_LOG_ELEMENT_NUMBER(stream_id, stream->stream_id);
            PTLS_LOG_ELEMENT_NUMBER(error_code, stream->sendstate.app_error_code);
            PTLS_LOG_ELEMENT_NUMBER(final_size, stream->sendstate.final_size);
        });
    } else {
        ++stream->conn->super.stats.num_frames_sent.reset_stream_at;
        QUICLY_PROBE(RESET_STREAM_AT_SEND, stream->conn, stream->conn->stash.now, stream->stream_id,
                     stream->sendstate.app_error_code, stream->sendstate.final_size, stream->sendstate.reliable_size);
        QUICLY_LOG_CONN(reset_stream_at_send, stream->conn, {
            PTLS_LOG_ELEMENT_NUMBER(stream_id, stream->stream_id);
            PTLS_LOG_ELEMENT_NUMBER(error_code, stream->sendstate.app_error_code);
            PTLS_LOG_ELEMENT_NUMBER(final_size, stream->sendstate.final_size);
            PTLS_LOG_ELEMENT_NUMBER(reliable_size, stream->sendstate.reliable_size);
        });
    }

    stream->sendstate.eos_state = QUICLY_SENDSTATE_EOS_STATE_INFLIGHT;

    /* setup sentmap; the frame carries no stream data, hence the empty range */
    sent->data.stream.stream_id = stream->stream_id;
    sent->data.stream.args.start = stream->sendstate.final_size;
    sent->data.stream.args.end = stream->sendstate.final_size;
    sent->data.stream.args.eos_type =
        stream->sendstate.reliable_size != 0 ? QUICLY_SENDSTATE_EOS_TYPE_RESET_AT : QUICLY_SENDSTATE_EOS_TYPE_RESET;

    return 0;
}

static quicly_error_t send_control_frames_of_stream(quicly_stream_t *stream, quicly_send_context_t *s)
{
    quicly_error_t ret;

    /* send STOP_SENDING if necessary */
    if (stream->_send_aux.stop_sending.sender_state == QUICLY_SENDER_STATE_SEND) {
        /* FIXME also send an empty STREAM frame */
        if ((ret = prepare_stream_state_sender(stream, &stream->_send_aux.stop_sending.sender_state, s,
                                               QUICLY_STOP_SENDING_FRAME_CAPACITY, on_ack_stop_sending)) != 0)
            return ret;
        s->dst = quicly_encode_stop_sending_frame(s->dst, stream->stream_id, stream->_send_aux.stop_sending.error_code);
        ++stream->conn->super.stats.num_frames_sent.stop_sending;
        QUICLY_PROBE(STOP_SENDING_SEND, stream->conn, stream->conn->stash.now, stream->stream_id,
                     stream->_send_aux.stop_sending.error_code);
        QUICLY_LOG_CONN(stop_sending_send, stream->conn, {
            PTLS_LOG_ELEMENT_NUMBER(stream_id, stream->stream_id);
            PTLS_LOG_ELEMENT_NUMBER(error_code, stream->_send_aux.stop_sending.error_code);
        });
    }

    /* send MAX_STREAM_DATA if necessary */
    if (should_send_max_stream_data(stream)) {
        uint64_t new_value = stream->recvstate.data_off + stream->_recv_aux.window;
        /* the receive window might have been lowered after a greater limit was advertised, in which case that limit is resent */
        if (new_value < (uint64_t)stream->_send_aux.max_stream_data_sender.committed)
            new_value = stream->_send_aux.max_stream_data_sender.committed;
        quicly_sent_t *sent;
        /* prepare */
        if ((ret = allocate_ack_eliciting_frame(stream->conn, s, QUICLY_MAX_STREAM_DATA_FRAME_CAPACITY, &sent,
                                                on_ack_max_stream_data)) != 0)
            return ret;
        /* send */
        s->dst = quicly_encode_max_stream_data_frame(s->dst, stream->stream_id, new_value);
        /* register ack */
        sent->data.max_stream_data.stream_id = stream->stream_id;
        quicly_maxsender_record(&stream->_send_aux.max_stream_data_sender, new_value, &sent->data.max_stream_data.args);
        /* update stats */
        ++stream->conn->super.stats.num_frames_sent.max_stream_data;
        QUICLY_PROBE(MAX_STREAM_DATA_SEND, stream->conn, stream->conn->stash.now, stream, new_value);
        QUICLY_LOG_CONN(max_stream_data_send, stream->conn, {
            PTLS_LOG_ELEMENT_NUMBER(stream_id, stream->stream_id);
            PTLS_LOG_ELEMENT_NUMBER(maximum, new_value);
        });
    }

    /* send RESET_STREAM if necessary; a RESET_STREAM_AT goes out through the scheduler instead, as its Final Size is subject to
     * flow control and it is to be retransmitted along with the stream data below the Reliable Size */
    if (quicly_sendstate_eos_type(&stream->sendstate) == QUICLY_SENDSTATE_EOS_TYPE_RESET &&
        stream->sendstate.eos_state == QUICLY_SENDSTATE_EOS_STATE_UNSENT) {
        if ((ret = send_reset_stream(stream, s)) != 0)
            return ret;
    }

    /* send STREAM_DATA_BLOCKED if necessary */
    if (stream->_send_aux.blocked == QUICLY_SENDER_STATE_SEND) {
        quicly_sent_t *sent;
        if ((ret = allocate_ack_eliciting_frame(stream->conn, s, QUICLY_STREAM_DATA_BLOCKED_FRAME_CAPACITY, &sent,
                                                on_ack_stream_data_blocked_frame)) != 0)
            return ret;
        uint64_t offset = stream->_send_aux.max_stream_data;
        sent->data.stream_data_blocked.stream_id = stream->stream_id;
        sent->data.stream_data_blocked.offset = offset;
        s->dst = quicly_encode_stream_data_blocked_frame(s->dst, stream->stream_id, offset);
        stream->_send_aux.blocked = QUICLY_SENDER_STATE_UNACKED;
        ++stream->conn->super.stats.num_frames_sent.stream_data_blocked;
        QUICLY_PROBE(STREAM_DATA_BLOCKED_SEND, stream->conn, stream->conn->stash.now, stream->stream_id, offset);
        QUICLY_LOG_CONN(stream_data_blocked_send, stream->conn, {
            PTLS_LOG_ELEMENT_NUMBER(stream_id, stream->stream_id);
            PTLS_LOG_ELEMENT_NUMBER(maximum, offset);
        });
    }

    return 0;
}

static quicly_error_t send_stream_control_frames(quicly_conn_t *conn, quicly_send_context_t *s)
{
    quicly_error_t ret = 0;

    while (s->num_datagrams != s->max_datagrams && quicly_linklist_is_linked(&conn->egress.pending_streams.control)) {
        quicly_stream_t *stream =
            (void *)((char *)conn->egress.pending_streams.control.next - offsetof(quicly_stream_t, _send_aux.pending_link.control));
        if ((ret = send_control_frames_of_stream(stream, s)) != 0)
            goto Exit;
        quicly_linklist_unlink(&stream->_send_aux.pending_link.control);
    }

Exit:
    return ret;
}

int quicly_is_blocked(quicly_conn_t *conn)
{
    if (conn->egress.max_data.sent < conn->egress.max_data.permitted)
        return 0;

    /* schedule the transmission of DATA_BLOCKED frame, if it's new information */
    if (conn->egress.data_blocked == QUICLY_SENDER_STATE_NONE) {
        conn->egress.data_blocked = QUICLY_SENDER_STATE_SEND;
        conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
    }

    return 1;
}

int quicly_stream_can_send(quicly_stream_t *stream, int at_stream_level)
{
    /* Locally initiated streams can be retained while an incompatible version negotiation restarts the connection, but they must
     * not emit frames until the new peer's stream limit permits their stream IDs. */
    if (stream->streams_blocked)
        return 0;

    if (stream->sendstate.pending.num_ranges == 0) {
        if (quicly_sendstate_is_open(&stream->sendstate) || stream->sendstate.eos_state != QUICLY_SENDSTATE_EOS_STATE_UNSENT)
            return 0;
        /* an ordinary RESET_STREAM is emitted as stream-level control information rather than through the scheduler */
        if (quicly_sendstate_eos_type(&stream->sendstate) == QUICLY_SENDSTATE_EOS_TYPE_RESET)
            return 0;
        /* FIN or a reliable reset is the only thing that can possibly be sent, and as all data up to the final size has been
         * sent, neither is blocked by flow control. */
        assert(stream->sendstate.size_inflight == stream->sendstate.final_size &&
               stream->sendstate.final_size <= stream->_send_aux.max_stream_data);
        return 1;
    }

    /* return if flow is capped neither by MAX_STREAM_DATA nor (in case we are hitting connection-level flow control) by the number
     * of bytes we've already sent */
    uint64_t blocked_at = at_stream_level ? stream->_send_aux.max_stream_data : stream->sendstate.size_inflight;
    if (stream->sendstate.pending.ranges[0].start < blocked_at)
        return 1;

    /* if known to be blocked at stream-level, schedule the emission of STREAM_DATA_BLOCKED frame */
    if (at_stream_level && stream->_send_aux.blocked == QUICLY_SENDER_STATE_NONE) {
        stream->_send_aux.blocked = QUICLY_SENDER_STATE_SEND;
        sched_stream_control(stream);
    }

    return 0;
}

int quicly_can_send_data(quicly_conn_t *conn, quicly_send_context_t *s)
{
    if (conn->super.state >= QUICLY_STATE_CLOSING || s->num_datagrams >= s->max_datagrams)
        return 0;
    quicly_path_space_t *ps = conn->egress.sending_ps;
    if (ps != NULL && (ps->abandon_deferred || (ps->addrs[0] != NULL && ps->addrs[0]->abandoned)))
        return 0;
    return 1;
}

/**
 * If necessary, changes the frame representation from one without length field to one that has if necessary. Or, as an alternative,
 * prepends PADDING frames. Upon return, `dst` points to the end of the frame being built. `*len`, `*wrote_all`, `*frame_type_at`
 * are also updated reflecting their values post-adjustment.
 */
static inline void adjust_stream_frame_layout(uint8_t **dst, uint8_t *const dst_end, size_t *len, int *wrote_all,
                                              uint8_t **frame_at)
{
    size_t space_left = (dst_end - *dst) - *len, len_of_len = quicly_encodev_capacity(*len);

    if (**frame_at == QUICLY_FRAME_TYPE_CRYPTO) {
        /* CRYPTO frame: adjust payload length to make space for the length field, if necessary. The payload is shortened to the
         * largest length that fits in the space along with its length field. */
        if (space_left < len_of_len) {
            size_t space = dst_end - *dst;
            *len = space - quicly_encodev_capacity(space - 1);
            len_of_len = quicly_encodev_capacity(*len);
            *wrote_all = 0;
        }
    } else {
        /* STREAM frame: insert length if space can be left for more frames. Otherwise, retain STREAM frame header omitting the
         * length field, prepending PADDING if necessary. */
        if (space_left <= len_of_len) {
            if (space_left != 0) {
                memmove(*frame_at + space_left, *frame_at, *dst + *len - *frame_at);
                memset(*frame_at, QUICLY_FRAME_TYPE_PADDING, space_left);
                *dst += space_left;
                *frame_at += space_left;
            }
            *dst += *len;
            return;
        }
        **frame_at |= QUICLY_FRAME_TYPE_STREAM_BIT_LEN;
    }

    /* insert length before payload of `*len` bytes */
    memmove(*dst + len_of_len, *dst, *len);
    *dst = quicly_encodev(*dst, *len);
    *dst += *len;
}

quicly_error_t quicly_send_stream(quicly_stream_t *stream, quicly_send_context_t *s)
{
    uint64_t off;
    quicly_sent_t *sent;
    uint8_t *dst; /* this pointer points to the current write position within the frame being built, while `s->dst` points to the
                   * beginning of the frame. */
    size_t len;
    int wrote_all, is_fin;
    quicly_error_t ret;

    /* determine the offset from where to send; dispatch if RESET_STREAM_AT is to be sent */
    if (stream->sendstate.pending.num_ranges > 0) {
        off = stream->sendstate.pending.ranges[0].start;
    } else {
        assert(!quicly_sendstate_is_open(&stream->sendstate) && stream->sendstate.eos_state == QUICLY_SENDSTATE_EOS_STATE_UNSENT);
        if (stream->sendstate.app_error_code != UINT64_MAX) {
            assert(stream->sendstate.reliable_size != 0 &&
                   "quicly_send_stream does not send immediate resets; consult quicly_stream_can_send");
            return send_reset_stream(stream, s);
        }
        off = stream->sendstate.final_size;
    }

    /* write frame type, stream_id and offset, calculate capacity (and store that in `len`) */
    if (stream->stream_id < 0) {
        if ((ret = allocate_ack_eliciting_frame(stream->conn, s,
                                                1 + quicly_encodev_capacity(off) + 2 /* type + offset + len + 1-byte payload */,
                                                &sent, on_ack_noop)) != 0)
            return ret;
        dst = s->dst;
        *dst++ = QUICLY_FRAME_TYPE_CRYPTO;
        dst = quicly_encodev(dst, off);
        len = s->dst_end - dst;
    } else {
        uint8_t header[18], *hp = header + 1;
        hp = quicly_encodev(hp, stream->stream_id);
        if (off != 0) {
            header[0] = QUICLY_FRAME_TYPE_STREAM_BASE | QUICLY_FRAME_TYPE_STREAM_BIT_OFF;
            hp = quicly_encodev(hp, off);
        } else {
            header[0] = QUICLY_FRAME_TYPE_STREAM_BASE;
        }
        if (off == stream->sendstate.final_size) {
            assert(!quicly_sendstate_is_open(&stream->sendstate));
            /* special case for emitting FIN only */
            header[0] |= QUICLY_FRAME_TYPE_STREAM_BIT_FIN;
            if ((ret = allocate_ack_eliciting_frame(stream->conn, s, hp - header, &sent, on_ack_noop)) != 0)
                return ret;
            if (hp - header != s->dst_end - s->dst) {
                header[0] |= QUICLY_FRAME_TYPE_STREAM_BIT_LEN;
                *hp++ = 0; /* empty length */
            }
            memcpy(s->dst, header, hp - header);
            s->dst += hp - header;
            len = 0;
            wrote_all = 1;
            is_fin = 1;
            goto UpdateState;
        }
        if ((ret = allocate_ack_eliciting_frame(stream->conn, s, hp - header + 1, &sent, on_ack_noop)) != 0)
            return ret;
        dst = s->dst;
        memcpy(dst, header, hp - header);
        dst += hp - header;
        len = s->dst_end - dst;
        /* cap by max_stream_data */
        if (off + len > stream->_send_aux.max_stream_data)
            len = stream->_send_aux.max_stream_data - off;
        /* cap by max_data */
        if (off + len > stream->sendstate.size_inflight) {
            uint64_t new_bytes = off + len - stream->sendstate.size_inflight;
            if (new_bytes > stream->conn->egress.max_data.permitted - stream->conn->egress.max_data.sent) {
                size_t max_stream_data =
                    stream->sendstate.size_inflight + stream->conn->egress.max_data.permitted - stream->conn->egress.max_data.sent;
                len = max_stream_data - off;
            }
        }
    }
    { /* cap len to the current range */
        uint64_t range_capacity = stream->sendstate.pending.ranges[0].end - off;
        if (len > range_capacity)
            len = range_capacity;
    }

    /* Write payload, adjusting len to actual size. Note that `on_send_emit` might fail (e.g., when underlying pread(2) fails), in
     * which case the application resets the stream. If that happens, we return immediately without updating state. */
    assert(len != 0);
    size_t emit_off = (size_t)(off - stream->sendstate.acked.ranges[0].end);
    QUICLY_PROBE(STREAM_ON_SEND_EMIT, stream->conn, stream->conn->stash.now, stream, emit_off, len);
    QUICLY_LOG_CONN(stream_on_send_emit, stream->conn, {
        PTLS_LOG_ELEMENT_NUMBER(stream_id, stream->stream_id);
        PTLS_LOG_ELEMENT_NUMBER(off, off);
        PTLS_LOG_ELEMENT_NUMBER(capacity, len);
    });
    stream->callbacks->on_send_emit(stream, emit_off, dst, &len, &wrote_all);
    if (quicly_sendstate_eos_type(&stream->sendstate) == QUICLY_SENDSTATE_EOS_TYPE_RESET) {
        /* the application may reset the stream from within the callback; if it did, the partially built STREAM frame is dropped. */
        sent->acked = on_ack_noop;
        return 0;
    }
    assert(len != 0);

    adjust_stream_frame_layout(&dst, s->dst_end, &len, &wrote_all, &s->dst);

    /* bundle FIN if the frame reaches the end of the stream; a reset goes out on its own, in the next invocation */
    if (off + len == stream->sendstate.final_size && stream->sendstate.app_error_code == UINT64_MAX) {
        assert(s->dst != NULL);
        is_fin = 1;
        *s->dst |= QUICLY_FRAME_TYPE_STREAM_BIT_FIN;
    } else {
        is_fin = 0;
    }

    /* update s->dst now that frame construction is complete */
    s->dst = dst;

UpdateState:
    if (stream->stream_id < 0) {
        ++stream->conn->super.stats.num_frames_sent.crypto;
    } else {
        ++stream->conn->super.stats.num_frames_sent.stream;
    }
    stream->conn->super.stats.num_bytes.stream_data_sent += len;
    if (off < stream->sendstate.size_inflight)
        stream->conn->super.stats.num_bytes.stream_data_resent +=
            (stream->sendstate.size_inflight < off + len ? stream->sendstate.size_inflight : off + len) - off;
    QUICLY_PROBE(STREAM_SEND, stream->conn, stream->conn->stash.now, stream, off, s->dst - len, len, is_fin, wrote_all);
    QUICLY_LOG_CONN(stream_send, stream->conn, {
        PTLS_LOG_ELEMENT_NUMBER(stream_id, stream->stream_id);
        PTLS_LOG_ELEMENT_NUMBER(off, off);
        PTLS_LOG_APPDATA_ELEMENT_HEXDUMP(data, s->dst - len, len);
        PTLS_LOG_ELEMENT_BOOL(is_fin, is_fin);
        PTLS_LOG_ELEMENT_BOOL(wrote_all, wrote_all);
    });

    QUICLY_PROBE(QUICTRACE_SEND_STREAM, stream->conn, stream->conn->stash.now, stream, off, len, is_fin);
    /* update sendstate (and also MAX_DATA counter) */
    if (stream->sendstate.size_inflight < off + len) {
        if (stream->stream_id >= 0)
            stream->conn->egress.max_data.sent += off + len - stream->sendstate.size_inflight;
        stream->sendstate.size_inflight = off + len;
    }
    if (len != 0 && (ret = quicly_ranges_subtract(&stream->sendstate.pending, off, off + len)) != 0)
        return ret;
    if (is_fin)
        stream->sendstate.eos_state = QUICLY_SENDSTATE_EOS_STATE_INFLIGHT;
    if (wrote_all) {
        if ((ret = quicly_ranges_subtract(&stream->sendstate.pending, stream->sendstate.size_inflight, UINT64_MAX)) != 0)
            return ret;
    }

    /* setup sentmap */
    sent->data.stream.stream_id = stream->stream_id;
    sent->data.stream.args.start = off;
    sent->data.stream.args.end = off + len;
    sent->data.stream.args.eos_type = is_fin ? QUICLY_SENDSTATE_EOS_TYPE_FIN : QUICLY_SENDSTATE_EOS_TYPE_NONE;
    sent->acked = on_ack_stream;

    return 0;
}

quicly_error_t discard_sentmap_by_epoch(quicly_conn_t *conn, unsigned ack_epochs)
{
    size_t max_ps = quicly_is_multipath(conn) ? PTLS_ELEMENTSOF(conn->path_spaces) : 1;
    for (size_t p = 0; p < max_ps; ++p) {
        quicly_path_space_t *ps = conn->path_spaces[p];
        if (ps == NULL || ps->recovery == NULL)
            continue;
        quicly_error_t ret = update_path_sentmap(conn, ps, QUICLY_SENTMAP_EVENT_EXPIRED, ack_epochs, NULL,
                                                 conn->super.state >= QUICLY_STATE_CLOSING);
        if (ret != 0)
            return ret;
        for (size_t epoch = 0; epoch != QUICLY_NUM_EPOCHS; ++epoch)
            if ((ack_epochs & (1u << epoch)) != 0)
                ps->recovery->last_retransmittable_sent_at[epoch] = INFINITY;
        if ((ack_epochs & (1u << QUICLY_EPOCH_1RTT)) != 0) {
            quicly_ranges_clear(&ps->recovery->sent_pns);
            ps->recovery->first_sent_pn = UINT64_MAX;
            ps->recovery->sent_pns_pruned_below = 0;
        }
    }
    return 0;
}

/**
 * Mark frames of given epoch as pending, until `*bytes_to_mark` becomes zero.
 */
static quicly_error_t mark_frames_on_pto(quicly_conn_t *conn, quicly_path_space_t *ps, uint8_t ack_epoch, size_t *bytes_to_mark)
{
    return update_path_sentmap(conn, ps, QUICLY_SENTMAP_EVENT_PTO, 1u << ack_epoch, bytes_to_mark,
                               conn->super.state >= QUICLY_STATE_CLOSING);
}

static void log_cc_ack(quicly_conn_t *conn, quicly_path_space_t *ps, size_t bytes_acked, uint64_t largest_acked)
{
    QUICLY_PROBE(QUICTRACE_CC_ACK, conn, conn->stash.now, &ps->recovery->loss.rtt, ps->recovery->cc.cwnd,
                 ps->recovery->loss.sentmap.bytes_in_flight);

    QUICLY_PROBE(CC_ACK_RECEIVED, conn, conn->stash.now, largest_acked, bytes_acked, ps->recovery->cc.cwnd,
                 ps->recovery->loss.sentmap.bytes_in_flight);
    QUICLY_LOG_CONN(cc_ack_received, conn, {
        PTLS_LOG_ELEMENT_NUMBER(largest_acked, largest_acked);
        PTLS_LOG_ELEMENT_NUMBER(bytes_acked, bytes_acked);
        PTLS_LOG_ELEMENT_NUMBER(cwnd, ps->recovery->cc.cwnd);
        PTLS_LOG_ELEMENT_NUMBER(inflight, ps->recovery->loss.sentmap.bytes_in_flight);
    });
}

static void notify_ack_to_cc(quicly_conn_t *conn, quicly_path_space_t *ps, size_t bytes_acked, uint64_t largest_acked,
                             uint64_t inflight, int cc_limited, const quicly_cc_ecn_counts_t *ecn_counts)
{
    ps->recovery->cc.type->cc_on_acked(&ps->recovery->cc, &ps->recovery->loss, (uint32_t)bytes_acked, largest_acked,
                                       (uint32_t)inflight, cc_limited, ps->recovery->packet_number, conn->stash.now,
                                       ps->recovery->max_udp_payload_size,
                                       ps->recovery->ecn.state != QUICLY_ECN_OFF && is_l4s(conn) ? ecn_counts : NULL);
    log_cc_ack(conn, ps, bytes_acked, largest_acked);
}

static void notify_congestion_to_cc(quicly_conn_t *conn, quicly_path_space_t *ps, uint16_t lost_bytes, uint64_t lost_pn,
                                    uint64_t next_pn)
{
    if (ps->recovery->pn_path_start <= lost_pn) {
        ps->recovery->cc.type->cc_on_lost(&ps->recovery->cc, &ps->recovery->loss, lost_bytes, lost_pn, next_pn, conn->stash.now,
                                          ps->recovery->max_udp_payload_size);
        if (ps->recovery->cc.type == &quicly_cc_type_bbr && quicly_bbr_loss_was_notified(&ps->recovery->cc))
            log_bbr_event(conn, ps, lost_bytes != 0 ? QUICLY_BBR_LOG_LOSS : QUICLY_BBR_LOG_ECN_CE, lost_pn, lost_bytes);
        QUICLY_PROBE(CC_CONGESTION, conn, conn->stash.now, lost_pn + 1, ps->recovery->loss.sentmap.bytes_in_flight,
                     ps->recovery->cc.cwnd);
        QUICLY_LOG_CONN(cc_congestion, conn, {
            PTLS_LOG_ELEMENT_NUMBER(max_lost_pn, lost_pn + 1);
            PTLS_LOG_ELEMENT_NUMBER(flight, ps->recovery->loss.sentmap.bytes_in_flight);
            PTLS_LOG_ELEMENT_NUMBER(cwnd, ps->recovery->cc.cwnd);
        });
    }
}

static void handle_lost_packet(quicly_conn_t *conn, quicly_path_space_t *ps, const quicly_sent_packet_t *lost_packet,
                               int is_time_threshold, uint64_t next_pn)
{
    assert(lost_packet->cc_bytes_in_flight != 0);

    int is_pmtud_probe = lost_packet->is_pmtud_probe;
    if (is_pmtud_probe && ps != NULL && ps->recovery->pmtud.probe_pn != UINT64_MAX &&
        lost_packet->packet_number == ps->recovery->pmtud.probe_pn) {
        ps->recovery->pmtud.lost_probes++;
        ps->recovery->pmtud.probe_pn = UINT64_MAX;
        if (ps->recovery->pmtud.lost_probes >= 3) {
            ps->recovery->pmtud.upper_bound = ps->recovery->pmtud.probe_size - 1;
            ps->recovery->pmtud.state = QUICLY_PMTUD_STATE_SEARCH_COMPLETE;
            ps->recovery->pmtud.next_search_at = conn->stash.now + 600 * 1000;
        } else {
            ps->recovery->pmtud.next_search_at = conn->stash.now + 1000;
        }
    }
    /* small packets can keep being acknowledged while larger datagrams above the base MTU are black-holed; their ACKs reset the
     * PTO count, so also track size-dependent loss across distinct flights, excluding probes and losses refuted by newer ACKs */
    if (get_egress_context(conn)->enable_pmtud && !is_pmtud_probe && ps->recovery->pmtud.current_mtu > 1200 &&
        lost_packet->packet_number >= ps->recovery->pmtud.blackhole_start_pn && lost_packet->pmtud_datagram_size > 1200 &&
        lost_packet->pmtud_datagram_size <= ps->recovery->pmtud.current_mtu) {
        quicly_pmtud_t *pmtud = &ps->recovery->pmtud;
        int refuted = pmtud->blackhole_confirmed_pn != UINT64_MAX && lost_packet->packet_number < pmtud->blackhole_confirmed_pn &&
                      lost_packet->pmtud_datagram_size <= pmtud->blackhole_confirmed_size;
        int same_flight = pmtud->lost_datagrams != 0 && lost_packet->packet_number < pmtud->blackhole_next_loss_pn;
        if (!refuted && !same_flight) {
            if (pmtud->blackhole_min_lost_size == 0 || lost_packet->pmtud_datagram_size < pmtud->blackhole_min_lost_size)
                pmtud->blackhole_min_lost_size = lost_packet->pmtud_datagram_size;
            pmtud->blackhole_last_lost_pn = lost_packet->packet_number;
            pmtud->blackhole_next_loss_pn = ps->recovery->packet_number;
            if (++pmtud->lost_datagrams >= 3)
                reset_pmtud_search(conn, ps, 1200, conn->stash.now + 5000);
        }
    }

    ++conn->super.stats.num_packets.lost;
    ++ps->recovery->num_packets.lost;
    if (is_time_threshold)
        ++conn->super.stats.num_packets.lost_time_threshold;
    conn->super.stats.num_bytes.lost += lost_packet->cc_bytes_in_flight;
    QUICLY_PROBE(PACKET_LOST, conn, conn->stash.now, lost_packet->packet_number, lost_packet->ack_epoch);
    QUICLY_LOG_CONN(packet_lost, conn, {
        PTLS_LOG_ELEMENT_NUMBER(pn, lost_packet->packet_number);
        PTLS_LOG_ELEMENT_NUMBER(packet_type, lost_packet->ack_epoch);
    });
    if (!is_pmtud_probe)
        notify_congestion_to_cc(conn, ps, lost_packet->cc_bytes_in_flight, lost_packet->packet_number, next_pn);
    QUICLY_PROBE(QUICTRACE_CC_LOST, conn, conn->stash.now, &ps->recovery->loss.rtt, ps->recovery->cc.cwnd,
                 ps->recovery->loss.sentmap.bytes_in_flight);
}

static void on_loss_detected(quicly_loss_t *loss, const quicly_sent_packet_t *lost_packet, int is_time_threshold)
{
    quicly_path_space_t *ps = get_path_space_from_loss(loss);
    quicly_conn_t *conn = ps->conn;
    handle_lost_packet(conn, ps, lost_packet, is_time_threshold, ps->recovery->packet_number);
}

static void on_loss_detected_by_alarm(quicly_loss_t *loss, const quicly_sent_packet_t *lost_packet, int is_time_threshold)
{
    quicly_path_space_t *ps = get_path_space_from_loss(loss);
    quicly_conn_t *conn = ps->conn;
    /* the packet that is sent upon the alarm regardless of CWND (see `calc_send_window`) is part of the congestion episode */
    handle_lost_packet(conn, ps, lost_packet, is_time_threshold, ps->recovery->packet_number + 1);
}

static quicly_error_t send_max_streams(quicly_conn_t *conn, int uni, quicly_send_context_t *s)
{
    if (!should_send_max_streams(conn, uni))
        return 0;

    quicly_maxsender_t *maxsender = uni ? &conn->ingress.max_streams.uni : &conn->ingress.max_streams.bidi;
    struct st_quicly_conn_streamgroup_state_t *group = uni ? &conn->super.remote.uni : &conn->super.remote.bidi;
    quicly_error_t ret;

    uint64_t new_count =
        group->next_stream_id / 4 +
        (uni ? conn->super.ctx->transport_params.max_streams_uni : conn->super.ctx->transport_params.max_streams_bidi) -
        group->num_streams;

    quicly_sent_t *sent;
    if ((ret = allocate_ack_eliciting_frame(conn, s, QUICLY_MAX_STREAMS_FRAME_CAPACITY, &sent, on_ack_max_streams)) != 0)
        return ret;
    s->dst = quicly_encode_max_streams_frame(s->dst, uni, new_count);
    sent->data.max_streams.uni = uni;
    quicly_maxsender_record(maxsender, new_count, &sent->data.max_streams.args);

    if (uni) {
        ++conn->super.stats.num_frames_sent.max_streams_uni;
    } else {
        ++conn->super.stats.num_frames_sent.max_streams_bidi;
    }
    QUICLY_PROBE(MAX_STREAMS_SEND, conn, conn->stash.now, new_count, uni);
    QUICLY_LOG_CONN(max_streams_send, conn, {
        PTLS_LOG_ELEMENT_NUMBER(maximum, new_count);
        PTLS_LOG_ELEMENT_BOOL(is_unidirectional, uni);
    });

    return 0;
}

static quicly_error_t send_streams_blocked(quicly_conn_t *conn, int uni, quicly_send_context_t *s)
{
    quicly_linklist_t *blocked_list = uni ? &conn->egress.pending_streams.blocked.uni : &conn->egress.pending_streams.blocked.bidi;
    quicly_error_t ret;

    if (!quicly_linklist_is_linked(blocked_list))
        return 0;

    struct st_quicly_max_streams_t *max_streams = uni ? &conn->egress.max_streams.uni : &conn->egress.max_streams.bidi;
    quicly_stream_t *oldest_blocked_stream =
        (void *)((char *)blocked_list->next - offsetof(quicly_stream_t, _send_aux.pending_link.control));
    assert(max_streams->count == oldest_blocked_stream->stream_id / 4);

    if (!quicly_maxsender_should_send_blocked(&max_streams->blocked_sender, max_streams->count))
        return 0;

    quicly_sent_t *sent;
    if ((ret = allocate_ack_eliciting_frame(conn, s, QUICLY_STREAMS_BLOCKED_FRAME_CAPACITY, &sent, on_ack_streams_blocked)) != 0)
        return ret;
    s->dst = quicly_encode_streams_blocked_frame(s->dst, uni, max_streams->count);
    sent->data.streams_blocked.uni = uni;
    quicly_maxsender_record(&max_streams->blocked_sender, max_streams->count, &sent->data.streams_blocked.args);

    ++conn->super.stats.num_frames_sent.streams_blocked;
    QUICLY_PROBE(STREAMS_BLOCKED_SEND, conn, conn->stash.now, max_streams->count, uni);
    QUICLY_LOG_CONN(streams_blocked_send, conn, {
        PTLS_LOG_ELEMENT_NUMBER(maximum, max_streams->count);
        PTLS_LOG_ELEMENT_BOOL(is_unidirectional, uni);
    });

    return 0;
}

#if QUICLY_HAVE_FLEXICAST
static void refresh_flexicast_ack_delay(quicly_flexicast_control_t *control, int64_t now)
{
    uint64_t delay = control->ack.delay;
    if (now > control->ack.queued_at) {
        uint64_t elapsed = (uint64_t)now - (uint64_t)control->ack.queued_at;
        /* convert milliseconds to scaled microseconds without overflowing */
        uint64_t whole = elapsed >> QUICLY_LOCAL_ACK_DELAY_EXPONENT;
        uint64_t fraction =
            ((elapsed & ((UINT64_C(1) << QUICLY_LOCAL_ACK_DELAY_EXPONENT) - 1)) * 1000) >> QUICLY_LOCAL_ACK_DELAY_EXPONENT;
        if (whole > (PTLS_QUICINT_MAX - delay) / 1000) {
            delay = PTLS_QUICINT_MAX;
        } else {
            delay += whole * 1000;
            delay += fraction < PTLS_QUICINT_MAX - delay ? fraction : PTLS_QUICINT_MAX - delay;
        }
    }
    assert(control->ack.offset + 8 <= control->encoded_size);
    quicly_encode64(control->encoded + control->ack.offset, delay | UINT64_C(0xc000000000000000));
}

static quicly_error_t send_flexicast_control_frames(quicly_conn_t *conn, quicly_send_context_t *s)
{
    for (quicly_flexicast_control_t *control = flexicast_control_head(conn); control != NULL; control = control->next) {
        if (control->sender != QUICLY_SENDER_STATE_SEND)
            continue;
        if (control->type == QUICLY_FRAME_TYPE_PATH_ACK)
            refresh_flexicast_ack_delay(control, conn->stash.now);
        quicly_sent_t *sent;
        quicly_error_t ret;
        size_t overhead = 1 + s->dcid->len + QUICLY_SEND_PN_SIZE + s->current.cipher->aead->algo->tag_size;
        size_t capacity = get_send_path(conn, s)->path_space->recovery->max_udp_payload_size;
        if (capacity < overhead || control->encoded_size > capacity - overhead)
            return QUICLY_TRANSPORT_ERROR_INTERNAL;
        if ((ret = allocate_ack_eliciting_frame(conn, s, control->encoded_size, &sent, on_ack_flexicast_control)) != 0)
            return ret;
        memcpy(s->dst, control->encoded, control->encoded_size);
        s->dst += control->encoded_size;
        sent->data.flexicast_control.id = control->id;
        sent->data.flexicast_control.generation = ++control->generation;
        control->sender = QUICLY_SENDER_STATE_UNACKED;
        switch (control->type) {
        case QUICLY_FRAME_TYPE_FC_ANNOUNCE:
            ++conn->super.stats.num_frames_sent.fc_announce;
            break;
        case QUICLY_FRAME_TYPE_FC_STATE:
            ++conn->super.stats.num_frames_sent.fc_state;
            break;
        case QUICLY_FRAME_TYPE_FC_KEY: {
            quicly_flexicast_ack_binding_t *binding = get_flexicast_key_binding(conn, control);
            if (binding != NULL &&
                (binding->largest_sent_key_sequence == UINT64_MAX || binding->largest_sent_key_sequence < control->key_sequence)) {
                binding->largest_sent_key_sequence = control->key_sequence;
                binding->key_sent_at = conn->stash.now;
            }
            ++conn->super.stats.num_frames_sent.fc_key;
        } break;
        case QUICLY_FRAME_TYPE_PATH_ACK:
            ++conn->super.stats.num_frames_sent.path_ack;
            ++conn->super.stats.num_frames_sent.ping;
            break;
        default:
            assert(!"invalid flexicast control frame type");
            break;
        }
    }
    return 0;
}
#endif

static quicly_error_t send_mp_control_1v(quicly_conn_t *conn, quicly_send_context_t *s, uint64_t type, uint64_t val,
                                         quicly_sender_state_t *sender, uint64_t *stat)
{
    quicly_sent_t *sent;
    quicly_error_t ret;
    if (*sender != QUICLY_SENDER_STATE_SEND)
        return 0;
    if ((ret = allocate_ack_eliciting_frame(conn, s, quicly_encode_1v_frame_capacity(type, val), &sent, on_ack_mp_control)) != 0)
        return ret;
    sent->data.mp_control.type = type;
    sent->data.mp_control.path_id = 0;
    sent->data.mp_control.value = val;
    s->dst = quicly_encode_1v_frame(s->dst, type, val);
    *sender = QUICLY_SENDER_STATE_UNACKED;
    ++*stat;
    return 0;
}

static quicly_error_t send_mp_control_2v(quicly_conn_t *conn, quicly_send_context_t *s, uint64_t wire_type, uint64_t ack_type,
                                         uint32_t path_id, uint64_t val, quicly_sender_state_t *sender, uint64_t *stat)
{
    quicly_sent_t *sent;
    quicly_error_t ret;
    if ((ret = allocate_ack_eliciting_frame(conn, s, quicly_encode_2v_frame_capacity(wire_type, path_id, val), &sent,
                                            on_ack_mp_control)) != 0)
        return ret;
    sent->data.mp_control.type = ack_type;
    sent->data.mp_control.path_id = path_id;
    sent->data.mp_control.value = val;
    s->dst = quicly_encode_2v_frame(s->dst, wire_type, path_id, val);
    *sender = QUICLY_SENDER_STATE_UNACKED;
    ++*stat;
    return 0;
}

static void open_blocked_streams(quicly_conn_t *conn, int uni)
{
    uint64_t count;
    quicly_linklist_t *anchor;

    if (uni) {
        count = conn->egress.max_streams.uni.count;
        anchor = &conn->egress.pending_streams.blocked.uni;
    } else {
        count = conn->egress.max_streams.bidi.count;
        anchor = &conn->egress.pending_streams.blocked.bidi;
    }

    while (quicly_linklist_is_linked(anchor)) {
        quicly_stream_t *stream = (void *)((char *)anchor->next - offsetof(quicly_stream_t, _send_aux.pending_link.control));
        if (stream->stream_id / 4 >= count)
            break;
        assert(stream->streams_blocked);
        quicly_linklist_unlink(&stream->_send_aux.pending_link.control);
        stream->streams_blocked = 0;
        stream->_send_aux.max_stream_data = quicly_stream_is_unidirectional(stream->stream_id)
                                                ? conn->super.remote.transport_params.max_stream_data.uni
                                                : conn->super.remote.transport_params.max_stream_data.bidi_remote;
        /* TODO retain separate flags for stream states so that we do not always need to sched for both control and data */
        sched_stream_control(stream);
        resched_stream_data(stream);
    }
}

static quicly_error_t send_handshake_done(quicly_conn_t *conn, quicly_send_context_t *s)
{
    quicly_sent_t *sent;
    quicly_error_t ret;

    if ((ret = allocate_ack_eliciting_frame(conn, s, 1, &sent, on_ack_handshake_done)) != 0)
        goto Exit;
    *s->dst++ = QUICLY_FRAME_TYPE_HANDSHAKE_DONE;
    conn->egress.pending_flows &= ~QUICLY_PENDING_FLOW_HANDSHAKE_DONE_BIT;
    ++conn->super.stats.num_frames_sent.handshake_done;
    QUICLY_PROBE(HANDSHAKE_DONE_SEND, conn, conn->stash.now);
    QUICLY_LOG_CONN(handshake_done_send, conn, {});

    ret = 0;
Exit:
    return ret;
}

static quicly_error_t send_data_blocked(quicly_conn_t *conn, quicly_send_context_t *s)
{
    quicly_sent_t *sent;
    quicly_error_t ret;

    uint64_t offset = conn->egress.max_data.permitted;
    if ((ret = allocate_ack_eliciting_frame(conn, s, QUICLY_DATA_BLOCKED_FRAME_CAPACITY, &sent, on_ack_data_blocked)) != 0)
        goto Exit;
    sent->data.data_blocked.offset = offset;
    s->dst = quicly_encode_data_blocked_frame(s->dst, offset);
    conn->egress.data_blocked = QUICLY_SENDER_STATE_UNACKED;

    ++conn->super.stats.num_frames_sent.data_blocked;
    QUICLY_PROBE(DATA_BLOCKED_SEND, conn, conn->stash.now, offset);
    QUICLY_LOG_CONN(data_blocked_send, conn, { PTLS_LOG_ELEMENT_NUMBER(off, offset); });

    ret = 0;
Exit:
    return ret;
}

#define QUICLY_RESUMPTION_ENTRY_TYPE_CAREFUL_RESUME 0

/**
 * derives size of the new CWND given previous delivery rate and min RTTs of the previous and the new session
 */
static uint32_t derive_jumpstart_cwnd(uint32_t max_jumpstart_packets, uint16_t max_udp_payload_size, float new_rtt,
                                      uint64_t prev_rate, uint32_t prev_rtt)
{
    /* convert previous rate to CWND size */
    double cwnd = (double)prev_rate * prev_rtt / 1000;

    /* if new RTT is smaller, reduce new CWND so that the rate does not become greater than the previous session */
    if (new_rtt < prev_rtt)
        cwnd = cwnd * new_rtt / prev_rtt;

    /* cap to the configured value */
    size_t jumpstart_cwnd = quicly_cc_calc_initial_cwnd(max_jumpstart_packets, max_udp_payload_size);
    if (cwnd > jumpstart_cwnd)
        cwnd = jumpstart_cwnd;

    return (uint32_t)cwnd;
}

static int decode_resumption_info(const uint8_t *src, size_t len, uint64_t *rate, uint32_t *min_rtt)
{
    const uint8_t *end = src + len;
    int ret = 0;

    *rate = 0;

    while (src < end) {
        uint64_t id;
        if ((id = ptls_decode_quicint(&src, end)) == UINT64_MAX) {
            ret = PTLS_ALERT_DECODE_ERROR;
            goto Exit;
        }
        ptls_decode_open_block(src, end, -1, {
            switch (id) {
            case QUICLY_RESUMPTION_ENTRY_TYPE_CAREFUL_RESUME: {
                if ((*rate = ptls_decode_quicint(&src, end)) == UINT64_MAX) {
                    ret = PTLS_ALERT_DECODE_ERROR;
                    goto Exit;
                }
                uint64_t v;
                if ((v = ptls_decode_quicint(&src, end)) > UINT32_MAX) {
                    ret = PTLS_ALERT_DECODE_ERROR;
                    goto Exit;
                }
                *min_rtt = (uint32_t)v;
            } break;
            default:
                /* ignore unknown types */
                src = end;
                break;
            }
        });
    }

Exit:
    return ret;
}

static size_t encode_resumption_info(quicly_conn_t *conn, uint8_t *dst, size_t capacity)
{
    ptls_buffer_t buf;
    int ret;

    ptls_buffer_init(&buf, dst, capacity);

#define PUSH_ENTRY(id, block)                                                                                                      \
    do {                                                                                                                           \
        ptls_buffer_push_quicint(&buf, (id));                                                                                      \
        ptls_buffer_push_block(&buf, -1, block);                                                                                   \
    } while (0)

    /* emit delivery rate for Careful Resume */
    if (conn->super.stats.token_sent.rate != 0 && conn->super.stats.token_sent.rtt != 0) {
        PUSH_ENTRY(QUICLY_RESUMPTION_ENTRY_TYPE_CAREFUL_RESUME, {
            ptls_buffer_push_quicint(&buf, conn->super.stats.token_sent.rate);
            ptls_buffer_push_quicint(&buf, conn->super.stats.token_sent.rtt);
        });
    }

#undef PUSH_ENTRY

Exit:
    assert(!buf.is_allocated);
    return buf.off;
}

static quicly_error_t send_resumption_token(quicly_conn_t *conn, quicly_send_context_t *s)
{
    /* fill conn->super.stats.token_sent the information we are sending now */
    calc_resume_sendrate(conn->path_spaces[0], &conn->super.stats.token_sent.rate, &conn->super.stats.token_sent.rtt);

    quicly_address_token_plaintext_t token;
    ptls_buffer_t tokenbuf;
    uint8_t tokenbuf_small[128];
    quicly_sent_t *sent;
    quicly_error_t ret;

    ptls_buffer_init(&tokenbuf, tokenbuf_small, sizeof(tokenbuf_small));

    /* build token */
    double now;
    conn->super.ctx->now->cb(conn->super.ctx->now, &now);
    token = (quicly_address_token_plaintext_t){QUICLY_ADDRESS_TOKEN_TYPE_RESUMPTION, now};
    token.remote = get_path(conn, 0)->address.remote;
    token.resumption.len = encode_resumption_info(conn, token.resumption.bytes, sizeof(token.resumption.bytes));

    /* encrypt */
    if ((ret = conn->super.ctx->generate_resumption_token->cb(conn->super.ctx->generate_resumption_token, conn, &tokenbuf,
                                                              &token)) != 0)
        goto Exit;
    assert(tokenbuf.off < QUICLY_MIN_CLIENT_INITIAL_SIZE / 2 && "this is a ballpark figure, but tokens ought to be small");

    /* emit frame */
    if ((ret = allocate_ack_eliciting_frame(conn, s, quicly_new_token_frame_capacity(ptls_iovec_init(tokenbuf.base, tokenbuf.off)),
                                            &sent, on_ack_new_token)) != 0)
        goto Exit;
    ++conn->egress.new_token.num_inflight;
    sent->data.new_token.is_inflight = 1;
    sent->data.new_token.generation = conn->egress.new_token.generation;
    s->dst = quicly_encode_new_token_frame(s->dst, ptls_iovec_init(tokenbuf.base, tokenbuf.off));
    conn->egress.pending_flows &= ~QUICLY_PENDING_FLOW_NEW_TOKEN_BIT;

    ++conn->super.stats.num_frames_sent.new_token;
    QUICLY_PROBE(NEW_TOKEN_SEND, conn, conn->stash.now, tokenbuf.base, tokenbuf.off, sent->data.new_token.generation);
    QUICLY_LOG_CONN(new_token_send, conn, {
        PTLS_LOG_ELEMENT_HEXDUMP(token, tokenbuf.base, tokenbuf.off);
        PTLS_LOG_ELEMENT_NUMBER(generation, sent->data.new_token.generation);
    });
    ret = 0;
Exit:
    ptls_buffer_dispose(&tokenbuf);
    return ret;
}

size_t quicly_send_version_negotiation(quicly_context_t *ctx, ptls_iovec_t dest_cid, ptls_iovec_t src_cid, const uint32_t *versions,
                                       void *payload)
{
    uint8_t *dst = payload;

    /* type_flags */
    ctx->tls->random_bytes(dst, 1);
    *dst |= QUICLY_LONG_HEADER_BIT | QUICLY_QUIC_BIT;
    ++dst;
    /* version */
    dst = quicly_encode32(dst, 0);
    /* connection-id */
    *dst++ = dest_cid.len;
    if (dest_cid.len != 0) {
        memcpy(dst, dest_cid.base, dest_cid.len);
        dst += dest_cid.len;
    }
    *dst++ = src_cid.len;
    if (src_cid.len != 0) {
        memcpy(dst, src_cid.base, src_cid.len);
        dst += src_cid.len;
    }
    /* supported_versions */
    for (const uint32_t *v = versions; *v != 0; ++v)
        dst = quicly_encode32(dst, *v);
    /* add a greasing version. This also covers the case where an empty list is specified by the caller to indicate rejection. */
    uint32_t grease_version = 0;
    if (src_cid.len >= sizeof(grease_version))
        memcpy(&grease_version, src_cid.base, sizeof(grease_version));
    grease_version = (grease_version & 0xf0f0f0f0) | 0x0a0a0a0a;
    dst = quicly_encode32(dst, grease_version);

    return dst - (uint8_t *)payload;
}

quicly_error_t quicly_retry_calc_cidpair_hash(ptls_hash_algorithm_t *sha256, ptls_iovec_t client_cid, ptls_iovec_t server_cid,
                                              uint64_t *value)
{
    uint8_t digest[PTLS_SHA256_DIGEST_SIZE], buf[(QUICLY_MAX_CID_LEN_V1 + 1) * 2], *p = buf;
    int ret;

    assert(client_cid.len <= QUICLY_MAX_CID_LEN_V1);
    assert(server_cid.len <= QUICLY_MAX_CID_LEN_V1);

    *p++ = (uint8_t)client_cid.len;
    memcpy(p, client_cid.base, client_cid.len);
    p += client_cid.len;
    *p++ = (uint8_t)server_cid.len;
    memcpy(p, server_cid.base, server_cid.len);
    p += server_cid.len;

    if ((ret = ptls_calc_hash(sha256, digest, buf, p - buf)) != 0)
        return ret;
    p = digest;
    *value = quicly_decode64((void *)&p);

    return 0;
}

size_t quicly_send_retry(quicly_context_t *ctx, ptls_aead_context_t *token_encrypt_ctx, uint32_t protocol_version,
                         struct sockaddr *dest_addr, ptls_iovec_t dest_cid, struct sockaddr *src_addr, ptls_iovec_t src_cid,
                         ptls_iovec_t odcid, ptls_iovec_t token_prefix, ptls_iovec_t appdata,
                         ptls_aead_context_t **retry_aead_cache, uint8_t *datagram)
{
    quicly_address_token_plaintext_t token;
    ptls_buffer_t buf;
    quicly_error_t ret;

    assert(!(src_cid.len == odcid.len && memcmp(src_cid.base, odcid.base, src_cid.len) == 0));

    /* build token as plaintext */
    double now;
    ctx->now->cb(ctx->now, &now);
    token = (quicly_address_token_plaintext_t){QUICLY_ADDRESS_TOKEN_TYPE_RETRY, now};
    set_address(&token.remote, dest_addr);
    set_address(&token.local, src_addr);

    quicly_set_cid(&token.retry.original_dcid, odcid);
    quicly_set_cid(&token.retry.client_cid, dest_cid);
    quicly_set_cid(&token.retry.server_cid, src_cid);
    if (appdata.len != 0) {
        assert(appdata.len <= sizeof(token.appdata.bytes));
        memcpy(token.appdata.bytes, appdata.base, appdata.len);
        token.appdata.len = appdata.len;
    }

    /* start building the packet */
    ptls_buffer_init(&buf, datagram, QUICLY_MIN_CLIENT_INITIAL_SIZE);

    /* first generate a pseudo packet */
    ptls_buffer_push_block(&buf, 1, { ptls_buffer_pushv(&buf, odcid.base, odcid.len); });
    ctx->tls->random_bytes(buf.base + buf.off, 1);
    buf.base[buf.off] = QUICLY_PACKET_TYPE_RETRY | (buf.base[buf.off] & 0x0f);
    ++buf.off;
    ptls_buffer_push32(&buf, protocol_version);
    ptls_buffer_push_block(&buf, 1, { ptls_buffer_pushv(&buf, dest_cid.base, dest_cid.len); });
    ptls_buffer_push_block(&buf, 1, { ptls_buffer_pushv(&buf, src_cid.base, src_cid.len); });
    if (token_prefix.len != 0) {
        assert(token_prefix.len <= buf.capacity - buf.off);
        memcpy(buf.base + buf.off, token_prefix.base, token_prefix.len);
        buf.off += token_prefix.len;
    }
    if ((ret = quicly_encrypt_address_token(ctx->tls->random_bytes, token_encrypt_ctx, &buf, buf.off - token_prefix.len, &token)) !=
        0)
        goto Exit;

    /* append AEAD tag */
    ret = ptls_buffer_reserve(&buf, PTLS_AESGCM_TAG_SIZE);
    assert(ret == 0);
    assert(!buf.is_allocated && "retry packet is too large");
    {
        ptls_aead_context_t *aead =
            retry_aead_cache != NULL && *retry_aead_cache != NULL ? *retry_aead_cache : create_retry_aead(ctx, protocol_version, 1);
        ptls_aead_encrypt(aead, buf.base + buf.off, "", 0, 0, buf.base, buf.off);
        if (retry_aead_cache != NULL) {
            *retry_aead_cache = aead;
        } else {
            ptls_aead_free(aead);
        }
    }
    buf.off += PTLS_AESGCM_TAG_SIZE;

    /* convert the image to a Retry packet, by stripping the ODCID field */
    memmove(buf.base, buf.base + odcid.len + 1, buf.off - (odcid.len + 1));
    buf.off -= odcid.len + 1;

    ret = 0;

Exit:
    return ret == 0 ? buf.off : SIZE_MAX;
}

static struct st_quicly_pn_space_t *setup_send_space(quicly_conn_t *conn, size_t epoch, quicly_send_context_t *s)
{
    struct st_quicly_pn_space_t *space = NULL;

    switch (epoch) {
    case QUICLY_EPOCH_INITIAL:
        if (conn->initial == NULL || (s->current.cipher = &conn->initial->cipher.egress)->aead == NULL)
            return NULL;
        s->current.first_byte = QUICLY_PACKET_TYPE_INITIAL;
        space = &conn->initial->super;
        break;
    case QUICLY_EPOCH_HANDSHAKE:
        if (conn->handshake == NULL || (s->current.cipher = &conn->handshake->cipher.egress)->aead == NULL)
            return NULL;
        s->current.first_byte = QUICLY_PACKET_TYPE_HANDSHAKE;
        space = &conn->handshake->super;
        break;
    case QUICLY_EPOCH_0RTT:
    case QUICLY_EPOCH_1RTT:
        if (conn->application == NULL || conn->application->cipher.egress.key.header_protection == NULL)
            return NULL;
        if ((epoch == QUICLY_EPOCH_0RTT) == conn->application->one_rtt_writable)
            return NULL;
        s->current.cipher = &conn->application->cipher.egress.key;
        s->current.first_byte = epoch == QUICLY_EPOCH_0RTT ? QUICLY_PACKET_TYPE_0RTT : QUICLY_QUIC_BIT;
        space = &conn->application->super;
        break;
    default:
        assert(!"logic flaw");
        break;
    }

    return space;
}

static quicly_error_t send_handshake_flow(quicly_conn_t *conn, size_t epoch, quicly_send_context_t *s, int ack_only, int send_probe)
{
    struct st_quicly_pn_space_t *space;
    quicly_error_t ret = 0;

    /* setup send epoch, or return if it's impossible to send in this epoch */
    if ((space = setup_send_space(conn, epoch, s)) == NULL)
        return 0;

    /* send ACK */
    if (space->unacked_count != 0 || send_probe)
        if ((ret = send_ack(conn, space, 0, 0, s)) != 0)
            goto Exit;

    if (!ack_only) {
        /* send data */
        while ((conn->egress.pending_flows & (uint8_t)(1 << epoch)) != 0) {
            quicly_stream_t *stream = quicly_get_stream(conn, -(quicly_stream_id_t)(1 + epoch));
            assert(stream != NULL);
            if ((ret = quicly_send_stream(stream, s)) != 0)
                goto Exit;
            resched_stream_data(stream);
            send_probe = 0;
        }

        /* send probe if requested */
        if (send_probe) {
            if ((ret = do_allocate_frame(conn, s, 1, ALLOCATE_FRAME_TYPE_ACK_ELICITING)) != 0)
                goto Exit;
            *s->dst++ = QUICLY_FRAME_TYPE_PING;
            ++conn->super.stats.num_frames_sent.ping;
            QUICLY_PROBE(PING_SEND, conn, conn->stash.now);
            QUICLY_LOG_CONN(ping_send, conn, {});
        }
    }

Exit:
    return ret;
}

static quicly_error_t send_connection_close(quicly_conn_t *conn, size_t epoch, quicly_send_context_t *s)
{
    quicly_error_t ret;

    assert(!conn->connection_close.is_remote);

    /* setup send epoch, or return if it's impossible to send in this epoch */
    if (setup_send_space(conn, epoch, s) == NULL)
        return 0;

    /* determine the payload, masking the application error when sending the frame using an unauthenticated epoch */
    uint64_t error_code, offending_frame_type = conn->connection_close.frame_type;
    const char *reason_phrase = conn->connection_close.reason_phrase;
    if (conn->connection_close.err == 0) {
        error_code = 0;
        offending_frame_type = QUICLY_FRAME_TYPE_PADDING;
    } else if (conn->connection_close.err == QUICLY_ERROR_STATE_EXHAUSTION) {
        /* State exhaution is an error induced by the peer, but as there is no specific error code, the generic error code
         * (PROTOCOL_VIOLATION) is used. The exact cause is communicated using the reason phrase field because it is sometimes
         * difficult for the peer to understand the problem without; e.g., when an ACK triggering the loss of a RETIRE_CONNECTION_ID
         * frame leading to the overflow of `quicly_conn_t::egress.retire_cid`. */
        assert(offending_frame_type != UINT64_MAX);
        error_code = QUICLY_ERROR_GET_ERROR_CODE(QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION);
        if (reason_phrase[0] == '\0')
            reason_phrase = "state exhaustion";
    } else if (QUICLY_ERROR_IS_QUIC_TRANSPORT(conn->connection_close.err)) {
        assert(offending_frame_type != UINT64_MAX);
        error_code = QUICLY_ERROR_GET_ERROR_CODE(conn->connection_close.err);
    } else if (QUICLY_ERROR_IS_QUIC_APPLICATION(conn->connection_close.err)) {
        /* conceal application errors unless sending in the application packet number space */
        assert(offending_frame_type == UINT64_MAX);
        switch (get_epoch(s->current.first_byte)) {
        case QUICLY_EPOCH_INITIAL:
        case QUICLY_EPOCH_HANDSHAKE:
            error_code = QUICLY_ERROR_GET_ERROR_CODE(QUICLY_TRANSPORT_ERROR_APPLICATION);
            offending_frame_type = QUICLY_FRAME_TYPE_PADDING;
            reason_phrase = "";
            break;
        default:
            error_code = QUICLY_ERROR_GET_ERROR_CODE(conn->connection_close.err);
            break;
        }
    } else if (PTLS_ERROR_GET_CLASS(conn->connection_close.err) == PTLS_ERROR_CLASS_SELF_ALERT) {
        assert(offending_frame_type != UINT64_MAX);
        error_code = QUICLY_ERROR_GET_ERROR_CODE(QUICLY_TRANSPORT_ERROR_CRYPTO(PTLS_ERROR_TO_ALERT(conn->connection_close.err)));
    } else {
        assert(offending_frame_type != UINT64_MAX);
        error_code = QUICLY_ERROR_GET_ERROR_CODE(QUICLY_TRANSPORT_ERROR_INTERNAL);
    }

    /* write frame */
    if ((ret = do_allocate_frame(conn, s, quicly_close_frame_capacity(error_code, offending_frame_type, reason_phrase),
                                 ALLOCATE_FRAME_TYPE_NON_ACK_ELICITING)) != 0)
        return ret;
    s->dst = quicly_encode_close_frame(s->dst, error_code, offending_frame_type, reason_phrase);

    /* update counter, probe */
    if (offending_frame_type != UINT64_MAX) {
        ++conn->super.stats.num_frames_sent.transport_close;
        QUICLY_PROBE(TRANSPORT_CLOSE_SEND, conn, conn->stash.now, error_code, offending_frame_type, reason_phrase);
        QUICLY_LOG_CONN(transport_close_send, conn, {
            PTLS_LOG_ELEMENT_NUMBER(error_code, error_code);
            PTLS_LOG_ELEMENT_NUMBER(frame_type, offending_frame_type);
            PTLS_LOG_ELEMENT_UNSAFESTR(reason_phrase, reason_phrase, strlen(reason_phrase));
        });
    } else {
        ++conn->super.stats.num_frames_sent.application_close;
        QUICLY_PROBE(APPLICATION_CLOSE_SEND, conn, conn->stash.now, error_code, reason_phrase);
        QUICLY_LOG_CONN(application_close_send, conn, {
            PTLS_LOG_ELEMENT_NUMBER(error_code, error_code);
            PTLS_LOG_ELEMENT_UNSAFESTR(reason_phrase, reason_phrase, strlen(reason_phrase));
        });
    }

    return 0;
}

static quicly_error_t send_new_connection_id(quicly_conn_t *conn, quicly_send_context_t *s, const quicly_path_space_t *ps,
                                             struct st_quicly_local_cid_t *new_cid)
{
    quicly_sent_t *sent;
    uint64_t retire_prior_to = ps->local_cid_set.retire_prior_to;
    uint32_t path_id = ps->path_id;
    quicly_error_t ret;

    assert(new_cid->sequence >= retire_prior_to);
    int is_path = quicly_is_multipath(conn) && path_id > 0;
    size_t capacity =
        is_path ? quicly_path_new_connection_id_frame_capacity(path_id, new_cid->sequence, retire_prior_to, new_cid->cid.len)
                : quicly_new_connection_id_frame_capacity(new_cid->sequence, retire_prior_to, new_cid->cid.len);
    if ((ret = allocate_ack_eliciting_frame(conn, s, capacity, &sent, on_ack_new_connection_id)) != 0)
        return ret;
    sent->data.new_connection_id.sequence = new_cid->sequence;
    sent->data.new_connection_id.path_id = is_path ? path_id : 0;

    if (is_path) {
        s->dst = quicly_encode_path_new_connection_id_frame(s->dst, path_id, new_cid->sequence, retire_prior_to, new_cid->cid.cid,
                                                            new_cid->cid.len, new_cid->stateless_reset_token);
        ++conn->super.stats.num_frames_sent.path_new_connection_id;
        return 0;
    }

    s->dst = quicly_encode_new_connection_id_frame(s->dst, new_cid->sequence, retire_prior_to, new_cid->cid.cid, new_cid->cid.len,
                                                   new_cid->stateless_reset_token);

    ++conn->super.stats.num_frames_sent.new_connection_id;
    QUICLY_PROBE(NEW_CONNECTION_ID_SEND, conn, conn->stash.now, new_cid->sequence, retire_prior_to,
                 QUICLY_PROBE_HEXDUMP(new_cid->cid.cid, new_cid->cid.len),
                 QUICLY_PROBE_HEXDUMP(new_cid->stateless_reset_token, QUICLY_STATELESS_RESET_TOKEN_LEN));
    QUICLY_LOG_CONN(new_connection_id_send, conn, {
        PTLS_LOG_ELEMENT_NUMBER(sequence, new_cid->sequence);
        PTLS_LOG_ELEMENT_NUMBER(retire_prior_to, retire_prior_to);
        PTLS_LOG_ELEMENT_HEXDUMP(cid, new_cid->cid.cid, new_cid->cid.len);
        PTLS_LOG_ELEMENT_HEXDUMP(stateless_reset_token, new_cid->stateless_reset_token, QUICLY_STATELESS_RESET_TOKEN_LEN);
    });

    return 0;
}

static quicly_error_t send_retire_connection_id(quicly_conn_t *conn, quicly_send_context_t *s, uint32_t path_id, uint64_t sequence)
{
    quicly_sent_t *sent;
    quicly_error_t ret;

    int is_path = quicly_is_multipath(conn) && path_id > 0;
    size_t capacity = is_path ? quicly_path_retire_connection_id_frame_capacity(path_id, sequence)
                              : quicly_retire_connection_id_frame_capacity(sequence);
    if ((ret = allocate_ack_eliciting_frame(conn, s, capacity, &sent, on_ack_retire_connection_id)) != 0)
        return ret;

    if (is_path) {
        s->dst = quicly_encode_path_retire_connection_id_frame(s->dst, path_id, sequence);
        ++conn->super.stats.num_frames_sent.path_retire_connection_id;
    } else {
        s->dst = quicly_encode_retire_connection_id_frame(s->dst, sequence);
        ++conn->super.stats.num_frames_sent.retire_connection_id;
    }
    sent->data.retire_connection_id.path_id = path_id;
    sent->data.retire_connection_id.sequence = sequence;

    QUICLY_PROBE(RETIRE_CONNECTION_ID_SEND, conn, conn->stash.now, sequence);
    QUICLY_LOG_CONN(retire_connection_id_send, conn, {
        PTLS_LOG_ELEMENT_NUMBER(sequence, sequence);
        PTLS_LOG_ELEMENT_NUMBER(path_id, path_id);
    });

    return 0;
}

static quicly_error_t send_path_challenge(quicly_conn_t *conn, quicly_send_context_t *s, int is_response, const uint8_t *data)
{
    quicly_error_t ret;

    /* reserve the PING that the multipath server appends to a response on a new secondary path */
    struct st_quicly_conn_path_t *resp_path = get_send_path(conn, s);
    size_t capacity =
        QUICLY_PATH_CHALLENGE_FRAME_CAPACITY + (is_response && !quicly_is_client(conn) && resp_path->path_space->path_id != 0 &&
                                                resp_path == resp_path->path_space->addrs[0] && quicly_is_multipath(conn));
    enum allocate_frame_type frame_type =
        s->path_index == 0 ? ALLOCATE_FRAME_TYPE_ACK_ELICITING : ALLOCATE_FRAME_TYPE_PATH_VALIDATION;
    if ((ret = do_allocate_frame(conn, s, capacity, frame_type)) != 0)
        return ret;

    if (!is_response) {
        struct st_quicly_conn_path_t *path = get_send_path(conn, s);
        int full_size = s->datagram_capacity >= QUICLY_MIN_CLIENT_INITIAL_SIZE;
        /* credit can grow before the short probe's response arrives; full-size retry needs a distinct nonce as well */
        if (full_size && !path->path_challenge.sent_full_size && path->path_challenge.num_sent != 0)
            conn->super.ctx->tls->random_bytes(path->path_challenge.data, sizeof(path->path_challenge.data));
        path->path_challenge.sent_full_size = full_size;
    }
    s->dst = quicly_encode_path_challenge_frame(s->dst, is_response, data);
    s->target.full_size = 1; /* pad up to available credit; short probe validates only the address */
    if (get_egress_context(conn)->enable_pmtud && s->num_datagrams == 0 &&
        (size_t)(s->dst - s->payload_buf.datagram) + 1 <= QUICLY_MIN_CLIENT_INITIAL_SIZE - QUICLY_AEAD_TAG_SIZE)
        s->target.full_size_value = QUICLY_MIN_CLIENT_INITIAL_SIZE;

    if (!is_response) {
        ++conn->super.stats.num_frames_sent.path_challenge;
        QUICLY_PROBE(PATH_CHALLENGE_SEND, conn, conn->stash.now, data, QUICLY_PATH_CHALLENGE_DATA_LEN);
        QUICLY_LOG_CONN(path_challenge_send, conn, { PTLS_LOG_ELEMENT_HEXDUMP(data, data, QUICLY_PATH_CHALLENGE_DATA_LEN); });
    } else {
        ++conn->super.stats.num_frames_sent.path_response;
        QUICLY_PROBE(PATH_RESPONSE_SEND, conn, conn->stash.now, data, QUICLY_PATH_CHALLENGE_DATA_LEN);
        QUICLY_LOG_CONN(path_response_send, conn, { PTLS_LOG_ELEMENT_HEXDUMP(data, data, QUICLY_PATH_CHALLENGE_DATA_LEN); });
    }

    return 0;
}

static void rearm_deferred_control_frames(quicly_conn_t *conn)
{
    if (conn->application == NULL || !conn->application->one_rtt_writable)
        return;
#if QUICLY_HAVE_FLEXICAST
    for (quicly_flexicast_control_t *fc = flexicast_control_head(conn); fc != NULL; fc = fc->next) {
        if (fc->sender == QUICLY_SENDER_STATE_SEND) {
            conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
            return;
        }
    }
#endif
}

static int update_traffic_key_cb(ptls_update_traffic_key_t *self, ptls_t *tls, int is_enc, size_t epoch, const void *secret)
{
    quicly_conn_t *conn = *ptls_get_data_ptr(tls);
    ptls_context_t *tlsctx = ptls_get_context(tls);
    ptls_cipher_suite_t *cipher = ptls_get_cipher(tls);
    ptls_cipher_context_t **hp_slot;
    ptls_aead_context_t **aead_slot;
    int ret;
    static const char *log_labels[2][4] = {
        {NULL, "CLIENT_EARLY_TRAFFIC_SECRET", "CLIENT_HANDSHAKE_TRAFFIC_SECRET", "CLIENT_TRAFFIC_SECRET_0"},
        {NULL, NULL, "SERVER_HANDSHAKE_TRAFFIC_SECRET", "SERVER_TRAFFIC_SECRET_0"}};
    const char *log_label = log_labels[ptls_is_server(tls) == is_enc][epoch];

    QUICLY_PROBE(CRYPTO_UPDATE_SECRET, conn, conn->stash.now, is_enc, epoch, log_label,
                 QUICLY_PROBE_HEXDUMP(secret, cipher->hash->digest_size));
    QUICLY_LOG_CONN(crypto_update_secret, conn, {
        PTLS_LOG_ELEMENT_BOOL(is_enc, is_enc);
        PTLS_LOG_ELEMENT_NUMBER(epoch, epoch);
        PTLS_LOG_ELEMENT_SAFESTR(label, log_label);
        PTLS_LOG_APPDATA_ELEMENT_HEXDUMP(secret, secret, cipher->hash->digest_size);
    });

    if (tlsctx->log_event != NULL) {
        char hexbuf[PTLS_MAX_DIGEST_SIZE * 2 + 1];
        ptls_hexdump(hexbuf, secret, cipher->hash->digest_size);
        tlsctx->log_event->cb(tlsctx->log_event, tls, log_label, "%s", hexbuf);
    }

#define SELECT_CIPHER_CONTEXT(p)                                                                                                   \
    do {                                                                                                                           \
        hp_slot = &(p)->header_protection;                                                                                         \
        aead_slot = &(p)->aead;                                                                                                    \
    } while (0)

    switch (epoch) {
    case QUICLY_EPOCH_0RTT:
        assert(is_enc == quicly_is_client(conn));
        if (conn->application == NULL && (ret = setup_application_space(conn)) != 0)
            return ret;
        if (is_enc) {
            SELECT_CIPHER_CONTEXT(&conn->application->cipher.egress.key);
        } else {
            hp_slot = &conn->application->cipher.ingress.header_protection.zero_rtt;
            aead_slot = &conn->application->cipher.ingress.aead[1];
            conn->delayed_packets.slots_newly_processible |= 1
                                                             << (&conn->delayed_packets.zero_rtt - conn->delayed_packets.as_array);
        }
        break;
    case QUICLY_EPOCH_HANDSHAKE:
        if (conn->handshake == NULL && (ret = setup_handshake_space_and_flow(conn, QUICLY_EPOCH_HANDSHAKE)) != 0)
            return ret;
        SELECT_CIPHER_CONTEXT(is_enc ? &conn->handshake->cipher.egress : &conn->handshake->cipher.ingress);
        if (!is_enc)
            conn->delayed_packets.slots_newly_processible |= 1
                                                             << (&conn->delayed_packets.handshake - conn->delayed_packets.as_array);
        break;
    case QUICLY_EPOCH_1RTT: {
        if ((ret = compress_handshake_result(is_enc ? apply_remote_transport_params(conn) : validate_multipath_params(conn))) != 0)
            return ret;
        if (conn->application == NULL && (ret = setup_application_space(conn)) != 0)
            return ret;
        uint8_t *secret_store;
        if (is_enc) {
            if (conn->application->cipher.egress.key.aead != NULL)
                dispose_cipher(&conn->application->cipher.egress.key);
            SELECT_CIPHER_CONTEXT(&conn->application->cipher.egress.key);
            secret_store = conn->application->cipher.egress.secret;
        } else {
            hp_slot = &conn->application->cipher.ingress.header_protection.one_rtt;
            aead_slot = &conn->application->cipher.ingress.aead[0];
            secret_store = conn->application->cipher.ingress.secret;
            conn->delayed_packets.slots_newly_processible |= 1 << (&conn->delayed_packets.one_rtt - conn->delayed_packets.as_array);
        }
        memcpy(secret_store, secret, cipher->hash->digest_size);
    } break;
    default:
        assert(!"logic flaw");
        break;
    }

#undef SELECT_CIPHER_CONTEXT

    if ((ret = setup_cipher(conn, epoch, is_enc, hp_slot, aead_slot, cipher->aead, cipher->hash, secret)) != 0)
        return ret;

    if (epoch == QUICLY_EPOCH_1RTT && is_enc) {
        /* update states now that we have 1-RTT write key */
        conn->application->one_rtt_writable = 1;
        rearm_deferred_control_frames(conn);
        conn->path_spaces[0]->recovery->key_update_pn = conn->path_spaces[0]->recovery->packet_number;
        open_blocked_streams(conn, 1);
        open_blocked_streams(conn, 0);
        if (quicly_linklist_is_linked(&conn->egress.pending_streams.blocked.bidi) ||
            quicly_linklist_is_linked(&conn->egress.pending_streams.blocked.uni))
            conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
        /* send the first resumption token using the 0.5 RTT window */
        if (!quicly_is_client(conn)) {
            quicly_error_t ret64 = quicly_send_resumption_token(conn);
            assert(ret64 == 0);
        }

        /* schedule NEW_CONNECTION_IDs */
        size_t size = local_cid_size(conn);
        if (conn->path_spaces[0]->local_cid_set.cids[0].cid.len != 0 &&
            quicly_local_cid_set_size(&conn->path_spaces[0]->local_cid_set, size))
            conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
        if ((ret = compress_handshake_result(provision_multipath_cids(conn))) != 0)
            return ret;
        if (quicly_is_multipath(conn))
            conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
    }

    return 0;
}

static quicly_error_t send_other_control_frames_once(quicly_conn_t *conn, quicly_send_context_t *s)
{
    quicly_error_t ret;

    /* PATH_RESPONSE must use the same address as the challenge, under ordinary congestion and amplification limits. */
    if (s->path_index == 0 && get_path(conn, 0)->path_response.send_) {
        if ((ret = send_path_challenge(conn, s, 1, get_path(conn, 0)->path_response.data)) != 0)
            return ret;
        get_path(conn, 0)->path_response.send_ = 0;
    }

    /* MAX_STREAMS */
    if ((ret = send_max_streams(conn, 1, s)) != 0)
        return ret;
    if ((ret = send_max_streams(conn, 0, s)) != 0)
        return ret;

    /* MAX_DATA */
    if (should_send_max_data(conn)) {
        quicly_sent_t *sent;
        if ((ret = allocate_ack_eliciting_frame(conn, s, QUICLY_MAX_DATA_FRAME_CAPACITY, &sent, on_ack_max_data)) != 0)
            return ret;
        uint64_t new_value = conn->ingress.max_data.bytes_shifted + conn->super.ctx->transport_params.max_data;
        s->dst = quicly_encode_max_data_frame(s->dst, new_value);
        quicly_maxsender_record(&conn->ingress.max_data.sender, new_value, &sent->data.max_data.args);
        ++conn->super.stats.num_frames_sent.max_data;
        QUICLY_PROBE(MAX_DATA_SEND, conn, conn->stash.now, new_value);
        QUICLY_LOG_CONN(max_data_send, conn, { PTLS_LOG_ELEMENT_NUMBER(maximum, new_value); });
    }

    int one_rtt = conn->application != NULL && conn->application->one_rtt_writable;
    int mp_ready = one_rtt && multipath_is_ready(conn);
    size_t max_ps = mp_ready ? PTLS_ELEMENTSOF(conn->path_spaces) : 1;

    /* Advertise reserved ACK-path credit before an announcement can invoke an inline join. */
    if (mp_ready && (ret = send_mp_control_1v(conn, s, QUICLY_FRAME_TYPE_MAX_PATH_ID, conn->super.local.max_path_id,
                                              &conn->egress.max_path_id, &conn->super.stats.num_frames_sent.max_path_id)) != 0)
        return ret;

#if QUICLY_HAVE_FLEXICAST
    if (one_rtt && (ret = send_flexicast_control_frames(conn, s)) != 0)
        return ret;
#endif

    if (mp_ready) {
        if ((ret = send_mp_control_1v(conn, s, QUICLY_FRAME_TYPE_PATHS_BLOCKED, conn->egress.paths_blocked.max_path_id,
                                      &conn->egress.paths_blocked.sender, &conn->super.stats.num_frames_sent.paths_blocked)) != 0)
            return ret;

        for (size_t i = 0; i < max_ps; ++i) {
            quicly_path_space_t *ps = conn->path_spaces[i];
            if (ps == NULL || ps->path_id > conn->super.remote.max_path_id)
                continue;
            if (!path_id_is_abandoned(conn, ps->path_id)) {
                if (ps->path_cids_blocked.sender == QUICLY_SENDER_STATE_SEND &&
                    (ret = send_mp_control_2v(conn, s, QUICLY_FRAME_TYPE_PATH_CIDS_BLOCKED, QUICLY_FRAME_TYPE_PATH_CIDS_BLOCKED,
                                              ps->path_id, ps->path_cids_blocked.sequence, &ps->path_cids_blocked.sender,
                                              &conn->super.stats.num_frames_sent.path_cids_blocked)) != 0)
                    return ret;
                while (!path_id_is_abandoned(conn, ps->path_id) && ps->path_status.sender == QUICLY_SENDER_STATE_SEND) {
                    uint64_t sequence = ps->path_status.sequence;
                    ret = send_mp_control_2v(conn, s,
                                             ps->path_status.is_backup ? QUICLY_FRAME_TYPE_PATH_STATUS_BACKUP
                                                                       : QUICLY_FRAME_TYPE_PATH_STATUS_AVAILABLE,
                                             QUICLY_FRAME_TYPE_PATH_STATUS_AVAILABLE, ps->path_id, sequence,
                                             &ps->path_status.sender, &conn->super.stats.num_frames_sent.path_status);
                    /* allocation can commit a DATAGRAM packet and invoke the application, which may post a newer status; the old
                     * value has already reserved its wire size, so send the newer sequence in a separate frame */
                    if (ps->path_status.sequence != sequence && !path_id_is_abandoned(conn, ps->path_id))
                        ps->path_status.sender = QUICLY_SENDER_STATE_SEND;
                    if (ret != 0)
                        return ret;
                }
            }
            if (ps->path_abandon.sender == QUICLY_SENDER_STATE_SEND &&
                (ret = send_mp_control_2v(conn, s, QUICLY_FRAME_TYPE_PATH_ABANDON, QUICLY_FRAME_TYPE_PATH_ABANDON, ps->path_id,
                                          ps->path_abandon.error_code, &ps->path_abandon.sender,
                                          &conn->super.stats.num_frames_sent.path_abandon)) != 0)
                return ret;
        }
    }

    /* DATA_BLOCKED */
    if (conn->egress.data_blocked == QUICLY_SENDER_STATE_SEND && (ret = send_data_blocked(conn, s)) != 0)
        return ret;

    /* STREAMS_BLOCKED */
    if ((ret = send_streams_blocked(conn, 1, s)) != 0)
        return ret;
    if ((ret = send_streams_blocked(conn, 0, s)) != 0)
        return ret;

    if (one_rtt) { /* NEW_CONNECTION_ID */
        for (size_t pidx = 0; pidx < max_ps; pidx++) {
            quicly_path_space_t *ps = conn->path_spaces[pidx];
            if (ps == NULL || (mp_ready && ps->path_id > conn->super.remote.max_path_id) || path_id_is_abandoned(conn, ps->path_id))
                continue;
            size_t i, size = PTLS_ELEMENTSOF(ps->local_cid_set.cids);
            for (i = 0; i < size; i++) {
                /* PENDING CIDs are located at the front */
                struct st_quicly_local_cid_t *c = &ps->local_cid_set.cids[i];
                if (c->state != QUICLY_LOCAL_CID_STATE_PENDING)
                    break;
                if ((ret = send_new_connection_id(conn, s, ps, c)) != 0)
                    break;
            }
            quicly_local_cid_on_sent(&ps->local_cid_set, i);
            if (ret != 0)
                return ret;
        }
    }

    if (one_rtt) { /* RETIRE_CONNECTION_ID */
        for (size_t pidx = 0; pidx < max_ps; pidx++) {
            quicly_path_space_t *ps = conn->path_spaces[pidx];
            if (ps == NULL || (mp_ready && ps->path_id > conn->super.remote.max_path_id) || path_id_is_abandoned(conn, ps->path_id))
                continue;
            size_t i;
            for (i = 0; i < ps->remote_cid_set.retired.count; ++i) {
                uint64_t sequence = ps->remote_cid_set.retired.cids[i];
                if ((ret = send_retire_connection_id(conn, s, ps->path_id, sequence)) != 0)
                    break;
            }
            quicly_remote_cid_shift_retired(&ps->remote_cid_set, i);
            if (ret != 0)
                return ret;
        }
    }

    return 0;
}

static quicly_error_t send_other_control_frames(quicly_conn_t *conn, quicly_send_context_t *s)
{
    /* allocating a frame can commit a DATAGRAM and invoke callbacks that post controls for an earlier path; consume the pending bit
     * before each pass so that those requests trigger another pass */
    do {
        conn->egress.pending_flows &= ~QUICLY_PENDING_FLOW_OTHERS_BIT;
        quicly_error_t ret = send_other_control_frames_once(conn, s);
        if (ret != 0) {
            conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
            return ret;
        }
    } while ((conn->egress.pending_flows & QUICLY_PENDING_FLOW_OTHERS_BIT) != 0);
    return 0;
}

static quicly_error_t send_pmtud_probe(quicly_conn_t *conn, quicly_send_context_t *s)
{
    /* only send a standalone probe when no packet has been started and the path is eligible */
    if (s->num_datagrams > 0 || s->target.first_byte_at != NULL || !path_can_send_pmtud_probe(conn, s->path_index))
        return 0;

    quicly_path_space_t *ps = get_send_path(conn, s)->path_space;

    /* limit probing frequency */
    if (conn->stash.now < ps->recovery->pmtud.next_search_at)
        return 0;

    if (ps->recovery->pmtud.state == QUICLY_PMTUD_STATE_SEARCH_COMPLETE) {
        ps->recovery->pmtud.state = QUICLY_PMTUD_STATE_SEARCHING;
        ps->recovery->pmtud.lower_bound = ps->recovery->pmtud.current_mtu;
        ps->recovery->pmtud.upper_bound = pmtud_max_allowed(conn);
        ps->recovery->pmtud.lost_probes = 0;
    }

    uint16_t next_probe_size = (ps->recovery->pmtud.lower_bound + ps->recovery->pmtud.upper_bound + 1) / 2;
    if (ps->recovery->pmtud.upper_bound - ps->recovery->pmtud.lower_bound < 10) {
        /* stop searching */
        ps->recovery->pmtud.state = QUICLY_PMTUD_STATE_SEARCH_COMPLETE;
        ps->recovery->pmtud.next_search_at = conn->stash.now + 600 * 1000; /* Search again in 600s */
        return 0;
    }

    /* A probe consumes congestion and pacing windows. Defer without leaving an expired timer armed if there is not enough room for
     * the complete probe. An ACK or another input event can cause an earlier retry. */
    if (s->send_window < next_probe_size) {
        ps->recovery->pmtud.next_search_at = conn->stash.now + 1000;
        return 0;
    }

    /* We have a probe size! Let's temporarily override max_udp_payload_size and allocate a packet */
    uint16_t orig_max = ps->recovery->max_udp_payload_size;
    ps->recovery->max_udp_payload_size = next_probe_size;

    quicly_error_t ret;

    /* Allocate the probe packet */
    if ((ret = do_allocate_frame(conn, s, 1, ALLOCATE_FRAME_TYPE_ACK_ELICITING)) != 0) {
        ps->recovery->max_udp_payload_size = orig_max;
        if (ret == QUICLY_ERROR_SENDBUF_FULL) {
            ps->recovery->pmtud.next_search_at = conn->stash.now + 1000;
            return 0;
        }
        return ret;
    }

    /* Add PING frame */
    *s->dst++ = QUICLY_FRAME_TYPE_PING;
    ++conn->super.stats.num_frames_sent.ping;
    s->target.ack_eliciting = 1;
    s->target.full_size = 1;

    /* Remember next PN to be assigned to this probe */
    uint64_t probe_pn = ps->recovery->packet_number;
    assert(quicly_sentmap_is_open(&ps->recovery->loss.sentmap));
    ps->recovery->loss.sentmap._pending_packet->data.packet.is_pmtud_probe = 1;

    /* Commit the probe packet! */
    if ((ret = commit_send_packet(conn, s, 0)) != 0) {
        ps->recovery->max_udp_payload_size = orig_max;
        return ret;
    }

    /* Record probe info */
    ps->recovery->pmtud.probe_pn = probe_pn;
    ps->recovery->pmtud.probe_size = next_probe_size;

    /* Restore max_udp_payload_size to the current verified MTU! */
    ps->recovery->max_udp_payload_size = orig_max;

    return 0;
}

static int has_plpmtu_sized_inflight_packets(quicly_loss_t *loss, uint16_t plpmtu)
{
    quicly_sentmap_iter_t iter;
    const quicly_sent_packet_t *sent;

    quicly_sentmap_init_iter(&loss->sentmap, &iter);
    while ((sent = quicly_sentmap_get(&iter))->packet_number != UINT64_MAX) {
        if (!sent->is_pmtud_probe && sent->cc_bytes_in_flight != 0 && sent->pmtud_datagram_size > 1200 &&
            sent->pmtud_datagram_size <= plpmtu)
            return 1;
        quicly_sentmap_skip(&iter);
    }
    return 0;
}

static quicly_error_t service_path_loss_alarm(quicly_conn_t *conn, quicly_path_space_t *ps, size_t *min_packets_to_send,
                                              int *restrict_sending)
{
    quicly_error_t ret = 0;

    if (ps->recovery->loss.alarm_at <= conn->stash.now) {
        if ((ret = quicly_loss_on_alarm(&ps->recovery->loss, conn->stash.now, conn->super.remote.transport_params.max_ack_delay,
                                        conn->initial == NULL && conn->handshake == NULL, min_packets_to_send, restrict_sending,
                                        on_loss_detected_by_alarm)) != 0)
            return ret;
        assert(*min_packets_to_send > 0);
        if (quicly_is_multipath(conn) || has_application_path_eligibility(conn))
            ps->recovery->last_recovery_at = conn->stash.now_double;

        if (*restrict_sending) {
            if (get_egress_context(conn)->enable_pmtud && ps->recovery->loss.pto_count >= 2 &&
                ps->recovery->pmtud.current_mtu > 1200 &&
                has_plpmtu_sized_inflight_packets(&ps->recovery->loss, ps->recovery->pmtud.current_mtu))
                reset_pmtud_search(conn, ps, 1200, conn->stash.now + 5000);
            /* PTO: when handshake is in progress, send from the very first unacknowledged byte so as to maximize the chance of
             * making progress. When handshake is complete, transmit new data if any, else retransmit the oldest unacknowledged data
             * that is considered inflight. */
            QUICLY_PROBE(PTO, conn, conn->stash.now, ps->recovery->loss.sentmap.bytes_in_flight, ps->recovery->cc.cwnd,
                         ps->recovery->loss.pto_count);
            QUICLY_LOG_CONN(pto, conn, {
                PTLS_LOG_ELEMENT_NUMBER(inflight, ps->recovery->loss.sentmap.bytes_in_flight);
                PTLS_LOG_ELEMENT_NUMBER(cwnd, ps->recovery->cc.cwnd);
                PTLS_LOG_ELEMENT_NUMBER(pto_count, ps->recovery->loss.pto_count);
            });
            ++conn->super.stats.num_ptos;
            size_t bytes_to_mark = *min_packets_to_send * ps->recovery->max_udp_payload_size;
            if (conn->initial != NULL && (ret = mark_frames_on_pto(conn, ps, QUICLY_EPOCH_INITIAL, &bytes_to_mark)) != 0)
                return ret;
            if (bytes_to_mark != 0 && conn->handshake != NULL &&
                (ret = mark_frames_on_pto(conn, ps, QUICLY_EPOCH_HANDSHAKE, &bytes_to_mark)) != 0)
                return ret;
            /* after repeated PTOs on a multipath path, requeue the full 1-RTT flight when a healthy path can carry it */
            if (quicly_is_multipath(conn) && conn->initial == NULL && conn->handshake == NULL &&
                ps->recovery->loss.pto_count >= 2) {
                if (ps->addrs[0] != NULL)
                    ps->addrs[0]->probe_requested = 0;
                size_t mp_bytes = path_has_healthy_alternative(conn, ps) ? SIZE_MAX : bytes_to_mark;
                if (mp_bytes != 0 && (ret = mark_frames_on_pto(conn, ps, QUICLY_EPOCH_1RTT, &mp_bytes)) != 0)
                    return ret;
            } else if (bytes_to_mark != 0 && !scheduler_can_send(conn) &&
                       (quicly_is_client(conn) || conn->super.stats.handshake_confirmed_msec != UINT64_MAX) &&
                       (ret = mark_frames_on_pto(conn, ps, QUICLY_EPOCH_1RTT, &bytes_to_mark)) != 0) {
                return ret;
            }
        }
    }

    return 0;
}

static quicly_error_t emit_datagram_queue(quicly_conn_t *conn, quicly_send_context_t *s, quicly_datagram_queue_t *q,
                                          size_t *consumed, int is_unbound)
{
    quicly_error_t ret;
    struct st_quicly_conn_path_t *path = get_send_path(conn, s);
    quicly_path_space_t *ps = path->path_space;
    size_t overhead = calc_packet_overhead(conn, s);
    size_t max_pkt_space = ps->recovery->max_udp_payload_size > overhead ? ps->recovery->max_udp_payload_size - overhead : 0;
    size_t max_conn_space = is_unbound ? conn_max_datagram_frame_space(conn) : max_pkt_space;
    int check_rank = is_unbound && quicly_is_multipath(conn) && !has_application_data_policy(conn);
    unsigned path_rank = check_rank ? path_scheduling_rank(path) : 0;
    for (size_t i = 0; i != q->count; ++i) {
        size_t slot = (q->head + i) % q->capacity;
        quicly_datagram_entry_t *entry = q->entries + slot;
        ptls_iovec_t *payload = &entry->payload;
        size_t required_space = quicly_datagram_frame_capacity(*payload);
        /* drop frames larger than what the peer accepts or what any path on the connection can carry (RFC 9221 Section 3) */
        if (required_space > conn->super.remote.transport_params.max_datagram_frame_size || required_space > max_conn_space) {
            entry->consumed = 1;
            ++*consumed;
            continue;
        }
        /* skip unbound frames that need a larger-MTU path or prefer a higher-priority available path */
        if (required_space > max_pkt_space || (check_rank && path_rank > preferred_datagram_rank(conn, required_space)))
            continue;
        if ((ret = do_allocate_frame(conn, s, required_space, ALLOCATE_FRAME_TYPE_ACK_ELICITING)) != 0)
            return ret;
        if (s->dst_end - s->dst < required_space) {
            if (s->dst == s->dst_payload_from)
                *s->dst++ = QUICLY_FRAME_TYPE_PADDING;
            entry->consumed = 1;
            ++*consumed;
            continue;
        }
        s->dst = quicly_encode_datagram_frame(s->dst, *payload);
        ++conn->super.stats.num_frames_sent.datagram;
        QUICLY_PROBE(DATAGRAM_SEND, conn, conn->stash.now, payload->base, payload->len);
        QUICLY_LOG_CONN(datagram_send, conn, { PTLS_LOG_APPDATA_ELEMENT_HEXDUMP(payload, payload->base, payload->len); });
        entry->consumed = 1;
        ++*consumed;
    }
    return 0;
}

static quicly_error_t on_ack_datagram_scheduler(quicly_sentmap_t *map, const quicly_sent_packet_t *packet, int acked,
                                                quicly_sent_t *sent)
{
    (void)packet;
    (void)acked;
    quicly_conn_t *conn = get_conn_from_sentmap(map);
    quicly_datagram_scheduler_t *sched = conn->super.ctx->datagram_scheduler;
    if (sched != NULL && sched->on_acked != NULL)
        sched->on_acked(sched, conn, sent->data.datagram_scheduler.path_index, sent->data.datagram_scheduler.token,
                        map->current_event);
    return 0;
}

static quicly_error_t emit_datagram_scheduler(quicly_conn_t *conn, quicly_send_context_t *s)
{
    quicly_datagram_scheduler_t *sched = conn->super.ctx->datagram_scheduler;
    struct st_quicly_conn_path_t *path = get_send_path(conn, s);
    quicly_path_space_t *ps = path->path_space;
    if (sched == NULL || sched->peek == NULL || sched->write == NULL)
        return 0;

    while (!s->isolate_pulled_dgram_pkt) {
        path = get_send_path(conn, s);
        if (path == NULL || conn->super.state >= QUICLY_STATE_CLOSING || ps->abandon_deferred || path->abandoned)
            break;
        size_t max_frame_mtu = quicly_get_datagram_frame_mtu(conn, s->path_index);
        if (max_frame_mtu == 0)
            break;
        if (s->num_pulled_dgrams >= PTLS_ELEMENTSOF(s->pulled_dgrams)) {
            if (s->target.first_byte_at == NULL)
                break;
            if (!conn->super.ctx->allow_variable_datagram_sizes || QUICLY_PACKET_IS_INITIAL(s->payload_buf.datagram[0]))
                s->target.full_size = 1;
            quicly_error_t ret = commit_send_packet(conn, s, 0);
            if (ret != 0)
                return ret;
            continue;
        }
        size_t payload_len = 0;
        uint64_t token = 0;
        int isolate_pkt = 0;
        if (!sched->peek(sched, conn, s->path_index, max_frame_mtu, &payload_len, &token, &isolate_pkt))
            break;
        path = get_send_path(conn, s);
        if (path == NULL || conn->super.state >= QUICLY_STATE_CLOSING || ps->abandon_deferred || path->abandoned ||
            payload_len > quicly_get_datagram_frame_mtu(conn, s->path_index))
            break;

        size_t hdr_len = 1 + quicly_encodev_capacity(payload_len);
        size_t required_space = hdr_len + payload_len;
        int pkt_has_dgrams =
            s->target.first_byte_at != NULL && conn->super.stats.num_frames_sent.datagram != s->pkt_dgram_frames_start;
        int same_epoch = s->target.first_byte_at != NULL &&
                         (((*s->target.first_byte_at ^ s->current.first_byte) & QUICLY_PACKET_TYPE_BITMASK) == 0);
        int fits_open_pkt = same_epoch && !(isolate_pkt && pkt_has_dgrams) && (size_t)(s->dst_end - s->dst) >= required_space;
        uint8_t *staged = NULL;
        if (fits_open_pkt) {
            if (sched->write(sched, conn, s->path_index, token, s->dst + hdr_len, payload_len) != 0)
                break;
        } else {
            if (s->target.first_byte_at != NULL) {
                if (s->num_datagrams + 1 >= s->max_datagrams || s->send_window <= 0)
                    return QUICLY_ERROR_SENDBUF_FULL;
                if (!conn->super.ctx->allow_variable_datagram_sizes || QUICLY_PACKET_IS_INITIAL(s->payload_buf.datagram[0]))
                    s->target.full_size = 1;
                quicly_error_t ret = commit_send_packet(conn, s, 0);
                if (ret != 0)
                    return ret;
                /* commit callback may close connection, abandon path, or mutate queued tokens; recheck and re-peek */
                continue;
            }
            /* stage payload before opening a new packet so a write failure never leaves an empty packet open */
            size_t new_cap = ps->recovery->max_udp_payload_size;
            if (s->num_datagrams >= s->max_datagrams || s->send_window <= 0 ||
                (!conn->super.ctx->allow_variable_datagram_sizes && s->num_datagrams != 0 &&
                 s->datagrams[s->num_datagrams - 1].iov_len != new_cap) ||
                (size_t)(s->payload_buf.end - s->payload_buf.datagram) < new_cap)
                return QUICLY_ERROR_SENDBUF_FULL;
            if ((!path->initial || quicly_is_multipath(conn) || has_application_path_eligibility(conn)) &&
                calc_amplification_limit_allowance(conn, path) < new_cap)
                return QUICLY_ERROR_SENDBUF_FULL;
            staged = s->payload_buf.datagram + new_cap - payload_len;
            if (sched->write(sched, conn, s->path_index, token, staged, payload_len) != 0)
                break;
        }

        s->pulled_dgrams[s->num_pulled_dgrams++] = (quicly_datagram_packetized_t){.token = token, .payload_len = payload_len};
        quicly_error_t ret = do_allocate_frame(conn, s, required_space, ALLOCATE_FRAME_TYPE_ACK_ELICITING);
        if (ret != 0)
            return ret;
        if (sched->on_acked != NULL) {
            ps->recovery->loss.sentmap.always_notify_cb = on_ack_datagram_scheduler;
            quicly_sent_t *sent = quicly_sentmap_allocate(&ps->recovery->loss.sentmap, on_ack_datagram_scheduler);
            if (sent == NULL)
                return PTLS_ERROR_NO_MEMORY;
            sent->data.datagram_scheduler.token = token;
            sent->data.datagram_scheduler.path_index = s->path_index;
        }
        assert((size_t)(s->dst_end - s->dst) >= required_space);
        *s->dst++ = QUICLY_FRAME_TYPE_DATAGRAM_WITHLEN;
        s->dst = quicly_encodev(s->dst, payload_len);
        size_t payload_offset = (size_t)(s->dst - s->payload_buf.datagram);
        if (staged != NULL)
            memmove(s->dst, staged, payload_len);
        s->dst += payload_len;
        s->pulled_dgrams[s->num_pulled_dgrams - 1].payload_offset = payload_offset;
        ++conn->super.stats.num_frames_sent.datagram;
        QUICLY_PROBE(DATAGRAM_SEND, conn, conn->stash.now, s->payload_buf.datagram + payload_offset, payload_len);
        QUICLY_LOG_CONN(datagram_send, conn,
                        { PTLS_LOG_APPDATA_ELEMENT_HEXDUMP(payload, s->payload_buf.datagram + payload_offset, payload_len); });
        if (isolate_pkt)
            s->isolate_pulled_dgram_pkt = 1;
    }
    return 0;
}

static quicly_error_t do_send(quicly_conn_t *conn, quicly_send_context_t *s)
{
    int restrict_sending = 0, ack_only = 0, sent_pmtud_probe = 0;
    int validation_only = !path_can_send_packet(conn, s->path_index);
    struct st_quicly_conn_path_t *path = get_send_path(conn, s);
    quicly_path_space_t *send_ps = path->path_space;
    size_t min_packets_to_send = 0, orig_bytes_inflight = 0, path_dgrams_consumed = 0, conn_dgrams_consumed = 0;
    quicly_error_t ret = 0;

    assert(conn->egress.sending_ps == NULL);
    conn->egress.sending_ps = send_ps;

    if (path == send_ps->addrs[0] && (ret = service_path_loss_alarm(conn, send_ps, &min_packets_to_send, &restrict_sending)) != 0)
        goto Exit;
    if (min_packets_to_send > s->max_datagrams - s->num_datagrams)
        min_packets_to_send = s->max_datagrams - s->num_datagrams;

    /* disable ECN if zero packets were acked in the first 3 PTOs after probing began */
    if (send_ps->recovery->ecn.state == QUICLY_ECN_PROBING && send_ps->recovery->ecn.probing_started_at != INT64_MAX &&
        send_ps->recovery->ecn.probing_started_at + 3 * quicly_rtt_get_pto(&send_ps->recovery->loss.rtt,
                                                                           conn->super.remote.transport_params.max_ack_delay,
                                                                           send_ps->recovery->loss.conf->min_pto) <
            conn->stash.now) {
        update_ecn_state(conn, send_ps, QUICLY_ECN_OFF);
        /* TODO reset CC? */
    }

    setup_send_window(conn, path, send_ps, s, (uint64_t)min_packets_to_send * send_ps->recovery->max_udp_payload_size,
                      restrict_sending);

    orig_bytes_inflight = send_ps->recovery->loss.sentmap.bytes_in_flight;

    if (s->send_window == 0)
        ack_only = 1;

    s->dcid = get_dcid(conn, s->path_index);
    int path_zero_ack_due =
        s->path_index == 0 && ((conn->initial != NULL && conn->initial->super.send_ack_at <= conn->stash.now) ||
                               (conn->handshake != NULL && conn->handshake->super.send_ack_at <= conn->stash.now));

    /* send handshake flows */
    if (s->path_index == 0 && !validation_only) {
        if ((ret = send_handshake_flow(conn, QUICLY_EPOCH_INITIAL, s, ack_only,
                                       min_packets_to_send != 0 && may_send_initial_probe(conn))) != 0)
            goto Exit;
        if ((ret = send_handshake_flow(conn, QUICLY_EPOCH_HANDSHAKE, s, ack_only, min_packets_to_send != 0)) != 0)
            goto Exit;
    }

    /* setup 0-RTT or 1-RTT send context (as the availability of the two epochs are mutually exclusive, we can try 1-RTT first as an
     * optimization), then send application data if that succeeds */
    if (setup_send_space(conn, QUICLY_EPOCH_1RTT, s) != NULL || setup_send_space(conn, QUICLY_EPOCH_0RTT, s) != NULL) {
        /* A due PMTUD probe must be emitted before ordinary traffic so that a continuously backlogged connection cannot starve the
         * search. The probe commits itself as a standalone datagram, so stop building packets for this call when one is sent. */
        if (conn->application->one_rtt_writable && !s->maintenance_only && !validation_only && min_packets_to_send == 0 &&
            !restrict_sending) {
            if ((ret = send_pmtud_probe(conn, s)) != 0)
                goto Exit;
            if (s->num_datagrams != 0) {
                sent_pmtud_probe = 1;
                goto Exit;
            }
        }
        if (s->pmtud_probe_only)
            goto Exit;
        if (s->path_index != 0) { /* path validation on secondary paths and candidate addresses */
            assert(path != NULL);
            if (path->path_challenge.send_at <= conn->stash.now) {
                /* emit path challenge frame, doing exponential back off using PTO(initial_rtt) */
                if ((ret = send_path_challenge(conn, s, 0, path->path_challenge.data)) != 0)
                    goto Exit;
                if (path->path_challenge.num_sent == 0 && send_ps->path_id != 0 && path == send_ps->addrs[0]) {
                    send_ps->recovery->last_retransmittable_sent_at[QUICLY_EPOCH_1RTT] = conn->stash.now_double;
                    path->path_challenge.timing_valid = 1;
                }
                path->path_challenge.num_sent += 1;
                unsigned shift = path->path_challenge.num_sent - 1;
                if (shift > 30)
                    shift = 30;
                path->path_challenge.send_at =
                    conn->stash.now + ((3 * (int64_t)get_egress_context(conn)->loss.default_initial_rtt) << shift);
                s->recalc_send_probe_at = 1;
            }
            if (path->path_response.send_) {
                if ((ret = send_path_challenge(conn, s, 1, path->path_response.data)) != 0)
                    goto Exit;
                path->path_response.send_ = 0;
                s->recalc_send_probe_at = 1;
                /* for measuring RTT: server appends PING frame on new secondary logical paths to elicit ACK;
                 * candidate tuples on existing path IDs keep probe responses non-ack-eliciting */
                if (!quicly_is_client(conn) && send_ps->path_id != 0 && path == send_ps->addrs[0] && quicly_is_multipath(conn)) {
                    assert(s->dst < s->dst_end);
                    *s->dst++ = QUICLY_FRAME_TYPE_PING;
                    ++conn->super.stats.num_frames_sent.ping;
                    QUICLY_PROBE(PING_SEND, conn, conn->stash.now);
                    QUICLY_LOG_CONN(ping_send, conn, {});
                    s->target.ack_eliciting = 1;
                    send_ps->recovery->last_retransmittable_sent_at[QUICLY_EPOCH_1RTT] = conn->stash.now_double;
                }
            }
        }
        if (validation_only || s->target.full_size_value != 0)
            goto Exit;
        /* non probing frames are sent only on path zero or on a validated active multipath path */
        if (s->path_index == 0 ||
            (quicly_is_multipath(conn) && path == send_ps->addrs[0] && !path->probe_only && path_is_validated(path))) {
            /* PATH_ACK may be returned on any open path once the TLS handshake completes; walk every due PN space */
            if (conn->application->one_rtt_writable) {
                int mp_ready = multipath_is_ready(conn);
                size_t ack_ps_limit = mp_ready ? PTLS_ELEMENTSOF(conn->path_spaces) : 1;
                for (size_t i = 0; i < ack_ps_limit; ++i) {
                    quicly_path_space_t *ps = conn->path_spaces[i];
                    if (ps == NULL || ps->recovery == NULL || ps->recovery->pn_space == NULL ||
                        ps->recovery->pn_space->unacked_count == 0)
                        continue;
                    int ack_due = ps->recovery->pn_space->send_ack_at <= conn->stash.now;
                    /* preserve cross-epoch ACK coalescing on the initial path */
                    if (ps->path_id == 0 && path_zero_ack_due)
                        ack_due = 1;
                    if (ack_due && (ret = send_ack(conn, ps->recovery->pn_space, ps->path_id, mp_ready, s)) != 0)
                        goto Exit;
                }
            }
            if (!ack_only) {
                if (path->probe_requested ||
                    (min_packets_to_send != 0 && conn->super.stats.handshake_confirmed_msec != UINT64_MAX)) {
                    if ((ret = do_allocate_frame(conn, s, 1, ALLOCATE_FRAME_TYPE_ACK_ELICITING)) != 0)
                        goto Exit;
                    path->probe_requested = 0;
                    if (get_epoch(s->current.first_byte) == QUICLY_EPOCH_1RTT &&
                        conn->super.remote.transport_params.min_ack_delay_usec != UINT64_MAX) {
                        *s->dst++ = QUICLY_FRAME_TYPE_IMMEDIATE_ACK;
                        ++conn->super.stats.num_frames_sent.immediate_ack;
                        QUICLY_PROBE(IMMEDIATE_ACK_SEND, conn, conn->stash.now);
                        QUICLY_LOG_CONN(immediate_ack_send, conn, {});
                    } else {
                        *s->dst++ = QUICLY_FRAME_TYPE_PING;
                        ++conn->super.stats.num_frames_sent.ping;
                        QUICLY_PROBE(PING_SEND, conn, conn->stash.now);
                        QUICLY_LOG_CONN(ping_send, conn, {});
                    }
                }
                /* take actions only permitted for short header packets */
                if (conn->application->one_rtt_writable) {
                    /* send HANDSHAKE_DONE */
                    if ((conn->egress.pending_flows & QUICLY_PENDING_FLOW_HANDSHAKE_DONE_BIT) != 0 &&
                        (ret = send_handshake_done(conn, s)) != 0)
                        goto Exit;
                    /* post-handshake messages */
                    if ((conn->egress.pending_flows & (uint8_t)(1 << QUICLY_EPOCH_1RTT)) != 0) {
                        quicly_stream_t *stream = quicly_get_stream(conn, -(1 + QUICLY_EPOCH_1RTT));
                        assert(stream != NULL);
                        if ((ret = quicly_send_stream(stream, s)) != 0)
                            goto Exit;
                        resched_stream_data(stream);
                    }
                    if ((ret = send_other_control_frames(conn, s)) != 0)
                        goto Exit;
                    /* send NEW_TOKEN */
                    if ((conn->egress.pending_flows & QUICLY_PENDING_FLOW_NEW_TOKEN_BIT) != 0 &&
                        (ret = send_resumption_token(conn, s)) != 0)
                        goto Exit;
                }
                /* send stream-level control frames */
                if ((ret = send_stream_control_frames(conn, s)) != 0)
                    goto Exit;
                /* emit per-path DATAGRAMs first, then connection-wide and pull-scheduled DATAGRAMs after control frames */
                if (!s->maintenance_only) {
                    if (should_send_datagram_queue(conn, &send_ps->recovery->datagram_frame_payloads) &&
                        (ret = emit_datagram_queue(conn, s, &send_ps->recovery->datagram_frame_payloads, &path_dgrams_consumed,
                                                   0)) != 0)
                        goto Exit;
                    unsigned dg_pref =
                        quicly_is_multipath(conn) && !has_application_data_policy(conn) ? preferred_path_rank(conn) : 0;
                    if ((!s->suppress_streams || unbound_datagram_ready_on_path(conn, s->path_index, dg_pref, -1)) &&
                        should_send_datagram_queue(conn, &conn->egress.datagram_frame_payloads) &&
                        (ret = emit_datagram_queue(conn, s, &conn->egress.datagram_frame_payloads, &conn_dgrams_consumed, 1)) != 0)
                        goto Exit;
                    if (conn->super.ctx->datagram_scheduler != NULL && conn->application != NULL &&
                        conn->application->cipher.egress.key.aead != NULL && (ret = emit_datagram_scheduler(conn, s)) != 0)
                        goto Exit;
                    if (conn->super.state >= QUICLY_STATE_CLOSING || send_ps->abandon_deferred || path->abandoned)
                        goto Exit;
                }
                /* send STREAM frames */
                if (!s->maintenance_only && !s->suppress_streams && !s->isolate_pulled_dgram_pkt &&
                    (ret = conn->super.ctx->stream_scheduler->do_send(conn->super.ctx->stream_scheduler, conn, s)) != 0)
                    goto Exit;
                if (conn->super.state >= QUICLY_STATE_CLOSING || send_ps->abandon_deferred || path->abandoned)
                    goto Exit;
                /* once more, send control frames related to streams, as the state might have changed */
                if ((ret = send_stream_control_frames(conn, s)) != 0)
                    goto Exit;
                if ((conn->egress.pending_flows & QUICLY_PENDING_FLOW_OTHERS_BIT) != 0 &&
                    (ret = send_other_control_frames(conn, s)) != 0)
                    goto Exit;
            }
            /* stream operations might have requested emission of NEW_TOKEN at the tail; if so, try to bundle it */
            if ((conn->egress.pending_flows & QUICLY_PENDING_FLOW_NEW_TOKEN_BIT) != 0) {
                assert(conn->application->one_rtt_writable);
                if ((ret = send_resumption_token(conn, s)) != 0)
                    goto Exit;
            }
        }
    }

Exit:
    if (ret == QUICLY_ERROR_SENDBUF_FULL) {
        ret = 0;
        /* When the buffer becomes full for the first time, try to use jumpstart; acting after the buffer becomes full does not
         * delay switch to jump start, assuming that the buffer provided by the caller of quicly_send is no greater than the burst
         * size of the pacer (10 packets). PTO is excluded, as the send window is then capped to the probes regardless of CWND. */
        quicly_path_space_t *ps = send_ps;
        if (ps->recovery->try_jumpstart && ps->recovery->loss.rtt.minimum != FLT_MAX && !restrict_sending) {
            ps->recovery->try_jumpstart = 0;
            ps->recovery->jumpstart.new_rtt = 0;
            ps->recovery->jumpstart.cwnd = 0;
            if (ps->recovery->pacer != NULL && ps->recovery->cc.type->cc_jumpstart != NULL &&
                (get_egress_context(conn)->default_jumpstart_packets != 0 ||
                 get_egress_context(conn)->max_jumpstart_packets != 0) &&
                ps->recovery->cc.num_loss_episodes == 0) {
                ps->recovery->jumpstart.new_rtt = ceil(ps->recovery->loss.rtt.minimum);
                /* match path 0 initial CWND sizing while clamping secondary paths to their validated MTU */
                uint16_t js_mtu = ps == conn->path_spaces[0] ? conn->super.ctx->transport_params.max_udp_payload_size
                                                             : ps->recovery->max_udp_payload_size;
                if (js_mtu > conn->super.remote.transport_params.max_udp_payload_size)
                    js_mtu = conn->super.remote.transport_params.max_udp_payload_size;
                if (get_egress_context(conn)->max_jumpstart_packets != 0 && ps->recovery->jumpstart.prev_rate != 0 &&
                    ps->recovery->jumpstart.prev_rtt != 0) {
                    /* Careful Resume */
                    ps->recovery->jumpstart.cwnd = derive_jumpstart_cwnd(
                        get_egress_context(conn)->max_jumpstart_packets, js_mtu, ps->recovery->loss.rtt.minimum,
                        ps->recovery->jumpstart.prev_rate, ps->recovery->jumpstart.prev_rtt);
                } else if (get_egress_context(conn)->default_jumpstart_packets != 0) {
                    /* jumpstart without previous information */
                    ps->recovery->jumpstart.cwnd =
                        quicly_cc_calc_initial_cwnd(get_egress_context(conn)->default_jumpstart_packets, js_mtu);
                }
                /* Jumpstart only if the amount that can be sent in 1 RTT would be higher than without. Comparison target is CWND +
                 * inflight, as that is the amount that can be sent at most. Note the flow rate can become smaller due to packets
                 * paced across the entire RTT during jumpstart. */
                if (ps->recovery->jumpstart.cwnd <= ps->recovery->cc.cwnd + orig_bytes_inflight)
                    ps->recovery->jumpstart.cwnd = 0;
            }
            /* disengage jumpstart if configured to do so; observable from the probes as `jumpstart.cwnd == 0` */
            if (ps->recovery->jumpstart.cwnd > 0) {
                conn->super.stats.num_jumpstart_applicable = 1;
                if (get_egress_context(conn)->disengage_jumpstart)
                    ps->recovery->jumpstart.cwnd = 0;
                QUICLY_PROBE(ENTER_JUMPSTART, conn, conn->stash.now, ps->recovery->packet_number, ps->recovery->jumpstart.new_rtt,
                             ps->recovery->cc.cwnd, ps->recovery->jumpstart.cwnd);
                QUICLY_LOG_CONN(enter_jumpstart, conn, {
                    PTLS_LOG_ELEMENT_NUMBER(pn, ps->recovery->packet_number);
                    PTLS_LOG_ELEMENT_NUMBER(rtt, ps->recovery->jumpstart.new_rtt);
                    PTLS_LOG_ELEMENT_NUMBER(cwnd, ps->recovery->cc.cwnd);
                    PTLS_LOG_ELEMENT_NUMBER(jumpstart_cwnd, ps->recovery->jumpstart.cwnd);
                });
            }
            if (ps->recovery->jumpstart.cwnd > 0)
                ps->recovery->cc.type->cc_jumpstart(&ps->recovery->cc, ps->recovery->jumpstart.cwnd, ps->recovery->packet_number);
        }
    }
    if (ret == 0 && s->target.first_byte_at != NULL && (send_ps->abandon_deferred || path->abandoned) &&
        s->dst == s->dst_payload_from) {
        if (s->target.first_byte_at == s->payload_buf.datagram) {
            s->target.cipher = NULL;
            s->target.first_byte_at = NULL;
            if (quicly_sentmap_is_open(&send_ps->recovery->loss.sentmap))
                quicly_sentmap_commit(&send_ps->recovery->loss.sentmap, 0, 0);
        } else {
            *s->dst++ = QUICLY_FRAME_TYPE_PADDING;
        }
    }
    if (ret == 0 && s->target.first_byte_at != NULL) {
        /* last packet can be small-sized, unless it is the first flight sent from the client */
        if (QUICLY_PACKET_IS_INITIAL(s->payload_buf.datagram[0]) && (quicly_is_client(conn) || !ack_only))
            s->target.full_size = 1;
        ret = commit_send_packet(conn, s, 0);
    }
    if (s->num_pulled_dgrams != 0) {
        quicly_datagram_scheduler_t *dsched = conn->super.ctx->datagram_scheduler;
        if (dsched != NULL && dsched->abandon != NULL)
            dsched->abandon(dsched, conn, s->path_index, s->pulled_dgrams, s->num_pulled_dgrams);
        s->num_pulled_dgrams = 0;
        s->isolate_pulled_dgram_pkt = 0;
    }
    if (ret == 0 || s->target.first_byte_at == NULL) {
        if (path_dgrams_consumed != 0)
            consume_marked_datagrams(&send_ps->recovery->datagram_frame_payloads);
        if (conn_dgrams_consumed != 0)
            consume_marked_datagrams(&conn->egress.datagram_frame_payloads);
    } else {
        if (path_dgrams_consumed != 0)
            unmark_datagram_queue(&send_ps->recovery->datagram_frame_payloads);
        if (conn_dgrams_consumed != 0)
            unmark_datagram_queue(&conn->egress.datagram_frame_payloads);
    }
    conn->egress.sending_ps = NULL;
    if (send_ps->abandon_deferred) {
        send_ps->abandon_deferred = 0;
        send_ps->path_abandon.sender = QUICLY_SENDER_STATE_SEND;
        conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
        quicly_error_t abandon_ret = do_delete_path(conn, find_path_space_slot(conn, send_ps));
        if (ret == 0)
            ret = abandon_ret;
    }
    if (ret == 0 && (!s->pmtud_probe_only || s->num_datagrams != 0)) {
        /* a deadline inherited from Handshake only applies to ACKs coalesced with this flight */
        if (s->path_index == 0 && conn->application != NULL && conn->application->super.unacked_count == 0)
            conn->application->super.send_ack_at = INT64_MAX;
        /* update timers, cc and delivery rate estimator states */
        int can_send_stream_data = scheduler_can_send(conn);
        if (!can_send_stream_data) {
            for (size_t i = 0; i < PTLS_ELEMENTSOF(conn->path_spaces); ++i)
                if (conn->path_spaces[i] != NULL && conn->path_spaces[i]->recovery != NULL)
                    conn->path_spaces[i]->recovery->stats_has_sendable_data = 0;
        }
        int path_has_stream_data =
            can_send_stream_data && path == send_ps->addrs[0] && !path->abandoned && !path->probe_only && path_is_validated(path) &&
            (!quicly_is_multipath(conn)
                 ? !s->suppress_streams
                 : application_path_can_send_data(conn, s->path_index,
                                                  has_application_data_policy(conn) ? 0 : preferred_path_rank(conn)));
        int path_can_send_stream = path_has_stream_data && !s->maintenance_only && !s->suppress_streams;
        update_send_alarm(conn, can_send_stream_data, !path->abandoned && path == send_ps->addrs[0] ? send_ps : NULL);
        update_ratemeter(conn, send_ps, path_can_send_stream, sent_pmtud_probe || s->num_datagrams == s->max_datagrams,
                         pacer_can_send_at(send_ps) > conn->stash.now);
        /* ordinary data remains queued even when this send only serviced PTO or maintenance */
        if (path == send_ps->addrs[0])
            send_ps->recovery->stats_has_sendable_data = path_has_stream_data && conn->super.remote.address_validation.validated;
        if (!restrict_sending && send_ps->recovery->loss.sentmap.bytes_in_flight >= send_ps->recovery->cc.cwnd) {
            enter_cc_limited(send_ps);
        } else if (!sent_pmtud_probe) {
            exit_cc_limited(conn, send_ps, path_has_stream_data);
        }
        if (s->num_datagrams != 0)
            update_idle_timeout(conn, 0);
    }
    return ret;
}

static struct st_quicly_conn_path_t *get_active_path(quicly_conn_t *conn, size_t path_index, int require_validated)
{
    struct st_quicly_conn_path_t *path = get_path(conn, path_index);
    if (path == NULL || path != path->path_space->addrs[0] || path->abandoned || path->path_space->abandon_deferred)
        return NULL;
    if (require_validated && (path->probe_only || !path_is_validated(path)))
        return NULL;
    return path;
}

static void update_path_datagram_ratemeter(quicly_conn_t *conn, quicly_path_space_t *ps, size_t path_index, unsigned *pref_rank)
{
    int can_send_stream = scheduler_can_send(conn);
    if (can_send_stream && quicly_is_multipath(conn)) {
        if (*pref_rank == UINT_MAX)
            *pref_rank = preferred_path_rank(conn);
        can_send_stream = application_path_can_send_data(conn, path_index, *pref_rank);
    }
    exit_cc_limited(conn, ps, can_send_stream);
    lock_now(conn, 1);
    update_ratemeter(conn, ps, can_send_stream, 0, 0);
    unlock_now(conn);
}

void quicly_send_datagram_frames_path(quicly_conn_t *conn, size_t path_index, ptls_iovec_t *datagrams, size_t num_datagrams)
{
    struct st_quicly_conn_path_t *path = get_active_path(conn, path_index, 0);
    if (num_datagrams == 0 || path == NULL)
        return;
    size_t current = quicly_get_num_datagram_frames_path(conn, path_index),
           limit = quicly_get_max_datagram_frames_path(conn, path_index);
    if (current >= limit)
        return;
    if (num_datagrams > limit - current)
        num_datagrams = limit - current;
    size_t enqueued = enqueue_datagram_queue(conn, &path->path_space->recovery->datagram_frame_payloads, datagrams, num_datagrams);
    unsigned pref_rank = UINT_MAX;
    if (enqueued != 0 && !path->probe_only && path_is_validated(path) &&
        path->path_space->recovery->loss.sentmap.bytes_in_flight >= path->path_space->recovery->cc.cwnd)
        update_path_datagram_ratemeter(conn, path->path_space, path_index, &pref_rank);
}

int quicly_set_max_udp_payload_size(quicly_conn_t *conn, uint16_t max_size)
{
    if (conn == NULL || (max_size != 0 && max_size < QUICLY_MIN_CLIENT_INITIAL_SIZE))
        return -1;
    conn->egress.max_udp_payload_size = max_size;
    clamp_path_max_udp_payload_sizes(conn, 1);
    return 0;
}

void quicly_send_datagram_frames(quicly_conn_t *conn, ptls_iovec_t *datagrams, size_t num_datagrams)
{
    if (num_datagrams == 0)
        return;
    size_t enqueued = enqueue_datagram_queue(conn, &conn->egress.datagram_frame_payloads, datagrams, num_datagrams);
    if (enqueued == 0)
        return;
    int is_mp = quicly_is_multipath(conn);
    size_t max_ps = is_mp ? QUICLY_MAX_PATH_SPACES : 1;
    unsigned pref_rank = UINT_MAX;
    for (size_t i = 0; i < max_ps; ++i) {
        quicly_path_space_t *ps = conn->path_spaces[i];
        if (ps != NULL && get_active_path(conn, i, 1) != NULL &&
            ps->recovery->loss.sentmap.bytes_in_flight >= ps->recovery->cc.cwnd) {
            update_path_datagram_ratemeter(conn, ps, i, &pref_rank);
        }
    }
}

void quicly_datagram_scheduler_notify(quicly_conn_t *conn, size_t path_index)
{
    struct st_quicly_conn_path_t *path = conn != NULL ? get_active_path(conn, path_index, 1) : NULL;
    if (path == NULL)
        return;
    quicly_path_space_t *ps = path->path_space;
    unsigned pref_rank = UINT_MAX;
    if (ps->recovery->loss.sentmap.bytes_in_flight >= ps->recovery->cc.cwnd || !path_has_sendable_datagrams(conn, ps))
        update_path_datagram_ratemeter(conn, ps, path_index, &pref_rank);
}

size_t quicly_get_num_datagram_frames_path(quicly_conn_t *conn, size_t path_index)
{
    struct st_quicly_conn_path_t *path = get_active_path(conn, path_index, 0);
    if (path == NULL)
        return 0;
    size_t count = path->path_space->recovery->datagram_frame_payloads.count;
    quicly_datagram_scheduler_t *sched = conn->super.ctx->datagram_scheduler;
    if (sched != NULL && sched->count_path != NULL)
        count += sched->count_path(sched, conn, path_index);
    return count;
}

size_t quicly_get_max_datagram_frames_path(quicly_conn_t *conn, size_t path_index)
{
    return get_active_path(conn, path_index, 0) != NULL ? datagram_queue_limit(conn) : 0;
}

int quicly_has_datagram_frames(quicly_conn_t *conn)
{
    if (conn->egress.datagram_frame_payloads.count > 0)
        return 1;
    quicly_datagram_scheduler_t *sched = conn->super.ctx->datagram_scheduler;
    for (size_t i = 0; i < PTLS_ELEMENTSOF(conn->path_spaces); ++i) {
        if (conn->path_spaces[i] != NULL && conn->path_spaces[i]->recovery != NULL) {
            if (conn->path_spaces[i]->recovery->datagram_frame_payloads.count > 0)
                return 1;
            if (sched != NULL && sched->count_path != NULL && conn->path_spaces[i]->addrs[0] != NULL &&
                !conn->path_spaces[i]->addrs[0]->abandoned && !conn->path_spaces[i]->abandon_deferred &&
                sched->count_path(sched, conn, i) > 0)
                return 1;
        }
    }
    return 0;
}

size_t quicly_get_datagram_frame_mtu(quicly_conn_t *conn, size_t path_index)
{
    if (conn == NULL || conn->super.state != QUICLY_STATE_CONNECTED || conn->application == NULL ||
        !conn->application->one_rtt_writable)
        return 0;
    struct st_quicly_conn_path_t *path = get_active_path(conn, path_index, 1);
    if (path == NULL || !path_has_usable_dcid(path))
        return 0;
    size_t capacity = path_max_datagram_frame_space(conn, path_index);
    if (capacity > conn->super.remote.transport_params.max_datagram_frame_size)
        capacity = conn->super.remote.transport_params.max_datagram_frame_size;
    /* subtract 1-byte DATAGRAM_WITHLEN type plus 1-, 2-, or 4-byte length varint */
    if (capacity < 3)
        return 0;
    if (capacity <= 65)
        return capacity - 2;
    if (capacity == 66)
        return 63;
    if (capacity <= 16386)
        return capacity - 3;
    if (capacity <= 16388)
        return 16383;
    return capacity - 5;
}

size_t quicly_get_datagram_payload_limit(quicly_conn_t *conn, size_t path_index)
{
    size_t mtu = quicly_get_datagram_frame_mtu(conn, path_index);
    if (mtu == 0)
        return 0;
    if (quicly_get_num_datagram_frames_path(conn, path_index) >= quicly_get_max_datagram_frames_path(conn, path_index))
        return 0;
    return mtu;
}

void quicly_discard_datagram_frames(quicly_conn_t *conn, size_t path_index)
{
    if (conn == NULL)
        return;
    struct st_quicly_conn_path_t *path = get_path(conn, path_index);
    if (path == NULL || path != path->path_space->addrs[0])
        return;
    clear_datagram_queue(&path->path_space->recovery->datagram_frame_payloads);
    if (conn->super.ctx->datagram_scheduler != NULL && conn->super.ctx->datagram_scheduler->discard_path != NULL)
        conn->super.ctx->datagram_scheduler->discard_path(conn->super.ctx->datagram_scheduler, conn, path_index);
    /* dropping the queued tail ends the CC-limited period before newly queued data is sent */
    if (path->path_space->recovery->cc_limited_end_pn == UINT64_MAX &&
        path->path_space->recovery->loss.sentmap.bytes_in_flight < path->path_space->recovery->cc.cwnd) {
        int can_send_stream =
            scheduler_can_send(conn) &&
            (!quicly_is_multipath(conn) || (!path->abandoned && !path->probe_only && path_is_validated(path) &&
                                            application_path_can_send_data(conn, path_index, preferred_path_rank(conn))));
        exit_cc_limited(conn, path->path_space, can_send_stream);
    }
}

int quicly_set_cc(quicly_conn_t *conn, quicly_cc_type_t *cc)
{
    quicly_cc_t next[QUICLY_MAX_PATH_SPACES];
    uint8_t switched[QUICLY_MAX_PATH_SPACES] = {0};

    for (size_t i = 0; i < PTLS_ELEMENTSOF(conn->path_spaces); ++i) {
        quicly_path_space_t *ps = conn->path_spaces[i];
        if (ps == NULL || ps->recovery == NULL)
            continue;
        next[i] = ps->recovery->cc;
        if (!cc->cc_switch(&next[i]))
            goto Fail;
        switched[i] = 1;
        if (!cc_supports_ecn(conn, next[i].type) || (next[i].type->cc_get_pacing != NULL && ps->recovery->pacer == NULL))
            goto Fail;
    }

    int any_changed = 0;
    for (size_t i = 0; i < PTLS_ELEMENTSOF(conn->path_spaces); ++i) {
        if (!switched[i])
            continue;
        quicly_path_space_t *ps = conn->path_spaces[i];
        quicly_cc_type_t *prev = ps->recovery->cc.type;
        if (prev != next[i].type && prev->cc_dispose != NULL)
            prev->cc_dispose(&ps->recovery->cc);
        ps->recovery->cc = next[i];
        if (prev != next[i].type) {
            any_changed = 1;
            configure_bbr_path(ps);
        }
        if (next[i].type->cc_get_pacing == NULL && !get_egress_context(conn)->pacing && ps->recovery->pacer != NULL) {
            free(ps->recovery->pacer);
            ps->recovery->pacer = NULL;
        }
    }
    if (any_changed)
        conn->stash.cc_switched = 1;
    return 1;

Fail:
    for (size_t i = 0; i < PTLS_ELEMENTSOF(conn->path_spaces); ++i) {
        if (switched[i] && conn->path_spaces[i]->recovery->cc.type != next[i].type && next[i].type->cc_dispose != NULL)
            next[i].type->cc_dispose(&next[i]);
    }
    return 0;
}

int quicly_get_alt_egress(quicly_conn_t *conn)
{
    return conn->egress.alt_ctx;
}

static quicly_error_t do_send_closed(quicly_conn_t *conn, quicly_send_context_t *s)
{
    int can_emit = s->path_index != SIZE_MAX && can_send_close_on_path(conn, s->path_index) && s->max_datagrams > s->num_datagrams;
    quicly_error_t ret = 0;

    /* free connection when closing period expires, even before emitting CONNECTION_CLOSE */
    if (conn->stash.now >= conn->connection_close.close_end_at) {
        destroy_all_streams(conn, 0, 0);
        return QUICLY_ERROR_FREE_CONNECTION;
    }

    if (conn->super.state == QUICLY_STATE_CLOSING && conn->connection_close.send_close_at <= conn->stash.now) {
        if (can_emit) {
            /* destroy all streams; doing so is delayed until the emission of CONNECTION_CLOSE frame to allow quicly_close to be
             * called from a stream handler */
            destroy_all_streams(conn, 0, 0);
            /* send CONNECTION_CLOSE in all epochs valid on this path (secondary paths only carry 1-RTT) */
            s->dcid = get_dcid(conn, s->path_index);
            for (size_t epoch = s->path_index == 0 ? 0 : QUICLY_EPOCH_1RTT; epoch < QUICLY_NUM_EPOCHS; ++epoch) {
                if ((ret = send_connection_close(conn, epoch, s)) != 0)
                    return ret;
            }
            /* datagrams sent by the client that carry Initial packets are padded to full size (RFC 9000 Section 14.1) */
            if (quicly_is_client(conn) && (s->payload_buf.datagram[0] & QUICLY_PACKET_TYPE_BITMASK) == QUICLY_PACKET_TYPE_INITIAL)
                s->target.full_size = 1;
            if ((ret = commit_send_packet(conn, s, 0)) != 0)
                return ret;
            conn->connection_close.send_close_at = INT64_MAX;
        } else if (s->max_datagrams == 0) {
            /* wait at least 1ms */
            conn->connection_close.send_close_at = conn->stash.now + 1;
        }
    }

    return 0;
}

int quicly_is_path_available(quicly_conn_t *conn, size_t path_index)
{
    struct st_quicly_conn_path_t *path = get_active_path(conn, path_index, 1);
    return path != NULL && path_has_usable_dcid(path);
}

quicly_error_t quicly_send_on_path(quicly_conn_t *conn, quicly_send_context_t *s, size_t path_index, size_t *packets_sent)
{
    if (packets_sent != NULL)
        *packets_sent = 0;
    struct st_quicly_conn_path_t *path = get_active_path(conn, path_index, 1);
    if (conn->super.state >= QUICLY_STATE_CLOSING || path == NULL || !path_can_send_packet(conn, path_index) ||
        s->num_datagrams == s->max_datagrams || (s->num_datagrams != 0 && s->path_index != path_index))
        return 0;

    int suppress_streams = s->suppress_streams;
    if (!s->maintenance_only) {
        unsigned preferred_rank = quicly_is_multipath(conn) && !has_application_data_policy(conn) ? preferred_path_rank(conn) : 0;
        if (!application_path_can_send_data(conn, path_index, preferred_rank))
            suppress_streams = 1;
    }

    size_t num_datagrams_before = s->num_datagrams;
    s->path_index = path_index;
    if (path->dcid == UINT64_MAX && !setup_path_dcid(conn, path_index)) {
        if (quicly_is_multipath(conn))
            schedule_path_cids_blocked(conn, path->path_space);
        return 0;
    }
    int prev_suppress = s->suppress_streams;
    s->suppress_streams = suppress_streams;
    quicly_error_t ret = do_send(conn, s);
    s->suppress_streams = prev_suppress;
    if (packets_sent != NULL)
        *packets_sent = s->num_datagrams - num_datagrams_before;
    return ret;
}

static quicly_error_t send_path_control(quicly_conn_t *conn, quicly_send_context_t *s, size_t path_index)
{
    struct st_quicly_conn_path_t *path = get_path(conn, path_index);
    if (path == NULL || path != path->path_space->addrs[0] || path->probe_only || !path_is_validated(path))
        return 0;
    s->maintenance_only = 1;
    quicly_error_t ret = quicly_send_on_path(conn, s, path_index, NULL);
    s->maintenance_only = 0;
    return ret;
}

static quicly_error_t send_path_maintenance(quicly_conn_t *conn, quicly_send_context_t *s)
{
    quicly_error_t ret = 0;
    if (!quicly_is_multipath(conn) || s->num_datagrams != 0 || s->max_datagrams == 0)
        return 0;

    int any_ack_due = 0;
    for (size_t p = 0; p < PTLS_ELEMENTSOF(conn->path_spaces); ++p) {
        quicly_path_space_t *ps = conn->path_spaces[p];
        if (ps != NULL && ps->recovery != NULL && ps->recovery->pn_space != NULL && ps->recovery->pn_space->unacked_count != 0 &&
            ps->recovery->pn_space->send_ack_at <= conn->stash.now)
            any_ack_due = 1;
    }

    /* Probe paths even when the data scheduler avoids them, so an ACK can restore their eligibility. */
    {
        for (size_t p = 0; p < PTLS_ELEMENTSOF(conn->path_spaces); ++p) {
            quicly_path_space_t *ps = conn->path_spaces[p];
            if (ps == NULL || ps->recovery == NULL || ps->recovery->loss.alarm_at > conn->stash.now)
                continue;
            if ((ret = send_path_control(conn, s, p)) != 0 || s->num_datagrams != 0)
                return ret;
        }
    }

    /* prefer the receiving path for ACKs */
    for (size_t p = 0; p < PTLS_ELEMENTSOF(conn->path_spaces); ++p) {
        quicly_path_space_t *ps = conn->path_spaces[p];
        if (ps == NULL || ps->recovery == NULL)
            continue;
        struct st_quicly_pn_space_t *pn = ps->recovery->pn_space;
        if (pn == NULL || pn->unacked_count == 0 || pn->send_ack_at > conn->stash.now)
            continue;
        if ((ret = send_path_control(conn, s, p)) != 0 || s->num_datagrams != 0)
            return ret;
    }

    /* if the receiving path cannot send, return its ACKs on another open path */
    if (any_ack_due) {
        for (size_t p = 0; p < PTLS_ELEMENTSOF(conn->path_spaces); ++p) {
            if (conn->path_spaces[p] != NULL && ((ret = send_path_control(conn, s, p)) != 0 || s->num_datagrams != 0))
                return ret;
        }
    }

    /* service due connection or stream control frames */
    for (size_t p = 0; p < PTLS_ELEMENTSOF(conn->path_spaces); ++p) {
        quicly_path_space_t *ps = conn->path_spaces[p];
        struct st_quicly_conn_path_t *path = ps != NULL ? ps->addrs[0] : NULL;
        if (path == NULL || !path_has_pending_control(conn, p) || path_ordinary_send_at(conn, path) > conn->stash.now)
            continue;
        if ((ret = send_path_control(conn, s, p)) != 0 || s->num_datagrams != 0)
            return ret;
    }

    return 0;
}

/* explicitly queued DATAGRAMs remain candidates even on non-preferred paths */
static int builtin_path_has_work(quicly_conn_t *conn, size_t path_index, unsigned preferred_rank)
{
    if (!quicly_is_path_available(conn, path_index))
        return 0;
    int can_send_data = application_path_can_send_data(conn, path_index, preferred_rank);
    if (conn->super.state >= QUICLY_STATE_CLOSING || !quicly_is_path_available(conn, path_index))
        return 0;
    struct st_quicly_conn_path_t *path = get_path(conn, path_index);
    return can_send_data || unbound_datagram_ready_on_path(conn, path_index, preferred_rank, can_send_data) ||
           should_send_datagram_queue(conn, &path->path_space->recovery->datagram_frame_payloads) ||
           should_send_datagram_scheduler(conn, path_index);
}

static quicly_error_t default_path_scheduler_do_send(struct st_quicly_path_scheduler_t *sched, quicly_conn_t *conn,
                                                     quicly_send_context_t *s)
{
    if (!quicly_is_multipath(conn))
        return quicly_send_on_path(conn, s, 0, NULL);

Restart:
    if (conn->super.state >= QUICLY_STATE_CLOSING)
        return 0;
    uint64_t abandoned_before = conn->super.ctx->datagram_scheduler != NULL ? count_abandoned_path_ids(conn) : 0;
    unsigned preferred_rank = preferred_path_rank(conn);
    size_t paths[QUICLY_MAX_PATH_SPACES], count = 0;
    for (size_t i = 0; i < QUICLY_MAX_PATH_SPACES; ++i) {
        if (builtin_path_has_work(conn, i, preferred_rank))
            paths[count++] = i;
        if (conn->super.state >= QUICLY_STATE_CLOSING ||
            (conn->super.ctx->datagram_scheduler != NULL && count_abandoned_path_ids(conn) != abandoned_before))
            goto Restart;
    }

    /* order by min-RTT, preferring measured RTTs over initial estimates */
    for (size_t i = 0; i + 1 < count; ++i) {
        for (size_t j = i + 1; j < count; ++j) {
            quicly_rtt_t *rtt_i = &get_path(conn, paths[i])->path_space->recovery->loss.rtt;
            quicly_rtt_t *rtt_j = &get_path(conn, paths[j])->path_space->recovery->loss.rtt;
            if ((rtt_i->latest != 0 ? rtt_i->smoothed : FLT_MAX) > (rtt_j->latest != 0 ? rtt_j->smoothed : FLT_MAX)) {
                size_t tmp = paths[i];
                paths[i] = paths[j];
                paths[j] = tmp;
            }
        }
    }
    for (size_t i = 0; i < count; ++i) {
        quicly_error_t ret = quicly_send_on_path(conn, s, paths[i], NULL);
        if (ret != 0 || s->num_datagrams != 0)
            return ret;
    }
    s->path_index = 0;
    return 0;
}

quicly_path_scheduler_t quicly_default_path_scheduler = {default_path_scheduler_do_send};

/* requeue reliable ranges and rearm recovery timer even when no socket can emit a probe */
static quicly_error_t service_unavailable_path_recovery(quicly_conn_t *conn)
{
    if (conn->super.state >= QUICLY_STATE_CLOSING || (!quicly_is_multipath(conn) && !has_application_path_eligibility(conn)))
        return 0;

    size_t max_ps = quicly_is_multipath(conn) ? PTLS_ELEMENTSOF(conn->path_spaces) : 1;
    for (size_t p = 0; p < max_ps; ++p) {
        quicly_path_space_t *ps = conn->path_spaces[p];
        if (ps == NULL || ps->addrs[0] == NULL || ps->addrs[0]->abandoned || ps->recovery->loss.alarm_at > conn->stash.now)
            continue;
        if (!ps->addrs[0]->probe_only && path_is_validated(ps->addrs[0]) && path_can_send_packet(conn, p))
            continue;
        size_t min_packets = 0;
        int restrict_sending = 0;
        quicly_error_t ret;
        if ((ret = service_path_loss_alarm(conn, ps, &min_packets, &restrict_sending)) != 0)
            return ret;
        update_send_alarm(conn, scheduler_can_send(conn), ps);
    }
    return 0;
}

/* validation precedes data scheduling and stays on the address being validated */
static quicly_error_t send_path_validation(quicly_conn_t *conn, quicly_send_context_t *s)
{
    if (!path_validation_ready(conn) || conn->egress.send_probe_at > conn->stash.now || s->max_datagrams == 0)
        return 0;

    quicly_error_t ret;
    for (s->path_index = 1; s->path_index < QUICLY_MAX_PATH_INDICES; ++s->path_index) {
        struct st_quicly_conn_path_t *path = get_path(conn, s->path_index);
        if (path == NULL || !path_can_send_validation(conn, s->path_index) || path_validation_at(path) > conn->stash.now)
            continue;
        if (path->dcid == UINT64_MAX && !setup_path_dcid(conn, s->path_index)) {
            if (quicly_is_multipath(conn))
                schedule_path_cids_blocked(conn, path->path_space);
            s->recalc_send_probe_at = 1;
            continue;
        }
        s->maintenance_only = quicly_is_multipath(conn);
        s->suppress_streams = !s->maintenance_only && !application_path_can_send_data(conn, s->path_index, 0);
        ret = do_send(conn, s);
        s->suppress_streams = 0;
        s->maintenance_only = 0;
        if (ret != 0)
            return ret;
        if (s->num_datagrams != 0) {
            assert(conn->stash.now < path->path_challenge.send_at);
            break;
        }
    }
    return 0;
}

quicly_error_t quicly_send(quicly_conn_t *conn, quicly_address_t *dest, quicly_address_t *src, struct iovec *datagrams,
                           size_t *num_datagrams, void *buf, size_t bufsize)
{
    quicly_send_context_t s = {.current = {.first_byte = -1},
                               .datagrams = datagrams,
                               .max_datagrams = *num_datagrams,
                               .payload_buf = {.datagram = buf, .end = (uint8_t *)buf + bufsize}};
    quicly_error_t ret;

    lock_now(conn, 0);

    if (conn->super.state < QUICLY_STATE_CLOSING) {
        /* check connection-wide limits before consulting send deadline */
        if (conn->idle_timeout.at <= conn->stash.now) {
            QUICLY_PROBE(IDLE_TIMEOUT, conn, conn->stash.now);
            QUICLY_LOG_CONN(idle_timeout, conn, {});
            goto CloseNow;
        }
        if ((conn->initial != NULL || conn->handshake != NULL) &&
            conn->created_at + (double)conn->super.ctx->handshake_timeout_rtt_multiplier *
                                   fmax(1.0, conn->path_spaces[0]->recovery->loss.rtt.smoothed) <=
                conn->stash.now) {
            QUICLY_PROBE(HANDSHAKE_TIMEOUT, conn, conn->stash.now, conn->stash.now - conn->created_at,
                         (uint32_t)conn->path_spaces[0]->recovery->loss.rtt.smoothed);
            QUICLY_LOG_CONN(handshake_timeout, conn, {
                PTLS_LOG_ELEMENT_NUMBER(elapsed, conn->stash.now - conn->created_at);
                PTLS_LOG_ELEMENT_NUMBER(rtt_smoothed, (uint32_t)conn->path_spaces[0]->recovery->loss.rtt.smoothed);
            });
            conn->super.stats.num_handshake_timeouts++;
            goto CloseNow;
        }
        uint64_t initial_handshake_sent = conn->super.stats.num_packets.initial_sent + conn->super.stats.num_packets.handshake_sent;
        assert(initial_handshake_sent >= conn->version_negotiation.handshake_packets_sent_at_start);
        initial_handshake_sent -= conn->version_negotiation.handshake_packets_sent_at_start;
        if (initial_handshake_sent > conn->super.ctx->max_initial_handshake_packets) {
            QUICLY_PROBE(INITIAL_HANDSHAKE_PACKET_EXCEED, conn, conn->stash.now, initial_handshake_sent);
            QUICLY_LOG_CONN(initial_handshake_packet_exceed, conn,
                            { PTLS_LOG_ELEMENT_NUMBER(num_packets, initial_handshake_sent); });
            conn->super.stats.num_initial_handshake_exceeded++;
            goto CloseNow;
        }

        if ((ret = service_unavailable_path_recovery(conn)) != 0)
            goto Exit;
    }

    /* bail out if there's nothing scheduled to be sent */
    if (conn->stash.now < quicly_get_first_timeout(conn)) {
        ret = 0;
        goto Exit;
    }

    if (conn->super.state < QUICLY_STATE_CLOSING) {
        /* retention and deadline reporting use the same per-path deadline */
        int is_mp = quicly_is_multipath(conn);
        quicly_path_space_t *ps0 = conn->path_spaces[0];
        /* Check for a CID key change on a scheduled send after the handshake. Each path issues its own sequence numbers. */
        if (conn->initial == NULL && conn->handshake == NULL) {
            size_t max_ps = is_mp ? PTLS_ELEMENTSOF(conn->path_spaces) : 1;
            for (size_t i = 0; i < max_ps; ++i) {
                quicly_path_space_t *ps = conn->path_spaces[i];
                if (ps == NULL || ps->path_id > conn->super.remote.max_path_id || path_id_is_abandoned(conn, ps->path_id))
                    continue;
                int exhausted;
                if (quicly_local_cid_rotate(&ps->local_cid_set, &exhausted)) {
                    ++conn->super.stats.num_local_cid_rotations;
                    QUICLY_PROBE(LOCAL_CID_ROTATE, conn, conn->stash.now, ps->local_cid_set.retire_prior_to);
                    QUICLY_LOG_CONN(local_cid_rotate, conn, {
                        PTLS_LOG_ELEMENT_NUMBER(path_id, ps->path_id);
                        PTLS_LOG_ELEMENT_NUMBER(retire_prior_to, ps->local_cid_set.retire_prior_to);
                    });
                    conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
                } else if (exhausted) {
                    conn->super.stats.num_local_cid_exhaustion = 1;
                }
            }
        }
        int has_cands = ps0 != NULL && path_space_has_candidates(ps0);
        if (is_mp || has_cands) {
            size_t expired_paths = 0;
            size_t max_ps = is_mp ? PTLS_ELEMENTSOF(conn->path_spaces) : 1;
            for (size_t p = 0; p < max_ps; ++p) {
                quicly_path_space_t *ps = conn->path_spaces[p];
                if (ps == NULL)
                    continue;
                for (size_t a = 0; a < PTLS_ELEMENTSOF(ps->addrs); ++a) {
                    struct st_quicly_conn_path_t *path = ps->addrs[a];
                    size_t idx = encode_flat_path_index(p, a);
                    if (path != NULL && !path->abandoned && path->path_challenge.send_at <= conn->stash.now) {
                        if (path->path_challenge.num_sent > conn->super.ctx->max_probe_packets) {
                            if ((ret = delete_path(conn, idx)) != 0) {
                                initiate_close(conn, ret, QUICLY_FRAME_TYPE_PADDING, NULL);
                                break;
                            }
                            if (is_mp && !has_any_non_abandoned_path(conn, NULL)) {
                                initiate_close(conn, QUICLY_TRANSPORT_ERROR_NO_VIABLE_PATH, QUICLY_FRAME_TYPE_PADDING, NULL);
                                break;
                            }
                            s.recalc_send_probe_at = 1;
                            continue;
                        }
                        if (path->path_challenge.num_sent != 0 &&
                            (!path_validation_ready(conn) || !path_can_send_validation(conn, idx))) {
                            path->path_challenge.num_sent += 1;
                            unsigned shift = path->path_challenge.num_sent - 1;
                            if (shift > 30)
                                shift = 30;
                            path->path_challenge.send_at =
                                conn->stash.now + ((3 * (int64_t)get_egress_context(conn)->loss.default_initial_rtt) << shift);
                            s.recalc_send_probe_at = 1;
                        }
                    }
                    if (path != NULL && abandoned_path_expires_at(conn, path) <= conn->stash.now) {
                        if ((ret = expire_abandoned_path_state(conn, idx)) != 0)
                            goto Exit;
                        if (p == 0 && a == 0 && is_mp)
                            ++expired_paths;
                    }
                    if (conn->path_spaces[p] == NULL) {
                        ++expired_paths;
                        break;
                    }
                }
                if (conn->super.state >= QUICLY_STATE_CLOSING)
                    break;
            }
            if (expired_paths != 0 && conn->super.state < QUICLY_STATE_CLOSING) {
                for (size_t i = 0; i < expired_paths; ++i)
                    replenish_local_max_path_id(conn);
                if ((ret = provision_multipath_cids(conn)) != 0)
                    goto Exit;
            }
        }

        /* advertise CID starvation on active multipath paths; signal can ride on any path with a DCID */
        if (is_mp && conn->super.state < QUICLY_STATE_CLOSING) {
            for (size_t i = 0; i < PTLS_ELEMENTSOF(conn->path_spaces); ++i) {
                quicly_path_space_t *ps = conn->path_spaces[i];
                if (ps != NULL && ps->addrs[0] != NULL && !ps->addrs[0]->abandoned && !path_has_usable_dcid(ps->addrs[0]))
                    schedule_path_cids_blocked(conn, ps);
            }
        }
    }

    /* select an open path for connection-level control and logging when path 0 is unusable */
    int (*can_use_control_path)(quicly_conn_t *, size_t) =
        conn->super.state >= QUICLY_STATE_CLOSING ? can_send_close_on_path : path_can_send_validation;
    size_t control_path_index = 0;
    if (!can_use_control_path(conn, control_path_index)) {
        for (control_path_index = 1; control_path_index < QUICLY_MAX_PATH_INDICES; ++control_path_index)
            if (can_use_control_path(conn, control_path_index))
                break;
        if (control_path_index == QUICLY_MAX_PATH_INDICES) {
            s.path_index = SIZE_MAX;
            ret = conn->super.state >= QUICLY_STATE_CLOSING ? do_send_closed(conn, &s) : 0;
            goto Exit;
        }
    }

    PTLS_LOG_DEFINE_POINT(quicly, send, send_logpoint);
    int log_send = QUICLY_PROBE_ENABLED(SEND) ||
                   (ptls_log_point_maybe_active(&send_logpoint) &
                    ptls_log_conn_maybe_active(ptls_get_log_state(conn->crypto.tls), ptls_log_getsni_ptls(conn->crypto.tls))) != 0;
    if ((conn->super.state >= QUICLY_STATE_CLOSING || control_path_index < QUICLY_MAX_PATH_SPACES || log_send) &&
        get_path(conn, control_path_index)->dcid == UINT64_MAX) {
        if (!setup_path_dcid(conn, control_path_index)) {
            ret = 0;
            goto Exit;
        }
    }
    if (log_send) {
        const quicly_cid_t *dcid = get_dcid(conn, control_path_index);
        QUICLY_PROBE(SEND, conn, conn->stash.now, conn->super.state, QUICLY_PROBE_HEXDUMP(dcid->cid, dcid->len));
        QUICLY_LOG_CONN(send, conn, {
            PTLS_LOG_ELEMENT_NUMBER(state, conn->super.state);
            PTLS_LOG_ELEMENT_HEXDUMP(dcid, dcid->cid, dcid->len);
        });
    }

    if (conn->super.state >= QUICLY_STATE_CLOSING) {
        s.path_index = control_path_index;
        ret = do_send_closed(conn, &s);
        goto Exit;
    }

    if ((ret = send_path_validation(conn, &s)) != 0 || conn->super.state >= QUICLY_STATE_CLOSING)
        goto Exit;
    /* protocol progress precedes application scheduling */
    if ((ret = send_path_maintenance(conn, &s)) != 0)
        goto Exit;
    /* otherwise, emit non-probing packets */
    /* PMTUD deadlines are path-specific and must take precedence over the application path scheduler. Otherwise, ordinary traffic
     * on a preferred path can indefinitely starve a due probe on another active path. */
    if (s.num_datagrams == 0 && get_egress_context(conn)->enable_pmtud && ptls_handshake_is_complete(conn->crypto.tls)) {
        s.pmtud_probe_only = 1;
        for (size_t i = 0; i < PTLS_ELEMENTSOF(conn->path_spaces); ++i) {
            quicly_path_space_t *ps = conn->path_spaces[i];
            if (!path_can_send_pmtud_probe(conn, i) || ps->recovery->loss.alarm_at <= conn->stash.now ||
                ps->recovery->pmtud.next_search_at > conn->stash.now)
                continue;
            size_t packets_sent = 0;
            if ((ret = quicly_send_on_path(conn, &s, i, &packets_sent)) != 0)
                goto Exit;
            if (packets_sent != 0)
                break;
        }
        s.pmtud_probe_only = 0;
    }
    /* A send call returns datagrams for one path and one GSO segment size. If a path-validation or PMTUD probe was emitted above,
     * return it by itself instead of appending scheduler-selected traffic that might use another path or datagram size. */
    if (s.num_datagrams == 0) {
        quicly_path_scheduler_t *sched =
            conn->super.ctx->path_scheduler != NULL ? conn->super.ctx->path_scheduler : &quicly_default_path_scheduler;
        if ((ret = sched->do_send(sched, conn, &s)) != 0 || conn->super.state >= QUICLY_STATE_CLOSING)
            goto Exit;
    } else {
        ret = 0;
    }

    assert_consistency(conn, s.num_datagrams != 0 && get_send_path(conn, &s) == get_send_path(conn, &s)->path_space->addrs[0]
                                 ? get_send_path(conn, &s)->path_space
                                 : NULL);

Exit:
    if (s.recalc_send_probe_at)
        recalc_send_probe_at(conn);
    if (s.num_datagrams != 0) {
        struct st_quicly_conn_path_t *sent_path = get_path(conn, s.path_index);
        conn->egress.ecn.last_ps = sent_path->path_space;
        *dest = sent_path->address.remote;
        *src = sent_path->address.local;
    }
    *num_datagrams = s.num_datagrams;
    unlock_now(conn);
    return ret;

CloseNow:
    conn->super.state = QUICLY_STATE_DRAINING;
    destroy_all_streams(conn, 0, 0);
    ret = QUICLY_ERROR_FREE_CONNECTION;
    goto Exit;
}

uint8_t quicly_send_get_ecn_bits(quicly_conn_t *conn)
{
    quicly_path_space_t *ps = conn->egress.ecn.last_ps != NULL ? conn->egress.ecn.last_ps : conn->path_spaces[0];
    return ps->recovery->ecn.state == QUICLY_ECN_OFF ? 0 : is_l4s(conn) ? 1 : 2; /* NON-ECT, ECT(1), or ECT(0) */
}

size_t quicly_send_close_invalid_token(quicly_context_t *ctx, uint32_t protocol_version, ptls_iovec_t dest_cid,
                                       ptls_iovec_t src_cid, const char *err_desc, void *datagram)
{
    struct st_quicly_cipher_context_t egress = {};
    const quicly_salt_t *salt;

    /* setup keys */
    if ((salt = quicly_get_salt(protocol_version)) == NULL)
        return SIZE_MAX;
    if (setup_initial_encryption(get_aes128gcmsha256(ctx), NULL, &egress, src_cid, 0,
                                 ptls_iovec_init(salt->initial, sizeof(salt->initial)), NULL) != 0)
        return SIZE_MAX;

    uint8_t *dst = datagram, *length_at;

    /* build packet */
    PTLS_BUILD_ASSERT(QUICLY_SEND_PN_SIZE == 2);
    *dst++ = QUICLY_PACKET_TYPE_INITIAL | 0x1 /* 2-byte PN */;
    dst = quicly_encode32(dst, protocol_version);
    *dst++ = dest_cid.len;
    memcpy(dst, dest_cid.base, dest_cid.len);
    dst += dest_cid.len;
    *dst++ = src_cid.len;
    memcpy(dst, src_cid.base, src_cid.len);
    dst += src_cid.len;
    *dst++ = 0;        /* token_length = 0 */
    length_at = dst++; /* length_at to be filled in later as 1-byte varint */
    *dst++ = 0;        /* PN = 0 */
    *dst++ = 0;        /* ditto */
    uint8_t *payload_from = dst;
    dst = quicly_encode_close_frame(dst, QUICLY_ERROR_GET_ERROR_CODE(QUICLY_TRANSPORT_ERROR_INVALID_TOKEN),
                                    QUICLY_FRAME_TYPE_PADDING, err_desc);

    /* determine the size of the packet, make adjustments */
    dst += egress.aead->algo->tag_size;
    assert(dst - (uint8_t *)datagram <= QUICLY_MIN_CLIENT_INITIAL_SIZE);
    assert(dst - length_at - 1 < 64);
    *length_at = dst - length_at - 1;
    size_t datagram_len = dst - (uint8_t *)datagram;

    /* encrypt packet */
    quicly_default_crypto_engine.encrypt_packet(&quicly_default_crypto_engine, NULL, egress.header_protection, egress.aead,
                                                ptls_iovec_init(datagram, datagram_len), 0, payload_from - (uint8_t *)datagram, 0,
                                                0);

    dispose_cipher(&egress);
    return datagram_len;
}

size_t quicly_send_stateless_reset(quicly_context_t *ctx, const void *src_cid, void *payload)
{
    uint8_t *base = payload;

    /* build stateless reset packet */
    ctx->tls->random_bytes(base, QUICLY_STATELESS_RESET_PACKET_MIN_LEN - QUICLY_STATELESS_RESET_TOKEN_LEN);
    base[0] = (base[0] & ~QUICLY_LONG_HEADER_BIT) | QUICLY_QUIC_BIT;
    if (!ctx->cid_encryptor->generate_stateless_reset_token(
            ctx->cid_encryptor, base + QUICLY_STATELESS_RESET_PACKET_MIN_LEN - QUICLY_STATELESS_RESET_TOKEN_LEN, src_cid))
        return SIZE_MAX;

    return QUICLY_STATELESS_RESET_PACKET_MIN_LEN;
}

quicly_error_t quicly_send_resumption_token(quicly_conn_t *conn)
{
    assert(!quicly_is_client(conn));

    if (conn->super.ctx->generate_resumption_token == NULL)
        return 0;

    if (conn->super.state <= QUICLY_STATE_CONNECTED) {
        ++conn->egress.new_token.generation;
        conn->egress.pending_flows |= QUICLY_PENDING_FLOW_NEW_TOKEN_BIT;
    }
    return 0;
}

static quicly_error_t enter_close(quicly_conn_t *conn, int local_is_initiating, int wait_draining)
{
    quicly_error_t ret;

    assert(conn->super.state < QUICLY_STATE_CLOSING);

    /* release all inflight info and record connection-wide closing deadline */
    if ((ret = discard_sentmap_by_epoch(conn, ~0u)) != 0)
        return ret;

    int64_t close_end_at =
        local_is_initiating || wait_draining ? (int64_t)ceil(conn->stash.now_double + get_max_sentmap_expiration_time(conn)) : 0;
    if (local_is_initiating) {
        conn->super.state = QUICLY_STATE_CLOSING;
        conn->connection_close.send_close_at = 0;
    } else {
        conn->super.state = QUICLY_STATE_DRAINING;
        conn->connection_close.send_close_at = INT64_MAX;
    }
    conn->connection_close.close_end_at = close_end_at;

    setup_next_send(conn);

    return 0;
}

static int set_connection_close(quicly_conn_t *conn, quicly_error_t err, uint64_t frame_type, const char *reason_phrase,
                                size_t reason_phrase_len, int is_remote)
{
    assert(conn->connection_close.reason_phrase == NULL && "never called twice");

    if (QUICLY_ERROR_IS_QUIC_APPLICATION(err)) {
        conn->connection_close.err = err;
        conn->connection_close.frame_type = UINT64_MAX;
    } else {
        assert(frame_type != UINT64_MAX);
        if (QUICLY_TRANSPORT_ERROR_CRYPTO(0) <= err && err <= QUICLY_TRANSPORT_ERROR_CRYPTO(0xff)) {
            /* TLS alerts use the that of picotls */
            uint8_t tls_alert = err - QUICLY_TRANSPORT_ERROR_CRYPTO(0);
            conn->connection_close.err = is_remote ? PTLS_ALERT_TO_PEER_ERROR(tls_alert) : PTLS_ALERT_TO_SELF_ERROR(tls_alert);
        } else {
            conn->connection_close.err = err;
        }
        conn->connection_close.frame_type = frame_type;
    }
    if ((conn->connection_close.reason_phrase = malloc(reason_phrase_len + 1)) == NULL)
        return PTLS_ERROR_NO_MEMORY;
    memcpy(conn->connection_close.reason_phrase, reason_phrase, reason_phrase_len);
    conn->connection_close.reason_phrase[reason_phrase_len] = '\0';
    conn->connection_close.is_remote = is_remote;

    return 0;
}

quicly_error_t initiate_close(quicly_conn_t *conn, quicly_error_t err, uint64_t frame_type, const char *reason_phrase)
{
    quicly_error_t ret;

    if (conn->super.state >= QUICLY_STATE_CLOSING)
        return 0;

    if (reason_phrase == NULL)
        reason_phrase = "";

    if ((ret = enter_close(conn, 1, 0)) != 0 ||
        (ret = set_connection_close(conn, err, frame_type, reason_phrase, strlen(reason_phrase), 0)) != 0)
        return ret;
    if (conn->super.ctx->closed != NULL)
        conn->super.ctx->closed->cb(conn->super.ctx->closed, conn);
    return 0;
}

quicly_error_t quicly_close(quicly_conn_t *conn, quicly_error_t err, const char *reason_phrase)
{
    quicly_error_t ret;

    assert(err == 0 || QUICLY_ERROR_IS_QUIC_APPLICATION(err) || QUICLY_ERROR_IS_CONCEALED(err));

    lock_now(conn, 1);
    ret = initiate_close(conn, err, QUICLY_FRAME_TYPE_PADDING /* used when err == 0 */, reason_phrase);
    unlock_now(conn);

    return ret;
}

#if QUICLY_HAVE_FLEXICAST
quicly_error_t quicly_flexicast_handle_receive_error(quicly_conn_t *conn, int result)
{
    if (conn == NULL)
        return QUICLY_TRANSPORT_ERROR_INTERNAL;
    /* without source authentication, multicast-flow errors stay isolated from the unicast connection */
    (void)result;
    return 0;
}
#endif

quicly_error_t quicly_get_or_open_stream(quicly_conn_t *conn, uint64_t stream_id, quicly_stream_t **stream)
{
    quicly_error_t ret = 0;

    if ((*stream = quicly_get_stream(conn, stream_id)) != NULL)
        goto Exit;

    if (quicly_stream_is_client_initiated(stream_id) != quicly_is_client(conn)) {
        /* check if stream id is within the bounds */
        if (stream_id / 4 >= quicly_get_ingress_max_streams(conn, quicly_stream_is_unidirectional(stream_id))) {
            ret = QUICLY_TRANSPORT_ERROR_STREAM_LIMIT;
            goto Exit;
        }
        /* open new streams upto given id */
        struct st_quicly_conn_streamgroup_state_t *group = get_streamgroup_state(conn, stream_id);
        if (group->next_stream_id <= stream_id) {
            uint64_t max_stream_data_local, max_stream_data_remote;
            if (quicly_stream_is_unidirectional(stream_id)) {
                max_stream_data_local = conn->super.ctx->transport_params.max_stream_data.uni;
                max_stream_data_remote = 0;
            } else {
                max_stream_data_local = conn->super.ctx->transport_params.max_stream_data.bidi_remote;
                max_stream_data_remote = conn->super.remote.transport_params.max_stream_data.bidi_local;
            }
            do {
                if ((*stream = open_stream(conn, group->next_stream_id, (uint32_t)max_stream_data_local, max_stream_data_remote)) ==
                    NULL) {
                    ret = PTLS_ERROR_NO_MEMORY;
                    goto Exit;
                }
                QUICLY_PROBE(STREAM_ON_OPEN, conn, conn->stash.now, *stream);
                QUICLY_LOG_CONN(stream_on_open, conn, { PTLS_LOG_ELEMENT_NUMBER(stream_id, (*stream)->stream_id); });
                /* count the stream before calling the callback, as it remains in `conn->streams` even if the callback fails */
                ++group->num_streams;
                group->next_stream_id += 4;
                if ((ret = conn->super.ctx->stream_open->cb(conn->super.ctx->stream_open, *stream)) != 0) {
                    *stream = NULL;
                    goto Exit;
                }
            } while (stream_id != (*stream)->stream_id);
            /* Opening streams can exhaust previously advertised credit after room has already become available. */
            if (should_send_max_streams(conn, quicly_stream_is_unidirectional(stream_id)))
                conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
        }
    } else if (stream_id >= get_streamgroup_state(conn, stream_id)->next_stream_id) {
        /* locally-initiated stream that has not yet been created (RFC 9000 Sections 19.5, 19.8, 19.10) */
        ret = QUICLY_TRANSPORT_ERROR_STREAM_STATE;
    }

Exit:
    return ret;
}

static quicly_error_t handle_crypto_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_stream_frame_t frame;
    quicly_stream_t *stream;
    quicly_error_t ret;

    if ((ret = quicly_decode_crypto_frame(&state->src, state->end, &frame)) != 0)
        return ret;
    stream = quicly_get_stream(conn, -(quicly_stream_id_t)(1 + state->epoch));
    assert(stream != NULL);
    return apply_stream_frame(stream, &frame);
}

static quicly_error_t handle_stream_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_stream_frame_t frame;
    quicly_stream_t *stream;
    quicly_error_t ret;

    if ((ret = quicly_decode_stream_frame(state->frame_type, &state->src, state->end, &frame)) != 0)
        return ret;
    QUICLY_PROBE(QUICTRACE_RECV_STREAM, conn, conn->stash.now, frame.stream_id, frame.offset, frame.data.len, (int)frame.is_fin);
    if (!quicly_stream_has_receive_side(quicly_is_client(conn), frame.stream_id))
        return QUICLY_TRANSPORT_ERROR_STREAM_STATE;
    if ((ret = quicly_get_or_open_stream(conn, frame.stream_id, &stream)) != 0 || stream == NULL)
        return ret;
    return apply_stream_frame(stream, &frame);
}

static quicly_error_t handle_reset_stream_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_reset_stream_frame_t frame;
    quicly_stream_t *stream;
    quicly_error_t ret;

    if ((ret = quicly_decode_reset_stream_frame(state->frame_type, &state->src, state->end, &frame)) != 0)
        return ret;
    switch (state->frame_type) {
    case QUICLY_FRAME_TYPE_RESET_STREAM:
        QUICLY_PROBE(RESET_STREAM_RECEIVE, conn, conn->stash.now, frame.stream_id, frame.app_error_code, frame.final_size);
        QUICLY_LOG_CONN(reset_stream_receive, conn, {
            PTLS_LOG_ELEMENT_NUMBER(stream_id, (quicly_stream_id_t)frame.stream_id);
            PTLS_LOG_ELEMENT_NUMBER(app_error_code, frame.app_error_code);
            PTLS_LOG_ELEMENT_NUMBER(final_size, frame.final_size);
        });
        break;
    case QUICLY_FRAME_TYPE_RESET_STREAM_AT:
        QUICLY_PROBE(RESET_STREAM_AT_RECEIVE, conn, conn->stash.now, frame.stream_id, frame.app_error_code, frame.final_size,
                     frame.reliable_size);
        QUICLY_LOG_CONN(reset_stream_at_receive, conn, {
            PTLS_LOG_ELEMENT_NUMBER(stream_id, (quicly_stream_id_t)frame.stream_id);
            PTLS_LOG_ELEMENT_NUMBER(app_error_code, frame.app_error_code);
            PTLS_LOG_ELEMENT_NUMBER(final_size, frame.final_size);
            PTLS_LOG_ELEMENT_NUMBER(reliable_size, frame.reliable_size);
        });
        break;
    }

    if (!quicly_stream_has_receive_side(quicly_is_client(conn), frame.stream_id))
        return QUICLY_TRANSPORT_ERROR_STREAM_STATE;
    if ((ret = quicly_get_or_open_stream(conn, frame.stream_id, &stream)) != 0 || stream == NULL)
        return ret;

    if ((int64_t)frame.final_size > stream->_send_aux.max_stream_data_sender.committed)
        return QUICLY_TRANSPORT_ERROR_FLOW_CONTROL;

    /* early return if the stream has already been completely delivered */
    if (quicly_recvstate_transfer_complete(&stream->recvstate))
        return 0;

    uint64_t allocated_before = stream->recvstate.app_error_code == UINT64_MAX
                                    ? frame.final_size
                                    : quicly_recvstate_bytes_allocated(&stream->recvstate),
             bytes_missing;

    if ((ret = quicly_recvstate_reset(&stream->recvstate, frame.final_size, frame.reliable_size, frame.app_error_code,
                                      &bytes_missing)) != 0)
        return ret;

    /* update connection-level flow control */
    if (stream->conn->ingress.max_data.bytes_consumed + bytes_missing > stream->conn->ingress.max_data.sender.committed)
        return QUICLY_TRANSPORT_ERROR_FLOW_CONTROL;
    stream->conn->ingress.max_data.bytes_consumed += bytes_missing;

    /* Return the credit of the bytes that the reset has placed out of reach. The credit held for the stream extends up to the final
     * size until the first reset, as that is what the peer has consumed, and up to the offset of allocation thereafter; the
     * difference between the two before and after this reset is returned. The credit of the rest stays tied to the memory and is
     * returned in `destroy_stream`. A subsequent reset therefore returns credit only if it lowers the offset of allocation, by
     * reducing the Reliable Size. */
    release_ingress_credit(conn, allocated_before - quicly_recvstate_bytes_allocated(&stream->recvstate));

    /* early return if still waiting for data due to a reliable reset */
    if (!quicly_recvstate_transfer_complete(&stream->recvstate))
        return 0;

    /* A reset with a non-zero Reliable Size ends the stream as a FIN does, through `on_receive`, which is invoked with zero bytes.
     * Other resets are surfaced through `on_receive_reset`, unless the application has chosen to receive them in the same way by
     * leaving it NULL. */
    if (frame.reliable_size != 0 || stream->callbacks->on_receive_reset == NULL) {
        QUICLY_PROBE(STREAM_ON_RECEIVE, stream->conn, stream->conn->stash.now, stream, (size_t)0, (size_t)0, (size_t)0);
        QUICLY_LOG_CONN(stream_on_receive, stream->conn, {
            PTLS_LOG_ELEMENT_NUMBER(stream_id, stream->stream_id);
            PTLS_LOG_ELEMENT_NUMBER(buf_off, 0);
            PTLS_LOG_ELEMENT_NUMBER(apply_off, 0);
            PTLS_LOG_ELEMENT_NUMBER(apply_len, 0);
        });
        stream->callbacks->on_receive(stream, 0, "", 0);
    } else {
        quicly_error_t err = QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE(stream->recvstate.app_error_code);
        QUICLY_PROBE(STREAM_ON_RECEIVE_RESET, stream->conn, stream->conn->stash.now, stream, err);
        QUICLY_LOG_CONN(stream_on_receive_reset, stream->conn, {
            PTLS_LOG_ELEMENT_NUMBER(stream_id, stream->stream_id);
            PTLS_LOG_ELEMENT_NUMBER(err, err);
        });
        stream->callbacks->on_receive_reset(stream, err);
    }
    if (stream->conn->super.state >= QUICLY_STATE_CLOSING)
        return QUICLY_ERROR_IS_CLOSING;
    if (stream_is_destroyable(stream))
        destroy_stream(stream, 0);

    return 0;
}

static quicly_error_t handle_reset_stream_at_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    /* recognize the frame only when we have declared our willingness to receive it */
    if (!conn->super.ctx->transport_params.reset_stream_at)
        return QUICLY_TRANSPORT_ERROR_FRAME_ENCODING;

    return handle_reset_stream_frame(conn, state);
}

/**
 * Validates the ECN counts carried by an ACK frame (RFC 9000, Section 13.4.2) and returns their increases.
 */
static void handle_ecn_feedback(quicly_conn_t *conn, quicly_path_space_t *ps, uint8_t epoch, const quicly_ack_frame_t *frame,
                                int is_ack_ecn, quicly_cc_ecn_counts_t *increases)
{
    *increases = (quicly_cc_ecn_counts_t){0};

    if (ps == NULL)
        ps = conn->path_spaces[0];

    /* return if ECN is already turned off, PN belongs to the previous path, or if the ACK is not advancing */
    if (ps->recovery->ecn.state == QUICLY_ECN_OFF || frame->largest_acknowledged < ps->recovery->pn_path_start ||
        frame->largest_acknowledged < ps->recovery->loss.largest_acked_packet_plus1.per_epoch[epoch])
        return;

    /* the slot of `ecn_counts` where packets not marked CE should be counted: ECT(1) for L4S, ECT(0) otherwise */
    const size_t ect_index = is_l4s(conn);

    uint64_t *ecn_counts = epoch == QUICLY_EPOCH_1RTT ? ps->recovery->ecn_acked_counts : conn->egress.ecn.counts[epoch];

    /* if the peer signal is suspicious, turn off ECN */
    if (!is_ack_ecn || frame->ecn_counts[!ect_index] != 0 || frame->ecn_counts[ect_index] + frame->ecn_counts[2] == 0 ||
        frame->ecn_counts[ect_index] < ecn_counts[ect_index] || frame->ecn_counts[2] < ecn_counts[2] ||
        frame->ecn_counts[ect_index] + frame->ecn_counts[2] > ps->recovery->packet_number) {
        update_ecn_state(conn, ps, QUICLY_ECN_OFF);
        return;
    }

    /* validation complete; calculate the increase */
    increases->ce = frame->ecn_counts[2] - ecn_counts[2];
    increases->total = frame->ecn_counts[ect_index] - ecn_counts[ect_index] + increases->ce;

    /* update counters */
    conn->super.stats.num_packets.acked_ecn_counts[ect_index] += increases->total - increases->ce;
    conn->super.stats.num_packets.acked_ecn_counts[2] += increases->ce;
    ps->recovery->num_packets.acked_ecn_counts[ect_index] += increases->total - increases->ce;
    ps->recovery->num_packets.acked_ecn_counts[2] += increases->ce;
    ecn_counts[ect_index] = frame->ecn_counts[ect_index];
    ecn_counts[2] = frame->ecn_counts[2];

    /* call probing done if ECN reporting has been observed the first time */
    if (ps->recovery->ecn.state == QUICLY_ECN_PROBING && increases->total != 0)
        update_ecn_state(conn, ps, QUICLY_ECN_ON);

    if (increases->ce != 0) {
        QUICLY_PROBE(ECN_CONGESTION, conn, conn->stash.now, conn->super.stats.num_packets.acked_ecn_counts[2]);
        QUICLY_LOG_CONN(ecn_congestion, conn,
                        { PTLS_LOG_ELEMENT_NUMBER(ce_count, conn->super.stats.num_packets.acked_ecn_counts[2]); });
    }
}

static quicly_error_t process_ack_frame_core(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state, uint64_t path_id,
                                             quicly_ack_frame_t *frame)
{
    quicly_sentmap_iter_t iter;
    struct {
        uint64_t pn;
        double sent_at;
    } largest_newly_acked = {UINT64_MAX, INFINITY};
    size_t bytes_acked = 0;
    int includes_ack_eliciting = 0, includes_late_ack = 0;
    uint64_t largest_late_acked = UINT64_MAX;
    quicly_error_t ret;

    /* peer cannot identify a path above our advertised limit */
    if (path_id > conn->super.local.max_path_id)
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    quicly_path_space_t *ack_ps = find_path_space_by_id(conn, (uint32_t)path_id);
    if (ack_ps == NULL || ack_ps->addrs[0] == NULL)
        return 0;
    /* The ACK is considered CC-limited if it acknowledges any packet that was sent while CC-limited, or that was sent earlier but
     * was in flight when the sender became CC-limited; see `enter_cc_limited`. */
    int cc_limited = !get_egress_context(conn)->respect_app_limited;
    int is_receive_timestamps = state->frame_type == QUICLY_FRAME_TYPE_ACK_RECEIVE_TIMESTAMPS ||
                                state->frame_type == QUICLY_FRAME_TYPE_ACK_RECEIVE_TIMESTAMPS_ECN ||
                                state->frame_type == QUICLY_FRAME_TYPE_PATH_ACK_RECEIVE_TIMESTAMPS ||
                                state->frame_type == QUICLY_FRAME_TYPE_PATH_ACK_RECEIVE_TIMESTAMPS_ECN;
    int is_ack_ecn = state->frame_type == QUICLY_FRAME_TYPE_ACK_ECN || state->frame_type == QUICLY_FRAME_TYPE_PATH_ACK_ECN ||
                     state->frame_type == QUICLY_FRAME_TYPE_ACK_RECEIVE_TIMESTAMPS_ECN ||
                     state->frame_type == QUICLY_FRAME_TYPE_PATH_ACK_RECEIVE_TIMESTAMPS_ECN;

    /* early bail out if the peer is acking a PN that would have never been sent */
    if (frame->largest_acknowledged >= ack_ps->recovery->packet_number)
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;

    quicly_ack_receive_timestamp_t ts_samples[QUICLY_MAX_RECEIVE_TIMESTAMPS];
    if (is_receive_timestamps && frame->num_receive_timestamps != 0) {
        /* validate that every reported receive timestamp refers to an application-space packet sent on this path (allowing packets
         * covered by an earlier lost ACK), and attach sent_at / packet_bytes from sentmap before newly acked entries are evicted */
        assert(state->epoch == QUICLY_EPOCH_1RTT && conn->application != NULL);
        assert(frame->total_receive_timestamps == frame->num_receive_timestamps);
        quicly_path_recovery_t *rec = ack_ps->recovery;
        int need_sentmap_lookup = conn->super.ctx->ack_receive_timestamps != NULL;
        for (size_t i = 0; i < frame->num_receive_timestamps; ++i) {
            uint64_t pn = frame->receive_timestamps[i].packet_number;
            if (rec->first_sent_pn == UINT64_MAX || pn < rec->first_sent_pn)
                return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
            if (pn >= rec->sent_pns_pruned_below) {
                if (!ranges_contains_range(&rec->sent_pns, pn, pn + 1))
                    return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
            } else {
                need_sentmap_lookup = 1;
            }
            ts_samples[i] = (quicly_ack_receive_timestamp_t){
                .packet_number = pn,
                .timestamp = frame->receive_timestamps[i].timestamp,
                .sent_at = INFINITY,
                .packet_bytes = 0,
            };
        }
        if (need_sentmap_lookup) {
            uint8_t order[QUICLY_MAX_RECEIVE_TIMESTAMPS];
            for (size_t i = 0; i < frame->num_receive_timestamps; ++i) {
                uint8_t idx = (uint8_t)(frame->num_receive_timestamps - 1 - i);
                uint64_t pn = ts_samples[idx].packet_number;
                size_t j = i;
                while (j > 0 && ts_samples[order[j - 1]].packet_number > pn) {
                    order[j] = order[j - 1];
                    --j;
                }
                order[j] = idx;
            }
            quicly_sentmap_iter_t check_iter;
            const quicly_sent_packet_t *sent;
            quicly_sentmap_init_iter(&rec->loss.sentmap, &check_iter);
            sent = quicly_sentmap_get(&check_iter);
            for (size_t i = 0; i < frame->num_receive_timestamps; ++i) {
                quicly_ack_receive_timestamp_t *sample = &ts_samples[order[i]];
                while (sent->packet_number < sample->packet_number) {
                    quicly_sentmap_skip(&check_iter);
                    sent = quicly_sentmap_get(&check_iter);
                }
                if (sent->packet_number == sample->packet_number) {
                    if (sent->ack_epoch != QUICLY_EPOCH_1RTT || sent->skipped)
                        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
                    sample->sent_at = sent->sent_at;
                    sample->packet_bytes = sent->packet_bytes;
                }
            }
        }
    }

    if (ack_ps->recovery->cc.type == &quicly_cc_type_bbr)
        quicly_bbr_begin_ack(&ack_ps->recovery->cc, conn->stash.now_double);

    uint64_t pn_acked = frame->smallest_acknowledged;

    switch (state->epoch) {
    case QUICLY_EPOCH_0RTT:
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    case QUICLY_EPOCH_HANDSHAKE:
        conn->super.remote.address_validation.send_probe = 0;
        break;
    default:
        break;
    }

    if ((ret = quicly_loss_init_sentmap_iter(&ack_ps->recovery->loss, &iter, conn->stash.now,
                                             conn->super.remote.transport_params.max_ack_delay,
                                             conn->super.state >= QUICLY_STATE_CLOSING)) != 0)
        return ret;

    /* TODO log PNs being ACKed too late */

    size_t gap_index = frame->num_gaps;
    while (1) {
        assert(frame->ack_block_lengths[gap_index] != 0);
        /* Ack blocks are organized in the ACK frame and consequently in the ack_block_lengths array from the largest acked down.
         * Processing acks in packet number order requires processing the ack blocks in reverse order. */
        uint64_t pn_block_max = pn_acked + frame->ack_block_lengths[gap_index] - 1;
        QUICLY_PROBE(ACK_BLOCK_RECEIVED, conn, conn->stash.now, pn_acked, pn_block_max);
        QUICLY_LOG_CONN(ack_block_received, conn, {
            PTLS_LOG_ELEMENT_NUMBER(ack_block_begin, pn_acked);
            PTLS_LOG_ELEMENT_NUMBER(ack_block_end, pn_block_max);
        });

        while (quicly_sentmap_get(&iter)->packet_number < pn_acked)
            quicly_sentmap_skip(&iter);

        do {
            const quicly_sent_packet_t *sent = quicly_sentmap_get(&iter);
            uint64_t pn_sent = sent->packet_number;

            assert(pn_acked <= pn_sent);
            if (pn_acked < pn_sent) {
                /* set pn_acked to pn_sent; or past the end of the ack block, for use with the next ack block */
                if (pn_sent <= pn_block_max) {
                    pn_acked = pn_sent;
                } else {
                    pn_acked = pn_block_max + 1;
                    break;
                }
            }

            /* process newly acked packet */
            if (state->epoch != sent->ack_epoch)
                return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;

            int is_late_ack = 0;
            if (sent->ack_eliciting) {
                includes_ack_eliciting = 1;
                if (sent->cc_bytes_in_flight == 0) {
                    is_late_ack = 1;
                    if (!sent->is_pmtud_probe) {
                        includes_late_ack = 1;
                        largest_late_acked = pn_acked;
                        if (ack_ps->recovery->pn_path_start <= pn_acked && ack_ps->recovery->cc.type->cc_on_late_ack != NULL)
                            ack_ps->recovery->cc.type->cc_on_late_ack(&ack_ps->recovery->cc, pn_acked, conn->stash.now);
                    }
                    ++conn->super.stats.num_packets.late_acked;
                }
            }
            ++conn->super.stats.num_packets.ack_received;
            ++ack_ps->recovery->num_packets.acked;
            if (sent->promoted_path)
                ++conn->super.stats.num_packets.ack_received_promoted_paths;

            int is_valid_pn = ack_ps->recovery->pn_path_start <= pn_acked;
            if (is_valid_pn) {
                if (!sent->is_pmtud_probe && sent->pmtud_datagram_size > 1200 &&
                    pn_acked >= ack_ps->recovery->pmtud.blackhole_start_pn) {
                    quicly_pmtud_t *pmtud = &ack_ps->recovery->pmtud;
                    if (pmtud->blackhole_confirmed_pn == UINT64_MAX || pn_acked > pmtud->blackhole_confirmed_pn ||
                        (pn_acked == pmtud->blackhole_confirmed_pn &&
                         sent->pmtud_datagram_size > pmtud->blackhole_confirmed_size)) {
                        pmtud->blackhole_confirmed_pn = pn_acked;
                        pmtud->blackhole_confirmed_size = sent->pmtud_datagram_size;
                    }
                    if (pmtud->lost_datagrams == 0 || pmtud->blackhole_last_lost_pn == UINT64_MAX ||
                        pn_acked > pmtud->blackhole_last_lost_pn) {
                        if (sent->pmtud_datagram_size >= pmtud->current_mtu) {
                            reset_pmtud_blackhole_episode(pmtud);
                            pmtud->blackhole_start_pn = pn_acked + 1;
                        } else if (pmtud->lost_datagrams != 0 && sent->pmtud_datagram_size >= pmtud->blackhole_min_lost_size) {
                            reset_pmtud_blackhole_episode(pmtud);
                        }
                    }
                }
                if ((ack_ps->recovery->pmtud.probe_pn != UINT64_MAX && pn_acked == ack_ps->recovery->pmtud.probe_pn) ||
                    (sent->is_pmtud_probe && sent->pmtud_datagram_size != 0 &&
                     sent->pmtud_datagram_size == ack_ps->recovery->pmtud.probe_size &&
                     sent->pmtud_datagram_size > ack_ps->recovery->pmtud.current_mtu &&
                     sent->pmtud_datagram_size <= pmtud_max_allowed(conn))) {
                    uint16_t probe_size = ack_ps->recovery->pmtud.probe_pn == pn_acked ? ack_ps->recovery->pmtud.probe_size
                                                                                       : sent->pmtud_datagram_size;
                    ack_ps->recovery->pmtud.current_mtu = probe_size;
                    ack_ps->recovery->max_udp_payload_size = probe_size;
                    ack_ps->recovery->pmtud.lower_bound = probe_size;
                    if (ack_ps->recovery->pmtud.upper_bound < probe_size)
                        ack_ps->recovery->pmtud.upper_bound = pmtud_max_allowed(conn);
                    ack_ps->recovery->pmtud.probe_pn = UINT64_MAX;
                    ack_ps->recovery->pmtud.probe_size = 0;
                    ack_ps->recovery->pmtud.lost_probes = 0;
                    reset_pmtud_blackhole_state(&ack_ps->recovery->pmtud, ack_ps->recovery->packet_number);
                    if (ack_ps->recovery->pmtud.upper_bound - ack_ps->recovery->pmtud.lower_bound < 10) {
                        ack_ps->recovery->pmtud.state = QUICLY_PMTUD_STATE_SEARCH_COMPLETE;
                        ack_ps->recovery->pmtud.next_search_at = conn->stash.now + 600 * 1000;
                    } else {
                        ack_ps->recovery->pmtud.state = QUICLY_PMTUD_STATE_SEARCHING;
                        ack_ps->recovery->pmtud.next_search_at = conn->stash.now + 1000;
                    }
                }
                if (largest_newly_acked.pn == UINT64_MAX || pn_acked > largest_newly_acked.pn) {
                    largest_newly_acked.pn = pn_acked;
                    largest_newly_acked.sent_at = sent->sent_at;
                }
            }

            QUICLY_PROBE(PACKET_ACKED, conn, conn->stash.now, pn_acked, is_late_ack);
            QUICLY_LOG_CONN(packet_acked, conn, {
                PTLS_LOG_ELEMENT_NUMBER(pn, pn_acked);
                PTLS_LOG_ELEMENT_BOOL(is_late_ack, is_late_ack);
            });
            if (sent->cc_bytes_in_flight != 0) {
                if (is_valid_pn) {
                    bytes_acked += sent->cc_bytes_in_flight;
                    if (pn_acked < ack_ps->recovery->cc_limited_end_pn)
                        cc_limited = 1;
                }
                conn->super.stats.num_bytes.ack_received += sent->cc_bytes_in_flight;
                ack_ps->recovery->num_packets.bytes_acked += sent->cc_bytes_in_flight;
            }
            if ((ret = quicly_sentmap_update(&ack_ps->recovery->loss.sentmap, &iter, QUICLY_SENTMAP_EVENT_ACKED)) != 0)
                return ret;
            if (state->epoch == QUICLY_EPOCH_1RTT) {
                struct st_quicly_application_space_t *space = conn->application;
                if (space->cipher.egress.key_update_pn.next == UINT64_MAX && ack_ps->recovery->key_update_pn <= pn_acked) {
                    if (conn->super.stats.handshake_confirmed_msec != UINT64_MAX)
                        schedule_next_key_update(conn);
                    else
                        space->cipher.egress.key_update_pn.acked_before_confirmation = 1;
                }
            }
            ++pn_acked;
        } while (pn_acked <= pn_block_max);
        assert(pn_acked == pn_block_max + 1);
        if (gap_index-- == 0)
            break;
        pn_acked += frame->gaps[gap_index];
    }

    if ((ret = on_ack_stream_ack_cached(conn)) != 0)
        return ret;

    QUICLY_PROBE(ACK_DELAY_RECEIVED, conn, conn->stash.now, frame->ack_delay);
    QUICLY_LOG_CONN(ack_delay_received, conn, { PTLS_LOG_ELEMENT_NUMBER(ack_delay, frame->ack_delay); });

    if (is_receive_timestamps) {
        for (size_t i = 0; i < frame->num_receive_timestamps; ++i) {
            QUICLY_PROBE(ACK_RECEIVE_TIMESTAMP_RECEIVED, conn, conn->stash.now, path_id, frame->receive_timestamps[i].packet_number,
                         frame->receive_timestamps[i].timestamp);
            QUICLY_LOG_CONN(ack_receive_timestamp_received, conn, {
                PTLS_LOG_ELEMENT_NUMBER(path_id, path_id);
                PTLS_LOG_ELEMENT_NUMBER(pn, frame->receive_timestamps[i].packet_number);
                PTLS_LOG_ELEMENT_NUMBER(timestamp, frame->receive_timestamps[i].timestamp);
            });
        }
    }

    if (largest_newly_acked.pn != UINT64_MAX)
        quicly_ratemeter_on_ack(&ack_ps->recovery->ratemeter, conn->stash.now_double, ack_ps->recovery->num_packets.bytes_acked,
                                largest_newly_acked.pn, ack_ps->recovery->packet_number);

    /* ECN feedback is processed before the loss detection engine updates the largest acknowledged, and before OnPacketAckedCC, as
     * L4S feeds it to the marking estimator. */
    quicly_cc_ecn_counts_t ecn_counts;
    handle_ecn_feedback(conn, ack_ps, state->epoch, frame, is_ack_ecn, &ecn_counts);

    /* Update loss detection engine on ack. The function uses ack_delay only when the largest_newly_acked is also the largest acked
     * so far. So, it does not matter if the ack_delay being passed in does not apply to the largest_newly_acked. */
    uint64_t prev_largest_acked_plus1 = ack_ps->recovery->loss.largest_acked_packet_plus1.all_;
    quicly_loss_on_ack_received(&ack_ps->recovery->loss, largest_newly_acked.pn, largest_late_acked,
                                ack_ps->recovery->packet_number, state->epoch, conn->stash.now_double, largest_newly_acked.sent_at,
                                frame->ack_delay,
                                includes_ack_eliciting ? includes_late_ack ? QUICLY_LOSS_ACK_RECEIVED_KIND_ACK_ELICITING_LATE_ACK
                                                                           : QUICLY_LOSS_ACK_RECEIVED_KIND_ACK_ELICITING
                                                       : QUICLY_LOSS_ACK_RECEIVED_KIND_NON_ACK_ELICITING);

    /* keep the dispatch phase stable even if an application tracer switches controllers */
    int defer_ack = ack_ps->recovery->cc.type == &quicly_cc_type_bbr;
    /* BBR needs the losses attributed to this ACK before updating the model */
    if (defer_ack) {
        if (includes_ack_eliciting && ack_ps->recovery->loss.largest_acked_packet_plus1.all_ != prev_largest_acked_plus1)
            quicly_bbr_update_rtt(&ack_ps->recovery->cc, ack_ps->recovery->loss.rtt.latest, largest_newly_acked.sent_at,
                                  conn->stash.now_double);
    } else {
        notify_ack_to_cc(conn, ack_ps, bytes_acked, frame->largest_acknowledged,
                         ack_ps->recovery->loss.sentmap.bytes_in_flight + bytes_acked, cc_limited, &ecn_counts);
    }

    /* ACK and RTT state are local to this packet-number space. Other paths
     * retain their own loss deadlines; scanning their maps here adds work
     * proportional to a stalled path's flight for every healthy-path ACK. */
    if ((ret = quicly_loss_detect_loss(&ack_ps->recovery->loss, conn->stash.now, conn->super.remote.transport_params.max_ack_delay,
                                       conn->initial == NULL && conn->handshake == NULL, on_loss_detected)) != 0)
        return ret;

    /* deliver a deferred ACK once, including when loss tracing replaced its controller */
    if (defer_ack) {
        if (ack_ps->recovery->cc.type == &quicly_cc_type_bbr) {
            quicly_bbr_set_ack_ecn(&ack_ps->recovery->cc, &ecn_counts);
            notify_ack_to_cc(conn, ack_ps, bytes_acked, frame->largest_acknowledged, ack_ps->recovery->loss.sentmap.bytes_in_flight,
                             cc_limited, &ecn_counts);
            /* notify_ack_to_cc invokes application tracing, which can dispose of BBR */
            if (ack_ps->recovery->cc.type == &quicly_cc_type_bbr &&
                (largest_newly_acked.pn != UINT64_MAX || quicly_bbr_ack_changed_loss(&ack_ps->recovery->cc)))
                log_bbr_event(conn, ack_ps, QUICLY_BBR_LOG_ACK, frame->largest_acknowledged, 0);
        } else {
            log_cc_ack(conn, ack_ps, bytes_acked, frame->largest_acknowledged);
        }
    }

    /* ECN: report CE as congestion; for L4S, the counts have already been fed to the marking estimator through `cc_on_acked` */
    if (ecn_counts.ce != 0)
        notify_congestion_to_cc(conn, ack_ps, 0, frame->largest_acknowledged, ack_ps->recovery->packet_number);

    setup_next_send(conn);

    if (is_receive_timestamps && conn->super.ctx->ack_receive_timestamps != NULL) {
        conn->super.ctx->ack_receive_timestamps->cb(conn->super.ctx->ack_receive_timestamps, conn, path_id, ts_samples,
                                                    frame->num_receive_timestamps);
        if (conn->super.state >= QUICLY_STATE_CLOSING)
            return QUICLY_ERROR_IS_CLOSING;
    }

    return 0;
}

static quicly_error_t handle_ack_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_ack_frame_t frame;
    quicly_error_t ret;

    if ((ret = quicly_decode_ack_frame(&state->src, state->end, &frame, state->frame_type == QUICLY_FRAME_TYPE_ACK_ECN)) != 0)
        return ret;

    return process_ack_frame_core(conn, state, 0, &frame);
}

static quicly_error_t handle_ack_receive_timestamps_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_ack_frame_t frame;
    quicly_error_t ret;

    if (conn->ingress.receive_timestamps.max_per_ack == 0)
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    if ((ret = quicly_decode_ack_receive_timestamps_frame(
             &state->src, state->end, &frame, state->frame_type == QUICLY_FRAME_TYPE_ACK_RECEIVE_TIMESTAMPS_ECN,
             conn->ingress.receive_timestamps.max_per_ack, conn->ingress.receive_timestamps.exponent)) != 0)
        return ret;

    return process_ack_frame_core(conn, state, 0, &frame);
}

static quicly_error_t handle_max_stream_data_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_max_stream_data_frame_t frame;
    quicly_stream_t *stream;
    quicly_error_t ret;

    if ((ret = quicly_decode_max_stream_data_frame(&state->src, state->end, &frame)) != 0)
        return ret;

    QUICLY_PROBE(MAX_STREAM_DATA_RECEIVE, conn, conn->stash.now, frame.stream_id, frame.max_stream_data);
    QUICLY_LOG_CONN(max_stream_data_receive, conn, {
        PTLS_LOG_ELEMENT_NUMBER(stream_id, (quicly_stream_id_t)frame.stream_id);
        PTLS_LOG_ELEMENT_NUMBER(max_stream_data, frame.max_stream_data);
    });

    if (!quicly_stream_has_send_side(quicly_is_client(conn), frame.stream_id))
        return QUICLY_TRANSPORT_ERROR_STREAM_STATE;

    if ((ret = quicly_get_or_open_stream(conn, frame.stream_id, &stream)) != 0 || stream == NULL)
        return ret;

    if (frame.max_stream_data <= stream->_send_aux.max_stream_data)
        return 0;
    stream->_send_aux.max_stream_data = frame.max_stream_data;
    stream->_send_aux.blocked = QUICLY_SENDER_STATE_NONE;

    resched_stream_data(stream);

    return 0;
}

static quicly_error_t handle_data_blocked_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_data_blocked_frame_t frame;
    quicly_error_t ret;

    if ((ret = quicly_decode_data_blocked_frame(&state->src, state->end, &frame)) != 0)
        return ret;

    QUICLY_PROBE(DATA_BLOCKED_RECEIVE, conn, conn->stash.now, frame.offset);
    QUICLY_LOG_CONN(data_blocked_receive, conn, { PTLS_LOG_ELEMENT_NUMBER(off, frame.offset); });

    quicly_maxsender_blocked(&conn->ingress.max_data.sender, frame.offset);
    if (should_send_max_data(conn))
        conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;

    return 0;
}

static quicly_error_t handle_stream_data_blocked_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_stream_data_blocked_frame_t frame;
    quicly_stream_t *stream;
    quicly_error_t ret;

    if ((ret = quicly_decode_stream_data_blocked_frame(&state->src, state->end, &frame)) != 0)
        return ret;

    QUICLY_PROBE(STREAM_DATA_BLOCKED_RECEIVE, conn, conn->stash.now, frame.stream_id, frame.offset);
    QUICLY_LOG_CONN(stream_data_blocked_receive, conn, {
        PTLS_LOG_ELEMENT_NUMBER(stream_id, frame.stream_id);
        PTLS_LOG_ELEMENT_NUMBER(maximum, frame.offset);
    });

    if (!quicly_stream_has_receive_side(quicly_is_client(conn), frame.stream_id))
        return QUICLY_TRANSPORT_ERROR_STREAM_STATE;

    if ((ret = quicly_get_or_open_stream(conn, frame.stream_id, &stream)) != 0 || stream == NULL)
        return ret;

    quicly_maxsender_blocked(&stream->_send_aux.max_stream_data_sender, frame.offset);
    if (should_send_max_stream_data(stream))
        sched_stream_control(stream);

    return 0;
}

static quicly_error_t handle_streams_blocked_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_streams_blocked_frame_t frame;
    int uni = state->frame_type == QUICLY_FRAME_TYPE_STREAMS_BLOCKED_UNI;
    quicly_error_t ret;

    if ((ret = quicly_decode_streams_blocked_frame(&state->src, state->end, &frame)) != 0)
        return ret;

    QUICLY_PROBE(STREAMS_BLOCKED_RECEIVE, conn, conn->stash.now, frame.count, uni);
    QUICLY_LOG_CONN(streams_blocked_receive, conn, {
        PTLS_LOG_ELEMENT_NUMBER(maximum, frame.count);
        PTLS_LOG_ELEMENT_BOOL(is_unidirectional, uni);
    });

    quicly_maxsender_blocked(uni ? &conn->ingress.max_streams.uni : &conn->ingress.max_streams.bidi, frame.count);
    if (should_send_max_streams(conn, uni))
        conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;

    return 0;
}

static quicly_error_t handle_max_streams_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state, int uni)
{
    quicly_max_streams_frame_t frame;
    quicly_error_t ret;

    if ((ret = quicly_decode_max_streams_frame(&state->src, state->end, &frame)) != 0)
        return ret;

    QUICLY_PROBE(MAX_STREAMS_RECEIVE, conn, conn->stash.now, frame.count, uni);
    QUICLY_LOG_CONN(max_streams_receive, conn, {
        PTLS_LOG_ELEMENT_NUMBER(maximum, frame.count);
        PTLS_LOG_ELEMENT_BOOL(is_unidirectional, uni);
    });

    if ((ret = update_max_streams(uni ? &conn->egress.max_streams.uni : &conn->egress.max_streams.bidi, frame.count)) != 0)
        return ret;

    open_blocked_streams(conn, uni);

    return 0;
}

static quicly_error_t handle_max_streams_bidi_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    return handle_max_streams_frame(conn, state, 0);
}

static quicly_error_t handle_max_streams_uni_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    return handle_max_streams_frame(conn, state, 1);
}

static quicly_error_t handle_path_challenge_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_path_challenge_frame_t frame;
    quicly_error_t ret;

    if ((ret = quicly_decode_path_challenge_frame(&state->src, state->end, &frame)) != 0)
        return ret;

    QUICLY_PROBE(PATH_CHALLENGE_RECEIVE, conn, conn->stash.now, frame.data, QUICLY_PATH_CHALLENGE_DATA_LEN);
    QUICLY_LOG_CONN(path_challenge_receive, conn, { PTLS_LOG_ELEMENT_HEXDUMP(data, frame.data, QUICLY_PATH_CHALLENGE_DATA_LEN); });

    /* schedule the emission of PATH_RESPONSE frame */
    struct st_quicly_conn_path_t *path = get_path(conn, state->path_index);
    if (path->abandoned)
        return 0;
    memcpy(path->path_response.data, frame.data, QUICLY_PATH_CHALLENGE_DATA_LEN);
    path->path_response.send_ = 1;
    if (state->path_index != 0)
        conn->egress.send_probe_at = 0;

    return 0;
}

static quicly_error_t handle_path_response_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_path_challenge_frame_t frame;
    quicly_error_t ret;

    if ((ret = quicly_decode_path_challenge_frame(&state->src, state->end, &frame)) != 0)
        return ret;

    QUICLY_PROBE(PATH_RESPONSE_RECEIVE, conn, conn->stash.now, frame.data, QUICLY_PATH_CHALLENGE_DATA_LEN);
    QUICLY_LOG_CONN(path_response_receive, conn, { PTLS_LOG_ELEMENT_HEXDUMP(data, frame.data, QUICLY_PATH_CHALLENGE_DATA_LEN); });

    struct st_quicly_conn_path_t *path = get_path(conn, state->path_index);

    if (path->abandoned)
        return 0;
    if (path->path_challenge.send_at != INT64_MAX && path->path_challenge.num_sent != 0 &&
        ptls_mem_equal(path->path_challenge.data, frame.data, QUICLY_PATH_CHALLENGE_DATA_LEN)) {
        path->path_challenge.address_validated = 1;
        if (path->path_challenge.sent_full_size) {
            size_t ps_index, cand_index;
            decode_flat_path_index(state->path_index, &ps_index, &cand_index);
            (void)ps_index;
            /* address and minimum MTU validated; candidate addresses stay probe_only until non-probing packet arrives */
            path->path_challenge.send_at = INT64_MAX;
            path->validated = 1;
            if (cand_index == 0) {
                path->probe_only = 0;
                if (path->path_space->path_id != 0 && path->path_challenge.num_sent == 1 && path->path_challenge.timing_valid &&
                    path->path_space->recovery->loss.rtt.latest == 0 &&
                    conn->stash.now_double >= path->path_space->recovery->last_retransmittable_sent_at[QUICLY_EPOCH_1RTT])
                    quicly_rtt_update(&path->path_space->recovery->loss.rtt,
                                      (float)(conn->stash.now_double -
                                              path->path_space->recovery->last_retransmittable_sent_at[QUICLY_EPOCH_1RTT]),
                                      0, conn->stash.now);
            }
            conn->super.stats.num_paths.validated += 1;
        } else {
            /* lift amplification limit, then validate MTU with fresh challenge so delayed duplicate response to
             * short probe cannot complete MTU validation */
            conn->super.ctx->tls->random_bytes(path->path_challenge.data, sizeof(path->path_challenge.data));
            path->path_challenge.num_sent = 0;
            path->path_challenge.timing_valid = 0;
            path->path_challenge.send_at = conn->stash.now;
        }
        recalc_send_probe_at(conn);
    }

    return 0;
}

static quicly_error_t handle_new_token_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_new_token_frame_t frame;
    quicly_error_t ret;

    if (!quicly_is_client(conn))
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    if ((ret = quicly_decode_new_token_frame(&state->src, state->end, &frame)) != 0)
        return ret;
    QUICLY_PROBE(NEW_TOKEN_RECEIVE, conn, conn->stash.now, frame.token.base, frame.token.len);
    QUICLY_LOG_CONN(new_token_receive, conn, { PTLS_LOG_ELEMENT_HEXDUMP(token, frame.token.base, frame.token.len); });
    if (conn->super.ctx->save_resumption_token == NULL)
        return 0;
    return conn->super.ctx->save_resumption_token->cb(conn->super.ctx->save_resumption_token, conn, frame.token);
}

static quicly_error_t handle_stop_sending_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_stop_sending_frame_t frame;
    quicly_stream_t *stream;
    quicly_error_t ret;

    if ((ret = quicly_decode_stop_sending_frame(&state->src, state->end, &frame)) != 0)
        return ret;
    QUICLY_PROBE(STOP_SENDING_RECEIVE, conn, conn->stash.now, frame.stream_id, frame.app_error_code);
    QUICLY_LOG_CONN(stop_sending_receive, conn, {
        PTLS_LOG_ELEMENT_NUMBER(stream_id, (quicly_stream_id_t)frame.stream_id);
        PTLS_LOG_ELEMENT_NUMBER(error_code, frame.app_error_code);
    });

    if (!quicly_stream_has_send_side(quicly_is_client(conn), frame.stream_id))
        return QUICLY_TRANSPORT_ERROR_STREAM_STATE;
    if ((ret = quicly_get_or_open_stream(conn, frame.stream_id, &stream)) != 0 || stream == NULL)
        return ret;

    uint8_t eos_type = quicly_sendstate_eos_type(&stream->sendstate);
    if (eos_type == QUICLY_SENDSTATE_EOS_TYPE_RESET || quicly_sendstate_transfer_complete(&stream->sendstate))
        return 0;

    /* preserve the error code when downgrading a reliable reset (section 5.4 of draft-ietf-quic-reliable-stream-reset) */
    quicly_error_t err = QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE(
        eos_type == QUICLY_SENDSTATE_EOS_TYPE_RESET_AT ? stream->sendstate.app_error_code : frame.app_error_code);
    /* if the application had ended the stream, the reset retires the bytes that it holds up to the final size */
    size_t bytes_to_shift =
        eos_type == QUICLY_SENDSTATE_EOS_TYPE_NONE ? 0 : stream->sendstate.final_size - stream->sendstate.acked.ranges[0].end;
    quicly_reset_stream(stream, err);

    /* notify the application of STOP_SENDING, or if it had ended the stream, tell it to release those bytes */
    if (eos_type == QUICLY_SENDSTATE_EOS_TYPE_NONE) {
        QUICLY_PROBE(STREAM_ON_SEND_STOP, stream->conn, stream->conn->stash.now, stream, err);
        QUICLY_LOG_CONN(stream_on_send_stop, stream->conn, {
            PTLS_LOG_ELEMENT_NUMBER(stream_id, stream->stream_id);
            PTLS_LOG_ELEMENT_NUMBER(err, err);
        });
        stream->callbacks->on_send_stop(stream, err);
        if (stream->conn->super.state >= QUICLY_STATE_CLOSING)
            return QUICLY_ERROR_IS_CLOSING;
    } else if (bytes_to_shift != 0) {
        QUICLY_PROBE(STREAM_ON_SEND_SHIFT, stream->conn, stream->conn->stash.now, stream, bytes_to_shift);
        stream->callbacks->on_send_shift(stream, bytes_to_shift);
        QUICLY_LOG_CONN(stream_on_send_shift, stream->conn, {
            PTLS_LOG_ELEMENT_NUMBER(stream_id, stream->stream_id);
            PTLS_LOG_ELEMENT_NUMBER(delta, bytes_to_shift);
        });
    }

    return 0;
}

static quicly_error_t handle_max_data_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_max_data_frame_t frame;
    quicly_error_t ret;

    if ((ret = quicly_decode_max_data_frame(&state->src, state->end, &frame)) != 0)
        return ret;

    QUICLY_PROBE(MAX_DATA_RECEIVE, conn, conn->stash.now, frame.max_data);
    QUICLY_LOG_CONN(max_data_receive, conn, { PTLS_LOG_ELEMENT_NUMBER(maximum, frame.max_data); });

    if (frame.max_data <= conn->egress.max_data.permitted)
        return 0;
    conn->egress.max_data.permitted = frame.max_data;
    conn->egress.data_blocked = QUICLY_SENDER_STATE_NONE; /* DATA_BLOCKED has not been sent for the new limit */

    return 0;
}

static quicly_error_t restart_client_handshake(quicly_conn_t *conn, uint32_t version)
{
    const quicly_salt_t *salt;
    ptls_t *new_tls = NULL;
    struct st_quicly_handshake_space_t *new_initial = NULL;
    ptls_buffer_t new_tp_buf, tlsbuf;
    ptls_raw_extension_t new_ext[2];
    ptls_handshake_properties_t new_hs_props;
    quicly_transport_parameters_t local_transport_params;
    uint64_t max_receive_timestamps = 0, min_ack_delay_usec = UINT64_MAX;
    uint8_t receive_timestamps_exponent = 0;
    quicly_path_space_t *ps = conn->path_spaces[0];
    quicly_path_recovery_t *recovery = ps->recovery;
    size_t epoch_offsets[5] = {0};
    quicly_error_t ret;

    assert(quicly_is_client(conn));
    assert(!conn->crypto.async_in_progress);

    ptls_buffer_init(&new_tp_buf, "", 0);
    ptls_buffer_init(&tlsbuf, "", 0);

    if ((salt = quicly_get_salt(version)) == NULL) {
        ret = PTLS_ERROR_LIBRARY;
        goto Exit;
    }

    if ((new_tls = ptls_new(conn->super.ctx->tls, 0)) == NULL) {
        ret = PTLS_ERROR_NO_MEMORY;
        goto Exit;
    }
    const char *server_name = ptls_get_server_name(conn->crypto.tls);
    if (server_name != NULL && (ret = ptls_set_server_name(new_tls, server_name, 0)) != 0)
        goto Exit;
    *ptls_get_data_ptr(new_tls) = conn;

    if ((ret = encode_client_transport_params(conn, version, &new_tp_buf, new_ext, &local_transport_params, &max_receive_timestamps,
                                              &receive_timestamps_exponent, &min_ack_delay_usec)) != 0)
        goto Exit;

    new_hs_props = conn->crypto.initial_handshake_properties;
    new_hs_props.client.session_ticket = ptls_iovec_init(NULL, 0);
    new_hs_props.client.max_early_data_size = NULL;
    new_hs_props.client.early_data_acceptance = PTLS_EARLY_DATA_ACCEPTANCE_UNKNOWN;
    new_hs_props.additional_extensions = new_ext;
    new_hs_props.collect_extension = collect_transport_parameters;
    new_hs_props.collected_extensions = client_collected_extensions;

    ret = expand_handshake_result(ptls_handle_message(new_tls, &tlsbuf, epoch_offsets, 0, NULL, 0, &new_hs_props));
    if (ret != PTLS_ERROR_IN_PROGRESS)
        goto Exit;

    if ((new_initial = (void *)alloc_pn_space(sizeof(struct st_quicly_handshake_space_t), 1)) == NULL) {
        ret = PTLS_ERROR_NO_MEMORY;
        goto Exit;
    }
    if ((ret = setup_initial_encryption(get_aes128gcmsha256(conn->super.ctx), &new_initial->cipher.ingress,
                                        &new_initial->cipher.egress,
                                        ptls_iovec_init(ps->remote_cid_set.cids[0].cid.cid, ps->remote_cid_set.cids[0].cid.len), 1,
                                        ptls_iovec_init(salt->initial, sizeof(salt->initial)), conn)) != 0)
        goto Exit;

    /* discard old TLS, packet spaces, and 0-RTT state before installing the replacement first flight */
    if ((ret = discard_sentmap_by_epoch(conn, ~0u)) != 0)
        goto Exit;
    if (conn->initial != NULL) {
        destroy_handshake_flow(conn, QUICLY_EPOCH_INITIAL);
        free_handshake_space(&conn->initial);
    }
    if (conn->handshake != NULL) {
        destroy_handshake_flow(conn, QUICLY_EPOCH_HANDSHAKE);
        free_handshake_space(&conn->handshake);
    }
    if (conn->application != NULL) {
        destroy_handshake_flow(conn, QUICLY_EPOCH_1RTT);
        free_application_space(&conn->application);
    }
    clear_delayed_packets(conn);

    /* incompatible negotiation is conceptually a new connection; reset transport state while retaining aggregate stats */
    conn->created_at = conn->stash.now;
    conn->version_negotiation.handshake_packets_sent_at_start =
        conn->super.stats.num_packets.initial_sent + conn->super.stats.num_packets.handshake_sent;
    conn->idle_timeout.at = INT64_MAX;
    conn->idle_timeout.should_rearm_on_send = 1;
    conn->super.stats.handshake_confirmed_msec = UINT64_MAX;
    conn->handshake_address_locked = 0;
    recovery->packet_number = 0;
    recovery->next_pn_to_skip = 0;
    recovery->pn_path_start = 0;
    recovery->cc_limited_end_pn = 0;
    recovery->last_recovery_at = 0;
    recovery->pn_space = NULL;
    recovery->key_update_pn = UINT64_MAX;
    for (size_t epoch = 0; epoch != QUICLY_NUM_EPOCHS; ++epoch)
        recovery->last_retransmittable_sent_at[epoch] = INFINITY;
    conn->egress.ack_frequency.update_at = INT64_MAX;
    conn->egress.ack_frequency.sequence = 0;
    conn->egress.send_probe_at = INT64_MAX;

    conn->super.version = version;
    conn->super.remote.transport_params = default_transport_params;
    conn->super.remote.max_path_id = default_transport_params.initial_max_path_id;
    apply_local_multipath_params(conn, &local_transport_params);

    recovery->max_udp_payload_size = conn->super.ctx->initial_egress_max_udp_payload_size;
    if (get_egress_context(conn)->enable_pmtud)
        reset_pmtud_search(conn, ps, recovery->max_udp_payload_size, conn->stash.now);
    else if (recovery->max_udp_payload_size > max_udp_payload_size_allowed_by_peer(conn))
        recovery->max_udp_payload_size = max_udp_payload_size_allowed_by_peer(conn);

    quicly_loss_dispose(&recovery->loss);
    quicly_loss_init(&recovery->loss, &get_egress_context(conn)->loss, get_egress_context(conn)->loss.default_initial_rtt,
                     &conn->super.remote.transport_params.max_ack_delay, &conn->super.remote.transport_params.ack_delay_exponent);
    if (recovery->cc.type->cc_dispose != NULL)
        recovery->cc.type->cc_dispose(&recovery->cc);
    init_congestion_control(conn, recovery, 0);
    if (recovery->cc.type == NULL) {
        ret = PTLS_ERROR_NO_MEMORY;
        goto Exit;
    }
    configure_bbr_path(ps);
    if (recovery->pacer != NULL)
        quicly_pacer_reset(recovery->pacer);
    memset(conn->egress.ecn.counts, 0, sizeof(conn->egress.ecn.counts));
    memset(recovery->ecn_acked_counts, 0, sizeof(recovery->ecn_acked_counts));
    recovery->ecn.state = get_egress_context(conn)->ecn != QUICLY_ECN_MODE_OFF ? QUICLY_ECN_PROBING : QUICLY_ECN_OFF;
    recovery->ecn.probing_started_at = conn->stash.now;
    conn->egress.ecn.state = recovery->ecn.state;
    conn->egress.ecn.last_ps = ps;
    quicly_ratemeter_init(&recovery->ratemeter);
    recovery->try_jumpstart = 1;

    conn->ingress.receive_timestamps.max_per_ack = max_receive_timestamps;
    conn->ingress.receive_timestamps.exponent = receive_timestamps_exponent;
    conn->ingress.ack_frequency.min_delay_usec = min_ack_delay_usec;

    conn->initial = new_initial;
    new_initial = NULL;
    ptls_free(conn->crypto.tls);
    conn->crypto.tls = new_tls;
    new_tls = NULL;
    ptls_buffer_dispose(&conn->crypto.transport_params.buf);
    conn->crypto.transport_params.buf = new_tp_buf;
    ptls_buffer_init(&new_tp_buf, "", 0);
    conn->crypto.transport_params.ext[0] = new_ext[0];
    conn->crypto.transport_params.ext[1] = new_ext[1];
    conn->crypto.handshake_properties = new_hs_props;
    conn->crypto.handshake_properties.additional_extensions = conn->crypto.transport_params.ext;

    conn->egress.max_data.permitted = 0;
    conn->egress.max_data.sent = 0;
    conn->egress.data_blocked = QUICLY_SENDER_STATE_NONE;
    init_max_streams(&conn->egress.max_streams.uni);
    init_max_streams(&conn->egress.max_streams.bidi);

    /* Preserve application buffers across the restart, while treating every locally initiated stream as new connection state.
     * discard_sentmap_by_epoch above has made all 0-RTT ranges pending again. */
    const struct {
        quicly_stream_id_t first;
        uint64_t end;
        quicly_linklist_t *blocked;
    } local_stream_groups[] = {{0, conn->super.local.bidi.next_stream_id, &conn->egress.pending_streams.blocked.bidi},
                               {2, conn->super.local.uni.next_stream_id, &conn->egress.pending_streams.blocked.uni}};
    for (size_t group_index = 0; group_index != PTLS_ELEMENTSOF(local_stream_groups); ++group_index) {
        for (quicly_stream_id_t stream_id = local_stream_groups[group_index].first;
             stream_id < local_stream_groups[group_index].end; stream_id += 4) {
            quicly_stream_t *stream = quicly_get_stream(conn, stream_id);
            if (stream == NULL)
                continue;
            switch (quicly_sendstate_eos_type(&stream->sendstate)) {
            case QUICLY_SENDSTATE_EOS_TYPE_RESET: {
                /* retain the local reset, with final_size reset to zero as no data has been sent on the replacement connection */
                uint64_t app_error_code = stream->sendstate.app_error_code;
                quicly_sendstate_dispose(&stream->sendstate);
                quicly_sendstate_init_closed(&stream->sendstate);
                stream->sendstate.app_error_code = app_error_code;
                stream->sendstate.eos_state = QUICLY_SENDSTATE_EOS_STATE_UNSENT;
                stream->sendstate.final_size = 0;
            } break;
            case QUICLY_SENDSTATE_EOS_TYPE_RESET_AT:
                /* a reliable reset adds [reliable_size, final_size) to acked; with no data sent on the replacement connection,
                 * final_size collapses to reliable_size */
                assert(stream->sendstate.acked.ranges[0].start == 0 && stream->sendstate.acked.ranges[0].end == 0);
                stream->sendstate.acked.num_ranges = 1;
                stream->sendstate.final_size = stream->sendstate.reliable_size;
                stream->sendstate.size_inflight = 0;
                stream->sendstate.eos_state = QUICLY_SENDSTATE_EOS_STATE_UNSENT;
                break;
            default:
                assert(stream->sendstate.acked.num_ranges == 1 && stream->sendstate.acked.ranges[0].start == 0 &&
                       stream->sendstate.acked.ranges[0].end == 0);
                stream->sendstate.size_inflight = 0;
                stream->sendstate.eos_state = QUICLY_SENDSTATE_EOS_STATE_UNSENT;
                break;
            }
            stream->_send_aux.max_stream_data = 0;
            stream->_send_aux.blocked = QUICLY_SENDER_STATE_NONE;
            stream->streams_blocked = 1;
            quicly_linklist_unlink(&stream->_send_aux.pending_link.control);
            quicly_linklist_insert(local_stream_groups[group_index].blocked->prev, &stream->_send_aux.pending_link.control);
            conn->super.ctx->stream_scheduler->update_state(conn->super.ctx->stream_scheduler, stream);
        }
    }
    if ((ret = create_handshake_flow(conn, QUICLY_EPOCH_INITIAL)) != 0)
        goto Exit;
    if ((ret = write_crypto_data(conn, &tlsbuf, epoch_offsets)) != 0)
        goto Exit;
    setup_next_send(conn);
    ret = 0;

Exit:
    ptls_buffer_dispose(&tlsbuf);
    ptls_buffer_dispose(&new_tp_buf);
    free_handshake_space(&new_initial);
    if (new_tls != NULL)
        ptls_free(new_tls);
    return ret;
}

static quicly_error_t negotiate_using_version(quicly_conn_t *conn, uint32_t version)
{
    QUICLY_PROBE(VERSION_SWITCH, conn, conn->stash.now, version);
    QUICLY_LOG_CONN(version_switch, conn, { PTLS_LOG_ELEMENT_NUMBER(new_version, version); });

    return restart_client_handshake(conn, version);
}

static int encoded_version_list_contains(const uint8_t *src, const uint8_t *end, uint32_t version)
{
    while (src != end)
        if (quicly_decode32(&src) == version)
            return 1;
    return 0;
}

static quicly_error_t handle_version_negotiation_packet(quicly_conn_t *conn, quicly_decoded_packet_t *packet)
{
    const uint8_t *src = packet->octets.base + packet->encrypted_off, *end = packet->octets.base + packet->octets.len;
    uint32_t selected_version = 0;
    quicly_error_t ret;

    /* Retry is another successfully processed server packet, after which RFC 9000 requires the client to ignore VN. */
    if (!quicly_is_client(conn) || conn->version_negotiation.received || is_retry(conn))
        return QUICLY_ERROR_PACKET_IGNORED;
    if (!quicly_cid_is_equal(&conn->super.local.long_header_src_cid, packet->cid.dest.encrypted) ||
        !quicly_cid_is_equal(&conn->path_spaces[0]->remote_cid_set.cids[0].cid, packet->cid.src))
        return QUICLY_ERROR_PACKET_IGNORED;
    if (src == end || (end - src) % 4 != 0)
        return QUICLY_ERROR_PACKET_IGNORED;

    /* The Original Version authenticates the VN packet by causing it to be ignored. */
    for (const uint8_t *p = src; p != end;) {
        if (quicly_decode32(&p) == conn->version_negotiation.original)
            return QUICLY_ERROR_PACKET_IGNORED;
    }

    /* Use application policy, rather than transport support alone, because the replacement connection restarts ALPN and every
     * selected version must be valid for the protocols being offered. */
    if (conn->super.ctx->client_version_preference != NULL) {
        for (const uint32_t *v = conn->super.ctx->client_version_preference; *v != 0; ++v) {
            if (quicly_is_supported_version(*v) && encoded_version_list_contains(src, end, *v)) {
                selected_version = *v;
                break;
            }
        }
    }
    if (selected_version == 0)
        return handle_close(conn, QUICLY_ERROR_NO_COMPATIBLE_VERSION, QUICLY_FRAME_TYPE_PADDING, ptls_iovec_init("", 0));

    if ((ret = negotiate_using_version(conn, selected_version)) != 0)
        return ret;
    conn->version_negotiation.received = 1;
    return 0;
}

static int compare_socket_address(struct sockaddr *x, struct sockaddr *y)
{
#define CMP(a, b)                                                                                                                  \
    if (a != b)                                                                                                                    \
    return a < b ? -1 : 1

    CMP(x->sa_family, y->sa_family);

    if (x->sa_family == AF_INET) {
        struct sockaddr_in *xin = (void *)x, *yin = (void *)y;
        CMP(ntohl(xin->sin_addr.s_addr), ntohl(yin->sin_addr.s_addr));
        CMP(ntohs(xin->sin_port), ntohs(yin->sin_port));
    } else if (x->sa_family == AF_INET6) {
        struct sockaddr_in6 *xin6 = (void *)x, *yin6 = (void *)y;
        int r = memcmp(xin6->sin6_addr.s6_addr, yin6->sin6_addr.s6_addr, sizeof(xin6->sin6_addr.s6_addr));
        if (r != 0)
            return r;
        CMP(ntohs(xin6->sin6_port), ntohs(yin6->sin6_port));
        CMP(xin6->sin6_scope_id, yin6->sin6_scope_id);
    } else if (x->sa_family == AF_UNSPEC) {
        return 1;
    } else {
        assert(!"unknown sa_family");
    }

#undef CMP
    return 0;
}

static int path_matches_address(struct st_quicly_conn_path_t *path, struct sockaddr *remote, struct sockaddr *local)
{
    if (compare_socket_address(remote, &path->address.remote.sa) != 0)
        return 0;
    return local == NULL || path->address.local.sa.sa_family == AF_UNSPEC || local->sa_family == AF_UNSPEC ||
           compare_socket_address(local, &path->address.local.sa) == 0;
}

static int remote_cid_is_used_on_other_path(quicly_conn_t *conn, uint32_t path_id, ptls_iovec_t cid)
{
    for (size_t pidx = 0; pidx < PTLS_ELEMENTSOF(conn->path_spaces); ++pidx) {
        quicly_path_space_t *ps = conn->path_spaces[pidx];
        if (ps == NULL || ps->path_id == path_id)
            continue;
        for (size_t i = 0; i < PTLS_ELEMENTSOF(ps->remote_cid_set.cids); ++i)
            if (ps->remote_cid_set.cids[i].state != QUICLY_REMOTE_CID_UNAVAILABLE &&
                quicly_cid_is_equal(&ps->remote_cid_set.cids[i].cid, cid))
                return 1;
    }
    return 0;
}

static int is_stateless_reset(quicly_conn_t *conn, quicly_decoded_packet_t *decoded)
{
    switch (decoded->_is_stateless_reset_cached) {
    case QUICLY__DECODED_PACKET_CACHED_IS_STATELESS_RESET:
        return 1;
    case QUICLY__DECODED_PACKET_CACHED_NOT_STATELESS_RESET:
        return 0;
    default:
        break;
    }

    if (decoded->octets.len < QUICLY_STATELESS_RESET_PACKET_MIN_LEN)
        return 0;

    size_t max_ps = quicly_is_multipath(conn) ? PTLS_ELEMENTSOF(conn->path_spaces) : 1;
    for (size_t pidx = 0; pidx < max_ps; pidx++) {
        quicly_path_space_t *ps = conn->path_spaces[pidx];
        if (ps == NULL)
            continue;
        for (size_t i = 0; i < PTLS_ELEMENTSOF(ps->remote_cid_set.cids); ++i) {
            if (ps->remote_cid_set.cids[i].state == QUICLY_REMOTE_CID_UNAVAILABLE)
                continue;
            if (memcmp(decoded->octets.base + decoded->octets.len - QUICLY_STATELESS_RESET_TOKEN_LEN,
                       ps->remote_cid_set.cids[i].stateless_reset_token, QUICLY_STATELESS_RESET_TOKEN_LEN) == 0)
                return 1;
        }
    }

    return 0;
}

/* This only admits a candidate for decryption. It must not mutate the connection or validate an address. */
static int may_select_handshake_address(quicly_conn_t *conn, quicly_decoded_packet_t *packet)
{
    if (conn->handshake_address_locked || conn->super.state >= QUICLY_STATE_CLOSING ||
        !(quicly_is_client(conn) ? conn->super.ctx->allow_server_handshake_migration
                                 : conn->super.ctx->allow_client_handshake_migration) ||
        !QUICLY_PACKET_IS_LONG_HEADER(packet->octets.base[0]) || packet->version != conn->super.version ||
        packet->cid.dest.encrypted.len == 0)
        return 0;
    /* tolerate a greased fixed bit (RFC 9287) when classifying long-header types */
    unsigned type = (packet->octets.base[0] | QUICLY_QUIC_BIT) & QUICLY_PACKET_TYPE_BITMASK;
    if (type != QUICLY_PACKET_TYPE_INITIAL && type != QUICLY_PACKET_TYPE_HANDSHAKE)
        return 0;
    if (!quicly_is_client(conn) && type == QUICLY_PACKET_TYPE_INITIAL) {
        const quicly_cid_t *odcid = is_retry(conn) ? &conn->retry_scid : &conn->super.original_dcid;
        if (quicly_cid_is_equal(odcid, packet->cid.dest.encrypted))
            return 1;
    }
    quicly_local_cid_set_t *cids = &conn->path_spaces[0]->local_cid_set;
    for (size_t i = 0; i < PTLS_ELEMENTSOF(cids->cids); ++i) {
        quicly_local_cid_t *cid = &cids->cids[i];
        if (cid->state != QUICLY_LOCAL_CID_STATE_IDLE && quicly_cid_is_equal(&cid->cid, packet->cid.dest.encrypted))
            return 1;
    }
    return 0;
}

int quicly_is_destination(quicly_conn_t *conn, struct sockaddr *dest_addr, struct sockaddr *src_addr,
                          quicly_decoded_packet_t *decoded)
{
    if (may_select_handshake_address(conn, decoded))
        goto Found;

    if (QUICLY_PACKET_IS_LONG_HEADER(decoded->octets.base[0])) {
        /* long header: validate address, then consult the CID */
        if (compare_socket_address(&get_path(conn, 0)->address.remote.sa, src_addr) != 0)
            return 0;
        if (get_path(conn, 0)->address.local.sa.sa_family != AF_UNSPEC &&
            compare_socket_address(&get_path(conn, 0)->address.local.sa, dest_addr) != 0)
            return 0;
        /* server may see the CID generated by the client for Initial and 0-RTT packets */
        if (!quicly_is_client(conn) && decoded->cid.dest.might_be_client_generated) {
            const quicly_cid_t *odcid = is_retry(conn) ? &conn->retry_scid : &conn->super.original_dcid;
            if (quicly_cid_is_equal(odcid, decoded->cid.dest.encrypted))
                goto Found;
        }
    }

    if (conn->super.ctx->cid_encryptor != NULL) {
        /* Note on multiple CIDs
         * Multiple CIDs issued by this host are always based on the same 3-tuple (master_id, thread_id, node_id)
         * and the only difference is path_id. Therefore comparing the 3-tuple is enough to cover all CIDs issued by
         * this host.
         */
        if (conn->super.local.cid_set.plaintext.master_id == decoded->cid.dest.plaintext.master_id &&
            conn->super.local.cid_set.plaintext.thread_id == decoded->cid.dest.plaintext.thread_id &&
            conn->super.local.cid_set.plaintext.node_id == decoded->cid.dest.plaintext.node_id) {
            goto Found;
        }
        if (is_stateless_reset(conn, decoded))
            goto Found_StatelessReset;
    } else {
        if (compare_socket_address(&get_path(conn, 0)->address.remote.sa, src_addr) == 0 &&
            (get_path(conn, 0)->address.local.sa.sa_family == AF_UNSPEC ||
             compare_socket_address(&get_path(conn, 0)->address.local.sa, dest_addr) == 0))
            goto Found;
    }

    /* not found */
    return 0;

Found:
    decoded->_is_stateless_reset_cached = QUICLY__DECODED_PACKET_CACHED_NOT_STATELESS_RESET;
    return 1;

Found_StatelessReset:
    decoded->_is_stateless_reset_cached = QUICLY__DECODED_PACKET_CACHED_IS_STATELESS_RESET;
    return 1;
}

quicly_error_t handle_close(quicly_conn_t *conn, quicly_error_t err, uint64_t frame_type, ptls_iovec_t reason_phrase)
{
    quicly_error_t ret;

    if (conn->super.state >= QUICLY_STATE_CLOSING)
        return 0;

    /* switch to closing state, notify the app (at this moment the streams are accessible), then destroy the streams */
    if ((ret = enter_close(conn, 0,
                           !(err == QUICLY_ERROR_RECEIVED_STATELESS_RESET || err == QUICLY_ERROR_NO_COMPATIBLE_VERSION))) != 0 ||
        (ret = set_connection_close(conn, err, frame_type, (const char *)reason_phrase.base, reason_phrase.len, 1)) != 0)
        return ret;
    if (conn->super.ctx->closed != NULL)
        conn->super.ctx->closed->cb(conn->super.ctx->closed, conn);
    destroy_all_streams(conn, err, 0);

    return QUICLY_ERROR_IS_CLOSING;
}

static quicly_error_t handle_transport_close_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_transport_close_frame_t frame;
    quicly_error_t ret;

    if ((ret = quicly_decode_transport_close_frame(&state->src, state->end, &frame)) != 0)
        return ret;

    QUICLY_PROBE(TRANSPORT_CLOSE_RECEIVE, conn, conn->stash.now, frame.error_code, frame.frame_type,
                 QUICLY_PROBE_ESCAPE_UNSAFE_STRING(frame.reason_phrase.base, frame.reason_phrase.len));
    QUICLY_LOG_CONN(transport_close_receive, conn, {
        PTLS_LOG_ELEMENT_NUMBER(error_code, frame.error_code);
        PTLS_LOG_ELEMENT_NUMBER(frame_type, frame.frame_type);
        PTLS_LOG_ELEMENT_UNSAFESTR(reason_phrase, (const char *)frame.reason_phrase.base, frame.reason_phrase.len);
    });
    return handle_close(conn, QUICLY_ERROR_FROM_TRANSPORT_ERROR_CODE(frame.error_code), frame.frame_type, frame.reason_phrase);
}

static quicly_error_t handle_application_close_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_application_close_frame_t frame;
    quicly_error_t ret;

    if ((ret = quicly_decode_application_close_frame(&state->src, state->end, &frame)) != 0)
        return ret;

    QUICLY_PROBE(APPLICATION_CLOSE_RECEIVE, conn, conn->stash.now, frame.error_code,
                 QUICLY_PROBE_ESCAPE_UNSAFE_STRING(frame.reason_phrase.base, frame.reason_phrase.len));
    QUICLY_LOG_CONN(application_close_receive, conn, {
        PTLS_LOG_ELEMENT_NUMBER(error_code, frame.error_code);
        PTLS_LOG_ELEMENT_UNSAFESTR(reason_phrase, (const char *)frame.reason_phrase.base, frame.reason_phrase.len);
    });
    return handle_close(conn, QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE(frame.error_code), UINT64_MAX, frame.reason_phrase);
}

static quicly_error_t handle_padding_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    return 0;
}

static quicly_error_t handle_path_ack_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    uint64_t path_id;
    quicly_ack_frame_t frame;
    quicly_error_t ret;

    if ((ret = quicly_decode_path_ack_frame(&state->src, state->end, &path_id, &frame,
                                            state->frame_type == QUICLY_FRAME_TYPE_PATH_ACK_ECN)) != 0)
        return ret;

#if QUICLY_HAVE_FLEXICAST
    quicly_flexicast_ack_binding_t *binding = find_flexicast_ack_binding_by_path_id(conn, path_id);
    if (binding != NULL) {
        if (quicly_is_client(conn) || !quicly_flexicast_is_negotiated(conn) || state->epoch != QUICLY_EPOCH_1RTT ||
            conn->super.ctx->receive_flexicast_ack == NULL)
            return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
        /* convert microsecond PATH_ACK delay to milliseconds without shifting overflow */
        unsigned exponent = conn->super.remote.transport_params.ack_delay_exponent;
        frame.ack_delay =
            frame.ack_delay > ((uint64_t)UINT32_MAX * 1000 >> exponent) ? UINT32_MAX : (frame.ack_delay << exponent) / 1000;
        ret = conn->super.ctx->receive_flexicast_ack->cb(conn->super.ctx->receive_flexicast_ack, conn, path_id, &binding->flow_id,
                                                         &frame);
        if (ret == 0 && conn->super.state >= QUICLY_STATE_CLOSING)
            return QUICLY_ERROR_IS_CLOSING;
        return ret;
    }
    if (is_retired_flexicast_ack_path(conn, path_id)) {
        /* ignore delayed feedback arriving after leave/unbind */
        if (quicly_is_client(conn) || !quicly_flexicast_is_negotiated(conn) || state->epoch != QUICLY_EPOCH_1RTT)
            return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
        return 0;
    }
#endif

    return process_ack_frame_core(conn, state, path_id, &frame);
}

static quicly_error_t handle_path_ack_receive_timestamps_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    uint64_t path_id;
    quicly_ack_frame_t frame;
    quicly_error_t ret;

    if (conn->ingress.receive_timestamps.max_per_ack == 0)
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    if ((ret = quicly_decode_path_ack_receive_timestamps_frame(
             &state->src, state->end, &path_id, &frame, state->frame_type == QUICLY_FRAME_TYPE_PATH_ACK_RECEIVE_TIMESTAMPS_ECN,
             conn->ingress.receive_timestamps.max_per_ack, conn->ingress.receive_timestamps.exponent)) != 0)
        return ret;

    return process_ack_frame_core(conn, state, path_id, &frame);
}

static inline int is_valid_peer_path_id(const quicly_conn_t *conn, uint64_t path_id)
{
    return path_id <= UINT32_MAX && path_id <= conn->super.local.max_path_id && !is_flexicast_ack_path(conn, path_id);
}

static quicly_error_t handle_path_abandon_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_path_abandon_frame_t frame;
    quicly_error_t ret;

    if ((ret = quicly_decode_path_abandon_frame(&state->src, state->end, &frame)) != 0)
        return ret;

    if (!is_valid_peer_path_id(conn, frame.path_id))
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    quicly_path_space_t *ps = find_path_space_by_id(conn, (uint32_t)frame.path_id);
    if (path_id_is_abandoned(conn, (uint32_t)frame.path_id)) {
        if (ps != NULL && !ps->peer_abandon_received) {
            ps->peer_abandon_received = 1;
            for (size_t i = 0; i < PTLS_ELEMENTSOF(ps->addrs); ++i) {
                if (ps->addrs[i] != NULL && ps->addrs[i]->abandoned && ps->addrs[i]->abandoned_at != INT64_MAX &&
                    conn->stash.now > ps->addrs[i]->abandoned_at)
                    ps->addrs[i]->abandoned_at = conn->stash.now;
            }
        }
        return 0;
    }
    if (ps == NULL && (ret = alloc_peer_path_space(conn, (uint32_t)frame.path_id, &ps)) != 0)
        return ret;

    /* initiate local closing while a send route still exists so CONNECTION_CLOSE(NO_VIABLE_PATH) is emitted */
    if (!has_any_non_abandoned_path(conn, ps))
        return QUICLY_TRANSPORT_ERROR_NO_VIABLE_PATH;

    /* echo the frame and retire all peer CIDs immediately; address and PN state remain for the 3-PTO retention interval */
    if ((ret = mark_path_id_abandoned(conn, (uint32_t)frame.path_id)) != 0)
        return ret;
    ps->peer_abandon_received = 1;
    ps->path_status.sender = QUICLY_SENDER_STATE_NONE;
    if (ps->path_abandon.sender == QUICLY_SENDER_STATE_NONE) {
        ps->path_abandon.error_code = frame.error_code;
        ps->path_abandon.sender = QUICLY_SENDER_STATE_SEND;
        if (ps->path_id <= conn->super.remote.max_path_id)
            conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
    }
    size_t ps_index = find_path_space_slot(conn, ps);
    if (ps->addrs[0] != NULL)
        return do_delete_path(conn, ps_index);

    if (ps->recovery != NULL) {
        clear_datagram_queue(&ps->recovery->datagram_frame_payloads);
        if (ps_index != SIZE_MAX && conn->super.ctx->datagram_scheduler != NULL &&
            conn->super.ctx->datagram_scheduler->discard_path != NULL)
            conn->super.ctx->datagram_scheduler->discard_path(conn->super.ctx->datagram_scheduler, conn, ps_index);
    }
    for (size_t i = 1; i < PTLS_ELEMENTSOF(ps->addrs); ++i) {
        if (ps->addrs[i] != NULL)
            abandon_path_address(conn, ps->addrs[i]);
    }
    if (!path_space_has_candidates(ps))
        quicly_local_cid_clear(&ps->local_cid_set);
    return retire_all_remote_cids(conn, ps);
}

static quicly_error_t handle_path_status_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_path_status_frame_t frame;
    quicly_error_t ret;

    if ((ret = quicly_decode_path_status_frame(&state->src, state->end, &frame)) != 0)
        return ret;

    if (!is_valid_peer_path_id(conn, frame.path_id))
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    if (path_id_is_abandoned(conn, (uint32_t)frame.path_id))
        return 0;

    quicly_path_space_t *ps = find_path_space_by_id(conn, (uint32_t)frame.path_id);
    if (ps == NULL && (ret = alloc_peer_path_space(conn, (uint32_t)frame.path_id, &ps)) != 0)
        return ret;
    if (ps->peer_status_known && frame.sequence <= ps->peer_status_seq)
        return 0;
    ps->peer_status_known = 1;
    ps->peer_status_seq = frame.sequence;
    ps->is_backup = state->frame_type == QUICLY_FRAME_TYPE_PATH_STATUS_BACKUP;

    return 0;
}

static void log_new_connection_id(quicly_conn_t *conn, const quicly_new_connection_id_frame_t *frame)
{
    QUICLY_PROBE(NEW_CONNECTION_ID_RECEIVE, conn, conn->stash.now, frame->sequence, frame->retire_prior_to,
                 QUICLY_PROBE_HEXDUMP(frame->cid.base, frame->cid.len),
                 QUICLY_PROBE_HEXDUMP(frame->stateless_reset_token, QUICLY_STATELESS_RESET_TOKEN_LEN));
    QUICLY_LOG_CONN(new_connection_id_receive, conn, {
        PTLS_LOG_ELEMENT_NUMBER(sequence, frame->sequence);
        PTLS_LOG_ELEMENT_NUMBER(retire_prior_to, frame->retire_prior_to);
        PTLS_LOG_ELEMENT_HEXDUMP(cid, frame->cid.base, frame->cid.len);
        PTLS_LOG_ELEMENT_HEXDUMP(stateless_reset_token, frame->stateless_reset_token, QUICLY_STATELESS_RESET_TOKEN_LEN);
    });
}

static quicly_error_t register_remote_cid(quicly_conn_t *conn, quicly_path_space_t *ps,
                                          const quicly_new_connection_id_frame_t *frame)
{
    quicly_error_t ret;
    size_t orig_num_retired = ps->remote_cid_set.retired.count;
    if ((ret = quicly_remote_cid_register(&ps->remote_cid_set, frame->sequence, frame->cid.base, frame->cid.len,
                                          frame->stateless_reset_token, frame->retire_prior_to)) != 0) {
        return ret;
    }
    if (frame->sequence + 1 > ps->next_expected_cid_seq)
        ps->next_expected_cid_seq = frame->sequence + 1;
    if (frame->sequence >= ps->path_cids_blocked.sequence)
        ps->path_cids_blocked.sender = QUICLY_SENDER_STATE_NONE;
    if (orig_num_retired != ps->remote_cid_set.retired.count) {
        for (size_t i = orig_num_retired; i < ps->remote_cid_set.retired.count; ++i)
            dissociate_cid(conn, ps->path_id, ps->remote_cid_set.retired.cids[i]);
        conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
    }
    return 0;
}

static quicly_error_t handle_path_new_connection_id_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_path_new_connection_id_frame_t frame;
    quicly_error_t ret;

    if ((ret = quicly_decode_path_new_connection_id_frame(&state->src, state->end, &frame)) != 0)
        return ret;
    if (!is_valid_peer_path_id(conn, frame.path_id))
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    if (path_id_is_abandoned(conn, (uint32_t)frame.path_id))
        return 0;
    if (remote_cid_is_used_on_other_path(conn, (uint32_t)frame.path_id, frame.base.cid))
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    log_new_connection_id(conn, &frame.base);
    quicly_path_space_t *ps = find_path_space_by_id(conn, (uint32_t)frame.path_id);
    if (ps == NULL && (ret = alloc_peer_path_space(conn, (uint32_t)frame.path_id, &ps)) != 0)
        return ret;
    return register_remote_cid(conn, ps, &frame.base);
}

static int conn_has_other_local_cid(quicly_conn_t *conn, const quicly_path_space_t *exclude_ps)
{
    for (size_t i = 0; i < PTLS_ELEMENTSOF(conn->path_spaces); ++i) {
        const quicly_path_space_t *other = conn->path_spaces[i];
        if (other != NULL && other != exclude_ps && other->addrs[0] != NULL && !other->addrs[0]->abandoned &&
            !path_id_is_abandoned(conn, other->path_id) && path_space_has_local_cid(other))
            return 1;
    }
    return 0;
}

static quicly_error_t retire_local_cid(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state, quicly_path_space_t *ps,
                                       uint64_t sequence)
{
    /* peer cannot retire an unissued CID or the destination CID of the packet carrying the frame */
    if (sequence >= ps->local_cid_set._next_sequence)
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    if (state->packet != NULL && !state->packet->cid.dest.might_be_client_generated && conn->super.ctx->cid_encryptor != NULL) {
        uint8_t pkt_tag = state->packet->cid.dest.plaintext.path_id;
        uint32_t pkt_gen = state->packet->cid.dest.plaintext.cid_gen;
        size_t size = PTLS_ELEMENTSOF(ps->local_cid_set.cids);
        for (size_t i = 0; i < size; ++i) {
            const quicly_local_cid_t *c = &ps->local_cid_set.cids[i];
            if (c->state != QUICLY_LOCAL_CID_STATE_IDLE && c->cid_tag == pkt_tag && c->cid_gen == pkt_gen &&
                c->sequence == sequence)
                return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
        }
    }
    if (quicly_is_multipath(conn))
        ps->local_cid_set._allow_empty = conn_has_other_local_cid(conn, ps);
    int has_pending, exhausted;
    quicly_error_t ret = quicly_local_cid_retire(&ps->local_cid_set, sequence, &has_pending, &exhausted);
    if (ret == 0) {
        if (exhausted)
            conn->super.stats.num_local_cid_exhaustion = 1;
        if (has_pending)
            conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
    }
    return ret;
}

static quicly_error_t handle_path_retire_connection_id_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_path_retire_connection_id_frame_t frame;
    quicly_error_t ret;

    if ((ret = quicly_decode_path_retire_connection_id_frame(&state->src, state->end, &frame)) != 0)
        return ret;

    if (!is_valid_peer_path_id(conn, frame.path_id))
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    if (path_id_is_abandoned(conn, (uint32_t)frame.path_id))
        return 0;
    quicly_path_space_t *ps = find_path_space_by_id(conn, (uint32_t)frame.path_id);
    if (ps == NULL)
        return 0;

    return retire_local_cid(conn, state, ps, frame.sequence);
}

static quicly_error_t handle_max_path_id_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_max_path_id_frame_t frame;
    quicly_error_t ret;

    if ((ret = quicly_decode_max_path_id_frame(&state->src, state->end, &frame)) != 0)
        return ret;

    if (frame.max_path_id > UINT32_MAX || frame.max_path_id < conn->super.remote.transport_params.initial_max_path_id)
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    if (conn->super.remote.max_path_id < frame.max_path_id) {
        conn->super.remote.max_path_id = frame.max_path_id;
        conn->egress.paths_blocked.sender = QUICLY_SENDER_STATE_NONE;
        conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
        if ((ret = provision_multipath_cids(conn)) != 0)
            return ret;
    }

    return 0;
}

static quicly_error_t handle_paths_blocked_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_paths_blocked_frame_t frame;
    quicly_error_t ret;

    if ((ret = quicly_decode_paths_blocked_frame(&state->src, state->end, &frame)) != 0)
        return ret;

    if (frame.max_path_id > conn->super.local.max_path_id)
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;

    if (conn->super.local.max_path_id > frame.max_path_id) {
        conn->egress.max_path_id = QUICLY_SENDER_STATE_SEND;
        conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
    }
    return 0;
}

static quicly_error_t handle_path_cids_blocked_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_path_cids_blocked_frame_t frame;
    quicly_error_t ret;

    if ((ret = quicly_decode_path_cids_blocked_frame(&state->src, state->end, &frame)) != 0)
        return ret;

    if (!is_valid_peer_path_id(conn, frame.path_id))
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    if (path_id_is_abandoned(conn, (uint32_t)frame.path_id))
        return 0;
    quicly_path_space_t *ps = find_path_space_by_id(conn, (uint32_t)frame.path_id);
    if (ps == NULL) {
        if (frame.next_sequence != 0)
            return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
        if ((ret = alloc_peer_path_space(conn, (uint32_t)frame.path_id, &ps)) != 0)
            return ret;
    }
    if (frame.next_sequence > ps->local_cid_set._next_sequence)
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    if (ps->path_id <= conn->super.remote.max_path_id) {
        size_t size = local_cid_size(conn);
        if (quicly_local_cid_get_size(&ps->local_cid_set) < size)
            quicly_local_cid_set_size(&ps->local_cid_set, size);
    }
    conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;

    return 0;
}

static quicly_error_t handle_ping_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    QUICLY_PROBE(PING_RECEIVE, conn, conn->stash.now);
    QUICLY_LOG_CONN(ping_receive, conn, {});

    return 0;
}

static quicly_error_t handle_new_connection_id_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_new_connection_id_frame_t frame;
    quicly_error_t ret;

    /* An endpoint that is sending packets with a zero-length Destination Connection ID MUST treat receipt of a NEW_CONNECTION_ID
     * frame as a connection error of type PROTOCOL_VIOLATION. (19.15) */
    if (conn->path_spaces[0]->remote_cid_set.cids[0].cid.len == 0)
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;

    if ((ret = quicly_decode_new_connection_id_frame(&state->src, state->end, &frame)) != 0)
        return ret;
    if (path_id_is_abandoned(conn, 0))
        return 0;
    if (remote_cid_is_used_on_other_path(conn, 0, frame.cid))
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    log_new_connection_id(conn, &frame);
    return register_remote_cid(conn, conn->path_spaces[0], &frame);
}

static quicly_error_t handle_retire_connection_id_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_retire_connection_id_frame_t frame;
    quicly_error_t ret;

    if ((ret = quicly_decode_retire_connection_id_frame(&state->src, state->end, &frame)) != 0)
        return ret;
    if (path_id_is_abandoned(conn, 0))
        return 0;

    QUICLY_PROBE(RETIRE_CONNECTION_ID_RECEIVE, conn, conn->stash.now, frame.sequence);
    QUICLY_LOG_CONN(retire_connection_id_receive, conn, { PTLS_LOG_ELEMENT_NUMBER(sequence, frame.sequence); });

    return retire_local_cid(conn, state, conn->path_spaces[0], frame.sequence);
}

static quicly_error_t handle_handshake_done_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_error_t ret;

    QUICLY_PROBE(HANDSHAKE_DONE_RECEIVE, conn, conn->stash.now);
    QUICLY_LOG_CONN(handshake_done_receive, conn, {});

    if (!quicly_is_client(conn))
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;

    assert(conn->initial == NULL);
    if (conn->handshake == NULL)
        return 0;

    conn->super.remote.address_validation.send_probe = 0;
    if ((ret = discard_handshake_context(conn, QUICLY_EPOCH_HANDSHAKE)) != 0)
        return ret;
    setup_next_send(conn);
    return 0;
}

static quicly_error_t handle_datagram_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_datagram_frame_t frame;
    quicly_error_t ret;

    /* check if we advertised support for DATAGRAM frames on this connection */
    if (conn->super.ctx->transport_params.max_datagram_frame_size == 0)
        return QUICLY_TRANSPORT_ERROR_FRAME_ENCODING;

    /* decode the frame */
    if ((ret = quicly_decode_datagram_frame(state->frame_type, &state->src, state->end, &frame)) != 0)
        return ret;
    QUICLY_PROBE(DATAGRAM_RECEIVE, conn, conn->stash.now, frame.payload.base, frame.payload.len);
    QUICLY_LOG_CONN(datagram_receive, conn, { PTLS_LOG_ELEMENT_NUMBER(payload_len, frame.payload.len); });

    /* handle the frame. Applications might call quicly_close or other functions that modify the connection state. */
    conn->super.ctx->receive_datagram_frame->cb(conn->super.ctx->receive_datagram_frame, conn, frame.payload);
    if (conn->super.state >= QUICLY_STATE_CLOSING)
        return QUICLY_ERROR_IS_CLOSING;

    return 0;
}

static void apply_ack_frequency(struct st_quicly_pn_space_t *space, const quicly_ack_frequency_frame_t *frame)
{
    space->packet_tolerance =
        (uint32_t)(frame->packet_tolerance < QUICLY_MAX_PACKET_TOLERANCE ? frame->packet_tolerance : QUICLY_MAX_PACKET_TOLERANCE);
    space->max_ack_delay = frame->max_ack_delay / 1000.0;
    space->reordering_threshold = (uint32_t)(frame->reordering_threshold < UINT32_MAX ? frame->reordering_threshold : UINT32_MAX);
    /* shorten pending ACK deadline without postponing an earlier or immediate ACK */
    if (space->unacked_count != 0) {
        int64_t send_ack_at = space->first_unacked_received_at + space->max_ack_delay;
        if (send_ack_at < space->send_ack_at)
            space->send_ack_at = send_ack_at;
    }
}

static quicly_error_t handle_ack_frequency_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_ack_frequency_frame_t frame;
    quicly_error_t ret;

    /* recognize the frame only when the support has been advertised */
    if (conn->ingress.ack_frequency.min_delay_usec == UINT64_MAX)
        return QUICLY_TRANSPORT_ERROR_FRAME_ENCODING;

    if ((ret = quicly_decode_ack_frequency_frame(&state->src, state->end, &frame)) != 0)
        return ret;

    QUICLY_PROBE(ACK_FREQUENCY_RECEIVE, conn, conn->stash.now, frame.sequence, frame.packet_tolerance, frame.max_ack_delay,
                 frame.reordering_threshold);
    QUICLY_LOG_CONN(ack_frequency_receive, conn, {
        PTLS_LOG_ELEMENT_NUMBER(sequence, frame.sequence);
        PTLS_LOG_ELEMENT_NUMBER(packet_tolerance, frame.packet_tolerance);
        PTLS_LOG_ELEMENT_NUMBER(max_ack_delay, frame.max_ack_delay);
        PTLS_LOG_ELEMENT_NUMBER(reordering_threshold, frame.reordering_threshold);
    });

    /* reject requested max_ack_delay outside [TP.min_ack_delay, 2^14 ms) */
    if (frame.max_ack_delay < conn->ingress.ack_frequency.min_delay_usec || frame.max_ack_delay >= (1 << 14) * 1000)
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;

    if (frame.sequence >= conn->ingress.ack_frequency.next_sequence) {
        conn->ingress.ack_frequency.next_sequence = frame.sequence + 1;
        apply_ack_frequency(&conn->application->super, &frame);
        for (size_t i = 0; i < PTLS_ELEMENTSOF(conn->path_spaces); ++i) {
            quicly_path_space_t *ps = conn->path_spaces[i];
            if (ps != NULL && ps->recovery != NULL && ps->recovery->pn_space != NULL &&
                ps->recovery->pn_space != &conn->application->super)
                apply_ack_frequency(ps->recovery->pn_space, &frame);
        }
    }

    return 0;
}

static quicly_error_t handle_immediate_ack_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    /* recognize the frame only when the support has been advertised */
    if (conn->ingress.ack_frequency.min_delay_usec == UINT64_MAX)
        return QUICLY_TRANSPORT_ERROR_FRAME_ENCODING;
    struct st_quicly_pn_space_t *space = state->epoch == QUICLY_EPOCH_1RTT
                                             ? get_path(conn, state->path_index)->path_space->recovery->pn_space
                                             : conn->path_spaces[0]->recovery->pn_space;
    if (space != NULL)
        space->send_ack_at = conn->stash.now;
    return 0;
}

#if QUICLY_HAVE_FLEXICAST
static quicly_error_t deliver_flexicast_frame(quicly_conn_t *conn, const quicly_flexicast_frame_t *frame)
{
    if (conn->super.ctx->receive_flexicast_frame == NULL)
        return 0;
    quicly_error_t ret = conn->super.ctx->receive_flexicast_frame->cb(conn->super.ctx->receive_flexicast_frame, conn, frame);
    if (ret == 0 && conn->super.state >= QUICLY_STATE_CLOSING)
        return QUICLY_ERROR_IS_CLOSING;
    return ret;
}

static quicly_error_t handle_fc_announce_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_flexicast_frame_t frame = {.type = QUICLY_FRAME_TYPE_FC_ANNOUNCE};
    quicly_error_t ret;

    if (!quicly_is_client(conn))
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    if ((ret = quicly_decode_fc_announce_frame(&state->src, state->end, &frame.data.announce)) != 0)
        return ret;
    return deliver_flexicast_frame(conn, &frame);
}

static quicly_error_t handle_fc_state_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_flexicast_frame_t frame = {.type = QUICLY_FRAME_TYPE_FC_STATE};
    quicly_error_t ret;

    if ((ret = quicly_decode_fc_state_frame(&state->src, state->end, &frame.data.state)) != 0)
        return ret;
    if (quicly_is_client(conn) && frame.data.state.action != QUICLY_FLEXICAST_STATE_LEAVE)
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    return deliver_flexicast_frame(conn, &frame);
}

static quicly_error_t handle_fc_key_frame(quicly_conn_t *conn, struct st_quicly_handle_payload_state_t *state)
{
    quicly_flexicast_frame_t frame = {.type = QUICLY_FRAME_TYPE_FC_KEY};
    quicly_error_t ret;

    if (!quicly_is_client(conn))
        return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
    if ((ret = quicly_decode_fc_key_frame(&state->src, state->end, &frame.data.key)) != 0)
        return ret;
    /* Prefer sending the ACK with LISTEN so the source can confirm key delivery in the same round trip. */
    struct st_quicly_pn_space_t *space = get_path(conn, state->path_index)->path_space->recovery->pn_space;
    if (space != NULL)
        space->send_ack_at = conn->stash.now;
    return deliver_flexicast_frame(conn, &frame);
}
#endif

static quicly_error_t handle_payload(quicly_conn_t *conn, size_t epoch, size_t path_index, const quicly_decoded_packet_t *packet,
                                     const uint8_t *_src, size_t _len, uint64_t *offending_frame_type, int *is_ack_only,
                                     int *is_probe_only)
{
    /* clang-format off */

    /* `frame_handlers` is an array of frame handlers and the properties of the frames, indexed by the ID of the frame. */
    static const struct st_quicly_frame_handler_t {
        quicly_error_t (*cb)(quicly_conn_t *, struct st_quicly_handle_payload_state_t *); /* callback function that handles the
                                                                                           * frame */
        uint8_t permitted_epochs;  /* the epochs the frame can appear, calculated as bitwise-or of `1 << epoch` */
        uint8_t ack_eliciting;     /* boolean indicating if the frame is ack-eliciting */
        uint8_t probing;           /* boolean indicating if the frame is a "probing frame" */
        size_t counter_offset;     /* offset of corresponding `conn->super.stats.num_frames_received.type` within quicly_conn_t */
    } frame_handlers[] = {
#define FRAME(n, i, z, h, o, ae, p)                                                                                                \
    {                                                                                                                              \
        handle_##n##_frame,                                                                                                        \
        (i << QUICLY_EPOCH_INITIAL) | (z << QUICLY_EPOCH_0RTT) | (h << QUICLY_EPOCH_HANDSHAKE) | (o << QUICLY_EPOCH_1RTT),         \
        ae,                                                                                                                        \
        p,                                                                                                                         \
        offsetof(quicly_conn_t, super.stats.num_frames_received.n)                                                                 \
    }
        /*   +----------------------+-------------------+---------------+---------+
         *   |                      |  permitted epochs |               |         |
         *   |        frame         +----+----+----+----+ ack-eliciting | probing |
         *   |                      | IN | 0R | HS | 1R |               |         |
         *   +----------------------+----+----+----+----+---------------+---------+ */
        FRAME( padding              ,  1 ,  1 ,  1 ,  1 ,             0 ,       1 ), /* 0 */
        FRAME( ping                 ,  1 ,  1 ,  1 ,  1 ,             1 ,       0 ),
        FRAME( ack                  ,  1 ,  0 ,  1 ,  1 ,             0 ,       0 ),
        FRAME( ack                  ,  1 ,  0 ,  1 ,  1 ,             0 ,       0 ),
        FRAME( reset_stream         ,  0 ,  1 ,  0 ,  1 ,             1 ,       0 ),
        FRAME( stop_sending         ,  0 ,  1 ,  0 ,  1 ,             1 ,       0 ),
        FRAME( crypto               ,  1 ,  0 ,  1 ,  1 ,             1 ,       0 ),
        FRAME( new_token            ,  0 ,  0 ,  0 ,  1 ,             1 ,       0 ),
        FRAME( stream               ,  0 ,  1 ,  0 ,  1 ,             1 ,       0 ), /* 8 */
        FRAME( stream               ,  0 ,  1 ,  0 ,  1 ,             1 ,       0 ),
        FRAME( stream               ,  0 ,  1 ,  0 ,  1 ,             1 ,       0 ),
        FRAME( stream               ,  0 ,  1 ,  0 ,  1 ,             1 ,       0 ),
        FRAME( stream               ,  0 ,  1 ,  0 ,  1 ,             1 ,       0 ),
        FRAME( stream               ,  0 ,  1 ,  0 ,  1 ,             1 ,       0 ),
        FRAME( stream               ,  0 ,  1 ,  0 ,  1 ,             1 ,       0 ),
        FRAME( stream               ,  0 ,  1 ,  0 ,  1 ,             1 ,       0 ),
        FRAME( max_data             ,  0 ,  1 ,  0 ,  1 ,             1 ,       0 ), /* 16 */
        FRAME( max_stream_data      ,  0 ,  1 ,  0 ,  1 ,             1 ,       0 ),
        FRAME( max_streams_bidi     ,  0 ,  1 ,  0 ,  1 ,             1 ,       0 ),
        FRAME( max_streams_uni      ,  0 ,  1 ,  0 ,  1 ,             1 ,       0 ),
        FRAME( data_blocked         ,  0 ,  1 ,  0 ,  1 ,             1 ,       0 ),
        FRAME( stream_data_blocked  ,  0 ,  1 ,  0 ,  1 ,             1 ,       0 ),
        FRAME( streams_blocked      ,  0 ,  1 ,  0 ,  1 ,             1 ,       0 ),
        FRAME( streams_blocked      ,  0 ,  1 ,  0 ,  1 ,             1 ,       0 ),
        FRAME( new_connection_id    ,  0 ,  1 ,  0 ,  1 ,             1 ,       1 ), /* 24 */
        FRAME( retire_connection_id ,  0 ,  0 ,  0 ,  1 ,             1 ,       0 ),
        FRAME( path_challenge       ,  0 ,  1 ,  0 ,  1 ,             1 ,       1 ),
        FRAME( path_response        ,  0 ,  0 ,  0 ,  1 ,             1 ,       1 ),
        FRAME( transport_close      ,  1 ,  1 ,  1 ,  1 ,             0 ,       0 ),
        FRAME( application_close    ,  0 ,  1 ,  0 ,  1 ,             0 ,       0 ),
        FRAME( handshake_done       ,  0,   0 ,  0 ,  1 ,             1 ,       0 ),
        FRAME( immediate_ack        ,  0,   0 ,  0 ,  1 ,             1 ,       0 ),
        /*   +----------------------+----+----+----+----+---------------+---------+ */
#undef FRAME
    };
    static const struct {
        uint64_t type;
        struct st_quicly_frame_handler_t _;
    } ex_frame_handlers[] = {
#define FRAME(uc, lc, i, z, h, o, ae, p)                                                                                           \
    {                                                                                                                              \
        QUICLY_FRAME_TYPE_##uc,                                                                                                    \
        {                                                                                                                          \
            handle_##lc##_frame,                                                                                                   \
            (i << QUICLY_EPOCH_INITIAL) | (z << QUICLY_EPOCH_0RTT) | (h << QUICLY_EPOCH_HANDSHAKE) | (o << QUICLY_EPOCH_1RTT),     \
            ae,                                                                                                                    \
            p,                                                                                                                     \
            offsetof(quicly_conn_t, super.stats.num_frames_received.lc)                                                            \
        },                                                                                                                         \
    }
        /*   +----------------------------------+-------------------+---------------+---------+
         *   |               frame              |  permitted epochs |               |         |
         *   |------------------+---------------+----+----+----+----+ ack-eliciting | probing |
         *   |    upper-case    |  lower-case   | IN | 0R | HS | 1R |               |         |
         *   +------------------+---------------+----+----+----+----+---------------+---------+ */
        FRAME( RESET_STREAM_AT  , reset_stream_at ,  0 ,  1 ,  0 ,  1 ,             1 ,       0 ),
        FRAME( DATAGRAM_NOLEN   , datagram      ,  0 ,  1,   0,   1 ,             1 ,       0 ),
        FRAME( DATAGRAM_WITHLEN , datagram      ,  0 ,  1,   0,   1 ,             1 ,       0 ),
        FRAME( PATH_ACK         , path_ack      ,  0 ,  0,   0,   1 ,             0 ,       0 ),
        FRAME( PATH_ACK_ECN     , path_ack      ,  0 ,  0,   0,   1 ,             0 ,       0 ),
        FRAME( ACK_FREQUENCY    , ack_frequency ,  0 ,  0 ,  0 ,  1 ,             1 ,       0 ),
        FRAME( PATH_ABANDON     , path_abandon  ,  0 ,  0,   0,   1 ,             1 ,       0 ),
        FRAME( PATH_STATUS_BACKUP , path_status ,  0 ,  0,   0,   1 ,             1 ,       0 ),
        FRAME( PATH_STATUS_AVAILABLE , path_status ,  0 ,  0,   0,   1 ,             1 ,       0 ),
        FRAME( PATH_NEW_CONNECTION_ID , path_new_connection_id ,  0 ,  0,   0,   1 ,   1 ,       0 ),
        FRAME( PATH_RETIRE_CONNECTION_ID , path_retire_connection_id ,  0 ,  0,   0,   1 ,   1 ,  0 ),
        FRAME( MAX_PATH_ID      , max_path_id   ,  0 ,  0,   0,   1 ,             1 ,       0 ),
        FRAME( PATHS_BLOCKED    , paths_blocked ,  0 ,  0,   0,   1 ,             1 ,       0 ),
        FRAME( PATH_CIDS_BLOCKED , path_cids_blocked ,  0 ,  0,   0,   1 ,         1 ,       0 ),
#if QUICLY_HAVE_FLEXICAST
        FRAME( FC_ANNOUNCE      , fc_announce   ,  0 ,  0,   0,   1 ,             1 ,       0 ),
        FRAME( FC_STATE         , fc_state      ,  0 ,  0,   0,   1 ,             1 ,       0 ),
        FRAME( FC_KEY           , fc_key        ,  0 ,  0,   0,   1 ,             1 ,       0 ),
#endif
        FRAME( ACK_RECEIVE_TIMESTAMPS          , ack_receive_timestamps      ,  0 ,  0 ,  0 ,  1 ,             0 ,       0 ),
        FRAME( ACK_RECEIVE_TIMESTAMPS_ECN      , ack_receive_timestamps      ,  0 ,  0 ,  0 ,  1 ,             0 ,       0 ),
        FRAME( PATH_ACK_RECEIVE_TIMESTAMPS     , path_ack_receive_timestamps ,  0 ,  0 ,  0 ,  1 ,             0 ,       0 ),
        FRAME( PATH_ACK_RECEIVE_TIMESTAMPS_ECN , path_ack_receive_timestamps ,  0 ,  0 ,  0 ,  1 ,             0 ,       0 ),
        /*   +------------------+---------------+-------------------+---------------+---------+ */
#undef FRAME
        {UINT64_MAX},
    };
    /* clang-format on */

    struct st_quicly_handle_payload_state_t state = {
        .epoch = epoch, .path_index = path_index, .src = _src, .end = _src + _len, .packet = packet};
    size_t num_frames_ack_eliciting = 0, num_frames_non_probing = 0;
    quicly_error_t ret;

    do {
        /* determine the frame type; fast path is available for frame types below 64 */
        const struct st_quicly_frame_handler_t *frame_handler;
        state.frame_type = *state.src++;
        if (state.frame_type < PTLS_ELEMENTSOF(frame_handlers)) {
            frame_handler = frame_handlers + state.frame_type;
        } else {
            /* slow path */
            --state.src;
            if ((state.frame_type = quicly_decodev(&state.src, state.end)) == UINT64_MAX) {
                state.frame_type =
                    QUICLY_FRAME_TYPE_PADDING; /* we cannot signal the offending frame type when failing to decode the frame type */
                ret = QUICLY_TRANSPORT_ERROR_FRAME_ENCODING;
                break;
            }
            size_t i;
            for (i = 0; ex_frame_handlers[i].type < state.frame_type; ++i)
                ;
            if (ex_frame_handlers[i].type != state.frame_type) {
                ret = QUICLY_TRANSPORT_ERROR_FRAME_ENCODING; /* not found */
                break;
            }
            frame_handler = &ex_frame_handlers[i]._;
        }
        /* check if multipath is negotiated for multipath frames */
        if (state.frame_type == QUICLY_FRAME_TYPE_PATH_ACK || state.frame_type == QUICLY_FRAME_TYPE_PATH_ACK_ECN ||
            state.frame_type == QUICLY_FRAME_TYPE_PATH_ACK_RECEIVE_TIMESTAMPS ||
            state.frame_type == QUICLY_FRAME_TYPE_PATH_ACK_RECEIVE_TIMESTAMPS_ECN ||
            (state.frame_type >= QUICLY_FRAME_TYPE_PATH_ABANDON && state.frame_type <= QUICLY_FRAME_TYPE_PATH_CIDS_BLOCKED)) {
            if (!quicly_is_multipath(conn)) {
                ret = QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
                break;
            }
        }
#if QUICLY_HAVE_FLEXICAST
        if (state.frame_type >= QUICLY_FRAME_TYPE_FC_ANNOUNCE && state.frame_type <= QUICLY_FRAME_TYPE_FC_KEY) {
            /* draft-navarre-quic-flexicast section 11 requires FRAME_ENCODING_ERROR outside 1-RTT */
            if (!quicly_flexicast_is_negotiated(conn) || epoch != QUICLY_EPOCH_1RTT) {
                ret = QUICLY_TRANSPORT_ERROR_FRAME_ENCODING;
                break;
            }
        }
#endif
        /* check if frame is allowed, then process */
        if ((frame_handler->permitted_epochs & (1 << epoch)) == 0) {
            ret = QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
            break;
        }
        ++*(uint64_t *)((uint8_t *)conn + frame_handler->counter_offset);
        if (frame_handler->ack_eliciting)
            ++num_frames_ack_eliciting;
        if (!frame_handler->probing)
            ++num_frames_non_probing;
        if ((ret = frame_handler->cb(conn, &state)) != 0)
            break;
    } while (state.src != state.end);

    *is_ack_only = num_frames_ack_eliciting == 0;
    *is_probe_only = num_frames_non_probing == 0;
    if (ret != 0)
        *offending_frame_type = state.frame_type;
    return ret;
}

static quicly_error_t handle_stateless_reset(quicly_conn_t *conn)
{
    QUICLY_PROBE(STATELESS_RESET_RECEIVE, conn, conn->stash.now);
    QUICLY_LOG_CONN(stateless_reset_receive, conn, {});
    return handle_close(conn, QUICLY_ERROR_RECEIVED_STATELESS_RESET, QUICLY_FRAME_TYPE_PADDING, ptls_iovec_init("", 0));
}

static int validate_retry_tag(quicly_decoded_packet_t *packet, quicly_cid_t *odcid, ptls_aead_context_t *retry_aead)
{
    size_t pseudo_packet_len = 1 + odcid->len + packet->encrypted_off;
    uint8_t pseudo_packet[pseudo_packet_len];
    pseudo_packet[0] = odcid->len;
    memcpy(pseudo_packet + 1, odcid->cid, odcid->len);
    memcpy(pseudo_packet + 1 + odcid->len, packet->octets.base, packet->encrypted_off);
    return ptls_aead_decrypt(retry_aead, packet->octets.base + packet->encrypted_off, packet->octets.base + packet->encrypted_off,
                             PTLS_AESGCM_TAG_SIZE, 0, pseudo_packet, pseudo_packet_len) == 0;
}

quicly_error_t quicly_accept(quicly_conn_t **conn, quicly_context_t *ctx, struct sockaddr *dest_addr, struct sockaddr *src_addr,
                             quicly_decoded_packet_t *packet, quicly_address_token_plaintext_t *address_token,
                             const quicly_cid_plaintext_t *new_cid, ptls_handshake_properties_t *handshake_properties,
                             void *appdata)
{
    const quicly_salt_t *salt;
    struct {
        struct st_quicly_cipher_context_t ingress, egress;
        int alive;
    } cipher = {};
    ptls_iovec_t payload;
    uint64_t pn, offending_frame_type = QUICLY_FRAME_TYPE_PADDING;
    int is_ack_only, is_probe_only;
    quicly_error_t ret;

    *conn = NULL;

    /* process initials only */
    if (((packet->octets.base[0] | QUICLY_QUIC_BIT) & QUICLY_PACKET_TYPE_BITMASK) != QUICLY_PACKET_TYPE_INITIAL) {
        ret = QUICLY_ERROR_PACKET_IGNORED;
        goto Exit;
    }
    if ((salt = quicly_get_salt(packet->version)) == NULL) {
        ret = QUICLY_ERROR_PACKET_IGNORED;
        goto Exit;
    }
    if (packet->datagram_size < QUICLY_MIN_CLIENT_INITIAL_SIZE) {
        ret = QUICLY_ERROR_PACKET_IGNORED;
        goto Exit;
    }
    if (packet->cid.dest.encrypted.len < 8) {
        ret = QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
        goto Exit;
    }
    if ((ret = setup_initial_encryption(get_aes128gcmsha256(ctx), &cipher.ingress, &cipher.egress, packet->cid.dest.encrypted, 0,
                                        ptls_iovec_init(salt->initial, sizeof(salt->initial)), NULL)) != 0)
        goto Exit;
    cipher.alive = 1;
    if ((ret = decrypt_packet(cipher.ingress.header_protection, aead_decrypt_fixed_key, cipher.ingress.aead, 0, packet, &pn,
                              &payload)) != 0) {
        ret = QUICLY_ERROR_DECRYPTION_FAILED;
        goto Exit;
    }

    /* create connection */
    if ((ret = validate_local_multipath_config(ctx)) != 0)
        goto Exit;
    if ((ret = create_connection(conn, ctx, packet->version, NULL, src_addr, dest_addr, &packet->cid.src, new_cid,
                                 handshake_properties, appdata)) != 0)
        goto Exit;
    /* record that paths[0] was born on an inferior path; observational only, as the packet accepting the connection is never
     * passed to `do_receive` and hence is counted by neither of the two counters that are updated there */
    (*conn)->super.stats.num_paths.accepted_on_inferior_path = packet->inferior_path;
    (*conn)->super.state = QUICLY_STATE_ACCEPTING;
    quicly_set_cid(&(*conn)->super.original_dcid, packet->cid.dest.encrypted);
    if (address_token != NULL) {
        (*conn)->super.remote.address_validation.validated = !address_token->address_mismatch;
        switch (address_token->type) {
        case QUICLY_ADDRESS_TOKEN_TYPE_RETRY:
            if (!address_token->address_mismatch) {
                (*conn)->retry_scid = (*conn)->super.original_dcid;
                (*conn)->super.original_dcid = address_token->retry.original_dcid;
            }
            break;
        case QUICLY_ADDRESS_TOKEN_TYPE_RESUMPTION:
            if (decode_resumption_info(address_token->resumption.bytes, address_token->resumption.len,
                                       &(*conn)->path_spaces[0]->recovery->jumpstart.prev_rate,
                                       &(*conn)->path_spaces[0]->recovery->jumpstart.prev_rtt) != 0) {
                (*conn)->path_spaces[0]->recovery->jumpstart.prev_rate = 0;
                (*conn)->path_spaces[0]->recovery->jumpstart.prev_rtt = 0;
            }
            break;
        default:
            /* We might not get here as tokens are integrity-protected, but as this is information supplied via network, potentially
             * from broken quicly instances, we drop anything unexpected rather than calling abort(). */
            break;
        }
    }
    if ((ret = setup_handshake_space_and_flow(*conn, QUICLY_EPOCH_INITIAL)) != 0)
        goto Exit;
    (*conn)->initial->super.next_expected_packet_number = pn + 1;
    (*conn)->initial->cipher.ingress = cipher.ingress;
    (*conn)->initial->cipher.egress = cipher.egress;
    cipher.alive = 0;
    (*conn)->crypto.handshake_properties.collected_extensions = server_collected_extensions;
    (*conn)->initial->largest_ingress_udp_payload_size = packet->datagram_size;

    QUICLY_PROBE(ACCEPT, *conn, (*conn)->stash.now,
                 QUICLY_PROBE_HEXDUMP(packet->cid.dest.encrypted.base, packet->cid.dest.encrypted.len), address_token,
                 (*conn)->egress.alt_ctx);
    QUICLY_LOG_CONN(accept, *conn, {
        PTLS_LOG_ELEMENT_HEXDUMP(dcid, packet->cid.dest.encrypted.base, packet->cid.dest.encrypted.len);
        if (address_token != NULL) {
            PTLS_LOG_ELEMENT_NUMBER(type, address_token->type);
            PTLS_LOG_ELEMENT_NUMBER(issued_at, address_token->issued_at);
            PTLS_LOG_ELEMENT_BOOL(address_mismatch, address_token->address_mismatch);
            switch (address_token->type) {
            case QUICLY_ADDRESS_TOKEN_TYPE_RETRY:
                PTLS_LOG_ELEMENT_HEXDUMP(original_dcid, address_token->retry.original_dcid.cid,
                                         address_token->retry.original_dcid.len);
                PTLS_LOG_ELEMENT_HEXDUMP(client_cid, address_token->retry.client_cid.cid, address_token->retry.client_cid.len);
                PTLS_LOG_ELEMENT_HEXDUMP(server_cid, address_token->retry.server_cid.cid, address_token->retry.server_cid.len);
                break;
            case QUICLY_ADDRESS_TOKEN_TYPE_RESUMPTION:
                PTLS_LOG_ELEMENT_NUMBER(rate, (*conn)->path_spaces[0]->recovery->jumpstart.prev_rate);
                PTLS_LOG_ELEMENT_NUMBER(rtt, (*conn)->path_spaces[0]->recovery->jumpstart.prev_rtt);
                break;
            }
        }
        PTLS_LOG_ELEMENT_NUMBER(alt_egress, (*conn)->egress.alt_ctx);
    });
    QUICLY_PROBE(PACKET_RECEIVED, *conn, (*conn)->stash.now, pn, payload.base, payload.len, get_epoch(packet->octets.base[0]));
    QUICLY_LOG_CONN(packet_received, *conn, {
        PTLS_LOG_ELEMENT_NUMBER(pn, pn);
        PTLS_LOG_APPDATA_ELEMENT_HEXDUMP(decrypted, payload.base, payload.len);
        PTLS_LOG_ELEMENT_NUMBER(packet_type, get_epoch(packet->octets.base[0]));
    });

    /* handle the input; we ignore is_ack_only, we consult if there's any output from TLS in response to CH anyways */
    (*conn)->super.stats.num_packets.received += 1;
    (*conn)->path_spaces[0]->recovery->num_packets.received += 1;
    (*conn)->super.stats.num_packets.initial_received += 1;
    if (packet->ecn != 0)
        (*conn)->super.stats.num_packets.received_ecn_counts[get_ecn_index_from_bits(packet->ecn)] += 1;
    (*conn)->super.stats.num_bytes.received += packet->datagram_size;
    (*conn)->path_spaces[0]->recovery->num_packets.bytes_received += packet->datagram_size;
    get_path(*conn, 0)->bytes_received += packet->datagram_size;
    if ((ret = handle_payload(*conn, QUICLY_EPOCH_INITIAL, 0, packet, payload.base, payload.len, &offending_frame_type,
                              &is_ack_only, &is_probe_only)) != 0)
        goto Exit;
    double received_at = (*conn)->stash.now_double - (packet->receive_delay > 0 ? packet->receive_delay : 0);
    if ((ret = record_receipt(&(*conn)->initial->super, pn, packet->ecn, 0, received_at, &(*conn)->initial->super.send_ack_at,
                              &(*conn)->super.stats.num_packets.received_out_of_order)) != 0)
        goto Exit;

Exit:
    if (*conn != NULL) {
        if (ret == 0) {
            /* if CONNECTION_CLOSE was found and the state advanced to DRAINING, we need to retain that state */
            if ((*conn)->super.state < QUICLY_STATE_CONNECTED)
                (*conn)->super.state = QUICLY_STATE_CONNECTED;
        } else {
            initiate_close(*conn, ret, offending_frame_type, "");
            ret = 0;
        }
        unlock_now(*conn);
    }
    if (cipher.alive) {
        dispose_cipher(&cipher.ingress);
        dispose_cipher(&cipher.egress);
    }
    return ret;
}

/**
 * @param receive_delay  set to -1 when received for the first time, but if buffered for replay, contains how long the packet has
 *                       been delayed
 */
static quicly_error_t do_receive(quicly_conn_t *conn, struct sockaddr *dest_addr, struct sockaddr *src_addr,
                                 quicly_decoded_packet_t *packet, double receive_delay, int *might_be_reorder)
{
    ptls_cipher_context_t *header_protection;
    struct {
        int (*cb)(void *, uint64_t, quicly_decoded_packet_t *, size_t, size_t *);
        void *ctx;
    } aead;
    struct st_quicly_pn_space_t **space;
    size_t epoch, path_index;
    ptls_iovec_t payload;
    uint64_t pn, offending_frame_type = QUICLY_FRAME_TYPE_PADDING;
    int is_ack_only, is_probe_only;
    quicly_error_t ret;

    assert(src_addr->sa_family == AF_INET || src_addr->sa_family == AF_INET6);

    *might_be_reorder = 0;

    QUICLY_PROBE(RECEIVE, conn, conn->stash.now,
                 QUICLY_PROBE_HEXDUMP(packet->cid.dest.encrypted.base, packet->cid.dest.encrypted.len), packet->octets.base,
                 packet->octets.len, (int64_t)receive_delay);
    QUICLY_LOG_CONN(receive, conn, {
        PTLS_LOG_ELEMENT_HEXDUMP(dcid, packet->cid.dest.encrypted.base, packet->cid.dest.encrypted.len);
        PTLS_LOG_ELEMENT_HEXDUMP(bytes, packet->octets.base, packet->octets.len);
        PTLS_LOG_ELEMENT_NUMBER(receive_delay, (int64_t)receive_delay);
    });

    int select_handshake_address = may_select_handshake_address(conn, packet);
    int handshake_address_changed =
        select_handshake_address &&
        (compare_socket_address(src_addr, &get_path(conn, 0)->address.remote.sa) != 0 ||
         (dest_addr != NULL && dest_addr->sa_family != AF_UNSPEC && get_path(conn, 0)->address.local.sa.sa_family != AF_UNSPEC &&
          compare_socket_address(dest_addr, &get_path(conn, 0)->address.local.sa) != 0));

    /* drop packets with invalid server tuple (note: when running as a server, `dest_addr` may not be available depending on the
     * socket option being used */
    if (!select_handshake_address && (!quicly_is_multipath(conn) || QUICLY_PACKET_IS_LONG_HEADER(packet->octets.base[0]))) {
        if (quicly_is_client(conn)) {
            if (compare_socket_address(src_addr, &get_path(conn, 0)->address.remote.sa) != 0) {
                ret = QUICLY_ERROR_PACKET_IGNORED;
                goto Exit;
            }
        } else if (dest_addr != NULL && dest_addr->sa_family != AF_UNSPEC) {
            assert(get_path(conn, 0)->address.local.sa.sa_family != AF_UNSPEC);
            if (compare_socket_address(dest_addr, &get_path(conn, 0)->address.local.sa) != 0) {
                ret = QUICLY_ERROR_PACKET_IGNORED;
                goto Exit;
            }
        }
    }

    if (is_stateless_reset(conn, packet)) {
        ret = handle_stateless_reset(conn);
        goto Exit;
    }

    /* Determine the incoming path. QUICLY_MAX_PATH_INDICES indicates that a new path must be created once packet decryption
     * succeeds. */
    uint32_t cid_path_id = 0;
    int has_valid_cid_path_id = 1;
    int is_mp = quicly_is_multipath(conn);
    int use_cid_path_id = is_mp && !QUICLY_PACKET_IS_LONG_HEADER(packet->octets.base[0]);
    if (select_handshake_address || (!is_mp && conn->path_spaces[0] != NULL && conn->path_spaces[0]->addrs[0] != NULL &&
                                     path_matches_address(conn->path_spaces[0]->addrs[0], src_addr, dest_addr))) {
        path_index = 0;
    } else {
        if (use_cid_path_id)
            has_valid_cid_path_id = resolve_local_cid_path_id(conn, packet, &cid_path_id);
        path_index = QUICLY_MAX_PATH_INDICES;
        size_t max_ps = is_mp ? PTLS_ELEMENTSOF(conn->path_spaces) : 1;
        for (size_t p = 0; p < max_ps && path_index == QUICLY_MAX_PATH_INDICES; ++p) {
            quicly_path_space_t *ps = conn->path_spaces[p];
            if (ps == NULL || (use_cid_path_id && (!has_valid_cid_path_id || ps->path_id != cid_path_id)))
                continue;
            for (size_t a = 0; a < PTLS_ELEMENTSOF(ps->addrs); ++a) {
                struct st_quicly_conn_path_t *candidate = ps->addrs[a];
                if (candidate != NULL && !(a != 0 && candidate->abandoned) &&
                    path_matches_address(candidate, src_addr, dest_addr)) {
                    path_index = encode_flat_path_index(p, a);
                    break;
                }
            }
        }
    }
    if (path_index != 0 && (QUICLY_PACKET_IS_LONG_HEADER(packet->octets.base[0]) ||
                            (!quicly_is_client(conn) && !conn->super.remote.address_validation.validated))) {
        ret = QUICLY_ERROR_PACKET_IGNORED;
        goto Exit;
    }
    if (quicly_is_client(conn) && path_index == QUICLY_MAX_PATH_INDICES) {
        quicly_path_space_t *client_ps =
            use_cid_path_id ? (has_valid_cid_path_id ? find_path_space_by_id(conn, cid_path_id) : NULL) : conn->path_spaces[0];
        if (client_ps == NULL || client_ps->addrs[0] == NULL ||
            compare_socket_address(src_addr, &client_ps->addrs[0]->address.remote.sa) != 0) {
            ret = QUICLY_ERROR_PACKET_IGNORED;
            goto Exit;
        }
    }
    if (path_index == QUICLY_MAX_PATH_INDICES &&
        conn->super.stats.num_paths.validation_failed >= conn->super.ctx->max_path_validation_failures) {
        ret = QUICLY_ERROR_PACKET_IGNORED;
        goto Exit;
    }

    /* update num_bytes.received which is counted at the datagram-level, when the datagram is received (not when replayed) */
    if (packet->first_packet && receive_delay < 0)
        conn->super.stats.num_bytes.received += packet->datagram_size;

    switch (conn->super.state) {
    case QUICLY_STATE_CLOSING:
        ++conn->connection_close.num_packets_received;
        /* respond with a CONNECTION_CLOSE frame using exponential back-off */
        if (__builtin_popcountl(conn->connection_close.num_packets_received) == 1)
            conn->connection_close.send_close_at = 0;
        ret = 0;
        goto Exit;
    case QUICLY_STATE_DRAINING:
        ret = 0;
        goto Exit;
    default:
        break;
    }

    if (QUICLY_PACKET_IS_LONG_HEADER(packet->octets.base[0])) {
        if (conn->super.state == QUICLY_STATE_FIRSTFLIGHT) {
            if (packet->version == 0) {
                ret = handle_version_negotiation_packet(conn, packet);
                goto Exit;
            }
        }
        if (packet->version != conn->super.version) {
            ret = QUICLY_ERROR_PACKET_IGNORED;
            goto Exit;
        }
        if (quicly_is_client(conn) && conn->super.state != QUICLY_STATE_FIRSTFLIGHT) {
            uint8_t packet_type = (packet->octets.base[0] | QUICLY_QUIC_BIT) & QUICLY_PACKET_TYPE_BITMASK;
            /* Once a valid server Initial has been processed, every subsequent long-header packet from that server uses the
             * same Source Connection ID. A Retry received after that point is also invalid. */
            if (packet_type == QUICLY_PACKET_TYPE_RETRY ||
                !quicly_cid_is_equal(&conn->path_spaces[0]->remote_cid_set.cids[0].cid, packet->cid.src)) {
                ret = QUICLY_ERROR_PACKET_IGNORED;
                goto Exit;
            }
        }
        switch ((packet->octets.base[0] | QUICLY_QUIC_BIT) & QUICLY_PACKET_TYPE_BITMASK) {
        case QUICLY_PACKET_TYPE_RETRY: {
            assert(packet->encrypted_off + PTLS_AESGCM_TAG_SIZE == packet->octets.len);
            /* handle only if the connection is the client */
            if (!quicly_is_client(conn)) {
                ret = QUICLY_ERROR_PACKET_IGNORED;
                goto Exit;
            }
            quicly_path_space_t *ps = conn->path_spaces[0];
            /* server CID has to change */
            if (quicly_cid_is_equal(&ps->remote_cid_set.cids[0].cid, packet->cid.src)) {
                ret = QUICLY_ERROR_PACKET_IGNORED;
                goto Exit;
            }
            /* do not accept a second Retry, or a Retry after having received a packet from the server */
            if (is_retry(conn) || conn->super.state != QUICLY_STATE_FIRSTFLIGHT) {
                ret = QUICLY_ERROR_PACKET_IGNORED;
                goto Exit;
            }
            ptls_aead_context_t *retry_aead = create_retry_aead(conn->super.ctx, conn->super.version, 0);
            int retry_ok = validate_retry_tag(packet, &ps->remote_cid_set.cids[0].cid, retry_aead);
            ptls_aead_free(retry_aead);
            if (!retry_ok) {
                ret = QUICLY_ERROR_PACKET_IGNORED;
                goto Exit;
            }
            /* check size of the Retry packet */
            if (packet->token.len > QUICLY_MAX_TOKEN_LEN) {
                ret = QUICLY_ERROR_PACKET_IGNORED; /* TODO this is a immediate fatal error, chose a better error code */
                goto Exit;
            }
            /* store token and ODCID */
            free(conn->token.base);
            if ((conn->token.base = malloc(packet->token.len)) == NULL) {
                ret = PTLS_ERROR_NO_MEMORY;
                goto Exit;
            }
            memcpy(conn->token.base, packet->token.base, packet->token.len);
            conn->token.len = packet->token.len;
            /* update DCID */
            quicly_set_cid(&ps->remote_cid_set.cids[0].cid, packet->cid.src);
            conn->retry_scid = ps->remote_cid_set.cids[0].cid;
            /* replace initial keys, or drop the keys if this is a response packet to a greased version */
            if ((ret = reinstall_initial_encryption(conn, QUICLY_ERROR_PACKET_IGNORED)) != 0)
                goto Exit;
            /* schedule retransmit */
            ret = discard_sentmap_by_epoch(conn, ~0u);
            goto Exit;
        } break;
        case QUICLY_PACKET_TYPE_INITIAL:
            if (conn->initial == NULL || (header_protection = conn->initial->cipher.ingress.header_protection) == NULL) {
                ret = QUICLY_ERROR_PACKET_IGNORED;
                goto Exit;
            }
            if (quicly_is_client(conn)) {
                /* client: update cid if this is the first Initial packet that's being received */
                if (conn->super.state == QUICLY_STATE_FIRSTFLIGHT) {
                    quicly_path_space_t *ps = conn->path_spaces[0];
                    quicly_set_cid(&ps->remote_cid_set.cids[0].cid, packet->cid.src);
                }
            } else {
                /* server: ignore packets that are too small */
                if (packet->datagram_size < QUICLY_MIN_CLIENT_INITIAL_SIZE) {
                    ret = QUICLY_ERROR_PACKET_IGNORED;
                    goto Exit;
                }
            }
            aead.cb = aead_decrypt_fixed_key;
            aead.ctx = conn->initial->cipher.ingress.aead;
            space = (void *)&conn->initial;
            epoch = QUICLY_EPOCH_INITIAL;
            break;
        case QUICLY_PACKET_TYPE_HANDSHAKE:
            if (conn->handshake == NULL || (header_protection = conn->handshake->cipher.ingress.header_protection) == NULL) {
                if (!(conn->application != NULL && conn->application->cipher.ingress.header_protection.one_rtt != NULL))
                    *might_be_reorder = 1;
                ret = QUICLY_ERROR_PACKET_IGNORED;
                goto Exit;
            }
            aead.cb = aead_decrypt_fixed_key;
            aead.ctx = conn->handshake->cipher.ingress.aead;
            space = (void *)&conn->handshake;
            epoch = QUICLY_EPOCH_HANDSHAKE;
            break;
        case QUICLY_PACKET_TYPE_0RTT:
            if (quicly_is_client(conn)) {
                ret = QUICLY_ERROR_PACKET_IGNORED;
                goto Exit;
            }
            if (conn->application == NULL ||
                (header_protection = conn->application->cipher.ingress.header_protection.zero_rtt) == NULL) {
                if (!(conn->application != NULL && conn->application->cipher.ingress.header_protection.one_rtt != NULL))
                    *might_be_reorder = 1;
                ret = QUICLY_ERROR_PACKET_IGNORED;
                goto Exit;
            }
            aead.cb = aead_decrypt_fixed_key;
            aead.ctx = conn->application->cipher.ingress.aead[1];
            space = (void *)&conn->application;
            epoch = QUICLY_EPOCH_0RTT;
            break;
        default:
            ret = QUICLY_ERROR_PACKET_IGNORED;
            goto Exit;
        }
    } else {
        /* short header packet */
        if (conn->application == NULL ||
            (header_protection = conn->application->cipher.ingress.header_protection.one_rtt) == NULL) {
            *might_be_reorder = 1;
            ret = QUICLY_ERROR_PACKET_IGNORED;
            goto Exit;
        }
        aead.cb = aead_decrypt_1rtt;
        aead.ctx = conn;
        space = (void *)&conn->application;
        epoch = QUICLY_EPOCH_1RTT;
    }

    if (epoch == QUICLY_EPOCH_1RTT && quicly_is_multipath(conn)) {
        if (!has_valid_cid_path_id) {
            ret = QUICLY_ERROR_PACKET_IGNORED;
            goto Exit;
        }
        /* CID identifies the path and its PN space even when multiple paths share a 4-tuple */
        packet->path_id = cid_path_id;
    } else {
        packet->path_id = 0;
    }

    uint64_t next_expected_pn_val = 0;
    int dormant_path = 0;

    if (epoch == QUICLY_EPOCH_1RTT && quicly_is_multipath(conn)) {
        quicly_path_space_t *dec_ps = find_path_space_by_id(conn, packet->path_id);
        if (dec_ps != NULL && !(dec_ps->addrs[0] == NULL && path_id_is_abandoned(conn, packet->path_id)) &&
            !(quicly_is_client(conn) && packet->path_id != 0 && dec_ps->addrs[0] == NULL) &&
            !(dec_ps->addrs[0] != NULL && dec_ps->addrs[0]->abandoned && dec_ps->addrs[0]->abandoned_at == INT64_MAX)) {
            /* A CID for an unused path identifies a fresh packet number space. Authenticate before allocating it. */
            dormant_path = dec_ps->recovery == NULL;
            if (dormant_path) {
                space = NULL;
            } else {
                space = &dec_ps->recovery->pn_space;
                next_expected_pn_val = (*space)->next_expected_packet_number;
            }
        } else {
            space = NULL;
            next_expected_pn_val = 0;
        }
    } else {
        next_expected_pn_val = (*space)->next_expected_packet_number;
    }

    /* drop packets for unopened or already-discarded paths before decrypting */
    if (space == NULL && !dormant_path) {
        ret = QUICLY_ERROR_PACKET_IGNORED;
        goto Exit;
    }

    if ((ret = decrypt_packet(header_protection, aead.cb, aead.ctx, next_expected_pn_val, packet, &pn, &payload)) != 0) {
        ++conn->super.stats.num_packets.decryption_failed;
        QUICLY_PROBE(PACKET_DECRYPTION_FAILED, conn, conn->stash.now, pn);
        goto Exit;
    }
    if (!dormant_path && is_duplicate_pn(&(*space)->ack_queue, pn, (*space)->next_expected_packet_number)) {
        ++conn->super.stats.num_packets.received_duplicate;
        QUICLY_PROBE(PACKET_RECEIVED_DUPLICATE, conn, conn->stash.now, pn, get_epoch(packet->octets.base[0]));
        QUICLY_LOG_CONN(packet_received_duplicate, conn, {
            PTLS_LOG_ELEMENT_NUMBER(pn, pn);
            PTLS_LOG_ELEMENT_NUMBER(packet_type, get_epoch(packet->octets.base[0]));
        });
        ret = QUICLY_ERROR_PACKET_IGNORED;
        goto Exit;
    }
    /* open a new path if necessary, now that decryption succeeded */
    if (path_index == QUICLY_MAX_PATH_INDICES) {
        ret = open_path(conn, &path_index, packet->path_id, src_addr, dest_addr);
        if (ret != 0)
            goto Exit;
    }
    if (dormant_path)
        space = &get_path(conn, path_index)->path_space->recovery->pn_space;

    if (select_handshake_address) {
        struct st_quicly_conn_path_t *path = get_path(conn, 0);
        if (handshake_address_changed && !quicly_is_client(conn)) {
            /* the new tuple starts with only the credit from the authenticated datagram */
            conn->super.remote.address_validation.validated = epoch == QUICLY_EPOCH_HANDSHAKE;
            path->validated = conn->super.remote.address_validation.validated;
            path->bytes_received = packet->first_packet ? 0 : packet->datagram_size;
            path->bytes_sent = 0;
        }
        set_address(&path->address.remote, src_addr);
        conn->peer_handshake_address = path->address.remote;
        if (dest_addr != NULL && dest_addr->sa_family != AF_UNSPEC) {
            set_address(&path->address.local, dest_addr);
            conn->local_handshake_address = path->address.local;
        }
    }
    if (epoch == QUICLY_EPOCH_HANDSHAKE)
        conn->handshake_address_locked = 1;
    if ((*space)->next_expected_packet_number <= pn)
        (*space)->next_expected_packet_number = pn + 1;

    QUICLY_PROBE(PACKET_RECEIVED, conn, conn->stash.now, pn, payload.base, payload.len, get_epoch(packet->octets.base[0]));
    QUICLY_LOG_CONN(packet_received, conn, {
        PTLS_LOG_ELEMENT_NUMBER(pn, pn);
        PTLS_LOG_ELEMENT_NUMBER(decrypted_len, payload.len);
        PTLS_LOG_ELEMENT_NUMBER(packet_type, get_epoch(packet->octets.base[0]));
    });

    if (packet->first_packet && receive_delay < 0) {
        get_path(conn, path_index)->bytes_received += packet->datagram_size;
        get_path(conn, path_index)->path_space->recovery->num_packets.bytes_received += packet->datagram_size;
    }

    if (epoch == QUICLY_EPOCH_1RTT && quicly_is_multipath(conn)) {
        quicly_path_space_t *dec_ps = find_path_space_by_id(conn, get_path(conn, path_index)->path_id);
        if (dec_ps != NULL) {
            space = (void *)&dec_ps->recovery->pn_space;
        }
    }

    /* A packet that arrived over an inferior path, on the active address of its path space; i.e. the 4-tuple did not
     * change and therefore no path is opened or promoted. The counterpart for a packet that promotes the path it arrived on
     * is bumped at the promotion site below. Replays cannot reach here, having been rejected as duplicates above. */
    if (packet->inferior_path && path_index < QUICLY_MAX_PATH_SPACES)
        conn->super.stats.num_packets.received_on_inferior_primary_path += 1;

    /* update states */
    if (conn->super.state == QUICLY_STATE_FIRSTFLIGHT)
        conn->super.state = QUICLY_STATE_CONNECTED;
    conn->super.stats.num_packets.received += 1;
    get_path(conn, path_index)->packet_last_received = conn->super.stats.num_packets.received;
    get_path(conn, path_index)->path_space->recovery->num_packets.received += 1;
    if (QUICLY_PACKET_IS_LONG_HEADER(packet->octets.base[0])) {
        switch ((packet->octets.base[0] | QUICLY_QUIC_BIT) & QUICLY_PACKET_TYPE_BITMASK) {
        case QUICLY_PACKET_TYPE_INITIAL:
            conn->super.stats.num_packets.initial_received += 1;
            break;
        case QUICLY_PACKET_TYPE_0RTT:
            conn->super.stats.num_packets.zero_rtt_received += 1;
            break;
        case QUICLY_PACKET_TYPE_HANDSHAKE:
            conn->super.stats.num_packets.handshake_received += 1;
            break;
        }
    }
    if (packet->ecn != 0)
        conn->super.stats.num_packets.received_ecn_counts[get_ecn_index_from_bits(packet->ecn)] += 1;

    /* state updates, that are triggered by the receipt of a packet */
    switch (epoch) {
    case QUICLY_EPOCH_INITIAL:
        /* update max_ingress_udp_payload_size if necessary */
        if (conn->initial->largest_ingress_udp_payload_size < packet->datagram_size)
            conn->initial->largest_ingress_udp_payload_size = packet->datagram_size;
        break;
    case QUICLY_EPOCH_HANDSHAKE:
        /* Discard Initial space before processing the payload of the Handshake packet to avoid the chance of an ACK frame included
         * in the Handshake packet setting a loss timer for the Initial packet. */
        if (conn->initial != NULL) {
            if ((ret = discard_handshake_context(conn, QUICLY_EPOCH_INITIAL)) != 0)
                goto Exit;
            setup_next_send(conn);
            conn->super.remote.address_validation.validated = 1;
            if (get_path(conn, 0)->initial)
                get_path(conn, 0)->validated = 1;
        }
        break;
    default:
        break;
    }

    /* handle the payload */
    if ((ret = handle_payload(conn, epoch, path_index, packet, payload.base, payload.len, &offending_frame_type, &is_ack_only,
                              &is_probe_only)) != 0)
        goto Exit;
    {
        size_t ps_index, cand_index;
        decode_flat_path_index(path_index, &ps_index, &cand_index);
        (void)ps_index;
        struct st_quicly_conn_path_t *recv_path = get_path(conn, path_index);
        if (cand_index != 0 && !recv_path->abandoned && !is_probe_only && recv_path->probe_only) {
            recv_path->probe_only = 0;
            ++conn->super.stats.num_paths.migration_elicited;
            QUICLY_PROBE(ELICIT_PATH_MIGRATION, conn, conn->stash.now, path_index);
            QUICLY_LOG_CONN(elicit_path_migration, conn, { PTLS_LOG_ELEMENT_NUMBER(path_index, path_index); });
        }
    }
    if (conn->super.state < QUICLY_STATE_CLOSING) {
        double delay = receive_delay >= 0 ? receive_delay : (packet->receive_delay > 0 ? packet->receive_delay : 0);
        double received_at = conn->stash.now_double - delay;
        if ((ret = record_receipt(*space, pn, packet->ecn, is_ack_only, received_at, &(*space)->send_ack_at,
                                  &conn->super.stats.num_packets.received_out_of_order)) != 0)
            goto Exit;
        struct st_quicly_conn_path_t *recv_path = get_path(conn, path_index);
        if (conn->application != NULL && recv_path->path_space->recovery != NULL &&
            *space == recv_path->path_space->recovery->pn_space)
            record_receive_timestamp(conn, recv_path->path_space->recovery, pn, received_at);
        if (recv_path->abandoned && (*space)->unacked_count != 0)
            (*space)->send_ack_at = 0;
    }

    /* state updates post payload processing */
    switch (epoch) {
    case QUICLY_EPOCH_INITIAL:
        assert(conn->initial != NULL);
        if (quicly_is_client(conn) && conn->handshake != NULL && conn->handshake->cipher.egress.aead != NULL) {
            if ((ret = discard_handshake_context(conn, QUICLY_EPOCH_INITIAL)) != 0)
                goto Exit;
            setup_next_send(conn);
        }
        break;
    case QUICLY_EPOCH_HANDSHAKE:
        if (quicly_is_client(conn)) {
            /* Running as a client.
             * Respect "disable_migration" TP sent by the remote peer at the end of the TLS handshake. */
            if (get_path(conn, 0)->address.local.sa.sa_family == AF_UNSPEC && dest_addr != NULL &&
                dest_addr->sa_family != AF_UNSPEC && ptls_handshake_is_complete(conn->crypto.tls) &&
                conn->super.remote.transport_params.disable_active_migration)
                set_address(&get_path(conn, 0)->address.local, dest_addr);
        } else {
            /* Running as a server.
             * If handshake was just completed, drop handshake context, schedule the first emission of HANDSHAKE_DONE frame. */
            if (ptls_handshake_is_complete(conn->crypto.tls)) {
                if ((ret = discard_handshake_context(conn, QUICLY_EPOCH_HANDSHAKE)) != 0)
                    goto Exit;
                assert(conn->handshake == NULL);
                conn->egress.pending_flows |= QUICLY_PENDING_FLOW_HANDSHAKE_DONE_BIT;
                if ((ret = provision_multipath_cids(conn)) != 0)
                    goto Exit;
                if (quicly_is_multipath(conn))
                    conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
                setup_next_send(conn);
            }
        }
        break;
    case QUICLY_EPOCH_1RTT:
        if (!is_ack_only && should_send_max_data(conn))
            conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
        /* switch active path to current path, if current path is validated and not probe-only */
        {
            size_t ps_index, cand_index;
            decode_flat_path_index(path_index, &ps_index, &cand_index);
            struct st_quicly_conn_path_t *recv_path = get_path(conn, path_index);
            if (cand_index != 0 && !recv_path->abandoned && path_is_validated(recv_path) && !recv_path->probe_only) {
                if ((ret = promote_path(conn, path_index)) != 0)
                    goto Exit;
                /* track promotion to an inferior address within this path's PN space */
                if (packet->inferior_path)
                    conn->super.stats.num_paths.promoted_to_inferior_path += 1;
                recalc_send_probe_at(conn);
            }
        }
        break;
    default:
        break;
    }

    update_idle_timeout(conn, 1);

Exit:
    switch (ret) {
    case 0:
        /* Avoid time in the past being emitted by quicly_get_first_timeout. We hit the condition below when retransmission is
         * suspended by the 3x limit (in which case we have loss.alarm_at set but return INT64_MAX from quicly_get_first_timeout
         * until we receive something from the client).
         */
        if (conn->path_spaces[0]->recovery->loss.alarm_at < conn->stash.now)
            conn->path_spaces[0]->recovery->loss.alarm_at = conn->stash.now;
        assert_consistency(conn, 0);
        break;
    case PTLS_ERROR_NO_MEMORY:
    case QUICLY_ERROR_STATE_EXHAUSTION:
    case QUICLY_ERROR_PACKET_IGNORED:
        break;
    default: /* close connection */
        initiate_close(conn, ret, offending_frame_type, "");
        ret = 0;
        break;
    }
    return ret;
}

quicly_error_t quicly_receive(quicly_conn_t *conn, struct sockaddr *dest_addr, struct sockaddr *src_addr,
                              quicly_decoded_packet_t *packet)
{
    lock_now(conn, 0);

    int might_be_reorder;
    quicly_error_t ret = do_receive(conn, dest_addr, src_addr, packet, -1, &might_be_reorder);

    if (might_be_reorder) {

        if (conn->delayed_packets.num_packets < QUICLY_MAX_DELAYED_PACKETS &&
            compare_socket_address(&get_path(conn, 0)->address.remote.sa, src_addr) == 0) {
            /* instantiate the delayed packet */
            struct st_quicly_delayed_packet_t *delayed;
            if ((delayed = malloc(offsetof(struct st_quicly_delayed_packet_t, bytes) + packet->octets.len)) == NULL) {
                ret = PTLS_ERROR_NO_MEMORY;
                goto Exit;
            }
            delayed->next = NULL;
            delayed->at = conn->stash.now_double - (packet->receive_delay > 0 ? packet->receive_delay : 0);
            set_address(&delayed->dest_addr, dest_addr);
            set_address(&delayed->src_addr, src_addr);
            delayed->packet = *packet;
            memcpy(delayed->bytes, packet->octets.base, packet->octets.len);
            adjust_pointers_of_decoded_packet(&delayed->packet, delayed->bytes);
            /* attach */
            size_t slot;
            if (((delayed->packet.octets.base[0] | QUICLY_QUIC_BIT) & QUICLY_PACKET_TYPE_BITMASK) == QUICLY_PACKET_TYPE_0RTT) {
                slot = &conn->delayed_packets.zero_rtt - conn->delayed_packets.as_array;
            } else if (((delayed->packet.octets.base[0] | QUICLY_QUIC_BIT) & QUICLY_PACKET_TYPE_BITMASK) ==
                       QUICLY_PACKET_TYPE_HANDSHAKE) {
                slot = &conn->delayed_packets.handshake - conn->delayed_packets.as_array;
            } else {
                assert(!QUICLY_PACKET_IS_LONG_HEADER(delayed->packet.octets.base[0]));
                slot = &conn->delayed_packets.one_rtt - conn->delayed_packets.as_array;
            }
            *conn->delayed_packets.as_array[slot].tail = delayed;
            conn->delayed_packets.as_array[slot].tail = &delayed->next;
            ++conn->delayed_packets.num_packets;
            if (conn->super.stats.num_packets.max_delayed < conn->delayed_packets.num_packets)
                conn->super.stats.num_packets.max_delayed = conn->delayed_packets.num_packets;
        }

    } else if (ret == 0) { /* if state has advanced, process delayed slots that have become processible */

        for (size_t slot = 0; conn->delayed_packets.slots_newly_processible != 0; ++slot) {
            if ((conn->delayed_packets.slots_newly_processible & (1 << slot)) == 0)
                continue;
            conn->delayed_packets.slots_newly_processible ^= 1 << slot;

            /* processes each delayed packet */
            struct st_quicly_delayed_packet_t *delayed;
            while ((delayed = conn->delayed_packets.as_array[slot].head) != NULL) {
                /* detach */
                if ((conn->delayed_packets.as_array[slot].head = delayed->next) == NULL)
                    conn->delayed_packets.as_array[slot].tail = &conn->delayed_packets.as_array[slot].head;
                --conn->delayed_packets.num_packets;
                /* process the packet and free */
                int might_be_reorder;
                ret = do_receive(conn, delayed->dest_addr.sa.sa_family != AF_UNSPEC ? &delayed->dest_addr.sa : NULL,
                                 &delayed->src_addr.sa, &delayed->packet, conn->stash.now_double - delayed->at, &might_be_reorder);
                free(delayed);
                switch (ret) {
                case 0:
                    conn->super.stats.num_packets.delayed_used += 1;
                    break;
                case QUICLY_ERROR_PACKET_IGNORED:
                case QUICLY_ERROR_DECRYPTION_FAILED:
                    break;
                default: /* bail out if a fatal error has been raised */
                    goto Exit;
                }
            }
        }
    }

Exit:
    unlock_now(conn);
    return ret;
}

quicly_error_t quicly_open_stream(quicly_conn_t *conn, quicly_stream_t **_stream, int uni)
{
    quicly_stream_t *stream;
    struct st_quicly_conn_streamgroup_state_t *group;
    uint64_t *max_stream_count;
    uint32_t max_stream_data_local;
    uint64_t max_stream_data_remote;
    quicly_error_t ret;

    /* determine the states */
    if (uni) {
        group = &conn->super.local.uni;
        max_stream_count = &conn->egress.max_streams.uni.count;
        max_stream_data_local = 0;
        max_stream_data_remote = conn->super.remote.transport_params.max_stream_data.uni;
    } else {
        group = &conn->super.local.bidi;
        max_stream_count = &conn->egress.max_streams.bidi.count;
        max_stream_data_local = (uint32_t)conn->super.ctx->transport_params.max_stream_data.bidi_local;
        max_stream_data_remote = conn->super.remote.transport_params.max_stream_data.bidi_remote;
    }

    /* open */
    if ((stream = open_stream(conn, group->next_stream_id, max_stream_data_local, max_stream_data_remote)) == NULL)
        return PTLS_ERROR_NO_MEMORY;
    ++group->num_streams;
    group->next_stream_id += 4;

    /* adjust blocked */
    if (stream->stream_id / 4 >= *max_stream_count) {
        stream->streams_blocked = 1;
        quicly_linklist_insert((uni ? &conn->egress.pending_streams.blocked.uni : &conn->egress.pending_streams.blocked.bidi)->prev,
                               &stream->_send_aux.pending_link.control);
        /* schedule the emission of STREAMS_BLOCKED if application write key is available (otherwise the scheduling is done when
         * the key becomes available) */
        if (stream->conn->application != NULL && stream->conn->application->cipher.egress.key.aead != NULL)
            conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
    }

    /* application-layer initialization */
    QUICLY_PROBE(STREAM_ON_OPEN, conn, conn->stash.now, stream);
    QUICLY_LOG_CONN(stream_on_open, conn, {});

    if ((ret = conn->super.ctx->stream_open->cb(conn->super.ctx->stream_open, stream)) != 0)
        return ret;

    *_stream = stream;
    return 0;
}

void quicly_reset_stream(quicly_stream_t *stream, quicly_error_t err)
{
    assert(quicly_stream_has_send_side(quicly_is_client(stream->conn), stream->stream_id));
    assert(QUICLY_ERROR_IS_QUIC_APPLICATION(err));
    assert(quicly_sendstate_eos_type(&stream->sendstate) != QUICLY_SENDSTATE_EOS_TYPE_RESET && "the stream has already been reset");
    assert(!quicly_sendstate_transfer_complete(&stream->sendstate));

    /* dispose sendbuf state; the stream now ends with RESET_STREAM, which `quicly_send_stream` emits */
    int ret = quicly_sendstate_reset(&stream->sendstate, QUICLY_ERROR_GET_ERROR_CODE(err), 0);
    assert(ret == 0 && "guaranteed to succeed, because the number of ranges never increases");

    /* schedule for delivery */
    sched_stream_control(stream);
    resched_stream_data(stream);
}

quicly_error_t quicly_set_reset_stream_at(quicly_stream_t *stream, quicly_error_t err, uint64_t reliable_size)
{
    assert(reliable_size != 0 && "use quicly_reset_stream to send a RESET_STREAM; the semantics differ");
    assert(quicly_stream_has_send_side(quicly_is_client(stream->conn), stream->stream_id));
    assert(QUICLY_ERROR_IS_QUIC_APPLICATION(err));
    assert(!quicly_sendstate_transfer_complete(&stream->sendstate));
    assert(stream->sendstate.app_error_code == UINT64_MAX && "reliable reset can be used only once");

    /* bail out unless the peer is willing to receive RESET_STREAM_AT */
    if (!stream->conn->super.remote.transport_params.reset_stream_at)
        return PTLS_ERROR_NOT_AVAILABLE;

    return quicly_sendstate_reset(&stream->sendstate, QUICLY_ERROR_GET_ERROR_CODE(err), reliable_size);
}

void quicly_request_stop(quicly_stream_t *stream, quicly_error_t err)
{
    assert(quicly_stream_has_receive_side(quicly_is_client(stream->conn), stream->stream_id));
    assert(QUICLY_ERROR_IS_QUIC_APPLICATION(err));

    /* send STOP_SENDING if the incoming side of the stream is still open */
    if (stream->recvstate.eos == UINT64_MAX && stream->_send_aux.stop_sending.sender_state == QUICLY_SENDER_STATE_NONE) {
        stream->_send_aux.stop_sending.sender_state = QUICLY_SENDER_STATE_SEND;
        stream->_send_aux.stop_sending.error_code = QUICLY_ERROR_GET_ERROR_CODE(err);
        sched_stream_control(stream);
    }
}

socklen_t quicly_get_socklen(struct sockaddr *sa)
{
    switch (sa->sa_family) {
    case AF_INET:
        return sizeof(struct sockaddr_in);
    case AF_INET6:
        return sizeof(struct sockaddr_in6);
    default:
        assert(!"unexpected socket type");
        return 0;
    }
}

char *quicly_escape_unsafe_string(char *buf, const void *bytes, size_t len)
{
    char *dst = buf;
    const char *src = bytes, *end = src + len;

    for (; src != end; ++src) {
        if ((0x20 <= *src && *src <= 0x7e) && !(*src == '"' || *src == '\'' || *src == '\\')) {
            *dst++ = *src;
        } else {
            *dst++ = '\\';
            *dst++ = 'x';
            quicly_byte_to_hex(dst, (uint8_t)*src);
            dst += 2;
        }
    }
    *dst = '\0';

    return buf;
}

char *quicly_hexdump(const uint8_t *bytes, size_t len, size_t indent)
{
    size_t i, line, row, bufsize = indent == SIZE_MAX ? len * 2 + 1 : (indent + 5 + 3 * 16 + 2 + 16 + 1) * ((len + 15) / 16) + 1;
    char *buf, *p;

    if ((buf = malloc(bufsize)) == NULL)
        return NULL;
    p = buf;
    if (indent == SIZE_MAX) {
        for (i = 0; i != len; ++i) {
            quicly_byte_to_hex(p, bytes[i]);
            p += 2;
        }
    } else {
        for (line = 0; line * 16 < len; ++line) {
            for (i = 0; i < indent; ++i)
                *p++ = ' ';
            quicly_byte_to_hex(p, (line >> 4) & 0xff);
            p += 2;
            quicly_byte_to_hex(p, (line << 4) & 0xff);
            p += 2;
            *p++ = ' ';
            for (row = 0; row < 16; ++row) {
                *p++ = row == 8 ? '-' : ' ';
                if (line * 16 + row < len) {
                    quicly_byte_to_hex(p, bytes[line * 16 + row]);
                    p += 2;
                } else {
                    *p++ = ' ';
                    *p++ = ' ';
                }
            }
            *p++ = ' ';
            *p++ = ' ';
            for (row = 0; row < 16; ++row) {
                if (line * 16 + row < len) {
                    int ch = bytes[line * 16 + row];
                    *p++ = 0x20 <= ch && ch < 0x7f ? ch : '.';
                } else {
                    *p++ = ' ';
                }
            }
            *p++ = '\n';
        }
    }
    *p++ = '\0';

    assert(p - buf <= bufsize);

    return buf;
}

void quicly_amend_ptls_context(ptls_context_t *ptls)
{
    static ptls_update_traffic_key_t update_traffic_key = {update_traffic_key_cb};

    ptls->omit_end_of_early_data = 1;
    ptls->update_traffic_key = &update_traffic_key;

    /* if TLS 1.3 config permits use of early data, convert the value to 0xffffffff in accordance with QUIC-TLS */
    if (ptls->max_early_data_size != 0)
        ptls->max_early_data_size = UINT32_MAX;
}

quicly_error_t quicly_encrypt_address_token(void (*random_bytes)(void *, size_t), ptls_aead_context_t *aead, ptls_buffer_t *buf,
                                            size_t start_off, const quicly_address_token_plaintext_t *plaintext)
{
    quicly_error_t ret;

    /* type and IV */
    if ((ret = ptls_buffer_reserve(buf, 1 + aead->algo->iv_size)) != 0)
        goto Exit;
    buf->base[buf->off++] = plaintext->type;
    random_bytes(buf->base + buf->off, aead->algo->iv_size);
    buf->off += aead->algo->iv_size;

    size_t enc_start = buf->off;

    /* data */
    ptls_buffer_push64(buf, plaintext->issued_at);
    {
        uint16_t port;
        ptls_buffer_push_block(buf, 1, {
            switch (plaintext->remote.sa.sa_family) {
            case AF_INET:
                ptls_buffer_pushv(buf, &plaintext->remote.sin.sin_addr.s_addr, 4);
                port = ntohs(plaintext->remote.sin.sin_port);
                break;
            case AF_INET6:
                ptls_buffer_pushv(buf, &plaintext->remote.sin6.sin6_addr, 16);
                ptls_buffer_push32(buf, plaintext->remote.sin6.sin6_scope_id);
                port = ntohs(plaintext->remote.sin6.sin6_port);
                break;
            default:
                assert(!"unsupported address type");
                break;
            }
        });
        ptls_buffer_push16(buf, port);
    }
    switch (plaintext->type) {
    case QUICLY_ADDRESS_TOKEN_TYPE_RETRY:
        ptls_buffer_push_block(buf, 1,
                               { ptls_buffer_pushv(buf, plaintext->retry.original_dcid.cid, plaintext->retry.original_dcid.len); });
        ptls_buffer_push_block(buf, 1,
                               { ptls_buffer_pushv(buf, plaintext->retry.client_cid.cid, plaintext->retry.client_cid.len); });
        ptls_buffer_push_block(buf, 1,
                               { ptls_buffer_pushv(buf, plaintext->retry.server_cid.cid, plaintext->retry.server_cid.len); });
        break;
    case QUICLY_ADDRESS_TOKEN_TYPE_RESUMPTION:
        ptls_buffer_push_block(buf, 1, { ptls_buffer_pushv(buf, plaintext->resumption.bytes, plaintext->resumption.len); });
        break;
    default:
        assert(!"unexpected token type");
        abort();
    }
    ptls_buffer_push_block(buf, 1, { ptls_buffer_pushv(buf, plaintext->appdata.bytes, plaintext->appdata.len); });

    /* encrypt, supplying full IV */
    if ((ret = ptls_buffer_reserve(buf, aead->algo->tag_size)) != 0)
        goto Exit;
    ptls_aead_set_iv(aead, buf->base + enc_start - aead->algo->iv_size);
    ptls_aead_encrypt(aead, buf->base + enc_start, buf->base + enc_start, buf->off - enc_start, 0, buf->base + start_off,
                      enc_start - start_off);
    buf->off += aead->algo->tag_size;

Exit:
    return ret;
}

quicly_error_t quicly_decrypt_address_token(ptls_aead_context_t *aead, quicly_address_token_plaintext_t *plaintext,
                                            const void *_token, size_t len, size_t prefix_len, const char **err_desc)
{
    const uint8_t *const token = _token;
    uint8_t ptbuf[QUICLY_MIN_CLIENT_INITIAL_SIZE];
    size_t ptlen;

    *err_desc = NULL;

    /* check if we can get type and decrypt */
    if (len < prefix_len + 1 + aead->algo->iv_size + aead->algo->tag_size) {
        *err_desc = "token too small";
        return PTLS_ALERT_DECODE_ERROR;
    }
    if (prefix_len + 1 + aead->algo->iv_size + sizeof(ptbuf) + aead->algo->tag_size < len) {
        *err_desc = "token too large";
        return PTLS_ALERT_DECODE_ERROR;
    }

    /* check type */
    switch (token[prefix_len]) {
    case QUICLY_ADDRESS_TOKEN_TYPE_RETRY:
        plaintext->type = QUICLY_ADDRESS_TOKEN_TYPE_RETRY;
        break;
    case QUICLY_ADDRESS_TOKEN_TYPE_RESUMPTION:
        plaintext->type = QUICLY_ADDRESS_TOKEN_TYPE_RESUMPTION;
        break;
    default:
        *err_desc = "unknown token type";
        return PTLS_ALERT_DECODE_ERROR;
    }

    /* `goto Exit` can only happen below this line, and that is guaranteed by declaring `ret` here */
    quicly_error_t ret;

    /* decrypt */
    ptls_aead_set_iv(aead, token + prefix_len + 1);
    if ((ptlen = ptls_aead_decrypt(aead, ptbuf, token + prefix_len + 1 + aead->algo->iv_size,
                                   len - (prefix_len + 1 + aead->algo->iv_size), 0, token, prefix_len + 1 + aead->algo->iv_size)) ==
        SIZE_MAX) {
        ret = PTLS_ALERT_DECRYPT_ERROR;
        *err_desc = "token decryption failure";
        goto Exit;
    }

    /* parse */
    const uint8_t *src = ptbuf, *end = src + ptlen;
    if ((ret = ptls_decode64(&plaintext->issued_at, &src, end)) != 0)
        goto Exit;
    {
        in_port_t *portaddr;
        ptls_decode_open_block(src, end, 1, {
            switch (end - src) {
            case 4: /* ipv4 */
                plaintext->remote.sin.sin_family = AF_INET;
                memcpy(&plaintext->remote.sin.sin_addr.s_addr, src, 4);
                portaddr = &plaintext->remote.sin.sin_port;
                break;
            case 20: /* ipv6 */
                plaintext->remote.sin6 = (struct sockaddr_in6){.sin6_family = AF_INET6};
                memcpy(&plaintext->remote.sin6.sin6_addr, src, 16);
                src += 16;
                if ((ret = ptls_decode32(&plaintext->remote.sin6.sin6_scope_id, &src, end)) != 0)
                    goto Exit;
                portaddr = &plaintext->remote.sin6.sin6_port;
                break;
            default:
                ret = PTLS_ALERT_DECODE_ERROR;
                goto Exit;
            }
            src = end;
        });
        uint16_t port;
        if ((ret = ptls_decode16(&port, &src, end)) != 0)
            goto Exit;
        *portaddr = htons(port);
    }
    switch (plaintext->type) {
    case QUICLY_ADDRESS_TOKEN_TYPE_RETRY:
#define DECODE_CID(field)                                                                                                          \
    do {                                                                                                                           \
        ptls_decode_open_block(src, end, 1, {                                                                                      \
            if (end - src > sizeof(plaintext->retry.field.cid)) {                                                                  \
                ret = PTLS_ALERT_DECODE_ERROR;                                                                                     \
                goto Exit;                                                                                                         \
            }                                                                                                                      \
            quicly_set_cid(&plaintext->retry.field, ptls_iovec_init(src, end - src));                                              \
            src = end;                                                                                                             \
        });                                                                                                                        \
    } while (0)
        DECODE_CID(original_dcid);
        DECODE_CID(client_cid);
        DECODE_CID(server_cid);
#undef DECODE_CID
        break;
    case QUICLY_ADDRESS_TOKEN_TYPE_RESUMPTION:
        ptls_decode_open_block(src, end, 1, {
            PTLS_BUILD_ASSERT(sizeof(plaintext->resumption.bytes) >= 256);
            plaintext->resumption.len = end - src;
            memcpy(plaintext->resumption.bytes, src, plaintext->resumption.len);
            src = end;
        });
        break;
    default:
        assert(!"unexpected token type");
        abort();
    }
    ptls_decode_block(src, end, 1, {
        PTLS_BUILD_ASSERT(sizeof(plaintext->appdata.bytes) >= 256);
        plaintext->appdata.len = end - src;
        memcpy(plaintext->appdata.bytes, src, plaintext->appdata.len);
        src = end;
    });
    ret = 0;

Exit:
    if (ret != 0) {
        if (*err_desc == NULL)
            *err_desc = "token decode error";
        /* promote the error to one that triggers the emission of INVALID_TOKEN_ERROR, if the token looked like a retry */
        if (plaintext->type == QUICLY_ADDRESS_TOKEN_TYPE_RETRY)
            ret = QUICLY_TRANSPORT_ERROR_INVALID_TOKEN;
    }
    return ret;
}

int quicly_build_session_ticket_auth_data(ptls_buffer_t *auth_data, const quicly_context_t *ctx)
{
    int ret;

#define PUSH_TP(id, block)                                                                                                         \
    do {                                                                                                                           \
        ptls_buffer_push_quicint(auth_data, id);                                                                                   \
        ptls_buffer_push_block(auth_data, -1, block);                                                                              \
    } while (0)

    ptls_buffer_push_block(auth_data, -1, {
        PUSH_TP(QUICLY_TRANSPORT_PARAMETER_ID_ACTIVE_CONNECTION_ID_LIMIT,
                { ptls_buffer_push_quicint(auth_data, local_active_cid_limit(ctx)); });
        PUSH_TP(QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_MAX_DATA,
                { ptls_buffer_push_quicint(auth_data, ctx->transport_params.max_data); });
        PUSH_TP(QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
                { ptls_buffer_push_quicint(auth_data, ctx->transport_params.max_stream_data.bidi_local); });
        PUSH_TP(QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
                { ptls_buffer_push_quicint(auth_data, ctx->transport_params.max_stream_data.bidi_remote); });
        PUSH_TP(QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_MAX_STREAM_DATA_UNI,
                { ptls_buffer_push_quicint(auth_data, ctx->transport_params.max_stream_data.uni); });
        PUSH_TP(QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_MAX_STREAMS_BIDI,
                { ptls_buffer_push_quicint(auth_data, ctx->transport_params.max_streams_bidi); });
        PUSH_TP(QUICLY_TRANSPORT_PARAMETER_ID_INITIAL_MAX_STREAMS_UNI,
                { ptls_buffer_push_quicint(auth_data, ctx->transport_params.max_streams_uni); });
        /* pushed only when advertised, so that tickets issued by servers that do not use the extension remain unaffected */
        if (ctx->transport_params.reset_stream_at)
            PUSH_TP(QUICLY_TRANSPORT_PARAMETER_ID_RESET_STREAM_AT, {});
        if (ctx->transport_params.max_datagram_frame_size != 0)
            PUSH_TP(QUICLY_TRANSPORT_PARAMETER_ID_MAX_DATAGRAM_FRAME_SIZE,
                    { ptls_buffer_push_quicint(auth_data, ctx->transport_params.max_datagram_frame_size); });
    });

#undef PUSH_TP

    ret = 0;
Exit:
    return ret;
}

void quicly_stream_noop_on_destroy(quicly_stream_t *stream, quicly_error_t err)
{
}

void quicly_stream_noop_on_send_shift(quicly_stream_t *stream, size_t delta)
{
}

void quicly_stream_noop_on_send_emit(quicly_stream_t *stream, size_t off, void *dst, size_t *len, int *wrote_all)
{
}

void quicly_stream_noop_on_send_stop(quicly_stream_t *stream, quicly_error_t err)
{
}

void quicly_stream_noop_on_receive(quicly_stream_t *stream, size_t off, const void *src, size_t len)
{
}

void quicly_stream_noop_on_receive_reset(quicly_stream_t *stream, quicly_error_t err)
{
}

const quicly_stream_callbacks_t quicly_stream_noop_callbacks = {
    quicly_stream_noop_on_destroy,   quicly_stream_noop_on_send_shift, quicly_stream_noop_on_send_emit,
    quicly_stream_noop_on_send_stop, quicly_stream_noop_on_receive,    quicly_stream_noop_on_receive_reset};

void quicly__debug_printf(quicly_conn_t *conn, const char *function, int line, const char *fmt, ...)
{
    PTLS_LOG_DEFINE_POINT(quicly, debug_message, debug_message_logpoint);
    if (QUICLY_PROBE_ENABLED(DEBUG_MESSAGE) ||
        (ptls_log_point_maybe_active(&debug_message_logpoint) &
         ptls_log_conn_maybe_active(ptls_get_log_state(conn->crypto.tls), ptls_log_getsni_ptls(conn->crypto.tls))) != 0) {
        char buf[1024];
        va_list args;

        va_start(args, fmt);
        vsnprintf(buf, sizeof(buf), fmt, args);
        va_end(args);

        QUICLY_PROBE(DEBUG_MESSAGE, conn, function, line, buf);
        QUICLY_LOG_CONN(debug_message, conn, {
            PTLS_LOG_ELEMENT_UNSAFESTR(function, function, strlen(function));
            PTLS_LOG_ELEMENT_NUMBER(line, line);
            PTLS_LOG_ELEMENT_UNSAFESTR(message, buf, strlen(buf));
        });
    }
}

const uint32_t quicly_supported_versions[] = {QUICLY_PROTOCOL_VERSION_1, QUICLY_PROTOCOL_VERSION_DRAFT29,
                                              QUICLY_PROTOCOL_VERSION_DRAFT27, 0};
const uint32_t quicly_default_version_preference[] = {QUICLY_PROTOCOL_VERSION_1, 0};

const quicly_cid_t *quicly_get_remote_cid(quicly_conn_t *conn)
{
    return &conn->path_spaces[0]->remote_cid_set.cids[0].cid;
}

int quicly_get_path_stats(quicly_conn_t *conn, size_t path_index, quicly_path_stats_t *stats)
{
    if (path_index >= QUICLY_MAX_PATH_INDICES || get_path(conn, path_index) == NULL)
        return -1;
    struct st_quicly_conn_path_t *path = get_path(conn, path_index);
    quicly_path_space_t *ps = path->path_space;
    int cc_limited = 0;
    if (conn->super.state < QUICLY_STATE_CLOSING && ps->recovery->stats_has_sendable_data && !path->probe_only &&
        !path->abandoned && !ps->abandon_deferred) {
        cc_limited = ps->recovery->loss.sentmap.bytes_in_flight >= ps->recovery->cc.cwnd;
        if (!cc_limited && ps->recovery->pacer != NULL && ps->recovery->pacer->bytes_sent != 0) {
            /* a clock callback can inspect stats; nested reads use the last transport clock */
            double now = conn->stash.now != 0 ? conn->stash.now : ps->recovery->stats_pacer_observed_at;
            if (conn->stash.now == 0 && !conn->stash.reading_clock) {
                conn->stash.reading_clock = 1;
                conn->super.ctx->now->cb(conn->super.ctx->now, &now);
                conn->stash.reading_clock = 0;
            }
            cc_limited = ps->recovery->stats_pacer_send_at > (int64_t)now;
        }
    }
    *stats = (quicly_path_stats_t){
        .path_index = path_index,
        .path_id = path->path_id,
        .local = path->address.local,
        .remote = path->address.remote,
        .sent = ps->recovery->num_packets.sent,
        .received = ps->recovery->num_packets.received,
        .acked = ps->recovery->num_packets.acked,
        .lost = ps->recovery->num_packets.lost,
        .bytes_sent = ps->recovery->num_packets.bytes_sent,
        .bytes_received = ps->recovery->num_packets.bytes_received,
        .bytes_acked = ps->recovery->num_packets.bytes_acked,
        .acked_ecn_counts =
            {
                ps->recovery->num_packets.acked_ecn_counts[0],
                ps->recovery->num_packets.acked_ecn_counts[1],
                ps->recovery->num_packets.acked_ecn_counts[2],
            },
        .rtt = ps->recovery->loss.rtt,
        .cwnd = ps->recovery->cc.cwnd,
        .bytes_in_flight = ps->recovery->loss.sentmap.bytes_in_flight,
        .pto_count = ps->recovery->loss.pto_count,
        .peer_is_backup = ps->is_backup,
        .probe_only = path->probe_only,
        .abandoned = path->abandoned || ps->abandon_deferred,
        .validated = path->initial ? conn->super.remote.address_validation.validated != 0 : path->validated != 0,
        .cc_limited = cc_limited,
    };
    return 0;
}

int64_t quicly_foreach_path(quicly_conn_t *conn, void *thunk, int64_t (*cb)(void *thunk, const quicly_path_stats_t *stats))
{
    size_t max_ps = quicly_is_multipath(conn) ? QUICLY_MAX_PATH_SPACES : 1;
    for (size_t i = 0; i < max_ps; ++i) {
        quicly_path_stats_t stats;
        if (quicly_get_path_stats(conn, i, &stats) == 0) {
            int64_t ret = cb(thunk, &stats);
            if (ret != 0)
                return ret;
        }
    }
    return 0;
}

int quicly_request_path_probe(quicly_conn_t *conn, size_t path_index)
{
    if (conn == NULL || conn->super.state >= QUICLY_STATE_CLOSING || (path_index != 0 && !quicly_is_multipath(conn)) ||
        !path_validation_ready(conn) || !quicly_is_path_available(conn, path_index))
        return -1;
    struct st_quicly_conn_path_t *path = get_path(conn, path_index);
    if (path->path_challenge.send_at != INT64_MAX || (quicly_is_multipath(conn) && path->path_space->recovery->loss.pto_count >= 2))
        return -1;
    path->probe_requested = 1;
    return 0;
}

quicly_error_t quicly_open_path(quicly_conn_t *conn, struct sockaddr *remote_addr, struct sockaddr *local_addr)
{
    /* multipath must be negotiated before additional paths can be opened */
    if (!quicly_is_multipath(conn))
        return QUICLY_TRANSPORT_ERROR_INTERNAL;
    /* only the client opens a new path ID once the multipath handshake has completed */
    if (!quicly_is_client(conn) || !multipath_is_ready(conn) || remote_addr == NULL)
        return QUICLY_ERROR_PACKET_IGNORED;
    if (conn->super.remote.transport_params.disable_active_migration &&
        compare_socket_address(remote_addr, &conn->peer_handshake_address.sa) == 0)
        return QUICLY_ERROR_PACKET_IGNORED;
    size_t path_index;
    lock_now(conn, 1);
    quicly_error_t ret = open_path(conn, &path_index, UINT64_MAX, remote_addr, local_addr);
    unlock_now(conn);
    return ret;
}

quicly_error_t quicly_set_path_status(quicly_conn_t *conn, uint32_t path_id, int is_backup)
{
    if (!quicly_is_multipath(conn) || path_id > conn->super.remote.max_path_id)
        return QUICLY_ERROR_PACKET_IGNORED;

    lock_now(conn, 1);
    quicly_error_t ret = QUICLY_ERROR_PACKET_IGNORED;
    quicly_path_space_t *ps = find_path_space_by_id(conn, path_id);
    if (ps == NULL || path_id_is_abandoned(conn, ps->path_id))
        goto Exit;

    is_backup = !!is_backup;
    if (ps->path_status.has_value && ps->path_status.is_backup == is_backup) {
        ret = 0;
        goto Exit;
    }
    if (ps->path_status.has_value && ps->path_status.sequence == PTLS_QUICINT_MAX) {
        ret = QUICLY_TRANSPORT_ERROR_INTERNAL;
        goto Exit;
    }
    if (ps->path_status.has_value)
        ++ps->path_status.sequence;
    ps->path_status.has_value = 1;
    ps->path_status.is_backup = (uint8_t)is_backup;
    ps->path_status.sender = QUICLY_SENDER_STATE_SEND;
    if (multipath_is_ready(conn))
        conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
    ret = 0;

Exit:
    unlock_now(conn);
    return ret;
}

quicly_error_t quicly_abandon_path(quicly_conn_t *conn, uint32_t path_id, uint64_t error_code)
{
    if (!quicly_is_multipath(conn) || error_code > PTLS_QUICINT_MAX)
        return QUICLY_ERROR_PACKET_IGNORED;

    lock_now(conn, 1);
    quicly_error_t ret = QUICLY_ERROR_PACKET_IGNORED;
    quicly_path_space_t *ps = find_path_space_by_id(conn, path_id);
    if (ps == NULL || ps->addrs[0] == NULL || ps->addrs[0]->abandoned || ps->abandon_deferred)
        goto Exit;

    /* require another validated active path that can carry PATH_ABANDON */
    int has_other_path = 0;
    for (size_t p = 0; p < PTLS_ELEMENTSOF(conn->path_spaces); ++p) {
        quicly_path_space_t *other_ps = conn->path_spaces[p];
        if (other_ps != NULL && other_ps->path_id != path_id && quicly_is_path_available(conn, p) &&
            path_can_send_packet(conn, p)) {
            has_other_path = 1;
            break;
        }
    }
    if (!has_other_path)
        goto Exit;

    if ((ret = mark_path_id_abandoned(conn, path_id)) != 0)
        goto Exit;
    ps->path_status.sender = QUICLY_SENDER_STATE_NONE;
    ps->path_abandon.error_code = error_code;
    if (conn->egress.sending_ps == ps) {
        /* defer teardown until the in-progress send batch commits */
        ps->abandon_deferred = 1;
        ret = 0;
        goto Exit;
    }
    ps->path_abandon.sender = QUICLY_SENDER_STATE_SEND;
    conn->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
    ret = do_delete_path(conn, find_path_space_slot(conn, ps));
    if (ret == 0)
        update_send_alarm(conn, scheduler_can_send(conn), NULL);

Exit:
    unlock_now(conn);
    return ret;
}
