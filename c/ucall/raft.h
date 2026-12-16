/**
 *  @file c/ucall/raft.h
 *  @author Ash Vardanian
 *  @date December 13, 2026
 *  @brief A Raft group hosted by a UCall server's event loop: a log its replicas hold and
 *      commit in one order, over UDP datagrams the loop sends and receives.
 *
 *  A group lives on one event loop of a server and owns no thread. It binds one UDP socket to this
 *  replica's address and connects one to each other replica, takes them into that loop's queue on
 *  its first round, and advances whenever that loop's @c ucall_server_take_call() runs. Its verbs
 *  are called on that loop's polling thread, between rounds or from the loop's own callbacks.
 *
 *  The replica set is fixed at initialization, every replica votes, and a majority of all replicas
 *  commits. Each replica probes the others at start and smooths every round trip and every sync of
 *  its log as TCP smooths round trips. Its election timeout is ten round trips to the slowest
 *  replica and four syncs, each at its bound, and a leader advertises its own to its followers.
 *  Elections wait until a majority's round trips are measured, then a follower that hears no leader
 *  for that timeout, plus a random share of as much again, first asks for pre-votes and stands only
 *  once a majority would elect it. A leader appends at least every half of the timeout and steps
 *  down once a majority went unheard for one. A round trip not yet measured counts as 1 s, RFC
 *  6298's initial timeout, and each probe left unanswered doubles the wait for the next.
 *
 *  A datagram never exceeds its path's MTU less the IP and UDP headers, or 1232 bytes where the
 *  system reports none, so a command must fit one append with its framing. The term, the vote and
 *  the log are durable in the group's directory before any datagram that depends on them leaves,
 *  and the log replays when a group opens on the same directory again.
 */
#ifndef UNUM_UCALL_RAFT_H
#define UNUM_UCALL_RAFT_H

#include "ucall/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/** A group hosted by a server's event loop, from @c ucall_raft_init(). */
typedef struct ucall_raft_group_handle_t* ucall_raft_group_t;

/** Sixteen bytes naming one proposal, so a retry finds the entry its first attempt appended. */
typedef ucall_byte_t ucall_raft_proposal_id_t[16];

/** An election term, growing with every election. */
typedef uint64_t ucall_raft_term_t;

/** A generation, one per log entry: 1 for the first, 0 for none. */
typedef uint64_t ucall_raft_generation_t;

/** A replica's place in its group's replica list, counting from zero. */
typedef uint32_t ucall_raft_replica_id_t;

/** A replica's part in its group. */
typedef enum ucall_raft_role_t {

    /** Following a leader, or waiting for one. */
    ucall_raft_role_follower_k = 0,

    /** Asking for pre-votes, which change no replica's term. */
    ucall_raft_role_pre_candidate_k = 1,

    /** Standing in a term of its own. */
    ucall_raft_role_candidate_k = 2,

    /** Leading its term. */
    ucall_raft_role_leader_k = 3,

} ucall_raft_role_t;

/** Arguments of @c ucall_raft_init(). */
typedef struct ucall_raft_init_t {

    /** Output for the new group, left @c NULL on failure. Free with @c ucall_raft_free() before
     *  its server. */
    ucall_raft_group_t* group;

    /** Synchronous initialization result. */
    ucall_outcome_t* outcome;

    /** The server whose loop polls the group's sockets. */
    ucall_server_t server;

    /** Which of the server's event loops hosts the group. */
    size_t event_loop;

    /** Every voting replica's @c host:port, this one included, in the same order on every replica;
     *  this replica's UDP socket binds its own. */
    ucall_bytes_view_t const* replicas;

    /** Number of entries in @c replicas. */
    size_t replicas_count;

    /** This replica's place in @c replicas, counting from zero. */
    ucall_raft_replica_id_t replica_id;

    /** An existing directory holding this replica's durable term, vote and log. */
    ucall_bytes_view_t directory;

    /** Plaintext datagrams with @c ucall_security_none_k, or datagrams secured with AES-256-GCM
     *  under pairwise keys with @c ucall_security_noise_kk_k. */
    ucall_security_t security;

    /** This replica's static private key, for KK. */
    ucall_noise_key_t const* noise_private_key;

    /** Every replica's static public key in replica order, this replica's included, for KK. */
    ucall_noise_key_t const* noise_replica_keys;

} ucall_raft_init_t;

/**
 *  @brief Opens this replica of a group on a server's event loop, replaying the log its directory
 *      holds and opening its sockets.
 *  @note Call before the loop's first poll, as for a client bound to it. One group per server.
 *
 *  Under KK each pair of replicas agrees on a secret from their static X25519 keys, as Noise KK
 *  pairs two known statics, so no replica can forge another's datagrams. Each replica draws a
 *  random key epoch at init, which its probes carry, secured with random nonces under a key of the
 *  pair that lasts across restarts. Data travels under a key derived from both replicas' key
 *  epochs, with the nonce of its sender and a sequence starting at zero under each key, so a
 *  restart rekeys the pair and no key meets a nonce twice; each replica drops a data sequence it
 *  accepted from the same replica or one behind that replica's last 64, and answers data it cannot
 *  open with a probe.
 *
 *  @par Statuses:
 *  - @c ucall_status_uninitialized_k The @c server is @c NULL or closed.
 *  - @c ucall_status_invalid_argument_k An output is missing, the @c event_loop is past the
 *    server's loops, the replica list is empty or names an empty or malformed replica, the
 *    @c replica_id is past it, the @c directory is empty, the loop already opened, or KK lacks
 *    a key or lists another public key for this replica than its private key's.
 *  - @c ucall_status_unsupported_k The @c security is XX or IK, which a fixed replica set needs no
 *    handshake for, or the platform offers no durable file this build writes.
 *  - @c ucall_status_contended_k Another call polls the loop, or another group holds the
 *    directory.
 *  - @c ucall_status_already_exists_k The server hosts a group.
 *  - @c ucall_status_not_found_k The @c directory does not exist.
 *  - @c ucall_status_connection_failed_k A replica's address does not resolve, or this replica's
 *    socket cannot bind it.
 *  - @c ucall_status_malformed_k The directory's log belongs to another replica list or another
 *    place in it.
 */
UCALL_EXPORT void ucall_raft_init(ucall_raft_init_t* arguments);

/** Arguments of @c ucall_raft_propose(). */
typedef struct ucall_raft_propose_t {

    /** The group this call operates on. */
    ucall_raft_group_t group;

    /** Final with a refusal on return, else deferred until the entry commits, the call fails or the
     *  group closes. The loop's polling thread finishes it, so poll it there between rounds with
     *  @c ucall_outcome_status(), or wait on it from another thread. */
    ucall_outcome_t* outcome;

    /** The command to append, small enough for one datagram with its framing, kept alive by the
     *  caller until the outcome is final. */
    ucall_bytes_view_t command;

    /** Names this proposal: a retry with the same ID and command finishes with the generation the
     *  first attempt committed, and the same ID with another command is refused. All zeros is
     *  reserved for the empty entry each leader appends. Copied at submission. */
    ucall_raft_proposal_id_t const* proposal_id;

    /** Output for the committed generation, written once the outcome is final, zero unless it
     *  succeeded. */
    ucall_raft_generation_t* generation;

} ucall_raft_propose_t;

/**
 *  @brief Appends a command to the group's log, finishing once a majority stored it.
 *  @note A follower forwards one proposal at a time to its leader, again after every lost attempt
 *      and every change of leader, as the proposal ID keeps a retry from appending it twice.
 *
 *  A command that may still commit is proposed again with the same proposal ID, on any replica, to
 *  learn its generation.
 *
 *  @par Statuses:
 *  - @c ucall_status_uninitialized_k The @c group is @c NULL or closed, or its server was closed.
 *  - @c ucall_status_invalid_argument_k The @c command view is invalid or does not fit one
 *    datagram, the @c proposal_id is @c NULL or all zeros, or the @c generation output is @c NULL.
 *  - @c ucall_status_already_exists_k The @c proposal_id names another command; this one never
 *    commits.
 *  - @c ucall_status_connection_closed_k The group closed first; it may still commit.
 *  - @c ucall_status_io_k This replica stopped on a log it could not sync; it may still commit.
 */
UCALL_EXPORT void ucall_raft_propose(ucall_raft_propose_t* arguments);

/** One committed entry, in log order. */
typedef struct ucall_raft_entry_t {

    /** The entry's generation in the log, counting from one. */
    ucall_raft_generation_t generation;

    /** The command, a view into the group's log, valid until the next @c ucall_raft_propose() or
     *  round of the group's loop, either of which may grow the log. */
    ucall_bytes_view_t command;

    /** The proposal ID it was proposed with. */
    ucall_raft_proposal_id_t proposal_id;

} ucall_raft_entry_t;

/** Arguments of @c ucall_raft_take_committed(). */
typedef struct ucall_raft_take_committed_t {

    /** The group this call operates on. */
    ucall_raft_group_t group;

    /** The verb's status, listed on the verb. */
    ucall_outcome_t* outcome;

    /** Caller-owned storage for committed entries. */
    ucall_raft_entry_t* entries;

    /** Entries available in @c entries. */
    size_t capacity;

    /** Output for the number of entries written. */
    size_t* count;

} ucall_raft_take_committed_t;

/**
 *  @brief Takes the next committed entries, each once and in log order, every replica taking the
 *      same entries in the same order.
 *
 *  Generations count the empty entry each leader appends as its term starts, which is never taken.
 *  A group opened again replays its log, and takes it from the start.
 *
 *  @par Statuses:
 *  - @c ucall_status_uninitialized_k The @c group is @c NULL or closed.
 *  - @c ucall_status_invalid_argument_k The @c count output is @c NULL, or @c entries is @c NULL
 *    with a nonzero @c capacity.
 */
UCALL_EXPORT void ucall_raft_take_committed(ucall_raft_take_committed_t* arguments);

/** What a replica knows of its group. */
typedef struct ucall_raft_description_t {

    /** The latest term this replica saw. */
    ucall_raft_term_t term;

    /** This replica's part in that term. */
    ucall_raft_role_t role;

    /** The leader's replica ID, or @c UINT32_MAX while none is known. */
    ucall_raft_replica_id_t leader;

    /** The last generation of this replica's log. */
    ucall_raft_generation_t last_generation;

    /** The last generation this replica knows committed. */
    ucall_raft_generation_t committed_generation;

    /** The time this replica expects a broadcast to take, in microseconds: the slowest measured
     *  round trip and two log syncs, each bounded as RFC 6298 bounds a trip. */
    uint64_t broadcast_microseconds;

} ucall_raft_description_t;

/** Arguments of @c ucall_raft_describe(). */
typedef struct ucall_raft_describe_t {

    /** The group this call operates on. */
    ucall_raft_group_t group;

    /** The verb's status, listed on the verb. */
    ucall_outcome_t* outcome;

    /** Output for the description. */
    ucall_raft_description_t* description;

} ucall_raft_describe_t;

/**
 *  @brief Describes this replica's term, role, leader and generations.
 *
 *  @par Statuses:
 *  - @c ucall_status_uninitialized_k The @c group is @c NULL or closed.
 *  - @c ucall_status_invalid_argument_k The @c description output is @c NULL.
 */
UCALL_EXPORT void ucall_raft_describe(ucall_raft_describe_t* arguments);

/**
 *  @brief Returns the static name of @p role, or "unrecognized".
 *  @param[in] role A role from @c ucall_raft_describe().
 */
UCALL_EXPORT char const* ucall_raft_role_name(ucall_raft_role_t role);

/**
 *  @brief Parses @p name into @p role, leaving it as it was for a name no role takes.
 *  @param[in] name A name @c ucall_raft_role_name() returns.
 *  @param[out] role Output for the role.
 *  @return @c ucall_status_invalid_argument_k for a name no role takes or a @c NULL output.
 */
UCALL_EXPORT ucall_status_t ucall_raft_role_from_name(ucall_bytes_view_t name, ucall_raft_role_t* role);

/**
 *  @brief Leaves the group: stops answering and sending to the other replicas, finishes every
 *      proposal still deferred with @c ucall_status_connection_closed_k on its own outcome, and
 *      closes its log, leaving its sockets for its loop's next round to close.
 *  @param[in] group Group from @c ucall_raft_init(); @c NULL and repeats do nothing.
 *  @note Waits out a round of its loop polling on another thread.
 *
 *  Later proposals and takes answer @c ucall_status_uninitialized_k. Close exists for languages
 *  whose handles are shared references; C, C++ and Rust may call @c ucall_raft_free() alone.
 */
UCALL_EXPORT void ucall_raft_close(ucall_raft_group_t group);

/**
 *  @brief Closes the group unless a close came first, then frees it. Does nothing for @c NULL.
 *  @param[in] group Group from @c ucall_raft_init(), or @c NULL.
 *  @note Free a group before its server, whose loop or free then lets go of its sockets.
 */
UCALL_EXPORT void ucall_raft_free(ucall_raft_group_t group);

#ifdef __cplusplus
}
#endif

#endif // UNUM_UCALL_RAFT_H
