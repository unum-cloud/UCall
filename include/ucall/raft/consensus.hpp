/**
 *  @file include/ucall/raft/consensus.hpp
 *  @author Ash Vardanian
 *  @date December 13, 2026
 *  @brief A log replicated by Raft that its host advances with the messages it receives and the
 *      time, and that lists the records its host makes durable, doing no I/O of its own.
 *
 *  The replica set is fixed, every replica votes, and a majority of all replicas commits. Messages
 *  and records carry integers in the host's byte order, which every target UCall builds for shares.
 */
#pragma once

#include <cstdint> // `std::uint64_t`, `std::uint32_t`
#include <cstring> // `std::memcpy`, `std::memcmp`

#include <array>       // `std::array`
#include <limits>      // `std::numeric_limits`
#include <string_view> // `std::string_view`

#include <smashtable/basic_hash_index.hpp> // `basic_hash_index`, `default_hash_t`
#include <smashtable/basic_vector.hpp>     // `vector`

#include "ucall/raft.h"              // `ucall_raft_term_t`, `ucall_raft_generation_t`
#include "ucall/utilities/types.hpp" // `byte_t`, `span`

namespace unum::ucall::raft {

using utilities::byte_t;
using utilities::span;

/** An election term, growing with every election. */
using term_t = ucall_raft_term_t;

/** A log generation: 1 for the first entry, 0 for none. */
using generation_t = ucall_raft_generation_t;

/** A datagram's counter, which its sender stamps and an answer echoes. */
using sequence_t = std::uint64_t;

/** Monotonic nanoseconds: a time on the host's steady clock, or a duration. */
using nanoseconds_t = std::uint64_t;

/** Sixteen bytes naming one proposal, so a retry finds the entry its first attempt appended. */
using proposal_id_t = std::array<byte_t, 16>;

/** No replica: a vote not cast, or a leader not known. */
inline constexpr std::uint32_t no_replica_k = (std::numeric_limits<std::uint32_t>::max)();

/** Bytes of a record's frame: its length, its kind and its trailing hash. */
inline constexpr std::size_t record_frame_bytes_k = sizeof(std::uint32_t) + 1 + sizeof(std::uint64_t);

/** Bytes an entry adds to an append beside its command: its term, length and proposal ID. */
inline constexpr std::size_t entry_frame_bytes_k = sizeof(term_t) + sizeof(std::uint32_t) + 16;

/** Bytes of an append's head after the datagram header: previous generation and term, commit,
 *  election timeout and the count of entries. */
inline constexpr std::size_t append_head_bytes_k = 2 * sizeof(generation_t) + sizeof(term_t) + sizeof(nanoseconds_t) +
                                                   sizeof(std::uint32_t);

/** Election timeouts span this many round trips, Raft's "order of magnitude" in §5.6 of
 *  Ongaro and Ousterhout, "In Search of an Understandable Consensus Algorithm". */
inline constexpr std::uint64_t round_trips_per_election_k = 10;

/** A replica's part in the group, numbered as the C interface's @c ucall_raft_role_t. */
enum class role_t : std::uint8_t { follower_k, pre_candidate_k, candidate_k, leader_k };

/** What a datagram carries; every request but a probe is answered by the kind after it. */
enum class message_kind_t : std::uint32_t {
    probe_k = 1,
    probe_answer_k,
    pre_vote_k,
    pre_vote_answer_k,
    vote_k,
    vote_answer_k,
    append_k,
    append_answer_k,
    propose_k,
    propose_answer_k,
};

/** The head of every datagram, authenticated when secured but never encrypted. */
struct datagram_header_t {

    /** The replica list's digest; a datagram of another list is dropped. */
    std::uint64_t digest;

    /** The sender's term, or the term a pre-vote would stand for. */
    term_t term;

    /** The sender's counter, the low half of a secured datagram's nonce. */
    sequence_t sequence;

    /** The sender's replica ID, the high half of the nonce. */
    std::uint32_t sender;

    /** What the body carries. */
    message_kind_t kind;
};
static_assert(sizeof(datagram_header_t) == 32,
              "replicas built anywhere must agree on the header, the secured body's offset and associated data");

/** Where a candidate's request for one replica's vote stands in its term. */
enum class vote_t : std::uint8_t { unasked_k, asked_k, refused_k, granted_k };

/** What became of a received message: answered, or refused as another group's or as malformed. */
enum class verdict_t : std::uint8_t { answered_k, foreign_k, malformed_k };

/** The kinds of durable records. */
enum class record_kind_t : std::uint8_t {
    group_k = 1,    // The replica list's digest and this replica's place in it, first in every log.
    vote_k = 2,     // A term and the replica voted for in it.
    entry_k = 3,    // One entry at its generation.
    truncate_k = 4, // The log ends before a generation, dropping a tail that conflicted.
};

/** Appends @p value's bytes to @p output, answering false once memory ran out. */
template <typename vector_type_, typename value_type_>
[[nodiscard]] bool append_value(vector_type_& output, value_type_ value) noexcept {
    std::size_t const size = output.size();
    if (st::failed(output.resize(st::assume_uninitialized, size + sizeof(value)))) return false;
    std::memcpy(output.data() + size, &value, sizeof(value));
    return true;
}

/** Appends @p bytes to @p output, answering false once memory ran out. */
template <typename vector_type_>
[[nodiscard]] bool append_bytes(vector_type_& output, span<byte_t const> bytes) noexcept {
    std::size_t const size = output.size();
    if (st::failed(output.resize(st::assume_uninitialized, size + bytes.size()))) return false;
    if (!bytes.empty()) std::memcpy(output.data() + size, bytes.data(), bytes.size());
    return true;
}

/** Reads values off received bytes in order; past their end it reads zeros and stays short. */
struct byte_reader_t {

    /** The bytes read. */
    span<byte_t const> bytes;

    /** Where the next value starts, past the end once a read ran short. */
    std::size_t offset {};

    template <typename value_type_>
    value_type_ take() noexcept {
        value_type_ value {};
        if (offset + sizeof(value) > bytes.size()) {
            offset = bytes.size() + 1;
            return value;
        }
        std::memcpy(&value, bytes.data() + offset, sizeof(value));
        offset += sizeof(value);
        return value;
    }
    span<byte_t const> take_bytes(std::size_t length) noexcept {
        if (offset > bytes.size() || length > bytes.size() - offset) {
            offset = bytes.size() + 1;
            return {};
        }
        span<byte_t const> const taken = bytes.subspan(offset, length);
        offset += length;
        return taken;
    }

    /** Whether every byte was read and no read ran short. */
    bool finished() const noexcept { return offset == bytes.size(); }

    /** Whether no read ran short. */
    bool intact() const noexcept { return offset <= bytes.size(); }
};

/**
 *  @brief One replica's view of a Raft group: its durable term, vote and log, and the volatile
 *      role, commit and replication progress built over them.
 *
 *  Every handler updates the state at once and appends the records making it durable to
 *  @c unsaved; the host writes and syncs those before any message it composes or answers next
 *  leaves, so no reply and no request ever promises what a crash could forget, and only then
 *  counts this replica's own log towards a majority through @c count_synced.
 *
 *  @tparam hash_kit_type_ Hashes bytes with a seed, through a static @c hash, for the replica
 *      list's digest and the records' checks; its hashes must agree on every CPU class.
 */
template <typename hash_kit_type_, typename allocator_type_, typename row_kit_type_>
struct consensus {
    using hash_kit_t = hash_kit_type_;
    using allocator_t = allocator_type_;
    template <typename value_type_>
    using rebound_allocator = typename std::allocator_traits<allocator_t>::template rebind_alloc<value_type_>;
    template <typename value_type_>
    using vector = st::vector<value_type_, rebound_allocator<value_type_>>;
    using proposals_index_t = st::basic_hash_index<std::uint64_t, std::uint32_t, st::default_hash_t,
                                                   rebound_allocator<byte_t>, row_kit_type_>;

    /** One log entry: its term, and where its proposal ID and command start in @c entry_bytes. */
    struct entry_t {
        term_t term {};
        std::uint64_t offset {};
    };

    /** What the leader knows of one replica, and where a candidate's request for its vote
     *  stands. */
    struct alignas(32) replica_t {

        /** The generation of the next entry to send it. */
        generation_t next_generation {};

        /** The last generation known to match the leader's log. */
        generation_t matched_generation {};

        /** When the leader next sends it an append, even an empty one. */
        nanoseconds_t due {};

        /** The smoothed round trip of calls to it, in nanoseconds, or zero before a sample. */
        nanoseconds_t smoothed_round_trip {};

        /** The smoothed deviation of those round trips, in nanoseconds. */
        nanoseconds_t round_trip_variation {};

        /** When the leader last heard it answer, for check-quorum. */
        nanoseconds_t heard {};

        /** Whether this campaign asked for its vote, or got it. */
        vote_t vote {vote_t::unasked_k};
    };

    [[no_unique_address]] allocator_t allocator;

    /** Voting replicas, this one included. */
    std::uint32_t replicas_count {};

    /** This replica's ID, its place in the replica list. */
    std::uint32_t self {};

    /** The replica list's digest, which every message and the log's first record carry. */
    std::uint64_t group_digest {};

    /** The round trip assumed of every replica until one is measured, in nanoseconds. */
    nanoseconds_t initial_round_trip {};

    /** The election timeout @c leader last advertised, in nanoseconds, or zero. */
    nanoseconds_t advertised_election {};

    /** The smoothed time this replica's log takes to sync, and its smoothed deviation, in
     *  nanoseconds, or zero before a sync. */
    nanoseconds_t smoothed_sync {}, sync_variation {};

    /** Most bytes a datagram may hold before KK's tag, header included. */
    std::size_t max_datagram_bytes {};

    /** The latest term this replica saw, durable. */
    term_t term {};

    /** The replica voted for in @c term, or @c no_replica_k, durable. */
    std::uint32_t voted_for {no_replica_k};

    /** The replica leading @c term, or @c no_replica_k. */
    std::uint32_t leader {no_replica_k};

    role_t role {role_t::follower_k};

    /** The last generation a majority stored, which never decreases. */
    generation_t commit {};

    /** When a follower or candidate campaigns next, unless a leader is heard first. */
    nanoseconds_t election_due {};

    /** When a follower last heard its leader, so it grants no vote while the leader lives. */
    nanoseconds_t heard_leader {};

    /** When this replica began leading, so check-quorum waits out one election timeout first. */
    nanoseconds_t led_since {};

    /** The state of the generator drawing each election wait. */
    std::uint64_t random_state {};

    /** The log, its first element at generation one. */
    vector<entry_t> entries;

    /** Each entry's proposal ID followed by its command, in log order. */
    vector<byte_t> entry_bytes;

    /** Generations less one, by proposal ID, for retries. */
    proposals_index_t proposals;

    /** One record per replica; a leader's own matched generation is the last it synced. */
    vector<replica_t> replicas;

    /** Framed records the host must make durable before anything it sends next. */
    vector<byte_t> unsaved;

    explicit consensus(allocator_t const& allocator = {}) noexcept
        : allocator(allocator), entries(rebound_allocator<entry_t> {allocator}),
          entry_bytes(rebound_allocator<byte_t> {allocator}), replicas(rebound_allocator<replica_t> {allocator}),
          unsaved(rebound_allocator<byte_t> {allocator}) {}

    /** The digest of @p replicas in order, which differs for any other list or order. */
    static std::uint64_t digest_of(span<ucall_bytes_view_t const> replicas) noexcept {
        std::uint64_t digest = replicas.size();
        for (ucall_bytes_view_t const& replica : replicas)
            digest = hash_kit_t::hash({reinterpret_cast<char const*>(replica.data), replica.length}, digest);
        return digest;
    }

    /** Sizes the replica records, before the log replays. */
    [[nodiscard]] ucall_status_t open(std::uint32_t count, std::uint32_t replica_id, std::uint64_t digest,
                                      nanoseconds_t round_trip, std::size_t datagram_bytes,
                                      std::uint64_t seed) noexcept {
        replicas_count = count;
        self = replica_id;
        group_digest = digest;
        initial_round_trip = round_trip;
        max_datagram_bytes = datagram_bytes;
        random_state = seed;
        if (st::failed(replicas.resize(count))) return ucall_status_out_of_memory_k;
        auto [index, index_status] = proposals_index_t::make(1, {}, rebound_allocator<byte_t> {allocator});
        if (st::failed(index_status)) return ucall_status_out_of_memory_k;
        proposals = std::move(index);
        return ucall_status_success_k;
    }

    generation_t last_generation() const noexcept { return entries.size(); }
    term_t term_at(generation_t generation) const noexcept {
        return generation && generation <= entries.size() ? entries[generation - 1].term : 0;
    }
    std::uint32_t majority() const noexcept { return replicas_count / 2 + 1; }

    /** The proposal ID of the entry at @p generation, one of the log. */
    proposal_id_t proposal_id_at(generation_t generation) const noexcept {
        proposal_id_t id;
        std::memcpy(id.data(), entry_bytes.data() + entries[generation - 1].offset, id.size());
        return id;
    }

    /** The command of the entry at @p generation, one of the log, valid until the log changes. */
    span<byte_t const> command_at(generation_t generation) const noexcept {
        std::uint64_t const start = entries[generation - 1].offset + std::tuple_size_v<proposal_id_t>;
        std::uint64_t const end = generation == entries.size() ? entry_bytes.size() : entries[generation].offset;
        return {entry_bytes.data() + start, static_cast<std::size_t>(end - start)};
    }

    /** The empty entry a leader appends at the start of its term, which is never taken. */
    bool is_empty_entry(generation_t generation) const noexcept {
        return command_at(generation).empty() && proposal_id_at(generation) == proposal_id_t {};
    }

    static std::uint64_t proposal_key(proposal_id_t const& id) noexcept {
        std::uint64_t low, high;
        std::memcpy(&low, id.data(), sizeof(low));
        std::memcpy(&high, id.data() + sizeof(low), sizeof(high));
        return low ^ high;
    }

    /** The generation of the entry @p id names, or zero. */
    generation_t find(proposal_id_t const& id) const noexcept {
        std::uint32_t const found = proposals.find(proposal_key(id), [&](std::uint32_t index) noexcept {
            return std::memcmp(entry_bytes.data() + entries[index].offset, id.data(), id.size()) == 0;
        });
        return found == proposals_index_t::absent_k ? 0 : generation_t {found} + 1;
    }

    /** A draw from SplitMix64, Vigna's generator, whose constants are its own. */
    std::uint64_t random() noexcept {
        std::uint64_t mixed = random_state += 0x9E3779B97F4A7C15ull;
        mixed = (mixed ^ (mixed >> 30)) * 0xBF58476D1CE4E5B9ull;
        mixed = (mixed ^ (mixed >> 27)) * 0x94D049BB133111EBull;
        return mixed ^ (mixed >> 31);
    }

    /** Whether a majority's round trips are measured, this replica counting as one, so elections
     *  time from measured trips rather than the initial guess. */
    bool measured() const noexcept {
        std::uint32_t count = 1;
        for (std::uint32_t replica = 0; replica != replicas_count; ++replica)
            count += replica != self && replicas[replica].smoothed_round_trip;
        return count >= majority();
    }

    /** Folds a round trip of @p sample nanoseconds to @p replica into its estimate, as RFC 6298 §2
     *  smooths TCP's: gains of 1/8 and 1/4, the first sample seeding the deviation at half. The
     *  sample completing a majority restarts the election wait from measured trips. */
    void sample_round_trip(std::uint32_t replica, nanoseconds_t sample, nanoseconds_t now) noexcept {
        replica_t& record = replicas[replica];
        if (!record.smoothed_round_trip) {
            bool const unmeasured = !measured();
            record.smoothed_round_trip = fu::max_of<nanoseconds_t>(sample, 1);
            record.round_trip_variation = sample / 2;
            if (unmeasured && measured() && role != role_t::leader_k) restart_election_wait(now);
            return;
        }
        nanoseconds_t const deviation = sample > record.smoothed_round_trip ? sample - record.smoothed_round_trip
                                                                            : record.smoothed_round_trip - sample;
        record.round_trip_variation = (3 * record.round_trip_variation + deviation) / 4;
        record.smoothed_round_trip = (7 * record.smoothed_round_trip + sample) / 8;
    }

    /** Folds a log sync of @p sample nanoseconds into its estimate, smoothed as round trips are. */
    void sample_sync(nanoseconds_t sample) noexcept {
        if (!smoothed_sync) {
            smoothed_sync = fu::max_of<nanoseconds_t>(sample, 1);
            sync_variation = sample / 2;
            return;
        }
        nanoseconds_t const deviation = sample > smoothed_sync ? sample - smoothed_sync : smoothed_sync - sample;
        sync_variation = (3 * sync_variation + deviation) / 4;
        smoothed_sync = (7 * smoothed_sync + sample) / 8;
    }

    /** RFC 6298's bound, the smoothed round trip and four deviations, of the slowest replica
     *  measured, or the initial round trip before any sample. */
    nanoseconds_t round_trip_bound() const noexcept {
        nanoseconds_t slowest = 0;
        for (std::uint32_t replica = 0; replica != replicas_count; ++replica)
            if (replica != self && replicas[replica].smoothed_round_trip)
                slowest = fu::max_of(
                    slowest, replicas[replica].smoothed_round_trip + 4 * replicas[replica].round_trip_variation);
        return slowest ? slowest : initial_round_trip;
    }

    /** The time a broadcast waits for: a round trip and two syncs bounded alike, the sender's
     *  before it sends and the receiver's before it answers, as this replica measures its own. */
    nanoseconds_t broadcast_time() const noexcept {
        return round_trip_bound() + 2 * (smoothed_sync + 4 * sync_variation);
    }

    /** The shortest a follower waits for its leader before standing, as that leader advertised it,
     *  so both time one wait; a replica with no leader takes its own estimate: its round trips, and
     *  the syncs of two broadcasts, as each of the two heartbeats the wait spans may meet both. */
    nanoseconds_t election_timeout() const noexcept {
        if (role == role_t::follower_k && leader != no_replica_k && advertised_election) return advertised_election;
        return (round_trips_per_election_k - 2) * round_trip_bound() + 2 * broadcast_time();
    }

    /** Resets the election wait from @p now: the timeout and a random share of as much again. */
    void restart_election_wait(nanoseconds_t now) noexcept {
        nanoseconds_t const timeout = election_timeout();
        election_due = now + timeout + random() % timeout;
    }

    /** Half the shortest election wait, so a follower hears a live leader twice before it may
     *  stand. */
    nanoseconds_t heartbeat_interval() const noexcept { return election_timeout() / 2; }

#pragma region Records

    /** Frames one record of @p kind whose payload @p payload_bytes follow it in @c unsaved. */
    [[nodiscard]] bool begin_record(record_kind_t kind, std::size_t payload_bytes, std::size_t& start) noexcept {
        start = unsaved.size();
        return append_value(unsaved, static_cast<std::uint32_t>(payload_bytes)) && append_value(unsaved, kind);
    }

    /** Closes the record begun at @p start with the hash of its kind and payload. */
    [[nodiscard]] bool end_record(std::size_t start) noexcept {
        std::size_t const checked = start + sizeof(std::uint32_t);
        std::uint64_t const check = hash_kit_t::hash(
            {reinterpret_cast<char const*>(unsaved.data() + checked), unsaved.size() - checked});
        return append_value(unsaved, check);
    }
    [[nodiscard]] ucall_status_t save_group() noexcept {
        std::size_t start;
        bool const saved = begin_record(record_kind_t::group_k, sizeof(std::uint64_t) + 2 * sizeof(std::uint32_t),
                                        start) &&
                           append_value(unsaved, group_digest) && append_value(unsaved, replicas_count) &&
                           append_value(unsaved, self) && end_record(start);
        return saved ? ucall_status_success_k : ucall_status_out_of_memory_k;
    }
    [[nodiscard]] ucall_status_t save_vote() noexcept {
        std::size_t start;
        bool const saved = begin_record(record_kind_t::vote_k, sizeof(term_t) + sizeof(std::uint32_t), start) &&
                           append_value(unsaved, term) && append_value(unsaved, voted_for) && end_record(start);
        return saved ? ucall_status_success_k : ucall_status_out_of_memory_k;
    }
    [[nodiscard]] ucall_status_t save_entry(generation_t generation) noexcept {
        span<byte_t const> const command = command_at(generation);
        proposal_id_t const id = proposal_id_at(generation);
        std::size_t start;
        bool const saved = begin_record(record_kind_t::entry_k,
                                        sizeof(generation_t) + sizeof(term_t) + id.size() + command.size(), start) &&
                           append_value(unsaved, generation) && append_value(unsaved, term_at(generation)) &&
                           append_bytes(unsaved, id) && append_bytes(unsaved, command) && end_record(start);
        return saved ? ucall_status_success_k : ucall_status_out_of_memory_k;
    }
    [[nodiscard]] ucall_status_t save_truncate(generation_t generation) noexcept {
        std::size_t start;
        bool const saved = begin_record(record_kind_t::truncate_k, sizeof(generation_t), start) &&
                           append_value(unsaved, generation) && end_record(start);
        return saved ? ucall_status_success_k : ucall_status_out_of_memory_k;
    }

    /**
     *  @brief Rebuilds the term, the vote and the log from @p log, a log's bytes in order, keeping
     *      @p kept bytes: those up to the first record cut short or failing its check, which a
     *      crash mid-write leaves.
     *
     *  An empty log lists the group record to save first.
     *
     *  @par Statuses:
     *  - @c ucall_status_malformed_k The log is another replica list's, or another replica's.
     *  - @c ucall_status_out_of_memory_k An entry found no room.
     */
    [[nodiscard]] ucall_status_t replay(span<byte_t const> log, std::size_t& kept) noexcept {
        kept = 0;
        if (log.empty()) return save_group();
        byte_reader_t reader {log};
        while (reader.offset < log.size()) {
            std::size_t const start = reader.offset;
            std::uint32_t const length = reader.take<std::uint32_t>();
            span<byte_t const> const checked = reader.take_bytes(1 + std::size_t {length});
            std::uint64_t const check = reader.take<std::uint64_t>();
            // Checks take no seed of the group, so another group's log reads whole and is refused.
            if (!reader.intact() ||
                check != hash_kit_t::hash({reinterpret_cast<char const*>(checked.data()), checked.size()}))
                break;
            byte_reader_t record {checked.subspan(1)};
            auto const kind = static_cast<record_kind_t>(checked[0]);
            if (!start && kind != record_kind_t::group_k) return ucall_status_malformed_k;
            if (ucall_status_t const replayed = replay_record(kind, record); replayed != ucall_status_success_k)
                return replayed;
            kept = reader.offset;
        }
        // A first record cut short leaves nothing of the group, which starts over.
        return kept ? ucall_status_success_k : save_group();
    }
    [[nodiscard]] ucall_status_t replay_record(record_kind_t kind, byte_reader_t& record) noexcept {
        switch (kind) {
        case record_kind_t::group_k: {
            std::uint64_t const digest = record.take<std::uint64_t>();
            std::uint32_t const count = record.take<std::uint32_t>(), replica_id = record.take<std::uint32_t>();
            return digest == group_digest && count == replicas_count && replica_id == self ? ucall_status_success_k
                                                                                           : ucall_status_malformed_k;
        }
        case record_kind_t::vote_k:
            term = record.take<term_t>();
            voted_for = record.take<std::uint32_t>();
            return ucall_status_success_k;
        case record_kind_t::entry_k: {
            generation_t const generation = record.take<generation_t>();
            term_t const entry_term = record.take<term_t>();
            span<byte_t const> const id = record.take_bytes(std::tuple_size_v<proposal_id_t>);
            span<byte_t const> const command = record.bytes.subspan(fu::min_of(record.offset, record.bytes.size()));
            if (!record.intact() || generation != last_generation() + 1) return ucall_status_malformed_k;
            return append_entry(entry_term, id, command);
        }
        case record_kind_t::truncate_k: {
            generation_t const generation = record.take<generation_t>();
            if (!generation || generation > last_generation() + 1) return ucall_status_malformed_k;
            truncate_from(generation);
            return ucall_status_success_k;
        }
        }
        return ucall_status_malformed_k;
    }

#pragma endregion Records

#pragma region Log

    /** Appends one entry to the log in memory, indexing its proposal ID. */
    [[nodiscard]] ucall_status_t append_entry(term_t entry_term, span<byte_t const> id,
                                              span<byte_t const> command) noexcept {
        if (entries.size() == proposals_index_t::absent_k) return ucall_status_overflow_k;
        if (proposals.size() == proposals.capacity() && grow_proposals() != ucall_status_success_k)
            return ucall_status_out_of_memory_k;
        std::uint64_t const offset = entry_bytes.size();
        if (!append_bytes(entry_bytes, id) || !append_bytes(entry_bytes, command) ||
            st::failed(entries.push_back({entry_term, offset}))) {
            [[maybe_unused]] st::status_t const restored = entry_bytes.resize(offset);
            return ucall_status_out_of_memory_k;
        }
        generation_t const generation = last_generation();
        [[maybe_unused]] st::status_t const indexed = proposals.insert(
            proposal_key(proposal_id_at(generation)), static_cast<std::uint32_t>(generation - 1), st::assume_unique);
        return ucall_status_success_k;
    }

    /** Doubles the request index, as a log longer than every earlier one grows it once. */
    [[nodiscard]] ucall_status_t grow_proposals() noexcept {
        auto [grown, grown_status] = proposals_index_t::make(proposals.capacity() * 2, {},
                                                             rebound_allocator<byte_t> {allocator});
        if (st::failed(grown_status)) return ucall_status_out_of_memory_k;
        for (generation_t generation = 1; generation <= last_generation(); ++generation) [[maybe_unused]]
            st::status_t const indexed = grown.insert(proposal_key(proposal_id_at(generation)),
                                                      static_cast<std::uint32_t>(generation - 1), st::assume_unique);
        proposals = std::move(grown);
        return ucall_status_success_k;
    }

    /** Drops every entry from @p generation on. */
    void truncate_from(generation_t generation) noexcept {
        if (generation > last_generation()) return;
        for (generation_t dropped = last_generation(); dropped >= generation; --dropped) [[maybe_unused]]
            st::status_t const erased = proposals.erase(proposal_key(proposal_id_at(dropped)),
                                                        static_cast<std::uint32_t>(dropped - 1));
        [[maybe_unused]] st::status_t const bytes_truncated = entry_bytes.resize(entries[generation - 1].offset);
        [[maybe_unused]] st::status_t const entries_truncated = entries.resize(generation - 1);
    }

#pragma endregion Log

#pragma region Roles

    /** Starts following from @p now, as a replica does once its log replayed. */
    void start(nanoseconds_t now) noexcept {
        role = role_t::follower_k;
        leader = no_replica_k;
        restart_election_wait(now);
    }

    /** Follows @p seen, a term no earlier than this one, forgetting the vote in a later term. */
    [[nodiscard]] ucall_status_t follow_term(term_t seen, nanoseconds_t now) noexcept {
        bool const campaigning = role != role_t::follower_k;
        role = role_t::follower_k;
        leader = no_replica_k;
        if (campaigning) restart_election_wait(now);
        if (seen == term) return ucall_status_success_k;
        term = seen;
        voted_for = no_replica_k;
        return save_vote();
    }

    /** Whether no leader was heard for an election timeout, so this replica may grant a vote; one
     *  that leads is its own leader, until its quorum goes unheard and it steps down. */
    bool leader_lost(nanoseconds_t now) const noexcept {
        return role != role_t::leader_k && (leader == no_replica_k || now >= heard_leader + election_timeout());
    }

    /** Asks for pre-votes for the next term, changing no durable state, so a replica returning from
     *  a partition stands only once a majority would elect it; a group of one stands at once. */
    [[nodiscard]] ucall_status_t campaign(nanoseconds_t now) noexcept {
        if (majority() == 1) return stand(now);
        role = role_t::pre_candidate_k;
        leader = no_replica_k;
        for (replica_t& record : replicas) record.vote = vote_t::unasked_k;
        replicas[self].vote = vote_t::granted_k;
        restart_election_wait(now);
        return ucall_status_success_k;
    }

    /** Stands for a new term: votes for itself and asks every other replica. */
    [[nodiscard]] ucall_status_t stand(nanoseconds_t now) noexcept {
        ++term;
        role = role_t::candidate_k;
        leader = no_replica_k;
        voted_for = self;
        for (replica_t& record : replicas) record.vote = vote_t::unasked_k;
        replicas[self].vote = vote_t::granted_k;
        restart_election_wait(now);
        if (ucall_status_t const saved = save_vote(); saved != ucall_status_success_k) return saved;
        return majority() == 1 ? lead(now) : ucall_status_success_k;
    }

    /** Leads this term: every replica's next entry follows the log, and an empty entry of the term
     *  goes first, so entries of earlier terms commit with it. */
    [[nodiscard]] ucall_status_t lead(nanoseconds_t now) noexcept {
        role = role_t::leader_k;
        leader = self;
        led_since = now;
        // Round-trip estimates outlive the term, as the replicas and their links do.
        for (replica_t& record : replicas) {
            record.next_generation = last_generation() + 1;
            record.matched_generation = 0;
            record.due = now;
            record.heard = now;
            record.vote = vote_t::unasked_k;
        }
        if (ucall_status_t const appended = append_entry(term, proposal_id_t {}, {});
            appended != ucall_status_success_k)
            return appended;
        return save_entry(last_generation());
    }

    /** Whether a majority answered this leader within an election timeout, as check-quorum asks, so
     *  a leader cut off from it steps down rather than taking proposals it cannot commit. */
    bool quorum_heard(nanoseconds_t now) const noexcept {
        std::uint32_t heard = 1;
        for (std::uint32_t replica = 0; replica != replicas_count; ++replica)
            heard += replica != self && now < replicas[replica].heard + election_timeout();
        return heard >= majority();
    }

    /** Campaigns once the election wait passed without a leader heard and a majority's round trips
     *  are measured, steps a leader down that lost its quorum, and answers when the replica next
     *  needs a step: its election wait, or as a leader its earliest heartbeat. */
    [[nodiscard]] ucall_status_t tick(nanoseconds_t now, nanoseconds_t& due) noexcept {
        // A group of one is its own majority, so it stands at once rather than waiting out a
        // timeout no other replica could end.
        if (role != role_t::leader_k && (now >= election_due || majority() == 1)) {
            if (!measured()) restart_election_wait(now);
            else if (ucall_status_t const campaigned = campaign(now); campaigned != ucall_status_success_k)
                return campaigned;
        }
        if (role == role_t::leader_k && now >= led_since + election_timeout() && !quorum_heard(now))
            if (ucall_status_t const followed = follow_term(term, now); followed != ucall_status_success_k)
                return followed;
        due = election_due;
        // A campaign asks again whoever has not answered once their broadcast time passed.
        bool const campaigning = role == role_t::pre_candidate_k || role == role_t::candidate_k;
        for (std::uint32_t replica = 0; campaigning && replica != replicas_count; ++replica)
            if (replicas[replica].vote == vote_t::asked_k && replicas[replica].due < due) due = replicas[replica].due;
        if (role != role_t::leader_k) return ucall_status_success_k;
        due = 0;
        for (std::uint32_t replica = 0; replica != replicas_count; ++replica)
            if (replica != self && (!due || replicas[replica].due < due)) due = replicas[replica].due;
        return ucall_status_success_k;
    }

    /** Commits the last generation a majority stored, if this term appended it, and tells every
     *  replica at once, so a follower finishes its proposals a round trip later, not a beat. */
    void advance_commit() noexcept {
        for (generation_t generation = last_generation(); generation > commit && term_at(generation) == term;
             --generation) {
            std::uint32_t stored = 0;
            for (replica_t const& record : replicas) stored += record.matched_generation >= generation;
            if (stored < majority()) continue;
            commit = generation;
            for (replica_t& record : replicas) record.due = 0;
            return;
        }
    }

    /** Counts this leader's own log towards a majority once the host synced @c unsaved, so nothing
     *  commits on a copy that a crash or a failed sync could still drop. */
    void count_synced() noexcept {
        if (role != role_t::leader_k) return;
        replicas[self].matched_generation = last_generation();
        advance_commit();
    }

    /** Appends @p command under @p id as the leader, answering its generation, or the generation of
     *  an entry @p id already names with the same command, and refuses @p id naming another command
     *  as one that already exists. */
    [[nodiscard]] ucall_status_t propose(proposal_id_t const& id, span<byte_t const> command,
                                         generation_t& generation) noexcept {
        generation = find(id);
        if (generation) {
            span<byte_t const> const existing = command_at(generation);
            return existing.size() == command.size() &&
                           (command.empty() || std::memcmp(existing.data(), command.data(), command.size()) == 0)
                       ? ucall_status_success_k
                       : ucall_status_already_exists_k;
        }
        if (role != role_t::leader_k) return ucall_status_not_found_k;
        if (ucall_status_t const appended = append_entry(term, id, command); appended != ucall_status_success_k)
            return appended;
        generation = last_generation();
        for (replica_t& record : replicas) record.due = 0;
        return save_entry(generation);
    }

    /** Most command bytes an entry may carry, so an append of it alone fits one datagram. */
    std::size_t max_command_bytes() const noexcept {
        std::size_t const framing = sizeof(datagram_header_t) + append_head_bytes_k + entry_frame_bytes_k;
        return max_datagram_bytes > framing ? max_datagram_bytes - framing : 0;
    }

    /** Starts @p output as a datagram of @p kind under @p sent_term, leaving its sequence for the
     *  host to stamp as it sends. */
    [[nodiscard]] bool begin_datagram(vector<byte_t>& output, message_kind_t kind, term_t sent_term) const noexcept {
        output.clear();
        datagram_header_t const header {group_digest, sent_term, 0, self, kind};
        return append_value(output, header);
    }

    /** Reads a datagram's header into @p header, refusing another group's or a non-replica's. */
    [[nodiscard]] verdict_t read_header(byte_reader_t& reader, datagram_header_t& header) const noexcept {
        header = reader.take<datagram_header_t>();
        if (!reader.intact() || header.sender >= replicas_count || header.sender == self) return verdict_t::malformed_k;
        return header.digest == group_digest ? verdict_t::answered_k : verdict_t::foreign_k;
    }

#pragma endregion Roles

#pragma region Votes

    /** Composes the pre-vote or vote request for @p replica, unasked in this campaign, or asked a
     *  broadcast time ago without an answer, as a lost datagram would otherwise waste the term; a
     *  pre-vote names the term it would stand for, without moving its own. */
    [[nodiscard]] bool compose_vote_request(std::uint32_t replica, nanoseconds_t now, vector<byte_t>& output) noexcept {
        bool const pre = role == role_t::pre_candidate_k;
        replica_t& record = replicas[replica];
        bool const unanswered = record.vote == vote_t::unasked_k ||
                                (record.vote == vote_t::asked_k && now >= record.due);
        if ((!pre && role != role_t::candidate_k) || !unanswered) return false;
        record.vote = vote_t::asked_k;
        record.due = now + broadcast_time();
        return begin_datagram(output, pre ? message_kind_t::pre_vote_k : message_kind_t::vote_k,
                              pre ? term + 1 : term) &&
               append_value(output, last_generation()) && append_value(output, term_at(last_generation()));
    }

    /**
     *  @brief Answers a pre-vote or a vote request, granting it to a candidate whose log is as
     *      complete while no leader was heard for an election timeout.
     *
     *  A pre-vote changes nothing here. A vote for a later term moves this replica to it, and is
     *  granted once per term, restarting the election wait for the candidate it grants.
     */
    [[nodiscard]] verdict_t answer_vote(span<byte_t const> request, nanoseconds_t now, vector<byte_t>& answer,
                                        ucall_status_t& status) noexcept {
        status = ucall_status_success_k;
        byte_reader_t reader {request};
        datagram_header_t header;
        if (verdict_t const verdict = read_header(reader, header); verdict != verdict_t::answered_k) return verdict;
        generation_t const last = reader.take<generation_t>();
        term_t const last_term = reader.take<term_t>();
        bool const pre = header.kind == message_kind_t::pre_vote_k;
        if (!reader.finished()) return verdict_t::malformed_k;
        bool const lost = leader_lost(now);
        if (!pre && lost && header.term > term) status = follow_term(header.term, now);
        term_t const own_last_term = term_at(last_generation());
        bool const complete = last_term > own_last_term || (last_term == own_last_term && last >= last_generation());
        vote_t granted = vote_t::unasked_k;
        if (status == ucall_status_success_k && lost && complete &&
            (pre ? header.term > term
                 : header.term == term && (voted_for == no_replica_k || voted_for == header.sender))) {
            granted = vote_t::granted_k;
            if (!pre && voted_for != header.sender) {
                voted_for = header.sender;
                status = save_vote();
            }
            if (!pre) restart_election_wait(now);
        }
        message_kind_t const kind = pre ? message_kind_t::pre_vote_answer_k : message_kind_t::vote_answer_k;
        if (!begin_datagram(answer, kind, term) || !append_value(answer, header.sequence) ||
            !append_value(answer, granted))
            status = ucall_status_out_of_memory_k;
        return verdict_t::answered_k;
    }

    /** Counts a replica's answer to this campaign: a majority of pre-votes stands, a majority of
     *  votes leads, and a later term ends the campaign. */
    [[nodiscard]] ucall_status_t take_vote(span<byte_t const> answer, nanoseconds_t now) noexcept {
        byte_reader_t reader {answer};
        datagram_header_t header;
        if (read_header(reader, header) != verdict_t::answered_k) return ucall_status_malformed_k;
        [[maybe_unused]] sequence_t const echoed = reader.take<sequence_t>();
        vote_t const granted = reader.take<vote_t>();
        if (!reader.finished()) return ucall_status_malformed_k;
        if (header.term > term) return follow_term(header.term, now);
        bool const pre = header.kind == message_kind_t::pre_vote_answer_k;
        if (role != (pre ? role_t::pre_candidate_k : role_t::candidate_k) || (!pre && header.term != term))
            return ucall_status_success_k;
        replicas[header.sender].vote = granted == vote_t::granted_k ? vote_t::granted_k : vote_t::refused_k;
        if (granted != vote_t::granted_k) return ucall_status_success_k;
        std::uint32_t votes = 0;
        for (replica_t const& record : replicas) votes += record.vote == vote_t::granted_k;
        if (votes < majority()) return ucall_status_success_k;
        return pre ? stand(now) : lead(now);
    }

#pragma endregion Votes

#pragma region Appends

    /** Composes the leader's append for @p replica: as many of the entries it lacks as one datagram
     *  holds whole, or an empty heartbeat once its interval passed; false with nothing to send. */
    [[nodiscard]] bool compose_append(std::uint32_t replica, nanoseconds_t now, vector<byte_t>& output) noexcept {
        if (role != role_t::leader_k) return false;
        replica_t& record = replicas[replica];
        generation_t const previous = record.next_generation - 1;
        if (now < record.due) return false;
        record.due = now + heartbeat_interval();
        std::size_t const count_offset = sizeof(datagram_header_t) + append_head_bytes_k - sizeof(std::uint32_t);
        if (!begin_datagram(output, message_kind_t::append_k, term) || !append_value(output, previous) ||
            !append_value(output, term_at(previous)) || !append_value(output, commit) ||
            !append_value(output, election_timeout()) || !append_value(output, std::uint32_t {0}))
            return false;
        std::uint32_t count = 0;
        for (generation_t generation = record.next_generation; generation <= last_generation(); ++generation, ++count) {
            span<byte_t const> const command = command_at(generation);
            // The first entry always goes, as a command was refused at proposal past one datagram.
            if (count && output.size() + entry_frame_bytes_k + command.size() > max_datagram_bytes) break;
            if (!append_value(output, term_at(generation)) ||
                !append_value(output, static_cast<std::uint32_t>(command.size())) ||
                !append_bytes(output, proposal_id_at(generation)) || !append_bytes(output, command))
                return false;
        }
        std::memcpy(output.data() + count_offset, &count, sizeof(count));
        return true;
    }

    /** Answers a leader's append: refuses an older term, follows a newer one, and stores the
     *  entries once the log holds the one before them, dropping any later entry that conflicts. */
    [[nodiscard]] verdict_t answer_append(span<byte_t const> request, nanoseconds_t now, vector<byte_t>& answer,
                                          ucall_status_t& status) noexcept {
        status = ucall_status_success_k;
        byte_reader_t reader {request};
        datagram_header_t header;
        if (verdict_t const verdict = read_header(reader, header); verdict != verdict_t::answered_k) return verdict;
        generation_t const previous = reader.take<generation_t>();
        term_t const previous_term = reader.take<term_t>();
        generation_t const leader_commit = reader.take<generation_t>();
        nanoseconds_t const election = reader.take<nanoseconds_t>();
        std::uint32_t const count = reader.take<std::uint32_t>();
        // The whole datagram is checked before the term or log moves, so a bad one changes nothing.
        if (!reader.intact() || !entries_fit(reader, count)) return verdict_t::malformed_k;
        generation_t matched = 0;
        std::uint8_t accepted = 0;
        if (header.term >= term) {
            if (header.term > term || role != role_t::follower_k) status = follow_term(header.term, now);
            leader = header.sender;
            heard_leader = now;
            advertised_election = election;
            restart_election_wait(now);
            if (status == ucall_status_success_k && previous <= last_generation() && term_at(previous) == previous_term)
                status = store_entries(reader, previous, count, leader_commit, matched, accepted);
            // A refusal tells the leader where this log ends, so it backs off to there at once.
            else if (status == ucall_status_success_k) matched = fu::min_of(last_generation(), previous - 1);
        }
        if (!begin_datagram(answer, message_kind_t::append_answer_k, term) || !append_value(answer, header.sequence) ||
            !append_value(answer, matched) || !append_value(answer, accepted))
            status = ucall_status_out_of_memory_k;
        return verdict_t::answered_k;
    }

    /** Whether @p reader, a copy, holds exactly @p count entry frames and nothing after them. */
    static bool entries_fit(byte_reader_t reader, std::uint32_t count) noexcept {
        for (std::uint32_t index = 0; index != count && reader.intact(); ++index) {
            [[maybe_unused]] term_t const entry_term = reader.take<term_t>();
            std::uint32_t const length = reader.take<std::uint32_t>();
            [[maybe_unused]] span<byte_t const> const entry = reader.take_bytes(std::tuple_size_v<proposal_id_t> +
                                                                                length);
        }
        return reader.finished();
    }

    /** Stores the @p count entries @p reader holds after @p previous. */
    [[nodiscard]] ucall_status_t store_entries(byte_reader_t& reader, generation_t previous, std::uint32_t count,
                                               generation_t leader_commit, generation_t& matched,
                                               std::uint8_t& accepted) noexcept {
        generation_t generation = previous;
        for (std::uint32_t index = 0; index != count; ++index) {
            term_t const entry_term = reader.take<term_t>();
            std::uint32_t const length = reader.take<std::uint32_t>();
            span<byte_t const> const id = reader.take_bytes(std::tuple_size_v<proposal_id_t>);
            span<byte_t const> const command = reader.take_bytes(length);
            ++generation;
            if (term_at(generation) == entry_term) continue;
            if (generation <= last_generation()) {
                truncate_from(generation);
                if (ucall_status_t const saved = save_truncate(generation); saved != ucall_status_success_k)
                    return saved;
            }
            if (ucall_status_t const appended = append_entry(entry_term, id, command);
                appended != ucall_status_success_k)
                return appended;
            if (ucall_status_t const saved = save_entry(generation); saved != ucall_status_success_k) return saved;
        }
        matched = generation;
        accepted = 1;
        // A delayed append may name an older commit, which never lowers this one.
        commit = fu::max_of(commit, fu::min_of(leader_commit, generation));
        return ucall_status_success_k;
    }

    /** Takes a replica's answer to an append: a newer term ends this leadership, a match advances
     *  its progress and the commit, and a refusal backs its next entry off to its log's end. */
    [[nodiscard]] ucall_status_t take_append(span<byte_t const> answer, nanoseconds_t now) noexcept {
        byte_reader_t reader {answer};
        datagram_header_t header;
        if (read_header(reader, header) != verdict_t::answered_k) return ucall_status_malformed_k;
        [[maybe_unused]] sequence_t const echoed = reader.take<sequence_t>();
        generation_t const matched = reader.take<generation_t>();
        std::uint8_t const accepted = reader.take<std::uint8_t>();
        if (!reader.finished()) return ucall_status_malformed_k;
        if (header.term > term) return follow_term(header.term, now);
        if (role != role_t::leader_k || header.term != term) return ucall_status_success_k;
        replica_t& record = replicas[header.sender];
        record.heard = now;
        if (accepted && matched <= last_generation()) {
            record.matched_generation = fu::max_of(record.matched_generation, matched);
            record.next_generation = record.matched_generation + 1;
            advance_commit();
        }
        else if (!accepted)
            record.next_generation = fu::max_of<generation_t>(1, fu::min_of(record.next_generation - 1, matched + 1));
        // What the replica still lacks goes at once; a lost append waits for the next heartbeat.
        if (record.next_generation <= last_generation()) record.due = 0;
        return ucall_status_success_k;
    }

#pragma endregion Appends
};

} // namespace unum::ucall::raft
