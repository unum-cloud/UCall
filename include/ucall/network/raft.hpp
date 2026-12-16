/**
 *  @file include/ucall/network/raft.hpp
 *  @author Ash Vardanian
 *  @date December 13, 2026
 *  @brief Raft groups hosted by a server's event loop: their datagram sockets on that loop's
 *      queue, the security of their datagrams, and their durable logs.
 */
#pragma once

#include <cerrno> // `errno`, `ECONNREFUSED`, `ENOENT`, `EWOULDBLOCK`
#include <cstddef> // `offsetof`
#include <cstring> // `std::memcpy`, `std::memcmp`

#include <limits>      // `std::numeric_limits`
#include <string_view> // `std::string_view`

#include "ucall/io/types.hpp"          // `io_request_t`, `io_operation_t`, `io_completion_t`
#include "ucall/network/loops.hpp"     // `event_loop_stage_t`
#include "ucall/network/types.hpp"     // `lifetime_call`, `linger_microseconds_k`
#include "ucall/raft/consensus.hpp"    // `consensus`, `proposal_id_t`, `datagram_header_t`
#include "ucall/tunnel/crypto.hpp"     // `system_entropy_kit_t`
#include "ucall/utilities/sockets.hpp" // `monotonic_ns`, `datagram_open`, `datagram_bind`
#include "ucall/utilities/types.hpp"   // `byte_t`, `span`, `text_view`

#if !UCALL_OS_WINDOWS_
#include <fcntl.h>    // `open`, `openat`, `O_DIRECTORY`
#include <netdb.h>    // `getaddrinfo`, `freeaddrinfo`
#include <sys/file.h> // `flock`
#include <sys/stat.h> // `fstat`
#include <unistd.h>   // `pread`, `pwrite`, `fdatasync`, `ftruncate`, `fsync`, `close`
#endif

namespace unum::ucall::network {

using http::text_view;
using io::io_completion_t;
using io::io_operation_t;
using io::io_request_t;
using raft::datagram_header_t;
using raft::generation_t;
using raft::message_kind_t;
using raft::nanoseconds_t;
using raft::proposal_id_t;
using raft::role_t;
using raft::sequence_t;
using raft::verdict_t;
using utilities::allocate_unique;
using utilities::allocator_delete;
using utilities::byte_t;
using utilities::current_polling_thread;
using utilities::descriptor_t;
using utilities::is_current_thread;
using utilities::monotonic_ns;
using utilities::page_bytes_k;
using utilities::polling_thread_t;
using utilities::publish;
using utilities::socket_close;
using utilities::socket_length_t;
using utilities::span;

/** Bytes of the IPv4 and UDP headers, and of the IPv6 and UDP headers, that precede a payload. */
inline constexpr std::size_t udp_ipv4_headers_bytes_k = 20 + 8, udp_ipv6_headers_bytes_k = 40 + 8;

/** A datagram's payload where the path reports no MTU: IPv6's minimum link MTU of 1280 bytes,
 *  RFC 8200 §5, less its headers. */
inline constexpr std::size_t udp_minimum_payload_bytes_k = 1280 - udp_ipv6_headers_bytes_k;

/** Sequences a replica accepts behind the latest one from another replica: RFC 4303 §3.4.3's window
 *  of 64, one bit each in a word. */
inline constexpr std::uint64_t replay_window_k = 64;

/** Where one accepted proposal stands until it finishes. */
enum class proposal_phase_t : std::uint8_t {
    forwarding_k, // Waits for a leader, or for its next attempt at the one it knows.
    forwarded_k,  // A datagram to the leader carries it, which its answer or its due resends.
    appended_k,   // Its entry sits at its generation, waiting for the commit.
};

/** What a leader's answer to a forwarded proposal says. */
enum class proposal_verdict_t : std::uint8_t { committed_k, conflicting_k, not_leading_k };

/** Where a group's sockets stand: opened at init, taken into the loop's queue on its first round,
 *  then closed on that loop's thread once the group closes. */
enum class group_sockets_t : std::uint8_t { opened_k, queued_k, closed_k };

/** Whether a group is its caller's, or freed while its loop still closes its sockets, which that
 *  loop then deletes. */
enum class group_ownership_t : std::uint8_t { owned_k, retiring_k };

/** Whether a pair's data key is derived, which needs the replica's key epoch from a probe or
 *  answer. */
enum class pair_key_t : std::uint8_t { unkeyed_k, keyed_k };

/** Whether a socket's one operation is queued, and whether it is a refused send going again. */
enum class datagram_operation_t : std::uint8_t { idle_k, submitted_k, resubmitted_k };

#if UCALL_OS_WINDOWS_

/** The log of a group's directory, which this platform does not keep. */
struct durable_log_t {
    template <typename vector_type_>
    ucall_status_t open(std::string_view, vector_type_&) noexcept {
        return ucall_status_unsupported_k;
    }
    template <typename vector_type_>
    ucall_status_t read(vector_type_&) noexcept {
        return ucall_status_unsupported_k;
    }
    ucall_status_t truncate(std::size_t) noexcept { return ucall_status_unsupported_k; }
    ucall_status_t append(span<byte_t const>) noexcept { return ucall_status_unsupported_k; }
    void close() noexcept {}
};

#else

/** The log of a group's directory, @c raft.log, locked against other groups, appended and synced
 *  before anything depending on it leaves. */
struct durable_log_t {

    /** The open log, or -1. */
    int descriptor {-1};

    /** Bytes the log holds, where the next records go. */
    std::size_t length {};

    /** Opens the log in @p directory, creating it, with @p path as the scratch for its name. */
    template <typename vector_type_>
    ucall_status_t open(std::string_view directory, vector_type_& path) noexcept {
        path.clear();
        if (st::failed(path.resize(directory.size() + 1))) return ucall_status_out_of_memory_k;
        std::memcpy(path.data(), directory.data(), directory.size());
        path[directory.size()] = '\0';
        int const parent = ::open(path.data(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (parent < 0) return errno == ENOENT || errno == ENOTDIR ? ucall_status_not_found_k : ucall_status_io_k;
        descriptor = ::openat(parent, "raft.log", O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        // The log's name in the directory must outlive a crash as its records do.
        int const synced = descriptor < 0 ? -1 : ::fsync(parent);
        ::close(parent);
        if (descriptor < 0 || synced != 0) {
            close();
            return ucall_status_io_k;
        }
        if (::flock(descriptor, LOCK_EX | LOCK_NB) == 0) return ucall_status_success_k;
        ucall_status_t const refused = errno == EWOULDBLOCK ? ucall_status_contended_k : ucall_status_io_k;
        close();
        return refused;
    }

    /** Reads the whole log into @p bytes. */
    template <typename vector_type_>
    ucall_status_t read(vector_type_& bytes) noexcept {
        struct stat facts {};
        if (::fstat(descriptor, &facts) != 0) return ucall_status_io_k;
        length = static_cast<std::size_t>(facts.st_size);
        if (st::failed(bytes.resize(st::assume_uninitialized, length))) return ucall_status_out_of_memory_k;
        for (std::size_t offset = 0; offset != length;) {
            ssize_t const got = ::pread(descriptor, bytes.data() + offset, length - offset, static_cast<off_t>(offset));
            if (got <= 0 && errno != EINTR) return ucall_status_io_k;
            offset += got > 0 ? static_cast<std::size_t>(got) : 0;
        }
        return ucall_status_success_k;
    }

    /** Drops what follows the first @p kept bytes, a tail a crash left torn. */
    ucall_status_t truncate(std::size_t kept) noexcept {
        if (kept == length) return ucall_status_success_k;
        if (::ftruncate(descriptor, static_cast<off_t>(kept)) != 0 || ::fdatasync(descriptor) != 0)
            return ucall_status_io_k;
        length = kept;
        return ucall_status_success_k;
    }

    /** Appends @p bytes and syncs them. */
    ucall_status_t append(span<byte_t const> bytes) noexcept {
        for (std::size_t offset = 0; offset != bytes.size();) {
            ssize_t const put = ::pwrite(descriptor, bytes.data() + offset, bytes.size() - offset,
                                         static_cast<off_t>(length + offset));
            if (put <= 0 && errno != EINTR) return ucall_status_io_k;
            offset += put > 0 ? static_cast<std::size_t>(put) : 0;
        }
        if (::fdatasync(descriptor) != 0) return ucall_status_io_k;
        length += bytes.size();
        return ucall_status_success_k;
    }
    void close() noexcept {
        if (descriptor >= 0) ::close(descriptor);
        descriptor = -1;
    }
};

#endif

/**
 *  @brief A Raft group a server's event loop hosts: its sockets on that loop's queue, the pairwise
 *      security, the durable log, and the proposals submitted by the group's owner.
 *
 *  Everything runs on the loop's polling thread: completions and @c progress inside its rounds, so
 *  the group needs no synchronization of its own; a close from another thread takes the loop's
 *  polling claim, and leaves its sockets for the loop's next round to close.
 */
template <typename network_type_>
struct raft_group : ucall_raft_group_handle_t {
    using network_t = network_type_;
    using server_t = typename network_t::server_t;
    using event_loop_t = typename network_t::event_loop_t;
    using http_t = typename network_t::http_t;
    using crypto_t = typename network_t::crypto_t;
    using formatting_t = typename network_t::formatting_t;
    using allocator_t = typename network_t::allocator_t;
    using waiter_t = typename network_t::waiter_t;
    template <typename value_type_>
    using rebound_allocator = typename network_t::template rebound_allocator<value_type_>;
    template <typename value_type_>
    using vector = typename network_t::template vector<value_type_>;
    template <typename value_type_>
    using atomic_ref = typename network_t::template atomic_ref<value_type_>;
    using lifetime_call_t = lifetime_call<waiter_t, atomic_ref>;
    using consensus_t = raft::consensus<http_t, allocator_t, typename network_t::row_kit_t>;

    /** A replica's epoch of its data keys, drawn at random at every start. */
    using key_epoch_t = std::uint64_t;

    /** One accepted proposal, until it finishes. */
    struct proposal_t {

        /** The caller's outcome, deferred until the proposal finishes. */
        ucall_outcome_t* outcome {};

        /** The caller's output for the committed generation. */
        generation_t* committed_generation {};

        /** The command, which the caller keeps until the outcome is final. */
        ucall_bytes_view_t command {};

        /** The proposal ID, copied at submission. */
        proposal_id_t proposal_id {};

        /** Its entry's generation once appended, else zero. */
        generation_t generation {};

        /** When a forwarding attempt may go next, or a forwarded one counts as lost. */
        nanoseconds_t due {};

        proposal_phase_t phase {proposal_phase_t::forwarding_k};
    };

    /** A proposal a follower forwarded, which the leader answers once its entry commits. */
    struct held_proposal_t {
        std::uint32_t replica {};
        proposal_id_t proposal_id {};
        generation_t generation {};
    };

    /** One other replica: the socket connected to it, the datagrams waiting for it, and what this
     *  replica knows of their path. */
    struct replica_link_t {

        /** The connected socket: the system's until the first round, then the queue's. */
        descriptor_t descriptor {-1};

        /** The send in flight, of @c sending. */
        io_request_t send_request {};

        /** The datagram in flight. */
        vector<byte_t> sending;

        /** Datagrams waiting for the send in flight, each behind its 32-bit length. */
        vector<byte_t> queued;

        /** The static X25519 agreement with the replica, which every key of the pair comes from. */
        byte_t agreement[32] {};

        /** The key probes travel under, lasting across restarts, as their nonces are random. */
        sz_aes256_gcm_key_t probe_key {};

        /** The key data travels under, from both replicas' key epochs, so a restart rekeys it. */
        sz_aes256_gcm_key_t data_key {};

        /** The replica's key epoch, as its latest fresh probe or answer named it. */
        key_epoch_t replica_key_epoch {};

        /** The random challenge this replica's latest probe sent it, which a fresh answer
         *  echoes. */
        std::uint64_t challenge {};

        /** The replica's latest challenge to this one, which its probes and answers echo. */
        std::uint64_t replica_challenge {};

        /** The next sequence this replica sends it, counting on through every rekey of this
         *  process, so even a key that recurs never meets a nonce twice. */
        sequence_t next_sequence {};

        pair_key_t data_keying {pair_key_t::unkeyed_k};

        /** The sequence of the latest request to it, which its answer echoes, and when it left, or
         *  zero where a log sync delays the answer. */
        sequence_t request_sequence {};
        nanoseconds_t request_sent {};

        /** When the next probe goes while its round trip is unmeasured. */
        nanoseconds_t probe_due {};

        /** The wait before the next probe, doubled by each one left unanswered, or zero once an
         *  answer measured a round trip. */
        nanoseconds_t probe_interval {};

        /** The latest sequence accepted from it, and a bit per earlier one in the window. */
        sequence_t latest_sequence {};
        std::uint64_t accepted_window {};

        datagram_operation_t send_operation {datagram_operation_t::idle_k};

        explicit replica_link_t(allocator_t const& allocator) noexcept
            : sending(rebound_allocator<byte_t> {allocator}), queued(rebound_allocator<byte_t> {allocator}) {}
    };

    [[no_unique_address]] allocator_t allocator;

    /** The loop hosting the group, whose rounds advance it. */
    event_loop_t* event_loop {};

    /** The replica's term, vote, log and replication progress. */
    consensus_t consensus;

    /** Where the log is made durable. */
    durable_log_t log;

    /** Plaintext, or secured with pairwise keys under Noise KK's static agreement. */
    ucall_security_t security {ucall_security_none_k};

    /** The socket bound to this replica's address, receiving every other replica's datagrams. */
    descriptor_t receive_descriptor {-1};

    /** The read in flight, into @c received. */
    io_request_t receive_request {};

    /** Room for one datagram, a page, the most one read takes. */
    vector<byte_t> received;

    datagram_operation_t receive_operation {datagram_operation_t::idle_k};

    /** One link per replica, this replica's own unused. */
    vector<replica_link_t> links;

    /** The datagram a step composes. */
    vector<byte_t> composed;

    /** This replica's random key epoch from init, which every data key it shares mixes in. */
    key_epoch_t key_epoch {};

    /** Accepted proposals not yet finished. */
    vector<proposal_t> proposals;

    /** Proposals forwarded here while this replica leads, held until their entries commit. */
    vector<held_proposal_t> held;

    /** The last generation @c ucall_raft_take_committed handed out. */
    generation_t taken_generation {};

    /** Success, or the failure that stopped the replica, such as a log it could not sync. */
    ucall_status_t failure {ucall_status_success_k};

    group_sockets_t sockets {group_sockets_t::opened_k};
    group_ownership_t ownership {group_ownership_t::owned_k};

    explicit raft_group(allocator_t const& allocator) noexcept
        : allocator(allocator), consensus(allocator), received(rebound_allocator<byte_t> {allocator}),
          links(rebound_allocator<replica_link_t> {allocator}), composed(rebound_allocator<byte_t> {allocator}),
          proposals(rebound_allocator<proposal_t> {allocator}), held(rebound_allocator<held_proposal_t> {allocator}) {}
    raft_group(raft_group const&) = delete;
    raft_group& operator=(raft_group const&) = delete;
    ~raft_group() noexcept {
        for (replica_link_t& link : links) {
            crypto_t::secure_zero(link.agreement);
            crypto_t::secure_zero(link.probe_key);
            crypto_t::secure_zero(link.data_key);
        }
    }

    static server_t& server_of(raft_group& group) noexcept { return *static_cast<server_t*>(group.server); }

    /** Whether the group still serves: open, its server not closed, and its log intact. */
    static bool serving(raft_group& group) noexcept {
        return group.failure == ucall_status_success_k && !group.lifetime.template closed<atomic_ref>() &&
               !server_of(group).lifetime.template closed<atomic_ref>();
    }

    /** Writes what the consensus listed as unsaved, stopping the replica once that fails, as a
     *  replica must never promise what it could not store. */
    static ucall_status_t save(raft_group& group, ucall_status_t status = ucall_status_success_k) noexcept {
        if (status == ucall_status_success_k && !group.consensus.unsaved.empty()) {
            nanoseconds_t const started = monotonic_ns();
            status = group.log.append(group.consensus.unsaved);
            group.consensus.sample_sync(monotonic_ns() - started);
            // Answers that landed meanwhile would time this sync, not the network.
            for (replica_link_t& link : group.links) link.request_sent = 0;
            if (status == ucall_status_success_k) group.consensus.count_synced();
        }
        group.consensus.unsaved.clear();
        if (status != ucall_status_success_k && group.failure == ucall_status_success_k) group.failure = status;
        return group.failure;
    }

#pragma region Lifecycle

    static bool valid_replicas(ucall_raft_init_t const& arguments) noexcept {
        if (!arguments.replicas || !arguments.replicas_count || arguments.replica_id >= arguments.replicas_count ||
            arguments.replicas_count >= raft::no_replica_k)
            return false;
        for (std::size_t replica = 0; replica != arguments.replicas_count; ++replica)
            if (!arguments.replicas[replica].length || !arguments.replicas[replica].data) return false;
        return true;
    }

    /** Opens the group on the loop @p arguments name, which the caller claimed. */
    static void group_init(ucall_raft_init_t* arguments) noexcept {
        if (arguments->group) *arguments->group = nullptr;
        auto& server = *static_cast<server_t*>(arguments->server);
        lifetime_call_t const call {server.lifetime};
        if (!call.entered()) return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        bool const secured = arguments->security == ucall_security_noise_kk_k;
        if (!arguments->group || !arguments->outcome || !valid_replicas(*arguments) || !arguments->directory.length ||
            !arguments->directory.data || arguments->event_loop >= server.event_loops.size() ||
            (secured && (!arguments->noise_private_key || !arguments->noise_replica_keys)))
            return publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
        // A fixed replica set knows every static key, so no handshake that learns one is needed.
        if (arguments->security != ucall_security_none_k && !secured)
            return publish<atomic_ref>(arguments->outcome, ucall_status_unsupported_k);
        event_loop_t& event_loop = *server.event_loops[arguments->event_loop];
        // Claimed like a poll, so no thread opens the loop while the group sets up on it.
        if (!server_t::claim_polling(event_loop.polling_thread))
            return publish<atomic_ref>(arguments->outcome, ucall_status_contended_k);
        ucall_status_t const opened = open_on_loop(server, event_loop, *arguments);
        server_t::release_polling(event_loop.polling_thread);
        publish<atomic_ref>(arguments->outcome, opened);
    }
    static ucall_status_t open_on_loop(server_t& server, event_loop_t& event_loop,
                                       ucall_raft_init_t const& arguments) noexcept {
        if (event_loop.stage != event_loop_stage_t::unopened_k) return ucall_status_invalid_argument_k;
        for (auto const& other : server.event_loops)
            if (other->raft_group) return ucall_status_already_exists_k;
        auto group = allocate_unique<raft_group>(server.allocator, server.allocator);
        if (!group) return ucall_status_out_of_memory_k;
        group->server = &server;
        group->event_loop = &event_loop;
        group->api = &raft_api_k;
        group->security = arguments.security;
        ucall_status_t status = prepare(*group, arguments);
        // The receive and one send per other replica take queue slots, sized before the loop opens.
        std::size_t const slots = arguments.replicas_count;
        if (status == ucall_status_success_k) {
            event_loop.bound_slots += slots;
            status = server_t::grow_queue(event_loop);
            if (status != ucall_status_success_k) event_loop.bound_slots -= slots;
        }
        if (status != ucall_status_success_k) {
            close_unqueued(*group);
            group->log.close();
            return status;
        }
        group->consensus.start(monotonic_ns());
        event_loop.raft_group = group.get();
        *arguments.group = group.release();
        return ucall_status_success_k;
    }

    /** Opens the consensus, replays the log, opens the sockets and derives the pairwise keys. */
    static ucall_status_t prepare(raft_group& group, ucall_raft_init_t const& arguments) noexcept {
        std::uint64_t seeds[2] {};
        if (tunnel::system_entropy_kit_t::fill(std::as_writable_bytes(std::span {seeds})) !=
            tunnel::secure_tunnel_fault_t::none_k)
            return ucall_status_io_k;
        std::uint64_t const seed = seeds[0];
        group.key_epoch = seeds[1];
        if (st::failed(group.received.resize(st::assume_uninitialized, page_bytes_k)) ||
            st::failed(group.links.reserve(arguments.replicas_count)))
            return ucall_status_out_of_memory_k;
        for (std::size_t replica = 0; replica != arguments.replicas_count; ++replica) [[maybe_unused]]
            st::status_t const linked = group.links.emplace_back(st::assume_reserved, group.allocator);
        std::size_t datagram_bytes = page_bytes_k;
        if (ucall_status_t const opened = open_sockets(group, arguments, datagram_bytes);
            opened != ucall_status_success_k)
            return opened;
        if (group.security == ucall_security_noise_kk_k) {
            if (ucall_status_t const keyed = derive_keys(group, arguments); keyed != ucall_status_success_k)
                return keyed;
            datagram_bytes -= crypto_t::tag_size_k;
        }
        auto const replicas = static_cast<std::uint32_t>(arguments.replicas_count);
        // Until a replica answers a probe, its round trip is taken as RFC 6298's initial timeout.
        nanoseconds_t const initial_round_trip = nanoseconds_t {linger_microseconds_k} * 1000;
        if (ucall_status_t const opened = group.consensus.open(
                replicas, static_cast<std::uint32_t>(arguments.replica_id),
                consensus_t::digest_of({arguments.replicas, arguments.replicas_count}), initial_round_trip,
                datagram_bytes, seed);
            opened != ucall_status_success_k)
            return opened;
        vector<char> path {rebound_allocator<char> {group.allocator}};
        if (ucall_status_t const opened = group.log.open(text_view(arguments.directory), path);
            opened != ucall_status_success_k)
            return opened;
        vector<byte_t> bytes {rebound_allocator<byte_t> {group.allocator}};
        std::size_t kept = 0;
        if (ucall_status_t const read = group.log.read(bytes); read != ucall_status_success_k) return read;
        if (ucall_status_t const replayed = group.consensus.replay(bytes, kept); replayed != ucall_status_success_k)
            return replayed;
        if (ucall_status_t const truncated = group.log.truncate(kept); truncated != ucall_status_success_k)
            return truncated;
        return save(group);
    }

    /** The datagram payload @p descriptor's path carries whole: its MTU less the IP and UDP headers
     *  where the system reports one, else the IPv6 minimum's. */
    static std::size_t path_payload_bytes([[maybe_unused]] descriptor_t descriptor,
                                          [[maybe_unused]] int family) noexcept {
#if UCALL_OS_LINUX_
        bool const inet6 = family == AF_INET6;
        std::size_t const headers = inet6 ? udp_ipv6_headers_bytes_k : udp_ipv4_headers_bytes_k;
        int mtu = 0;
        socket_length_t length = sizeof(mtu);
        if (getsockopt(static_cast<int>(descriptor), inet6 ? IPPROTO_IPV6 : IPPROTO_IP, inet6 ? IPV6_MTU : IP_MTU, &mtu,
                       &length) == 0 &&
            mtu > static_cast<int>(headers))
            return static_cast<std::size_t>(mtu) - headers;
#endif
        return udp_minimum_payload_bytes_k;
    }

    /** Resolves @p replica's address into @p address, the first datagram address it names. */
    static ucall_status_t resolve(raft_group& group, ucall_bytes_view_t replica, sockaddr_storage& address,
                                  socket_length_t& length) noexcept {
        vector<char> host {rebound_allocator<char> {group.allocator}}, service {host.get_allocator()};
        if (ucall_status_t const split = formatting_t::split_address(text_view(replica), host, service);
            split != ucall_status_success_k)
            return ucall_status_invalid_argument_k;
        addrinfo hints {};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_DGRAM;
        addrinfo* addresses = nullptr;
        if (getaddrinfo(host.data(), service.data(), &hints, &addresses) != 0 || !addresses)
            return ucall_status_connection_failed_k;
        std::memcpy(&address, addresses->ai_addr, addresses->ai_addrlen);
        length = static_cast<socket_length_t>(addresses->ai_addrlen);
        freeaddrinfo(addresses);
        return ucall_status_success_k;
    }

    /** Binds the receive socket to this replica's address and connects one socket to each other
     *  replica, lowering @p datagram_bytes to what the narrowest path carries whole. */
    static ucall_status_t open_sockets(raft_group& group, ucall_raft_init_t const& arguments,
                                       std::size_t& datagram_bytes) noexcept {
        for (std::size_t replica = 0; replica != arguments.replicas_count; ++replica) {
            sockaddr_storage address {};
            socket_length_t length = 0;
            if (ucall_status_t const resolved = resolve(group, arguments.replicas[replica], address, length);
                resolved != ucall_status_success_k)
                return resolved;
            auto const* named = reinterpret_cast<sockaddr const*>(&address);
            descriptor_t& descriptor = replica == arguments.replica_id ? group.receive_descriptor
                                                                       : group.links[replica].descriptor;
            descriptor = replica == arguments.replica_id ? utilities::datagram_bind(named, length)
                                                         : utilities::datagram_open(named, length);
            if (descriptor < 0) return ucall_status_connection_failed_k;
            if (replica != arguments.replica_id)
                datagram_bytes = fu::min_of(datagram_bytes, path_payload_bytes(descriptor, address.ss_family));
        }
        return ucall_status_success_k;
    }

    /** Agrees with each other replica on a secret from this static key and that replica's, as Noise
     *  KK pairs two known statics, and derives the pair's probe key by HKDF over it, salted by the
     *  replica list's digest. */
    static ucall_status_t derive_keys(raft_group& group, ucall_raft_init_t const& arguments) noexcept {
        span<byte_t const, 32> const own_private {reinterpret_cast<byte_t const*>(*arguments.noise_private_key), 32};
        byte_t own_public[32];
        tunnel::x25519_derive_public<typename crypto_t::x25519_kit_t>(own_public, own_private);
        bool const listed = std::memcmp(own_public, arguments.noise_replica_keys[arguments.replica_id], 32) == 0;
        crypto_t::secure_zero(own_public);
        if (!listed) return ucall_status_invalid_argument_k;
        std::uint64_t const digest = consensus_t::digest_of({arguments.replicas, arguments.replicas_count});
        for (std::size_t replica = 0; replica != arguments.replicas_count; ++replica) {
            if (replica == arguments.replica_id) continue;
            byte_t shared[32];
            byte_t derived[3][crypto_t::hash_size_k];
            span<byte_t const, 32> const replica_public {
                reinterpret_cast<byte_t const*>(arguments.noise_replica_keys[replica]), 32};
            if (!crypto_t::x25519_kit_t::multiply(std::span {shared}, own_private, replica_public)) {
                crypto_t::secure_zero(shared);
                return ucall_status_invalid_argument_k;
            }
            crypto_t::hkdf_sha256(std::as_bytes(std::span {&digest, 1}), shared, 2, derived);
            crypto_t::aes_init(&group.links[replica].probe_key, reinterpret_cast<sz_u8_t const*>(derived[0]), nullptr);
            std::memcpy(group.links[replica].agreement, shared, sizeof(shared));
            crypto_t::secure_zero(shared);
            crypto_t::secure_zero(derived);
        }
        return ucall_status_success_k;
    }

    /** Closes sockets the loop's queue never took. */
    static void close_unqueued(raft_group& group) noexcept {
        if (group.sockets != group_sockets_t::opened_k) return;
        if (group.receive_descriptor >= 0) socket_close(std::exchange(group.receive_descriptor, -1));
        for (replica_link_t& link : group.links)
            if (link.descriptor >= 0) socket_close(std::exchange(link.descriptor, -1));
        group.sockets = group_sockets_t::closed_k;
    }

    /** Hands the sockets to the loop's queue and arms the receive, on the loop's first round. */
    static void queue_sockets(raft_group& group) noexcept {
        auto& queue = group.event_loop->queue;
        group.sockets = group_sockets_t::queued_k;
        group.receive_descriptor = queue.import_socket(group.receive_descriptor);
        for (replica_link_t& link : group.links)
            if (link.descriptor >= 0) link.descriptor = queue.import_socket(link.descriptor);
        bool imported = group.receive_descriptor >= 0;
        for (std::uint32_t replica = 0; replica != group.links.size(); ++replica)
            imported &= replica == group.consensus.self || group.links[replica].descriptor >= 0;
        if (!imported) {
            group.failure = ucall_status_io_k;
            return;
        }
        receive(group);
    }

    /** Lets go of the log and finishes every proposal, leaving the sockets to the loop. */
    static void release(raft_group& group) noexcept {
        for (proposal_t const& proposal : group.proposals) finish(proposal, ucall_status_connection_closed_k, 0);
        group.proposals.clear();
        group.held.clear();
        group.log.close();
        close_unqueued(group);
        // Sockets the queue never took are closed, so the loop holds nothing of the group.
        if (group.sockets == group_sockets_t::closed_k && group.event_loop->raft_group == &group)
            group.event_loop->raft_group = nullptr;
    }

    /** Releases @p group under its loop's polling claim, which a callback of the loop holds
     *  already, so no round of the loop runs into what it lets go. */
    static void release_claimed(raft_group& group) noexcept {
        auto claim = atomic_ref<polling_thread_t> {group.event_loop->polling_thread};
        bool const polling = is_current_thread(claim.load(std::memory_order_acquire));
        for (polling_thread_t idle {};
             !polling && !claim.compare_exchange_strong(idle, current_polling_thread(), std::memory_order_acq_rel,
                                                        std::memory_order_acquire);
             idle = {})
            fu::standard_yield_t {}(group.event_loop->polling_thread, polling_thread_t {}, std::size_t {0});
        release(group);
        if (!polling) claim.store({}, std::memory_order_release);
    }
    static void group_close(ucall_raft_group_t handle) noexcept {
        auto& group = *static_cast<raft_group*>(handle);
        if (!group.lifetime.template close<waiter_t, atomic_ref>()) return;
        release_claimed(group);
        group.lifetime.template settle<waiter_t, atomic_ref>();
    }

    /** Deletes the group, or leaves it to its loop while that loop still holds its sockets. */
    static void group_free(ucall_raft_group_t handle) noexcept {
        if (!handle) return;
        auto& group = *static_cast<raft_group*>(handle);
        if (group.lifetime.template close<waiter_t, atomic_ref>()) release_claimed(group);
        auto claim = atomic_ref<polling_thread_t> {group.event_loop->polling_thread};
        bool const polling = is_current_thread(claim.load(std::memory_order_acquire));
        for (polling_thread_t idle {};
             !polling && !claim.compare_exchange_strong(idle, current_polling_thread(), std::memory_order_acq_rel,
                                                        std::memory_order_acquire);
             idle = {})
            fu::standard_yield_t {}(group.event_loop->polling_thread, polling_thread_t {}, std::size_t {0});
        bool const hosted = group.event_loop->raft_group == &group;
        if (hosted) group.ownership = group_ownership_t::retiring_k;
        if (!polling) claim.store({}, std::memory_order_release);
        if (!hosted) allocator_delete<raft_group, allocator_t> {group.allocator}(&group);
    }

    /** Closes the queued sockets of a closed group on its loop's thread, and once no operation of
     *  it remains in the queue, lets the loop forget it, deleting it when its owner freed it. */
    static void retire(raft_group& group) noexcept {
        auto& queue = group.event_loop->queue;
        if (group.sockets == group_sockets_t::queued_k) {
            group.sockets = group_sockets_t::closed_k;
            if (group.receive_descriptor >= 0) [[maybe_unused]]
                int const closed = queue.close_socket(std::exchange(group.receive_descriptor, -1));
            for (replica_link_t& link : group.links)
                if (link.descriptor >= 0) [[maybe_unused]]
                    int const closed = queue.close_socket(std::exchange(link.descriptor, -1));
        }
        if (group.receive_operation != datagram_operation_t::idle_k) return;
        for (replica_link_t const& link : group.links)
            if (link.send_operation != datagram_operation_t::idle_k) return;
        group.event_loop->raft_group = nullptr;
        if (group.ownership == group_ownership_t::retiring_k)
            allocator_delete<raft_group, allocator_t> {group.allocator}(&group);
    }

    /** Deletes a group its owner freed once the loop's queue stopped, which holds nothing of it. */
    static void forget(event_loop_t& event_loop) noexcept {
        raft_group* hosted = event_loop.raft_group;
        if (!hosted || hosted->ownership != group_ownership_t::retiring_k) return;
        event_loop.raft_group = nullptr;
        allocator_delete<raft_group, allocator_t> {hosted->allocator}(hosted);
    }

#pragma endregion Lifecycle

#pragma region Datagrams

    /** Arms the read of the next datagram. */
    static void receive(raft_group& group) noexcept {
        group.receive_request = {.operation = io_operation_t::read_k,
                                 .descriptor = group.receive_descriptor,
                                 .data = group.received.data(),
                                 .length = group.received.size(),
                                 .context = &group};
        group.receive_operation = datagram_operation_t::submitted_k;
        group.event_loop->queue.submit(group.receive_request);
    }

    /** The 12-byte nonce of a data datagram from @p sender with @p sequence, unique under a pair's
     *  data key, as each side numbers its own datagrams from zero under each key. */
    static void nonce_of(std::uint32_t sender, sequence_t sequence, byte_t (&nonce)[12]) noexcept {
        std::memcpy(nonce, &sender, sizeof(sender));
        std::memcpy(nonce + sizeof(sender), &sequence, sizeof(sequence));
    }

    /** Derives the data key of the pair with @p replica by HKDF over their agreement, salted by the
     *  replica list's digest, and both key epochs in replica order, so a restart of either replica
     *  yields a key no earlier datagram used. This replica's sequences count on, so a key that
     *  recurs, as a rolled-back key epoch would make it, never meets a nonce twice; the replica's
     *  own start over with its key epoch, so the replay window empties. */
    static void rekey(raft_group& group, std::uint32_t replica) noexcept {
        replica_link_t& link = group.links[replica];
        bool const first = group.consensus.self < replica;
        key_epoch_t const key_epochs[2] {first ? group.key_epoch : link.replica_key_epoch,
                                         first ? link.replica_key_epoch : group.key_epoch};
        byte_t material[sizeof(link.agreement) + sizeof(key_epochs)];
        std::memcpy(material, link.agreement, sizeof(link.agreement));
        std::memcpy(material + sizeof(link.agreement), key_epochs, sizeof(key_epochs));
        byte_t derived[3][crypto_t::hash_size_k];
        crypto_t::hkdf_sha256(std::as_bytes(std::span {&group.consensus.group_digest, 1}), material, 2, derived);
        crypto_t::aes_init(&link.data_key, reinterpret_cast<sz_u8_t const*>(derived[0]), nullptr);
        crypto_t::secure_zero(material);
        crypto_t::secure_zero(derived);
        link.latest_sequence = 0;
        link.accepted_window = 0;
        link.data_keying = pair_key_t::keyed_k;
    }

    static bool probing(message_kind_t kind) noexcept {
        return kind == message_kind_t::probe_k || kind == message_kind_t::probe_answer_k;
    }

    /** Secures @c composed in place for @p link: a probe under the pair's probe key behind a random
     *  nonce it carries, data under the data key with the nonce of its sender and sequence. */
    static bool secure(raft_group& group, replica_link_t& link, message_kind_t kind, sequence_t sequence) noexcept {
        vector<byte_t>& datagram = group.composed;
        bool const probe = probing(kind);
        std::size_t const head = sizeof(datagram_header_t) + (probe ? crypto_t::nonce_size_k : 0);
        std::size_t const body = datagram.size() - sizeof(datagram_header_t);
        if (st::failed(datagram.resize(st::assume_uninitialized, head + body + crypto_t::tag_size_k))) return false;
        byte_t nonce[crypto_t::nonce_size_k];
        if (probe) {
            std::memmove(datagram.data() + head, datagram.data() + sizeof(datagram_header_t), body);
            // Probes are rare, one per replica each broadcast time while unmeasured or unkeyed, far
            // below the 2^32 random nonces NIST SP 800-38D allows one key.
            if (tunnel::system_entropy_kit_t::fill(nonce) != tunnel::secure_tunnel_fault_t::none_k) return false;
            std::memcpy(datagram.data() + sizeof(datagram_header_t), nonce, sizeof(nonce));
        }
        else nonce_of(group.consensus.self, sequence, nonce);
        crypto_t::aes_encrypt(probe ? &link.probe_key : &link.data_key, reinterpret_cast<sz_u8_t const*>(nonce),
                              reinterpret_cast<sz_cptr_t>(datagram.data()), sizeof(datagram_header_t),
                              reinterpret_cast<sz_cptr_t>(datagram.data() + head), body,
                              reinterpret_cast<sz_ptr_t>(datagram.data() + head),
                              reinterpret_cast<sz_u8_t*>(datagram.data() + head + body), nullptr);
        return true;
    }

    /** Stamps the pair's next sequence on @c composed, secures it for @p replica under KK, and
     *  sends it or queues it behind the send in flight; a request keeps its sequence for the
     *  answer's echo. A data datagram waits for the pair's key, from the next probe's answer. */
    static void send(raft_group& group, std::uint32_t replica, nanoseconds_t now) noexcept {
        replica_link_t& link = group.links[replica];
        vector<byte_t>& datagram = group.composed;
        message_kind_t sent_kind;
        std::memcpy(&sent_kind, datagram.data() + offsetof(datagram_header_t, kind), sizeof(sent_kind));
        bool const secured = group.security == ucall_security_noise_kk_k;
        if (secured && !probing(sent_kind) && link.data_keying != pair_key_t::keyed_k) return;
        sequence_t const sequence = link.next_sequence++;
        std::memcpy(datagram.data() + offsetof(datagram_header_t, sequence), &sequence, sizeof(sequence));
        bool const request = sent_kind == message_kind_t::probe_k || sent_kind == message_kind_t::pre_vote_k ||
                             sent_kind == message_kind_t::vote_k || sent_kind == message_kind_t::append_k;
        // A vote or an entry is synced before it is answered, so it would time the log.
        bool const synced = sent_kind == message_kind_t::vote_k ||
                            (sent_kind == message_kind_t::append_k &&
                             datagram.size() != sizeof(datagram_header_t) + raft::append_head_bytes_k);
        if (request) {
            link.request_sequence = sequence;
            link.request_sent = synced ? 0 : now;
        }
        if (secured && !secure(group, link, sent_kind, sequence)) return;
        if (link.send_operation != datagram_operation_t::idle_k) {
            auto const length = static_cast<std::uint32_t>(datagram.size());
            [[maybe_unused]] bool const queued = raft::append_value(link.queued, length) &&
                                                 raft::append_bytes(link.queued, datagram);
            return;
        }
        link.sending.clear();
        if (!raft::append_bytes(link.sending, datagram)) return;
        submit_send(group, link);
    }
    static void submit_send(raft_group& group, replica_link_t& link) noexcept {
        link.send_request = {.operation = io_operation_t::send_k,
                             .descriptor = link.descriptor,
                             .data = link.sending.data(),
                             .length = link.sending.size(),
                             .context = &group};
        link.send_operation = datagram_operation_t::submitted_k;
        group.event_loop->queue.submit(link.send_request);
    }

    /** Whether @p completion is of a request of the group @p event_loop hosts. */
    static bool owns(event_loop_t const& event_loop, io_completion_t const& completion) noexcept {
        return event_loop.raft_group && completion.request->context == event_loop.raft_group;
    }

    /** Takes one completion of the hosted group's sockets: a datagram read, or a send done, after
     *  which the next queued datagram goes. */
    static void complete(event_loop_t& event_loop, io_completion_t const& completion) noexcept {
        raft_group& group = *event_loop.raft_group;
        event_loop.queue.release(completion);
        nanoseconds_t const now = monotonic_ns();
        if (completion.request == &group.receive_request) {
            group.receive_operation = datagram_operation_t::idle_k;
            if (group.sockets != group_sockets_t::queued_k) return;
            if (completion.result > 0 && serving(group))
                take_datagram(group, {group.received.data(), static_cast<std::size_t>(completion.result)}, now);
            return receive(group);
        }
        for (replica_link_t& link : group.links) {
            if (completion.request != &link.send_request) continue;
            // An earlier datagram's port unreachable error refuses the next send and clears,
            // leaving that send's datagram unsent, so the same request goes again, at most once.
            if (completion.result == -ECONNREFUSED && group.sockets == group_sockets_t::queued_k &&
                link.send_operation == datagram_operation_t::submitted_k) {
                link.send_operation = datagram_operation_t::resubmitted_k;
                return event_loop.queue.submit(link.send_request);
            }
            link.send_operation = datagram_operation_t::idle_k;
            if (group.sockets != group_sockets_t::queued_k || link.queued.empty()) return;
            std::uint32_t length;
            std::memcpy(&length, link.queued.data(), sizeof(length));
            link.sending.clear();
            if (!raft::append_bytes(link.sending, {link.queued.data() + sizeof(length), length})) return;
            link.queued.erase(0, sizeof(length) + length);
            return submit_send(group, link);
        }
    }

    /** Whether @p sequence from @p link's replica is unseen within the replay window, marking it;
     *  an empty window, as each data key starts with, takes any. */
    static bool fresh(replica_link_t& link, sequence_t sequence) noexcept {
        if (!link.accepted_window || sequence > link.latest_sequence) {
            std::uint64_t const shift = link.accepted_window ? sequence - link.latest_sequence : replay_window_k;
            link.accepted_window = (shift >= replay_window_k ? 0 : link.accepted_window << shift) | 1;
            link.latest_sequence = sequence;
            return true;
        }
        std::uint64_t const behind = link.latest_sequence - sequence;
        if (behind >= replay_window_k || (link.accepted_window >> behind) & 1) return false;
        link.accepted_window |= std::uint64_t {1} << behind;
        return true;
    }

    /** Opens, checks and dispatches one received datagram; anything foreign, forged, replayed or
     *  malformed is dropped, as UDP may deliver anything. */
    static void take_datagram(raft_group& group, span<byte_t> datagram, nanoseconds_t now) noexcept {
        consensus_t& consensus = group.consensus;
        if (datagram.size() < sizeof(datagram_header_t)) return;
        datagram_header_t header;
        std::memcpy(&header, datagram.data(), sizeof(header));
        if (header.digest != consensus.group_digest || header.sender >= consensus.replicas_count ||
            header.sender == consensus.self)
            return;
        if (group.security == ucall_security_noise_kk_k && !open(group, header, datagram, now)) return;
        span<byte_t const> const opened {datagram};
        if (probing(header.kind)) return take_probe(group, header, opened, now);
        ucall_status_t status = ucall_status_success_k;
        verdict_t verdict = verdict_t::malformed_k;
        switch (header.kind) {
        case message_kind_t::pre_vote_k:
        case message_kind_t::vote_k: verdict = consensus.answer_vote(opened, now, group.composed, status); break;
        case message_kind_t::append_k: verdict = consensus.answer_append(opened, now, group.composed, status); break;
        case message_kind_t::pre_vote_answer_k:
        case message_kind_t::vote_answer_k: status = consensus.take_vote(opened, now); break;
        case message_kind_t::append_answer_k: status = consensus.take_append(opened, now); break;
        case message_kind_t::propose_k: return take_proposal(group, header, opened, now);
        case message_kind_t::propose_answer_k: return take_proposal_answer(group, opened, now);
        case message_kind_t::probe_k:
        case message_kind_t::probe_answer_k: return;
        }
        if (status == ucall_status_malformed_k) return;
        if (header.kind == message_kind_t::pre_vote_answer_k || header.kind == message_kind_t::vote_answer_k ||
            header.kind == message_kind_t::append_answer_k)
            time_round_trip(group, header.sender, opened, now);
        // An answer leaves only once what it promises is durable.
        if (save(group, status) != ucall_status_success_k || verdict != verdict_t::answered_k) return;
        send(group, header.sender, now);
    }

    /** Times the round trip to @p replica that @p answer closes, once it decoded, when it echoes
     *  the latest request's sequence, as every answer does first; a malformed one moves nothing. */
    static void time_round_trip(raft_group& group, std::uint32_t replica, span<byte_t const> answer,
                                nanoseconds_t now) noexcept {
        replica_link_t& link = group.links[replica];
        sequence_t echoed;
        std::memcpy(&echoed, answer.data() + sizeof(datagram_header_t), sizeof(echoed));
        if (echoed != link.request_sequence || !link.request_sent) return;
        group.consensus.sample_round_trip(replica, now - link.request_sent, now);
        link.request_sent = 0;
        link.probe_interval = 0;
    }

    /** Opens @p datagram from @p header's sender in place, trimming it to its header and body: a
     *  probe under the pair's probe key and the nonce it carries, data under the data key, fresh in
     *  the replay window. Data the pair cannot open, as after either replica restarted, is dropped
     *  and probes the sender, whose answer names its key epoch and rekeys the pair. */
    static bool open(raft_group& group, datagram_header_t const& header, span<byte_t>& datagram,
                     nanoseconds_t now) noexcept {
        replica_link_t& link = group.links[header.sender];
        bool const probe = probing(header.kind);
        std::size_t const head = sizeof(datagram_header_t) + (probe ? crypto_t::nonce_size_k : 0);
        if (datagram.size() < head + crypto_t::tag_size_k) return false;
        if (!probe && link.data_keying != pair_key_t::keyed_k) {
            reprobe(group, header.sender, now);
            return false;
        }
        std::size_t const body = datagram.size() - head - crypto_t::tag_size_k;
        byte_t nonce[crypto_t::nonce_size_k];
        if (probe) std::memcpy(nonce, datagram.data() + sizeof(datagram_header_t), sizeof(nonce));
        else nonce_of(header.sender, header.sequence, nonce);
        if (crypto_t::aes_decrypt(probe ? &link.probe_key : &link.data_key, reinterpret_cast<sz_u8_t const*>(nonce),
                                  reinterpret_cast<sz_cptr_t>(datagram.data()), sizeof(datagram_header_t),
                                  reinterpret_cast<sz_cptr_t>(datagram.data() + head), body,
                                  reinterpret_cast<sz_ptr_t>(datagram.data() + head),
                                  reinterpret_cast<sz_u8_t const*>(datagram.data() + head + body),
                                  nullptr) != sz_success_k) {
            if (!probe) reprobe(group, header.sender, now);
            return false;
        }
        if (!probe && !fresh(link, header.sequence)) return false;
        if (probe) std::memmove(datagram.data() + sizeof(datagram_header_t), datagram.data() + head, body);
        datagram = datagram.first(sizeof(datagram_header_t) + body);
        return true;
    }

    /** Sends @p replica a probe naming this replica's key epoch, a fresh random challenge, and the
     *  replica's latest challenge to this one. */
    static void send_probe(raft_group& group, std::uint32_t replica, nanoseconds_t now) noexcept {
        consensus_t const& consensus = group.consensus;
        replica_link_t& link = group.links[replica];
        if (tunnel::system_entropy_kit_t::fill(std::as_writable_bytes(std::span {&link.challenge, 1})) !=
            tunnel::secure_tunnel_fault_t::none_k)
            return;
        // Zero echoes no challenge, so no drawn challenge may be zero.
        link.challenge |= 1;
        if (!consensus.begin_datagram(group.composed, message_kind_t::probe_k, consensus.term) ||
            !raft::append_value(group.composed, group.key_epoch) ||
            !raft::append_value(group.composed, link.challenge) ||
            !raft::append_value(group.composed, link.replica_challenge))
            return;
        send(group, replica, now);
        // Each probe left unanswered doubles the wait for the next, as RFC 6298 backs off a
        // retransmission, so a path slower than the initial timeout still answers one.
        link.probe_interval = link.probe_interval ? 2 * link.probe_interval : consensus.broadcast_time();
        link.probe_due = now + link.probe_interval;
    }

    /** Probes @p replica at once, unless the wait after its last probe is still running. */
    static void reprobe(raft_group& group, std::uint32_t replica, nanoseconds_t now) noexcept {
        if (now >= group.links[replica].probe_due) send_probe(group, replica, now);
    }

    /** Takes @p key_epoch from @p replica when @p echo answers this replica's latest challenge to
     *  it, rekeying the pair under KK when the key epoch differs, and answers whether it was fresh;
     *  a stale or unsolicited key epoch, as a replayed probe names, moves nothing. */
    static bool take_key_epoch(raft_group& group, std::uint32_t replica, key_epoch_t key_epoch,
                               std::uint64_t echo) noexcept {
        replica_link_t& link = group.links[replica];
        if (!echo || echo != link.challenge) return false;
        bool const changed = link.data_keying != pair_key_t::keyed_k || key_epoch != link.replica_key_epoch;
        link.replica_key_epoch = key_epoch;
        if (changed && group.security == ucall_security_noise_kk_k) rekey(group, replica);
        return true;
    }

    /** Takes a probe or its answer: a fresh one, echoing this replica's latest challenge, names the
     *  key epoch that rekeys the pair, and a stale one sends a challenge back instead. A probe is
     *  answered with this replica's key epoch and challenge, its sequence, which times the round
     *  trip, and its challenge, which makes the answer fresh for its sender. */
    static void take_probe(raft_group& group, datagram_header_t const& header, span<byte_t const> datagram,
                           nanoseconds_t now) noexcept {
        consensus_t const& consensus = group.consensus;
        replica_link_t& link = group.links[header.sender];
        bool const answer = header.kind == message_kind_t::probe_answer_k;
        raft::byte_reader_t reader {datagram.subspan(sizeof(datagram_header_t))};
        if (answer) [[maybe_unused]]
            sequence_t const echoed = reader.take<sequence_t>();
        key_epoch_t const key_epoch = reader.take<key_epoch_t>();
        std::uint64_t const challenge = reader.take<std::uint64_t>();
        std::uint64_t const echo = reader.take<std::uint64_t>();
        if (!reader.finished() || (!answer && !challenge)) return;
        if (challenge) link.replica_challenge = challenge;
        pair_key_t const keying = link.data_keying;
        if (!take_key_epoch(group, header.sender, key_epoch, echo)) reprobe(group, header.sender, now);
        if (answer) time_round_trip(group, header.sender, datagram, now);
        // A pair keyed here for the first time probes back at once, echoing the other replica's
        // challenge, which keys its side too when its own probes went out before this one listened.
        if (keying == pair_key_t::unkeyed_k && link.data_keying == pair_key_t::keyed_k)
            send_probe(group, header.sender, now);
        if (answer) return;
        if (!consensus.begin_datagram(group.composed, message_kind_t::probe_answer_k, consensus.term) ||
            !raft::append_value(group.composed, header.sequence) ||
            !raft::append_value(group.composed, group.key_epoch) ||
            !raft::append_value(group.composed, link.challenge) || !raft::append_value(group.composed, challenge))
            return;
        send(group, header.sender, now);
    }

    /** Appends a proposal a follower forwarded, as the leader, answering at once once its entry
     *  committed, and otherwise holding it until it does. */
    static void take_proposal(raft_group& group, datagram_header_t const& header, span<byte_t const> datagram,
                              nanoseconds_t now) noexcept {
        consensus_t& consensus = group.consensus;
        raft::byte_reader_t reader {datagram.subspan(sizeof(datagram_header_t))};
        span<byte_t const> const id_bytes = reader.take_bytes(std::tuple_size_v<proposal_id_t>);
        if (!reader.intact()) return;
        proposal_id_t id;
        std::memcpy(id.data(), id_bytes.data(), id.size());
        if (id == proposal_id_t {}) return;
        span<byte_t const> const command = reader.bytes.subspan(reader.offset);
        generation_t generation = 0;
        ucall_status_t const proposed = consensus.role == role_t::leader_k ? consensus.propose(id, command, generation)
                                                                           : ucall_status_not_found_k;
        if (proposed == ucall_status_already_exists_k)
            return answer_proposal(group, header.sender, id, 0, proposal_verdict_t::conflicting_k, now);
        if (proposed != ucall_status_success_k) {
            if (proposed != ucall_status_not_found_k) [[maybe_unused]]
                ucall_status_t const saved = save(group, proposed);
            return answer_proposal(group, header.sender, id, 0, proposal_verdict_t::not_leading_k, now);
        }
        // The round's sync covers the entry before an append of it leaves or this replica counts.
        if (generation <= consensus.commit)
            return answer_proposal(group, header.sender, id, generation, proposal_verdict_t::committed_k, now);
        [[maybe_unused]] st::status_t const listed = group.held.push_back({header.sender, id, generation});
    }
    static void answer_proposal(raft_group& group, std::uint32_t replica, proposal_id_t const& id,
                                generation_t generation, proposal_verdict_t verdict, nanoseconds_t now) noexcept {
        consensus_t const& consensus = group.consensus;
        if (!consensus.begin_datagram(group.composed, message_kind_t::propose_answer_k, consensus.term) ||
            !raft::append_bytes(group.composed, id) || !raft::append_value(group.composed, generation) ||
            !raft::append_value(group.composed, verdict))
            return;
        send(group, replica, now);
    }

    /** Takes the leader's answer to a forwarded proposal: its generation, a refusal of its ID, or
     *  a replica that does not lead, which the proposal's due tries again. */
    static void take_proposal_answer(raft_group& group, span<byte_t const> datagram, nanoseconds_t now) noexcept {
        raft::byte_reader_t reader {datagram.subspan(sizeof(datagram_header_t))};
        span<byte_t const> const id_bytes = reader.take_bytes(std::tuple_size_v<proposal_id_t>);
        generation_t const generation = reader.take<generation_t>();
        proposal_verdict_t const verdict = reader.take<proposal_verdict_t>();
        if (!reader.finished()) return;
        proposal_id_t id;
        std::memcpy(id.data(), id_bytes.data(), id.size());
        std::size_t index = 0;
        // Only a forwarded proposal takes the answer, as a duplicate of it may wait to go next.
        while (index != group.proposals.size() && (group.proposals[index].phase != proposal_phase_t::forwarded_k ||
                                                   group.proposals[index].proposal_id != id))
            ++index;
        if (index == group.proposals.size()) return;
        proposal_t& proposal = group.proposals[index];
        if (verdict == proposal_verdict_t::committed_k) {
            proposal.generation = generation;
            proposal.phase = proposal_phase_t::appended_k;
            return;
        }
        if (verdict == proposal_verdict_t::conflicting_k) {
            finish(proposal, ucall_status_already_exists_k, 0);
            group.proposals.erase(index);
            return;
        }
        proposal.phase = proposal_phase_t::forwarding_k;
        proposal.due = now + group.consensus.broadcast_time();
    }

#pragma endregion Datagrams

#pragma region Progress

    /** Finishes @p proposal with @p status at @p generation, on its own outcome. */
    static void finish(proposal_t const& proposal, ucall_status_t status, generation_t generation) noexcept {
        *proposal.committed_generation = generation;
        publish<atomic_ref>(proposal.outcome, status);
    }

    /** Advances the group on its loop's thread: queues its sockets on the first round, runs the
     *  clock, probes unmeasured replicas, finishes what committed and sends what its role sends
     *  now, answering when it next needs a round, or zero. Closed, it closes its sockets here. */
    static nanoseconds_t progress(event_loop_t& event_loop) noexcept {
        raft_group* hosted = event_loop.raft_group;
        if (!hosted) return 0;
        raft_group& group = *hosted;
        if (group.lifetime.template closed<atomic_ref>()) {
            retire(group);
            return 0;
        }
        if (group.sockets == group_sockets_t::opened_k) queue_sockets(group);
        if (!serving(group)) {
            if (group.failure == ucall_status_success_k) return 0;
            for (proposal_t const& proposal : group.proposals) finish(proposal, group.failure, 0);
            group.proposals.clear();
            return 0;
        }
        nanoseconds_t now = monotonic_ns();
        nanoseconds_t due = 0;
        ucall_status_t status = group.consensus.tick(now, due);
        if (status == ucall_status_success_k) status = append_proposals(group);
        if (save(group, status) != ucall_status_success_k) return 0;
        // What leaves now is timed from after the sync.
        now = monotonic_ns();
        probe(group, now, due);
        settle_proposals(group, now, due);
        answer_held(group, now);
        send_requests(group, now);
        return due;
    }

    /** Probes every other replica whose round trip is unmeasured or, under KK, whose key epoch is
     *  unknown, again each broadcast time until it answers. */
    static void probe(raft_group& group, nanoseconds_t now, nanoseconds_t& due) noexcept {
        consensus_t const& consensus = group.consensus;
        bool const secured = group.security == ucall_security_noise_kk_k;
        for (std::uint32_t replica = 0; replica != group.links.size(); ++replica) {
            replica_link_t const& link = group.links[replica];
            if (replica == consensus.self || (consensus.replicas[replica].smoothed_round_trip &&
                                              (!secured || link.data_keying == pair_key_t::keyed_k)))
                continue;
            reprobe(group, replica, now);
            if (!due || link.probe_due < due) due = link.probe_due;
        }
    }

    /** Appends every proposal waiting here while this replica leads, so one sync covers them all
     *  and a burst never holds up the next heartbeat for one sync each. */
    static ucall_status_t append_proposals(raft_group& group) noexcept {
        consensus_t& consensus = group.consensus;
        for (std::size_t index = 0; consensus.role == role_t::leader_k && index != group.proposals.size();) {
            proposal_t& proposal = group.proposals[index];
            if (proposal.phase == proposal_phase_t::appended_k) {
                ++index;
                continue;
            }
            ucall_status_t const proposed = consensus.propose(
                proposal.proposal_id, {reinterpret_cast<byte_t const*>(proposal.command.data), proposal.command.length},
                proposal.generation);
            // Another replica appended the ID with another command since it was accepted here.
            if (proposed == ucall_status_already_exists_k) {
                finish(proposal, ucall_status_already_exists_k, 0);
                group.proposals.erase(index);
                continue;
            }
            if (proposed != ucall_status_success_k) return proposed;
            proposal.phase = proposal_phase_t::appended_k;
            ++index;
        }
        return ucall_status_success_k;
    }

    /** Finishes proposals whose entries committed, and forwards one at a time to a known leader,
     *  again where the forwarding was lost or a new leader replaced the entry. */
    static void settle_proposals(raft_group& group, nanoseconds_t now, nanoseconds_t& due) noexcept {
        consensus_t const& consensus = group.consensus;
        bool forwarding = false;
        for (std::size_t index = 0; index != group.proposals.size();) {
            proposal_t& proposal = group.proposals[index];
            if (proposal.phase == proposal_phase_t::forwarded_k && now >= proposal.due)
                proposal.phase = proposal_phase_t::forwarding_k;
            // A follower may already hold it from its leader.
            if (proposal.phase == proposal_phase_t::forwarding_k) {
                proposal.generation = consensus.find(proposal.proposal_id);
                if (proposal.generation) proposal.phase = proposal_phase_t::appended_k;
            }
            // An entry a new leader replaced sends its proposal forwarding again, while one this
            // log has yet to receive is waited for.
            if (proposal.phase == proposal_phase_t::appended_k && proposal.generation <= consensus.last_generation() &&
                consensus.proposal_id_at(proposal.generation) != proposal.proposal_id)
                proposal.phase = proposal_phase_t::forwarding_k;
            if (proposal.phase == proposal_phase_t::appended_k && proposal.generation <= consensus.commit) {
                finish(proposal, ucall_status_success_k, proposal.generation);
                group.proposals.erase(index);
                continue;
            }
            forwarding |= proposal.phase == proposal_phase_t::forwarded_k;
            if (proposal.phase == proposal_phase_t::forwarding_k && !forwarding && now >= proposal.due &&
                consensus.role == role_t::follower_k && consensus.leader != raft::no_replica_k)
                forwarding = forward(group, proposal, now);
            if (proposal.phase != proposal_phase_t::appended_k && proposal.due > now && (!due || proposal.due < due))
                due = proposal.due;
            ++index;
        }
    }

    /** Sends @p proposal to the leader, counting it lost after a broadcast time unanswered, as a
     *  vote request is. */
    static bool forward(raft_group& group, proposal_t& proposal, nanoseconds_t now) noexcept {
        consensus_t const& consensus = group.consensus;
        if (!consensus.begin_datagram(group.composed, message_kind_t::propose_k, consensus.term) ||
            !raft::append_bytes(group.composed, proposal.proposal_id) ||
            !raft::append_bytes(group.composed,
                                {reinterpret_cast<byte_t const*>(proposal.command.data), proposal.command.length}))
            return false;
        send(group, consensus.leader, now);
        proposal.phase = proposal_phase_t::forwarded_k;
        proposal.due = now + consensus.broadcast_time();
        return true;
    }

    /** Answers held proposals whose entries committed, and all of them once this replica stops
     *  leading, so their followers try the next leader. */
    static void answer_held(raft_group& group, nanoseconds_t now) noexcept {
        consensus_t const& consensus = group.consensus;
        for (std::size_t index = 0; index != group.held.size();) {
            held_proposal_t const propose = group.held[index];
            bool const leading = consensus.role == role_t::leader_k;
            if (leading && propose.generation > consensus.commit) {
                ++index;
                continue;
            }
            group.held.erase(index);
            answer_proposal(group, propose.replica, propose.proposal_id, leading ? propose.generation : 0,
                            leading ? proposal_verdict_t::committed_k : proposal_verdict_t::not_leading_k, now);
        }
    }

    /** Sends every other replica what this replica's role asks of it now: appends as a leader,
     *  pre-votes or votes while campaigning. */
    static void send_requests(raft_group& group, nanoseconds_t now) noexcept {
        consensus_t& consensus = group.consensus;
        for (std::uint32_t replica = 0; replica != group.links.size(); ++replica) {
            if (replica == consensus.self) continue;
            bool const composed = consensus.role == role_t::leader_k
                                      ? consensus.compose_append(replica, now, group.composed)
                                      : consensus.compose_vote_request(replica, now, group.composed);
            if (composed) send(group, replica, now);
        }
    }

#pragma endregion Progress

#pragma region Verbs

    static void group_propose(ucall_raft_propose_t* arguments) noexcept {
        if (arguments->generation) *arguments->generation = 0;
        auto& group = *static_cast<raft_group*>(arguments->group);
        lifetime_call_t const call {group.lifetime};
        if (!call.entered() || server_of(group).lifetime.template closed<atomic_ref>())
            return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        if (!arguments->proposal_id || !arguments->generation || !http_t::valid_view(arguments->command))
            return publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
        // A replica whose log failed to sync stopped, and answers why.
        if (group.failure != ucall_status_success_k) return publish<atomic_ref>(arguments->outcome, group.failure);
        proposal_id_t id;
        std::memcpy(id.data(), *arguments->proposal_id, id.size());
        // Each leader's empty entry carries the zero ID, and a command travels in one datagram.
        if (id == proposal_id_t {} || arguments->command.length > group.consensus.max_command_bytes())
            return publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
        proposal_t proposal {};
        proposal.outcome = arguments->outcome;
        proposal.committed_generation = arguments->generation;
        proposal.command = arguments->command;
        proposal.proposal_id = id;
        if (generation_t const found = group.consensus.find(proposal.proposal_id); found) {
            span<byte_t const> const existing = group.consensus.command_at(found);
            if (existing.size() != proposal.command.length ||
                (existing.size() && std::memcmp(existing.data(), proposal.command.data, existing.size()) != 0))
                return publish<atomic_ref>(arguments->outcome, ucall_status_already_exists_k);
        }
        if (st::failed(group.proposals.push_back(std::move(proposal))))
            return publish<atomic_ref>(arguments->outcome, ucall_status_out_of_memory_k);
        publish<atomic_ref>(arguments->outcome, ucall_status_deferred_k);
    }

    static void group_take_committed(ucall_raft_take_committed_t* arguments) noexcept {
        if (arguments->count) *arguments->count = 0;
        auto& group = *static_cast<raft_group*>(arguments->group);
        lifetime_call_t const call {group.lifetime};
        if (!call.entered()) return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        if (!arguments->count || (arguments->capacity && !arguments->entries))
            return publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
        consensus_t const& consensus = group.consensus;
        std::size_t written = 0;
        for (; written != arguments->capacity && group.taken_generation < consensus.commit; ++group.taken_generation) {
            generation_t const generation = group.taken_generation + 1;
            if (consensus.is_empty_entry(generation)) continue;
            ucall_raft_entry_t& entry = arguments->entries[written++];
            span<byte_t const> const command = consensus.command_at(generation);
            entry.generation = generation;
            entry.command = {reinterpret_cast<ucall_byte_t const*>(command.data()), command.size()};
            proposal_id_t const id = consensus.proposal_id_at(generation);
            std::memcpy(entry.proposal_id, id.data(), id.size());
        }
        *arguments->count = written;
        publish<atomic_ref>(arguments->outcome, ucall_status_success_k);
    }

    static void group_describe(ucall_raft_describe_t* arguments) noexcept {
        auto& group = *static_cast<raft_group*>(arguments->group);
        lifetime_call_t const call {group.lifetime};
        if (!call.entered()) return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        if (!arguments->description) return publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
        consensus_t const& consensus = group.consensus;
        *arguments->description = {
            .term = consensus.term,
            .role = static_cast<ucall_raft_role_t>(consensus.role),
            .leader = consensus.leader,
            .last_generation = consensus.last_generation(),
            .committed_generation = consensus.commit,
            .broadcast_microseconds = consensus.broadcast_time() / 1000,
        };
        publish<atomic_ref>(arguments->outcome, ucall_status_success_k);
    }

#pragma endregion Verbs

    /** The C entry points every group handle dispatches through. */
    inline static ucall_raft_group_handle_t::api_t const raft_api_k {&group_free, &group_close, &group_propose,
                                                                     &group_take_committed, &group_describe};
};

} // namespace unum::ucall::network
