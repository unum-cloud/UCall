/**
 *  @file include/ucall/network/types.hpp
 *  @author Ash Vardanian
 *  @date October 19, 2026
 *  @brief The handles the C faces cast to, and the stages, limits and segment records a network
 *      shares across its files.
 */
#pragma once

#include <forkunion/locks.hpp> // `lifetime_t`

#include "ucall/io/types.hpp"        // `close_mode_t`, `listing_t`
#include "ucall/utilities/types.hpp" // `byte_t`, `span`

namespace fu = ashvardanian::forkunion;

struct ucall_received_http_request_handle_t {};
struct ucall_http_batch_endpoint_handle_t {};

struct ucall_server_handle_t {
    ucall_server_handle_t() noexcept = default;
    ucall_server_handle_t(ucall_server_handle_t const&) = delete;
    ucall_server_handle_t& operator=(ucall_server_handle_t const&) = delete;
    ucall_server_handle_t(ucall_server_handle_t&&) = delete;
    ucall_server_handle_t& operator=(ucall_server_handle_t&&) = delete;

    /** Stopping runs on any thread, so it touches only this CPU-independent word. */
    std::uint32_t stage {};

    /** Counts each open event loop for its life and each statistics read, registration and bind
     *  while inside; closed by the first close, after which those refuse and loops never open. */
    fu::lifetime_t lifetime {};

    /** A number no other server of this process was given, which bindings stamp requests with, so a
     *  verb naming another server is refused before it touches the request. */
    std::uint64_t identity {};

    /** The options as initialization resolved them, which @c ucall_server_options() answers. */
    ucall_server_options_t const* options {};

    /** The server verbs of one network instantiation, which the exported functions forward to. */
    struct api_t {
        void (*free)(ucall_server_t);
        void (*stop)(ucall_server_t);
        void (*close)(ucall_server_t);
        void (*bind_client)(ucall_client_init_t*);
        void (*take_call)(ucall_server_take_call_t*);
        void (*take_calls)(ucall_server_take_calls_t*);
        void (*event_loop_statistics)(ucall_server_event_loop_statistics_t*);
        void (*add_http_endpoint)(ucall_server_add_http_endpoint_t*);
        void (*add_http_pooled_batch_endpoint)(ucall_server_add_http_pooled_batch_endpoint_t*);
        void (*add_http_local_batch_endpoint)(ucall_server_add_http_local_batch_endpoint_t*);
        void (*take_pooled_batch)(ucall_server_take_pooled_batch_t*);
        void (*take_pooled_batches)(ucall_server_take_pooled_batches_t*);
        void (*batch_endpoint_statistics)(ucall_server_batch_endpoint_statistics_t*);
        ucall_verb_t (*request_verb)(ucall_server_t, ucall_received_http_request_t);
        void (*request_path)(ucall_server_request_path_t*);
        std::size_t (*request_path_segments_count)(ucall_server_t, ucall_received_http_request_t);
        void (*request_path_segment)(ucall_server_request_path_segment_t*);
        void (*request_path_parameter)(ucall_server_request_path_parameter_t*);
        void (*request_query_parameter)(ucall_server_request_query_parameter_t*);
        void (*request_header)(ucall_server_request_header_t*);
        std::size_t (*request_fields_count)(ucall_server_t, ucall_received_http_request_t);
        void (*request_field)(ucall_server_request_field_t*);
        void (*request_query)(ucall_server_request_query_t*);
        void (*request_peer)(ucall_server_request_peer_t*);
        void (*request_body)(ucall_server_request_body_t*);
        void (*request_body_chunk)(ucall_server_request_body_chunk_t*);
        std::size_t (*request_parts_count)(ucall_server_t, ucall_received_http_request_t);
        void (*request_part)(ucall_server_request_part_t*);
        void (*reply_content)(ucall_server_reply_content_t*);
        void (*reply_error)(ucall_server_reply_error_t*);
        void (*reply_vectored)(ucall_server_reply_vectored_t*);
        void (*reply_begin)(ucall_server_reply_begin_t*);
        void (*reply_append)(ucall_server_reply_append_t*);
        ucall_status_t (*reply_end)(ucall_server_reply_end_t*);
        ucall_status_t (*release)(ucall_server_t, ucall_received_http_request_t);
        void (*raft_init)(ucall_raft_init_t*);
    };

    /** The verbs of the instantiation that created this server, set once at initialization. */
    api_t const* api {};
};
struct ucall_client_handle_t {
    ucall_client_handle_t() noexcept = default;
    ucall_client_handle_t(ucall_client_handle_t const&) = delete;
    ucall_client_handle_t& operator=(ucall_client_handle_t const&) = delete;
    ucall_client_handle_t(ucall_client_handle_t&&) = delete;
    ucall_client_handle_t& operator=(ucall_client_handle_t&&) = delete;

    /** Counts the client's calls and takes while inside; closed by the first close, after which
     *  they refuse. */
    fu::lifetime_t lifetime {};

    /** The server whose loop drives a bound client, whose close refuses this client's calls and
     *  takes too; null for a client on its own queue. */
    ucall_server_handle_t* server {};

    /** The client verbs of one network instantiation, which the exported functions forward to. */
    struct api_t {
        void (*free)(ucall_client_t);
        void (*close)(ucall_client_t);
        void (*call)(ucall_client_call_t*);
        void (*take_completed)(ucall_client_take_completed_t*);
        void (*take_completed_call)(ucall_client_take_completed_call_t*);
    };

    /** The verbs of the instantiation that created this client, set once at initialization. */
    api_t const* api {};
};
struct ucall_raft_group_handle_t {
    ucall_raft_group_handle_t() noexcept = default;
    ucall_raft_group_handle_t(ucall_raft_group_handle_t const&) = delete;
    ucall_raft_group_handle_t& operator=(ucall_raft_group_handle_t const&) = delete;
    ucall_raft_group_handle_t(ucall_raft_group_handle_t&&) = delete;
    ucall_raft_group_handle_t& operator=(ucall_raft_group_handle_t&&) = delete;

    /** Counts the group's verbs while inside; the first close closes it, and later verbs refuse. */
    fu::lifetime_t lifetime {};

    /** The server whose loop hosts the group, whose close refuses the group's verbs too. */
    ucall_server_handle_t* server {};

    /** The group verbs of one network instantiation, which the exported functions forward to. */
    struct api_t {
        void (*free)(ucall_raft_group_t);
        void (*close)(ucall_raft_group_t);
        void (*propose)(ucall_raft_propose_t*);
        void (*take_committed)(ucall_raft_take_committed_t*);
        void (*describe)(ucall_raft_describe_t*);
    };

    /** The verbs of the instantiation that opened this group, set once at initialization. */
    api_t const* api {};
};

namespace unum::ucall::network {

using io::close_mode_t;
using io::listing_t;
using utilities::byte_t;
using utilities::native_file_t;
using utilities::span;
using server_api_t = ucall_server_handle_t::api_t;
using client_api_t = ucall_client_handle_t::api_t;

/** A call inside a handle's lifetime from its construction to the end of its scope, through the
 *  waiter and reference of the handle's CPU class; refused once the handle is closed. */
template <typename waiter_type_, template <typename> class atomic_ref_template_>
class lifetime_call {
    fu::lifetime_t* lifetime_;

  public:
    explicit lifetime_call(fu::lifetime_t& lifetime) noexcept
        : lifetime_(lifetime.template enter<waiter_type_, atomic_ref_template_>() ? &lifetime : nullptr) {}
    lifetime_call(lifetime_call const&) = delete;
    lifetime_call& operator=(lifetime_call const&) = delete;
    ~lifetime_call() noexcept {
        if (lifetime_) lifetime_->template leave<waiter_type_, atomic_ref_template_>();
    }

    /** Whether the handle was open, so the call may go on. */
    bool entered() const noexcept { return lifetime_ != nullptr; }
};

/** Serving until the first stop, draining the replies in flight after it, and cutting them after
 *  any later stop; the server's @c stage word holds it. */
enum class server_stage_t : std::uint32_t { serving_k, draining_k, cutting_k };

/** Whether endpoints may still register: open, held by the one registration running, or closed for
 *  good by the first loop to open or the first stop; the server's @c registration word holds it. */
enum class registration_t : std::uint32_t { open_k, held_k, closed_k };

/** Whether an interface's loops accept on duplicates of one listener, sharing its listen queue, or
 *  each on a listener of its own in one @c SO_REUSEPORT group, which Linux spreads connections
 *  across by a hash of each peer's address. */
enum class listen_queues_t : std::uint8_t { shared_k, per_loop_k };

/** Whether a batch endpoint gathers every loop's requests in one ring its polling owner drains, or
 *  each loop's in a row of its own, which that loop fires on itself. */
enum class batch_queues_t : std::uint8_t { pooled_k, local_k };

/** Where a socket is: none yet, a client's connect in flight, the Noise handshake and the
 *  authorizer, which plaintext passes at once, or open for requests and replies. Closing, which any
 *  failure enters, cancels what is in flight and sends the close on the receive request; once
 *  closed, a server connection waits for its releases before it is idle again. */
enum class transport_stage_t : std::uint8_t {
    idle_k,           // On its owner's idle list, holding no socket.
    connecting_k,     // A client's connect is in flight.
    handshake_k,      // The Noise handshake, or its plaintext no-op, still runs.
    open_k,           // Serving exchanges.
    lingering_k,      // After the last reply: the close record and the FIN are still to send.
    discarding_k,     // FIN sent: reads are dropped until the peer closes or the linger deadline.
    releasing_k,      // An orderly close waits for the kernel to let go of zero-copy sends.
    closing_k,        // Cancelling what is in flight, then closing.
    closing_socket_k, // The close is submitted and owns the descriptor.
    closed_holding_k, // A reset close is done while releases of what it sent still arrive.
    closed_k          // Closed with nothing held; the next pass makes it idle.
};

/** RFC 6298's initial retransmission timeout bounds the round trip a peer's last bytes take. */
inline constexpr std::size_t linger_microseconds_k = 1'000'000;

/** Linux's default receive buffer, the middle value of @c net.ipv4.tcp_rmem. */
inline constexpr std::size_t linux_default_receive_bytes_k = 128 * 1024;

/** A peer has at most its receive buffer in flight at our FIN. */
inline constexpr std::size_t linger_bytes_k = linux_default_receive_bytes_k;

/** Requests a batch endpoint hands its callback at most, unless configured: a batch's worth of
 *  work per call without holding the first request long. */
inline constexpr std::size_t batch_size_max_default_k = 32;

/** Requests a batch endpoint waits for, unless configured: one, so none waits for company. */
inline constexpr std::size_t batch_size_min_default_k = 1;

/** How long a batch endpoint holds its first request for company, unless configured: 10 ms, a
 *  hundredth of @c linger_microseconds_k, short against a round trip's retransmission. */
inline constexpr std::size_t batch_latency_microseconds_default_k = linger_microseconds_k / 100;

/** How long a handler may hold a request before its loop answers it 504, unless configured: 30 s,
 *  the read timeout common proxies give an upstream before they answer 504 themselves. */
inline constexpr std::size_t reply_timeout_microseconds_default_k = 30 * linger_microseconds_k;

/** Whether a direction's one queue request is in flight; only submission and completion
 *  write it. */
enum class operation_state_t : std::uint8_t { idle_k, submitted_k };

/** The receive side: reading, full while it holds as many parsed messages as its consumer accepts
 *  now, or ended by <tt>connection: close</tt>, a peer close, or an unparsable request. */
enum class receive_state_t : std::uint8_t { reading_k, full_k, ended_k };

/** The transmit side: idle, or sending a reply's segment, a window's slice, or a client's
 *  newest request. */
enum class transmit_state_t : std::uint8_t { idle_k, sending_k };

/** Whether the socket took a send since its loop last parked an arriving peer or drained a
 *  connection, which tells a peer taking its reply slowly from one that stopped reading. */
enum class transmit_progress_t : std::uint8_t { stalled_k, progressed_k };

/** How the socket sends reply segments of a page or more: pinned, or copied from admission for a
 *  peer the interface send policy copies to, or once the queue reports the socket refusing
 *  zero-copy, as AF_UNIX does, which demotes it for good; a copying socket names no releases.
 *  Shorter segments copy in either mode. */
enum class send_mode_t : std::uint8_t { zero_copy_k, copying_k };

/** Whether a request expecting <tt>100-continue</tt> is still owed its interim response. */
enum class continue_state_t : std::uint8_t { none_k, owed_k };

/** Whether a connection is closing to make room for an interface's parked peer. */
enum class eviction_t : std::uint8_t { none_k, closing_k };

/** Whether an exchange waits on the loop's free list, whether the loop adopted any segment of its
 *  reply yet, whether the last one, whether its connection let go of it while the kernel still
 *  holds its segments, and whether the loop answered or cut it and keeps it for a holder to give
 *  back; only the loop writes this. */
enum class exchange_stage_t : std::uint8_t { free_k, dispatched_k, collected_k, ended_k, releasing_k, parked_k };

/** Whether a request's body was buffered before dispatch, is still streaming in through
 *  pulls, or streamed to its end; only the loop writes this once dispatched. */
enum class body_stage_t : std::uint8_t { buffered_k, streaming_k, ended_k };

/** Whether a buffered request's whole body was handed out by a pull already. */
enum class body_pull_t : std::uint8_t { unpulled_k, pulled_k };

/** Whether a request's multipart parts were looked for yet, and whether its body held them. */
enum class parts_state_t : std::uint8_t { unlocated_k, located_k, malformed_k };

/** One multipart part's headers and payload, @c offset to <tt>offset + length</tt> of its
 *  input. */
struct request_part_t {

    /** Where the part's headers start in its exchange's @c input. */
    std::uint64_t offset {};

    /** Bytes of the part's headers and payload, up to the line break before the next delimiter. */
    std::uint64_t length {};
};

/** Whether zero-copy sends named a release request since it last completed, and whether it is
 *  in flight; segments it covers return to their free lists only once it completes. */
enum class release_state_t : std::uint8_t { idle_k, named_k, releasing_k };

/** How a streamed reply delimits its body: by a declared length, in chunks, by the close, or
 *  not at all, as for @c HEAD, @c 204 and @c 304. */
enum class reply_framing_t : std::uint8_t { length_k, chunked_k, until_close_k, bodiless_k };

/** Whether a reply's head was pushed, or is held until the loop sized every file segment. */
enum class reply_head_t : std::uint8_t { pushed_k, held_k };

/** A reading peer takes Linux's default @c tcp_rmem per round trip, so more unsent chunk bytes
 *  only queue. */
inline constexpr std::size_t max_unsent_bytes_k = linux_default_receive_bytes_k;

/** Each unsent file segment pins a descriptor, so a stream outrunning its peer pins at most
 *  this many. */
inline constexpr std::size_t max_unsent_file_segments_k = 64;

/** One slice of a reply, linked into its exchange's pushed stack, its send queue, or a free
 *  list; never moved while linked, so the event loop sends from it in place. Under Noise its
 *  bytes are whole records, each payload followed by a gap for its tag and the next header. */
template <typename network_type_>
struct reply_segment {
    using network_t = network_type_;
    using allocator_t = typename network_t::allocator_t;
    using reply_segment_t = typename network_t::reply_segment_t;
    template <typename value_type_>
    using rebound_allocator = typename network_t::template rebound_allocator<value_type_>;
    template <typename value_type_>
    using vector = typename network_t::template vector<value_type_>;

    explicit reply_segment(allocator_t const& allocator) noexcept : bytes(rebound_allocator<byte_t> {allocator}) {}
    reply_segment(reply_segment const&) = delete;
    reply_segment& operator=(reply_segment const&) = delete;
    reply_segment(reply_segment&&) = delete;
    reply_segment& operator=(reply_segment&&) = delete;

    /** Framed bytes between the tunnel's headroom and tailroom. */
    vector<byte_t> bytes {};

    /** The next segment of whichever pushed stack, send queue or free list holds this one. */
    reply_segment_t* next {};

    /** A plaintext memory part, which its caller keeps unchanged until the reply's outcome is
     *  final, sent in place of @c bytes and never sealed or written; empty for a framed segment. */
    span<byte_t> caller_bytes {};

    /** What sends take: the caller's bytes, else the framed ones. */
    span<byte_t> outgoing() noexcept { return caller_bytes.empty() ? span<byte_t> {bytes} : caller_bytes; }
    std::size_t outgoing_size() const noexcept { return caller_bytes.empty() ? bytes.size() : caller_bytes.size(); }
};

/** How far a file segment got: a path to open, a descriptor to measure, a range ready to read,
 *  or why it cannot be sent. Its reply answers a missing path or file with 404, a range past
 *  the file's end with 416, and any other failure with 500. */
enum class file_segment_stage_t : std::uint8_t {
    unopened_k,
    opened_k,
    measured_k,
    not_found_k,
    out_of_range_k,
    failed_k
};

/** Whether a file segment reads the caller's descriptor, or one the loop opened from a path
 *  and closes. */
enum class file_origin_t : std::uint8_t { caller_descriptor_k, opened_path_k };

/** A file or path range of a reply, cold beside the memory segments. Its segment links it into
 *  the send queue, holding the path until it opens, then the chunk framing around its range. */
template <typename network_type_>
struct file_segment {
    using network_t = network_type_;
    using allocator_t = typename network_t::allocator_t;
    using reply_segment_t = typename network_t::reply_segment_t;
    using file_segment_t = typename network_t::file_segment_t;

    explicit file_segment(allocator_t const& allocator) noexcept : segment(allocator) {}
    file_segment(file_segment const&) = delete;
    file_segment& operator=(file_segment const&) = delete;
    file_segment(file_segment&&) = delete;
    file_segment& operator=(file_segment&&) = delete;

    /** Linked into the exchange's stacks and send queue in the file segment's place: the path
     *  while unopened, then the chunk framing around the range, or nothing. */
    reply_segment_t segment;

    /** The next file segment of the stack, queue, release or free list holding this one. */
    file_segment_t* next {};

    /** The next byte to read. */
    std::uint64_t file_offset {};

    /** Still unread; the file's size, once out of range. */
    std::uint64_t remaining_bytes {};

    /** The directory while unopened, or on Windows the caller's handle to reopen, then the file. */
    native_file_t file {utilities::invalid_native_file_k};

    /** How far the loop got, @c opened_k or @c unopened_k as the replier queues it. */
    file_segment_stage_t stage {};

    /** Whether the loop closes @c file once it opened it, set as the replier queues it. */
    file_origin_t file_origin {};

    /** Framing bytes of @c segment ahead of the range. */
    std::uint8_t chunk_prefix_bytes {};

    /** Of the file's unbuffered reads, once measured. */
    std::uint8_t alignment_log2 {};
};

/** Records one window reads at once: 256 KiB, one or two device commands. */
inline constexpr std::size_t file_window_records_k = 4;

/** The span of one record's payload slot and its gap, as P + A is 65536 for every alignment A
 *  from 512 to 32768. */
inline constexpr std::size_t file_record_stride_k = 64 * 1024;

/** A window's headroom, one page, holds its first record's header and keeps its reads aligned. */
using utilities::page_bytes_k;

/** The largest unbuffered alignment a window serves: past it, no record payload fits a slot. */
inline constexpr std::size_t file_max_alignment_k = 32768;

using utilities::absent_k;

/** Where a pooled window is: free, read into, holding read bytes, being sent, or waiting for
 *  the kernel to let go of it. */
enum class file_window_stage_t : std::uint8_t { vacant_k, reading_k, filled_k, sending_k, releasing_k };

/** What a connection's file side does: nothing, open a path, read a window, or wait for one. */
enum class file_read_state_t : std::uint8_t { idle_k, opening_file_k, reading_file_k, waiting_window_k };

/** One window of an event loop's pool: an aligned read of a file segment and its slice. */
struct file_window_t {

    /** The window's first byte, its headroom page, in one of its pool's runs, set as it grows. */
    byte_t* memory {};

    /** Bytes of the requested range in this window. */
    std::uint32_t slice_bytes {};

    /** Of those, taken by the socket. */
    std::uint32_t sent_bytes {};

    /** The stream's next window, or the next free one. */
    std::uint32_t next {absent_k};

    /** The borrower, until the window is vacant again. */
    std::uint32_t connection {absent_k};

    /** Read ahead of the range, below the alignment. */
    std::uint16_t skipped {};

    /** Where the window is in its use by a stream, from the read until the kernel let go of its
     *  sends. */
    file_window_stage_t stage {};
};

/** Whether the peer still writes, or sent its FIN or Noise close record. */
enum class peer_stream_t : std::uint8_t { writing_k, closed_k };

/** Whether a client polls its own queue, is advanced by the server event loop it is bound to, or
 *  was freed while bound and waits for that loop to end the connections its free failed; once
 *  bound, only the free, under the loop's claim, and the loop write it. */
enum class client_binding_t : std::uint8_t { owned_k, bound_k, retiring_k };

/** Whether an event loop, or a batch endpoint's polling owner, runs, sleeps on its pollable wakeup,
 *  or was notified since it last did either; only waking a sleeper writes the channel. */
enum class wake_state_t : std::uint32_t { awake_k, sleeping_k, notified_k };

/** Whether a client call is free, waits on its origin for a connection, or rides one's pipeline. */
enum class client_exchange_stage_t : std::uint8_t { idle_k, waiting_k, pipelined_k };

/** Which record holds a transport, so a loop routes a bound client's completions to it. */
enum class transport_role_t : std::uint8_t { server_k, client_k };

/** Which of its loop's orders a server connection sits on: none, the idle ones saturation evicts
 *  oldest first, or the lingers and releases waiting for their deadlines. */
enum class connection_order_t : std::uint8_t { unlisted_k, keepalive_k, expiring_k };

/** A connection's place on its order, by indices into its loop's connections. */
struct order_link_t {

    /** The connection after this one on its order, or @c absent_k. */
    std::uint32_t next {absent_k};

    /** The connection before this one on its order, or @c absent_k. */
    std::uint32_t previous {absent_k};
};

/** The event loop's own counters beside its queue's, on lines no other thread writes. */
struct alignas(fu::default_alignment_k) event_loop_statistics_t {

    /** Queue polls the loop issued, each taking zero or more completions. */
    std::uint64_t polls {};

    /** Queue polls that took no completion. */
    std::uint64_t empty_polls {};

    /** Peers admitted to one of the loop's idle connections. */
    std::uint64_t accepts {};

    /** Requests handed to an exchange, whether an endpoint or a refusal answers them. */
    std::uint64_t requests {};

    /** Bytes the queue received for the loop's sockets and bound clients, lingers included. */
    std::uint64_t bytes_received {};

    /** Bytes the queue sent from the loop's connections and bound clients. */
    std::uint64_t bytes_sent {};

    /** Bytes the loop copied: queue-held receives, handshakes, requests, reply bodies. */
    std::uint64_t bytes_copied {};

    /** Bytes the queue read from files into the loop's file windows. */
    std::uint64_t bytes_read {};

    /** File reads submitted while an earlier window of the stream waited to send or sent. */
    std::uint64_t file_window_overlaps {};

    /** Releasing closes reset at their deadline because the kernel still held what they sent. */
    std::uint64_t linger_resets {};

    /** Requests the loop answered itself because their holder had not by the deadline, and streams
     *  it cut as no part reached them by it. */
    std::uint64_t replies_timed_out {};

    /** Passes over a connection that is not idle, each advancing it as far as it goes. */
    std::uint64_t ready_passes {};

    /** Exchanges taken from the replied queue to adopt their pushed segments. */
    std::uint64_t replied_dequeues {};

    /** Peers refused while the process was out of descriptors, once their refusal is done. */
    std::uint64_t shed_connections {};

    /** Windows added unpinned, as the queue pins none or declined to pin their run. */
    std::uint64_t windows_unpinned {};

    /** Received pool slices copied rather than kept, as the pool spared the kernel no buffer. */
    std::uint64_t receive_slices_refused {};
};

/** The statuses the loop answers itself with, in @c interface_statistics_t::refused order. */
inline constexpr unsigned refused_statuses_k[] {400, 404, 405, 413, 501, 503, 505};

/** One event loop's refusals, handshake failures and live connections on one interface, in whole
 *  lines so neighbours in the loop's vector never share one. */
struct alignas(fu::default_alignment_k) interface_statistics_t {

    /** Requests the loop answered itself, one counter per status of @c refused_statuses_k. */
    std::uint64_t refused[std::size(refused_statuses_k)] {};

    /** Connections failed by a broken handshake, or by a record that failed to seal or open. */
    std::uint64_t handshake_failures {};

    /** Connections whose authenticated peer key the interface's authorizer refused. */
    std::uint64_t authorizer_refusals {};

    /** Connections admitted and not yet closed, a gauge rather than a counter. */
    std::uint64_t connections {};
};

} // namespace unum::ucall::network
