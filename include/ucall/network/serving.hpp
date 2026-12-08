/**
 *  @file include/ucall/network/serving.hpp
 *  @author Ash Vardanian
 *  @date October 19, 2026
 *  @brief Admission, dispatch, and the steps of a server's event loops.
 */
#pragma once

#include "ucall/http/messages.hpp"      // `http_chunk_state_t`, `http_framing_t`, `http_parse_t`, `http_role_t`
#include "ucall/http/routes.hpp"        // `extract_path_component`
#include "ucall/io/types.hpp"           // `io_completion_t`, `io_operation_t`, `io_request_t`, `tally`
#include "ucall/network/exchanges.hpp"  // `detached_k`, `listed_k`
#include "ucall/network/formatting.hpp" // `shed_reply_k`
#include "ucall/network/loops.hpp"      // `event_loop_stage_t`, `metrics_state_t`
#include "ucall/network/transports.hpp" // `transport`
#include "ucall/network/types.hpp" // `server_stage_t`, `transport_stage_t`, `linger_microseconds_k`, `operation_state_t`
#include "ucall/tunnel/types.hpp"  // `secure_tunnel_role_t`
#include "ucall/utilities/sockets.hpp" // `deadline_after`, `io_vector_t`, `monotonic_ns`, `socket_open`
#include "ucall/utilities/types.hpp"   // `text_view`, `byte_t`, `bytes_view`, `publish`

namespace unum::ucall::network {

using http::every_verb_k;
using http::extract_path_component;
using http::http_chunk_state_t;
using http::http_connection_t;
using http::http_framing_t;
using http::http_parse_t;
using http::http_role_t;
using http::verb_set_t;
using io::io_completion_t;
using io::io_operation_t;
using io::io_peer_address_t;
using io::io_request_t;
using io::tally;
using tunnel::secure_tunnel_role_t;
using utilities::accept_failure_t;
using utilities::allocate_unique;
using utilities::byte_t;
using utilities::bytes_of;
using utilities::bytes_view;
using utilities::deadline_after;
using utilities::io_vector_t;
using utilities::monotonic_ns;
using utilities::publish;
using utilities::socket_close;
using utilities::socket_open;
using utilities::span;
using utilities::text_view;

/** An accepted connection: its transport first, then what serving it needs. */
template <typename network_type_>
struct server_connection {
    using network_t = network_type_;
    using http_t = typename network_t::http_t;
    using allocator_t = typename network_t::allocator_t;
    using transport_t = typename network_t::transport_t;
    using connection_t = typename network_t::server_connection_t;
    using endpoint_t = typename network_t::endpoint_t;
    using server_exchange_t = typename network_t::server_exchange_t;
    using network_interface_t = typename network_t::network_interface_t;
    template <typename value_type_>
    using atomic_ref = typename network_t::template atomic_ref<value_type_>;
    template <typename value_type_>
    using rebound_allocator = typename network_t::template rebound_allocator<value_type_>;
    template <typename value_type_>
    using vector = typename network_t::template vector<value_type_>;

    explicit server_connection(allocator_t const& allocator) noexcept
        : transport(allocator), send_vectors(rebound_allocator<io_vector_t> {allocator}) {}
    server_connection(server_connection const&) = delete;
    server_connection& operator=(server_connection const&) = delete;
    server_connection(server_connection&&) = delete;
    server_connection& operator=(server_connection&&) = delete;

    /** Its socket, tunnel, parser and buffers; first, so a completion's context reads its role. */
    transport_t transport;

    /** Opens and reads the files a reply streams, one operation at a time. */
    io_request_t file_read_request {};

    /** The address its socket was accepted from. */
    ucall_peer_address_t peer_address {};

    /** What its file side does for the reply streaming a file; idle between files. */
    file_read_state_t file_reading {};

    /** Whether the queue holds @c file_read_request, which @c advance and a close wait out. */
    bool file_request_in_flight() const noexcept {
        return file_reading == file_read_state_t::opening_file_k || file_reading == file_read_state_t::reading_file_k;
    }

    /** Zero-copy for segments of a page or more, unless the interface send policy copies to the
     *  peer or a release reports the socket refusing zero-copy. */
    send_mode_t send_mode {};

    /** Whether the request being parsed is owed the interim @c 100, set as its head arrives. */
    continue_state_t continuing {};

    /** Which of its loop's orders holds it through @c order_link. */
    connection_order_t order {};

    /** The verbs the path being parsed takes, as a miss reports them in @c allow. */
    verb_set_t routed_verbs {};

    /** The first of the stream's windows in file order, linked through theirs, or @c absent_k. */
    std::uint32_t oldest_window {absent_k};

    /** The last of the stream's windows, which a file read fills, or @c absent_k. */
    std::uint32_t newest_window {absent_k};

    /** Sent windows whose release is in the queue; a close waits for them. */
    std::uint32_t releasing_windows {};

    /** Exchange releases in the queue; a close waits for them. */
    std::uint32_t releasing_exchanges {};

    /** Links the order @c order names. */
    order_link_t order_link {};

    /** Slots a record stride apart in a window, which a sealed stream's file read scatters into. */
    io_vector_t file_read_vectors[file_window_records_k] {};

    /** Links the loop's FIFO of streams waiting for a window. */
    connection_t* next_waiting_connection {};

    /** The interface whose listener accepted it, for its limits, orders and logs. */
    network_interface_t* network_interface {};

    /** Matched once the head of the request being parsed arrived. */
    endpoint_t* routed {};

    /** The exchange whose body is arriving; nothing parses behind it. */
    server_exchange_t* streaming {};

    /** Replies leave in this order. */
    server_exchange_t* oldest_exchange {};

    /** The request dispatched last, which the next one follows through @c next_queued. */
    server_exchange_t* newest_exchange {};

    /** Requests from @c oldest_exchange to @c newest_exchange, bounded by pipelining. */
    std::uint32_t outstanding_exchanges {};

    /** Links the event loop's idle list or ready queue. */
    connection_t* next {};

    /** Where a gathered send points, a vector per reply segment it takes, sized at initialization
     *  to the loop's deepest pipeline within @c io_send_vectors_limit_k, else left empty. */
    vector<io_vector_t> send_vectors;

    /** Bytes gathered sends took that no segment was credited with yet. */
    std::size_t uncredited_bytes {};

    /** A receive's slice of queue memory the connection reads from while a body streams, in place
     *  of @c input, or none while its @c release_token is zero; the chunks handed out of it share
     *  it, each releasing its own part. */
    io_completion_t held_slice {};

    /** Bytes of @c held_slice already handed out or moved to @c input. */
    std::size_t held_consumed {};

    /** What @c held_slice still holds. */
    span<byte_t> held_rest() const noexcept {
        return {held_slice.data + held_consumed, static_cast<std::size_t>(held_slice.result) - held_consumed};
    }

    ucall_status_t configure(secure_tunnel_config_t const& config) noexcept {
        file_read_request = {.context = this};
        file_reading = file_read_state_t::idle_k;
        send_mode = send_mode_t::zero_copy_k;
        uncredited_bytes = 0;
        continuing = continue_state_t::none_k;
        routed = nullptr;
        streaming = nullptr;
        return transport.configure(config, this);
    }

    /** Records one completion as @c transport_t::complete does, and a file operation's, whose
     *  outcome belongs to the segment it served, which the server lands. A receive into queue
     *  memory that @p queue lets the caller keep may stay where it landed while a body streams,
     *  answering true once the connection kept it for @c release. */
    template <typename queue_type_>
    bool complete(io_completion_t const& completion, queue_type_& queue) noexcept {
        if (completion.request != &file_read_request) {
            if (holds_receive(completion)) {
                if (queue.retains(completion)) return hold_slice(completion), true;
                if (completion.release_token && transport.statistics)
                    tally<atomic_ref>(transport.statistics->receive_slices_refused);
            }
            transport.complete(completion, network_interface->config->max_request_bytes);
            if (transport.stage == transport_stage_t::closed_k && outstanding_releases())
                transport.stage = transport_stage_t::closed_holding_k;
            return false;
        }
        if (transport.statistics && completion.result > 0 &&
            completion.request->operation != io_operation_t::file_open_k)
            tally<atomic_ref>(transport.statistics->bytes_read, static_cast<std::uint64_t>(completion.result));
        return false;
    }

    /** Keeps a receive's slice of queue memory to read on from, which @c holds_receive admitted,
     *  so streamed body bytes become chunks where the kernel landed them. */
    void hold_slice(io_completion_t const& completion) noexcept {
        transport.receive_operation = operation_state_t::idle_k;
        if (transport.statistics)
            tally<atomic_ref>(transport.statistics->bytes_received, static_cast<std::uint64_t>(completion.result));
        held_slice = completion;
        held_consumed = 0;
    }

    /** Whether @p completion is a receive the connection would read in place, as nothing waits in
     *  @c input ahead of it, where its queue landed it in memory it lets the connection keep, and
     *  keeping it beats copying it by the rule sends follow: it carries a page of body bytes. */
    bool holds_receive(io_completion_t const& completion) const noexcept {
        return completion.request == &transport.receive_request && completion.result > 0 && completion.release_token &&
               !held_slice.release_token && transport.stage == transport_stage_t::open_k &&
               !transport.tunnel.encrypts() && transport.input.size() == transport.parsed &&
               body_bytes(completion) >= utilities::page_size();
    }

    /** The body bytes @p completion's slice carries, zero below a page: what a streaming body still
     *  lacks, or else what the head opening the slice frames past itself, found by parsing it. */
    std::size_t body_bytes(io_completion_t const& completion) const noexcept {
        std::size_t const size = static_cast<std::size_t>(completion.result);
        auto const& message = transport.message;
        if (size < utilities::page_size()) return 0;
        if (streaming)
            return message.framing == http_framing_t::length_k
                       ? fu::min_of(size, message.content_length - message.decoded_length)
                       : size;
        if (message.headers_length) return 0;
        std::remove_cvref_t<decltype(message)> head {};
        http_parse_t const parsed = http_t::http_parse({completion.data, size}, head, http_role_t::request_k);
        if ((parsed != http_parse_t::complete_k && parsed != http_parse_t::incomplete_k) || !head.headers_length)
            return 0;
        std::size_t const beyond = size - fu::min_of(size, head.headers_length);
        return head.framing == http_framing_t::length_k    ? fu::min_of(beyond, head.content_length)
               : head.framing == http_framing_t::chunked_k ? beyond
                                                           : 0;
    }

    /** The transport's next request, after any file operation, holding a close back while the
     *  kernel still holds what it sent. */
    io_request_t* advance() noexcept {
        if (file_request_in_flight()) return nullptr;
        io_request_t* next_request = transport.advance(network_interface->config->peer_authorizer,
                                                       network_interface->config->peer_authorizer_context,
                                                       network_interface->fixed_base);
        // A close sends what the kernel still holds, unless it resets, which purges it.
        if (!next_request || next_request->operation != io_operation_t::close_k || !outstanding_releases() ||
            transport.close_mode != close_mode_t::orderly_k)
            return next_request;
        transport.stage = transport_stage_t::releasing_k;
        transport.deadline = deadline_after(linger_microseconds_k);
        return nullptr;
    }

    /** Marks @p request, one of its three, in flight once the queue took it. */
    void submitted(io_request_t const& request) noexcept {
        if (&request != &file_read_request) transport.submitted(request);
    }

    /** Whether the kernel still holds memory this connection sent without copying. */
    bool outstanding_releases() const noexcept { return releasing_windows || releasing_exchanges; }
};

/** Admits connections, dispatches requests, and steps the event loops of a server. */
template <typename network_type_>
struct serving {
    using network_t = network_type_;
    using http_t = typename network_t::http_t;
    using crypto_t = typename network_t::crypto_t;
    using http_message_t = typename network_t::http_message_t;
    using connection_t = typename network_t::server_connection_t;
    using endpoint_t = typename network_t::endpoint_t;
    using server_exchange_t = typename network_t::server_exchange_t;
    using network_interface_t = typename network_t::network_interface_t;
    using interface_acceptor_t = typename network_t::interface_acceptor_t;
    using acceptor_stage_t = typename interface_acceptor_t::stage_t;
    using event_loop_t = typename network_t::event_loop_t;
    using server_t = typename network_t::server_t;
    using batch_endpoint_t = typename network_t::batch_endpoint_t;
    using formatting_t = typename network_t::formatting_t;
    using replies_t = typename network_t::replies_t;
    using metrics_t = typename network_t::metrics_t;
    using waiter_t = typename network_t::waiter_t;
    template <typename value_type_>
    using atomic_ref = typename network_t::template atomic_ref<value_type_>;

    /** Frees @p exchange for the next request once its reply ended, making a deferred outcome final
     *  with @p status after the loop let go of every file segment. While the kernel still holds its
     *  sent segments, which may be the caller's memory, it waits as @c releasing_k for the release
     *  to complete, and only then makes the outcome final. */
    static void recycle_exchange(event_loop_t& event_loop, server_exchange_t& exchange,
                                 ucall_status_t status) noexcept {
        // One the loop answered or cut stays readable until its holder gives it back, counting
        // against the orphan budget until then, so holders that drop theirs cannot grow records.
        auto state = atomic_ref<std::uint32_t> {exchange.shared.state};
        if (state.load(std::memory_order_acquire) & expired_k) {
            state.set_bits(detached_k, std::memory_order_release);
            // No pull reads the chunk it never took, so the receive pool gets it back now.
            if (exchange.body_slice.release_token)
                event_loop.queue.release(std::exchange(exchange.body_slice, io_completion_t {}));
            replies_t::release_all_segments(exchange);
            replies_t::publish_reply_outcome(exchange, exchange.ended_status != ucall_status_deferred_k
                                                           ? exchange.ended_status
                                                           : ucall_status_connection_closed_k);
            exchange.connection = nullptr;
            ++event_loop.orphaned_exchanges;
            exchange.stage = exchange_stage_t::parked_k;
            return;
        }
        if (status == ucall_status_success_k) metrics_t::time_request(*event_loop.server, event_loop, exchange);
        tally<atomic_ref>(event_loop.statistics.bytes_copied, std::exchange(exchange.copied, 0));
        exchange.input.clear();
        release_slices(event_loop, exchange);
        replies_t::release_all_segments(exchange);
        // A reply that failed already keeps the cause it failed with.
        if (exchange.ended_status == ucall_status_deferred_k) exchange.ended_status = status;
        if (exchange.releasing()) {
            exchange.stage = exchange_stage_t::releasing_k;
            return;
        }
        replies_t::publish_reply_outcome(exchange, exchange.ended_status);
        free_exchange(event_loop, exchange);
    }

    /** Gives the queue back the slices @p exchange kept as body chunks, pulled or not. */
    static void release_slices(event_loop_t& event_loop, server_exchange_t& exchange) noexcept {
        for (io_completion_t* slice : {&exchange.body_slice, &exchange.pulled_slice})
            if (slice->release_token) event_loop.queue.release(std::exchange(*slice, io_completion_t {}));
    }

    /** Reads on from @p connection's held slice once @c input holds nothing past @p consumed: a
     *  streaming identity body takes its next chunk where the slice holds it, sharing the slice, or
     *  skips it while its reply already ended; anything else moves to @c input to parse, a head at
     *  a time, so bodies queued behind it stay in the slice. A slice with nothing left returns. */
    static void read_held_slice(event_loop_t& event_loop, connection_t& connection, std::size_t& consumed) noexcept {
        auto& transport = connection.transport;
        auto& message = transport.message;
        // Bytes that landed right behind the slice join it, so one chunk takes them.
        auto const kept = connection.held_slice.result;
        event_loop.queue.extend(transport.descriptor, connection.held_slice);
        if (transport.statistics && connection.held_slice.result != kept)
            tally<atomic_ref>(transport.statistics->bytes_received,
                              static_cast<std::uint64_t>(connection.held_slice.result - kept));
        span<byte_t> const rest = connection.held_rest();
        auto* const streamed = connection.streaming;
        std::size_t taken = 0;
        if (streamed && message.framing == http_framing_t::length_k) {
            std::size_t const body = fu::min_of(rest.size(), message.content_length - message.decoded_length);
            if (streamed->stage == exchange_stage_t::ended_k) taken = body;
            else if (!streamed->holds_chunk() && body) {
                event_loop.queue.share(connection.held_slice);
                streamed->body_slice = connection.held_slice;
                streamed->body_slice.data = rest.data();
                streamed->body_slice.result = static_cast<decltype(streamed->body_slice.result)>(body);
                taken = body;
            }
            message.decoded_length += taken;
        }
        else {
            std::string_view const text = text_view(rest);
            // A head past the request cap is refused once parsed, so the search stops there.
            std::size_t const head_end = http_t::find(
                text.substr(0, connection.network_interface->config->max_request_bytes), "\r\n\r\n");
            // A head moves alone, a buffered body as far as its head frames it, and the rest whole.
            std::size_t const framed =
                message.headers_length && message.framing == http_framing_t::length_k && !streamed
                    ? message.wire_length - fu::min_of(message.wire_length, transport.input.size() - consumed)
                    : rest.size();
            // With nothing unread ahead, what moves starts `input`, which its exchange takes whole.
            if (consumed == transport.input.size()) {
                transport.input.clear();
                consumed = 0;
            }
            taken = fu::min_of(rest.size(), !message.headers_length && !streamed && head_end != std::string_view::npos
                                                ? head_end + 4
                                                : framed);
            if (ucall_status_t const moved = http_t::append_text(transport.input, {text.substr(0, taken)});
                moved != ucall_status_success_k)
                transport.fail(moved);
            if (transport.statistics) tally<atomic_ref>(transport.statistics->bytes_copied, taken);
        }
        connection.held_consumed += taken;
        if (connection.held_consumed == static_cast<std::size_t>(connection.held_slice.result))
            event_loop.queue.release(std::exchange(connection.held_slice, io_completion_t {}));
    }

    /** Moves what @p connection's held slice still holds to the end of @c input and gives the slice
     *  back, for a connection whose pipeline is full: it reads no further for now, so it should pin
     *  no buffer of the receive pool while its exchanges finish. */
    static void spill_held_slice(event_loop_t& event_loop, connection_t& connection) noexcept {
        if (!connection.held_slice.release_token) return;
        auto& transport = connection.transport;
        span<byte_t> const rest = connection.held_rest();
        if (ucall_status_t const moved = http_t::append_text(transport.input, {text_view(rest)});
            moved != ucall_status_success_k)
            transport.fail(moved);
        if (transport.statistics) tally<atomic_ref>(transport.statistics->bytes_copied, rest.size());
        event_loop.queue.release(std::exchange(connection.held_slice, io_completion_t {}));
    }

    /** Gives the queue back the slice @p exchange's last pull handed out, once the next pull asked,
     *  which ends the view of it. */
    static void release_pulled_slice(event_loop_t& event_loop, server_exchange_t& exchange) noexcept {
        if (exchange.pulled_slice.release_token)
            event_loop.queue.release(std::exchange(exchange.pulled_slice, io_completion_t {}));
    }

    /** Lists @p exchange, whose segments nothing holds any longer, among the free ones. */
    static void free_exchange(event_loop_t& event_loop, server_exchange_t& exchange) noexcept {
        exchange.head_segment.bytes.clear();
        exchange.end_segment.bytes.clear();
        exchange.connection = nullptr;
        exchange.ended_status = ucall_status_deferred_k;
        // A replier listing an ended reply late finds a free exchange nothing recycles twice.
        exchange.stage = exchange_stage_t::free_k;
        crypto_t::secure_zero(exchange.peer_static_key);
        exchange.next_queued = event_loop.free_exchanges;
        event_loop.free_exchanges = &exchange;
    }
    static void mark_ready(event_loop_t& event_loop, connection_t& connection) noexcept {
        if (connection.transport.readiness == listing_t::listed_k) return;
        connection.transport.readiness = listing_t::listed_k;
        connection.next = event_loop.ready;
        event_loop.ready = &connection;
    }

    /** Drains the replied queue and adopts each exchange's pushed segments, readying a connection
     *  only for what its transmit stage has not adopted already; a reply stays on its connection
     *  until sent, and only orphans release theirs here, recycling once ended. */
    static ucall_status_t collect_replies(event_loop_t& event_loop) noexcept {
        auto* exchange = replies_t::dequeue_replied(event_loop);
        if (!exchange) return ucall_status_would_block_k;
        for (; exchange; exchange = replies_t::dequeue_replied(event_loop)) {
            tally<atomic_ref>(event_loop.statistics.replied_dequeues);
            // Unlisting before adopting makes a later push list the exchange again.
            atomic_ref<std::uint32_t> {exchange->shared.state}.fetch_and(~std::uint32_t {listed_k},
                                                                         std::memory_order_acq_rel);
            bool const parked = exchange->stage == exchange_stage_t::parked_k;
            bool const adopted = replies_t::adopt_segments(*exchange);
            bool const pulling = atomic_ref<std::uint32_t> {exchange->shared.pull_requested}.load(
                std::memory_order_acquire);
            if (pulling) release_pulled_slice(event_loop, *exchange);
            if (pull_ready(*exchange)) finish_pull(*exchange, ucall_status_success_k);
            if (auto* connection = exchange->connection) {
                bool const detached =
                    atomic_ref<std::uint32_t> {exchange->shared.state}.load(std::memory_order_acquire) & detached_k;
                if (detached) connection->transport.fail(ucall_status_connection_closed_k);
                if (adopted || pulling || detached) mark_ready(event_loop, *connection);
            }
            else if (parked) {
                // A parked exchange takes no reply, and recycles once its holder gave it back.
                replies_t::release_all_segments(*exchange);
                exchange->stage = exchange_stage_t::parked_k;
                if (!(atomic_ref<std::uint32_t> {exchange->shared.state}.load(std::memory_order_acquire) & expired_k)) {
                    --event_loop.orphaned_exchanges;
                    recycle_exchange(event_loop, *exchange, ucall_status_connection_closed_k);
                }
            }
            else {
                replies_t::release_all_segments(*exchange);
                if (exchange->stage == exchange_stage_t::ended_k) {
                    --event_loop.orphaned_exchanges;
                    recycle_exchange(event_loop, *exchange, ucall_status_connection_closed_k);
                }
            }
        }
        return ucall_status_success_k;
    }

    /** Answers on the event loop itself, failing the connection when no reply was queued. */
    static void answer(connection_t& connection, server_exchange_t& exchange, unsigned status, std::string_view body,
                       span<ucall_bytes_view_t const> headers) noexcept {
        ucall_reply_part_t part {};
        part.data.bytes = bytes_view(body);
        auto result = replies_t::reply(exchange, nullptr, status, headers, {&part, 1});
        if (result == ucall_status_success_k || result == ucall_status_connection_closed_k) return;
        // Never pushed, so the close recycles it.
        exchange.stage = exchange_stage_t::ended_k;
        connection.transport.fail(ucall_status_out_of_memory_k);
    }

    /** Answers a request the loop turns away, counting and logging it by @p status. */
    static void refuse(connection_t& connection, server_exchange_t& exchange, unsigned status, std::string_view body,
                       span<ucall_bytes_view_t const> headers) noexcept {
        if (auto* counters = connection.transport.interface_statistics)
            for (std::size_t i = 0; i != std::size(refused_statuses_k); ++i)
                if (refused_statuses_k[i] == status) tally<atomic_ref>(counters->refused[i]);
        char digits[std::numeric_limits<unsigned>::digits10 + 1];
        formatting_t::log_line(exchange.event_loop->server->config.log, ucall_log_level_info_k, "refused",
                               {{"status", formatting_t::format_decimal(digits, status)},
                                {"address", text_view(connection.network_interface->config->address)}});
        answer(connection, exchange, status, body, headers);
    }

    /** Answers a request no endpoint took: 404 when its path takes no verb, or else the
     *  verbs @p allowed holds in @c allow, with 204 to an OPTIONS, which is no refusal,
     *  and 405 otherwise. */
    static void refuse_unrouted(connection_t& connection, server_exchange_t& exchange, verb_set_t allowed) noexcept {
        if (!allowed) return refuse(connection, exchange, 404, "Not found", {});
        if (allowed & verb_set_t(1u << ucall_verb_get_k)) allowed |= verb_set_t(1u << ucall_verb_head_k);
        allowed |= verb_set_t(1u << ucall_verb_options_k);
        char text[64] = "allow: ";
        std::size_t length = 7;
        for (int verb = ucall_verb_get_k; verb <= ucall_verb_options_k; ++verb) {
            if (!(allowed & (1u << verb))) continue;
            std::string_view const name = http_t::http_verb_name(static_cast<ucall_verb_t>(verb));
            if (length != 7) text[length++] = ',', text[length++] = ' ';
            std::memcpy(text + length, name.data(), name.size());
            length += name.size();
        }
        ucall_bytes_view_t const header = bytes_view({text, length});
        if (exchange.message.verb == ucall_verb_options_k) return answer(connection, exchange, 204, {}, {&header, 1});
        refuse(connection, exchange, 405, "Method not allowed", {&header, 1});
    }

    /** A fresh exchange at the back of @p connection's FIFO,
     *  or null once the connection failed for memory. */
    static server_exchange_t* enqueue_exchange(event_loop_t& event_loop, connection_t& connection) noexcept {
        auto* exchange = event_loop.free_exchanges;
        if (exchange) event_loop.free_exchanges = std::exchange(exchange->next_queued, nullptr);
        else if ((exchange =
                      allocate_unique<server_exchange_t>(event_loop.allocator, event_loop.allocator).release())) {
            exchange->next = event_loop.exchanges;
            event_loop.exchanges = exchange;
        }
        if (!exchange) {
            connection.transport.fail(ucall_status_out_of_memory_k);
            return nullptr;
        }
        // A late listing of the last life stays queued for this one, so its link queues once.
        atomic_ref<std::uint32_t> {exchange->shared.state}.clear_bits(~std::uint32_t {listed_k},
                                                                      std::memory_order_relaxed);
        assert(exchange->stage == exchange_stage_t::free_k && !exchange->oldest_segment && !exchange->parked_segment &&
               !exchange->oldest_file_segment && !exchange->parked_file_segment && !exchange->releasing() &&
               "the last life let go of every segment and release");
        exchange->stage = exchange_stage_t::dispatched_k;
        exchange->shared.unsent_bytes = 0;
        exchange->shared.unsent_file_segments = 0;
        exchange->reply_head = reply_head_t::pushed_k;
        exchange->declared = exchange->streamed = 0;
        exchange->outcome = nullptr;
        exchange->pull_outcome = nullptr;
        exchange->pulled_view = nullptr;
        exchange->body_pull = body_pull_t::unpulled_k;
        exchange->shared.pushed_segments = exchange->pushed_tail = exchange->newest_segment = nullptr;
        exchange->shared.pushed_file_segments = exchange->pushed_file_tail = exchange->newest_file_segment = nullptr;
        exchange->parts_state = parts_state_t::unlocated_k;
        exchange->shared.pull_requested = pull_unrequested_k;
        exchange->body_stage = body_stage_t::buffered_k;
        exchange->body_status = ucall_status_success_k;
        exchange->reply_status = 0;
        exchange->arrived = monotonic_ns();
        // Arrivals only grow, so a due already set is the earlier one.
        if (!event_loop.reply_due) event_loop.reply_due = reply_due_after(event_loop, exchange->arrived);
        exchange->body_chunk.clear();
        exchange->body_chunk_front = 0;
        exchange->pulled_chunk.clear();
        exchange->event_loop = &event_loop;
        exchange->connection = &connection;
        exchange->endpoint = nullptr;
        exchange->network_interface = connection.network_interface;
        exchange->geometry = connection.transport.tunnel.geometry();
        [[maybe_unused]] bool const keyed = connection.transport.tunnel.peer_key(
            std::as_writable_bytes(std::span {exchange->peer_static_key}));
        exchange->peer_address = connection.peer_address;
        if (connection.newest_exchange) connection.newest_exchange->next_queued = exchange;
        else connection.oldest_exchange = exchange;
        connection.newest_exchange = exchange;
        ++connection.outstanding_exchanges;
        return exchange;
    }

    /** Moves the request parsed at @p offset of @c input into a fresh exchange, and routes it,
     *  answering where in @c input what follows the request starts. A request at the front that
     *  outweighs what follows takes @c input whole, and only what follows is copied back. */
    static std::size_t dispatch(server_t& server, event_loop_t& event_loop, connection_t& connection,
                                std::size_t offset) noexcept {
        auto* exchange = enqueue_exchange(event_loop, connection);
        if (!exchange) return offset;
        auto& input = connection.transport.input;
        auto wire = connection.transport.message.wire_length;
        std::size_t const following = input.size() - offset - wire;
        if (!offset && following < wire && connection.transport.input_may_leave(wire)) {
            std::swap(exchange->input, input);
            ucall_status_t const kept = http_t::append_text(input, {text_view(exchange->input).substr(wire)});
            tally<atomic_ref>(event_loop.statistics.bytes_copied, following);
            // Never grows.
            [[maybe_unused]] st::status_t const shrunk = exchange->input.resize(wire);
            offset = 0;
            if (kept != ucall_status_success_k) connection.transport.fail(kept);
        }
        else if (ucall_status_t const appended = http_t::append_text(exchange->input,
                                                                     {text_view(input).substr(offset, wire)});
                 appended == ucall_status_success_k) {
            tally<atomic_ref>(event_loop.statistics.bytes_copied, wire);
            offset += wire;
        }
        else {
            // Never handed out, so the close recycles it.
            exchange->stage = exchange_stage_t::ended_k;
            connection.transport.fail(appended);
            return offset;
        }
        tally<atomic_ref>(event_loop.statistics.requests);
        exchange->message = std::exchange(connection.transport.message, http_message_t {});
        route_exchange(server, event_loop, connection, exchange);
        return offset;
    }

    /** Takes @p exchange, whose request it now holds, to its endpoint: a callback, a batch, or a
     *  refusal when none routed or the loop is past its budgets. */
    static void route_exchange(server_t& server, event_loop_t& event_loop, connection_t& connection,
                               server_exchange_t* exchange) noexcept {
        auto* endpoint = std::exchange(connection.routed, nullptr);
        exchange->endpoint = endpoint;
        if (!endpoint) return refuse_unrouted(connection, *exchange, std::exchange(connection.routed_verbs, 0));
        // An exchange whose peer left lives until answered, so a peer reconnecting must
        // not grow them.
        if (event_loop.orphaned_exchanges >= event_loop.max_exchanges)
            return refuse(connection, *exchange, 503, "Too many abandoned requests", {});
        if (endpoint->callback) return endpoint->callback(&server, exchange, endpoint->context);
        auto& batch = *endpoint->batch;
        if (!batch.local_rows.empty()) return deposit_local(server, event_loop, batch, exchange);
        auto tail = atomic_ref<std::uint64_t> {batch.tail};
        // Exchanges of closed connections outlive their admission, so this check alone bounds it.
        // The head goes first: its owner moves it only past deposits it saw, so the tail read after
        // it is never behind it, while a tail read first can be, once other loops deposit and the
        // owner moves the head past them in between.
        std::uint64_t const head = atomic_ref<std::uint64_t> {batch.head}.load(std::memory_order_acquire);
        if (tail.load(std::memory_order_relaxed) - head >= server.requests_budget)
            return refuse(connection, *exchange, 503, "Batch queue full", {});
        auto index = tail.fetch_add(1, std::memory_order_seq_cst);
        atomic_ref<server_exchange_t*> {batch.slots[index & (batch.slots.size() - 1)]}.store(exchange,
                                                                                             std::memory_order_release);
        // A deposit short of the owner's wake tail joins a batch whose deadline bounds its sleep.
        auto wake_state = atomic_ref<wake_state_t> {batch.wake_state};
        if (wake_state.load(std::memory_order_seq_cst) == wake_state_t::sleeping_k &&
            index + 1 >= atomic_ref<std::uint64_t> {batch.wake_tail}.load(std::memory_order_relaxed) &&
            wake_state.exchange(wake_state_t::awake_k, std::memory_order_seq_cst) == wake_state_t::sleeping_k)
            batch.wake.notify();
    }

    /** Adds @p exchange to its loop's row of @p batch, firing the row once it holds the most. */
    static void deposit_local(server_t& server, event_loop_t& event_loop, batch_endpoint_t& batch,
                              server_exchange_t* exchange) noexcept {
        auto& waiting = batch.local_rows[event_loop.index].count;
        auto* const row = batch.local_slots.data() + event_loop.index * batch.max_batch_size;
        row[waiting++] = exchange;
        // A peer may have left since its request joined, before settling drops it
        if (waiting == batch.max_batch_size) waiting = server_t::drop_abandoned(row, waiting);
        if (waiting == batch.max_batch_size)
            fire_local_batch(server, event_loop, batch, batch.statistics.filled_batches);
    }

    /** Hands @p event_loop's row of @p batch to its callback, counted under @p trigger. The row
     *  empties only once the callback returns, so nothing it does lands on a request it holds. */
    static void fire_local_batch(server_t& server, event_loop_t& event_loop, batch_endpoint_t& batch,
                                 std::uint64_t& trigger) noexcept {
        auto& waiting = batch.local_rows[event_loop.index].count;
        tally<atomic_ref>(batch.statistics.batches);
        tally<atomic_ref>(batch.statistics.requests, waiting);
        tally<atomic_ref>(trigger);
        batch.callback(&server, batch.local_slots.data() + event_loop.index * batch.max_batch_size, waiting,
                       batch.context);
        waiting = 0;
    }

    /** When a batch whose oldest request arrived at @p arrived falls due, saturating. */
    static std::uint64_t batch_due_after(std::uint64_t arrived, std::uint64_t max_latency_microseconds) noexcept {
        auto const maximum = (std::numeric_limits<std::uint64_t>::max)();
        return max_latency_microseconds > (maximum - arrived) / 1000
                   ? maximum
                   : arrived + max_latency_microseconds * std::uint64_t {1000};
    }

    /** Settles @p event_loop's row of every local endpoint: drops requests whose peer left, then
     *  serving fires on the minimum or the deadline, draining fires what waits, a cut abandons it.
     *  Leaves the earliest pending deadline in @c batch_due, for the next kernel wait. */
    static void settle_local_batches(server_t& server, event_loop_t& event_loop) noexcept {
        auto const stage = server_stage(server);
        event_loop.batch_due = 0;
        for (batch_endpoint_t* batch : server.batch_endpoints) {
            if (batch->local_rows.empty()) continue;
            auto& waiting = batch->local_rows[event_loop.index].count;
            auto* const row = batch->local_slots.data() + event_loop.index * batch->max_batch_size;
            std::size_t const kept = server_t::drop_abandoned(row, waiting);
            waiting = kept;
            if (!kept) continue;
            if (stage == server_stage_t::cutting_k) {
                for (std::size_t index = 0; index != kept; ++index)
                    server_t::abandon(*static_cast<server_exchange_t*>(row[index]));
                waiting = 0;
                continue;
            }
            std::uint64_t const due = batch_due_after(static_cast<server_exchange_t*>(row[0])->arrived,
                                                      batch->max_latency_microseconds);
            bool const ready = kept >= batch->min_batch_size;
            if (stage == server_stage_t::serving_k && !ready && monotonic_ns() < due) {
                event_loop.batch_due = event_loop.batch_due ? fu::min_of(event_loop.batch_due, due) : due;
                continue;
            }
            fire_local_batch(server, event_loop, *batch,
                             ready ? batch->statistics.ready_batches : batch->statistics.expired_batches);
        }
    }

    /** The endpoint the request whose head parsed at the front of @p unparsed goes to, or null. */
    static endpoint_t* route(server_t& server, connection_t& connection, span<byte_t> unparsed) noexcept {
        auto target = connection.transport.message.target(text_view(unparsed));
        // `OPTIONS *` asks what the server takes, not what one resource does.
        if (target == "*") {
            connection.routed_verbs = every_verb_k;
            return nullptr;
        }
        connection.routed_verbs = 0;
        return static_cast<endpoint_t*>(server.routes.match(extract_path_component<http_t>(target),
                                                            connection.transport.message.verb, nullptr,
                                                            &connection.routed_verbs));
    }

    /** Hands a streamed request to its callback once its head parsed at @p offset of @c input:
     *  the head moves to the exchange, and the body behind it stays in @c input to stream from
     *  where the head ended, which it answers. */
    static std::size_t dispatch_streamed(event_loop_t& event_loop, connection_t& connection,
                                         std::size_t offset) noexcept {
        auto* exchange = enqueue_exchange(event_loop, connection);
        if (!exchange) return offset;
        auto const head = connection.transport.message.headers_length;
        if (ucall_status_t const appended = http_t::append_text(
                exchange->input, {text_view(connection.transport.input).substr(offset, head)});
            appended != ucall_status_success_k) {
            // Never handed out, so the close recycles it.
            exchange->stage = exchange_stage_t::ended_k;
            connection.transport.fail(appended);
            return offset;
        }
        tally<atomic_ref>(event_loop.statistics.bytes_copied, head);
        tally<atomic_ref>(event_loop.statistics.requests);
        exchange->message = connection.transport.message;
        exchange->message.body_length = 0;
        // The connection keeps the framing and decodes the body from where the head ended.
        connection.transport.message.decoded_length = connection.transport.message.chunk_remaining = 0;
        connection.transport.message.cursor = connection.transport.message.scanned = 0;
        connection.transport.message.chunk_state = http_chunk_state_t::size_k;
        auto* endpoint = std::exchange(connection.routed, nullptr);
        exchange->endpoint = endpoint;
        if (event_loop.orphaned_exchanges >= event_loop.max_exchanges) {
            // The body behind the head cannot be framed past, so the connection reads no further.
            connection.transport.receiving = receive_state_t::ended_k;
            exchange->message.connection = http_connection_t::close_k;
            refuse(connection, *exchange, 503, "Too many abandoned requests", {});
            return offset + head;
        }
        exchange->body_stage = body_stage_t::streaming_k;
        connection.streaming = exchange;
        endpoint->callback(event_loop.server, exchange, endpoint->context);
        return offset + head;
    }

    /** Hands a waiting pull @c body_chunk, or the end of the body, and makes its outcome final. */
    static void finish_pull(server_exchange_t& exchange, ucall_status_t status) noexcept {
        // Acquiring the request orders the puller's outcome and view before these reads.
        auto requested = atomic_ref<std::uint32_t> {exchange.shared.pull_requested};
        if (requested.load(std::memory_order_acquire) != pull_waiting_k) return;
        requested.store(pull_unrequested_k, std::memory_order_relaxed);
        auto* outcome = std::exchange(exchange.pull_outcome, nullptr);
        *exchange.pulled_view = {};
        if (status == ucall_status_success_k && !exchange.holds_chunk()) status = exchange.body_status;
        if (status == ucall_status_success_k && exchange.body_slice.release_token) {
            release_pulled_slice(*exchange.event_loop, exchange);
            exchange.pulled_slice = std::exchange(exchange.body_slice, io_completion_t {});
            *exchange.pulled_view = bytes_view({reinterpret_cast<char const*>(exchange.pulled_slice.data),
                                                static_cast<std::size_t>(exchange.pulled_slice.result)});
        }
        else if (status == ucall_status_success_k) {
            std::swap(exchange.pulled_chunk, exchange.body_chunk);
            exchange.body_chunk.clear();
            *exchange.pulled_view = bytes_view(
                text_view(exchange.pulled_chunk).substr(std::exchange(exchange.body_chunk_front, 0)));
        }
        publish<atomic_ref>(outcome, status);
    }

    /** Whether a waiting pull of @p exchange can take bytes or the end now. */
    static bool pull_ready(server_exchange_t& exchange) noexcept {
        return atomic_ref<std::uint32_t> {exchange.shared.pull_requested}.load(std::memory_order_acquire) &&
               (exchange.holds_chunk() || exchange.body_stage == body_stage_t::ended_k);
    }

    /** Decodes what @c input holds of the streamed body from @p offset in place, moves the payload
     *  to @c body_chunk once the last chunk was pulled, and finishes a waiting pull; complete once
     *  the body ended, with @p offset past it. A payload that outweighs what follows takes @c input
     *  whole, the bytes in front of it skipped by its pull, and only what follows is copied back;
     *  any other payload is copied out, so bytes queued behind a body never move per body. */
    static http_parse_t stream_body(connection_t& connection, std::size_t& offset) noexcept {
        auto& exchange = *connection.streaming;
        auto& input = connection.transport.input;
        auto* const counters = connection.transport.statistics;
        // A reply that ended before its body drains the rest, so nothing behind it stalls.
        bool const draining = exchange.stage == exchange_stage_t::ended_k;
        if (draining) {
            exchange.body_chunk.clear();
            exchange.body_chunk_front = 0;
            release_slices(*exchange.event_loop, exchange);
        }
        if (exchange.holds_chunk()) {
            // A chunk kept where its slice landed is the one a waiting pull takes.
            if (pull_ready(exchange)) finish_pull(exchange, ucall_status_success_k);
            return http_parse_t::incomplete_k;
        }
        std::size_t payload = 0, consumed = 0;
        span<byte_t> const bytes {input.data() + offset, input.data() + input.size()};
        auto parsed = http_t::http_stream_body(bytes, connection.transport.message,
                                               connection.network_interface->config->max_request_bytes, payload,
                                               consumed);
        if (parsed != http_parse_t::complete_k && parsed != http_parse_t::incomplete_k) {
            ucall_status_t const failure = parsed == http_parse_t::overflow_k ? ucall_status_overflow_k
                                                                              : ucall_status_malformed_k;
            exchange.body_status = failure;
            finish_pull(exchange, failure);
            exchange.body_stage = body_stage_t::ended_k;
            connection.streaming = nullptr;
            connection.transport.receiving = receive_state_t::ended_k;
            connection.transport.fail(failure);
            return parsed;
        }
        std::size_t const following = bytes.size() - consumed;
        if (payload && !draining && following < payload) {
            std::swap(exchange.body_chunk, input);
            input.clear();
            exchange.body_chunk_front = offset;
            ucall_status_t const kept = http_t::append_text(input,
                                                            {text_view(exchange.body_chunk).substr(offset + consumed)});
            if (counters) tally<atomic_ref>(counters->bytes_copied, following);
            if (kept != ucall_status_success_k) connection.transport.fail(kept);
            // Never grows.
            [[maybe_unused]] st::status_t const shrunk = exchange.body_chunk.resize(offset + payload);
            offset = 0;
        }
        else if (payload && !draining) {
            ucall_status_t const copied = http_t::append_text(exchange.body_chunk, {text_view(bytes.first(payload))});
            if (counters) tally<atomic_ref>(counters->bytes_copied, payload);
            if (copied != ucall_status_success_k) connection.transport.fail(copied);
            offset += consumed;
        }
        else offset += consumed;
        if (parsed == http_parse_t::complete_k) {
            exchange.body_stage = body_stage_t::ended_k;
            connection.streaming = nullptr;
            bool const closes = !connection.transport.message.keep_alive();
            connection.transport.message = {};
            if (closes) connection.transport.receiving = receive_state_t::ended_k;
        }
        else if (connection.transport.peer_stream == peer_stream_t::closed_k) {
            exchange.body_status = ucall_status_connection_closed_k;
            finish_pull(exchange, ucall_status_connection_closed_k);
            exchange.body_stage = body_stage_t::ended_k;
            connection.streaming = nullptr;
            connection.transport.receiving = receive_state_t::ended_k;
        }
        if (pull_ready(exchange)) finish_pull(exchange, ucall_status_success_k);
        return parsed;
    }

    /** The bytes @p connection's peer is bound to send next, as a declared length frames them: the
     *  rest of a request whose head arrived, or of a streamed body, which one pull takes up to the
     *  request cap. Under Noise, the ciphertext already held counts against them, as records only
     *  add bytes to what they carry. */
    static std::size_t known_bytes(connection_t const& connection) noexcept {
        auto const& transport = connection.transport;
        auto const& message = transport.message;
        if (message.framing != http_framing_t::length_k || !message.headers_length) return 0;
        std::size_t const remaining = connection.streaming
                                          ? fu::min_of(message.content_length - message.decoded_length,
                                                       connection.network_interface->config->max_request_bytes)
                                          : message.wire_length - fu::min_of(message.wire_length,
                                                                             transport.input.size() - transport.parsed);
        return remaining - fu::min_of(remaining, transport.encrypted.size());
    }

    /** The bytes of the message being parsed that already arrived: the body decoded so far while it
     *  streams, else what @c input holds of the request. */
    static std::size_t arrived_bytes(connection_t const& connection) noexcept {
        auto const& transport = connection.transport;
        return connection.streaming ? transport.message.decoded_length : transport.input.size() - transport.parsed;
    }

    /** The body bytes @p connection's peer still owes past what its held slice holds, as the head
     *  declared their length, or the most there can be under any other framing. */
    static std::size_t body_rest(connection_t const& connection) noexcept {
        auto const& message = connection.transport.message;
        if (message.framing != http_framing_t::length_k || !message.headers_length)
            return (std::numeric_limits<std::size_t>::max)();
        std::size_t rest = message.content_length - fu::min_of(message.content_length, message.decoded_length);
        if (connection.held_slice.release_token) rest -= fu::min_of(rest, connection.held_rest().size());
        return rest;
    }

    /** Whether the request line opening @p request names HTTP/1.0, which has
     * no interim responses. */
    static bool requests_http_1_0(std::string_view request) noexcept {
        return request.substr(0, http_t::find(request, "\r\n")).ends_with("HTTP/1.0");
    }

    /** The interim @c 100 an expecting client waits for, once nothing is sending and no reply is
     *  ahead of its request, or null; a streamed request owes it only once its handler pulls, and a
     *  body or a final reply arriving first drops it. */
    static io_request_t* continue_request(connection_t& connection) noexcept {
        if (connection.continuing != continue_state_t::owed_k || connection.transport.sending) return nullptr;
        auto* const streamed = connection.streaming;
        if ((!streamed && !connection.transport.message.headers_length) ||
            (streamed && streamed->stage != exchange_stage_t::dispatched_k)) {
            connection.continuing = continue_state_t::none_k;
            return nullptr;
        }
        if (connection.oldest_exchange != streamed ||
            (streamed && !atomic_ref<std::uint32_t> {streamed->shared.pull_requested}.load(std::memory_order_acquire)))
            return nullptr;
        connection.continuing = continue_state_t::none_k;
        std::string_view const interim = "HTTP/1.1 100 Continue\r\n\r\n";
        auto const geometry = connection.transport.tunnel.geometry();
        std::size_t const length = geometry.headroom + interim.size() + geometry.tailroom;
        // The handshake's buffer is free once the connection opened.
        if (length > connection.transport.record.size() && st::failed(connection.transport.record.resize(length))) {
            connection.transport.fail(ucall_status_out_of_memory_k);
            return nullptr;
        }
        std::memcpy(connection.transport.record.data() + geometry.headroom, interim.data(), interim.size());
        span<byte_t> const bytes {connection.transport.record.data(), length};
        if (ucall_status_t const sealed = connection.transport.seal_records(bytes); sealed != ucall_status_success_k) {
            connection.transport.fail(sealed);
            return nullptr;
        }
        return connection.transport.emit_send(bytes);
    }

    /** Queues the refusal of a request that cannot be parsed behind every earlier reply. */
    static void refuse_unparsable(event_loop_t& event_loop, connection_t& connection, http_parse_t parsed) noexcept {
        connection.transport.input.clear();
        connection.transport.message = {};
        connection.routed = nullptr;
        auto* exchange = enqueue_exchange(event_loop, connection);
        if (!exchange) return;
        // A default message never keeps the connection alive.
        exchange->message = {};
        refuse(connection, *exchange,
               parsed == http_parse_t::unsupported_k           ? 501
               : parsed == http_parse_t::unsupported_version_k ? 505
               : parsed == http_parse_t::overflow_k            ? 413
                                                               : 400,
               {}, {});
    }

    /** Steps an open server connection, answering its next queue request or null, by these rules
     *  in order:
     *  R1 replies sent: with the transmit side free, or a gathered send resuming past what it took,
     *     retire the oldest replies' sent segments, then each exchange whose reply ended,
     *     submitting its release first, and a full receive side reads again.
     *  R2 requests: while reading, dispatch each complete request; the depth makes the side full,
     *     and <tt>connection: close</tt>, a peer close, or an unparsable request, refused in its turn,
     *     ends it.
     *  R3 file side: the oldest reply adopts what its replier pushed, in the pass that reads and
     *     sends it, then a free file request advances its files, as @c read_reply steps them,
     *     measuring every file of a deferred head before completing it.
     *  R4 socket side: a free transmit side advances the oldest reply once adopted, gathering the
     *     replies ready behind it into the same send, as @c transmit_reply steps them.
     *  R5 receive: a receive while reading.
     *  R6 done: ended with every reply sent, the connection lingers half-closed until the peer
     *     closes, so request bytes it never read cannot turn the close into a reset. */
    static io_request_t* serve_open(server_t& server, event_loop_t& event_loop, connection_t& connection) noexcept {
        if (connection.transport.transmit_operation == operation_state_t::idle_k &&
            (!connection.transport.sending || connection.uncredited_bytes))
            if (io_request_t* release = replies_t::retire_sent_segments(event_loop, connection)) return release;
        if (connection.transport.stage != transport_stage_t::open_k) return nullptr;
        connection.transport.open_records();
        auto depth = connection.network_interface->config->max_pipelined_requests;
        auto const cap = connection.network_interface->config->max_request_bytes;
        // Requests dispatched so far, which leave `input` together rather than one by one.
        std::size_t consumed = std::exchange(connection.transport.parsed, 0);
        while (connection.transport.stage == transport_stage_t::open_k &&
               connection.transport.receiving == receive_state_t::reading_k) {
            if (connection.held_slice.release_token && consumed == connection.transport.input.size())
                read_held_slice(event_loop, connection, consumed);
            // A streamed body is a barrier: nothing behind it parses until it ended.
            if (connection.streaming) {
                if (stream_body(connection, consumed) == http_parse_t::complete_k) continue;
                // A queue prefetching into a shared ring parks what an unpulled body holds there.
                if (connection.streaming && connection.streaming->holds_chunk())
                    event_loop.queue.receive_pause(connection.transport.descriptor, body_rest(connection));
                break;
            }
            if (connection.outstanding_exchanges == depth) {
                connection.transport.receiving = receive_state_t::full_k;
                spill_held_slice(event_loop, connection);
                break;
            }
            span<byte_t> unparsed {connection.transport.input.data() + consumed,
                                   connection.transport.input.data() + connection.transport.input.size()};
            bool const headless = !connection.transport.message.headers_length;
            // RFC 9112 2.2: some clients end a body with a CRLF, which must not kill
            // the next request.
            if (headless && text_view(unparsed).starts_with("\r\n")) {
                consumed += 2;
                continue;
            }
            auto parsed = http_t::http_parse(unparsed, connection.transport.message, http_role_t::request_k);
            auto const& message = connection.transport.message;
            auto const head = message.headers_length;
            if (headless && head) {
                connection.routed = route(server, connection, unparsed);
                // RFC 9110 10.1.1: such a client sends its body only once told to, or
                // after a timeout.
                connection.continuing = parsed == http_parse_t::incomplete_k &&
                                                !requests_http_1_0(text_view(unparsed)) &&
                                                http_t::equal_ascii_uncased(
                                                    message.header(text_view(unparsed), "expect"), "100-continue")
                                            ? continue_state_t::owed_k
                                            : continue_state_t::none_k;
            }
            bool const head_fits = head ? head <= cap : unparsed.size() <= cap;
            // A parsed head is valid, so what the body holds is the stream's to report.
            if (head && head_fits && connection.routed &&
                connection.routed->body_delivery == ucall_body_delivery_streamed_k) {
                consumed = dispatch_streamed(event_loop, connection, consumed);
                continue;
            }
            bool const body_fits = message.framing != http_framing_t::length_k
                                       ? (parsed == http_parse_t::complete_k ? message.wire_length : unparsed.size()) <=
                                             cap
                                       : message.content_length <= cap - fu::min_of(cap, head);
            if ((!head_fits || (head && !body_fits)) &&
                (parsed == http_parse_t::incomplete_k || parsed == http_parse_t::complete_k))
                parsed = http_parse_t::overflow_k;
            if (parsed == http_parse_t::incomplete_k) {
                // A held slice holds the rest of a request behind a streamed body, its body too.
                if (connection.held_slice.release_token) {
                    read_held_slice(event_loop, connection, consumed);
                    continue;
                }
                if (connection.transport.peer_stream == peer_stream_t::closed_k)
                    connection.transport.receiving = receive_state_t::ended_k;
                break;
            }
            if (parsed != http_parse_t::complete_k) {
                connection.transport.receiving = receive_state_t::ended_k;
                refuse_unparsable(event_loop, connection, parsed);
                consumed = 0;
                break;
            }
            http_t::http_decode_chunks(unparsed, connection.transport.message);
            if (!connection.transport.message.keep_alive()) connection.transport.receiving = receive_state_t::ended_k;
            consumed = dispatch(server, event_loop, connection, consumed);
        }
        // The dispatched front leaves once it outweighs the rest, so a burst moves each byte once.
        if (consumed >= connection.transport.input.size() - consumed)
            connection.transport.drop_front(connection.transport.input, consumed);
        else connection.transport.parsed = consumed;
        connection.transport.aim_receive();
        if (connection.transport.stage != transport_stage_t::open_k) return nullptr;
        if (auto* oldest = connection.oldest_exchange) replies_t::adopt_segments(*oldest);
        if (!connection.file_request_in_flight()) {
            if (auto* next = replies_t::read_reply(event_loop, connection)) return next;
            if (connection.transport.stage != transport_stage_t::open_k) return nullptr;
        }
        if (connection.transport.transmit_operation == operation_state_t::idle_k) {
            if (auto* next = continue_request(connection)) return next;
            if (auto* next = replies_t::transmit_reply(event_loop, connection)) return next;
            if (connection.transport.stage != transport_stage_t::open_k) return nullptr;
        }
        // A streamed body reads on only once its last chunk was pulled.
        // A held slice is read through before the socket is, so a stream prefetching into a shared
        // ring pauses meanwhile rather than filling it.
        if (connection.held_slice.release_token)
            event_loop.queue.receive_pause(connection.transport.descriptor, body_rest(connection));
        if (connection.transport.receiving == receive_state_t::reading_k &&
            connection.transport.receive_operation == operation_state_t::idle_k &&
            !connection.held_slice.release_token && (!connection.streaming || !connection.streaming->holds_chunk()))
            return connection.transport.emit_receive(known_bytes(connection), arrived_bytes(connection));
        if (connection.transport.receiving == receive_state_t::ended_k && !connection.oldest_exchange &&
            connection.transport.transmitting == transmit_state_t::idle_k) {
            // A peer that closed left nothing unread, so only a live receive side lingers.
            if (connection.transport.peer_stream == peer_stream_t::closed_k)
                connection.transport.fail(ucall_status_success_k);
            else {
                connection.transport.stage = transport_stage_t::lingering_k;
                connection.transport.deadline = deadline_after(linger_microseconds_k);
            }
        }
        return nullptr;
    }

    /** The orders of @p network_interface's connections on @p event_loop. */
    static interface_order_t& interface_order(server_t& server, event_loop_t& event_loop,
                                              network_interface_t const& network_interface) noexcept {
        return event_loop
            .interface_orders[static_cast<std::size_t>(&network_interface - server.network_interfaces.data())];
    }

    /** The order links of a loop's connections by index, as its intrusive lists walk them. */
    struct order_links_t {

        /** The loop whose connections the indices name. */
        event_loop_t& event_loop;

        order_link_t& operator[](std::uint32_t index) const noexcept {
            return event_loop.connections[index].order_link;
        }
    };
    static st::intrusive_list<std::uint32_t>& order_list(event_loop_t& event_loop, connection_t& connection,
                                                         connection_order_t order) noexcept {
        return order == connection_order_t::expiring_k
                   ? event_loop.expiring
                   : interface_order(*event_loop.server, event_loop, *connection.network_interface).keepalive;
    }

    /** Takes @p connection off whichever order holds it. */
    static void unlist(event_loop_t& event_loop, connection_t& connection) noexcept {
        if (connection.order == connection_order_t::unlisted_k) return;
        order_links_t links {event_loop};
        auto const index = static_cast<std::uint32_t>(&connection - event_loop.connections.data());
        [[maybe_unused]] st::status_t const erased =
            order_list(event_loop, connection, connection.order).erase(links, index);
        connection.order = connection_order_t::unlisted_k;
    }

    /** Moves @p connection to the newest end of @p order. */
    static void relist(event_loop_t& event_loop, connection_t& connection, connection_order_t order) noexcept {
        unlist(event_loop, connection);
        order_links_t links {event_loop};
        auto const index = static_cast<std::uint32_t>(&connection - event_loop.connections.data());
        order_list(event_loop, connection, order).push(links, index);
        connection.order = order;
    }
    static void release_admission(server_t& server, network_interface_t& network_interface) noexcept {
        auto before = atomic_ref<std::size_t> {network_interface.active}.fetch_sub(1, std::memory_order_relaxed);
        if (before == network_interface.config->max_concurrent_connections)
            for (auto& event_loop : server.event_loops) event_loop->notify();
    }
    static server_stage_t server_stage(server_t& server) noexcept {
        return static_cast<server_stage_t>(atomic_ref<std::uint32_t> {server.stage}.load(std::memory_order_acquire));
    }

    /** Takes @p connection off its loop's queue of streams waiting for a window. */
    static void leave_window_queue(event_loop_t& event_loop, connection_t& connection) noexcept {
        auto& pool = event_loop.file_windows;
        connection.file_reading = file_read_state_t::idle_k;
        connection_t* previous = nullptr;
        for (connection_t* waiting = pool.oldest_waiting_connection; waiting != &connection;
             waiting = waiting->next_waiting_connection)
            previous = waiting;
        connection_t* next = std::exchange(connection.next_waiting_connection, nullptr);
        (previous ? previous->next_waiting_connection : pool.oldest_waiting_connection) = next;
        if (pool.newest_waiting_connection == &connection) pool.newest_waiting_connection = previous;
    }
    static void advance_connection(server_t& server, event_loop_t& event_loop, connection_t& connection,
                                   server_stage_t server_stage) noexcept {
        auto& queue = event_loop.queue;
        auto const entered = connection.transport.stage;
        server_exchange_t const* const held = connection.oldest_exchange;
        if (entered == transport_stage_t::idle_k) return;
        tally<atomic_ref>(event_loop.statistics.ready_passes);
        // A drain closes idle connections and lets busy ones close after their last reply.
        if (server_stage == server_stage_t::draining_k &&
            (connection.transport.stage == transport_stage_t::open_k ||
             connection.transport.stage == transport_stage_t::handshake_k)) {
            if (!connection.oldest_exchange) connection.transport.fail(ucall_status_connection_closed_k);
            else if (!connection.streaming) connection.transport.receiving = receive_state_t::ended_k;
        }
        if (server_stage == server_stage_t::cutting_k && connection.transport.stage != transport_stage_t::closing_k &&
            connection.transport.stage != transport_stage_t::closing_socket_k &&
            connection.transport.stage != transport_stage_t::closed_holding_k &&
            connection.transport.stage != transport_stage_t::closed_k) {
            // A reply cut off at stop must not read as whole; a linger would only delay the peer.
            if (connection.oldest_exchange || connection.transport.stage == transport_stage_t::releasing_k)
                connection.transport.close_mode = close_mode_t::reset_k;
            connection.transport.fail(ucall_status_connection_closed_k);
        }
        for (;;) {
            io_request_t* next = nullptr;
            if (connection.transport.stage == transport_stage_t::closing_k ||
                connection.transport.stage == transport_stage_t::closing_socket_k) {
                // Every closing pass starts here, and no request joins a closing connection, so the
                // marking stops at the first exchange an earlier pass marked.
                server_exchange_t* exchange = connection.oldest_exchange;
                while (exchange && !(atomic_ref<std::uint32_t> {exchange->shared.state}.fetch_or(
                                         peer_left_k, std::memory_order_release) &
                                     peer_left_k))
                    exchange = exchange->next_queued;
                if (connection.file_reading == file_read_state_t::waiting_window_k)
                    leave_window_queue(event_loop, connection);
                next = replies_t::drain_releases(event_loop, connection);
            }
            if (!next) next = connection.advance();
            if (!next && connection.transport.stage == transport_stage_t::open_k) {
                next = serve_open(server, event_loop, connection);
                // A stage serve_open left takes its releases and its close from the top.
                if (!next && connection.transport.stage != transport_stage_t::open_k) continue;
            }
            if (!next) break;
            if (next->operation == io_operation_t::close_k &&
                connection.transport.close_mode == close_mode_t::reset_k) {
                [[maybe_unused]] ucall_status_t const reset = queue.reset_on_close(connection.transport.descriptor);
                connection.transport.close_mode = close_mode_t::orderly_k;
            }
            queue.submit(*next);
            if (next->operation == io_operation_t::zero_copy_release_k)
                replies_t::release_submitted(event_loop, connection, *next);
            else connection.submitted(*next);
        }
        auto const stage = connection.transport.stage;
        server_exchange_t const* const oldest = connection.oldest_exchange;
        // Only a connection that carried a request keeps alive: one admitted before its first
        // request arrived, mid-handshake or not, is never evicted, as its peer may have sent that
        // request already and could not tell whether it was processed.
        bool const carried = held || oldest || connection.order == connection_order_t::keepalive_k;
        // Saturation evicts the connection that progressed least recently and holds no request, or
        // only a streamed one waiting on its peer: every byte pulled, and no reply adopted.
        if ((stage == transport_stage_t::open_k || stage == transport_stage_t::handshake_k) && carried &&
            (!oldest || (oldest == connection.streaming && oldest->stage == exchange_stage_t::dispatched_k &&
                         !oldest->holds_chunk()))) {
            relist(event_loop, connection, connection_order_t::keepalive_k);
            // A peer parked while every connection was busy evicts the first to turn idle.
            evict(event_loop, *connection.network_interface,
                  interface_order(server, event_loop, *connection.network_interface));
        }
        // Lingers and releases all wait linger_microseconds_k from their start, so appending
        // keeps deadline order.
        else if (lingers(stage) ? !lingers(entered) : stage == transport_stage_t::releasing_k && stage != entered)
            relist(event_loop, connection, connection_order_t::expiring_k);
        else if (connection.order == connection_order_t::keepalive_k) unlist(event_loop, connection);
        // The close waits until the other operations complete or are cancelled.
        if (connection.transport.stage == transport_stage_t::closing_k) {
            if (connection.transport.receive_operation == operation_state_t::submitted_k)
                queue.cancel(connection.transport.receive_request);
            if (connection.transport.transmit_operation == operation_state_t::submitted_k)
                queue.cancel(connection.transport.transmit_request);
            if (connection.file_request_in_flight()) queue.cancel(connection.file_read_request);
        }
        // A reset close purges what the kernel held, whose releases still arrive after it.
        if (connection.transport.stage == transport_stage_t::closed_k) {
            replies_t::detach(event_loop, connection);
            unlist(event_loop, connection);
            // A descriptor just came free, so the reserves the residue held closed reopen now.
            if (std::exchange(event_loop.accept_deadline, 0)) reopen_idle_reserves(event_loop);
            if (auto* counters = connection.transport.interface_statistics)
                atomic_ref<std::uint64_t> {counters->connections}.store(counters->connections - 1,
                                                                        std::memory_order_relaxed);
            if (connection.transport.status == ucall_status_handshake_failed_k)
                formatting_t::log_line(
                    server.config.log, ucall_log_level_warning_k, "handshake_failed",
                    {{"fault", tunnel::secure_tunnel_fault_name(connection.transport.tunnel.fault())},
                     {"address", text_view(connection.network_interface->config->address)}});
            connection.transport.tunnel.clear();
            connection.transport.input.clear();
            connection.transport.parsed = 0;
            if (connection.held_slice.release_token)
                event_loop.queue.release(std::exchange(connection.held_slice, io_completion_t {}));
            connection.transport.encrypted.clear();
            connection.transport.sending = nullptr;
            connection.transport.output_offset = 0;
            connection.transport.peer_stream = peer_stream_t::writing_k;
            connection.transport.stage = transport_stage_t::idle_k;
            connection.next = event_loop.idle;
            event_loop.idle = &connection;
            --event_loop.open_connections;
            pass_freed_record(server, event_loop, *connection.network_interface);
            // A drain no arrival paces asks at each close whether only stalled peers are left.
            if (event_loop.stage == event_loop_stage_t::draining_k) cut_stalled(event_loop);
        }
    }

    /** Seats the peer parked on @p network_interface under an admission it already holds, on a
     *  record just freed, and parks the one queued behind it in turn. */
    static void seat_parked(server_t& server, event_loop_t& event_loop,
                            network_interface_t& network_interface) noexcept {
        auto& order = interface_order(server, event_loop, network_interface);
        order.eviction = eviction_t::none_k;
        admit(server, event_loop, network_interface, std::exchange(order.parked, -1), order.parked_peer);
        if (order.queued < 0) return;
        park(event_loop, network_interface, order, std::exchange(order.queued, -1), order.queued_peer);
        evict(event_loop, network_interface, order);
    }

    /** Hands the record a connection of @p closed just freed to a parked peer: its admission
     *  passes straight to a peer its own interface parked, or else is released, and a peer another
     *  interface parked takes the record under an admission of its own, as the loop's interfaces
     *  share its records. */
    static void pass_freed_record(server_t& server, event_loop_t& event_loop, network_interface_t& closed) noexcept {
        if (interface_order(server, event_loop, closed).parked >= 0) return seat_parked(server, event_loop, closed);
        release_admission(server, closed);
        for (auto& acceptor : event_loop.interface_acceptors) {
            auto& network_interface = *acceptor.network_interface;
            auto active = atomic_ref<std::size_t> {network_interface.active};
            std::size_t const limit = network_interface.config->max_concurrent_connections;
            if (interface_order(server, event_loop, network_interface).parked < 0 ||
                active.fetch_add_if_at_most(1, limit, std::memory_order_relaxed) >= limit)
                continue;
            return seat_parked(server, event_loop, network_interface);
        }
    }

    /** Resets every connection of a draining loop once all that are left stalled since the last
     *  close, and counts sends as progress from here on. */
    static void cut_stalled(event_loop_t& event_loop) noexcept {
        bool only_stalled = true;
        for (auto& connection : event_loop.connections)
            only_stalled = only_stalled &&
                           (connection.transport.stage == transport_stage_t::idle_k || stalled(connection));
        for (auto& connection : event_loop.connections) {
            if (only_stalled && connection.transport.stage != transport_stage_t::idle_k) cut(event_loop, connection);
            connection.transport.progress = transmit_progress_t::stalled_k;
        }
    }

    /** When a request handed out at @p arrived falls past the server's reply deadline. */
    static std::uint64_t reply_due_after(event_loop_t const& event_loop, std::uint64_t arrived) noexcept {
        return batch_due_after(arrived, event_loop.server->config.reply_timeout_microseconds);
    }

    /** Answers 504 the requests @p event_loop handed out that no reply claimed within the reply
     *  deadline, and cuts the open streams no part reached within it, once @c reply_due passed,
     *  then notes when the oldest left falls due. A drain waits for held requests as long. */
    static void answer_overdue(event_loop_t& event_loop, server_stage_t stage) noexcept {
        std::uint64_t const now = monotonic_ns();
        if (stage == server_stage_t::cutting_k || !event_loop.reply_due || now < event_loop.reply_due) return;
        event_loop.reply_due = 0;
        for (auto& connection : event_loop.connections) answer_overdue_on(event_loop, connection, now);
    }

    /** One connection's share of @c answer_overdue, which stops at a stream it cuts. */
    static void answer_overdue_on(event_loop_t& event_loop, connection_t& connection, std::uint64_t now) noexcept {
        for (auto* exchange = connection.oldest_exchange; exchange; exchange = exchange->next_queued) {
            bool const streaming = exchange->stage == exchange_stage_t::collected_k;
            if (!streaming && exchange->stage != exchange_stage_t::dispatched_k) continue;
            std::uint64_t const due = reply_due_after(event_loop, streaming ? exchange->progressed : exchange->arrived);
            if (now < due) {
                if (!event_loop.reply_due || due < event_loop.reply_due) event_loop.reply_due = due;
                continue;
            }
            if (streaming) return cut_stream(event_loop, connection, *exchange);
            expire(event_loop, connection, *exchange);
        }
    }

    /** Cuts the open stream of @p exchange, which no part reached within the reply deadline: its
     *  connection closes after what was sent, so the peer reads the body as cut short, and a reset
     *  only where the close itself would end the body. The stream's outcome reports the timeout
     *  once the connection let go of it, and the exchange waits for its holder to give it back. */
    static void cut_stream(event_loop_t& event_loop, connection_t& connection, server_exchange_t& exchange) noexcept {
        tally<atomic_ref>(event_loop.statistics.replies_timed_out);
        atomic_ref<std::uint32_t> {exchange.shared.state}.set_bits(expired_k, std::memory_order_release);
        exchange.ended_status = ucall_status_timeout_k;
        if (exchange.framing == reply_framing_t::until_close_k) connection.transport.close_mode = close_mode_t::reset_k;
        connection.transport.fail(ucall_status_timeout_k);
        mark_ready(event_loop, connection);
    }

    /** Answers @p exchange 504 in place of its holder, unless a reply claimed it first, and marks
     *  it expired, so its record waits for the holder to hand it back. */
    static void expire(event_loop_t& event_loop, connection_t& connection, server_exchange_t& exchange) noexcept {
        auto state = atomic_ref<std::uint32_t> {exchange.shared.state};
        std::uint32_t seen = state.load(std::memory_order_relaxed);
        for (;;) {
            // A replier claiming it may still give it up, so the loop looks again a deadline on.
            if (seen & claimed_k) {
                std::uint64_t const retry = reply_due_after(event_loop, monotonic_ns());
                if (!event_loop.reply_due || retry < event_loop.reply_due) event_loop.reply_due = retry;
                return;
            }
            if (state.compare_exchange_weak(seen, seen | claimed_k | expired_k, std::memory_order_acq_rel,
                                            std::memory_order_relaxed))
                break;
        }
        tally<atomic_ref>(event_loop.statistics.replies_timed_out);
        ucall_bytes_view_t const header = bytes_view("content-type: text/plain");
        ucall_reply_part_t part {};
        part.data.bytes = bytes_view("The handler did not reply in time");
        exchange.reply_status = ucall_http_status_gateway_timeout_k;
        // One that cannot be serialized ends empty, and its connection closes.
        if (formatting_t::serialize_reply(exchange, ucall_http_status_gateway_timeout_k, {&header, 1}, {&part, 1}) !=
            ucall_status_success_k)
            connection.transport.fail(ucall_status_out_of_memory_k);
        state.fetch_or(replied_k, std::memory_order_release);
        replies_t::push_segment(exchange, exchange.end_segment);
    }

    /** Ends every linger whose deadline passed, and resets every close whose deadline
     *  passed while the kernel still held what it sent, oldest first; entries that already
     *  moved on just leave. */
    static void expire_releases(event_loop_t& event_loop) noexcept {
        std::uint64_t const now = monotonic_ns();
        while (!event_loop.expiring.empty()) {
            auto& connection = event_loop.connections[event_loop.expiring.oldest];
            if (connection.transport.deadline > now) return;
            unlist(event_loop, connection);
            if (lingers(connection.transport.stage)) connection.transport.fail(ucall_status_success_k);
            else if (connection.transport.stage == transport_stage_t::releasing_k) {
                connection.transport.close_mode = close_mode_t::reset_k;
                tally<atomic_ref>(event_loop.statistics.linger_resets);
                formatting_t::log_line(event_loop.server->config.log, ucall_log_level_info_k, "linger_reset",
                                       {{"address", text_view(connection.network_interface->config->address)}});
                connection.transport.stage = transport_stage_t::closing_k;
            }
            else continue;
            mark_ready(event_loop, connection);
        }
    }

    /** When the oldest linger or release expires, or zero when none waits. */
    static std::uint64_t release_deadline(event_loop_t const& event_loop) noexcept {
        return event_loop.expiring.empty() ? 0 : event_loop.connections[event_loop.expiring.oldest].transport.deadline;
    }

    /** Whether @p stage waits out the linger after a last reply, before or after its FIN. */
    static bool lingers(transport_stage_t stage) noexcept {
        return stage == transport_stage_t::lingering_k || stage == transport_stage_t::discarding_k;
    }
    static void server_progress(server_t& server, event_loop_t& event_loop) noexcept {
        auto& queue = event_loop.queue;
        auto stage = server_stage(server);
        for (auto& acceptor : event_loop.interface_acceptors) {
            auto& network_interface = *acceptor.network_interface;
            auto& order = interface_order(server, event_loop, network_interface);
            if (stage != server_stage_t::serving_k) {
                // An open listener keeps completing handshakes that no loop will accept.
                if (acceptor.stage == acceptor_stage_t::accepting_k || acceptor.stage == acceptor_stage_t::probing_k ||
                    acceptor.stage == acceptor_stage_t::shedding_accept_k)
                    queue.cancel(acceptor.request);
                else if (acceptor.request.descriptor >= 0) {
                    queue.close_socket(acceptor.request.descriptor);
                    acceptor.request.descriptor = -1;
                }
                if (order.parked >= 0) queue.close_socket(std::exchange(order.parked, -1));
                if (order.queued >= 0) queue.close_socket(std::exchange(order.queued, -1));
                order.eviction = eviction_t::none_k;
                continue;
            }
            // Nothing accepts without a reserve, which the residue holds closed until its deadline.
            if (acceptor.stage == acceptor_stage_t::idle_k && acceptor.reserve_descriptor < 0) {
                if (event_loop.accept_deadline && monotonic_ns() < event_loop.accept_deadline) continue;
                event_loop.accept_deadline = 0;
                reopen_reserve(event_loop, acceptor);
                if (acceptor.reserve_descriptor < 0) continue;
            }
            // A pending accept reads its budget at each attempt, so every round renews it.
            if (acceptor.stage == acceptor_stage_t::accepting_k) aim_accept(event_loop, acceptor);
            // One peer queues behind a parked one that nothing closes for yet.
            if (acceptor.stage != acceptor_stage_t::idle_k || order.queued >= 0 ||
                (order.parked >= 0 && order.eviction != eviction_t::none_k))
                continue;
            auto active = atomic_ref<std::size_t> {network_interface.active};
            auto const limit = network_interface.config->max_concurrent_connections;
            bool const admitted = event_loop.idle &&
                                  active.fetch_add_if_at_most(1, limit, std::memory_order_relaxed) < limit;
            auto accepting = atomic_ref<std::size_t> {network_interface.accepting};
            // Saturated by connections, not by other loops' pending accepts, an accept probes for a
            // peer to evict for, as does a loop out of connections whose listener no other loop
            // drains, since the kernel hashes peers to it whatever room the others have.
            bool const loop_saturated = !event_loop.idle &&
                                        network_interface.listen_queues == listen_queues_t::per_loop_k;
            if (!admitted && !loop_saturated &&
                active.load(std::memory_order_relaxed) - accepting.load(std::memory_order_relaxed) < limit)
                continue;
            acceptor.stage = admitted ? acceptor_stage_t::accepting_k : acceptor_stage_t::probing_k;
            if (admitted) accepting.store_add(1, std::memory_order_relaxed);
            aim_accept(event_loop, acceptor);
            queue.submit(acceptor.request);
        }
        collect_replies(event_loop);
        expire_releases(event_loop);
        if (stage != server_stage_t::cutting_k) metrics_t::emit_metrics(server, event_loop);
        else if (event_loop.metrics.state == metrics_state_t::sending_k) queue.cancel(event_loop.metrics.send_request);
        auto const loop_stage = stage == server_stage_t::cutting_k ? event_loop_stage_t::cutting_k
                                                                   : event_loop_stage_t::draining_k;
        if (stage != server_stage_t::serving_k && event_loop.stage < loop_stage) {
            // Each connection sees every new stage once; later passes move what completions mark.
            for (auto& connection : event_loop.connections) {
                if (connection.transport.stage != transport_stage_t::idle_k) mark_ready(event_loop, connection);
                connection.transport.progress = transmit_progress_t::stalled_k;
            }
            event_loop.stage = loop_stage;
        }
        do {
            for (auto* connection = std::exchange(event_loop.ready, nullptr); connection;) {
                auto& current = *connection;
                connection = current.next;
                // A handshake waits its turn behind the open connections, still listed as ready.
                if (stage == server_stage_t::serving_k && current.transport.stage == transport_stage_t::handshake_k) {
                    current.next = nullptr;
                    (event_loop.newest_handshake ? event_loop.newest_handshake->next
                                                 : event_loop.oldest_handshake) = &current;
                    event_loop.newest_handshake = &current;
                    continue;
                }
                current.transport.readiness = listing_t::unlisted_k;
                advance_connection(server, event_loop, current, stage);
            }
            settle_local_batches(server, event_loop);
            answer_overdue(event_loop, stage);
        } while (collect_replies(event_loop) == ucall_status_success_k);
        // One handshake step a pass; a stop, or a connection that left its handshake, costs none.
        for (bool stepped = false; event_loop.oldest_handshake && !stepped;) {
            auto& current = *event_loop.oldest_handshake;
            event_loop.oldest_handshake = current.next;
            if (!event_loop.oldest_handshake) event_loop.newest_handshake = nullptr;
            stepped = stage == server_stage_t::serving_k && current.transport.stage == transport_stage_t::handshake_k;
            current.transport.readiness = listing_t::unlisted_k;
            advance_connection(server, event_loop, current, stage);
        }
        if (stage != server_stage_t::serving_k) {
            bool busy = event_loop.open_connections != 0 || event_loop.metrics.state == metrics_state_t::sending_k;
            for (auto& acceptor : event_loop.interface_acceptors) busy |= acceptor.stage != acceptor_stage_t::idle_k;
            if (!busy) {
                if (event_loop.metrics.state != metrics_state_t::closed_k) {
                    queue.close_socket(event_loop.metrics.send_request.descriptor);
                    event_loop.metrics.state = metrics_state_t::closed_k;
                }
                for ([[maybe_unused]] auto const& acceptor : event_loop.interface_acceptors)
                    assert((acceptor.reserve_descriptor >= 0 || event_loop.accept_deadline) &&
                           "an idle loop's reserves are open unless the residue holds them closed");
                retire_event_loop(server, event_loop);
            }
        }
    }

    /** Retires @p event_loop for good, and once every loop is retired, wakes the batch polling
     *  owners a drained server keeps answering, as no deposit can follow. */
    static void retire_event_loop(server_t& server, event_loop_t& event_loop) noexcept {
        // Retire the queue on its polling owner; a single-issuer ring completes nothing elsewhere.
        event_loop.queue.stop();
        if (event_loop.stage != event_loop_stage_t::unopened_k) server.lifetime.template leave<waiter_t, atomic_ref>();
        event_loop.stage = event_loop_stage_t::retired_k;
        auto retired = atomic_ref<std::uint32_t> {server.retired_event_loops};
        if (retired.fetch_add(1, std::memory_order_acq_rel) + 1 == server.event_loops.size())
            for (auto* endpoint : server.batch_endpoints) endpoint->wake.notify();
    }

    /** Records of @p event_loop that no connection holds and no accept but @p asking's may still
     *  take: the loop's acceptors, one per interface, draw on the same records, so each accept
     *  takes only as many peers as the others left seats for. */
    static std::size_t unpromised_records(event_loop_t const& event_loop, interface_acceptor_t const& asking) noexcept {
        std::size_t promised = 0;
        for (auto const& acceptor : event_loop.interface_acceptors)
            if (&acceptor != &asking && acceptor.stage == acceptor_stage_t::accepting_k)
                promised += acceptor.request.length;
        std::size_t const idle = event_loop.connections.size() - event_loop.open_connections;
        return idle > promised ? idle - promised : 0;
    }

    /** Points @p acceptor's accept at its first peer address, for as many connections as it may
     *  take at once: the admission a submitted accept holds, and what the interface's budget and
     *  its share of the loop's unpromised records still admit beside it; a probe takes one. */
    static void aim_accept(event_loop_t const& event_loop, interface_acceptor_t& acceptor) noexcept {
        std::size_t headroom = 0;
        if (acceptor.stage == acceptor_stage_t::accepting_k) {
            std::size_t const limit = acceptor.network_interface->config->max_concurrent_connections;
            std::size_t const active = atomic_ref<std::size_t> {acceptor.network_interface->active}.load(
                std::memory_order_relaxed);
            // Each interface still accepting takes an even share of the records the others left,
            // so one interface's accept cannot promise the seats another's peers need.
            std::size_t accepting = 1;
            for (auto const& other : event_loop.interface_acceptors)
                accepting += &other != &acceptor && other.stage == acceptor_stage_t::accepting_k;
            std::size_t const share = unpromised_records(event_loop, acceptor) / accepting;
            headroom = fu::min_of(fu::min_of(limit > active ? limit - active : 0, share ? share - 1 : 0),
                                  acceptor.peer_addresses.size() - 1);
        }
        acceptor.request.data = bytes_of(acceptor.peer_addresses.data(), 1).data();
        acceptor.request.length = 1 + headroom;
    }

    /** Frees the reserve so the accept queued behind an exhausted table goes through, refusing its
     *  peer; a shed takes no admission. A shed accept refused again, as kernel memory or another
     *  thread can make it, or one without a reserve to free, leaves the reserve closed until a
     *  close frees a descriptor or @c accept_deadline passes. */
    static void shed_accept(event_loop_t& event_loop, interface_acceptor_t& acceptor,
                            acceptor_stage_t failed) noexcept {
        if (failed == acceptor_stage_t::shedding_accept_k || acceptor.reserve_descriptor < 0) {
            if (!event_loop.accept_deadline) event_loop.accept_deadline = deadline_after(linger_microseconds_k);
            return;
        }
        socket_close(std::exchange(acceptor.reserve_descriptor, -1));
        acceptor.stage = acceptor_stage_t::shedding_accept_k;
        aim_accept(event_loop, acceptor);
        event_loop.queue.submit(acceptor.request);
    }

    /** Closes the shed peer once its refusal is done, counts it, and reopens the reserve. */
    static void shed_sent(event_loop_t& event_loop, interface_acceptor_t& acceptor) noexcept {
        event_loop.queue.close_socket(std::exchange(acceptor.shed_request.descriptor, -1));
        tally<atomic_ref>(event_loop.statistics.shed_connections);
        acceptor.stage = acceptor_stage_t::idle_k;
        reopen_reserve(event_loop, acceptor);
    }

    /** Reopens the reserve of every idle acceptor of @p event_loop. */
    static void reopen_idle_reserves(event_loop_t& event_loop) noexcept {
        for (auto& acceptor : event_loop.interface_acceptors)
            if (acceptor.stage == acceptor_stage_t::idle_k) reopen_reserve(event_loop, acceptor);
    }

    /** Reopens @p acceptor's reserve, or, refused, holds it closed until a close frees a descriptor
     *  or @c accept_deadline passes. */
    static void reopen_reserve(event_loop_t& event_loop, interface_acceptor_t& acceptor) noexcept {
        if (acceptor.reserve_descriptor < 0)
            acceptor.reserve_descriptor = socket_open(acceptor.network_interface->family);
        if (acceptor.reserve_descriptor < 0 && !event_loop.accept_deadline)
            event_loop.accept_deadline = deadline_after(linger_microseconds_k);
    }

    /** The acceptor whose refusal @p request sends, or null. */
    static interface_acceptor_t* shedding_acceptor(event_loop_t& event_loop, io_request_t const* request) noexcept {
        for (auto& acceptor : event_loop.interface_acceptors)
            if (request == &acceptor.shed_request) return &acceptor;
        return nullptr;
    }

    /** Takes one connection an accept completed with, or its failure. An accept stays pending while
     *  its completions say so, each further connection then taking an admission of its own, and
     *  ends, cancelled, once none is left. */
    static void accepted(io_completion_t const& completion) noexcept {
        auto& acceptor = *static_cast<interface_acceptor_t*>(completion.request->context);
        auto& event_loop = *acceptor.event_loop;
        auto& server = *event_loop.server;
        auto& network_interface = *acceptor.network_interface;
        bool const pending = completion.continuation == io::io_continuation_t::pending_k;
        auto const stage = pending ? acceptor.stage : std::exchange(acceptor.stage, acceptor_stage_t::idle_k);
        if (stage == acceptor_stage_t::accepting_k && !pending)
            atomic_ref<std::size_t> {network_interface.accepting}.store_sub(1, std::memory_order_relaxed);
        if (completion.result < 0) {
            if (stage == acceptor_stage_t::accepting_k) release_admission(server, network_interface);
            auto const failure = utilities::accept_failure(static_cast<int>(-completion.result));
            if (stage == acceptor_stage_t::shedding_accept_k && failure != accept_failure_t::exhausted_k)
                reopen_reserve(event_loop, acceptor);
            if (failure == accept_failure_t::peer_k) return;
            char digits[std::numeric_limits<int>::digits10 + 1];
            formatting_t::log_line(
                server.config.log,
                failure == accept_failure_t::exhausted_k ? ucall_log_level_warning_k : ucall_log_level_error_k,
                failure == accept_failure_t::exhausted_k ? "accept_exhausted" : "accept_failed",
                {{"errno", formatting_t::format_decimal(digits, -completion.result)},
                 {"address", text_view(network_interface.config->address)}});
            if (failure == accept_failure_t::broken_k) {
                atomic_ref<ucall_status_t> {server.failure}.store(ucall_status_io_k, std::memory_order_release);
                return server_t::server_cut(server);
            }
            return shed_accept(event_loop, acceptor, stage);
        }
        descriptor_t const descriptor = completion.result;
        // A connection the accept took on its way names its own address; the last one, where the
        // request now points.
        byte_t const* const written = completion.data ? completion.data : completion.request->data;
        auto const peer = formatting_t::peer_address(reinterpret_cast<io_peer_address_t const*>(written)->address);
        auto active = atomic_ref<std::size_t> {network_interface.active};
        auto const limit = network_interface.config->max_concurrent_connections;
        if (stage == acceptor_stage_t::accepting_k) {
            // The loop's other interfaces accept onto the same records, so the one this admission
            // counted on may be taken; a peer finding none waits as a probed one does rather than
            // losing the request it may have sent.
            bool const seated = event_loop.idle;
            if (seated) admit(server, event_loop, network_interface, descriptor, peer);
            else release_admission(server, network_interface);
            if (pending) {
                // The accept still pending holds an admission of its own, or, saturated, ends.
                if (event_loop.idle && active.fetch_add_if_at_most(1, limit, std::memory_order_relaxed) < limit) return;
                atomic_ref<std::size_t> {network_interface.accepting}.store_sub(1, std::memory_order_relaxed);
                acceptor.stage = acceptor_stage_t::probing_k;
                event_loop.queue.cancel(*completion.request);
            }
            if (seated) return;
        }
        if (stage == acceptor_stage_t::shedding_accept_k)
            acceptor.reserve_descriptor = socket_open(network_interface.family);
        // A reserve that reopens shows the descriptor freed for a shed peer was not the last, so
        // only a peer that took the last is refused: a plaintext one reads `shed_reply_k` before
        // the close, and a Noise one, which no plaintext reaches, takes a reset.
        if (stage == acceptor_stage_t::shedding_accept_k && acceptor.reserve_descriptor < 0) {
            acceptor.stage = acceptor_stage_t::shedding_refusal_k;
            acceptor.shed_request = {.operation = io_operation_t::send_k,
                                     .descriptor = descriptor,
                                     .context = &acceptor};
            if (network_interface.config->security != ucall_security_none_k) {
                [[maybe_unused]] ucall_status_t const reset = event_loop.queue.reset_on_close(descriptor);
                return shed_sent(event_loop, acceptor);
            }
            static_assert(shed_reply_k.size() <= sizeof(io_peer_address_t),
                          "the refusal is written into the accepted peer's address buffer, which must hold it");
            // The accept is done with its peer address, and a send takes writable bytes.
            byte_t* const reply = bytes_of(acceptor.peer_addresses.data(), 1).data();
            std::memcpy(reply, shed_reply_k.data(), shed_reply_k.size());
            acceptor.shed_request.data = reply;
            acceptor.shed_request.length = shed_reply_k.size();
            event_loop.queue.submit(acceptor.shed_request);
            return;
        }
        // A probe or a shed accept took no admission, so it admits only what a close freed
        // meanwhile, or else evicts.
        if (event_loop.idle && active.fetch_add_if_at_most(1, limit, std::memory_order_relaxed) < limit)
            return admit(server, event_loop, network_interface, descriptor, peer);
        auto& order = interface_order(server, event_loop, network_interface);
        if (server_stage(server) != server_stage_t::serving_k || order.queued >= 0) {
            event_loop.queue.close_socket(descriptor);
            return;
        }
        // The next close passes its slot to the parked peer, so admission never passes its budget.
        if (order.parked < 0) park(event_loop, network_interface, order, descriptor, peer);
        else {
            order.queued = descriptor;
            order.queued_peer = peer;
        }
        evict(event_loop, network_interface, order);
    }

    /** Whether @p connection only waits for its peer to take a reply the application finished,
     *  with a send the socket took nothing of since the loop last asked, or with no send or file
     *  read in flight but releases of zero-copy sends, whose bytes the kernel keeps queued until
     *  that peer reads. */
    static bool stalled(connection_t const& connection) noexcept {
        bool const waits_on_peer = connection.transport.transmit_operation == operation_state_t::submitted_k ||
                                   (connection.outstanding_releases() && !connection.file_request_in_flight());
        return connection.transport.stage == transport_stage_t::open_k && connection.oldest_exchange &&
               connection.oldest_exchange->stage == exchange_stage_t::ended_k && waits_on_peer &&
               connection.transport.progress == transmit_progress_t::stalled_k;
    }

    /** Resets @p connection, whose peer must not read its cut reply as whole. */
    static void cut(event_loop_t& event_loop, connection_t& connection) noexcept {
        connection.transport.close_mode = close_mode_t::reset_k;
        connection.transport.fail(ucall_status_connection_closed_k);
        mark_ready(event_loop, connection);
    }

    /** Parks the peer @p descriptor in @p order; every send from here on counts as progress. */
    static void park(event_loop_t& event_loop, network_interface_t const& network_interface, interface_order_t& order,
                     descriptor_t descriptor, ucall_peer_address_t const& peer) noexcept {
        order.parked = descriptor;
        order.parked_peer = peer;
        for (auto& connection : event_loop.connections)
            if (connection.network_interface == &network_interface)
                connection.transport.progress = transmit_progress_t::stalled_k;
    }

    /** Closes a connection for the peer parked in @p order, unless one already closes for it: the
     *  longest-idle one, or, once a second peer queued behind the parked one, a busy one that sent
     *  its peer nothing since the parking. Connections waiting on a handler are never chosen. */
    static void evict(event_loop_t& event_loop, network_interface_t const& network_interface,
                      interface_order_t& order) noexcept {
        if (order.parked < 0 || order.eviction != eviction_t::none_k) return;
        if (!order.keepalive.empty()) {
            auto& evicted = event_loop.connections[order.keepalive.oldest];
            unlist(event_loop, evicted);
            evicted.transport.fail(ucall_status_connection_closed_k);
            mark_ready(event_loop, evicted);
            order.eviction = eviction_t::closing_k;
            return;
        }
        if (order.queued < 0) return;
        for (auto& connection : event_loop.connections)
            if (connection.network_interface == &network_interface && stalled(connection)) {
                cut(event_loop, connection);
                order.eviction = eviction_t::closing_k;
                return;
            }
    }

    /** Starts serving @p descriptor on an idle connection of @p event_loop under an admission it
     *  already holds, or closes it and gives the admission back. */
    static void admit(server_t& server, event_loop_t& event_loop, network_interface_t& network_interface,
                      descriptor_t descriptor, ucall_peer_address_t const& peer) noexcept {
        auto* chosen = event_loop.idle;
        if (!chosen || atomic_ref<std::uint32_t> {server.stage}.load(std::memory_order_acquire)) {
            event_loop.queue.close_socket(descriptor);
            release_admission(server, network_interface);
            return;
        }
        tally<atomic_ref>(event_loop.statistics.accepts);
        event_loop.idle = chosen->next;
        ++event_loop.open_connections;
        chosen->transport.descriptor = descriptor;
        chosen->transport.receive_memory = event_loop.queue.receive_memory();
        chosen->peer_address = peer;
        chosen->network_interface = &network_interface;
        chosen->transport.stage = transport_stage_t::handshake_k;
        chosen->transport.progress = transmit_progress_t::progressed_k;
        chosen->transport.status = ucall_status_success_k;
        chosen->transport.interface_statistics =
            &event_loop
                 .interface_statistics[static_cast<std::size_t>(&network_interface - server.network_interfaces.data())];
        tally<atomic_ref>(chosen->transport.interface_statistics->connections);
        auto result = chosen->configure(formatting_t::tunnel_config(
            network_interface.config->security, network_interface.config->key_exchange,
            secure_tunnel_role_t::responder_k, network_interface.config->noise_private_key,
            network_interface.public_key, network_interface.config->noise_peer_key, network_interface.pre_shared_key));
        // The queue copies the socket's file windows too, which a slow reader on this host would
        // otherwise hold pinned until it reads them.
        if (formatting_t::sends_copying_to(network_interface, peer, server.host_addresses)) {
            chosen->send_mode = send_mode_t::copying_k;
            event_loop.queue.copy_sends(descriptor);
        }
        if (result != ucall_status_success_k) chosen->transport.fail(result);
        mark_ready(event_loop, *chosen);
    }
};

} // namespace unum::ucall::network
