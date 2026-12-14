/**
 *  @file cpp/ucall/server.hpp
 *  @author Ash Vardanian
 *  @date November 18, 2026
 *  @brief Servers over one or more interfaces, their routes and batch endpoints, and the requests
 *      handlers receive and reply to.
 *
 *  A server starts no thread: every handler runs on the thread polling the event loop or the batch
 *  endpoint that received its request, and receives the server and the request as the C callback
 *  does, answering through the server's verbs. Handlers are @c noexcept: a plain function or a
 *  member function named as a template argument, the member's object the caller keeps until the
 *  server is freed, or a callable kept the same way, so no endpoint keeps a record of its own.
 */
#pragma once
#if defined(UCALL_HEADER_ONLY) && UCALL_HEADER_ONLY
#error "The UCall C++ SDK links the library; link ucall::cpp, not ucall::header"
#endif

#include <cstddef> // `std::size_t`
#include <cstdint> // `std::intptr_t`, `std::uint64_t`

#include <array>       // `std::array`
#include <chrono>      // `std::chrono::microseconds`
#include <span>        // `std::span`
#include <string_view> // `std::string_view`
#include <type_traits> // `std::is_nothrow_invocable_r_v`, `std::is_object_v`
#include <utility>     // `std::exchange`, `std::in_range`, `std::move`, `std::swap`

#include "ucall/server.h"
#include "ucall/types.hpp" // `status_t`, `expected`, `deferred`, `answered_`, `owner`, `bytes_view`

namespace unum::ucall {

/** Counters of one event loop since the server started. */
using event_loop_statistics_t = ucall_event_loop_statistics_t;

/** Counters of one batch endpoint since it was registered. */
using batch_endpoint_statistics_t = ucall_batch_endpoint_statistics_t;

/** One part of a @c multipart/form-data request body, viewing the received bytes. */
struct request_part_t {

    /** The name its @c Content-Disposition gives. */
    std::string_view name;

    /** Its @c Content-Type, empty when absent. */
    std::string_view content_type;

    /** Its payload, undecoded. */
    std::string_view data;
};

/** Who sent a request: the interface it arrived on, the client's authenticated static key, zeroed
 *  in plaintext, and its socket address. */
struct peer_t {

    /** The position of the interface among those the server answers on. */
    std::size_t network_interface_index = 0;

    /** The client's authenticated Noise static key, zeroed on plaintext interfaces. */
    ucall_noise_key_t static_key {};

    /** The client's socket address as accepted. */
    ucall_peer_address_t address {};
};

/** A reply part of bytes in memory, copied before the reply returns. */
inline ucall_reply_part_t bytes_part(std::string_view bytes) noexcept {
    return {.kind = ucall_reply_part_bytes_k, .data = {.bytes = bytes_view(bytes)}};
}

/** A reply part of bytes the caller keeps unchanged until the reply is final, sent in place. */
inline ucall_reply_part_t memory_part(std::string_view bytes) noexcept {
    return {.kind = ucall_reply_part_memory_k, .data = {.memory = bytes_view(bytes)}};
}

/** A reply part of a range of the caller's unbuffered descriptor, open until the reply is final. */
inline ucall_reply_part_t file_part(ucall_file_range_t range) noexcept {
    return {.kind = ucall_reply_part_file_k, .data = {.file = range}};
}

/** A reply part of a range of a file beneath one of the interface's reply directories. */
inline ucall_reply_part_t path_part(ucall_path_range_t range) noexcept {
    return {.kind = ucall_reply_part_path_k, .data = {.path = range}};
}

class server_t;
class batch_t;

/** A received request: a move-only handle the server's verbs read and answer, kept anywhere until a
 *  reply, a release, its reply deadline or the server's stop takes it. Dropping one does nothing,
 *  as its loop answers it 504 at the deadline; it then holds its slot until the server is freed,
 *  and a loop holding too many answers new requests 503. */
class request_t {
    ucall_received_http_request_t handle_ = nullptr;
    std::uint64_t identity_ = 0;

    friend class server_t;
    friend class batch_t;
    request_t(ucall_received_http_request_t handle, std::uint64_t identity) noexcept
        : handle_(handle), identity_(identity) {}

  public:
    request_t() noexcept = default;
    request_t(request_t&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr)), identity_(other.identity_) {}
    request_t& operator=(request_t&& other) noexcept {
        handle_ = std::exchange(other.handle_, nullptr);
        identity_ = other.identity_;
        return *this;
    }
    request_t(request_t const&) = delete;
    request_t& operator=(request_t const&) = delete;
};

/** An open streamed reply: the request it answers, which the server's append and end verbs take,
 *  and the call its begin submitted, deferred for the stream's whole life, so the parts appended
 *  stay valid until it is final. It never moves, as the library writes into it, and dropping it
 *  waits for that call, which its loop cuts once no part arrives within the reply deadline. */
class [[nodiscard]] reply_stream_t {
    ucall_received_http_request_t handle_ = nullptr;
    std::uint64_t identity_ = 0;
    deferred<> sent_;

    friend class server_t;

    /** Runs @p submit with the begin's outcome and the handle the stream takes over. */
    template <typename submit_type_>
    reply_stream_t(std::uint64_t identity, submit_type_ const& submit) noexcept
        : identity_(identity),
          sent_([&](ucall_outcome_t* outcome, outputs<void>*) noexcept { submit(outcome, handle_); }) {}

    /** A begin refused before it crossed. */
    explicit reply_stream_t(status_t status) noexcept : sent_(status) {}

  public:
    reply_stream_t(reply_stream_t const&) = delete;
    reply_stream_t& operator=(reply_stream_t const&) = delete;

    /** @c status_code_t::deferred_k while the stream is open, then its final status. */
    status_code_t status() noexcept { return sent_.status(); }

    /** Blocks until the stream ended or was cut, answering how. */
    status_t wait() noexcept { return sent_.wait(); }

    /** Awaits the end on @p loop, which polls its status until it is final. */
    template <a_scheduler scheduler_type_>
    awaiter<void, scheduler_type_> wait(scheduler_type_& loop) noexcept {
        return sent_.wait(loop);
    }
};

/** The requests one batch callback received: a view of the library's array, valid during the
 *  callback, yielding each request by value in arrival order. */
class batch_t {
    std::span<ucall_received_http_request_t const> requests_ {};
    std::uint64_t identity_ = 0;

    friend class server_t;
    batch_t(std::span<ucall_received_http_request_t const> requests, std::uint64_t identity) noexcept
        : requests_(requests), identity_(identity) {}

  public:
    class iterator {
        std::span<ucall_received_http_request_t const>::iterator position_ {};
        std::uint64_t identity_ = 0;

      public:
        iterator(std::span<ucall_received_http_request_t const>::iterator position, std::uint64_t identity) noexcept
            : position_(position), identity_(identity) {}
        request_t operator*() const noexcept { return {*position_, identity_}; }
        iterator& operator++() noexcept {
            ++position_;
            return *this;
        }
        bool operator==(iterator const& other) const noexcept { return position_ == other.position_; }
    };

    std::size_t size() const noexcept { return requests_.size(); }
    request_t operator[](std::size_t index) const noexcept { return {requests_[index], identity_}; }
    iterator begin() const noexcept { return {requests_.begin(), identity_}; }
    iterator end() const noexcept { return {requests_.end(), identity_}; }
};

/** A plain function handling each request of an endpoint. */
using request_function_t = void (*)(server_t const&, request_t) noexcept;

/** A plain function handling each batch of a batch endpoint. */
using batch_function_t = void (*)(server_t const&, batch_t) noexcept;

/** A request handler with state, which the caller keeps until the server is freed, called
 *  through a const call operator, since every polling loop may run it at once. */
template <typename handler_type_>
concept a_request_handler = std::is_object_v<handler_type_> &&
                            std::is_nothrow_invocable_r_v<void, handler_type_ const&, server_t const&, request_t>;

/** A batch handler with state, which the caller keeps until the server is freed; one polling owner
 *  drives a batch endpoint at a time, so it needs no const call operator. */
template <typename handler_type_>
concept a_batch_handler = std::is_object_v<handler_type_> &&
                          std::is_nothrow_invocable_r_v<void, handler_type_&, server_t const&, batch_t>;

/** A member function of @p object_type_ handling each request, called on an object the caller
 *  keeps until the server is freed. Every polling loop may run it at once, so the object must be
 *  safe to call from several threads, like an internally synchronized store. */
template <auto member_, typename object_type_>
concept a_request_handling_member = requires(object_type_& object, server_t const& server, request_t request) {
    { (object.*member_)(server, std::move(request)) } noexcept;
};

/** A member function of @p object_type_ handling each batch, called on an object the caller keeps
 *  until the server is freed. */
template <auto member_, typename object_type_>
concept a_batch_handling_member = requires(object_type_& object, server_t const& server, batch_t batch) {
    { (object.*member_)(server, batch) } noexcept;
};

/** When a batch endpoint dispatches; zero fields take 1, 32 and 10 milliseconds. */
struct batching_t {

    /** Requests that dispatch a batch at once. */
    std::size_t min_batch_size = 0;

    /** Requests one batch holds at most. */
    std::size_t max_batch_size = 0;

    /** How long the oldest request of a smaller batch waits before it dispatches anyway. */
    std::chrono::microseconds max_latency {};
};

/** A pooled batch endpoint, whose one queue gathers every event loop's requests for the thread
 *  taking its batches; valid until its server is freed. */
struct pooled_batch_endpoint_t {
    ucall_http_batch_endpoint_t handle = nullptr;

    /** The server that registered it, whose verbs alone take it. */
    std::uint64_t identity = 0;
};

/** A local batch endpoint, whose event loops each fire their own batches, so nothing takes them;
 *  valid until its server is freed. */
struct local_batch_endpoint_t {
    ucall_http_batch_endpoint_t handle = nullptr;

    /** The server that registered it, whose verbs alone take it. */
    std::uint64_t identity = 0;
};

/** One address a server answers on, with the security and admission limits of the connections
 *  arriving there. */
struct interface_t {

    /** The listening address in "host:port" form; port zero picks a free one. */
    std::string_view address;

    /** A listening stream socket another owner opened, accepted on instead of @c address. */
    std::intptr_t const* listen_descriptor = nullptr;

    /** A physical device to pin the interface to, like "eth0", on Linux only. */
    std::string_view device_name;

    /** Encryption for connections accepted here. */
    ucall_security_t security = ucall_security_none_k;

    /** The server identity for handshakes, needed by every Noise mode. */
    ucall_noise_key_t const* noise_private_key = nullptr;

    /** The one initiator's static public key Noise KK admits. */
    ucall_noise_key_t const* noise_peer_key = nullptr;

    /** A secret every client also holds, mixed first into every handshake; refused on plaintext. */
    ucall_noise_key_t const* noise_pre_shared_key = nullptr;

    /** The key exchange of Noise handshakes, which clients must match. */
    ucall_key_exchange_t key_exchange = ucall_key_exchange_x25519_mlkem768_k;

    /** Vets each client's authenticated key, needed by Noise XX. */
    peer_authorizer_t peer_authorizer {};

    /** Event loops accepting here; zero means one, or a named device's receive queues. */
    std::size_t event_loops = 0;

    /** Connections open at once across this interface's loops. */
    std::size_t max_concurrent_connections = 1024;

    /** Requests one connection may have in flight; zero means one. */
    std::size_t max_pipelined_requests = 0;

    /** The largest request head and buffered body; zero takes the largest receive buffer. */
    std::size_t max_request_bytes = 0;

    /** Directories that path parts of replies resolve beneath, by position. */
    std::span<ucall_bytes_view_t const> reply_directories {};

    /** How replies of a page or more leave: copied to peers on this host, pinned for the rest. */
    ucall_send_policy_t send_policy = ucall_send_policy_automatic_k;

    ucall_network_interface_t raw() const noexcept {
        return {.address = bytes_view(address),
                .listen_descriptor = listen_descriptor,
                .device_name = bytes_view(device_name),
                .security = security,
                .noise_private_key = noise_private_key,
                .noise_peer_key = noise_peer_key,
                .noise_pre_shared_key = noise_pre_shared_key,
                .key_exchange = key_exchange,
                .peer_authorizer = peer_authorizer.callback(),
                .peer_authorizer_context = peer_authorizer.context(),
                .event_loops = event_loops,
                .max_concurrent_connections = max_concurrent_connections,
                .max_pipelined_requests = max_pipelined_requests,
                .max_request_bytes = max_request_bytes,
                .reply_directories = reply_directories.data(),
                .reply_directories_count = reply_directories.size(),
                .send_policy = send_policy};
    }
};

/** What a server runs on and reports through, beside its interfaces. */
struct server_options_t {

    /** Where log lines go; empty keeps the server silent. */
    log_t log {};

    /** The StatsD endpoint in "host:port" form; empty sends nothing. */
    std::string_view metrics_address;

    /** The fraction of finished requests whose latency is reported; zero means all. */
    float metrics_sample_rate = 0;

    /** The metric name prefix; empty means "ucall". */
    std::string_view metrics_prefix;

    /** Tags on every metric, each "key:value". */
    std::span<ucall_bytes_view_t const> metrics_tags {};

    /** The time between one event loop's datagrams; zero means one second. */
    std::chrono::microseconds metrics_interval {};

    /** The requested I/O backend, failing rather than substituting when it is unavailable. */
    ucall_io_backend_t backend = ucall_io_backend_automatic_k;

    /** A ceiling on the CPU class; unknown sets none. */
    ucall_cpu_class_t cpu_class_ceiling = ucall_cpu_class_unknown_k;

    /** How long a handler may hold a request before its loop answers it 504; zero means 30 s, and
     *  @c server_t::make refuses a negative one. */
    std::chrono::microseconds reply_timeout {};
};

/**
 *  @brief An HTTP server over one or more interfaces, polled by application threads, which owns the
 *      verbs of the C layer: registration, polling, request reads, replies and batch polling.
 *
 *  Register every endpoint before any loop is polled, then poll each event loop from one thread at
 *  a time. Each read and reply takes the request it works on, as the C verbs do, and refuses one
 *  another server received with @c status_code_t::invalid_argument_k. Destroying the server frees
 *  it, which the bound clients must not outlive. An endpoint keeps nothing here: its handler is a
 *  template argument, and a member's object or a callable is the context the library hands back.
 */
class server_t {
    owner<ucall_server_t, ucall_server_free> owner_ {};

    /** What every verb answers for a request another server received. */
    static constexpr status_t foreign_request_k {status_code_t::invalid_argument_k,
                                                 "The request belongs to another server"};

    /** What every verb answers for a batch endpoint another server registered. */
    static constexpr status_t foreign_endpoint_k {status_code_t::invalid_argument_k,
                                                  "The endpoint belongs to another server"};

    explicit server_t(ucall_server_t library_owned) noexcept : owner_(library_owned) {}

    std::uint64_t identity_() const noexcept { return ucall_server_identity(owner_.handle()); }

    /** Whether a non-null @p handle carrying @p identity belongs to another server. */
    bool foreign_(void const* handle, std::uint64_t identity) const noexcept {
        return handle && identity != identity_();
    }

    /** Runs @p call over the server a callback names, whose handle the library owns, so the server
     *  handed to the call lives for that call alone and frees nothing. */
    template <typename call_type_>
    static void for_callback_(ucall_server_t handle, call_type_ const& call) noexcept {
        server_t server {handle};
        call(server);
        [[maybe_unused]] ucall_server_t const returned = server.owner_.release();
    }

    template <request_function_t function_>
    static void function_trampoline_(ucall_server_t handle, ucall_received_http_request_t request, void*) noexcept {
        for_callback_(handle,
                      [request](server_t const& server) noexcept { function_(server, {request, server.identity_()}); });
    }

    template <auto member_, typename object_type_>
    static void member_trampoline_(ucall_server_t handle, ucall_received_http_request_t request,
                                   void* context) noexcept {
        for_callback_(handle, [request, context](server_t const& server) noexcept {
            (static_cast<object_type_*>(context)->*member_)(server, {request, server.identity_()});
        });
    }

    template <typename handler_type_>
    static void handler_trampoline_(ucall_server_t handle, ucall_received_http_request_t request,
                                    void* context) noexcept {
        for_callback_(handle, [request, context](server_t const& server) noexcept {
            (*static_cast<handler_type_ const*>(context))(server, {request, server.identity_()});
        });
    }

    template <batch_function_t function_>
    static void batch_function_trampoline_(ucall_server_t handle, ucall_received_http_request_t const* requests,
                                           std::size_t count, void*) noexcept {
        for_callback_(handle, [requests, count](server_t const& server) noexcept {
            function_(server, batch_t {{requests, count}, server.identity_()});
        });
    }

    template <auto member_, typename object_type_>
    static void batch_member_trampoline_(ucall_server_t handle, ucall_received_http_request_t const* requests,
                                         std::size_t count, void* context) noexcept {
        for_callback_(handle, [requests, count, context](server_t const& server) noexcept {
            (static_cast<object_type_*>(context)->*member_)(server, batch_t {{requests, count}, server.identity_()});
        });
    }

    template <typename handler_type_>
    static void batch_handler_trampoline_(ucall_server_t handle, ucall_received_http_request_t const* requests,
                                          std::size_t count, void* context) noexcept {
        for_callback_(handle, [requests, count, context](server_t const& server) noexcept {
            (*static_cast<handler_type_*>(context))(server, batch_t {{requests, count}, server.identity_()});
        });
    }

    status_t endpoint_(std::string_view path, ucall_verb_t verb, ucall_body_delivery_t delivery,
                       ucall_received_http_request_callback_t callback, void* context) noexcept {
        ucall_server_add_http_endpoint_t arguments {.server = owner_.handle(),
                                                    .uri_template = bytes_view(path),
                                                    .verb = verb,
                                                    .callback = callback,
                                                    .context = context,
                                                    .body_delivery = delivery};
        return answered_<status_t>([&](ucall_outcome_t* outcome, outputs<void>*) noexcept {
            arguments.outcome = outcome;
            ucall_server_add_http_endpoint(&arguments);
        });
    }

    template <typename endpoint_type_>
    expected<endpoint_type_> batch_endpoint_(std::string_view path, ucall_verb_t verb, batching_t const& batching,
                                             void (*add_endpoint)(ucall_server_add_http_pooled_batch_endpoint_t*),
                                             ucall_received_http_batch_callback_t callback, void* context) noexcept {
        endpoint_type_ endpoint {};
        ucall_server_add_http_pooled_batch_endpoint_t arguments {
            .server = owner_.handle(),
            .uri_template = bytes_view(path),
            .verb = verb,
            .callback = callback,
            .context = context,
            .min_batch_size = batching.min_batch_size,
            .max_batch_size = batching.max_batch_size,
            .max_latency_microseconds = static_cast<std::size_t>(batching.max_latency.count()),
            .endpoint = &endpoint.handle};
        status_t const status = answered_<status_t>([&](ucall_outcome_t* outcome, outputs<void>*) noexcept {
            arguments.outcome = outcome;
            add_endpoint(&arguments);
        });
        if (status.failed()) return {{}, status};
        endpoint.identity = identity_();
        return {endpoint};
    }

    /** Reads one counted view of @p request through a verb whose @p field receives it. */
    template <typename arguments_type_>
    expected<std::string_view> viewed_(request_t const& request, void (*verb)(arguments_type_*),
                                       ucall_bytes_view_t* arguments_type_::* field) const noexcept {
        if (foreign_(request.handle_, request.identity_)) return {{}, foreign_request_k};
        ucall_bytes_view_t value {};
        arguments_type_ arguments {.server = owner_.handle(), .request = request.handle_};
        arguments.*field = &value;
        status_t const status = answered_<status_t>([&](ucall_outcome_t* outcome, outputs<void>*) noexcept {
            arguments.outcome = outcome;
            verb(&arguments);
        });
        if (status.failed()) return {{}, status};
        return {text_view_(value)};
    }

    /** Looks @p name up in @p request through one of the three verbs sharing a name and a value. */
    template <typename arguments_type_>
    expected<std::string_view> named_(request_t const& request, void (*verb)(arguments_type_*),
                                      std::string_view name) const noexcept {
        if (foreign_(request.handle_, request.identity_)) return {{}, foreign_request_k};
        ucall_bytes_view_t value {};
        arguments_type_ arguments {.server = owner_.handle(),
                                   .request = request.handle_,
                                   .name = bytes_view(name),
                                   .value = &value};
        status_t const status = answered_<status_t>([&](ucall_outcome_t* outcome, outputs<void>*) noexcept {
            arguments.outcome = outcome;
            verb(&arguments);
        });
        if (status.failed()) return {{}, status};
        return {text_view_(value)};
    }

    /** Counts what @p request holds through a counting verb, zero for another server's. */
    std::size_t counted_(request_t const& request,
                         std::size_t (*verb)(ucall_server_t, ucall_received_http_request_t)) const noexcept {
        return !foreign_(request.handle_, request.identity_) ? verb(owner_.handle(), request.handle_) : 0;
    }

    template <typename endpoint_type_>
    expected<batch_endpoint_statistics_t> batch_statistics_(endpoint_type_ endpoint) const noexcept {
        if (foreign_(endpoint.handle, endpoint.identity)) return {{}, foreign_endpoint_k};
        batch_endpoint_statistics_t statistics {};
        ucall_server_batch_endpoint_statistics_t arguments {.server = owner_.handle(),
                                                            .endpoint = endpoint.handle,
                                                            .statistics = &statistics};
        status_t const status = answered_<status_t>([&](ucall_outcome_t* outcome, outputs<void>*) noexcept {
            arguments.outcome = outcome;
            ucall_server_batch_endpoint_statistics(&arguments);
        });
        if (status.failed()) return {{}, status};
        return {statistics};
    }

    /** The options as the library resolved them, which the server holds, so the server a callback
     *  receives reads them as its owner does. */
    ucall_server_options_t resolved_() const noexcept {
        ucall_server_options_t const* const options = ucall_server_options(owner_.handle());
        return options ? *options : ucall_server_options_t {};
    }

    std::span<ucall_network_interface_t const> resolved_interfaces_() const noexcept {
        ucall_server_options_t const* const options = ucall_server_options(owner_.handle());
        if (!options) return {};
        return {options->interfaces, options->interfaces_count};
    }

  public:
    server_t() noexcept = default;

    /** Starts a server answering on @p interfaces, whose callbacks it calls until it is freed. */
    template <std::size_t count_>
    static expected<server_t> make(interface_t const (&interfaces)[count_],
                                   server_options_t const& options = {}) noexcept {
        std::chrono::microseconds::rep const reply_timeout = options.reply_timeout.count();
        if (reply_timeout < 0)
            return {{}, status_t {status_code_t::invalid_argument_k, "The reply timeout is negative"}};
        if (!std::in_range<std::size_t>(reply_timeout))
            return {{}, status_t {status_code_t::overflow_k, "The reply timeout is too large"}};
        std::array<ucall_network_interface_t, count_> lowered {};
        for (std::size_t index = 0; index != count_; ++index) lowered[index] = interfaces[index].raw();
        ucall_server_options_t const config {
            .interfaces = lowered.data(),
            .interfaces_count = lowered.size(),
            .log = options.log.raw(),
            .metrics_address = bytes_view(options.metrics_address),
            .metrics_sample_rate = options.metrics_sample_rate,
            .metrics_prefix = bytes_view(options.metrics_prefix),
            .metrics_tags = options.metrics_tags.data(),
            .metrics_tags_count = options.metrics_tags.size(),
            .metrics_interval_microseconds = static_cast<std::size_t>(options.metrics_interval.count()),
            .backend = options.backend,
            .cpu_class_ceiling = options.cpu_class_ceiling,
            .reply_timeout_microseconds = static_cast<std::size_t>(reply_timeout)};
        server_t server;
        ucall_server_init_t arguments {.server = server.owner_.handle_field(), .options = &config};
        status_t const status = answered_<status_t>([&](ucall_outcome_t* outcome, outputs<void>*) noexcept {
            arguments.outcome = outcome;
            ucall_server_init(&arguments);
        });
        if (status.failed()) return {{}, status};
        return {std::move(server)};
    }

    ucall_server_t handle() const noexcept { return owner_.handle(); }

    /** Event loops the server runs, each polled by one thread at a time. */
    std::size_t event_loops() const noexcept {
        std::size_t count = 0;
        for (ucall_network_interface_t const& listener : resolved_interfaces_())
            count = listener.event_loops > count ? listener.event_loops : count;
        return count;
    }

    /** The I/O backend the server resolved to. */
    ucall_io_backend_t backend() const noexcept { return resolved_().backend; }

    /** The CPU class the server resolved to under its ceiling. */
    ucall_cpu_class_t cpu_class_ceiling() const noexcept { return resolved_().cpu_class_ceiling; }

    /** The numeric address interface @p index listens on, with the port it bound. */
    expected<std::string_view> address(std::size_t index) const noexcept {
        std::span<ucall_network_interface_t const> const interfaces = resolved_interfaces_();
        if (index >= interfaces.size())
            return {{}, status_t {status_code_t::invalid_argument_k, "The server has no such interface"}};
        return {text_view_(interfaces[index].address)};
    }

    /** The NUMA node the kernel ties interface @p index's device to, or -1; init and poll from
     *  threads there. */
    expected<std::int32_t> memory_domain(std::size_t index) const noexcept {
        std::span<ucall_network_interface_t const> const interfaces = resolved_interfaces_();
        if (index >= interfaces.size())
            return {{}, status_t {status_code_t::invalid_argument_k, "The server has no such interface"}};
        return {interfaces[index].memory_domain};
    }

    /**
     *  @brief Routes requests matching @p path and @p verb to the plain function @p function_,
     *      which runs on the polling thread.
     *
     *  Templates capture @c {name} segments and a greedy @c {*name} tail; literal segments match
     *  before captures. A streamed @p delivery runs the handler once the headers arrive, the body
     *  still to be pulled through @c request_body_chunk.
     */
    template <request_function_t function_>
    status_t add_http_endpoint(std::string_view path, ucall_verb_t verb,
                               ucall_body_delivery_t delivery = ucall_body_delivery_buffered_k) noexcept {
        return endpoint_(path, verb, delivery, &function_trampoline_<function_>, nullptr);
    }

    /** Routes like the function overload to the member function @p member_ of @p object, which
     *  the caller keeps until the server is freed. */
    template <auto member_, typename object_type_>
        requires a_request_handling_member<member_, object_type_>
    status_t add_http_endpoint(std::string_view path, ucall_verb_t verb, object_type_& object,
                               ucall_body_delivery_t delivery = ucall_body_delivery_buffered_k) noexcept {
        return endpoint_(path, verb, delivery, &member_trampoline_<member_, object_type_>, &object);
    }

    /** Routes like the function overload to a @p handler with state, which the caller keeps until
     *  the server is freed. Every polling loop calls it as const; the reference is non-const only
     *  because the C context is @c void*. */
    template <a_request_handler handler_type_>
    status_t add_http_endpoint(std::string_view path, ucall_verb_t verb, handler_type_& handler,
                               ucall_body_delivery_t delivery = ucall_body_delivery_buffered_k) noexcept {
        return endpoint_(path, verb, delivery, &handler_trampoline_<handler_type_>, &handler);
    }

    /** Routes GET requests on @p path to the function or member @p handler_, the member's object
     *  following the path. */
    template <auto handler_, typename... object_types_>
    status_t get(std::string_view path, object_types_&... object) noexcept {
        return add_http_endpoint<handler_>(path, ucall_verb_get_k, object...);
    }

    /** Routes GET requests on @p path to a @p handler the caller keeps. */
    template <a_request_handler handler_type_>
    status_t get(std::string_view path, handler_type_& handler) noexcept {
        return add_http_endpoint(path, ucall_verb_get_k, handler);
    }

    /** Routes POST requests on @p path to the function or member @p handler_. */
    template <auto handler_, typename... object_types_>
    status_t post(std::string_view path, object_types_&... object) noexcept {
        return add_http_endpoint<handler_>(path, ucall_verb_post_k, object...);
    }

    /** Routes POST requests on @p path to a @p handler the caller keeps. */
    template <a_request_handler handler_type_>
    status_t post(std::string_view path, handler_type_& handler) noexcept {
        return add_http_endpoint(path, ucall_verb_post_k, handler);
    }

    /** Routes PUT requests on @p path to the function or member @p handler_. */
    template <auto handler_, typename... object_types_>
    status_t put(std::string_view path, object_types_&... object) noexcept {
        return add_http_endpoint<handler_>(path, ucall_verb_put_k, object...);
    }

    /** Routes PUT requests on @p path to a @p handler the caller keeps. */
    template <a_request_handler handler_type_>
    status_t put(std::string_view path, handler_type_& handler) noexcept {
        return add_http_endpoint(path, ucall_verb_put_k, handler);
    }

    /** Routes DELETE requests on @p path to the function or member @p handler_, spelled with an
     *  underscore as the method's name is a keyword. */
    template <auto handler_, typename... object_types_>
    status_t delete_(std::string_view path, object_types_&... object) noexcept {
        return add_http_endpoint<handler_>(path, ucall_verb_delete_k, object...);
    }

    /** Routes DELETE requests on @p path to a @p handler the caller keeps. */
    template <a_request_handler handler_type_>
    status_t delete_(std::string_view path, handler_type_& handler) noexcept {
        return add_http_endpoint(path, ucall_verb_delete_k, handler);
    }

    /** Routes PATCH requests on @p path to the function or member @p handler_. */
    template <auto handler_, typename... object_types_>
    status_t patch(std::string_view path, object_types_&... object) noexcept {
        return add_http_endpoint<handler_>(path, ucall_verb_patch_k, object...);
    }

    /** Routes PATCH requests on @p path to a @p handler the caller keeps. */
    template <a_request_handler handler_type_>
    status_t patch(std::string_view path, handler_type_& handler) noexcept {
        return add_http_endpoint(path, ucall_verb_patch_k, handler);
    }

    /** Collects requests matching @p path and @p verb from every event loop into one queue, which
     *  @c take_pooled_batch and @c take_pooled_batches drain into the plain function @p function_
     *  on their thread. */
    template <batch_function_t function_>
    expected<pooled_batch_endpoint_t> add_http_pooled_batch_endpoint(std::string_view path, ucall_verb_t verb,
                                                                     batching_t const& batching) noexcept {
        return batch_endpoint_<pooled_batch_endpoint_t>(path, verb, batching,
                                                        &ucall_server_add_http_pooled_batch_endpoint,
                                                        &batch_function_trampoline_<function_>, nullptr);
    }

    /** Batches like the function overload into the member function @p member_ of @p object, which
     *  the caller keeps until the server is freed. */
    template <auto member_, typename object_type_>
        requires a_batch_handling_member<member_, object_type_>
    expected<pooled_batch_endpoint_t> add_http_pooled_batch_endpoint(std::string_view path, ucall_verb_t verb,
                                                                     batching_t const& batching,
                                                                     object_type_& object) noexcept {
        return batch_endpoint_<pooled_batch_endpoint_t>(path, verb, batching,
                                                        &ucall_server_add_http_pooled_batch_endpoint,
                                                        &batch_member_trampoline_<member_, object_type_>, &object);
    }

    /** Batches like the function overload into a @p handler with state, which the caller keeps
     *  until the server is freed. */
    template <a_batch_handler handler_type_>
    expected<pooled_batch_endpoint_t> add_http_pooled_batch_endpoint(std::string_view path, ucall_verb_t verb,
                                                                     batching_t const& batching,
                                                                     handler_type_& handler) noexcept {
        return batch_endpoint_<pooled_batch_endpoint_t>(path, verb, batching,
                                                        &ucall_server_add_http_pooled_batch_endpoint,
                                                        &batch_handler_trampoline_<handler_type_>, &handler);
    }

    /** Batches requests matching @p path and @p verb per event loop into the plain function
     *  @p function_, which each loop runs on its own requests inside @c take_call or @c take_calls,
     *  where it may reply; it must not take calls itself. */
    template <batch_function_t function_>
    expected<local_batch_endpoint_t> add_http_local_batch_endpoint(std::string_view path, ucall_verb_t verb,
                                                                   batching_t const& batching) noexcept {
        return batch_endpoint_<local_batch_endpoint_t>(path, verb, batching,
                                                       &ucall_server_add_http_local_batch_endpoint,
                                                       &batch_function_trampoline_<function_>, nullptr);
    }

    /** Batches locally like the function overload into the member function @p member_ of
     *  @p object, which the caller keeps until the server is freed. Every polling loop may run it
     *  at once, so the object must be safe to call from several threads. */
    template <auto member_, typename object_type_>
        requires a_batch_handling_member<member_, object_type_>
    expected<local_batch_endpoint_t> add_http_local_batch_endpoint(std::string_view path, ucall_verb_t verb,
                                                                   batching_t const& batching,
                                                                   object_type_& object) noexcept {
        return batch_endpoint_<local_batch_endpoint_t>(path, verb, batching,
                                                       &ucall_server_add_http_local_batch_endpoint,
                                                       &batch_member_trampoline_<member_, object_type_>, &object);
    }

    /** Batches locally like the function overload into a @p handler the caller keeps until the
     *  server is freed, called through a const call operator, as every polling loop may run it at
     *  the same time. */
    template <typename handler_type_>
        requires a_batch_handler<handler_type_ const>
    expected<local_batch_endpoint_t> add_http_local_batch_endpoint(std::string_view path, ucall_verb_t verb,
                                                                   batching_t const& batching,
                                                                   handler_type_& handler) noexcept {
        return batch_endpoint_<local_batch_endpoint_t>(path, verb, batching,
                                                       &ucall_server_add_http_local_batch_endpoint,
                                                       &batch_handler_trampoline_<handler_type_ const>, &handler);
    }

    /** Advances one event loop, running the handlers of the requests it completes on this thread,
     *  and waits up to @p timeout; @c status_code_t::connection_closed_k means the loop retired
     *  after @c stop. */
    status_t take_call(std::size_t event_loop, std::chrono::microseconds timeout) const noexcept {
        ucall_server_take_call_t arguments {.server = owner_.handle(),
                                            .event_loop_index = event_loop,
                                            .timeout_microseconds = static_cast<std::size_t>(timeout.count())};
        return answered_<status_t>([&](ucall_outcome_t* outcome, outputs<void>*) noexcept {
            arguments.outcome = outcome;
            ucall_server_take_call(&arguments);
        });
    }

    /** Drives one event loop on this thread until @c stop or an I/O failure. */
    status_t take_calls(std::size_t event_loop) const noexcept {
        ucall_server_take_calls_t arguments {.server = owner_.handle(), .event_loop_index = event_loop};
        return answered_<status_t>([&](ucall_outcome_t* outcome, outputs<void>*) noexcept {
            arguments.outcome = outcome;
            ucall_server_take_calls(&arguments);
        });
    }

    /** Runs @p endpoint's handler on this thread if a batch is due, waiting up to @p timeout for
     *  one; zero performs one nonblocking round. */
    status_t take_pooled_batch(pooled_batch_endpoint_t endpoint, std::chrono::microseconds timeout) const noexcept {
        if (foreign_(endpoint.handle, endpoint.identity)) return foreign_endpoint_k;
        ucall_server_take_pooled_batch_t arguments {.server = owner_.handle(),
                                                    .endpoint = endpoint.handle,
                                                    .timeout_microseconds = static_cast<std::size_t>(timeout.count())};
        return answered_<status_t>([&](ucall_outcome_t* outcome, outputs<void>*) noexcept {
            arguments.outcome = outcome;
            ucall_server_take_pooled_batch(&arguments);
        });
    }

    /** Runs @p endpoint's handler on this thread for every due batch until the server stops. */
    status_t take_pooled_batches(pooled_batch_endpoint_t endpoint) const noexcept {
        if (foreign_(endpoint.handle, endpoint.identity)) return foreign_endpoint_k;
        ucall_server_take_pooled_batches_t arguments {.server = owner_.handle(), .endpoint = endpoint.handle};
        return answered_<status_t>([&](ucall_outcome_t* outcome, outputs<void>*) noexcept {
            arguments.outcome = outcome;
            ucall_server_take_pooled_batches(&arguments);
        });
    }

    /** Requests shutdown from any thread, handlers included: the first call drains, answering the
     *  requests already held, and a second one cuts the replies still in flight. */
    void stop() const noexcept { ucall_server_stop(owner_.handle()); }

    /** A snapshot of one event loop's counters, readable from any thread while it is polled. */
    expected<event_loop_statistics_t> event_loop_statistics(std::size_t event_loop) const noexcept {
        event_loop_statistics_t statistics {};
        ucall_server_event_loop_statistics_t arguments {.server = owner_.handle(),
                                                        .event_loop_index = event_loop,
                                                        .statistics = &statistics};
        status_t const status = answered_<status_t>([&](ucall_outcome_t* outcome, outputs<void>*) noexcept {
            arguments.outcome = outcome;
            ucall_server_event_loop_statistics(&arguments);
        });
        if (status.failed()) return {{}, status};
        return {statistics};
    }

    /** A snapshot of a pooled batch endpoint's counters, readable from any thread while it is
     *  polled. */
    expected<batch_endpoint_statistics_t> batch_endpoint_statistics(pooled_batch_endpoint_t endpoint) const noexcept {
        return batch_statistics_(endpoint);
    }

    /** A snapshot of a local batch endpoint's counters, readable from any thread while its loops
     *  run. */
    expected<batch_endpoint_statistics_t> batch_endpoint_statistics(local_batch_endpoint_t endpoint) const noexcept {
        return batch_statistics_(endpoint);
    }

    /** The HTTP method of @p request, which tells apart the requests of an endpoint taking any
     *  verb; unknown for another server's. */
    ucall_verb_t request_verb(request_t const& request) const noexcept {
        return !foreign_(request.handle_, request.identity_)
                   ? ucall_server_request_verb(owner_.handle(), request.handle_)
                   : ucall_verb_unknown_k;
    }

    /** The path of @p request as sent, still percent-encoded, without the query. */
    expected<std::string_view> request_path(request_t const& request) const noexcept {
        return viewed_(request, ucall_server_request_path, &ucall_server_request_path_t::path);
    }

    /** The query of @p request after the first '?', still percent-encoded, or empty without one. */
    expected<std::string_view> request_query(request_t const& request) const noexcept {
        return viewed_(request, ucall_server_request_query, &ucall_server_request_query_t::query);
    }

    /** The body of @p request, decoded from chunked framing if it arrived that way; a streamed
     *  endpoint refuses it, as @c request_body_chunk pulls its body. */
    expected<std::string_view> request_body(request_t const& request) const noexcept {
        return viewed_(request, ucall_server_request_body, &ucall_server_request_body_t::body);
    }

    /** The value the endpoint's template captured under @p name, case-sensitive. */
    expected<std::string_view> request_path_parameter(request_t const& request, std::string_view name) const noexcept {
        return named_(request, ucall_server_request_path_parameter, name);
    }

    /** The value of query parameter @p name, case-sensitive and still percent-encoded. */
    expected<std::string_view> request_query_parameter(request_t const& request, std::string_view name) const noexcept {
        return named_(request, ucall_server_request_query_parameter, name);
    }

    /** The value of header @p name, matched case-insensitively. */
    expected<std::string_view> request_header(request_t const& request, std::string_view name) const noexcept {
        return named_(request, ucall_server_request_header, name);
    }

    /** Header field lines of @p request, repeated names apart. */
    std::size_t request_fields_count(request_t const& request) const noexcept {
        return counted_(request, ucall_server_request_fields_count);
    }

    /** Header field line @p index of @p request in arrival order. */
    expected<field_t> request_field(request_t const& request, std::size_t index) const noexcept {
        if (foreign_(request.handle_, request.identity_)) return {{}, foreign_request_k};
        ucall_bytes_view_t name {}, value {};
        ucall_server_request_field_t arguments {.server = owner_.handle(),
                                                .request = request.handle_,
                                                .index = index,
                                                .name = &name,
                                                .value = &value};
        status_t const status = answered_<status_t>([&](ucall_outcome_t* outcome, outputs<void>*) noexcept {
            arguments.outcome = outcome;
            ucall_server_request_field(&arguments);
        });
        if (status.failed()) return {{}, status};
        return {field_t {text_view_(name), text_view_(value)}};
    }

    /** Path components of @p request, as sent and still percent-encoded. */
    std::size_t request_path_segments_count(request_t const& request) const noexcept {
        return counted_(request, ucall_server_request_path_segments_count);
    }

    /** Path component @p index of @p request, counting from zero. */
    expected<std::string_view> request_path_segment(request_t const& request, std::size_t index) const noexcept {
        if (foreign_(request.handle_, request.identity_)) return {{}, foreign_request_k};
        ucall_bytes_view_t segment {};
        ucall_server_request_path_segment_t arguments {.server = owner_.handle(),
                                                       .request = request.handle_,
                                                       .index = index,
                                                       .segment = &segment};
        status_t const status = answered_<status_t>([&](ucall_outcome_t* outcome, outputs<void>*) noexcept {
            arguments.outcome = outcome;
            ucall_server_request_path_segment(&arguments);
        });
        if (status.failed()) return {{}, status};
        return {text_view_(segment)};
    }

    /** Parts of a @c multipart/form-data body, zero for any other body. */
    std::size_t request_parts_count(request_t const& request) const noexcept {
        return counted_(request, ucall_server_request_parts_count);
    }

    /** Part @p index of a @c multipart/form-data body, its payload undecoded. */
    expected<request_part_t> request_part(request_t const& request, std::size_t index) const noexcept {
        if (foreign_(request.handle_, request.identity_)) return {{}, foreign_request_k};
        ucall_bytes_view_t name {}, content_type {}, data {};
        ucall_server_request_part_t arguments {.server = owner_.handle(),
                                               .request = request.handle_,
                                               .index = index,
                                               .name = &name,
                                               .content_type = &content_type,
                                               .data = &data};
        status_t const status = answered_<status_t>([&](ucall_outcome_t* outcome, outputs<void>*) noexcept {
            arguments.outcome = outcome;
            ucall_server_request_part(&arguments);
        });
        if (status.failed()) return {{}, status};
        return {request_part_t {text_view_(name), text_view_(content_type), text_view_(data)}};
    }

    /** The interface @p request arrived on, the client's key and its address, readable after its
     *  connection closed. */
    expected<peer_t> request_peer(request_t const& request) const noexcept {
        if (foreign_(request.handle_, request.identity_)) return {{}, foreign_request_k};
        peer_t peer;
        ucall_server_request_peer_t arguments {.server = owner_.handle(),
                                               .request = request.handle_,
                                               .network_interface_index = &peer.network_interface_index,
                                               .static_key = &peer.static_key,
                                               .address = &peer.address};
        status_t const status = answered_<status_t>([&](ucall_outcome_t* outcome, outputs<void>*) noexcept {
            arguments.outcome = outcome;
            ucall_server_request_peer(&arguments);
        });
        if (status.failed()) return {{}, status};
        return {peer};
    }

    /**
     *  @brief Pulls the body bytes of @p request decoded since the last pull, empty once the body
     *      ended and valid until the next pull or the reply; a refusal is final at once.
     *
     *  On a streamed endpoint the pull is final once the bytes arrive, which the polling thread
     *  delivers, so await it between that thread's rounds or on another; a pull inside a round of
     *  the polling thread finding nothing answers @c status_code_t::would_block_k instead. On a
     *  buffered one the first pull is the whole body.
     */
    deferred<std::string_view> request_body_chunk(request_t& request) const noexcept {
        if (foreign_(request.handle_, request.identity_)) return deferred<std::string_view>(foreign_request_k);
        return deferred<std::string_view>([&](ucall_outcome_t* outcome, outputs<std::string_view>* written) noexcept {
            ucall_server_request_body_chunk_t arguments {.server = owner_.handle(),
                                                         .outcome = outcome,
                                                         .request = request.handle_,
                                                         .data = &written->value};
            ucall_server_request_body_chunk(&arguments);
        });
    }

    /** Replies to @p request with @p http_status, full header lines like "content-type:
     *  text/plain", and @p body, generating the length, date and server lines. A refused reply
     *  leaves the request with the caller, for another. */
    status_t reply_content(request_t&& request, ucall_http_status_t http_status,
                           std::span<ucall_bytes_view_t const> headers, std::string_view body) const noexcept {
        if (foreign_(request.handle_, request.identity_)) return foreign_request_k;
        ucall_server_reply_content_t arguments {.server = owner_.handle(),
                                                .request = &request.handle_,
                                                .http_status = http_status,
                                                .headers = headers.data(),
                                                .headers_count = headers.size(),
                                                .body = bytes_view(body)};
        return answered_<status_t>([&](ucall_outcome_t* outcome, outputs<void>*) noexcept {
            arguments.outcome = outcome;
            ucall_server_reply_content(&arguments);
        });
    }

    /** Replies to @p request with an error @p http_status, 400 or above, and a plain-text
     *  @p message. */
    status_t reply_error(request_t&& request, ucall_http_status_t http_status,
                         std::string_view message) const noexcept {
        if (foreign_(request.handle_, request.identity_)) return foreign_request_k;
        ucall_server_reply_error_t arguments {.server = owner_.handle(),
                                              .request = &request.handle_,
                                              .http_status = http_status,
                                              .message = bytes_view(message)};
        return answered_<status_t>([&](ucall_outcome_t* outcome, outputs<void>*) noexcept {
            arguments.outcome = outcome;
            ucall_server_reply_error(&arguments);
        });
    }

    /**
     *  @brief Replies to @p request with @p http_status, header lines and @p parts concatenated
     *      into the body, its length measured from the files.
     *
     *  Final on return for bytes alone, and for a refusal; with a memory, file or path part the
     *  call stays deferred until every part is sent, which the polling thread does, so await it
     *  between its rounds or wait on another thread. A part failing before the head left replaces
     *  the reply with 404, 416 or 500, reported as a status.
     */
    deferred<> reply_vectored(request_t&& request, ucall_http_status_t http_status,
                              std::span<ucall_bytes_view_t const> headers,
                              std::span<ucall_reply_part_t const> parts) const noexcept {
        if (foreign_(request.handle_, request.identity_)) return deferred<>(foreign_request_k);
        return deferred<>([&](ucall_outcome_t* outcome, outputs<void>*) noexcept {
            ucall_server_reply_vectored_t arguments {.server = owner_.handle(),
                                                     .outcome = outcome,
                                                     .request = &request.handle_,
                                                     .http_status = http_status,
                                                     .headers = headers.data(),
                                                     .headers_count = headers.size(),
                                                     .parts = parts.data(),
                                                     .parts_count = parts.size()};
            ucall_server_reply_vectored(&arguments);
        });
    }

    /**
     *  @brief Sends the status line and header lines of @p request's reply and opens a body
     *      appended part by part: chunked, or of the length a @c Content-Length line declares.
     *
     *  The request moves into the stream, whose call stays deferred for its whole life, so the
     *  parts appended stay valid until it is final: success once the end and every part were sent,
     *  or the failure that cut the stream, as a lost connection or a reply deadline passing without
     *  a part does. A stream final at once was refused, and leaves the request with the caller, for
     *  another reply, unless a closed connection or an earlier answer of its loop took it.
     */
    reply_stream_t reply_begin(request_t&& request, ucall_http_status_t http_status,
                               std::span<ucall_bytes_view_t const> headers) const noexcept {
        if (foreign_(request.handle_, request.identity_)) return reply_stream_t(foreign_request_k);
        return reply_stream_t(identity_(), [&](ucall_outcome_t* outcome,
                                               ucall_received_http_request_t& taken) noexcept {
            ucall_server_reply_begin_t arguments {.server = owner_.handle(),
                                                  .outcome = outcome,
                                                  .request = &request.handle_,
                                                  .http_status = http_status,
                                                  .headers = headers.data(),
                                                  .headers_count = headers.size()};
            ucall_server_reply_begin(&arguments);
            ucall_status_t const status = ucall_outcome_status(outcome);
            if (status == ucall_status_deferred_k) {
                taken = std::exchange(request.handle_, nullptr);
                return;
            }
            // A stream its loop finished before this read still holds the request, so end it.
            if (request.handle_ && (status == ucall_status_connection_closed_k || status == ucall_status_timeout_k)) {
                ucall_server_reply_end_t end {.server = owner_.handle(), .request = &request.handle_};
                [[maybe_unused]] ucall_status_t const ended = ucall_server_reply_end(&end);
            }
        });
    }

    /** Queues @p parts on @p stream together, or none of them, answering
     *  @c status_code_t::would_block_k while the peer lags behind the parts already queued. */
    status_t reply_append(reply_stream_t& stream, std::span<ucall_reply_part_t const> parts) const noexcept {
        if (foreign_(stream.handle_, stream.identity_)) return foreign_request_k;
        ucall_server_reply_append_t arguments {.server = owner_.handle(),
                                               .request = stream.handle_,
                                               .parts = parts.data(),
                                               .parts_count = parts.size()};
        return answered_<status_t>([&](ucall_outcome_t* outcome, outputs<void>*) noexcept {
            arguments.outcome = outcome;
            ucall_server_reply_append(&arguments);
        });
    }

    /** Marks @p stream complete, answering at once; the stream turns final once every part was
     *  sent. */
    status_t reply_end(reply_stream_t& stream) const noexcept {
        if (foreign_(stream.handle_, stream.identity_)) return foreign_request_k;
        ucall_server_reply_end_t arguments {.server = owner_.handle(), .request = &stream.handle_};
        return static_cast<status_code_t>(ucall_server_reply_end(&arguments));
    }

    /** Answers @p request 500 at once, unless a reply began, rather than at its deadline. */
    status_t release(request_t&& request) const noexcept {
        if (foreign_(request.handle_, request.identity_)) return foreign_request_k;
        auto const status = static_cast<status_code_t>(ucall_server_release(owner_.handle(), request.handle_));
        if (status != status_code_t::uninitialized_k && status != status_code_t::already_exists_k)
            request.handle_ = nullptr;
        return status;
    }
};

} // namespace unum::ucall
