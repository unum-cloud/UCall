/**
 *  @file include/ucall/network/server.hpp
 *  @author Ash Vardanian
 *  @date October 19, 2026
 *  @brief A server's interfaces, event loops and endpoints, with the entry points over them.
 */
#pragma once

#include <bit>     // `std::bit_ceil`, `std::bit_cast`
#include <utility> // `std::exchange`, `std::to_underlying`

#include "ucall/http/multipart.hpp" // `split_multipart`, `header_parameter`, `part_header`
#include "ucall/http/routes.hpp" // `count_path_segments`, `extract_path_component`, `parse_segment`, `parsed_segment_t`
#include "ucall/io/types.hpp"    // `io_completion_t`, `io_operation_t`, `io_wait_t`
#include "ucall/network/exchanges.hpp" // `claimed_k`, `replied_k`, `detached_k`
#include "ucall/network/loops.hpp"     // `event_loop_stage_t`, `wake_state_t`, `metrics_state_t`
#include "ucall/network/types.hpp"     // `server_stage_t`, `transport_stage_t`, `body_stage_t`, `parts_state_t`
#include "ucall/tunnel/curve25519.hpp" // `x25519_derive_public`
#include "ucall/utilities/sockets.hpp" // `datagram_open`, `deadline_after`, `directory_open`, `largest_send_buffer_bytes`
#include "ucall/utilities/types.hpp"   // `text_view`, `allocator_delete`, `current_polling_thread`, `polling_thread_t`

namespace unum::ucall::network {

using http::count_path_segments;
using http::extract_path_component;
using http::parse_segment;
using http::parsed_segment_t;
using http::path_cursor;
using http::route_trie;
using http::segment_type_t;
using io::io_completion_t;
using io::io_operation_t;
using io::io_wait_t;
using io::tally;
using tunnel::x25519_derive_public;
using utilities::allocate_unique;
using utilities::allocator_delete;
using utilities::bytes_view;
using utilities::close_native_file;
using utilities::current_polling_thread;
using utilities::datagram_open;
using utilities::deadline_after;
using utilities::descriptor_t;
using utilities::directory_open;
using utilities::largest_send_buffer_bytes;
using utilities::monotonic_ns;
using utilities::polling_thread_t;
using utilities::publish;
using utilities::socket_close;
using utilities::socket_duplicate_listener;
using utilities::socket_length_t;
using utilities::sockets_start;
using utilities::span;
using utilities::text_view;

template <typename network_type_>
struct server : ucall_server_handle_t {
    using network_t = network_type_;
    using http_t = typename network_t::http_t;
    using crypto_t = typename network_t::crypto_t;
    using waiter_t = typename network_t::waiter_t;
    using allocator_t = typename network_t::allocator_t;
    using queue_t = typename network_t::queue_t;
    using connection_t = typename network_t::server_connection_t;
    using batch_endpoint_t = typename network_t::batch_endpoint_t;
    using endpoint_t = typename network_t::endpoint_t;
    using server_exchange_t = typename network_t::server_exchange_t;
    using network_interface_t = typename network_t::network_interface_t;
    using interface_acceptor_t = typename network_t::interface_acceptor_t;
    using event_loop_t = typename network_t::event_loop_t;
    using server_t = typename network_t::server_t;
    using formatting_t = typename network_t::formatting_t;
    using replies_t = typename network_t::replies_t;
    using metrics_t = typename network_t::metrics_t;
    using serving_t = typename network_t::serving_t;
    using client_t = typename network_t::client_t;
    using raft_group_t = typename network_t::raft_group_t;
    using client_connection_t = typename network_t::client_connection_t;
    using transport_t = typename network_t::transport_t;
    using resolving_t = typename network_t::resolving_t;
    template <typename value_type_>
    using rebound_allocator = typename network_t::template rebound_allocator<value_type_>;
    template <typename value_type_>
    using vector = typename network_t::template vector<value_type_>;
    template <typename value_type_>
    using owner = typename network_t::template owner<value_type_>;
    template <typename value_type_>
    using atomic_ref = typename network_t::template atomic_ref<value_type_>;
    using lifetime_call_t = lifetime_call<waiter_t, atomic_ref>;

    /** The comb every handshake derives its ephemeral key from, built once at init. */
    x25519_fixed_base_t fixed_base {};

    /** Allocates the server's interfaces, loops, routes, endpoints and their buffers. */
    [[no_unique_address]] allocator_t allocator;

    explicit server(allocator_t const& allocator) noexcept
        : allocator(allocator), resolved(rebound_allocator<ucall_network_interface_t> {allocator}),
          event_loops(rebound_allocator<owner<event_loop_t>> {allocator}), routes(allocator),
          batch_endpoints(rebound_allocator<batch_endpoint_t*> {allocator}),
          metrics_text(rebound_allocator<char> {allocator}),
          metrics_tag_views(rebound_allocator<ucall_bytes_view_t> {allocator}),
          host_addresses(rebound_allocator<ucall_peer_address_t> {allocator}) {}
    server(server const&) = delete;
    server& operator=(server const&) = delete;
    server(server&&) = delete;
    server& operator=(server&&) = delete;

    /** Success until a queue or a listener breaks and cuts the server, then the I/O fault. */
    ucall_status_t failure {ucall_status_success_k};

    /** The options with defaults filled, viewing @c resolved and the metrics copies. */
    ucall_server_options_t config {};

    /** One per interface, indexed alike by each loop's acceptors, orders and statistics. */
    span<network_interface_t> network_interfaces {};

    /** Each interface's options as validated, sized once before any binds and never moved, which
     *  @c config.interfaces and each interface's @c config point at. */
    vector<ucall_network_interface_t> resolved {};

    /** Every event loop, at the index its polls name. */
    vector<owner<event_loop_t>> event_loops {};

    /** Matches request paths and verbs to @c endpoints; filled before polling starts. */
    route_trie<http_t, allocator_t> routes {};

    /** Every registered endpoint, newest first through @c next, which the server frees. */
    endpoint_t* endpoints {};

    /** Every batch endpoint, whose polling owner @c server_stop must wake. */
    vector<batch_endpoint_t*> batch_endpoints;

    /** Requests admitted at once, connections times pipeline depth; bounds batch queues. */
    std::size_t requests_budget {};

    /** Event loops retired for good; once all are, a drained server takes no more deposits. */
    std::uint32_t retired_event_loops {};

    /** Open, held by the one registration running, or closed for good by the first loop to open
     *  or the first stop; apart from what dispatch reads. */
    alignas(fu::default_alignment_k) registration_t registration {};

    /** The metric prefix then every tag, back to back, as the resolved configuration views. */
    vector<char> metrics_text {};

    /** Each tag within @c metrics_text, which @c config.metrics_tags points at. */
    vector<ucall_bytes_view_t> metrics_tag_views {};

    /** The addresses this host's interfaces held at initialization, which a peer on this host
     *  connects from, so its replies leave by copying, as local delivery copies every send. */
    vector<ucall_peer_address_t> host_addresses {};

    /** The resolved StatsD address each loop's metrics socket connects to. */
    sockaddr_storage metrics_destination {};

    /** Bytes of @c metrics_destination; zero when metrics are off. */
    socket_length_t metrics_destination_length {};

    /** The path MTU less the IP and UDP headers, or 548 where it is unknown; caps each datagram. */
    std::size_t metrics_datagram_bytes {};
    ~server() noexcept {
        event_loops.clear();
        for (auto& network_interface : network_interfaces) {
            crypto_t::secure_zero(network_interface.private_key);
            crypto_t::secure_zero(network_interface.pre_shared_key_bytes);
            std::destroy_at(&network_interface);
        }
        if (!network_interfaces.empty())
            rebound_allocator<network_interface_t> {allocator}.deallocate(network_interfaces.data(),
                                                                          network_interfaces.size());
        while (endpoints) {
            auto* next = endpoints->next;
            allocator_delete<endpoint_t, allocator_t> {allocator}(endpoints);
            endpoints = next;
        }
    }

    /** Opens the interface's reply directories, and points its configuration at copies of their
     *  names, which the resolved configuration reports. */
    static ucall_status_t open_reply_directories(network_interface_t& network_interface) noexcept {
        auto& settings = *network_interface.config;
        if (!settings.reply_directories_count) {
            settings.reply_directories = nullptr;
            return ucall_status_success_k;
        }
        if (!settings.reply_directories) return ucall_status_invalid_argument_k;
        auto& names = network_interface.reply_directory_names;
        for (std::size_t i = 0; i != settings.reply_directories_count; ++i) {
            ucall_bytes_view_t const directory = settings.reply_directories[i];
            if (!directory.data || !directory.length ||
                http_t::find(text_view(directory), '\0') != std::string_view::npos)
                return ucall_status_invalid_argument_k;
            if (ucall_status_t const copied = http_t::append_text(names,
                                                                  {text_view(directory), std::string_view {"\0", 1}});
                copied != ucall_status_success_k)
                return copied;
        }
        if (st::failed(network_interface.reply_directory_descriptors.reserve(settings.reply_directories_count)) ||
            st::failed(network_interface.reply_directory_views.resize(settings.reply_directories_count)))
            return ucall_status_out_of_memory_k;
        char const* name = names.data();
        for (std::size_t i = 0; i != settings.reply_directories_count; ++i) {
            descriptor_t const directory = directory_open(name);
            if (directory < 0)
                return directory == -ENOENT || directory == -ENOTDIR ? ucall_status_not_found_k : ucall_status_io_k;
            [[maybe_unused]] st::status_t const kept = network_interface.reply_directory_descriptors.push_back(
                st::assume_reserved, std::bit_cast<native_file_t>(directory));
            std::size_t const length = settings.reply_directories[i].length;
            network_interface.reply_directory_views[i] = bytes_view({name, length});
            name += length + 1;
        }
        settings.reply_directories = network_interface.reply_directory_views.data();
        return ucall_status_success_k;
    }

    /** Whether @p text may stand in a metric name or tag: no separator StatsD lines use. */
    static bool metrics_text_valid(std::string_view text, std::string_view banned) noexcept {
        for (char separator : banned)
            if (http_t::find(text, separator) != std::string_view::npos) return false;
        return !text.empty();
    }

    /** Copies the metric prefix and tags into @p server, resolves the StatsD address, and measures
     *  the datagram its path sends, on a socket of its own. */
    static ucall_status_t resolve_metrics(server_t& server, ucall_server_options_t const& config) noexcept {
        float const rate = config.metrics_sample_rate;
        if (!(rate >= 0.f && rate <= 1.f) || !http_t::valid_view(config.metrics_address) ||
            !http_t::valid_view(config.metrics_prefix) || (config.metrics_tags_count && !config.metrics_tags))
            return ucall_status_invalid_argument_k;
        std::string_view const prefix = config.metrics_prefix.length ? text_view(config.metrics_prefix) : "ucall";
        if (!metrics_text_valid(prefix, ":|#,@\r\n")) return ucall_status_invalid_argument_k;
        auto& text = server.metrics_text;
        if (ucall_status_t const copied = http_t::append_text(text, {prefix}); copied != ucall_status_success_k)
            return copied;
        for (std::size_t i = 0; i != config.metrics_tags_count; ++i) {
            ucall_bytes_view_t const tag = config.metrics_tags[i];
            if (!http_t::valid_view(tag) || !metrics_text_valid(text_view(tag), "|#,@\r\n"))
                return ucall_status_invalid_argument_k;
            if (ucall_status_t const copied = http_t::append_text(text, {text_view(tag)});
                copied != ucall_status_success_k)
                return copied;
        }
        if (st::failed(server.metrics_tag_views.resize(config.metrics_tags_count))) return ucall_status_out_of_memory_k;
        server.config.metrics_prefix = bytes_view({text.data(), prefix.size()});
        std::size_t offset = prefix.size();
        for (std::size_t i = 0; i != config.metrics_tags_count; ++i) {
            server.metrics_tag_views[i] = bytes_view({text.data() + offset, config.metrics_tags[i].length});
            offset += config.metrics_tags[i].length;
        }
        if (!config.metrics_address.length) return ucall_status_success_k;
        vector<char> host {rebound_allocator<char> {server.allocator}}, service {host.get_allocator()};
        if (ucall_status_t const started = sockets_start(); started != ucall_status_success_k) return started;
        if (auto status = formatting_t::split_address(text_view(config.metrics_address), host, service);
            status != ucall_status_success_k)
            return status;
        addrinfo hints {};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_DGRAM;
        addrinfo* addresses = nullptr;
        if (getaddrinfo(host.data(), service.data(), &hints, &addresses) != 0 || !addresses)
            return ucall_status_connection_failed_k;
        std::memcpy(&server.metrics_destination, addresses->ai_addr, addresses->ai_addrlen);
        server.metrics_destination_length = static_cast<socket_length_t>(addresses->ai_addrlen);
        freeaddrinfo(addresses);
        descriptor_t const probe = datagram_open(reinterpret_cast<sockaddr const*>(&server.metrics_destination),
                                                 server.metrics_destination_length);
        if (probe < 0) return ucall_status_connection_failed_k;
        [[maybe_unused]] bool const inet6 = server.metrics_destination.ss_family == AF_INET6;
        // RFC 791's minimum reassembly size where the path MTU is unknown, less the IP header,
        // 20 bytes on IPv4 and 40 on IPv6, and the 8-byte UDP header.
        [[maybe_unused]] constexpr std::size_t ipv4_min_reassembly_bytes_k = 576, ipv4_udp_headers_bytes_k = 20 + 8,
                                               ipv6_udp_headers_bytes_k = 40 + 8;
        server.metrics_datagram_bytes = ipv4_min_reassembly_bytes_k - ipv4_udp_headers_bytes_k;
#if UCALL_OS_LINUX_
        std::size_t const headers = inet6 ? ipv6_udp_headers_bytes_k : ipv4_udp_headers_bytes_k;
        int mtu = 0;
        socket_length_t length = sizeof(mtu);
        if (getsockopt(probe, inet6 ? IPPROTO_IPV6 : IPPROTO_IP, inet6 ? IPV6_MTU : IP_MTU, &mtu, &length) == 0 &&
            mtu > static_cast<int>(headers))
            server.metrics_datagram_bytes = static_cast<std::size_t>(mtu) - headers;
#endif // UCALL_OS_LINUX_
        socket_close(probe);
        return ucall_status_success_k;
    }

    /** Builds the server @p arguments describes. Every thread that replies calls @p allocator,
     *  since a reply takes its segments from it, so it must be safe to call from all of them. */
    static void server_init(ucall_server_init_t* arguments, allocator_t const& allocator = {}) noexcept {
        if (!arguments) return;
        if (arguments->server) *arguments->server = nullptr;
        auto* requested = arguments->options;
        if (!arguments->outcome || !arguments->server || !requested || !requested->interfaces ||
            !requested->interfaces_count || !formatting_t::backend_valid(requested->backend) ||
            !formatting_t::log_valid(requested->log)) {
            publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
            return;
        }
        auto server = allocate_unique<server_t>(allocator, allocator);
        if (!server || st::failed(server->resolved.resize(requested->interfaces_count))) {
            publish<atomic_ref>(arguments->outcome, ucall_status_out_of_memory_k);
            return;
        }
        server->config = *requested;
        crypto_t::x25519_kit_t::build_base(server->fixed_base);
        if (ucall_status_t const resolved = resolve_metrics(*server, *requested); resolved != ucall_status_success_k) {
            publish<atomic_ref>(arguments->outcome, resolved);
            return;
        }
        if (ucall_status_t const routed = server->routes.init(); routed != ucall_status_success_k) {
            publish<atomic_ref>(arguments->outcome, routed);
            return;
        }
        if (ucall_status_t const listed = formatting_t::read_host_addresses(server->host_addresses);
            listed != ucall_status_success_k) {
            publish<atomic_ref>(arguments->outcome, listed);
            return;
        }
        rebound_allocator<network_interface_t> network_interface_allocator {allocator};
        auto* network_interfaces = network_interface_allocator.allocate(requested->interfaces_count);
        if (!network_interfaces) {
            publish<atomic_ref>(arguments->outcome, ucall_status_out_of_memory_k);
            return;
        }
        for (std::size_t i = 0; i != requested->interfaces_count; ++i)
            std::construct_at(network_interfaces + i, allocator);
        server->network_interfaces = {network_interfaces, requested->interfaces_count};
        std::size_t event_loops_count = 1;
        io::io_listeners_t listeners = io::io_listeners_t::created_k;
        for (std::size_t i = 0; i != requested->interfaces_count; ++i) {
            auto& network_interface = server->network_interfaces[i];
            auto& settings = server->resolved[i];
            settings = requested->interfaces[i];
            network_interface.config = &settings;
            if (settings.noise_private_key) {
                std::memcpy(network_interface.private_key, *settings.noise_private_key,
                            sizeof(network_interface.private_key));
                settings.noise_private_key = &network_interface.private_key;
            }
            if (settings.noise_peer_key) {
                std::memcpy(network_interface.peer_key, *settings.noise_peer_key, sizeof(network_interface.peer_key));
                settings.noise_peer_key = &network_interface.peer_key;
            }
            if (auto const* key = std::exchange(settings.noise_pre_shared_key, nullptr)) {
                std::memcpy(network_interface.pre_shared_key_bytes, *key, sizeof(*key));
                network_interface.pre_shared_key = &network_interface.pre_shared_key_bytes;
            }
            std::string_view const device = text_view(settings.device_name);
            if (!http_t::valid_view(settings.address) || !http_t::valid_view(settings.device_name) ||
                http_t::find(device, '\0') != std::string_view::npos) {
                publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
                return;
            }
            if (!device.empty()) {
                if (ucall_status_t const copied = formatting_t::copy_text(network_interface.device, device);
                    copied != ucall_status_success_k) {
                    publish<atomic_ref>(arguments->outcome, copied);
                    return;
                }
                settings.device_name = bytes_view({network_interface.device.data(), device.size()});
            }
            if ((!settings.address.length && !settings.listen_descriptor) ||
                !formatting_t::security_valid(settings.security) ||
                !formatting_t::key_exchange_valid(settings.key_exchange) ||
                !formatting_t::send_policy_valid(settings.send_policy) ||
                (settings.security != ucall_security_none_k && !settings.noise_private_key) ||
                (settings.security == ucall_security_none_k && network_interface.pre_shared_key) ||
                (settings.security == ucall_security_noise_xx_k && !settings.peer_authorizer) ||
                (settings.security == ucall_security_noise_kk_k && !settings.noise_peer_key)) {
                publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
                return;
            }
#if !UCALL_OS_LINUX_
            if (settings.device_name.length) {
                publish<atomic_ref>(arguments->outcome, ucall_status_unsupported_k);
                return;
            }
#endif
            if (!settings.max_concurrent_connections) {
                publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
                return;
            }
            if (ucall_status_t const opened = open_reply_directories(network_interface);
                opened != ucall_status_success_k) {
                publish<atomic_ref>(arguments->outcome, opened);
                return;
            }
            settings.memory_domain = utilities::device_memory_domain(device);
            if (!settings.event_loops) settings.event_loops = formatting_t::interface_event_loops(device);
            if (!settings.event_loops) {
                publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
                return;
            }
            if (settings.event_loops > settings.max_concurrent_connections)
                settings.event_loops = settings.max_concurrent_connections;
            if (!settings.max_pipelined_requests) settings.max_pipelined_requests = 1;
            if (settings.max_pipelined_requests > (std::numeric_limits<std::uint32_t>::max)() ||
                settings.max_concurrent_connections >
                    (std::numeric_limits<std::size_t>::max)() / settings.max_pipelined_requests ||
                settings.max_concurrent_connections * settings.max_pipelined_requests >
                    (std::numeric_limits<std::size_t>::max)() - server->requests_budget) {
                publish<atomic_ref>(arguments->outcome, ucall_status_overflow_k);
                return;
            }
            server->requests_budget += settings.max_concurrent_connections * settings.max_pipelined_requests;
#if UCALL_OS_WINDOWS_
            if (settings.event_loops > 1) {
                publish<atomic_ref>(arguments->outcome, ucall_status_unsupported_k);
                return;
            }
#endif
            event_loops_count = fu::max_of(event_loops_count, settings.event_loops);
            if (settings.listen_descriptor) listeners = io::io_listeners_t::caller_k;
#if UCALL_OS_LINUX_
            // Linux alone balances a port group; a caller's listener, TCP or AF_UNIX, stays one.
            if (settings.event_loops > 1 && !settings.listen_descriptor)
                network_interface.listen_queues = listen_queues_t::per_loop_k;
#endif
            network_interface.send_buffer_bytes = formatting_t::listener_send_buffer(network_interface);
            network_interface.largest_send_buffer_bytes = fu::max_of(network_interface.send_buffer_bytes,
                                                                     largest_send_buffer_bytes());
            network_interface.fixed_base = &server->fixed_base;
            if (settings.noise_private_key)
                x25519_derive_public<typename crypto_t::x25519_kit_t>(
                    network_interface.public_key, std::as_bytes(std::span {*settings.noise_private_key}),
                    &server->fixed_base);
        }
        if (st::failed(server->event_loops.resize(event_loops_count))) {
            publish<atomic_ref>(arguments->outcome, ucall_status_out_of_memory_k);
            return;
        }
        for (std::size_t event_loop_index = 0; event_loop_index != event_loops_count; ++event_loop_index) {
            server->event_loops[event_loop_index] = allocate_unique<event_loop_t>(allocator, allocator);
            if (!server->event_loops[event_loop_index]) {
                publish<atomic_ref>(arguments->outcome, ucall_status_out_of_memory_k);
                return;
            }
            auto& event_loop = *server->event_loops[event_loop_index];
            event_loop.server = server.get();
            event_loop.index = static_cast<std::uint32_t>(event_loop_index);
            if (st::failed(event_loop.interface_statistics.resize(requested->interfaces_count)) ||
                st::failed(event_loop.interface_orders.resize(requested->interfaces_count))) {
                publish<atomic_ref>(arguments->outcome, ucall_status_out_of_memory_k);
                return;
            }
            if (ucall_status_t const opened = event_loop.wake.open(); opened != ucall_status_success_k) {
                publish<atomic_ref>(arguments->outcome, opened);
                return;
            }
            std::size_t connections_count = 0, acceptors_count = 0, depth = 0;
            for (auto& network_interface : server->network_interfaces) {
                if (event_loop_index >= network_interface.config->event_loops) continue;
                std::size_t const quota = network_interface.quota(event_loop_index);
                if (quota > (std::numeric_limits<std::size_t>::max)() - connections_count) {
                    publish<atomic_ref>(arguments->outcome, ucall_status_overflow_k);
                    return;
                }
                connections_count += quota;
                event_loop.max_exchanges += quota * network_interface.config->max_pipelined_requests;
                depth = fu::max_of<std::size_t>(depth, network_interface.config->max_pipelined_requests);
                ++acceptors_count;
            }
            // A gathered send takes a vector per reply segment, from as many replies as a pipeline
            // holds; one reply at a time gathers nothing.
            std::size_t const send_vectors = fu::min_of(depth, io::io_send_vectors_limit_k);
            rebound_allocator<interface_acceptor_t> acceptor_allocator {allocator};
            auto* acceptors = acceptor_allocator.allocate(acceptors_count);
            if (!acceptors) {
                publish<atomic_ref>(arguments->outcome, ucall_status_out_of_memory_k);
                return;
            }
            for (std::size_t i = 0; i != acceptors_count; ++i) std::construct_at(acceptors + i, allocator);
            event_loop.interface_acceptors = {acceptors, acceptors_count};
            auto* connections = rebound_allocator<connection_t> {allocator}.allocate(connections_count);
            if (!connections) {
                publish<atomic_ref>(arguments->outcome, ucall_status_out_of_memory_k);
                return;
            }
            for (std::size_t i = 0; i != connections_count; ++i) std::construct_at(connections + i, allocator);
            event_loop.connections = {connections, connections_count};
            for (auto& connection : event_loop.connections) {
                if (send_vectors > 1 && st::failed(connection.send_vectors.resize(send_vectors))) {
                    publish<atomic_ref>(arguments->outcome, ucall_status_out_of_memory_k);
                    return;
                }
                connection.transport.statistics = &event_loop.statistics;
                connection.next = event_loop.idle;
                event_loop.idle = &connection;
            }
            std::size_t acceptor_index = 0;
            for (auto& network_interface : server->network_interfaces) {
                if (event_loop_index >= network_interface.config->event_loops) continue;
                auto& acceptor = event_loop.interface_acceptors[acceptor_index++];
                acceptor.event_loop = &event_loop;
                acceptor.network_interface = &network_interface;
                if (st::failed(acceptor.peer_addresses.resize(
                        fu::max_of<std::size_t>(network_interface.quota(event_loop_index), 1)))) {
                    publish<atomic_ref>(arguments->outcome, ucall_status_out_of_memory_k);
                    return;
                }
            }
        }
        // Each queue opens before its loop's listeners, the later loops on the backend the first
        // one resolved, so loop zero's listeners and the sockets they accept inherit its queue's
        // flags. A later loop accepts on a duplicate of loop zero's listener, or, where each loop
        // listens on its own, binds one of the port group at its first poll, so a loop nobody
        // polls takes no connection; a ring serves the thread that first polls it.
        ucall_io_backend_t backend = requested->backend;
        for (auto& event_loop : server->event_loops) {
            std::size_t windows = 0, slots = 0;
            ucall_status_t status = event_loop_slots(*event_loop, windows, slots);
            if (status == ucall_status_success_k)
                status = event_loop->queue.open(backend, slots, slots, io::io_issuer_scope_t::one_thread_k, listeners);
            if (status != ucall_status_success_k) {
                // A queue refused by a host setting or a caller-owned listener names the change.
                char const* refusal = event_loop->queue.refusal();
                publish<atomic_ref>(arguments->outcome, status, refusal ? refusal : ucall_status_name(status));
                return;
            }
            reserve_releases(*event_loop, windows);
            backend = event_loop->queue.backend();
            for (auto& acceptor : event_loop->interface_acceptors) {
                ucall_status_t result = ucall_status_success_k;
                if (!event_loop->index) result = formatting_t::bind_acceptor(acceptor, event_loop->queue);
                else if (acceptor.network_interface->listen_queues == listen_queues_t::per_loop_k)
                    acceptor.request = {.operation = io_operation_t::accept_k, .context = &acceptor};
#if UCALL_OS_POSIX_
                else {
                    auto network_interface_index = static_cast<std::size_t>(acceptor.network_interface -
                                                                            server->network_interfaces.data());
                    auto& first = server->event_loops[0]->interface_acceptors[network_interface_index];
                    descriptor_t const descriptor = socket_duplicate_listener(first.request.descriptor);
                    result = descriptor >= 0 ? ucall_status_success_k : ucall_status_io_k;
                    acceptor.request = {.operation = io_operation_t::accept_k,
                                        .descriptor = descriptor,
                                        .context = &acceptor};
                }
#else
                else result = ucall_status_unsupported_k;
#endif
                if (result != ucall_status_success_k) {
                    publish<atomic_ref>(arguments->outcome, result);
                    return;
                }
            }
        }
        server->config.backend = backend;
        server->config.interfaces = server->resolved.data();
        server->config.metrics_tags = server->metrics_tag_views.data();
        if (!server->config.metrics_sample_rate) server->config.metrics_sample_rate = 1.f;
        if (!server->config.metrics_interval_microseconds)
            server->config.metrics_interval_microseconds = linger_microseconds_k;
        if (!server->config.reply_timeout_microseconds)
            server->config.reply_timeout_microseconds = reply_timeout_microseconds_default_k;
        if (arguments->resolved) *arguments->resolved = server->config;
        // The caller's own views end with this call, so the kept copies let go of them.
        server->config.metrics_address = {};
        for (auto& settings : server->resolved) settings.listen_descriptor = nullptr;
        server->api = &server_api_k;
        server->options = &server->config;
        char digits[std::numeric_limits<std::size_t>::digits10 + 1];
        for (auto const& network_interface : server->network_interfaces)
            formatting_t::log_line(server->config.log, ucall_log_level_info_k, "serving",
                                   {{"address", text_view(network_interface.config->address)},
                                    {"backend", ucall_io_backend_name(server->config.backend)},
                                    {"event_loops", formatting_t::format_decimal(digits, server->event_loops.size())}});
        *arguments->server = server.release();
        publish<atomic_ref>(arguments->outcome, ucall_status_success_k);
    }

    /** Advances @p server one stage unless that passes @p last, and wakes every polling owner. */
    static void advance_stage(server_t& server, server_stage_t last) noexcept {
        // Waking the batch owners walks the batch endpoints, which no registration may grow after.
        close_registration(server);
        atomic_ref<std::uint32_t> {server.stage}.fetch_add_if_at_most(1, std::to_underlying(last),
                                                                      std::memory_order_release);
        for (auto& event_loop : server.event_loops) event_loop->notify();
        for (auto* endpoint : server.batch_endpoints) endpoint->wake.notify();
    }

    /** The first stop drains, letting the replies in flight finish; any later one cuts them. */
    static void server_stop(ucall_server_t handle) noexcept {
        if (!handle) return;
        auto& server = *static_cast<server_t*>(handle);
        advance_stage(server, server_stage_t::cutting_k);
    }

    /** Drains: each loop answers the requests it handed out, then retires, polled here once no take
     *  on another thread polls it, or on that thread's next take where only it may enter the ring,
     *  and no retired loop opens again. Then refuses later statistics, registrations and binds,
     *  waits out those inside and the loops still open, and releases what the loops and the server
     *  hold at once. */
    static void server_close(ucall_server_t handle) noexcept {
        auto& server = *static_cast<server_t*>(handle);
        // The drain counts as a call, so a concurrent close releases only once it returned.
        if (lifetime_call_t const draining {server.lifetime}; draining.entered()) {
            advance_stage(server, server_stage_t::draining_k);
            retire_event_loops(server);
            // Loops left to their owners retire on their takes, whose replies enter the lifetime.
            atomic_ref<std::uint32_t> const retired {server.retired_event_loops};
            for (std::uint32_t seen = retired.load(std::memory_order_acquire); seen != server.event_loops.size();
                 seen = retired.load(std::memory_order_acquire))
                waiter_t {}(&server.retired_event_loops, seen, std::size_t {0});
        }
        if (!server.lifetime.template close<waiter_t, atomic_ref>()) return;
        release_server(server);
        server.lifetime.template settle<waiter_t, atomic_ref>();
    }

    /** Polls each loop of a stopping @p server until it retires, after any take polling it on
     *  another thread returned; a loop never opened retires at once. While the server drains, a
     *  ring only another thread may enter is never claimed, so that thread's takes go on and retire
     *  it, which the lifetime close waits for; a cut, as every free makes, polls it here too. */
    static void retire_event_loops(server_t& server) noexcept {
        // Only a single-issuer backend's queue is read unclaimed: it grows in place, so a bind
        // regrowing a loop never replaces the queue under this read, and its issuer is atomic.
        bool const single_issuer = queue_t::single_issuer(server.config.backend);
        for (auto& event_loop : server.event_loops) {
            auto const left_to_owner = [&]() noexcept {
                return single_issuer && serving_t::server_stage(server) == server_stage_t::draining_k &&
                       !event_loop->queue.enterable_here();
            };
            bool claimed = false;
            while (!left_to_owner() && !(claimed = claim_polling(event_loop->polling_thread)))
                fu::standard_yield_t {}(event_loop->polling_thread, polling_thread_t {}, std::size_t {0});
            if (!claimed) continue;
            // The take waited out may have entered the ring first.
            if (!left_to_owner()) {
                if (event_loop->stage == event_loop_stage_t::unopened_k)
                    serving_t::retire_event_loop(server, *event_loop);
                while (event_loop->stage != event_loop_stage_t::retired_k)
                    server_poll(server, *event_loop, io_wait_t::blocking_k);
            }
            release_polling(event_loop->polling_thread);
        }
    }

    /** Settles the calls the bound clients still have in flight, which no verb of theirs reads
     *  once the server closed, then releases what every retired loop holds and what they shared:
     *  the routes, the reply directories and each batch endpoint's buffers. A batch endpoint keeps
     *  its record and wakeup, which a later stop notifies, and one whose polling owner is still
     *  inside keeps its buffers for the free. */
    static void release_server(server_t& server) noexcept {
        for (auto& event_loop : server.event_loops)
            for (client_t* client = event_loop->bound_clients; client; client = client->next_bound)
                client_t::settle_calls(*client);
        for (auto& event_loop : server.event_loops) event_loop->release();
        std::destroy_at(&server.routes);
        std::construct_at(&server.routes, server.allocator);
        for (auto& network_interface : server.network_interfaces) {
            auto& directories = network_interface.reply_directory_descriptors;
            for (native_file_t directory : directories) close_native_file(directory);
            std::destroy_at(&directories);
            std::construct_at(&directories, rebound_allocator<native_file_t> {server.allocator});
        }
        for (endpoint_t* endpoint = server.endpoints; endpoint; endpoint = endpoint->next) {
            endpoint->path = {};
            std::destroy_at(&endpoint->storage);
            std::construct_at(&endpoint->storage, rebound_allocator<char> {server.allocator});
            batch_endpoint_t* const batch = endpoint->batch.get();
            if (!batch || !claim_polling(batch->polling_thread)) continue;
            std::destroy_at(&batch->slots);
            std::construct_at(&batch->slots, rebound_allocator<server_exchange_t*> {server.allocator});
            std::destroy_at(&batch->collected);
            std::construct_at(&batch->collected, rebound_allocator<ucall_received_http_request_t> {server.allocator});
            std::destroy_at(&batch->local_rows);
            std::construct_at(&batch->local_rows,
                              rebound_allocator<typename batch_endpoint_t::local_row_t> {server.allocator});
            std::destroy_at(&batch->local_slots);
            std::construct_at(&batch->local_slots, rebound_allocator<ucall_received_http_request_t> {server.allocator});
            release_polling(batch->polling_thread);
        }
    }

    /** Whether @p server was closed and every loop retired, so no deposit can follow and the
     *  batch buffers may be gone. */
    static bool drained(server_t& server) noexcept {
        return server.lifetime.template closed<atomic_ref>() &&
               atomic_ref<std::uint32_t> {server.retired_event_loops}.load(std::memory_order_acquire) ==
                   server.event_loops.size();
    }

    /** Stops at once, cutting the replies in flight, as a failure or a free must. */
    static void server_cut(server_t& server) noexcept {
        atomic_ref<std::uint32_t> {server.stage}.store(std::to_underlying(server_stage_t::cutting_k),
                                                       std::memory_order_release);
        server_stop(&server);
    }

    /** Opens the loop's StatsD socket through its queue, with every buffer a datagram needs. */
    static ucall_status_t open_metrics(server_t& server, event_loop_t& event_loop) noexcept {
        if (!server.metrics_destination_length) return ucall_status_success_k;
        auto& metrics = event_loop.metrics;
        std::size_t const interfaces = event_loop.interface_statistics.size();
        std::size_t const batches = event_loop.index ? 0 : server.batch_endpoints.size();
        if (st::failed(metrics.composing.reserve(server.metrics_datagram_bytes)) ||
            st::failed(metrics.sending.reserve(server.metrics_datagram_bytes)) ||
            st::failed(metrics.interfaces_reported.resize(interfaces)) ||
            st::failed(metrics.interfaces_reporting.resize(interfaces)) ||
            st::failed(metrics.batches_reported.resize(batches)) ||
            st::failed(metrics.batches_reporting.resize(batches)))
            return ucall_status_out_of_memory_k;
        descriptor_t const opened = datagram_open(reinterpret_cast<sockaddr const*>(&server.metrics_destination),
                                                  server.metrics_destination_length);
        descriptor_t const descriptor = opened < 0 ? opened : event_loop.queue.import_socket(opened);
        if (descriptor < 0) return ucall_status_connection_failed_k;
        metrics.send_request = {.operation = io_operation_t::send_k, .descriptor = descriptor, .context = &metrics};
        metrics.state = metrics_state_t::idle_k;
        metrics.due = deadline_after(server.config.metrics_interval_microseconds);
        return ucall_status_success_k;
    }

    /** The file windows @p event_loop may hold and the queue slots it opens: each connection one
     *  operation per direction and one for files, each acceptor one, as its accept and the refusal
     *  of a peer it sheds never overlap, each window one release, each pipelined exchange two, and
     *  the wakeup and the metrics socket one each. */
    static ucall_status_t event_loop_slots(event_loop_t const& event_loop, std::size_t& windows,
                                           std::size_t& slots) noexcept {
        auto connections = event_loop.connections.size(), acceptors = event_loop.interface_acceptors.size();
        std::size_t const counted_limit = (std::numeric_limits<std::uint32_t>::max)() / 8;
        if (connections > counted_limit || acceptors > counted_limit || event_loop.max_exchanges > counted_limit)
            return ucall_status_overflow_k;
        // Every stream holds at most its socket's send buffer in windows, so the pool sums them.
        windows = 0;
        for (auto const& acceptor : event_loop.interface_acceptors)
            windows += acceptor.network_interface->quota(event_loop.index) *
                       replies_t::stream_windows_limit(acceptor.network_interface->send_buffer_bytes);
        if (windows > counted_limit) return ucall_status_overflow_k;
        slots = 3 * connections + acceptors + 2 + windows + 2 * event_loop.max_exchanges + event_loop.bound_slots;
        return ucall_status_success_k;
    }

    /** Grows @p event_loop's queue to its present size, as only a loop not yet polled may: a ring
     *  keeps the size and the locked memory initialization proved, and other queues lock none. */
    static ucall_status_t grow_queue(event_loop_t& event_loop) noexcept {
        std::size_t windows = 0, slots = 0;
        if (ucall_status_t const sized = event_loop_slots(event_loop, windows, slots); sized != ucall_status_success_k)
            return sized;
        ucall_status_t const grown = event_loop.queue.grow(slots);
        if (grown == ucall_status_success_k) reserve_releases(event_loop, windows);
        return grown;
    }

    /** Sets aside what the windows and exchanges of @p event_loop can name, within its slots. */
    static void reserve_releases(event_loop_t& event_loop, std::size_t windows) noexcept {
        event_loop.queue.reserve_releases(windows + 2 * event_loop.max_exchanges);
    }

    /** Makes a client of @c options->server's loop @c options->event_loop, sharing its queue,
     *  whose tables grow by the client's slots, which only a loop not yet polled allows. */
    static void bind_client(ucall_client_init_t* arguments) noexcept {
        auto options = *arguments->options;
        auto& server = *static_cast<server_t*>(options.server);
        lifetime_call_t const call {server.lifetime};
        if (!call.entered()) return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        // A bound client runs on its loop's queue and kits, so a backend naming another or a
        // ceiling picking another class is refused.
        if (options.event_loop >= server.event_loops.size() ||
            (options.backend != ucall_io_backend_automatic_k && options.backend != server.config.backend) ||
            (options.cpu_class_ceiling != ucall_cpu_class_unknown_k &&
             options.cpu_class_ceiling != server.config.cpu_class_ceiling)) {
            publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
            return;
        }
        auto& event_loop = *server.event_loops[options.event_loop];
        // Claimed like a poll, so no thread opens the loop while its tables grow by the client's.
        if (!claim_polling(event_loop.polling_thread))
            return publish<atomic_ref>(arguments->outcome, ucall_status_contended_k);
        bind_to_loop(server, event_loop, options, arguments);
        release_polling(event_loop.polling_thread);
    }

    /** Binds the client @p arguments describe to @p event_loop, which the caller claimed. */
    static void bind_to_loop(server_t& server, event_loop_t& event_loop, ucall_client_options_t options,
                             ucall_client_init_t* arguments) noexcept {
        if (event_loop.stage != event_loop_stage_t::unopened_k)
            return publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
        options.backend = server.config.backend;
        options.cpu_class_ceiling = server.config.cpu_class_ceiling;
        ucall_client_init_t bound = *arguments;
        bound.options = &options;
        client_t::client_init(&bound, server.allocator, &event_loop.queue);
        if (ucall_status_t const made = arguments->outcome->status; made != ucall_status_success_k) return;
        auto* client = static_cast<client_t*>(*arguments->client);
        std::size_t const slots = client_t::queue_slots(client->config);
        event_loop.bound_slots += slots;
        if (ucall_status_t const grown = grow_queue(event_loop); grown != ucall_status_success_k) {
            event_loop.bound_slots -= slots;
            allocator_delete<client_t, allocator_t> {client->allocator}(client);
            *arguments->client = nullptr;
            // The refusal of the attempt whose status is published, read before the next one.
            char const* refusal = event_loop.queue.refusal();
            // The loop keeps serving at its former size, or reports why not from its first poll.
            event_loop.setup_status = grow_queue(event_loop);
            publish<atomic_ref>(arguments->outcome, grown, refusal ? refusal : ucall_status_name(grown));
            return;
        }
        // Its traffic runs through the loop's queue, so it counts into the loop's counters too.
        for (auto& connection : client->connections) connection->transport.statistics = &event_loop.statistics;
        client->next_bound = std::exchange(event_loop.bound_clients, client);
        client->loop_claim = &event_loop.polling_thread;
        client->server = &server;
    }

    /** The bound client a completion belongs to, or null for the loop's own requests. */
    static client_t* bound_client(event_loop_t const& event_loop, io_completion_t const& completion) noexcept {
        if (!event_loop.bound_clients) return nullptr;
        for (client_t* client = event_loop.bound_clients; client; client = client->next_bound)
            if (resolving_t::owns(*client, completion.request)) return client;
        // Both roles hold their transport first, so its role tells which record the context names.
        void* const context = completion.request->context;
        return static_cast<transport_t*>(context)->role == transport_role_t::client_k
                   ? static_cast<client_connection_t*>(context)->client
                   : nullptr;
    }

    /** Steps the loop's bound clients, cancelling the calls of those closed and deleting those
     *  freed once nothing of them is left in flight, and answers when the earliest of the rest next
     *  needs a step, or zero. */
    static std::uint64_t bound_progress(event_loop_t& event_loop) noexcept {
        std::uint64_t deadline = 0;
        for (client_t** link = &event_loop.bound_clients; *link;) {
            client_t& client = **link;
            if (client.binding == client_binding_t::bound_k && client.failure == ucall_status_success_k &&
                client.lifetime.template closed<atomic_ref>())
                client_t::cancel(client);
            std::uint64_t const due = client_t::client_progress(client);
            if (client.binding == client_binding_t::retiring_k && client_t::retired(client)) {
                *link = client.next_bound;
                allocator_delete<client_t, allocator_t> {client.allocator}(&client);
                continue;
            }
            if (due && (!deadline || due < deadline)) deadline = due;
            link = &client.next_bound;
        }
        return deadline;
    }
    static ucall_status_t open_event_loop(event_loop_t& event_loop) noexcept {
        if (event_loop.stage != event_loop_stage_t::unopened_k) return event_loop.setup_status;
        // Registrations end before the first loop opens, which sizes its metrics by the endpoints.
        close_registration(*event_loop.server);
        std::size_t windows = 0, slots = 0;
        if (ucall_status_t const sized = event_loop_slots(event_loop, windows, slots); sized != ucall_status_success_k)
            return sized;
        auto& pool = event_loop.file_windows;
        pool.max_windows = static_cast<std::uint32_t>(windows);
        if (st::failed(pool.window_runs.reserve(pool.max_windows)) ||
            st::failed(pool.windows.reserve(pool.max_windows)) ||
            st::failed(pool.release_requests.reserve(pool.max_windows)))
            return ucall_status_out_of_memory_k;
        // The loop counts in its server's lifetime until it retires, so no release runs under it.
        if (!event_loop.server->lifetime.template enter<waiter_t, atomic_ref>()) return ucall_status_uninitialized_k;
        event_loop.stage = event_loop_stage_t::serving_k;
        if (st::failed(event_loop.completions.resize(slots))) return ucall_status_out_of_memory_k;
        auto descriptor = event_loop.queue.import_socket(std::exchange(event_loop.wake.descriptors[0], -1));
        if (descriptor < 0) return ucall_status_io_k;
        event_loop.wake.request.descriptor = descriptor;
        event_loop.queue.submit(event_loop.wake.request);
        if (ucall_status_t const opened = open_metrics(*event_loop.server, event_loop);
            opened != ucall_status_success_k)
            return opened;
        for (auto& acceptor : event_loop.interface_acceptors) {
            if (ucall_status_t const joined = formatting_t::join_port_group(acceptor, event_loop.queue);
                joined != ucall_status_success_k)
                return joined;
            acceptor.request.descriptor = event_loop.queue.import_socket(acceptor.request.descriptor);
            if (acceptor.request.descriptor < 0) return ucall_status_io_k;
            acceptor.stage = interface_acceptor_t::stage_t::idle_k;
            acceptor.reserve_descriptor = socket_open(acceptor.network_interface->family);
            if (acceptor.reserve_descriptor < 0) return ucall_status_io_k;
        }
        return ucall_status_success_k;
    }
    static void advance_completion(queue_t& queue, io_completion_t const& completion) noexcept {
        if (completion.request->operation == io_operation_t::accept_k) serving_t::accepted(completion);
        else if (static_cast<connection_t*>(completion.request->context)->complete(completion, queue)) return;
        queue.release(completion);
    }
    static ucall_status_t server_poll(server_t& server, event_loop_t& event_loop, io_wait_t wait,
                                      std::uint64_t deadline = 0) noexcept {
        if (event_loop.setup_status != ucall_status_success_k) return event_loop.setup_status;
        if (event_loop.stage == event_loop_stage_t::retired_k)
            return atomic_ref<ucall_status_t> {server.failure}.load(std::memory_order_acquire);
        event_loop.setup_status = open_event_loop(event_loop);
        if (event_loop.setup_status != ucall_status_success_k) {
            // A loop that never opened deposits nothing, so batch owners must not wait for it.
            serving_t::retire_event_loop(server, event_loop);
            return event_loop.setup_status;
        }
        std::uint64_t const previous_batch_due = event_loop.batch_due;
        serving_t::server_progress(server, event_loop);
        if (event_loop.stage == event_loop_stage_t::retired_k)
            return atomic_ref<ucall_status_t> {server.failure}.load(std::memory_order_acquire);
        // A close waiting for the kernel's releases resets at its deadline, metrics go out at
        // theirs, reserves the residue held closed reopen at theirs, held requests are answered at
        // theirs, and the hosted group and bound clients step at theirs, with nothing to poll; the
        // group goes first, so the calls it submits dial in the same pass.
        for (std::uint64_t const due : {serving_t::release_deadline(event_loop), event_loop.metrics.due,
                                        event_loop.accept_deadline, event_loop.batch_due, event_loop.reply_due,
                                        raft_group_t::progress(event_loop), bound_progress(event_loop)})
            if (due && (!deadline || due < deadline)) deadline = due;
        // Handshakes waiting their turn, connections their step readied, and already-fired local
        // batches take the next pass without blocking.
        if (event_loop.oldest_handshake || event_loop.ready ||
            (previous_batch_due && event_loop.batch_due != previous_batch_due))
            wait = io_wait_t::nonblocking_k;
        // A notify that landed while the loop ran may have listed what the rounds above missed.
        auto wake_state = atomic_ref<wake_state_t> {event_loop.wake_state};
        if (wait == io_wait_t::blocking_k &&
            wake_state.exchange(wake_state_t::sleeping_k, std::memory_order_acq_rel) == wake_state_t::notified_k)
            serving_t::server_progress(server, event_loop);
        int count = event_loop.queue.poll(span<io_completion_t> {event_loop.completions}, wait, deadline);
        // Acquiring, so the listings of notifies that found the channel already written are seen.
        if (wait == io_wait_t::blocking_k) {
            [[maybe_unused]] wake_state_t const slept = wake_state.exchange(wake_state_t::awake_k,
                                                                            std::memory_order_acq_rel);
        }
        if (count < 0) {
            atomic_ref<ucall_status_t> {server.failure}.store(ucall_status_io_k, std::memory_order_release);
            server_cut(server);
            serving_t::settle_local_batches(server, event_loop);
            serving_t::retire_event_loop(server, event_loop);
            return ucall_status_io_k;
        }
        tally<atomic_ref>(event_loop.statistics.polls);
        if (!count) tally<atomic_ref>(event_loop.statistics.empty_polls);
        for (int i = 0; i != count; ++i) {
            auto& completion = event_loop.completions[static_cast<std::size_t>(i)];
            if (completion.request == &event_loop.wake.request) {
                event_loop.queue.release(completion);
                event_loop.queue.submit(event_loop.wake.request);
            }
            else if (completion.request == &event_loop.metrics.send_request) {
                metrics_t::complete_metrics(event_loop, completion);
                event_loop.queue.release(completion);
            }
            else if (completion.request->operation == io_operation_t::accept_k)
                advance_completion(event_loop.queue, completion);
            else if (completion.request->operation == io_operation_t::zero_copy_release_k) {
                replies_t::complete_release(event_loop, completion);
                event_loop.queue.release(completion);
            }
            else if (auto* const acceptor = serving_t::shedding_acceptor(event_loop, completion.request)) {
                serving_t::shed_sent(event_loop, *acceptor);
                event_loop.queue.release(completion);
            }
            else if (raft_group_t::owns(event_loop, completion)) raft_group_t::complete(event_loop, completion);
            else if (client_t* const client = bound_client(event_loop, completion))
                client_t::step_completion(*client, completion);
            else {
                auto& connection = *static_cast<connection_t*>(completion.request->context);
                advance_completion(event_loop.queue, completion);
                bool const file_read = completion.request == &connection.file_read_request;
                if (!file_read && completion.request->operation == io_operation_t::send_zero_copy_k)
                    replies_t::complete_zero_copy_send(event_loop, connection, completion);
                else if (!file_read && completion.request->operation == io_operation_t::send_vectors_k)
                    replies_t::complete_gathered_send(connection, completion);
                else if (file_read && completion.request->operation == io_operation_t::file_open_k)
                    replies_t::complete_file_open(connection, completion);
                else if (file_read) replies_t::complete_file_read(event_loop, connection, completion);
                serving_t::mark_ready(event_loop, connection);
            }
        }
        serving_t::server_progress(server, event_loop);
        // Handlers just called out, and answers just arrived, so bound clients step before the
        // caller reads them, and the hosted group takes its replicas' answers.
        bound_progress(event_loop);
        [[maybe_unused]] std::uint64_t const group_due = raft_group_t::progress(event_loop);
        return atomic_ref<ucall_status_t> {server.failure}.load(std::memory_order_acquire);
    }

    /** Makes this thread the one polling @p owner's loop or endpoint, refusing while any thread,
     *  this one included, already polls it. */
    static bool claim_polling(polling_thread_t& owner) noexcept {
        polling_thread_t empty {};
        return atomic_ref<polling_thread_t> {owner}.compare_exchange_strong(
            empty, current_polling_thread(), std::memory_order_acq_rel, std::memory_order_acquire);
    }
    static void release_polling(polling_thread_t& owner) noexcept {
        atomic_ref<polling_thread_t> {owner}.store({}, std::memory_order_release);
    }

    /** Holds @p server's registration open for one registration, waiting out another one running,
     *  or answers false once it closed. */
    static bool hold_registration(server_t& server) noexcept {
        auto registration = atomic_ref<registration_t> {server.registration};
        for (;;) {
            registration_t seen = registration_t::open_k;
            if (registration.compare_exchange_weak(seen, registration_t::held_k, std::memory_order_acquire,
                                                   std::memory_order_relaxed))
                return true;
            if (seen == registration_t::closed_k) return false;
            fu::standard_yield_t {}(server.registration, seen, std::size_t {0});
        }
    }
    static void release_registration(server_t& server) noexcept {
        atomic_ref<registration_t> {server.registration}.store(registration_t::open_k, std::memory_order_release);
    }

    /** Closes @p server's registration for good, waiting out the one running, if any, so the
     *  closing thread reads every endpoint registered before. */
    static void close_registration(server_t& server) noexcept {
        auto registration = atomic_ref<registration_t> {server.registration};
        for (;;) {
            registration_t seen = registration_t::open_k;
            if (registration.compare_exchange_weak(seen, registration_t::closed_k, std::memory_order_acquire,
                                                   std::memory_order_acquire) ||
                seen == registration_t::closed_k)
                return;
            fu::standard_yield_t {}(server.registration, seen, std::size_t {0});
        }
    }
    static void server_take_call(ucall_server_take_call_t* arguments) noexcept {
        auto& server = *static_cast<server_t*>(arguments->server);
        if (arguments->event_loop_index >= server.event_loops.size()) {
            publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
            return;
        }
        auto wait = arguments->timeout_microseconds ? io_wait_t::blocking_k : io_wait_t::nonblocking_k;
        auto deadline = arguments->timeout_microseconds ? deadline_after(arguments->timeout_microseconds) : 0;
        auto& event_loop = *server.event_loops[arguments->event_loop_index];
        if (!claim_polling(event_loop.polling_thread)) {
            publish<atomic_ref>(arguments->outcome, ucall_status_contended_k);
            return;
        }
        if (server.lifetime.template closed<atomic_ref>() && event_loop.stage == event_loop_stage_t::retired_k) {
            release_polling(event_loop.polling_thread);
            return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        }
        ucall_status_t status = server_poll(server, event_loop, wait, deadline);
        // A caller polling in slices learns here that the loop has nothing left to take.
        if (status == ucall_status_success_k && event_loop.stage == event_loop_stage_t::retired_k)
            status = ucall_status_connection_closed_k;
        release_polling(event_loop.polling_thread);
        publish<atomic_ref>(arguments->outcome, status);
    }
    static void server_take_calls(ucall_server_take_calls_t* arguments) noexcept {
        auto& server = *static_cast<server_t*>(arguments->server);
        if (arguments->event_loop_index >= server.event_loops.size()) {
            publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
            return;
        }
        auto& event_loop = *server.event_loops[arguments->event_loop_index];
        if (!claim_polling(event_loop.polling_thread)) {
            publish<atomic_ref>(arguments->outcome, ucall_status_contended_k);
            return;
        }
        if (server.lifetime.template closed<atomic_ref>() && event_loop.stage == event_loop_stage_t::retired_k) {
            release_polling(event_loop.polling_thread);
            return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        }
        ucall_status_t status = ucall_status_success_k;
        while (event_loop.stage != event_loop_stage_t::retired_k && status == ucall_status_success_k)
            status = server_poll(server, event_loop, io_wait_t::blocking_k);
        release_polling(event_loop.polling_thread);
        publish<atomic_ref>(arguments->outcome, status);
    }

    /** Every counter of @p event_loop, as any thread may read them while the loop runs. */
    static ucall_event_loop_statistics_t loop_totals(event_loop_t& event_loop) noexcept {
        auto& loop = event_loop.statistics;
        auto& queue = event_loop.queue.statistics();
        auto read = [](std::uint64_t& counter) noexcept {
            return atomic_ref<std::uint64_t> {counter}.load(std::memory_order_relaxed);
        };
        ucall_event_loop_statistics_t totals {
            .polls = read(loop.polls),
            .empty_polls = read(loop.empty_polls),
            .kernel_enters = read(queue.kernel_enters),
            .submissions = read(queue.submissions),
            .completions = read(queue.completions),
            .kernel_entries = read(queue.kernel_entries),
            .cancellations = read(queue.cancellations),
            .accepts = read(loop.accepts),
            .requests = read(loop.requests),
            .receive_rearms = read(queue.receive_rearms),
            .bytes_received = read(loop.bytes_received),
            .bytes_sent = read(loop.bytes_sent),
            .bytes_copied = read(loop.bytes_copied) + read(queue.bytes_copied),
            .zero_copy_sends = read(queue.zero_copy_sends),
            .zero_copy_fallbacks = read(queue.zero_copy_fallbacks),
            .copying_sends = read(queue.copying_sends),
            .file_reads_asynchronous = read(queue.file_reads_asynchronous),
            .file_reads_blocking = read(queue.file_reads_blocking),
            .bytes_read = read(loop.bytes_read),
            .file_window_overlaps = read(loop.file_window_overlaps),
            .linger_resets = read(loop.linger_resets),
            .replies_timed_out = read(loop.replies_timed_out),
            .ready_passes = read(loop.ready_passes),
            .replied_dequeues = read(loop.replied_dequeues),
            .shed_connections = read(loop.shed_connections),
            .windows_unpinned = read(loop.windows_unpinned),
            .receive_slices_refused = read(loop.receive_slices_refused),
            // Fixed once the queue opened, so any thread reads them.
            .receive_pool_buffers = event_loop.queue.receive_pool_buffers(),
            .receive_pool_buffer_bytes = event_loop.queue.receive_pool_buffer_bytes()};
        for (auto& counters : event_loop.interface_statistics) {
            for (auto& refused : counters.refused) totals.refused_requests += read(refused);
            totals.handshake_failures += read(counters.handshake_failures);
            totals.authorizer_refusals += read(counters.authorizer_refusals);
        }
        return totals;
    }
    static void server_event_loop_statistics(ucall_server_event_loop_statistics_t* arguments) noexcept {
        auto& server = *static_cast<server_t*>(arguments->server);
        lifetime_call_t const call {server.lifetime};
        if (!call.entered()) return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        if (!arguments->statistics || arguments->event_loop_index >= server.event_loops.size()) {
            publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
            return;
        }
        *arguments->statistics = loop_totals(*server.event_loops[arguments->event_loop_index]);
        publish<atomic_ref>(arguments->outcome, ucall_status_success_k);
    }

    /** Hands the pending batch to its callback and counts it under @p trigger, the counter of why
     *  it fired, or detaches it while stopping, firing and counting nothing. */
    static ucall_status_t flush_collected(server_t& server, batch_endpoint_t& endpoint, server_stage_t stage,
                                          std::uint64_t& trigger) noexcept {
        if (endpoint.collected.empty()) return ucall_status_would_block_k;
        if (stage == server_stage_t::cutting_k)
            for (auto handle : endpoint.collected) abandon(*static_cast<server_exchange_t*>(handle));
        else {
            tally<atomic_ref>(endpoint.statistics.batches);
            tally<atomic_ref>(endpoint.statistics.requests, endpoint.collected.size());
            tally<atomic_ref>(trigger);
            endpoint.callback(&server, endpoint.collected.data(), endpoint.collected.size(), endpoint.context);
        }
        endpoint.collected.clear();
        return stage != server_stage_t::cutting_k ? ucall_status_success_k : ucall_status_would_block_k;
    }

    /** Ends @p exchange unanswered, as a batch never handed to the application must, or hands
     *  it back to its loop, which answered it already. */
    static void abandon(server_exchange_t& exchange) noexcept {
        std::uint32_t const previous = atomic_ref<std::uint32_t> {exchange.shared.state}.fetch_or(
            claimed_k | replied_k | detached_k, std::memory_order_acq_rel);
        if (previous & expired_k) hand_back(exchange);
        else replies_t::abandon_reply(exchange);
    }

    /** Hands a request its loop answered in place of its holder back to that loop to recycle, as
     *  the holder's later reply or release does, and reports whether it was one. */
    static bool hand_back(server_exchange_t& exchange) noexcept {
        if (!(atomic_ref<std::uint32_t> {exchange.shared.state}.fetch_and(~std::uint32_t {expired_k},
                                                                          std::memory_order_acq_rel) &
              expired_k))
            return false;
        replies_t::list_replied(exchange);
        return true;
    }

    /** Whether the peer of @p exchange left before its batch fired; such a request ends here, so
     *  batches spend no work on requests nobody waits for. */
    static bool abandoned(server_exchange_t& exchange) noexcept {
        if (!(atomic_ref<std::uint32_t> {exchange.shared.state}.load(std::memory_order_acquire) &
              (detached_k | peer_left_k)))
            return false;
        abandon(exchange);
        return true;
    }

    /** Drops abandoned requests from @p handles, keeps the rest in order, returns their count. */
    static std::size_t drop_abandoned(ucall_received_http_request_t* handles, std::size_t count) noexcept {
        std::size_t kept = 0;
        for (std::size_t index = 0; index != count; ++index)
            if (!abandoned(*static_cast<server_exchange_t*>(handles[index]))) handles[kept++] = handles[index];
        return kept;
    }

    /** One round of one batch endpoint: moves its deposits to @c collected, invokes the batch
     *  if due, and sets @p expiry to when the waiting remainder falls due, or zero when nothing
     *  waits. Succeeds when the callback fired, or reports @c ucall_status_would_block_k. */
    static ucall_status_t collect_deposits(server_t& server, batch_endpoint_t& endpoint, server_stage_t stage,
                                           std::uint64_t& expiry) noexcept {
        auto tail = atomic_ref<std::uint64_t> {endpoint.tail}.load(std::memory_order_acquire);
        ucall_status_t flushed = ucall_status_would_block_k;
        [[maybe_unused]] st::status_t const shrunk = endpoint.collected.resize(
            drop_abandoned(endpoint.collected.data(), endpoint.collected.size()));
        auto head = endpoint.head;
        for (; head != tail; ++head) {
            std::size_t const index = head & (endpoint.slots.size() - 1);
            auto slot = atomic_ref<server_exchange_t*> {endpoint.slots[index]};
            auto* exchange = slot.load(std::memory_order_acquire);
            // The depositor has claimed this index and stores into it right after.
            while (!exchange) {
                waiter_t {}(&endpoint.slots[index], exchange, 0);
                exchange = slot.load(std::memory_order_acquire);
            }
            slot.store(nullptr, std::memory_order_relaxed);
            if (abandoned(*exchange)) continue;
            [[maybe_unused]] st::status_t const queued = endpoint.collected.push_back(st::assume_reserved, exchange);
            if (endpoint.collected.size() != endpoint.max_batch_size) continue;
            // The batch answers its requests before this pass ends, and their peers send the next
            // ones meanwhile, so depositors must see these slots free before it fires.
            atomic_ref<std::uint64_t> {endpoint.head}.store(head + 1, std::memory_order_release);
            if (flush_collected(server, endpoint, stage, endpoint.statistics.filled_batches) == ucall_status_success_k)
                flushed = ucall_status_success_k;
        }
        atomic_ref<std::uint64_t> {endpoint.head}.store(head, std::memory_order_release);
        expiry = 0;
        if (endpoint.collected.empty()) return flushed;
        auto due = serving_t::batch_due_after(static_cast<server_exchange_t*>(endpoint.collected.front())->arrived,
                                              endpoint.max_latency_microseconds);
        auto ready = endpoint.collected.size() >= endpoint.min_batch_size;
        if (stage != server_stage_t::serving_k || ready || monotonic_ns() >= due) {
            auto& trigger = ready ? endpoint.statistics.ready_batches : endpoint.statistics.expired_batches;
            if (flush_collected(server, endpoint, stage, trigger) == ucall_status_success_k)
                flushed = ucall_status_success_k;
        }
        else expiry = due;
        return flushed;
    }

    /** Whether batch rounds are done: the server cuts, or drains with every loop retired, and a
     *  loop retires only once each deposit it made was answered. */
    static bool batches_ended(server_t& server, server_stage_t stage) noexcept {
        if (stage != server_stage_t::draining_k) return stage == server_stage_t::cutting_k;
        auto const retired = atomic_ref<std::uint32_t> {server.retired_event_loops}.load(std::memory_order_acquire);
        return retired == server.event_loops.size();
    }

    /** Sleeps on the endpoint's pollable wakeup until a stop, @p deadline, zero meaning none, or a
     *  deposit worth waking for: the first into a batch holding none, which starts its latency
     *  clock, or the one completing @c min_batch_size. Deposits short of that wait for the deadline
     *  of the batch they join, which a caller holding requests always passes. Depositors wake only
     *  a sleeping polling owner, so it names its wake tail and announces sleep before its last look
     *  at the queue. */
    static void wait_for_deposits(server_t& server, batch_endpoint_t& endpoint, std::uint64_t deadline) noexcept {
        std::size_t const held = endpoint.collected.size();
        std::uint64_t const wake_tail = endpoint.head +
                                        (held && held < endpoint.min_batch_size ? endpoint.min_batch_size - held : 1);
        atomic_ref<std::uint64_t> {endpoint.wake_tail}.store(wake_tail, std::memory_order_relaxed);
        auto wake_state = atomic_ref<wake_state_t> {endpoint.wake_state};
        wake_state.store(wake_state_t::sleeping_k, std::memory_order_seq_cst);
        if (atomic_ref<std::uint64_t> {endpoint.tail}.load(std::memory_order_seq_cst) < wake_tail &&
            !batches_ended(server, serving_t::server_stage(server)))
            endpoint.wake.wait(deadline);
        wake_state.store(wake_state_t::awake_k, std::memory_order_seq_cst);
    }
    static void server_take_pooled_batch(ucall_server_take_pooled_batch_t* arguments) noexcept {
        if (!arguments->endpoint) return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        auto& server = *static_cast<server_t*>(arguments->server);
        auto& endpoint = *static_cast<batch_endpoint_t*>(arguments->endpoint);
        // A local endpoint fires on its loops, so no thread polls it.
        if (!endpoint.local_rows.empty()) {
            publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
            return;
        }
        if (!claim_polling(endpoint.polling_thread)) {
            publish<atomic_ref>(arguments->outcome, ucall_status_contended_k);
            return;
        }
        if (drained(server)) {
            release_polling(endpoint.polling_thread);
            return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        }
        auto deadline = arguments->timeout_microseconds ? deadline_after(arguments->timeout_microseconds) : 0;
        for (;;) {
            std::uint64_t expiry {};
            auto stage = serving_t::server_stage(server);
            if (collect_deposits(server, endpoint, stage, expiry) == ucall_status_success_k ||
                batches_ended(server, stage) || monotonic_ns() >= deadline)
                break;
            wait_for_deposits(server, endpoint, expiry ? fu::min_of(expiry, deadline) : deadline);
        }
        release_polling(endpoint.polling_thread);
        publish<atomic_ref>(arguments->outcome,
                            atomic_ref<ucall_status_t> {server.failure}.load(std::memory_order_acquire));
    }
    static void server_take_pooled_batches(ucall_server_take_pooled_batches_t* arguments) noexcept {
        if (!arguments->endpoint) return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        auto& server = *static_cast<server_t*>(arguments->server);
        auto& endpoint = *static_cast<batch_endpoint_t*>(arguments->endpoint);
        // A local endpoint fires on its loops, so no thread polls it.
        if (!endpoint.local_rows.empty()) {
            publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
            return;
        }
        if (!claim_polling(endpoint.polling_thread)) {
            publish<atomic_ref>(arguments->outcome, ucall_status_contended_k);
            return;
        }
        if (drained(server)) {
            release_polling(endpoint.polling_thread);
            return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        }
        for (;;) {
            std::uint64_t expiry {};
            auto stage = serving_t::server_stage(server);
            collect_deposits(server, endpoint, stage, expiry);
            if (batches_ended(server, stage)) break;
            wait_for_deposits(server, endpoint, expiry);
        }
        release_polling(endpoint.polling_thread);
        publish<atomic_ref>(arguments->outcome,
                            atomic_ref<ucall_status_t> {server.failure}.load(std::memory_order_acquire));
    }
    static void server_batch_endpoint_statistics(ucall_server_batch_endpoint_statistics_t* arguments) noexcept {
        auto& server = *static_cast<server_t*>(arguments->server);
        lifetime_call_t const call {server.lifetime};
        if (!call.entered()) return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        if (!arguments->endpoint) return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        if (!arguments->statistics) {
            publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
            return;
        }
        auto& counters = static_cast<batch_endpoint_t*>(arguments->endpoint)->statistics;
        auto read = [](std::uint64_t& counter) noexcept {
            return atomic_ref<std::uint64_t> {counter}.load(std::memory_order_relaxed);
        };
        *arguments->statistics = {.batches = read(counters.batches),
                                  .requests = read(counters.requests),
                                  .filled_batches = read(counters.filled_batches),
                                  .ready_batches = read(counters.ready_batches),
                                  .expired_batches = read(counters.expired_batches)};
        publish<atomic_ref>(arguments->outcome, ucall_status_success_k);
    }

    /** Cuts what a close left draining, releases what no close released, then deletes the shell. */
    static void server_free(ucall_server_t handle) noexcept {
        if (!handle) return;
        auto& server = *static_cast<server_t*>(handle);
        server_cut(server);
        retire_event_loops(server);
        if (server.lifetime.template close<waiter_t, atomic_ref>()) release_server(server);
        // Freed clients and groups the loops did not finish are deleted once their queues hold
        // nothing of them.
        for (auto& event_loop : server.event_loops) {
            event_loop->queue.stop();
            while (client_t* const client = event_loop->bound_clients) {
                event_loop->bound_clients = client->next_bound;
                allocator_delete<client_t, allocator_t> {client->allocator}(client);
            }
            raft_group_t::forget(*event_loop);
        }
        allocator_delete<server_t, allocator_t> {server.allocator}(&server);
    }
    template <typename arguments_type_, typename... layout_types_>
    static void add_endpoint(arguments_type_* arguments, layout_types_... layout) noexcept {
        auto& server = *static_cast<server_t*>(arguments->server);
        lifetime_call_t const call {server.lifetime};
        if (!call.entered()) return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        if (!arguments->callback || !http_t::valid_view(arguments->uri_template) ||
            (!http_t::http_verb_name(arguments->verb) && arguments->verb != ucall_verb_any_k)) {
            publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
            return;
        }
        if (!hold_registration(server)) {
            publish<atomic_ref>(arguments->outcome, ucall_status_contended_k);
            return;
        }
        ucall_status_t const registered = register_endpoint(server, *arguments, layout...);
        release_registration(server);
        publish<atomic_ref>(arguments->outcome, registered);
    }

    /** Adds the endpoint @p arguments describe to @p server's list and routes, under its held
     *  registration. */
    template <typename arguments_type_, typename... layout_types_>
    static ucall_status_t register_endpoint(server_t& server, arguments_type_ const& arguments,
                                            layout_types_... layout) noexcept {
        auto path = text_view(arguments.uri_template);
        if (path.empty() || path.front() != '/' || http_t::find(path, '?') != std::string_view::npos ||
            http_t::find(path, '#') != std::string_view::npos)
            return ucall_status_invalid_argument_k;
        for (auto* existing = server.endpoints; existing; existing = existing->next)
            if ((existing->callback || (existing->batch && existing->batch->callback)) &&
                existing->verb == arguments.verb && http_t::equal(existing->path, path))
                return ucall_status_already_exists_k;
        auto* endpoint = allocate_unique<endpoint_t>(server.allocator, server.allocator).release();
        ucall_status_t const copied = endpoint ? formatting_t::copy_text(endpoint->storage, path)
                                               : ucall_status_out_of_memory_k;
        if (copied != ucall_status_success_k) {
            allocator_delete<endpoint_t, allocator_t> {server.allocator}(endpoint);
            return copied;
        }
        endpoint->path = {endpoint->storage.data(), path.size()};
        endpoint->verb = arguments.verb;
        if (ucall_status_t const prepared = prepare_endpoint(server, *endpoint, arguments, layout...);
            prepared != ucall_status_success_k) {
            allocator_delete<endpoint_t, allocator_t> {server.allocator}(endpoint);
            return prepared;
        }
        endpoint->next = server.endpoints;
        server.endpoints = endpoint;
        // Trie edges may already point into the path of a refused template, so the endpoint stays
        // listed, but it is no batch endpoint: nothing deposits into it and nothing reports it.
        if (auto status = server.routes.insert(endpoint->path, endpoint->verb, endpoint);
            status != ucall_status_success_k) {
            endpoint->batch.reset();
            return status;
        }
        attach_endpoint(server, *endpoint, arguments);
        return ucall_status_success_k;
    }

    /** A plain endpoint needs nothing before it is routed. */
    static ucall_status_t prepare_endpoint(server_t&, endpoint_t&, ucall_server_add_http_endpoint_t const&) noexcept {
        return ucall_status_success_k;
    }

    /** Reserves a batch endpoint's queue, slots and wake before it is routed, so routing it
     *  allocates nothing further. */
    static ucall_status_t prepare_endpoint(server_t& server, endpoint_t& endpoint,
                                           ucall_server_add_http_pooled_batch_endpoint_t const& arguments,
                                           batch_queues_t queues) noexcept {
        endpoint.batch = allocate_unique<batch_endpoint_t>(server.allocator, server.allocator);
        auto* batch = endpoint.batch.get();
        auto slots = server.requests_budget + server.event_loops.size();
        auto max_batch_size = arguments.max_batch_size ? arguments.max_batch_size : batch_size_max_default_k;
        if (!batch || st::failed(server.batch_endpoints.reserve(server.batch_endpoints.size() + 1)))
            return ucall_status_out_of_memory_k;
        if (queues == batch_queues_t::pooled_k
                ? st::failed(batch->collected.reserve(max_batch_size)) ||
                      st::failed(batch->slots.resize(std::bit_ceil(slots)))
                : st::failed(batch->local_rows.resize(server.event_loops.size())) ||
                      st::failed(batch->local_slots.resize(server.event_loops.size() * max_batch_size)))
            return ucall_status_out_of_memory_k;
        if (ucall_status_t const opened = batch->wake.open(); opened != ucall_status_success_k) return opened;
        batch->min_batch_size = arguments.min_batch_size ? arguments.min_batch_size : batch_size_min_default_k;
        batch->max_batch_size = max_batch_size;
        batch->max_latency_microseconds = arguments.max_latency_microseconds ? arguments.max_latency_microseconds
                                                                             : batch_latency_microseconds_default_k;
        batch->context = arguments.context;
        return ucall_status_success_k;
    }

    /** Hands a routed plain endpoint its callback. */
    static void attach_endpoint(server_t&, endpoint_t& endpoint,
                                ucall_server_add_http_endpoint_t const& arguments) noexcept {
        endpoint.callback = arguments.callback;
        endpoint.body_delivery = arguments.body_delivery;
        endpoint.context = arguments.context;
    }

    /** Hands a routed batch endpoint its callback, lists it for statistics, and returns it. */
    static void attach_endpoint(server_t& server, endpoint_t& endpoint,
                                ucall_server_add_http_pooled_batch_endpoint_t const& arguments) noexcept {
        auto& batch = *endpoint.batch;
        batch.callback = arguments.callback;
        [[maybe_unused]] st::status_t const listed = server.batch_endpoints.emplace_back(st::assume_reserved, &batch);
        *arguments.endpoint = &batch;
    }
    static void server_add_http_endpoint(ucall_server_add_http_endpoint_t* arguments) noexcept {
        if (!formatting_t::body_delivery_valid(arguments->body_delivery)) {
            publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
            return;
        }
        add_endpoint(arguments);
    }
    static void add_batch_endpoint(ucall_server_add_http_pooled_batch_endpoint_t* arguments,
                                   batch_queues_t queues) noexcept {
        auto minimum = arguments->min_batch_size ? arguments->min_batch_size : batch_size_min_default_k;
        auto maximum = arguments->max_batch_size ? arguments->max_batch_size : batch_size_max_default_k;
        if (!arguments->endpoint || minimum > maximum) {
            publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
            return;
        }
        add_endpoint(arguments, queues);
    }
    static void server_add_http_pooled_batch_endpoint(
        ucall_server_add_http_pooled_batch_endpoint_t* arguments) noexcept {
        add_batch_endpoint(arguments, batch_queues_t::pooled_k);
    }
    static void server_add_http_local_batch_endpoint(ucall_server_add_http_local_batch_endpoint_t* arguments) noexcept {
        add_batch_endpoint(arguments, batch_queues_t::local_k);
    }

    /** The lifetime of @p handle, which each request verb enters for its duration, so a close
     *  releases the bytes its requests view only once no verb reads them. */
    static fu::lifetime_t& lifetime_of(ucall_server_t handle) noexcept {
        return static_cast<server_t*>(handle)->lifetime;
    }
    static ucall_verb_t server_request_verb(ucall_server_t server, ucall_received_http_request_t request) noexcept {
        lifetime_call_t const call {lifetime_of(server)};
        return request && call.entered() ? static_cast<server_exchange_t*>(request)->message.verb
                                         : ucall_verb_unknown_k;
    }
    static void server_request_path(ucall_server_request_path_t* arguments) noexcept {
        if (arguments->path) *arguments->path = {};
        lifetime_call_t const call {lifetime_of(arguments->server)};
        if (!arguments->request || !call.entered())
            return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        if (!arguments->path) {
            publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
            return;
        }
        auto& exchange = *static_cast<server_exchange_t*>(arguments->request);
        *arguments->path = bytes_view(extract_path_component<http_t>(exchange.message.target(exchange.text())));
        publish<atomic_ref>(arguments->outcome, ucall_status_success_k);
    }
    static std::string_view path_segment(std::string_view path, std::size_t index) noexcept {
        path_cursor<http_t> cursor {path};
        for (auto segment = cursor.next(); segment.data(); segment = cursor.next())
            if (!index--) return segment;
        return {};
    }
    static std::size_t server_request_path_segments_count(ucall_server_t server,
                                                          ucall_received_http_request_t request) noexcept {
        lifetime_call_t const call {lifetime_of(server)};
        if (!request || !call.entered()) return 0;
        auto& exchange = *static_cast<server_exchange_t*>(request);
        return count_path_segments<http_t>(extract_path_component<http_t>(exchange.message.target(exchange.text())));
    }
    static void server_request_path_segment(ucall_server_request_path_segment_t* arguments) noexcept {
        if (arguments->segment) *arguments->segment = {};
        lifetime_call_t const call {lifetime_of(arguments->server)};
        if (!arguments->request || !call.entered())
            return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        if (!arguments->segment) {
            publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
            return;
        }
        auto& exchange = *static_cast<server_exchange_t*>(arguments->request);
        auto value = path_segment(extract_path_component<http_t>(exchange.message.target(exchange.text())),
                                  arguments->index);
        *arguments->segment = bytes_view(value);
        publish<atomic_ref>(arguments->outcome, value.data() ? ucall_status_success_k : ucall_status_not_found_k);
    }
    static void server_request_path_parameter(ucall_server_request_path_parameter_t* arguments) noexcept {
        if (arguments->value) *arguments->value = {};
        lifetime_call_t const call {lifetime_of(arguments->server)};
        if (!arguments->request || !call.entered())
            return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        if (!arguments->value || !http_t::valid_view(arguments->name)) {
            publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
            return;
        }
        auto& exchange = *static_cast<server_exchange_t*>(arguments->request);
        auto* endpoint = exchange.endpoint;
        auto name = text_view(arguments->name);
        auto pattern = endpoint ? endpoint->path : std::string_view {};
        auto path = extract_path_component<http_t>(exchange.message.target(exchange.text()));
        path_cursor<http_t> patterns {pattern}, values {path};
        for (auto segment = patterns.next(); segment.data(); segment = patterns.next()) {
            if (values.ended()) break;
            auto value = values.next();
            parsed_segment_t parsed {};
            if (!parse_segment<http_t>(segment, parsed)) break;
            if (parsed.type != segment_type_t::literal_k && http_t::equal(parsed.content, name)) {
                if (parsed.type == segment_type_t::wildcard_k)
                    value = path.substr(static_cast<std::size_t>(value.data() - path.data()));
                *arguments->value = bytes_view(value);
                publish<atomic_ref>(arguments->outcome, ucall_status_success_k);
                return;
            }
        }
        publish<atomic_ref>(arguments->outcome, ucall_status_not_found_k);
    }
    static void server_request_query_parameter(ucall_server_request_query_parameter_t* arguments) noexcept {
        if (arguments->value) *arguments->value = {};
        lifetime_call_t const call {lifetime_of(arguments->server)};
        if (!arguments->request || !call.entered())
            return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        if (!arguments->value || !http_t::valid_view(arguments->name)) {
            publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
            return;
        }
        auto& exchange = *static_cast<server_exchange_t*>(arguments->request);
        auto target = exchange.message.target(exchange.text());
        auto query_at = http_t::find(target, '?');
        auto query = query_at == std::string_view::npos ? std::string_view {} : target.substr(query_at + 1);
        while (!query.empty()) {
            auto end = http_t::find(query, '&');
            auto field = query.substr(0, end);
            auto equals = http_t::find(field, '=');
            if (http_t::equal(field.substr(0, equals), text_view(arguments->name))) {
                *arguments->value = bytes_view(equals == std::string_view::npos ? std::string_view {}
                                                                                : field.substr(equals + 1));
                publish<atomic_ref>(arguments->outcome, ucall_status_success_k);
                return;
            }
            if (end == std::string_view::npos) break;
            query.remove_prefix(end + 1);
        }
        publish<atomic_ref>(arguments->outcome, ucall_status_not_found_k);
    }
    static void server_request_header(ucall_server_request_header_t* arguments) noexcept {
        if (arguments->value) *arguments->value = {};
        lifetime_call_t const call {lifetime_of(arguments->server)};
        if (!arguments->request || !call.entered())
            return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        if (!arguments->value || !http_t::valid_view(arguments->name) ||
            !http_t::http_token(text_view(arguments->name))) {
            publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
            return;
        }
        auto& exchange = *static_cast<server_exchange_t*>(arguments->request);
        auto value = exchange.message.header(exchange.text(), text_view(arguments->name));
        *arguments->value = bytes_view(value);
        publish<atomic_ref>(arguments->outcome, value.data() ? ucall_status_success_k : ucall_status_not_found_k);
    }
    static std::size_t server_request_fields_count(ucall_server_t server,
                                                   ucall_received_http_request_t request) noexcept {
        lifetime_call_t const call {lifetime_of(server)};
        if (!request || !call.entered()) return 0;
        auto& exchange = *static_cast<server_exchange_t*>(request);
        return exchange.message.fields_count(exchange.text());
    }
    static void server_request_field(ucall_server_request_field_t* arguments) noexcept {
        if (arguments->name) *arguments->name = {};
        if (arguments->value) *arguments->value = {};
        lifetime_call_t const call {lifetime_of(arguments->server)};
        if (!arguments->request || !call.entered())
            return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        if (!arguments->name || !arguments->value) {
            publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
            return;
        }
        auto& exchange = *static_cast<server_exchange_t*>(arguments->request);
        std::string_view name, value;
        if (!exchange.message.field(exchange.text(), arguments->index, name, value)) {
            publish<atomic_ref>(arguments->outcome, ucall_status_not_found_k);
            return;
        }
        *arguments->name = bytes_view(name);
        *arguments->value = bytes_view(value);
        publish<atomic_ref>(arguments->outcome, ucall_status_success_k);
    }
    static void server_request_query(ucall_server_request_query_t* arguments) noexcept {
        if (arguments->query) *arguments->query = {};
        lifetime_call_t const call {lifetime_of(arguments->server)};
        if (!arguments->request || !call.entered())
            return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        if (!arguments->query) {
            publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
            return;
        }
        auto& exchange = *static_cast<server_exchange_t*>(arguments->request);
        auto target = exchange.message.target(exchange.text());
        auto query_at = http_t::find(target, '?');
        if (query_at != std::string_view::npos) *arguments->query = bytes_view(target.substr(query_at + 1));
        publish<atomic_ref>(arguments->outcome, ucall_status_success_k);
    }
    static void server_request_peer(ucall_server_request_peer_t* arguments) noexcept {
        // A refusal names no interface, as zero would name the first.
        if (arguments->network_interface_index)
            *arguments->network_interface_index = (std::numeric_limits<std::size_t>::max)();
        if (arguments->static_key) std::memset(*arguments->static_key, 0, sizeof(ucall_noise_key_t));
        if (arguments->address) *arguments->address = {};
        lifetime_call_t const call {lifetime_of(arguments->server)};
        if (!arguments->request || !call.entered())
            return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        if (!arguments->network_interface_index || !arguments->static_key || !arguments->address) {
            publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
            return;
        }
        auto& server = *static_cast<server_t*>(arguments->server);
        auto& exchange = *static_cast<server_exchange_t*>(arguments->request);
        *arguments->network_interface_index = static_cast<std::size_t>(exchange.network_interface -
                                                                       server.network_interfaces.data());
        std::memcpy(*arguments->static_key, exchange.peer_static_key, sizeof(ucall_noise_key_t));
        *arguments->address = exchange.peer_address;
        publish<atomic_ref>(arguments->outcome, ucall_status_success_k);
    }
    static void server_request_body(ucall_server_request_body_t* arguments) noexcept {
        if (arguments->body) *arguments->body = {};
        lifetime_call_t const call {lifetime_of(arguments->server)};
        if (!arguments->request || !call.entered())
            return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        if (!arguments->body) {
            publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
            return;
        }
        auto& exchange = *static_cast<server_exchange_t*>(arguments->request);
        if (streams(exchange)) {
            publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
            return;
        }
        *arguments->body = bytes_view(exchange.message.body(exchange.text()));
        publish<atomic_ref>(arguments->outcome, ucall_status_success_k);
    }

    /** Whether @p exchange's body streams in through pulls, as its endpoint fixed at dispatch, so
     *  any thread holding the request may ask, unlike its loop-written @c body_stage. */
    static bool streams(server_exchange_t const& exchange) noexcept {
        return exchange.endpoint && exchange.endpoint->body_delivery == ucall_body_delivery_streamed_k;
    }

    /** Locates a buffered request's multipart parts once, from its own bytes. */
    static void locate_parts(server_exchange_t& exchange) noexcept {
        if (exchange.parts_state != parts_state_t::unlocated_k) return;
        exchange.parts.clear();
        auto const text = exchange.text();
        auto const body = exchange.message.body(text);
        bool const located = !streams(exchange) &&
                             http::split_multipart<http_t>(exchange.message.header(text, "content-type"), body,
                                                           static_cast<std::uint64_t>(body.data() - text.data()),
                                                           exchange.parts);
        exchange.parts_state = located ? parts_state_t::located_k : parts_state_t::malformed_k;
    }
    static std::size_t server_request_parts_count(ucall_server_t server,
                                                  ucall_received_http_request_t request) noexcept {
        lifetime_call_t const call {lifetime_of(server)};
        if (!request || !call.entered()) return 0;
        auto& exchange = *static_cast<server_exchange_t*>(request);
        locate_parts(exchange);
        return exchange.parts_state == parts_state_t::located_k ? exchange.parts.size() : 0;
    }
    static void server_request_part(ucall_server_request_part_t* arguments) noexcept {
        for (ucall_bytes_view_t* output : {arguments->name, arguments->content_type, arguments->data})
            if (output) *output = {};
        lifetime_call_t const call {lifetime_of(arguments->server)};
        if (!arguments->request || !call.entered())
            return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        if (!arguments->name || !arguments->content_type || !arguments->data) {
            publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
            return;
        }
        auto& exchange = *static_cast<server_exchange_t*>(arguments->request);
        locate_parts(exchange);
        if (exchange.parts_state != parts_state_t::located_k) {
            publish<atomic_ref>(arguments->outcome, ucall_status_malformed_k);
            return;
        }
        if (arguments->index >= exchange.parts.size()) {
            publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
            return;
        }
        auto const& located = exchange.parts[arguments->index];
        auto const part = exchange.text().substr(located.offset, located.length);
        // A part without headers opens with the CRLF that ends its empty header block.
        std::size_t const blank = part.substr(0, 2) == "\r\n" ? 0 : http_t::find(part, "\r\n\r\n");
        if (blank == std::string_view::npos) {
            publish<atomic_ref>(arguments->outcome, ucall_status_malformed_k);
            return;
        }
        auto const block = part.substr(0, blank);
        *arguments->name = bytes_view(
            http::header_parameter<http_t>(http::part_header<http_t>(block, "content-disposition"), "name"));
        *arguments->content_type = bytes_view(http::part_header<http_t>(block, "content-type"));
        *arguments->data = bytes_view(part.substr(blank ? blank + 4 : 2));
        publish<atomic_ref>(arguments->outcome, ucall_status_success_k);
    }
    static void server_request_body_chunk(ucall_server_request_body_chunk_t* arguments) noexcept {
        if (arguments->data) *arguments->data = {};
        lifetime_call_t const call {lifetime_of(arguments->server)};
        if (!arguments->request || !call.entered())
            return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        if (!arguments->data) {
            publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
            return;
        }
        auto& exchange = *static_cast<server_exchange_t*>(arguments->request);
        if (!streams(exchange)) {
            // The whole body once, then the end.
            if (exchange.body_pull == body_pull_t::unpulled_k)
                *arguments->data = bytes_view(exchange.message.body(exchange.text()));
            exchange.body_pull = body_pull_t::pulled_k;
            publish<atomic_ref>(arguments->outcome, ucall_status_success_k);
            return;
        }
        // A peer that left sends no more, and its loop may have retired, so nothing would end a
        // wait: the pull reports how the body ended, which the loop wrote before the peer left.
        std::uint32_t const state = atomic_ref<std::uint32_t> {exchange.shared.state}.load(std::memory_order_acquire);
        if (replies_t::peer_gone(exchange, state)) {
            ucall_status_t const ended = state & (detached_k | peer_left_k)
                                             ? atomic_ref<ucall_status_t> {exchange.body_status}.load(
                                                   std::memory_order_relaxed)
                                             : ucall_status_success_k;
            return publish<atomic_ref>(arguments->outcome,
                                       ended != ucall_status_success_k ? ended : ucall_status_connection_closed_k);
        }
        exchange.pulled_view = arguments->data;
        exchange.pull_outcome = arguments->outcome;
        publish<atomic_ref>(arguments->outcome, ucall_status_deferred_k);
        // Only the loop touches the chunks, so a pull on the polling thread can finish at once.
        if (exchange.event_loop->polled_by_this_thread()) {
            serving_t::release_pulled_slice(*exchange.event_loop, exchange);
            auto requested = atomic_ref<std::uint32_t> {exchange.shared.pull_requested};
            if (exchange.holds_chunk() || exchange.body_stage == body_stage_t::ended_k) {
                requested.store(pull_waiting_k, std::memory_order_relaxed);
                return serving_t::finish_pull(exchange, ucall_status_success_k);
            }
            // Nothing arrives until this thread polls again, so the pull keeps no outcome or view.
            exchange.pull_outcome = nullptr;
            exchange.pulled_view = nullptr;
            requested.store(pull_more_k, std::memory_order_relaxed);
            if (auto* connection = exchange.connection) serving_t::mark_ready(*exchange.event_loop, *connection);
            return publish<atomic_ref>(arguments->outcome, ucall_status_would_block_k);
        }
        atomic_ref<std::uint32_t> {exchange.shared.pull_requested}.store(pull_waiting_k, std::memory_order_release);
        // The loop reads on and finishes the pull as bytes arrive.
        replies_t::list_replied(exchange);
    }

    /** Gives the caller's @p request up once a reply answering @p status took it: a whole reply
     *  takes it whenever it marked the exchange replied, which every other status undid, and one
     *  its loop answered already goes back to the loop. */
    static void taken_by_reply(ucall_received_http_request_t* request, ucall_status_t status) noexcept {
        if (status == ucall_status_success_k || status == ucall_status_deferred_k ||
            status == ucall_status_connection_closed_k ||
            (status == ucall_status_already_exists_k && hand_back(*static_cast<server_exchange_t*>(*request))))
            *request = nullptr;
    }
    static void server_reply_content(ucall_server_reply_content_t* arguments) noexcept {
        if (!arguments->request) return publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
        lifetime_call_t const call {lifetime_of(arguments->server)};
        if (!*arguments->request || !call.entered())
            return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        if (!http_t::valid_view(arguments->body) || (arguments->headers_count && !arguments->headers)) {
            publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
            return;
        }
        ucall_reply_part_t part {};
        part.data.bytes = arguments->body;
        ucall_status_t const status = replies_t::reply(*static_cast<server_exchange_t*>(*arguments->request), nullptr,
                                                       arguments->http_status ? arguments->http_status : 200,
                                                       {arguments->headers, arguments->headers_count}, {&part, 1});
        taken_by_reply(arguments->request, status);
        publish<atomic_ref>(arguments->outcome, status);
    }
    static void server_reply_error(ucall_server_reply_error_t* arguments) noexcept {
        if (!arguments->request) return publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
        lifetime_call_t const call {lifetime_of(arguments->server)};
        if (!*arguments->request || !call.entered())
            return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        if (!http_t::valid_view(arguments->message) || arguments->http_status < 400) {
            publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
            return;
        }
        ucall_bytes_view_t const header = bytes_view("content-type: text/plain");
        ucall_reply_part_t part {};
        part.data.bytes = arguments->message;
        ucall_status_t const status = replies_t::reply(*static_cast<server_exchange_t*>(*arguments->request), nullptr,
                                                       arguments->http_status, {&header, 1}, {&part, 1});
        taken_by_reply(arguments->request, status);
        publish<atomic_ref>(arguments->outcome, status);
    }
    static void server_reply_vectored(ucall_server_reply_vectored_t* arguments) noexcept {
        if (!arguments->request) return publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
        lifetime_call_t const call {lifetime_of(arguments->server)};
        if (!*arguments->request || !call.entered())
            return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        if ((arguments->headers_count && !arguments->headers) || (arguments->parts_count && !arguments->parts)) {
            publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
            return;
        }
        // A deferred outcome was published before the loop could see the reply, which owns it now.
        ucall_status_t const status = replies_t::reply(
            *static_cast<server_exchange_t*>(*arguments->request), arguments->outcome,
            arguments->http_status ? arguments->http_status : 200, {arguments->headers, arguments->headers_count},
            {arguments->parts, arguments->parts_count});
        taken_by_reply(arguments->request, status);
        if (status != ucall_status_deferred_k) publish<atomic_ref>(arguments->outcome, status);
    }
    static void server_reply_begin(ucall_server_reply_begin_t* arguments) noexcept {
        if (!arguments->request) return publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
        lifetime_call_t const call {lifetime_of(arguments->server)};
        if (!*arguments->request || !call.entered())
            return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        if (arguments->headers_count && !arguments->headers) {
            publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
            return;
        }
        // A deferred outcome was published before the loop could see the head, which owns it now.
        ucall_status_t const status = replies_t::begin_reply(
            *static_cast<server_exchange_t*>(*arguments->request), arguments->outcome,
            arguments->http_status ? arguments->http_status : 200, {arguments->headers, arguments->headers_count});
        // A closed connection ended the reply, which only an open one keeps for its appends, and
        // one the loop answered already goes back to the loop.
        if (status == ucall_status_connection_closed_k ||
            (status == ucall_status_already_exists_k &&
             hand_back(*static_cast<server_exchange_t*>(*arguments->request))))
            *arguments->request = nullptr;
        if (status != ucall_status_deferred_k) publish<atomic_ref>(arguments->outcome, status);
    }
    static void server_reply_append(ucall_server_reply_append_t* arguments) noexcept {
        lifetime_call_t const call {lifetime_of(arguments->server)};
        if (!arguments->request || !call.entered())
            return publish<atomic_ref>(arguments->outcome, ucall_status_uninitialized_k);
        if (arguments->parts_count && !arguments->parts) {
            publish<atomic_ref>(arguments->outcome, ucall_status_invalid_argument_k);
            return;
        }
        publish<atomic_ref>(arguments->outcome,
                            replies_t::append_reply_parts(*static_cast<server_exchange_t*>(arguments->request),
                                                          {arguments->parts, arguments->parts_count}));
    }
    static ucall_status_t server_reply_end(ucall_server_reply_end_t* arguments) noexcept {
        if (!arguments->request) return ucall_status_invalid_argument_k;
        lifetime_call_t const call {lifetime_of(arguments->server)};
        if (!*arguments->request || !call.entered()) return ucall_status_uninitialized_k;
        auto& exchange = *static_cast<server_exchange_t*>(*arguments->request);
        ucall_status_t const status = replies_t::end_reply(exchange);
        // Only a reply that was never open, or already ended, leaves the request, and a stream its
        // loop cut goes back to the loop.
        if (status == ucall_status_invalid_argument_k) return status;
        hand_back(exchange);
        *arguments->request = nullptr;
        return status;
    }
    static ucall_status_t server_release(ucall_server_t server, ucall_received_http_request_t request) noexcept {
        lifetime_call_t const call {lifetime_of(server)};
        if (!request || !call.entered()) return ucall_status_uninitialized_k;
        auto& exchange = *static_cast<server_exchange_t*>(request);
        ucall_bytes_view_t const header = bytes_view("content-type: text/plain");
        ucall_reply_part_t part {};
        part.data.bytes = bytes_view("The handler dropped the request without replying");
        ucall_status_t const status = replies_t::reply(exchange, nullptr, ucall_http_status_internal_error_k,
                                                       {&header, 1}, {&part, 1});
        // A begun stream stays its caller's to end, cut or not; one the loop answered goes back.
        if (status == ucall_status_already_exists_k) {
            if (!(atomic_ref<std::uint32_t> {exchange.shared.state}.load(std::memory_order_acquire) & replied_k))
                return ucall_status_already_exists_k;
            hand_back(exchange);
            return ucall_status_success_k;
        }
        // Nothing else will answer a dropped request, so one the 500 cannot reach ends unanswered.
        if (status == ucall_status_out_of_memory_k) abandon(exchange);
        return status;
    }

    /** The C entry points every server handle dispatches through. */
    inline static server_api_t const server_api_k {&server_free,
                                                   &server_stop,
                                                   &server_close,
                                                   &bind_client,
                                                   &server_take_call,
                                                   &server_take_calls,
                                                   &server_event_loop_statistics,
                                                   &server_add_http_endpoint,
                                                   &server_add_http_pooled_batch_endpoint,
                                                   &server_add_http_local_batch_endpoint,
                                                   &server_take_pooled_batch,
                                                   &server_take_pooled_batches,
                                                   &server_batch_endpoint_statistics,
                                                   &server_request_verb,
                                                   &server_request_path,
                                                   &server_request_path_segments_count,
                                                   &server_request_path_segment,
                                                   &server_request_path_parameter,
                                                   &server_request_query_parameter,
                                                   &server_request_header,
                                                   &server_request_fields_count,
                                                   &server_request_field,
                                                   &server_request_query,
                                                   &server_request_peer,
                                                   &server_request_body,
                                                   &server_request_body_chunk,
                                                   &server_request_parts_count,
                                                   &server_request_part,
                                                   &server_reply_content,
                                                   &server_reply_error,
                                                   &server_reply_vectored,
                                                   &server_reply_begin,
                                                   &server_reply_append,
                                                   &server_reply_end,
                                                   &server_release,
                                                   &raft_group_t::group_init};
};

} // namespace unum::ucall::network
