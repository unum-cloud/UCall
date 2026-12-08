/**
 *  @file test/network/exchanges.cpp
 *  @author Ash Vardanian
 *  @date October 19, 2026
 *  @brief Library-client exchanges, Noise modes, pipelining, vectored, streamed and head replies,
 *      raw delivery, smuggling and admission.
 */
#undef NDEBUG // ! A test's oracle must stay live in every build
#include <network.hpp>

namespace unum::ucall::test::network {

#pragma region Library Clients

static void test_exchanges(sweep_cell_t const& cell) {
    fixture_t fixture {cell, {}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    // Four records under Noise, which seals and opens them where they lie.
    std::string payload(200 * 1024, 'x');
    payload[0] = '\0';
    auto url = fmt::format("{}/echo/42?key=value", fixture.url);
    ucall_outcome_t outcome {};
    ucall_client_call_t call {};
    call.client = fixture.client;
    call.outcome = &outcome;
    call.url = bytes_view(url);
    call.verb = ucall_verb_post_k;
    call.body = bytes_view(payload);
    call.options.security = cell.security;
    call.options.noise_peer_key = &fixture.server_public;
    auto exchange = [&](std::string_view expected) {
        ucall_client_call(&call);
        expect_true(outcome.status == ucall_status_success_k);
        auto completed = fixture.wait();
        expect_true(completed.outcome.status == ucall_status_success_k && completed.response, "{}",
                    ucall_status_name(completed.outcome.status));
        if (completed.response) check_response(completed.response, expected);
    };
    // Rings and Registered I/O copy what lands in their pool, short of a body's known rest, which
    // lands in place; other queues land everything straight in the transport's buffers.
    ucall_io_backend_t const backend = fixture.resolved.backend;
    bool const pooled = backend == ucall_io_backend_linux_uring612_k || backend == ucall_io_backend_linux_uring618_k ||
                        backend == ucall_io_backend_windows_rio_k;
    // A reply's copy is counted once its send completes, which can trail the client's completion.
    auto settled_counters = [&](std::uint64_t since, std::uint64_t expected) {
        steady_clock::time_point const deadline = steady_clock::now() + 2s;
        ucall_completed_call_t completed {};
        auto counters = loop_statistics(fixture);
        while (counters.bytes_copied - since < expected && steady_clock::now() < deadline) {
            expect_true(!fixture.poll(completed), "a call completed unasked");
            counters = loop_statistics(fixture);
        }
        return counters;
    };
    // Each dispatch trades the connection's buffer for the exchange's, which the exchange's recycle
    // keeps, so the first request grows one and the second the other; from the third on, both hold
    // a request already and nothing grows.
    exchange(payload);
    auto const first = settled_counters(0, payload.size());
    exchange(payload);
    auto const before = settled_counters(first.bytes_copied, payload.size());
    exchange(payload);
    auto const after = settled_counters(before.bytes_copied, payload.size());
    std::uint64_t const copied = after.bytes_copied - before.bytes_copied;
    std::uint64_t const received = after.bytes_received - before.bytes_received;
    // The reply copies the echoed body once, and a pool at most what it took of the request, which
    // a 6.18 stream that outruns its receive copies into the backlog as well.
    std::uint64_t const pool_copies = backend == ucall_io_backend_linux_uring618_k ? 2 : pooled ? 1 : 0;
    // A receive that splits a sealed record moves the record's tail to the front before opening it.
    std::uint64_t const compaction_limit = cell.security != ucall_security_none_k
                                               ? ucall::tunnel::secure_tunnel_max_record_k
                                               : 0;
    std::uint64_t const copied_limit = payload.size() + pool_copies * received + compaction_limit;
    expect_true(copied >= payload.size() && copied <= copied_limit,
                "{} bytes copied for a {}-byte echo of {} received bytes", copied, payload.size(), received);
    // Only a socket accepted in Registered I/O sends unregistered bytes through a slice.
    expect_true(backend != ucall_io_backend_windows_rio_k || loop_statistics(fixture).copying_sends > 0,
                "the server's connections sent outside Registered I/O");
    if (cell.security != ucall_security_none_k) {
        fixture.stop();
        return;
    }
    auto named_url = url;
    named_url.replace(named_url.find("127.0.0.1"), std::strlen("127.0.0.1"), "localhost");
    call.url = bytes_view(named_url);
    exchange(payload);
    call.url = bytes_view(url);
    ucall_bytes_view_t close = bytes_view("Connection: close");
    call.headers = &close;
    call.headers_count = 1;
    exchange(payload);
    call.verb = ucall_verb_get_k;
    call.body = {};
    call.headers = nullptr;
    call.headers_count = 0;
    ucall_client_call(&call);
    expect_true(outcome.status == ucall_status_success_k);
    auto completed = fixture.wait();
    ucall_client_free(std::exchange(fixture.client, nullptr));
    expect_true(completed.outcome.status == ucall_status_success_k && completed.response, "{}",
                ucall_status_name(completed.outcome.status));
    if (completed.response) check_response(completed.response, {});
    fixture.stop();
}

/** A warm 64 KB echo costs a handful of completions, however many pages its records span, as a
 *  receive takes all that the socket holds; only the first ones grow the room it lands in. */
static void test_echo_completions(sweep_cell_t const& cell) {
    fixture_t fixture {cell, {}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    std::string const payload(64 * 1024, 'x');
    auto const url = fmt::format("{}/echo/42", fixture.url);
    ucall_outcome_t outcome {};
    ucall_client_call_t call {};
    call.client = fixture.client;
    call.outcome = &outcome;
    call.url = bytes_view(url);
    call.verb = ucall_verb_post_k;
    call.body = bytes_view(payload);
    call.options.security = cell.security;
    call.options.noise_peer_key = &fixture.server_public;
    auto echo = [&] {
        ucall_client_call(&call);
        expect_true(outcome.status == ucall_status_success_k);
        auto const completed = fixture.wait();
        expect_true(completed.outcome.status == ucall_status_success_k && completed.response, "{}",
                    ucall_status_name(completed.outcome.status));
        if (completed.response) ucall_client_response_free(completed.response);
    };
    for (std::size_t warming = 0; warming != 8; ++warming) echo();
    ucall_event_loop_statistics_t const warm = loop_statistics(fixture);
    std::size_t const echoes = 16;
    for (std::size_t measured = 0; measured != echoes; ++measured) echo();
    ucall_event_loop_statistics_t const after = loop_statistics(fixture);
    std::uint64_t const spent = after.completions - warm.completions;
    expect_true(spent <= 8 * echoes, "{} completions for {} echoes", spent, echoes);
    // Every queue counts each reply's send once, copying or not, and only a ring fills entries.
    std::uint64_t const sends = after.zero_copy_sends + after.copying_sends - warm.zero_copy_sends - warm.copying_sends;
    expect_true(sends >= echoes && sends <= 2 * echoes, "{} sends counted for {} echoes", sends, echoes);
    bool const ring = fixture.resolved.backend == ucall_io_backend_linux_uring612_k ||
                      fixture.resolved.backend == ucall_io_backend_linux_uring618_k;
    expect_true(ring == (after.kernel_entries != 0), "{} ring entries on {}", after.kernel_entries,
                ucall_io_backend_name(fixture.resolved.backend));
    fixture.stop();
}

/** A KK interface refuses an initiator whose static key is not the one it names. */
static void test_server_kk_wrong_initiator(sweep_cell_t const& cell) {
    fixture_t fixture {{cell.backend, cell.cpu_class_ceiling, ucall_security_noise_kk_k}, {}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    ucall_noise_key_t stranger {}, stranger_public {};
    ucall_outcome_t outcome {};
    ucall_noise_key_generate_t generate {&outcome, &stranger, &stranger_public};
    ucall_noise_key_generate(&generate);
    if (!expect_true(outcome.status == ucall_status_success_k, "{}", ucall_status_name(outcome.status))) return;
    auto const url = fmt::format("{}/echo/1", fixture.url);
    ucall_client_call_t call {};
    call.client = fixture.client;
    call.outcome = &outcome;
    call.url = bytes_view(url);
    call.verb = ucall_verb_get_k;
    call.options.security = ucall_security_noise_kk_k;
    call.options.noise_peer_key = &fixture.server_public;
    call.options.noise_private_key = &stranger;
    ucall_client_call(&call);
    expect_true(outcome.status == ucall_status_success_k);
    auto completed = fixture.wait();
    expect_true(completed.outcome.status != ucall_status_success_k, "a stranger's KK call answered {}",
                ucall_status_name(completed.outcome.status));
    expect_true(!fixture.dispatched, "{} requests reached a route", fixture.dispatched.load());
    fixture.stop();
}

/** An interface holding a pre-shared key answers only calls under that key and its key exchange, a
 *  pooled connection never carries a call under another key, not even no key against an all-zero
 *  one, the resolved options never echo the key, and a plaintext psk is refused. */
static void test_server_pre_shared_key(sweep_cell_t const& cell) {
    ucall_noise_key_t const pre_shared_key {}, other_key {0x5A};
    fixture_t fixture {cell, {.pre_shared_key = &pre_shared_key}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    expect_true(!fixture.resolved.interfaces[0].noise_pre_shared_key, "the resolved options echo the key");
    auto const url = fmt::format("{}/echo/1", fixture.url);
    auto call = [&](ucall_noise_key_t const* key, ucall_key_exchange_t key_exchange) {
        ucall_outcome_t outcome {};
        ucall_client_call_t arguments {};
        arguments.client = fixture.client;
        arguments.outcome = &outcome;
        arguments.url = bytes_view(url);
        arguments.verb = ucall_verb_get_k;
        arguments.options.security = cell.security;
        arguments.options.noise_peer_key = &fixture.server_public;
        arguments.options.noise_pre_shared_key = key;
        arguments.options.key_exchange = key_exchange;
        arguments.context = &outcome;
        ucall_client_call(&arguments);
        expect_true(outcome.status == ucall_status_success_k, "submission: {}", ucall_status_name(outcome.status));
        auto completed = fixture.wait();
        expect_true(completed.context == &outcome, "the submitted call completed");
        if (completed.response) ucall_client_response_free(completed.response);
        return completed.outcome.status;
    };
    ucall_status_t const matched = call(&pre_shared_key, ucall_key_exchange_x25519_mlkem768_k);
    expect_true(matched == ucall_status_success_k, "the shared key answered {}", ucall_status_name(matched));
    std::size_t const dispatched = fixture.dispatched;
    for (ucall_status_t const refused :
         {call(&other_key, ucall_key_exchange_x25519_mlkem768_k), call(nullptr, ucall_key_exchange_x25519_mlkem768_k),
          call(&pre_shared_key, ucall_key_exchange_x25519_k)})
        expect_true(refused != ucall_status_success_k, "a mismatched call answered {}", ucall_status_name(refused));
    expect_true(fixture.dispatched == dispatched, "{} mismatched calls reached a route",
                fixture.dispatched - dispatched);

    auto const plain_url = fmt::format("http://{}/echo/1", fixture.address);
    ucall_outcome_t outcome {};
    ucall_client_call_t plain {};
    plain.client = fixture.client;
    plain.outcome = &outcome;
    plain.url = bytes_view(plain_url);
    plain.verb = ucall_verb_get_k;
    plain.options.noise_pre_shared_key = &pre_shared_key;
    ucall_client_call(&plain);
    expect_true(outcome.status == ucall_status_invalid_argument_k, "a plaintext psk call answered {}",
                ucall_status_name(outcome.status));

    ucall_network_interface_t network_interface {};
    network_interface.address = bytes_view("127.0.0.1:0");
    network_interface.max_concurrent_connections = 1;
    network_interface.noise_pre_shared_key = &pre_shared_key;
    ucall_server_options_t config {};
    config.interfaces = &network_interface;
    config.interfaces_count = 1;
    config.backend = cell.backend;
    ucall_server_t server {};
    ucall_server_init_t init {&server, &outcome, &config, nullptr};
    ucall_server_init(&init);
    expect_true(outcome.status == ucall_status_invalid_argument_k, "a plaintext psk interface answered {}",
                ucall_status_name(outcome.status));
    ucall_server_free(server);
    fixture.stop();
}

/** A request retained on one loop does not stall a call served meanwhile, under a budget whose
 *  share leaves room on whichever loop the kernel hands the second connection. */
static case_result_t test_multiloop_retention(sweep_cell_t const& cell) {
    if (UCALL_OS_WINDOWS_) return case_result_t::skipped(loops_refused_k);
    fixture_t fixture {cell, {.event_loops = 2, .connections = 4}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status)))
        return {};
    ucall_outcome_t outcome {};
    auto gate_url = fmt::format("{}/gate", fixture.url), echo_url = fmt::format("{}/echo/42", fixture.url);
    ucall_client_call_t call {};
    call.client = fixture.client;
    call.outcome = &outcome;
    call.url = bytes_view(gate_url);
    call.verb = ucall_verb_post_k;
    call.context = &gate_url;
    ucall_client_call(&call);
    expect_true(outcome.status == ucall_status_success_k);
    steady_clock::time_point const deadline = steady_clock::now() + wait_limit_k;
    ucall_received_http_request_t held {};
    while (!(held = fixture.take_held())) {
        ucall_completed_call_t completed {};
        expect_true(!fixture.poll(completed));
        if (!expect_true(steady_clock::now() < deadline, "the gated request never arrived")) return {};
    }
    call.url = bytes_view(echo_url);
    call.context = &echo_url;
    ucall_client_call(&call);
    expect_true(outcome.status == ucall_status_success_k);
    auto completed = fixture.wait();
    expect_true(completed.context == &echo_url && completed.outcome.status == ucall_status_success_k);
    if (completed.response) check_response(completed.response, {});
    fixture.reply_echo(held);
    completed = fixture.wait();
    expect_true(completed.context == &gate_url && completed.outcome.status == ucall_status_success_k);
    if (completed.response) check_response(completed.response, {});
    fixture.stop();
    return {};
}

/** Application threads reply to retained requests while the test thread polls the loop. */
static void test_cross_thread_replies(sweep_cell_t const& cell) {
    std::size_t const failed_before = test_run.failed_checks.load();
    constexpr std::size_t threads_count = 4;
    fixture_t fixture {cell, {.connections = threads_count}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    std::atomic<bool> finished {false};
    std::vector<std::thread> repliers;
    for (std::size_t i = 0; i != threads_count; ++i)
        repliers.emplace_back([&] {
            while (!finished.load(std::memory_order_acquire))
                if (auto request = fixture.take_held()) fixture.reply_echo(request);
                else std::this_thread::yield();
        });
    std::string const gate_url = fmt::format("{}/gate", fixture.url);
    std::array<std::string, threads_count> bodies;
    std::size_t const rounds = scaled_iterations(64);
    for (std::size_t round = 0; round != rounds && test_run.failed_checks.load() == failed_before; ++round) {
        for (std::size_t i = 0; i != threads_count; ++i) {
            bodies[i] = fmt::format("round {} call {}", round, i);
            ucall_outcome_t outcome {};
            ucall_client_call_t call {};
            call.client = fixture.client;
            call.outcome = &outcome;
            call.url = bytes_view(gate_url);
            call.verb = ucall_verb_post_k;
            call.body = bytes_view(bodies[i]);
            call.context = &bodies[i];
            ucall_client_call(&call);
            expect_true(outcome.status == ucall_status_success_k);
        }
        for (std::size_t i = 0; i != threads_count; ++i) {
            auto completed = fixture.wait();
            expect_true(completed.outcome.status == ucall_status_success_k && completed.response, "round {}: {}", round,
                        ucall_status_name(completed.outcome.status));
            if (!completed.response) break;
            check_response(completed.response, *static_cast<std::string*>(completed.context));
        }
    }
    finished.store(true, std::memory_order_release);
    for (auto& replier : repliers) replier.join();
    fixture.stop();
}

/** Eight idempotent calls at depth four share one connection: the server holds four at once, which
 *  lockstep calls never reach, and replies given in reverse still complete in call order. */
static void test_pipelined_calls(sweep_cell_t const& cell) {
    std::size_t const failed_before = test_run.failed_checks.load();
    fixture_t fixture {cell, {.pipelined_requests = 4, .pipelined_calls = 4}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    if (!expect_true(fixture.resolved_client.max_pipelined_calls == 4)) return;
    std::string const gate_url = fmt::format("{}/gate", fixture.url);
    std::array<std::string, 8> bodies;
    for (std::size_t i = 0; i != bodies.size(); ++i) {
        // Growing bodies, so later replies span several records each behind shorter ones.
        bodies[i] = fmt::format("call {}{}", i, std::string(i * 40 * 1024, '.'));
        ucall_outcome_t outcome {};
        ucall_client_call_t call {};
        call.client = fixture.client;
        call.outcome = &outcome;
        call.url = bytes_view(gate_url);
        call.verb = ucall_verb_put_k;
        call.body = bytes_view(bodies[i]);
        call.context = &bodies[i];
        call.options.security = cell.security;
        call.options.noise_peer_key = &fixture.server_public;
        ucall_client_call(&call);
        expect_true(outcome.status == ucall_status_success_k);
    }
    for (std::size_t next = 0; next != bodies.size() && test_run.failed_checks.load() == failed_before;) {
        await_held(fixture, 4);
        while (auto request = fixture.take_held()) fixture.reply_echo(request);
        for (auto const end = next + 4; next != end && test_run.failed_checks.load() == failed_before; ++next) {
            auto completed = fixture.wait();
            expect_true(completed.context == &bodies[next] && completed.response, "call {} completed {}: {}", next,
                        static_cast<std::string const*>(completed.context) - bodies.data(),
                        ucall_status_name(completed.outcome.status));
            if (completed.response) check_response(completed.response, bodies[next]);
        }
    }
    fixture.stop();
}

/** Calls made at once open only the connections their depth needs: 64 at a depth of 16 open four
 *  of eight, and 16 at a depth of one open all eight. */
static void test_client_dials_for_depth(sweep_cell_t const& cell) {
    std::size_t const failed_before = test_run.failed_checks.load();
    struct point_t {
        std::size_t depth, calls, connections;
    };
    for (auto [depth, calls, connections] : {point_t {16, 64, 4}, point_t {1, 16, 8}}) {
        fixture_t fixture {cell, {.connections = 8, .pipelined_requests = depth, .pipelined_calls = depth}};
        if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status)))
            return;
        std::vector<std::string> bodies(calls);
        for (std::size_t i = 0; i != bodies.size(); ++i) {
            bodies[i] = fmt::format("call {}", i);
            std::string const url = fmt::format("{}/echo/{}", fixture.url, i);
            ucall_outcome_t outcome {};
            ucall_client_call_t call {};
            call.client = fixture.client;
            call.outcome = &outcome;
            call.url = bytes_view(url);
            call.verb = ucall_verb_put_k;
            call.body = bytes_view(bodies[i]);
            call.context = &bodies[i];
            ucall_client_call(&call);
            expect_true(outcome.status == ucall_status_success_k);
        }
        for (std::size_t i = 0; i != bodies.size() && test_run.failed_checks.load() == failed_before; ++i) {
            auto completed = fixture.wait();
            expect_true(completed.response, "depth {}: {}", depth, ucall_status_name(completed.outcome.status));
            if (completed.response) check_response(completed.response, *static_cast<std::string*>(completed.context));
        }
        ucall_outcome_t outcome {};
        ucall_event_loop_statistics_t counters {};
        ucall_server_event_loop_statistics_t query {fixture.server, &outcome, 0, &counters};
        ucall_server_event_loop_statistics(&query);
        expect_true(counters.accepts == connections, "depth {} opened {} connections", depth, counters.accepts);
        fixture.stop();
    }
}

/** A caller's <tt>Connection: close</tt> on the second call keeps the POST and GET behind it
 *  off that connection: both wait for the next one and are answered there. */
static void test_pipelined_call_loss(sweep_cell_t const& cell) {
    fixture_t fixture {cell, {.pipelined_requests = 4, .pipelined_calls = 4}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    std::string const gate_url = fmt::format("{}/gate", fixture.url), post_url = fmt::format("{}/echo/3", fixture.url),
                      get_url = fmt::format("{}/echo/4", fixture.url);
    ucall_bytes_view_t const close = bytes_view("Connection: close");
    struct planned_call_t {
        std::string const* url;
        ucall_verb_t verb;
        ucall_status_t expected;
    };
    std::array<planned_call_t, 4> plan {{{&gate_url, ucall_verb_get_k, ucall_status_success_k},
                                         {&gate_url, ucall_verb_get_k, ucall_status_success_k},
                                         {&post_url, ucall_verb_post_k, ucall_status_success_k},
                                         {&get_url, ucall_verb_get_k, ucall_status_success_k}}};
    for (auto& planned : plan) {
        ucall_outcome_t outcome {};
        ucall_client_call_t call {};
        call.client = fixture.client;
        call.outcome = &outcome;
        call.url = bytes_view(*planned.url);
        call.verb = planned.verb;
        call.context = &planned;
        if (&planned == &plan[1]) {
            call.headers = &close;
            call.headers_count = 1;
        }
        ucall_client_call(&call);
        expect_true(outcome.status == ucall_status_success_k);
    }
    await_held(fixture, 2);
    // Neither call behind the closing one leaves before its response.
    for (steady_clock::time_point const settled = steady_clock::now() + 100ms; steady_clock::now() < settled;) {
        ucall_completed_call_t completed {};
        expect_true(!fixture.poll(completed), "a call completed early");
    }
    while (auto request = fixture.take_held()) fixture.reply_echo(request);
    for (auto const& planned : plan) {
        auto completed = fixture.wait();
        expect_true(completed.context == &planned && completed.outcome.status == planned.expected,
                    "call {} completed {}: {}", &planned - plan.data(),
                    static_cast<planned_call_t const*>(completed.context) - plan.data(),
                    ucall_status_name(completed.outcome.status));
        if (completed.response) check_response(completed.response, {});
    }
    expect_true(fixture.dispatched.load() == 2, "{} echo requests were dispatched", fixture.dispatched.load());
    fixture.stop();
}

/** 204 and 304 replies, which UCall sends without <tt>content-length</tt>, keep the connection:
 *  calls pipelined ahead of and behind them all complete over the one connection accepted. */
static void test_bodiless_responses_keep_connection(sweep_cell_t const& cell) {
    fixture_t fixture {cell, {.pipelined_requests = 4, .pipelined_calls = 4}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    struct planned_status_t {
        std::string url;
        ucall_http_status_t expected;
    };
    std::array<planned_status_t, 5> plan {
        {{fmt::format("{}/echo/1", fixture.url), ucall_http_status_ok_k},
         {fmt::format("{}/status/204", fixture.url), ucall_http_status_no_content_k},
         {fmt::format("{}/echo/2", fixture.url), ucall_http_status_ok_k},
         {fmt::format("{}/status/304", fixture.url), ucall_http_status_not_modified_k},
         {fmt::format("{}/echo/3", fixture.url), ucall_http_status_ok_k}}};
    ucall_outcome_t outcome {};
    for (auto& planned : plan) {
        ucall_client_call_t call {};
        call.client = fixture.client;
        call.outcome = &outcome;
        call.url = bytes_view(planned.url);
        call.verb = ucall_verb_get_k;
        call.context = &planned;
        ucall_client_call(&call);
        expect_true(outcome.status == ucall_status_success_k);
    }
    for (auto const& planned : plan) {
        auto completed = fixture.wait();
        expect_true(completed.context == &planned && completed.response &&
                        ucall_client_response_status(completed.response) == planned.expected,
                    "call {} completed {}: {}", &planned - plan.data(),
                    static_cast<planned_status_t const*>(completed.context) - plan.data(),
                    ucall_status_name(completed.outcome.status));
        if (completed.response) ucall_client_response_free(completed.response);
    }
    ucall_event_loop_statistics_t counters {};
    ucall_server_event_loop_statistics_t query {fixture.server, &outcome, 0, &counters};
    ucall_server_event_loop_statistics(&query);
    expect_true(counters.accepts == 1, "the server accepted {} connections", counters.accepts);
    fixture.stop();
}

/** The body @c stream_reply sends as @p count chunks of growing, labelled sizes. */
static std::vector<std::string> stream_chunks(std::size_t count, char label) {
    std::vector<std::string> chunks;
    for (std::size_t i = 0; i != count; ++i)
        chunks.push_back(fmt::format("{}{}:{}", label, i, std::string(i * 37, label)));
    return chunks;
}

/** Streams @p chunks to @p request from the calling thread into the outcome @p streamed, retrying a
 *  chunk the socket lags behind, and expects @p ended from the end. */
static void stream_reply(ucall_server_t server, ucall_outcome_t& streamed, ucall_received_http_request_t request,
                         std::vector<std::string> const& chunks, std::vector<ucall_bytes_view_t> headers = {},
                         ucall_status_t ended = ucall_status_success_k) {
    ucall_server_reply_begin_t begin {server, &streamed, &request, 0, headers.data(), headers.size()};
    ucall_server_reply_begin(&begin);
    expect_true(ucall_outcome_status(&streamed) == ucall_status_deferred_k, "begin: {}",
                ucall_status_name(ucall_outcome_status(&streamed)));
    ucall_outcome_t outcome {};
    steady_clock::time_point const deadline = steady_clock::now() + wait_limit_k;
    for (auto const& chunk : chunks) {
        ucall_reply_part_t const part = bytes_part(chunk);
        ucall_server_reply_append_t append {server, &outcome, request, &part, 1};
        append_when_room(append, deadline);
        expect_true(outcome.status == ucall_status_success_k, "chunk: {}", ucall_status_name(outcome.status));
    }
    ucall_server_reply_end_t end {server, &request};
    ucall_status_t const end_status = ucall_server_reply_end(&end);
    expect_true(end_status == ended, "end: {}", ucall_status_name(end_status));
}
static std::string joined(std::vector<std::string> const& chunks) {
    std::string whole;
    for (auto const& chunk : chunks) whole += chunk;
    return whole;
}

/** Five parts, two of them empty, arrive concatenated under the status and headers given, and a
 *  @c HEAD request gets the same head without a body. */
static void test_reply_vectored(sweep_cell_t const& cell) {
    fixture_t fixture {cell, {}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    std::string const expected = fmt::format("first|{}|last", std::string(100 * 1024, 'v'));
    auto completed = call_and_wait(fixture, ucall_verb_get_k, "/vectored", cell.security);
    if (completed.response) {
        expect_true(response_header(completed.response, "x-ucall") == "passed");
        expect_true(response_header(completed.response, "content-type") == "application/octet-stream");
    }
    check_answer(completed, ucall_http_status_created_k, expected);
    completed = call_and_wait(fixture, ucall_verb_head_k, "/vectored", cell.security);
    if (completed.response)
        expect_true(response_header(completed.response, "content-length") == fmt::format("{}", expected.size()));
    check_answer(completed, ucall_http_status_created_k, {});
    fixture.stop();
}

/** An application thread streams a reply of many chunks long after the callback returned, while
 *  this thread polls, and the client reads the chunked body whole. */
static void test_streamed_reply(sweep_cell_t const& cell) {
    fixture_t fixture {cell, {}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    std::string const url = fmt::format("{}/gate", fixture.url);
    ucall_outcome_t outcome {};
    ucall_client_call_t call {};
    call.client = fixture.client;
    call.outcome = &outcome;
    call.url = bytes_view(url);
    call.verb = ucall_verb_get_k;
    call.options.security = cell.security;
    call.options.noise_peer_key = &fixture.server_public;
    ucall_client_call(&call);
    await_held(fixture, 1);
    auto const chunks = stream_chunks(300, 's');
    std::thread streamer {
        [&, request = fixture.take_held()] { stream_reply(fixture.server, fixture.streamed[0], request, chunks); }};
    auto completed = fixture.wait();
    streamer.join();
    if (completed.response) expect_true(response_header(completed.response, "transfer-encoding") == "chunked");
    check_answer(completed, ucall_http_status_ok_k, joined(chunks));
    fixture.stop();
}

/** Two threads stream to two requests pipelined on one connection at once, the second thread
 *  starting first, and both replies arrive whole and in request order. */
static void test_pipelined_streams(sweep_cell_t const& cell) {
    fixture_t fixture {cell, {.pipelined_requests = 2, .pipelined_calls = 2}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    std::array<std::string, 2> urls {fmt::format("{}/gate?n=0", fixture.url), fmt::format("{}/gate?n=1", fixture.url)};
    std::array<std::vector<std::string>, 2> const chunks {stream_chunks(200, 'a'), stream_chunks(250, 'b')};
    for (auto& url : urls) {
        ucall_outcome_t outcome {};
        ucall_client_call_t call {};
        call.client = fixture.client;
        call.outcome = &outcome;
        call.url = bytes_view(url);
        call.verb = ucall_verb_get_k;
        call.context = &url;
        call.options.security = cell.security;
        call.options.noise_peer_key = &fixture.server_public;
        ucall_client_call(&call);
        expect_true(outcome.status == ucall_status_success_k);
    }
    await_held(fixture, 2);
    std::array<ucall_received_http_request_t, 2> requests {};
    while (auto request = fixture.take_held()) requests[fixture.query_number(request, "n")] = request;
    std::thread later {[&] { stream_reply(fixture.server, fixture.streamed[1], requests[1], chunks[1]); }};
    std::thread earlier {[&] { stream_reply(fixture.server, fixture.streamed[0], requests[0], chunks[0]); }};
    for (std::size_t i = 0; i != 2; ++i) {
        auto completed = fixture.wait();
        expect_true(completed.context == &urls[i], "call {} completed out of order", i);
        check_answer(completed, ucall_http_status_ok_k, joined(chunks[i]));
    }
    later.join();
    earlier.join();
    ucall_outcome_t outcome {};
    ucall_event_loop_statistics_t counters {};
    ucall_server_event_loop_statistics_t query {fixture.server, &outcome, 0, &counters};
    ucall_server_event_loop_statistics(&query);
    expect_true(counters.accepts == 1, "the server accepted {} connections", counters.accepts);
    fixture.stop();
}

/** @c HEAD on a vectored and two streamed replies answers each head with no body, and the @c GET
 *  behind each on the same connection still parses. */
static void test_head_replies(sweep_cell_t const& cell) {
    fixture_t fixture {cell, {}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    auto security = ucall_security_none_k;
    auto completed = call_and_wait(fixture, ucall_verb_head_k, "/vectored", security);
    if (completed.response)
        expect_true(!response_header(completed.response, "content-length").empty(), "no content-length");
    check_answer(completed, ucall_http_status_created_k, {});
    completed = call_and_wait(fixture, ucall_verb_get_k, "/echo/1", security);
    check_answer(completed, ucall_http_status_ok_k, {});
    std::string const url = fmt::format("{}/gate", fixture.url);
    auto const chunks = stream_chunks(20, 'h');
    std::string const length = fmt::format("Content-Length: {}", joined(chunks).size());
    std::size_t stream = 0;
    for (std::vector<ucall_bytes_view_t> headers :
         {std::vector<ucall_bytes_view_t> {}, std::vector<ucall_bytes_view_t> {bytes_view(length)}}) {
        ucall_outcome_t outcome {};
        ucall_client_call_t call {};
        call.client = fixture.client;
        call.outcome = &outcome;
        call.url = bytes_view(url);
        call.verb = ucall_verb_head_k;
        ucall_client_call(&call);
        await_held(fixture, 1);
        stream_reply(fixture.server, fixture.streamed[stream++], fixture.take_held(), chunks, headers);
        completed = fixture.wait();
        check_answer(completed, ucall_http_status_ok_k, {});
        completed = call_and_wait(fixture, ucall_verb_get_k, "/echo/1", security);
        check_answer(completed, ucall_http_status_ok_k, {});
    }
    ucall_outcome_t outcome {};
    ucall_event_loop_statistics_t counters {};
    ucall_server_event_loop_statistics_t query {fixture.server, &outcome, 0, &counters};
    ucall_server_event_loop_statistics(&query);
    expect_true(counters.accepts == 1, "the server accepted {} connections", counters.accepts);
    fixture.stop();
}

/** A listener the caller hands over is served by a queue accepting from any listener: an
 *  automatic server passes over Registered I/O, and one naming it is refused, saying why. */
static void test_caller_listener_backend(sweep_cell_t const& cell) {
    util::descriptor_t const listener = util::socket_open(AF_INET);
    sockaddr_in bound {};
    bound.sin_family = AF_INET;
    bound.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (!expect_true(listener >= 0 && ::bind(listener, reinterpret_cast<sockaddr*>(&bound), sizeof(bound)) == 0 &&
                         ::listen(listener, 4) == 0,
                     "no TCP listener"))
        return;
    std::intptr_t const handed = listener;
    ucall_network_interface_t network_interface {};
    network_interface.listen_descriptor = &handed;
    network_interface.max_concurrent_connections = 1;
    ucall_server_options_t config {};
    config.interfaces = &network_interface;
    config.interfaces_count = 1;
    config.backend = cell.backend;
    config.cpu_class_ceiling = cell.cpu_class_ceiling;
    ucall_server_t server {};
    ucall_server_options_t resolved {};
    ucall_outcome_t outcome {};
    ucall_server_init_t init {&server, &outcome, &config, &resolved};
    ucall_server_init(&init);
    if (cell.backend == ucall_io_backend_windows_rio_k)
        expect_true(outcome.status == ucall_status_unsupported_k && outcome.message &&
                        std::string_view {outcome.message}.find("listen_descriptor") != std::string_view::npos,
                    "Registered I/O over a caller-owned listener: {}", ucall_status_name(outcome.status));
    else
        expect_true(outcome.status == ucall_status_success_k && resolved.backend != ucall_io_backend_windows_rio_k,
                    "a caller-owned listener: {} on {}", ucall_status_name(outcome.status),
                    ucall_io_backend_name(resolved.backend));
    ucall_server_free(server);
    util::socket_close(listener);
}

#pragma endregion Library Clients

#pragma region Raw Clients
#if UCALL_OS_POSIX_

/** Three requests arriving in one segment, the second closing, come back as two responses in
 *  order, then the close, even when the server may read four ahead. */
static void test_pipelined_delivery(sweep_cell_t const& cell) {
    fixture_t fixture {cell, {.pipelined_requests = 4}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    raw_client_t client;
    if (!expect_true(client.connect(fixture.address))) return;
    std::string_view const burst = "POST /echo/1 HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nfirst" //
                                   "POST /echo/2 HTTP/1.1\r\nHost: a\r\nContent-Length: 6\r\n"          //
                                   "Connection: close\r\n\r\nsecond"                                    //
                                   "POST /echo/3 HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nthird";
    // One send, so the server has read the third request before it closes,
    // and the close is no reset.
    expect_true(::send(client.descriptor, burst.data(), burst.size(), 0) == static_cast<ssize_t>(burst.size()));
    auto const end = client.read_until_close(steady_clock::now() + wait_limit_k);
    expect_true(end == read_end_t::closed_k, "the read ended as {}", static_cast<int>(end));
    auto const first = parse_response(client.received);
    auto const second = parse_response(std::string_view {client.received}.substr(first.length));
    expect_true(first.status == 200 && first.body == "first", "first answered {} {}", first.status, first.body);
    expect_true(second.status == 200 && second.body == "second", "second answered {} {}", second.status, second.body);
    expect_true(first.length + second.length == client.received.size());
    expect_true(fixture.dispatched.load() == 2, "{} requests were dispatched", fixture.dispatched.load());
    fixture.stop();
}

/** Headers, and a chunked body with its trailers, written one byte per segment still parse. */
static void test_fragmented_headers_delivery(sweep_cell_t const& cell, split_mix_generator_t& generator) {
    fixture_t fixture {cell, {}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    for (std::string_view const request :
         {"POST /echo/1 HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody",
          "POST /echo/1 HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n" //
          "2;x=1\r\nbo\r\n2\r\ndy\r\n0\r\nX-Trailer: done\r\nX-Other: too\r\n\r\n"}) {
        raw_client_t client;
        if (!expect_true(client.connect(fixture.address))) return;
        auto const response = exchange_until_close(client, request, 1, generator);
        expect_true(response.status == 200 && response.body == "body", "answered {} {}", response.status,
                    response.body);
    }
    fixture.stop();
}

/** A mebibyte body sent in random fragments echoes back byte for byte, in full-length sends. */
static void test_megabyte_echo_delivery(sweep_cell_t const& cell, split_mix_generator_t& generator) {
    fixture_t fixture {cell, {.max_request_bytes = std::size_t {2} << 20}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    std::size_t const body_length = std::size_t {1} << 20;
    std::string request = fmt::format(
        "POST /echo/1 HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body_length);
    std::size_t const headers_length = request.size();
    for (std::size_t i = 0; i != body_length; ++i) request.push_back(static_cast<char>(generator()));
    raw_client_t client;
    if (!expect_true(client.connect(fixture.address))) return;
    auto const response = exchange_until_close(client, request, 65536, generator);
    expect_true(response.status == 200, "answered {}", response.status);
    expect_equal_bytes(byte_span(response.body), byte_span(std::string_view {request}.substr(headers_length)));
    fixture.stop();
}

/** A request a proxy could frame differently than UCall, which must be refused whole. */
struct smuggling_row_t {
    char const* name;
    std::string_view request;
    unsigned expected_status {400};
};

static constexpr smuggling_row_t smuggling_rows_k[] {
    {"length beside chunked",
     "POST /echo/1 HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n" //
     "\r\n0\r\n\r\nGET /echo/2 HTTP/1.1\r\nHost: a\r\n\r\n"},
    {"two lengths", "POST /echo/1 HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\nContent-Length: 4\r\n\r\nbody"},
    {"gzip coding", "POST /echo/1 HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n0\r\n\r\n", 501},
    {"17 hex digits",
     "POST /echo/1 HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n10000000000000001\r\nx\r\n" //
     "0\r\n\r\n"},
    {"bare line feed", "POST /echo/1 HTTP/1.1\r\nHost: a\r\nX-Pad: 1\nContent-Length: 4\r\n\r\nbody"},
    {"space before colon", "POST /echo/1 HTTP/1.1\r\nHost: a\r\nContent-Length : 4\r\n\r\nbody"},
    {"no host", "GET /echo/1 HTTP/1.1\r\n\r\n"},
    {"length past size_t", "POST /echo/1 HTTP/1.1\r\nHost: a\r\nContent-Length: 18446744073709551615\r\n\r\nbody", 413},
    {"streamed length past size_t",
     "POST /stream HTTP/1.1\r\nHost: a\r\nContent-Length: 18446744073709551615\r\n\r\nbody", 413},
    {"chunked over HTTP/1.0", "POST /echo/1 HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n"},
    {"HTTP/2.0", "GET /echo/1 HTTP/2.0\r\nHost: a\r\n\r\n", 505},
    {"lowercase version", "GET /echo/1 http/1.1\r\nHost: a\r\n\r\n"},
};

/** Every smuggling row is answered with an error status and an orderly close, and never
 *  dispatched, though the client keeps sending far past one receive after the row. */
static void test_smuggling(sweep_cell_t const& cell, split_mix_generator_t& generator) {
    fixture_t fixture {cell, {}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    // Past what any queue reads ahead, so a server closing without lingering leaves bytes unread.
    std::string const unread(std::size_t {64} << 10, 'x');
    for (auto const& row : smuggling_rows_k) {
        auto const dispatched = fixture.dispatched.load();
        auto const held = fixture.held_count();
        raw_client_t client;
        if (!expect_true(client.connect(fixture.address))) return;
        expect_true(client.write(byte_span(row.request), 0, generator, steady_clock::now() + wait_limit_k),
                    "{} was cut short", row.name);
        auto const response = exchange_until_close(client, unread, 4096, generator);
        expect_true(response.status == row.expected_status && response.length == client.received.size(),
                    "{} answered {} bytes: {:?}", row.name, client.received.size(), client.received);
        expect_true(fixture.dispatched.load() == dispatched && fixture.held_count() == held, "{} was dispatched",
                    row.name);
    }
    fixture.stop();
}

/** A CRLF ahead of a request, as clients that end a body with one leave, is skipped rather than
 *  refused, both before the first request and between two. */
static void test_leading_empty_line_ignored(sweep_cell_t const& cell, split_mix_generator_t& generator) {
    fixture_t fixture {cell, {}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    raw_client_t client;
    if (!expect_true(client.connect(fixture.address))) return;
    std::string_view const requests = "\r\nPOST /echo/1 HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nhi\r\n" //
                                      "GET /echo/2 HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    auto const first = exchange_until_close(client, requests, 4, generator);
    auto const second = parse_response(std::string_view {client.received}.substr(first.length));
    expect_true(first.status == 200 && first.body == "hi", "first answered {} {}", first.status, first.body);
    expect_true(second.status == 200 && second.length == client.received.size() - first.length, "second answered {}",
                second.status);
    fixture.stop();
}

/** Whitespace between a chunk size and its extension, which RFC 9112 7.1.1 allows, still frames. */
static void test_chunk_extension_whitespace(sweep_cell_t const& cell, split_mix_generator_t& generator) {
    fixture_t fixture {cell, {}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    raw_client_t client;
    if (!expect_true(client.connect(fixture.address))) return;
    auto const response = exchange_until_close(
        client,
        "POST /echo/1 HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n" //
        "2 ;a=1\r\nbo\r\n2\t ;b\r\ndy\r\n0\r\n\r\n",
        8, generator);
    expect_true(response.status == 200 && response.body == "body", "answered {} {}", response.status, response.body);
    fixture.stop();
}

/** A verb its path does not take answers 405 listing the ones it does, HEAD falls back to GET,
 *  OPTIONS answers 204 with the same list, an absolute-form target routes by its path, and
 *  <tt>OPTIONS *</tt> lists every verb. */
static void test_method_routing(sweep_cell_t const& cell, split_mix_generator_t& generator) {
    fixture_t fixture {cell, {}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    raw_client_t client;
    if (!expect_true(client.connect(fixture.address))) return;
    struct row_t {
        std::string_view request;
        unsigned status;
        std::string_view header;
    };
    row_t const rows[] {
        {"POST /only-get HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n", 405, "\r\nallow: GET, HEAD, OPTIONS\r\n"},
        {"HEAD /only-get HTTP/1.1\r\nHost: a\r\n\r\n", 200, "\r\nx-ucall: passed\r\n"},
        {"OPTIONS /only-get HTTP/1.1\r\nHost: a\r\n\r\n", 204, "\r\nallow: GET, HEAD, OPTIONS\r\n"},
        {"GET http://a/only-get?x=1 HTTP/1.1\r\nHost: a\r\n\r\n", 200, "\r\nx-ucall: passed\r\n"},
        {"OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n", 204, "\r\nallow: GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS\r\n"},
        {"GET /missing HTTP/1.1\r\nHost: a\r\n\r\n", 404, "\r\ncontent-length: 9\r\n"},
    };
    for (auto const& row : rows) {
        std::size_t const offset = client.received.size();
        expect_true(client.write(byte_span(row.request), 0, generator, steady_clock::now() + wait_limit_k));
        auto const response = read_response(client, offset);
        std::string_view const head = std::string_view {client.received}.substr(offset, response.length);
        expect_true(response.status == row.status && head.find(row.header) != std::string_view::npos &&
                        response.body.empty() == (row.status < 300),
                    "{:?} answered {:?}", row.request, head);
    }
    fixture.stop();
}

/** A reply naming its own @c connection field is refused, since the loop writes the one that
 *  decides whether the connection stays, and the same reply without it goes out. */
static void test_reply_connection_header_refused(sweep_cell_t const& cell) {
    fixture_t fixture {cell, {}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    raw_client_t client;
    if (!expect_true(client.connect(fixture.address))) return;
    std::string_view const request = "GET /gate HTTP/1.1\r\nHost: a\r\n\r\n";
    expect_true(::send(client.descriptor, request.data(), request.size(), 0) == static_cast<ssize_t>(request.size()));
    await_held_in_background(fixture, 1);
    auto* held = fixture.take_held();
    if (!expect_true(held)) return;
    ucall_outcome_t outcome {};
    ucall_bytes_view_t const header = bytes_view("Connection: close");
    ucall_server_reply_content_t refused {fixture.server, &outcome, &held,          ucall_http_status_ok_k,
                                          &header,        1,        bytes_view("x")};
    ucall_server_reply_content(&refused);
    expect_true(outcome.status == ucall_status_invalid_argument_k, "a reply's connection field answered {}",
                ucall_status_name(outcome.status));
    ucall_server_reply_content_t reply {fixture.server, &outcome, &held,          ucall_http_status_ok_k,
                                        nullptr,        0,        bytes_view("x")};
    ucall_server_reply_content(&reply);
    expect_true(outcome.status == ucall_status_success_k, "reply: {}", ucall_status_name(outcome.status));
    auto const response = read_response(client, 0);
    expect_true(response.status == 200 && response.body == "x", "answered {} {}", response.status, response.body);
    fixture.stop();
}

/** Paths keep their slashes and drop the query, and header names match without regard to letter
 *  case, where only letters fold. */
static void test_header_lookup(sweep_cell_t const& cell, split_mix_generator_t& generator) {
    fixture_t fixture {cell, {}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    raw_client_t client;
    if (!expect_true(client.connect(fixture.address))) return;
    std::string_view const request = "GET /headers?x=1 HTTP/1.1\r\nHost: a\r\nContent-Type: text/plain\r\n" //
                                     "X-~: tilde\r\nConnection: close\r\n\r\n";
    auto const response = exchange_until_close(client, request, 8, generator);
    // `^` and `~` differ only in the bit that folds ASCII letters.
    expect_true(response.body == "/headers;text/plain;tilde;not-found;not-found;", "answered {} {}", response.status,
                response.body);
    fixture.stop();
}

/** Holds one request @p wire sends to the gate route, runs @p inspect on it, and answers it. */
template <typename inspect_type_>
static void held_request(sweep_cell_t const& cell, std::string_view wire, inspect_type_&& inspect) {
    fixture_t fixture {cell, {}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    raw_client_t client;
    if (!expect_true(client.connect(fixture.address))) return;
    expect_true(::send(client.descriptor, wire.data(), wire.size(), 0) == static_cast<ssize_t>(wire.size()));
    await_held_in_background(fixture, 1);
    auto* request = fixture.take_held();
    if (!expect_true(request)) return;
    inspect(fixture.server, request);
    ucall_outcome_t outcome {};
    ucall_server_reply_content_t reply {fixture.server, &outcome, &request,        ucall_http_status_ok_k,
                                        nullptr,        0,        bytes_view("ok")};
    ucall_server_reply_content(&reply);
    expect_true(read_response(client, 0).body == "ok");
    fixture.stop();
}

/** Field lines read back by index in arrival order, repeated names apart, names lowercased as the
 *  parser keeps them and values trimmed, and an index past the last one is not found. */
static void test_request_fields_in_order(sweep_cell_t const& cell) {
    std::string_view const wire = "GET /gate HTTP/1.1\r\nHost: a\r\nX-B:  two \r\nx-a:one\r\nX-B: again\r\n\r\n";
    held_request(cell, wire, [](ucall_server_t server, ucall_received_http_request_t request) {
        std::size_t const count = ucall_server_request_fields_count(server, request);
        ucall_outcome_t outcome {};
        expect_true(count == 4, "{} fields", count);
        std::string read;
        for (std::size_t index = 0; index <= count; ++index) {
            ucall_bytes_view_t name {}, value {};
            ucall_server_request_field_t field {server, &outcome, request, index, &name, &value};
            ucall_server_request_field(&field);
            if (outcome.status != ucall_status_success_k) {
                expect_true(index == count && outcome.status == ucall_status_not_found_k, "field {}: {}", index,
                            ucall_status_name(outcome.status));
                break;
            }
            read += fmt::format("{}={};", text_view(name), text_view(value));
        }
        expect_true(read == "host=a;x-b=two;x-a=one;x-b=again;", "read {}", read);
        return;
    });
}

/** The raw query after the first @c ?, still percent-encoded, or empty for a target without one. */
static void test_request_query(sweep_cell_t const& cell) {
    auto query_is = [](std::string_view expected) {
        return [expected](ucall_server_t server, ucall_received_http_request_t request) {
            ucall_outcome_t outcome {};
            ucall_bytes_view_t query {};
            ucall_server_request_query_t get {server, &outcome, request, &query};
            ucall_server_request_query(&get);
            return expect_true(outcome.status == ucall_status_success_k && text_view(query) == expected, "{}: {:?}",
                               ucall_status_name(outcome.status), text_view(query));
        };
    };
    held_request(cell, "GET /gate?b=2&a=%20&b=?x HTTP/1.1\r\nHost: a\r\n\r\n", query_is("b=2&a=%20&b=?x"));
    held_request(cell, "GET /gate HTTP/1.1\r\nHost: a\r\n\r\n", query_is(""));
}

/** Frees a server from a thread other than its poller while a keep-alive peer stays connected.
 *  A queue stopped off its poller hangs there, or leaks its ring storage under LeakSanitizer. */
static void test_cross_thread_teardown_delivery(sweep_cell_t const& cell, split_mix_generator_t& generator) {
    fixture_t fixture {cell, {}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    raw_client_t client;
    if (!expect_true(client.connect(fixture.address))) return;
    std::string_view const request = "GET /echo/1 HTTP/1.1\r\nHost: a\r\n\r\n";
    expect_true(client.write(byte_span(request), 0, generator, steady_clock::now() + wait_limit_k));
    expect_true(read_response(client, 0).status == 200, "the keep-alive request was not served");
    fixture.stop();
    // A hang here is the failure, so a stuck free ends the process instead of the case.
    std::promise<void> freed;
    auto finished = freed.get_future();
    std::thread {[&freed, server = std::exchange(fixture.server, nullptr)] {
        ucall_server_free(server);
        freed.set_value();
    }}.detach();
    if (finished.wait_for(wait_limit_k) != std::future_status::ready) {
        std::fputs("ucall_server_free blocked on a ring its poller had issued\n", stderr);
        std::quick_exit(EXIT_FAILURE);
    }
}

/** A burst of small pipelined requests written at once is answered whole and in order at any
 *  depth, as the server parses on from where it stopped rather than moving the rest each time. */
static void test_pipelined_burst(sweep_cell_t const& cell, split_mix_generator_t& generator) {
    for (std::size_t depth : {std::size_t {1}, std::size_t {4}}) {
        fixture_t fixture {cell, {.pipelined_requests = depth}};
        if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status)))
            return;
        fixture.serve_in_background();
        std::size_t const count = 3000;
        std::string burst;
        for (std::size_t i = 0; i != count; ++i)
            burst += fmt::format("POST /echo/{} HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n{}", i,
                                 fmt::formatted_size("{}", i), i);
        raw_client_t client;
        if (!expect_true(client.connect(fixture.address))) return;
        // The writer must not wait on replies the reader has not taken yet.
        bool written = false;
        std::thread writer {[&] {
            split_mix_generator_t chunks {generator};
            written = client.write(byte_span(burst), burst.size(), chunks, steady_clock::now() + wait_limit_k);
        }};
        std::size_t offset = 0, answered = 0;
        for (; answered != count; ++answered) {
            auto const response = read_response(client, offset);
            if (response.status != 200 || response.body != fmt::format("{}", answered)) break;
            offset += response.length;
        }
        writer.join();
        expect_true(written, "the burst was not written");
        expect_true(answered == count, "{} of {} pipelined requests were answered in order", answered, count);
        fixture.stop();
    }
}

/** The pipelined echo requests @p bodies ask for, back to back. */
static std::string echo_burst(std::vector<std::string> const& bodies) {
    std::string burst;
    for (std::size_t i = 0; i != bodies.size(); ++i)
        burst += fmt::format("POST /echo/{} HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n{}", i, bodies[i].size(),
                             bodies[i]);
    return burst;
}

/** Reads from @p offset on the echoes of @p bodies, answering how many arrived whole and in order
 *  before the first that did not, and moving @p offset past them. */
static std::size_t read_echoes(raw_client_t& client, std::vector<std::string> const& bodies, std::size_t& offset) {
    std::size_t answered = 0;
    for (; answered != bodies.size(); ++answered) {
        auto const response = read_response(client, offset);
        if (response.status != 200 || response.body != bodies[answered]) break;
        offset += response.length;
    }
    return answered;
}

/** Sixteen echoes pipelined in one segment, whose replies the loop finishes in the pass that
 *  parses them, leave in at most half as many sends as requests, each copying as shorter than a
 *  page, and arrive in order byte for byte. */
static void test_pipelined_replies_gathered(sweep_cell_t const& cell) {
    std::size_t const count = 16;
    fixture_t fixture {cell, {.pipelined_requests = count}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    std::vector<std::string> bodies(count);
    for (std::size_t i = 0; i != count; ++i) bodies[i] = fmt::format("reply {} of {}", i, count);
    std::string const burst = echo_burst(bodies);
    raw_client_t client;
    if (!expect_true(client.connect(fixture.address))) return;
    // Lone echoes go first until one leaves without pinning, which a peer on this host does from
    // its admission, as the default send policy copies to it.
    std::string_view const probe = "GET /echo/probe HTTP/1.1\r\nHost: a\r\n\r\n";
    std::size_t offset = 0;
    bool probed = false;
    for (auto const deadline = steady_clock::now() + wait_limit_k; !probed && steady_clock::now() < deadline;) {
        ucall_event_loop_statistics_t const sent_before = loop_statistics(fixture);
        expect_true(::send(client.descriptor, probe.data(), probe.size(), 0) == static_cast<ssize_t>(probe.size()));
        auto const response = read_response(client, offset);
        if (!expect_true(response.status == 200, "a probing echo answered {}", response.status)) return;
        offset += response.length;
        ucall_event_loop_statistics_t const sent_after = loop_statistics(fixture);
        probed = sent_after.zero_copy_sends == sent_before.zero_copy_sends &&
                 sent_after.copying_sends != sent_before.copying_sends;
    }
    if (!expect_true(probed, "every probing echo left pinned")) return;
    ucall_event_loop_statistics_t const before = loop_statistics(fixture);
    // One send, so the loop parses every request in one pass and the echoes reply together.
    expect_true(::send(client.descriptor, burst.data(), burst.size(), 0) == static_cast<ssize_t>(burst.size()));
    std::size_t const answered = read_echoes(client, bodies, offset);
    expect_true(answered == count, "{} of {} pipelined replies arrived in order", answered, count);
    // A request past the pipeline's depth is read once the burst's sends completed, so its reply
    // arrives after the loop counted every one of them.
    std::string_view const behind = "GET /echo/behind HTTP/1.1\r\nHost: a\r\n\r\n";
    expect_true(::send(client.descriptor, behind.data(), behind.size(), 0) == static_cast<ssize_t>(behind.size()));
    expect_true(read_response(client, offset).status == 200, "the request behind the burst was not answered");
    ucall_event_loop_statistics_t const after = loop_statistics(fixture);
    std::uint64_t const requests = after.requests - before.requests;
    std::uint64_t const copying = after.copying_sends - before.copying_sends;
    std::uint64_t const pinned = after.zero_copy_sends - before.zero_copy_sends;
    expect_true(requests == count + 1, "{} requests dispatched for {}", requests, count + 1);
    expect_true(copying && !pinned && 2 * copying <= count, "{} copying and {} zero-copy sends for {} replies", copying,
                pinned, count);
    fixture.stop();
}

/** Echoes @p count pipelined bodies of @p body_bytes each through a server accepting on
 *  @p listener, reading them only once every request was written. */
static void echo_unread_burst(sweep_cell_t const& cell, split_mix_generator_t& generator, int listener,
                              std::size_t count, std::size_t body_bytes) {
    std::intptr_t const handed = listener;
    fixture_t fixture {cell, {.pipelined_requests = count, .listen_descriptor = &handed}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    std::vector<std::string> bodies(count);
    for (std::size_t i = 0; i != count; ++i) {
        bodies[i] = fmt::format("{:08}", i);
        while (bodies[i].size() != body_bytes) bodies[i].push_back(static_cast<char>('a' + generator.below(26)));
    }
    std::string const burst = echo_burst(bodies);
    raw_client_t client;
    if (!expect_true(client.connect(fixture.address))) return;
    // The loop reads every request while its replies wait on the window this client keeps shut.
    expect_true(client.write(byte_span(burst), 65536, generator, steady_clock::now() + wait_limit_k),
                "the burst was not written");
    std::size_t offset = 0;
    std::size_t const answered = read_echoes(client, bodies, offset);
    expect_true(answered == count, "{} of {} pipelined replies arrived in order", answered, count);
    fixture.stop();
}

/** Pipelined echoes of three kilobytes each, read only once all were written, outgrow the client's
 *  receive buffer and a server send buffer of two replies, which bounds each gathered send, so the
 *  gathered sends that meet the buffer full wait for room or go in part, and the loop resumes each
 *  where it stopped, while the replies arrive whole and in order. Whether one goes in part depends
 *  on where the kernel's segments end, so @c test_gathered_send asserts the parts. */
static void test_gathered_replies_resume(sweep_cell_t const& cell, split_mix_generator_t& generator) {
    std::size_t const body_bytes = 3000;
    // A client that has not read yet takes at most its receive buffer, as only reads grow it.
    int receive_bytes = 0, send_bytes = 0;
    util::socket_length_t length = sizeof(receive_bytes);
    int const probe = ::socket(AF_INET, SOCK_STREAM, 0);
    bool const measured = probe >= 0 && ::getsockopt(probe, SOL_SOCKET, SO_RCVBUF, &receive_bytes, &length) == 0;
    if (probe >= 0) ::close(probe);
    if (!expect_true(measured, "the receive buffer went unmeasured")) return;
    // Accepted sockets inherit the listener's send buffer, which the loop also reads as its budget
    // for one gathered send; the kernel doubles what is asked for its own bookkeeping.
    int const listener = ::socket(AF_INET, SOCK_STREAM, 0);
    if (!expect_true(listener >= 0, "the listener was not opened")) return;
    int const asked_send_bytes = static_cast<int>(2 * body_bytes);
    sockaddr_in loopback {};
    loopback.sin_family = AF_INET;
    loopback.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    length = sizeof(send_bytes);
    if (expect_true(::setsockopt(listener, SOL_SOCKET, SO_SNDBUF, &asked_send_bytes, sizeof(asked_send_bytes)) == 0 &&
                        ::getsockopt(listener, SOL_SOCKET, SO_SNDBUF, &send_bytes, &length) == 0 &&
                        ::bind(listener, reinterpret_cast<sockaddr const*>(&loopback), sizeof(loopback)) == 0 &&
                        ::listen(listener, 1) == 0,
                    "the listener could not be set up"))
        // The fewest replies past both buffers, and one gathered send more, which cannot fit whole.
        echo_unread_burst(cell, generator, listener,
                          static_cast<std::size_t>(receive_bytes + 2 * send_bytes) / body_bytes + 1, body_bytes);
    ::close(listener);
}

/** A request whose peer left lives until answered, so once a loop holds as many of those as it
 *  holds exchanges, new requests answer 503 until one is answered. */
static void test_orphaned_exchanges_bounded(sweep_cell_t const& cell, split_mix_generator_t& generator) {
    // A second request slot keeps a receive armed behind the held one, so peers leaving are seen.
    fixture_t fixture {cell, {.pipelined_requests = 2}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    for (std::size_t left = 0; left != 2; ++left) {
        raw_client_t leaving;
        if (!expect_true(leaving.connect(fixture.address))) return;
        std::string_view const gate = "GET /gate HTTP/1.1\r\nHost: a\r\n\r\n";
        expect_true(leaving.write(byte_span(gate), 0, generator, steady_clock::now() + wait_limit_k));
        await_held_in_background(fixture, left + 1);
        // A reset rather than a FIN, which the server would answer on the half-closed connection.
        linger const abrupt {1, 0};
        expect_true(::setsockopt(leaving.descriptor, SOL_SOCKET, SO_LINGER, &abrupt, sizeof(abrupt)) == 0);
    }
    raw_client_t next;
    if (!expect_true(next.connect(fixture.address))) return;
    std::string_view const echo = "GET /echo/1 HTTP/1.1\r\nHost: a\r\n\r\n";
    expect_true(next.write(byte_span(echo), 0, generator, steady_clock::now() + wait_limit_k));
    auto const refused = read_response(next, 0);
    expect_true(refused.status == 503, "a request past the abandoned budget answered {}", refused.status);
    ucall_outcome_t outcome {};
    ucall_received_http_request_t taken = fixture.take_held();
    ucall_server_reply_content_t reply {fixture.server,    &outcome, &taken, ucall_http_status_ok_k, nullptr, 0,
                                        bytes_view("late")};
    ucall_server_reply_content(&reply);
    expect_true(outcome.status == ucall_status_success_k || outcome.status == ucall_status_connection_closed_k,
                "the abandoned reply answered {}", ucall_status_name(outcome.status));
    expect_true(next.write(byte_span(echo), 0, generator, steady_clock::now() + wait_limit_k));
    auto const served = read_response(next, refused.length);
    expect_true(served.status == 200, "a request after the abandoned one was answered got {}", served.status);
    taken = fixture.take_held();
    ucall_server_reply_content(&reply);
    fixture.stop();
}

/** A peer reaching an IPv6 listener is reported by the address and port its own socket names. */
static case_result_t test_request_peer_ipv6(sweep_cell_t const& cell) {
    struct captured_t {
        ucall_server_t server {};
        ucall_peer_address_t address {};
    } captured;
    ucall_network_interface_t network_interface {};
    network_interface.address = bytes_view("[::1]:0");
    network_interface.max_concurrent_connections = 1;
    ucall_server_options_t config {}, resolved {};
    config.interfaces = &network_interface;
    config.interfaces_count = 1;
    config.backend = cell.backend;
    config.cpu_class_ceiling = cell.cpu_class_ceiling;
    ucall_outcome_t outcome {};
    ucall_server_init_t init {&captured.server, &outcome, &config, &resolved};
    ucall_server_init(&init);
    if (outcome.status == ucall_status_connection_failed_k) return case_result_t::skipped(ipv6_refused_k);
    if (!expect_true(outcome.status == ucall_status_success_k, "setup: {}", ucall_status_name(outcome.status)))
        return {};
    auto capture = [](ucall_server_t, ucall_received_http_request_t request, void* context) {
        auto& into = *static_cast<captured_t*>(context);
        ucall_outcome_t queried {};
        std::size_t network_interface_index = 0;
        ucall_noise_key_t key {};
        ucall_server_request_peer_t peer {into.server, &queried,     request, &network_interface_index,
                                          &key,        &into.address};
        ucall_server_request_peer(&peer);
        ucall_server_reply_content_t reply {into.server, &queried, &request,          ucall_http_status_ok_k,
                                            nullptr,     0,        bytes_view("seen")};
        ucall_server_reply_content(&reply);
    };
    ucall_server_add_http_endpoint_t add {captured.server,  &outcome, bytes_view("/peer"),
                                          ucall_verb_any_k, capture,  &captured};
    ucall_server_add_http_endpoint(&add);
    expect_true(outcome.status == ucall_status_success_k, "{}", ucall_status_name(outcome.status));
    std::thread poller {[&] {
        ucall_outcome_t served {};
        ucall_server_take_calls_t serving {captured.server, &served, 0};
        ucall_server_take_calls(&serving);
    }};
    std::string_view const bound = text_view(resolved.interfaces[0].address);
    sockaddr_in6 target {};
    target.sin6_family = AF_INET6;
    target.sin6_addr = in6addr_loopback;
    target.sin6_port = htons(static_cast<std::uint16_t>(std::stoi(std::string {bound.substr(bound.rfind(':') + 1)})));
    raw_client_t client;
    client.descriptor = ::socket(AF_INET6, SOCK_STREAM, 0);
    expect_true(::connect(client.descriptor, reinterpret_cast<sockaddr const*>(&target), sizeof(target)) == 0,
                "no connection to {}: {}", bound, errno);
    sockaddr_in6 own {};
    socklen_t own_length = sizeof(own);
    expect_true(::getsockname(client.descriptor, reinterpret_cast<sockaddr*>(&own), &own_length) == 0);
    std::string_view const request = "GET /peer HTTP/1.1\r\nHost: a\r\n\r\n";
    expect_true(::send(client.descriptor, request.data(), request.size(), 0) == static_cast<ssize_t>(request.size()));
    expect_true(read_response(client, 0).body == "seen", "the request was not answered");
    ucall_server_stop(captured.server);
    poller.join();
    expect_true(captured.address.family == ucall_address_family_ipv6_k &&
                    std::memcmp(captured.address.bytes, &own.sin6_addr, 16) == 0 &&
                    captured.address.port == ntohs(own.sin6_port),
                "reported family {} port {} for port {}", captured.address.family, captured.address.port,
                ntohs(own.sin6_port));
    ucall_server_free(captured.server);
    return {};
}

/** A listener the caller hands over is accepted on through duplicates: a TCP one echoes on two
 *  loops and keeps accepting after the server is freed, and an AF_UNIX one echoes 64 KiB, reports
 *  its path as the bound address, and reports its peers as AF_UNIX. */
static void test_interface_listen_descriptor(sweep_cell_t const& cell, split_mix_generator_t& generator) {
    struct served_t {
        ucall_server_t server {};
        ucall_server_options_t resolved {};
        std::atomic<std::uint8_t> family {};
        std::thread poller {};
    };
    auto echo = [](ucall_server_t, ucall_received_http_request_t request, void* context) {
        auto& into = *static_cast<served_t*>(context);
        ucall_outcome_t outcome {};
        std::size_t network_interface_index = 0;
        ucall_noise_key_t key {};
        ucall_peer_address_t address {};
        ucall_server_request_peer_t peer {into.server, &outcome, request, &network_interface_index, &key, &address};
        ucall_server_request_peer(&peer);
        into.family.store(address.family);
        ucall_bytes_view_t body {};
        ucall_server_request_body_t extract {into.server, &outcome, request, &body};
        ucall_server_request_body(&extract);
        ucall_server_reply_content_t reply {into.server, &outcome, &request, ucall_http_status_ok_k, nullptr, 0, body};
        ucall_server_reply_content(&reply);
    };
    // Serves `listener` on `event_loops` loops, answering whether the server started.
    auto serve = [&](served_t& served, std::intptr_t listener, std::size_t event_loops) -> ucall_status_t {
        ucall_network_interface_t network_interface {};
        network_interface.listen_descriptor = &listener;
        network_interface.event_loops = event_loops;
        network_interface.max_concurrent_connections = 4;
        network_interface.max_request_bytes = 1 << 20;
        ucall_server_options_t config {};
        config.interfaces = &network_interface;
        config.interfaces_count = 1;
        config.backend = cell.backend;
        config.cpu_class_ceiling = cell.cpu_class_ceiling;
        ucall_outcome_t outcome {};
        ucall_server_init_t init {&served.server, &outcome, &config, &served.resolved};
        ucall_server_init(&init);
        if (outcome.status != ucall_status_success_k) return outcome.status;
        ucall_server_add_http_endpoint_t add {served.server,    &outcome, bytes_view("/echo"),
                                              ucall_verb_any_k, echo,     &served};
        ucall_server_add_http_endpoint(&add);
        if (outcome.status != ucall_status_success_k) return outcome.status;
        served.poller = std::thread {[&served, event_loops] {
            std::vector<std::thread> loops;
            for (std::size_t loop = 1; loop < event_loops; ++loop)
                loops.emplace_back([&served, loop] {
                    ucall_outcome_t ended {};
                    ucall_server_take_calls_t taking {served.server, &ended, loop};
                    ucall_server_take_calls(&taking);
                });
            ucall_outcome_t ended {};
            ucall_server_take_calls_t taking {served.server, &ended, 0};
            ucall_server_take_calls(&taking);
            for (auto& loop : loops) loop.join();
        }};
        return ucall_status_success_k;
    };
    auto finish = [](served_t& served) {
        ucall_server_stop(served.server);
        if (served.poller.joinable()) served.poller.join();
        ucall_server_free(served.server);
    };
    auto exchange = [&](raw_client_t& client, std::string_view body) {
        std::string const request = fmt::format("POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n{}",
                                                body.size(), body);
        std::size_t const offset = client.received.size();
        expect_true(client.write(byte_span(request), 65536, generator, steady_clock::now() + wait_limit_k));
        auto const response = read_response(client, offset);
        expect_true(response.status == 200 && response.body == body, "echoed {} with {} of {} bytes", response.status,
                    response.body.size(), body.size());
    };
    {
        int const listener = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in bound {};
        bound.sin_family = AF_INET;
        bound.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t length = sizeof(bound);
        if (!expect_true(listener >= 0 && ::bind(listener, reinterpret_cast<sockaddr*>(&bound), sizeof(bound)) == 0 &&
                             ::getsockname(listener, reinterpret_cast<sockaddr*>(&bound), &length) == 0 &&
                             ::listen(listener, 16) == 0,
                         "no TCP listener"))
            return;
        std::string const address = fmt::format("127.0.0.1:{}", ntohs(bound.sin_port));
        served_t served;
        ucall_status_t const started = serve(served, listener, UCALL_OS_WINDOWS_ ? 1 : 2);
        expect_true(started == ucall_status_success_k, "a handed TCP listener: {}", ucall_status_name(started));
        if (started == ucall_status_success_k) {
            expect_true(text_view(served.resolved.interfaces[0].address) == address, "reported {}",
                        text_view(served.resolved.interfaces[0].address));
            raw_client_t clients[3];
            for (auto& client : clients) {
                expect_true(client.connect(address), "no connection to {}", address);
                if (client.descriptor >= 0) exchange(client, "over tcp");
            }
            expect_true(served.family.load() == ucall_address_family_ipv4_k);
        }
        finish(served);
        raw_client_t after;
        expect_true(::fcntl(listener, F_GETFD) != -1 && after.connect(address),
                    "the caller's listener closed with the server");
        ::close(listener);
    }
    {
        scratch_directory_t directory;
        std::string const path = directory.name("listen.sock");
        int const listener = ::socket(AF_UNIX, SOCK_STREAM, 0);
        sockaddr_un bound {};
        bound.sun_family = AF_UNIX;
        std::memcpy(bound.sun_path, path.c_str(), fu::min_of(path.size() + 1, sizeof(bound.sun_path) - 1));
        if (!expect_true(listener >= 0 && path.size() < sizeof(bound.sun_path) &&
                             ::bind(listener, reinterpret_cast<sockaddr*>(&bound), sizeof(bound)) == 0 &&
                             ::listen(listener, 16) == 0,
                         "no AF_UNIX listener at {}", path))
            return;
        served_t served;
        ucall_status_t const started = serve(served, listener, 1);
        expect_true(started == ucall_status_success_k, "a handed AF_UNIX listener: {}", ucall_status_name(started));
        if (started == ucall_status_success_k) {
            expect_true(text_view(served.resolved.interfaces[0].address) == path, "reported {}",
                        text_view(served.resolved.interfaces[0].address));
            raw_client_t client;
            client.descriptor = ::socket(AF_UNIX, SOCK_STREAM, 0);
            expect_true(::connect(client.descriptor, reinterpret_cast<sockaddr*>(&bound), sizeof(bound)) == 0,
                        "no connection to {}: {}", path, errno);
            std::string const body(64 * 1024, 'u');
            exchange(client, body);
            expect_true(served.family.load() == ucall_address_family_unix_k, "reported family {}",
                        served.family.load());
        }
        finish(served);
        ::close(listener);
    }
}

/** A drain closes the listener at once: a peer connecting after one stop is refused or reset rather
 *  than parked in a backlog nobody accepts, while the held reply still arrives. */
static void test_drain_closes_listener(sweep_cell_t const& cell, split_mix_generator_t& generator) {
    fixture_t fixture {cell, {.connections = 2}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    raw_client_t busy;
    if (!expect_true(busy.connect(fixture.address))) return;
    std::string_view const request = "GET /gate HTTP/1.1\r\nHost: a\r\n\r\n";
    expect_true(::send(busy.descriptor, request.data(), request.size(), 0) == static_cast<ssize_t>(request.size()));
    await_held_in_background(fixture, 1);
    auto* held = fixture.take_held();
    if (!expect_true(held)) return;
    ucall_server_stop(fixture.server);
    // A connect racing the loop's next round lands in the backlog, which the close then resets.
    std::this_thread::sleep_for(50ms);
    raw_client_t late;
    if (late.connect(fixture.address)) {
        std::string_view const probe = "GET /echo/1 HTTP/1.1\r\nHost: a\r\n\r\n";
        [[maybe_unused]] bool const written = late.write(byte_span(probe), 0, generator, steady_clock::now() + 1s);
        auto const end = late.read(1, steady_clock::now() + 1s);
        expect_true(end == read_end_t::failed_k || end == read_end_t::closed_k,
                    "a peer connecting after the stop waited as {}", static_cast<int>(end));
    }
    ucall_outcome_t outcome {};
    ucall_server_reply_content_t reply {fixture.server,       &outcome, &held, ucall_http_status_ok_k, nullptr, 0,
                                        bytes_view("drained")};
    ucall_server_reply_content(&reply);
    expect_true(outcome.status == ucall_status_success_k, "reply: {}", ucall_status_name(outcome.status));
    auto const response = read_response(busy, 0);
    expect_true(response.status == 200 && response.body == "drained", "answered {} {}", response.status, response.body);
    fixture.stop();
}

/** The log sink receives a line when the server starts serving and one per refusal, in either
 *  format, from whichever loop wrote it. */
static void test_log_lines(sweep_cell_t const& cell) {
    for (ucall_log_format_t format : {ucall_log_format_human_k, ucall_log_format_json_k}) {
        struct collected_t {
            std::mutex mutex;
            std::vector<std::string> lines;
        } collected;
        auto collect = [](ucall_log_level_t, ucall_bytes_view_t line, void* context) {
            auto& into = *static_cast<collected_t*>(context);
            std::lock_guard lock {into.mutex};
            into.lines.emplace_back(reinterpret_cast<char const*>(line.data), line.length);
        };
        fixture_t fixture {cell, {.log = {collect, &collected, format, ucall_log_level_info_k}}};
        if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status)))
            return;
        fixture.serve_in_background();
        raw_client_t client;
        if (!expect_true(client.connect(fixture.address))) return;
        std::string_view const request = "GET /missing HTTP/1.1\r\nHost: a\r\n\r\n";
        expect_true(::send(client.descriptor, request.data(), request.size(), 0) ==
                    static_cast<ssize_t>(request.size()));
        auto const deadline = steady_clock::now() + wait_limit_k;
        while (client.received.find("Not found") == std::string::npos &&
               client.read(client.received.size() + 1, deadline) == read_end_t::filled_k) {}
        fixture.stop();
        bool const json = format == ucall_log_format_json_k;
        std::string const serving = json ? R"({"level":"info","event":"serving","address":")" : "info serving address=";
        std::string const refused = json ? R"({"level":"info","event":"refused","status":"404",)"
                                         : "info refused status=404 ";
        std::lock_guard lock {collected.mutex};
        auto starting = [&](std::string const& prefix) {
            return std::any_of(collected.lines.begin(), collected.lines.end(),
                               [&](std::string const& line) { return line.starts_with(prefix); });
        };
        expect_true(starting(serving) && starting(refused), "format {} wrote {} lines, first: {}",
                    static_cast<int>(format), collected.lines.size(),
                    collected.lines.empty() ? std::string {} : collected.lines.front());
    }
}

/** Chunks outrunning a peer that reads nothing report @c ucall_status_would_block_k, and once the
 *  peer reads, the retried rest completes a body of the declared length byte for byte. */
static void test_streamed_reply_would_block(sweep_cell_t const& cell) {
    fixture_t fixture {cell, {}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    raw_client_t client;
    if (!expect_true(client.connect(fixture.address))) return;
    std::string_view const request = "GET /gate HTTP/1.1\r\nHost: a\r\n\r\n";
    expect_true(::send(client.descriptor, request.data(), request.size(), 0) == static_cast<ssize_t>(request.size()));
    await_held_in_background(fixture, 1);
    auto* held = fixture.take_held();
    if (!expect_true(held)) return;
    std::size_t const chunk_length = 64 * 1024, chunks_count = 512;
    std::string chunk(chunk_length, '\0');
    std::string const length = fmt::format("Content-Length: {}", chunk_length * chunks_count);
    ucall_bytes_view_t const header = bytes_view(length);
    ucall_server_reply_begin_t begin {fixture.server, &fixture.streamed[0], &held, 0, &header, 1};
    ucall_server_reply_begin(&begin);
    expect_true(ucall_outcome_status(&fixture.streamed[0]) == ucall_status_deferred_k, "begin: {}",
                ucall_status_name(ucall_outcome_status(&fixture.streamed[0])));
    ucall_outcome_t outcome {};
    auto fill = [&](std::size_t index) {
        for (std::size_t i = 0; i != chunk_length; ++i) chunk[i] = static_cast<char>('a' + (index + i) % 26);
    };
    std::size_t queued = 0;
    for (; queued != chunks_count; ++queued) {
        fill(queued);
        ucall_reply_part_t const part = bytes_part(chunk);
        ucall_server_reply_append_t append {fixture.server, &outcome, held, &part, 1};
        ucall_server_reply_append(&append);
        if (outcome.status == ucall_status_would_block_k) break;
        expect_true(outcome.status == ucall_status_success_k, "chunk: {}", ucall_status_name(outcome.status));
    }
    expect_true(queued != chunks_count, "every chunk queued while the peer read nothing");
    std::thread reader {[&] {
        auto const response = read_response(client, 0);
        expect_true(response.status == 200 && response.body.size() == chunk_length * chunks_count,
                    "read {} with {} body bytes", response.status, response.body.size());
        for (std::size_t index = 0; index != chunks_count && response.body.size() == chunk_length * chunks_count;
             ++index)
            if (response.body[index * chunk_length] != static_cast<char>('a' + index % 26)) {
                expect_true(false, "chunk {} arrived corrupted", index);
                break;
            }
    }};
    for (; queued != chunks_count; ++queued) {
        fill(queued);
        ucall_reply_part_t const part = bytes_part(chunk);
        ucall_server_reply_append_t append {fixture.server, &outcome, held, &part, 1};
        append_when_room(append, steady_clock::now() + wait_limit_k);
        expect_true(outcome.status == ucall_status_success_k, "chunk: {}", ucall_status_name(outcome.status));
    }
    ucall_server_reply_end_t end {fixture.server, &held};
    ucall_status_t const ended = ucall_server_reply_end(&end);
    expect_true(ended == ucall_status_success_k, "end: {}", ucall_status_name(ended));
    reader.join();
    expect_true(ucall_outcome_wait(&fixture.streamed[0]) == ucall_status_success_k, "the stream ended {}",
                ucall_status_name(ucall_outcome_status(&fixture.streamed[0])));
    fixture.stop();
}

/** A peer leaving mid-stream turns later chunks and the end into
 *  @c ucall_status_connection_closed_k, and the server goes on answering others. A reply begun
 *  once the loop saw a peer reset is refused, though its close has not completed yet. */
static void test_streamed_reply_detach(sweep_cell_t const& cell) {
    std::string_view const request = "GET /gate HTTP/1.1\r\nHost: a\r\n\r\n";
    ucall_outcome_t outcome {};
    {
        // A second request slot keeps a receive armed behind the held one, so the reset is seen.
        fixture_t closing {cell, {.pipelined_requests = 2}};
        if (!expect_true(closing.status == ucall_status_success_k, "setup: {}", ucall_status_name(closing.status)))
            return;
        raw_client_t leaving;
        if (!expect_true(leaving.connect(closing.address))) return;
        expect_true(::send(leaving.descriptor, request.data(), request.size(), 0) ==
                    static_cast<ssize_t>(request.size()));
        if (!await_held(closing, 1)) return;
        auto* left = closing.take_held();
        auto busy_polls = [&] {
            ucall_event_loop_statistics_t counters {};
            ucall_server_event_loop_statistics_t query {closing.server, &outcome, 0, &counters};
            ucall_server_event_loop_statistics(&query);
            return counters.polls - counters.empty_polls;
        };
        auto poll_round = [&] {
            ucall_outcome_t polled {};
            ucall_server_take_call_t serving {closing.server, &polled, 0, 0};
            ucall_server_take_call(&serving);
        };
        // Rounds run until one completes nothing, so the next to complete anything takes the reset.
        steady_clock::time_point const settled = steady_clock::now() + wait_limit_k;
        std::uint64_t quiet = 0;
        do {
            quiet = busy_polls();
            poll_round();
        } while (busy_polls() != quiet && steady_clock::now() < settled);
        linger const abrupt {1, 0};
        expect_true(::setsockopt(leaving.descriptor, SOL_SOCKET, SO_LINGER, &abrupt, sizeof(abrupt)) == 0);
        leaving.close();
        // The round taking the reset submits the close, which only a later round completes.
        while (busy_polls() == quiet && steady_clock::now() < settled) poll_round();
        ucall_server_reply_begin_t refused {closing.server, &outcome, &left, 0, nullptr, 0};
        ucall_server_reply_begin(&refused);
        expect_true(outcome.status == ucall_status_connection_closed_k, "a reply to a closing peer: {}",
                    ucall_status_name(outcome.status));
    }
    fixture_t fixture {cell, {.connections = 2}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    raw_client_t client;
    if (!expect_true(client.connect(fixture.address))) return;
    expect_true(::send(client.descriptor, request.data(), request.size(), 0) == static_cast<ssize_t>(request.size()));
    await_held_in_background(fixture, 1);
    auto* held = fixture.take_held();
    if (!expect_true(held)) return;
    ucall_server_reply_begin_t begin {fixture.server, &fixture.streamed[0], &held, 0, nullptr, 0};
    ucall_server_reply_begin(&begin);
    expect_true(ucall_outcome_status(&fixture.streamed[0]) == ucall_status_deferred_k, "begin: {}",
                ucall_status_name(ucall_outcome_status(&fixture.streamed[0])));
    std::string const chunk(4096, 'd');
    ucall_reply_part_t const part = bytes_part(chunk);
    ucall_server_reply_append_t append {fixture.server, &outcome, held, &part, 1};
    ucall_server_reply_append(&append);
    expect_true(outcome.status == ucall_status_success_k, "chunk: {}", ucall_status_name(outcome.status));
    client.close();
    steady_clock::time_point const deadline = steady_clock::now() + wait_limit_k;
    do {
        std::this_thread::sleep_for(1ms);
        ucall_server_reply_append(&append);
    } while (outcome.status != ucall_status_connection_closed_k && steady_clock::now() < deadline);
    expect_true(outcome.status == ucall_status_connection_closed_k, "chunk after the close: {}",
                ucall_status_name(outcome.status));
    // The lost connection made the stream final before its holder ended it.
    expect_true(ucall_outcome_wait(&fixture.streamed[0]) == ucall_status_connection_closed_k, "the stream ended {}",
                ucall_status_name(ucall_outcome_status(&fixture.streamed[0])));
    ucall_server_reply_end_t end {fixture.server, &held};
    ucall_status_t const ended = ucall_server_reply_end(&end);
    expect_true(ended == ucall_status_connection_closed_k, "end: {}", ucall_status_name(ended));
    raw_client_t other;
    if (!expect_true(other.connect(fixture.address))) return;
    std::string_view const echo = "POST /echo/1 HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nok";
    expect_true(::send(other.descriptor, echo.data(), echo.size(), 0) == static_cast<ssize_t>(echo.size()));
    auto const response = read_response(other, 0);
    expect_true(response.status == 200 && response.body == "ok", "answered {} {}", response.status, response.body);
    fixture.stop();
}

/** A peer reset while its stream's head is being published still makes the stream's outcome
 *  final, whether the loop detached the exchange before the begin stored the outcome or after. */
static void test_streamed_reply_detach_racing_begin(sweep_cell_t const& cell) {
    // A second request slot keeps a receive armed behind the held one, so the reset is seen.
    fixture_t fixture {cell, {.pipelined_requests = 2}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    std::string_view const request = "GET /gate HTTP/1.1\r\nHost: a\r\n\r\n";
    for (std::size_t round = 0; round != 32; ++round) {
        raw_client_t leaving;
        if (!expect_true(leaving.connect(fixture.address))) return;
        expect_true(::send(leaving.descriptor, request.data(), request.size(), 0) ==
                    static_cast<ssize_t>(request.size()));
        if (!await_held_in_background(fixture, 1)) return;
        auto* held = fixture.take_held();
        linger const abrupt {1, 0};
        expect_true(::setsockopt(leaving.descriptor, SOL_SOCKET, SO_LINGER, &abrupt, sizeof(abrupt)) == 0);
        ucall_outcome_t streamed {};
        std::thread closing {[&] { leaving.close(); }};
        // Each round begins a little later, sweeping the begin across the loop's detach.
        std::this_thread::sleep_for(std::chrono::microseconds(round * 20));
        ucall_server_reply_begin_t begin {fixture.server, &streamed, &held, 0, nullptr, 0};
        ucall_server_reply_begin(&begin);
        closing.join();
        expect_true(ucall_outcome_wait(&streamed) == ucall_status_connection_closed_k, "round {} ended {}", round,
                    ucall_status_name(ucall_outcome_status(&streamed)));
        if (!held) continue;
        ucall_server_reply_end_t end {fixture.server, &held};
        ucall_status_t const ended = ucall_server_reply_end(&end);
        expect_true(ended == ucall_status_connection_closed_k, "round {} end: {}", round, ucall_status_name(ended));
    }
    raw_client_t other;
    if (!expect_true(other.connect(fixture.address))) return;
    std::string_view const echo = "POST /echo/1 HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nok";
    expect_true(::send(other.descriptor, echo.data(), echo.size(), 0) == static_cast<ssize_t>(echo.size()));
    auto const response = read_response(other, 0);
    expect_true(response.status == 200 && response.body == "ok", "answered {} {}", response.status, response.body);
    fixture.stop();
}

/** An HTTP/1.0 peer gets a streamed body delimited by the close, with no framing field. */
static void test_streamed_reply_http10(sweep_cell_t const& cell) {
    fixture_t fixture {cell, {}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    raw_client_t client;
    if (!expect_true(client.connect(fixture.address))) return;
    std::string_view const request = "GET /gate HTTP/1.0\r\nConnection: keep-alive\r\n\r\n";
    expect_true(::send(client.descriptor, request.data(), request.size(), 0) == static_cast<ssize_t>(request.size()));
    await_held_in_background(fixture, 1);
    auto* held = fixture.take_held();
    if (!expect_true(held)) return;
    auto const chunks = stream_chunks(50, 'c');
    stream_reply(fixture.server, fixture.streamed[0], held, chunks);
    auto const end = client.read_until_close(steady_clock::now() + wait_limit_k);
    expect_true(end == read_end_t::closed_k, "the read ended as {}", static_cast<int>(end));
    std::string_view const wire = client.received;
    auto const headers_end = wire.find("\r\n\r\n");
    if (!expect_true(headers_end != std::string_view::npos)) return;
    auto const headers = wire.substr(0, headers_end);
    expect_true(headers.starts_with("HTTP/1.1 200 OK\r\n"));
    expect_true(headers.find("connection: close") != std::string_view::npos);
    expect_true(headers.find("content-length") == std::string_view::npos &&
                    headers.find("transfer-encoding") == std::string_view::npos,
                "framed head: {}", headers);
    expect_true(wire.substr(headers_end + 4) == joined(chunks), "{} body bytes", wire.size() - headers_end - 4);
    fixture.stop();
}

/** A declared @c content-length frames chunks as identity, refuses a chunk running past it, and an
 *  end short of it reports @c ucall_status_malformed_k and closes after the bytes sent. */
static void test_streamed_reply_identity(sweep_cell_t const& cell) {
    fixture_t fixture {cell, {}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    raw_client_t client;
    if (!expect_true(client.connect(fixture.address))) return;
    std::string_view const request = "GET /gate HTTP/1.1\r\nHost: a\r\n\r\n";
    ucall_bytes_view_t const header = bytes_view("Content-Length: 10");
    auto send_and_take = [&] {
        expect_true(::send(client.descriptor, request.data(), request.size(), 0) ==
                    static_cast<ssize_t>(request.size()));
        await_held_in_background(fixture, 1);
        return fixture.take_held();
    };
    ucall_outcome_t outcome {};
    auto chunk = [&](ucall_received_http_request_t held, std::string_view data) {
        ucall_reply_part_t const part = bytes_part(data);
        ucall_server_reply_append_t append {fixture.server, &outcome, held, &part, 1};
        ucall_server_reply_append(&append);
        return outcome.status;
    };
    auto* held = send_and_take();
    if (!expect_true(held)) return;
    ucall_server_reply_begin_t begin {fixture.server, &fixture.streamed[0], &held, 0, &header, 1};
    ucall_server_reply_begin(&begin);
    expect_true(ucall_outcome_status(&fixture.streamed[0]) == ucall_status_deferred_k, "begin: {}",
                ucall_status_name(ucall_outcome_status(&fixture.streamed[0])));
    expect_true(chunk(held, "hello") == ucall_status_success_k);
    expect_true(chunk(held, "worldwide!") == ucall_status_overflow_k, "past the length: {}",
                ucall_status_name(outcome.status));
    expect_true(chunk(held, "world") == ucall_status_success_k);
    ucall_server_reply_end_t end {fixture.server, &held};
    ucall_status_t const ended = ucall_server_reply_end(&end);
    expect_true(ended == ucall_status_success_k, "end: {}", ucall_status_name(ended));
    auto const response = read_response(client, 0);
    expect_true(response.status == 200 && response.body == "helloworld", "answered {} {}", response.status,
                response.body);
    held = send_and_take();
    if (!expect_true(held)) return;
    begin.outcome = &fixture.streamed[1];
    ucall_server_reply_begin(&begin);
    expect_true(chunk(held, "short") == ucall_status_success_k);
    ucall_status_t const short_end = ucall_server_reply_end(&end);
    expect_true(short_end == ucall_status_malformed_k, "a short end: {}", ucall_status_name(short_end));
    auto const closed = client.read_until_close(steady_clock::now() + wait_limit_k);
    expect_true(closed == read_end_t::closed_k, "the read ended as {}", static_cast<int>(closed));
    expect_true(std::string_view {client.received}.substr(response.length).ends_with("\r\n\r\nshort"),
                "the cut reply: {}", std::string_view {client.received}.substr(response.length));
    fixture.stop();
}

#endif // UCALL_OS_POSIX_
#pragma endregion Raw Clients

#pragma region Request Bodies
#if UCALL_OS_POSIX_

/** Configuration strings are views: an address carved from a longer buffer binds by its length
 *  alone, and a device name holding a zero byte is refused. */
static void test_configuration_byte_views(sweep_cell_t const& cell) {
    keeping_descriptors([&] {
        std::string_view const carved = "127.0.0.1:0trailing";
        ucall_network_interface_t network_interface {};
        network_interface.address = bytes_view(carved.substr(0, 11));
        network_interface.max_concurrent_connections = 1;
        ucall_server_options_t config {}, resolved {};
        config.interfaces = &network_interface;
        config.interfaces_count = 1;
        config.backend = cell.backend;
        config.cpu_class_ceiling = cell.cpu_class_ceiling;
        ucall_server_t server {};
        ucall_outcome_t outcome {};
        ucall_server_init_t init {&server, &outcome, &config, &resolved};
        ucall_server_init(&init);
        if (!expect_true(outcome.status == ucall_status_success_k, "a carved address: {}",
                         ucall_status_name(outcome.status)))
            return;
        std::string_view const bound = text_view(resolved.interfaces[0].address);
        expect_true(bound.starts_with("127.0.0.1:") && bound.size() > 10, "bound {}", bound);
        expect_true(resolved.interfaces[0].memory_domain == -1 && uc::utilities::device_memory_domain("lo") == -1,
                    "a device without a memory domain");
        raw_client_t client;
        expect_true(client.connect(bound), "no connection to {}", bound);
        client.close();
        ucall_server_free(server);
        network_interface.device_name = bytes_view(std::string_view {"lo\0x", 4});
        ucall_server_init(&init);
        expect_true(outcome.status == ucall_status_invalid_argument_k, "a zero byte in a device: {}",
                    ucall_status_name(outcome.status));
        ucall_server_free(server);
        network_interface.device_name = {};
        ucall_noise_key_t const key {1};
        network_interface.security = ucall_security_noise_kk_k;
        network_interface.noise_private_key = &key;
        ucall_server_init(&init);
        expect_true(outcome.status == ucall_status_invalid_argument_k, "KK without the initiator key: {}",
                    ucall_status_name(outcome.status));
        ucall_server_free(server);
    });
}

/** @p length letters, a mebibyte unless named, so a misplaced byte shows in the diff. */
static std::string lettered_body(std::size_t length = std::size_t {1} << 20) {
    std::string body(length, '\0');
    for (std::size_t i = 0; i != body.size(); ++i) body[i] = static_cast<char>('a' + i % 23);
    return body;
}

/** @p body framed in chunks of random lengths, one with an extension, and a trailer after them. */
static std::string chunked_body(std::string_view body, split_mix_generator_t& generator) {
    std::string wire;
    for (std::size_t offset = 0; offset != body.size();) {
        std::size_t const length = fu::min_of<std::size_t>(1 + generator.below(70000), body.size() - offset);
        wire += fmt::format("{:x}{}\r\n{}\r\n", length, offset ? "" : ";first=1", body.substr(offset, length));
        offset += length;
    }
    wire += "0\r\nX-Trailer: done\r\n\r\n";
    return wire;
}

/** Pulls @p request's streamed body to its end from this thread, counting the pulls it took. */
static std::string pull_body(fixture_t& fixture, ucall_received_http_request_t request, std::size_t& pulls) {
    std::string body;
    for (;;) {
        ucall_outcome_t outcome {};
        ucall_bytes_view_t data {};
        ucall_server_request_body_chunk_t pull {fixture.server, &outcome, request, &data};
        ucall_server_request_body_chunk(&pull);
        ucall_status_t const status = ucall_outcome_wait(&outcome);
        ++pulls;
        if (status != ucall_status_success_k) {
            expect_true(false, "pull {} ended with {}", pulls, ucall_status_name(status));
            return body;
        }
        if (!data.length) return body;
        body += text_view(data);
    }
}

/** Answers @p request with the length of what it received, once a streamed case pulled it all. */
static bool reply_length(fixture_t& fixture, ucall_received_http_request_t request, std::size_t length) {
    std::string const answer = fmt::format("{}", length);
    ucall_outcome_t outcome {};
    ucall_server_reply_content_t reply {fixture.server, &outcome, &request,          ucall_http_status_ok_k,
                                        nullptr,        0,        bytes_view(answer)};
    ucall_server_reply_content(&reply);
    return expect_true(outcome.status == ucall_status_success_k, "reply: {}", ucall_status_name(outcome.status));
}

/** Identity and chunked mebibyte bodies arrive through several pulls that add up to the bytes
 *  sent, a streamed request has no parts and no buffered body, and the reply reaches the peer. */
static void test_streamed_body(sweep_cell_t const& cell, split_mix_generator_t& generator) {
    fixture_t fixture {cell, {}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    std::string const body = lettered_body();
    for (std::string_view const framing : {"Content-Length", "Transfer-Encoding"}) {
        std::string const request =
            framing == "Content-Length"
                ? fmt::format("POST /stream HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n{}", body.size(), body)
                : fmt::format("POST /stream HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n{}",
                              chunked_body(body, generator));
        raw_client_t client;
        if (!expect_true(client.connect(fixture.address))) return;
        bool written = false;
        std::thread writer {
            [&] { written = client.write(byte_span(request), 65536, generator, steady_clock::now() + wait_limit_k); }};
        await_held_in_background(fixture, 1);
        auto* held = fixture.take_held();
        if (!held) {
            writer.join();
            fixture.stop();
            return;
        }
        expect_true(ucall_server_request_parts_count(fixture.server, held) == 0, "a streamed request had parts");
        ucall_outcome_t outcome {};
        ucall_bytes_view_t whole {};
        ucall_server_request_body_t buffered {fixture.server, &outcome, held, &whole};
        ucall_server_request_body(&buffered);
        expect_true(outcome.status == ucall_status_invalid_argument_k, "a streamed body read whole: {}",
                    ucall_status_name(outcome.status));
        std::size_t pulls = 0;
        std::string const received = pull_body(fixture, held, pulls);
        writer.join();
        expect_true(written, "the request was not written");
        expect_true(pulls > 1, "{} pulls took a mebibyte", pulls);
        expect_equal_bytes(byte_span(received), byte_span(body));
        reply_length(fixture, held, received.size());
        auto const response = read_response(client, 0);
        expect_true(response.status == 200 && response.body == fmt::format("{}", body.size()), "answered {} {}",
                    response.status, response.body);
    }
    fixture.stop();
}

/** The next completed call of the fixture's client alone, for cases whose server loops run in the
 *  background, or one with a timeout outcome once @c wait_limit_k passes. */
static ucall_completed_call_t client_wait(fixture_t& fixture) {
    steady_clock::time_point const deadline = steady_clock::now() + wait_limit_k;
    ucall_completed_call_t completed {};
    std::size_t count = 0;
    while (!count && steady_clock::now() < deadline) {
        ucall_outcome_t outcome {};
        ucall_client_take_completed_t take {fixture.client, &outcome, &completed, 1, &count, 1000};
        ucall_client_take_completed(&take);
    }
    if (!count) completed.outcome.status = ucall_status_timeout_k;
    return completed;
}

/** Over Noise XX, a mebibyte the library client sends arrives through pulls byte for byte, and a
 *  multipart body splits into its parts. */
static void test_streamed_body_noise(sweep_cell_t const& cell) {
    fixture_t fixture {{cell.backend, cell.cpu_class_ceiling, ucall_security_noise_xx_k}, {}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    std::string const body = lettered_body();
    std::string const stream_url = fmt::format("{}/stream", fixture.url);
    ucall_outcome_t outcome {};
    ucall_client_call_t call {};
    call.client = fixture.client;
    call.outcome = &outcome;
    call.url = bytes_view(stream_url);
    call.verb = ucall_verb_post_k;
    call.body = bytes_view(body);
    call.options.security = ucall_security_noise_xx_k;
    ucall_client_call(&call);
    expect_true(outcome.status == ucall_status_success_k);
    // The client stays on the thread that made it, as single-issuer rings need; pulls run apart.
    std::string received;
    std::thread puller {[&] {
        await_held_in_background(fixture, 1);
        auto* held = fixture.take_held();
        std::size_t pulls = 0;
        if (held) received = pull_body(fixture, held, pulls);
        if (held) reply_length(fixture, held, received.size());
    }};
    ucall_completed_call_t completed = client_wait(fixture);
    puller.join();
    expect_equal_bytes(byte_span(received), byte_span(body));
    expect_true(completed.outcome.status == ucall_status_success_k && completed.response, "{}",
                ucall_status_name(completed.outcome.status));
    if (completed.response) ucall_client_response_free(completed.response);
    std::string const parts_url = fmt::format("{}/parts", fixture.url);
    std::string_view const parts_body = "--zz\r\nContent-Disposition: form-data; name=\"k\"\r\n\r\nv\r\n--zz--";
    ucall_bytes_view_t const type = bytes_view("Content-Type: multipart/form-data; boundary=zz");
    call.url = bytes_view(parts_url);
    call.body = bytes_view(parts_body);
    call.headers = &type;
    call.headers_count = 1;
    ucall_client_call(&call);
    completed = client_wait(fixture);
    ucall_bytes_view_t answer {};
    if (completed.response) {
        ucall_client_response_body_t get {completed.response, &outcome, &answer};
        ucall_client_response_body(&get);
    }
    expect_true(text_view(answer) == "1;k==v;", "the parts answered `{}`", text_view(answer));
    if (completed.response) ucall_client_response_free(completed.response);
    fixture.stop();
}

/** A held stream whose bytes nobody pulls leaves another connection's hundred echoes unhindered. */
static void test_streamed_body_slow_puller(sweep_cell_t const& cell, split_mix_generator_t& generator) {
    fixture_t fixture {cell, {.connections = 2}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    std::string const body = lettered_body();
    std::string const request = fmt::format("POST /stream HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n{}",
                                            body.size(), body);
    raw_client_t slow, quick;
    if (!expect_true(slow.connect(fixture.address) && quick.connect(fixture.address))) return;
    bool written = false;
    std::thread writer {
        [&] { written = slow.write(byte_span(request), 65536, generator, steady_clock::now() + wait_limit_k); }};
    await_held_in_background(fixture, 1);
    auto* held = fixture.take_held();
    std::string_view const echo = "POST /echo/1 HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nhi";
    for (std::size_t i = 0; i != 100; ++i) {
        std::size_t const offset = quick.received.size();
        expect_true(::send(quick.descriptor, echo.data(), echo.size(), 0) == static_cast<ssize_t>(echo.size()));
        auto const response = read_response(quick, offset);
        if (response.status != 200 || response.body != "hi") {
            expect_true(false, "echo {} answered {} {}", i, response.status, response.body);
            break;
        }
    }
    std::size_t pulls = 0;
    std::string const received = held ? pull_body(fixture, held, pulls) : std::string {};
    writer.join();
    expect_true(written && received == body, "the held stream took {} of {} bytes", received.size(), body.size());
    if (held) reply_length(fixture, held, received.size());
    fixture.stop();
}

/** A pull on the request's polling thread with nothing decoded yet answers @c would_block at once
 *  and keeps no outcome, and the body still arrives through later pulls. */
static void test_body_chunk_would_block_on_polling_thread(sweep_cell_t const& cell, split_mix_generator_t& generator) {
    fixture_t fixture {cell, {}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    std::string const body = lettered_body();
    std::string const head = fmt::format("POST /stream/pull HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n",
                                         body.size());
    raw_client_t client;
    if (!expect_true(client.connect(fixture.address))) return;
    expect_true(::send(client.descriptor, head.data(), head.size(), 0) == static_cast<ssize_t>(head.size()));
    await_held_in_background(fixture, 1);
    auto* held = fixture.take_held();
    if (!held) {
        fixture.stop();
        return;
    }
    ucall_status_t const answered = fixture.polling_pull_status.load(std::memory_order_relaxed);
    expect_true(answered == ucall_status_would_block_k, "the polling-thread pull answered {}",
                ucall_status_name(answered));
    bool written = false;
    std::thread writer {
        [&] { written = client.write(byte_span(body), 65536, generator, steady_clock::now() + wait_limit_k); }};
    std::size_t pulls = 0;
    std::string const received = pull_body(fixture, held, pulls);
    writer.join();
    expect_true(written, "the body was not written");
    expect_equal_bytes(byte_span(received), byte_span(body));
    reply_length(fixture, held, received.size());
    auto const response = read_response(client, 0);
    expect_true(response.status == 200 && response.body == fmt::format("{}", body.size()), "answered {} {}",
                response.status, response.body);
    fixture.stop();
}

/** A request pipelined behind a streamed body reaches its route only once the body was pulled
 *  through, and a reply sent before any pull still lets the request behind it through. */
static void test_streamed_body_barrier(sweep_cell_t const& cell, split_mix_generator_t& generator) {
    fixture_t fixture {cell, {.pipelined_requests = 2}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    std::string const body = lettered_body();
    std::string const request = fmt::format(
        "POST /stream HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n{}GET /echo/1 HTTP/1.1\r\nHost: a\r\n\r\n",
        body.size(), body);
    for (std::string_view const order : {"pull first", "reply first"}) {
        std::size_t const dispatched = fixture.dispatched.load();
        raw_client_t client;
        if (!expect_true(client.connect(fixture.address))) return;
        bool written = false;
        std::thread writer {
            [&] { written = client.write(byte_span(request), 65536, generator, steady_clock::now() + wait_limit_k); }};
        await_held_in_background(fixture, 1);
        auto* held = fixture.take_held();
        std::this_thread::sleep_for(20ms);
        expect_true(fixture.dispatched.load() == dispatched, "a request behind the stream was dispatched");
        std::size_t pulls = 0;
        if (held && order == "pull first") {
            expect_true(pull_body(fixture, held, pulls) == body, "the body arrived altered");
            reply_length(fixture, held, body.size());
        }
        else if (held) reply_length(fixture, held, 0);
        writer.join();
        expect_true(written, "the requests were not written");
        auto const first = read_response(client, 0);
        auto const second = read_response(client, first.length);
        expect_true(first.status == 200 && second.status == 200, "answered {} and {}", first.status, second.status);
        expect_true(fixture.dispatched.load() == dispatched + 1, "the request behind the stream was not served");
    }
    fixture.stop();
}

/** Takes the oldest request the @c /gate and @c /stream routes hold, once one waits. */
static ucall_received_http_request_t take_oldest_held(fixture_t& fixture) {
    if (!spin_until([&] { return fixture.held_count() != 0; })) return nullptr;
    std::lock_guard lock {fixture.held_mutex};
    ucall_received_http_request_t const held = fixture.held.front();
    fixture.held.erase(fixture.held.begin());
    return held;
}

/** Writes the head of a @p body_bytes upload to @p target, and waits for the loop to have asked
 *  for the body, which then lands in place. Only a 6.18 stream could take body bytes before that
 *  receive, and it asks by cancelling the stream, which the loop counts; the other queues hold no
 *  receive between the head's and the body's. */
static bool send_upload_head(fixture_t& fixture, raw_client_t& client, std::string_view target,
                             std::size_t body_bytes) {
    std::string const head = fmt::format("PUT {} HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n", target,
                                         body_bytes);
    ucall_event_loop_statistics_t const before = loop_statistics(fixture);
    bool const streams = fixture.resolved.backend == ucall_io_backend_linux_uring618_k;
    if (!expect_true(::send(client.descriptor, head.data(), head.size(), 0) == static_cast<ssize_t>(head.size())))
        return false;
    return expect_true(spin_until([&] {
                           ucall_event_loop_statistics_t const now = loop_statistics(fixture);
                           return now.bytes_received >= before.bytes_received + head.size() &&
                                  (!streams || now.cancellations > before.cancellations);
                       }),
                       "the loop never asked for the body of {}", target);
}

/** An upload whose head arrived before its body lands in place: buffered, streamed, and streamed
 *  under a request cap a sixteenth of the body, whose pulls each take at most the cap. The body
 *  reaches the request byte for byte, and once two uploads on the connection grew the buffers the
 *  request and its exchange trade, the loop copies no more than the reply and the last run of the
 *  body shorter than a page, which a ring copies out of its pool. Other queues double a room a
 *  receive filled, moving what it held, which stays short of the body. */
static void test_upload_in_place(sweep_cell_t const& cell) {
    split_mix_generator_t generator {case_stream_key()};
    std::string const body = lettered_body();
    struct upload_t {
        std::string_view target;
        std::size_t max_request_bytes;
    };
    for (upload_t const upload :
         {upload_t {"/gate", 0}, upload_t {"/stream", 0}, upload_t {"/stream", body.size() / 16}}) {
        fixture_t fixture {cell, {.max_request_bytes = upload.max_request_bytes}};
        if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status)))
            return;
        fixture.serve_in_background();
        raw_client_t client;
        if (!expect_true(client.connect(fixture.address))) return;
        std::size_t const warming = 2;
        bool const in_place = fixture.resolved.backend == ucall_io_backend_linux_uring612_k ||
                              fixture.resolved.backend == ucall_io_backend_linux_uring618_k;
        for (std::size_t round = 0, offset = 0; round != warming + 1; ++round) {
            if (!send_upload_head(fixture, client, upload.target, body.size())) break;
            ucall_event_loop_statistics_t const before = loop_statistics(fixture);
            bool written = false;
            std::thread writer {
                [&] { written = client.write(byte_span(body), 65536, generator, steady_clock::now() + wait_limit_k); }};
            auto* held = take_oldest_held(fixture);
            std::string received;
            std::size_t pulls = 0;
            if (held && upload.target == "/stream") received = pull_body(fixture, held, pulls);
            else if (held) {
                ucall_outcome_t outcome {};
                ucall_bytes_view_t whole {};
                ucall_server_request_body_t buffered {fixture.server, &outcome, held, &whole};
                ucall_server_request_body(&buffered);
                received = text_view(whole);
            }
            writer.join();
            expect_true(written, "the body of {} was not written", upload.target);
            expect_equal_bytes(byte_span(received), byte_span(body));
            if (upload.max_request_bytes)
                expect_true(pulls > body.size() / upload.max_request_bytes,
                            "{} pulls took {} bytes under a {}-byte cap", pulls, body.size(), upload.max_request_bytes);
            if (held) reply_length(fixture, held, received.size());
            auto const response = read_response(client, offset);
            offset += response.length;
            if (!expect_true(response.status == 200 && response.body == fmt::format("{}", body.size()),
                             "{} answered {} {}", upload.target, response.status, response.body))
                break;
            // The reply's copy is counted once its send completes, which can trail the peer's read.
            std::uint64_t copied = 0;
            spin_until([&] {
                copied = loop_statistics(fixture).bytes_copied - before.bytes_copied;
                return copied >= response.body.size();
            });
            if (round == warming)
                expect_true(copied <= response.length + util::page_size() + (in_place ? 0 : body.size()),
                            "{} copied {} bytes for a {}-byte upload and a {}-byte reply", upload.target, copied,
                            body.size(), response.length);
        }
        fixture.stop();
    }
}

/** A streamed upload whose head and body are written at once, as most clients send them, reaches
 *  its pulls byte for byte, and once two uploads warmed the connection the loop copies each byte a
 *  ring's pool took at most once: a pull takes a chunk where the pool slice holding it landed,
 *  behind its head, and only a slice the pool cannot spare is copied. Other queues land it
 *  uncopied, and double a room a receive filled, moving what it held, short of the body. */
static void test_upload_with_head(sweep_cell_t const& cell) {
    split_mix_generator_t generator {case_stream_key()};
    std::string const body = lettered_body();
    std::string const wire = fmt::format("PUT /stream HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n{}", body.size(),
                                         body);
    fixture_t fixture {cell, {}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    raw_client_t client;
    if (!expect_true(client.connect(fixture.address))) return;
    bool const pooled = fixture.resolved.backend == ucall_io_backend_linux_uring612_k ||
                        fixture.resolved.backend == ucall_io_backend_linux_uring618_k;
    std::size_t const warming = 2;
    for (std::size_t round = 0, offset = 0; round != warming + 1; ++round) {
        ucall_event_loop_statistics_t const before = loop_statistics(fixture);
        bool written = false;
        std::thread writer {[&] {
            written = client.write(byte_span(wire), wire.size(), generator, steady_clock::now() + wait_limit_k);
        }};
        auto* held = take_oldest_held(fixture);
        std::size_t pulls = 0;
        std::string const received = held ? pull_body(fixture, held, pulls) : std::string {};
        writer.join();
        expect_true(written && received == body, "{} of {} bytes pulled", received.size(), body.size());
        if (held) reply_length(fixture, held, received.size());
        auto const response = read_response(client, offset);
        offset += response.length;
        if (!expect_true(response.status == 200, "answered {}", response.status)) break;
        std::uint64_t copied = 0;
        spin_until([&] {
            copied = loop_statistics(fixture).bytes_copied - before.bytes_copied;
            return copied >= response.body.size();
        });
        if (round == warming)
            expect_true(copied <= response.length + util::page_size() + (pooled ? wire.size() : body.size()),
                        "{} copied for a {}-byte upload written whole and a {}-byte reply", copied, wire.size(),
                        response.length);
    }
    fixture.stop();
}

/** One pull of @p request, answering its status and the view it handed out in @p data. */
static ucall_status_t pull_view(fixture_t& fixture, ucall_received_http_request_t request, std::string_view& data) {
    ucall_outcome_t outcome {};
    ucall_bytes_view_t view {};
    ucall_server_request_body_chunk_t pull {fixture.server, &outcome, request, &view};
    ucall_server_request_body_chunk(&pull);
    ucall_status_t const status = ucall_outcome_wait(&outcome);
    data = {reinterpret_cast<char const*>(view.data), view.length};
    return status;
}

/** A pulled chunk, which a ring may hand out where its pool received it, keeps its bytes until the
 *  next pull, while later body bytes arrive and wait as the next chunk. */
static void test_pulled_view_outlives_arrivals(sweep_cell_t const& cell) {
    split_mix_generator_t generator {case_stream_key()};
    std::string const body = lettered_body(2);
    std::string_view const first = std::string_view {body}.substr(0, 1);
    std::string_view const second = std::string_view {body}.substr(1);
    fixture_t fixture {cell, {}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    raw_client_t client;
    if (!expect_true(client.connect(fixture.address))) return;
    std::string const head = fmt::format("PUT /stream HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n", body.size());
    std::string const opening = head + std::string {first};
    if (!expect_true(client.write(byte_span(opening), opening.size(), generator, steady_clock::now() + wait_limit_k)))
        return;
    auto* held = take_oldest_held(fixture);
    if (!expect_true(held != nullptr, "the stream was not held")) return;
    std::string_view view;
    ucall_status_t status = pull_view(fixture, held, view);
    std::string const pulled {view};
    if (!expect_true(status == ucall_status_success_k && !pulled.empty() && first.starts_with(pulled),
                     "the first pull answered {} with {} bytes", ucall_status_name(status), pulled.size()))
        return;
    // The rest arrives behind the view while the application still reads it.
    auto const stats = loop_statistics(fixture);
    std::uint64_t const received = stats.bytes_received;
    if (!expect_true(client.write(byte_span(second), second.size(), generator, steady_clock::now() + wait_limit_k)))
        return;
    if (stats.receive_pool_buffers != 0) {
        auto const deadline = steady_clock::now() + wait_limit_k;
        while (loop_statistics(fixture).bytes_received <= received && steady_clock::now() < deadline)
            std::this_thread::yield();
        expect_true(loop_statistics(fixture).bytes_received > received,
                    "the second write never arrived behind the view");
    }
    expect_true(view == pulled, "a pulled view changed before the next pull");
    std::string rest;
    std::size_t pulls = 0;
    rest = pull_body(fixture, held, pulls);
    expect_true(pulled + rest == body, "{} and {} bytes pulled of {}", pulled.size(), rest.size(), body.size());
    reply_length(fixture, held, body.size());
    expect_true(read_response(client, 0).status == 200, "the upload was not answered");
    fixture.stop();
}

/** Streams whose applications hold a pulled chunk and pull no further never starve the loop's
 *  other connections: a ring keeps a slice of its pool as a chunk only while the pool spares a
 *  buffer for the kernel, and copies it out otherwise. Twice as many holders as the pool has
 *  buffers and one more each send a buffer's worth whole before their streams are held, so their
 *  views would pin more than the pool holds: the pool must refuse some, while one more
 *  connection's calls go on. */
static void test_held_views_spare_the_pool(sweep_cell_t const& cell) {
    // Twice as many holders as a loop's pool has buffers and one more, as a holder's buffer's
    // worth may straddle two buffers, and a connection beside them; without a pool, one.
    std::size_t holders = 1;
    {
        fixture_t probe {cell, {}};
        if (!expect_true(probe.status == ucall_status_success_k, "probe: {}", ucall_status_name(probe.status))) return;
        holders += 2 * loop_statistics(probe).receive_pool_buffers;
    }
    std::size_t const connections = holders + 1;
    fixture_t fixture {cell, {.connections = connections}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    ucall_event_loop_statistics_t const pool = loop_statistics(fixture);
    bool const ring = pool.receive_pool_buffers != 0;
    // A holder sends a buffer's worth whole, head and body, so it lands in the pool unpaused.
    std::size_t const lead = ring ? pool.receive_pool_buffer_bytes : std::size_t {1} << 20;
    auto const head = [](std::size_t body) {
        return fmt::format("PUT /stream HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n", body);
    };
    // A shorter length can take a digit off the head, which the body then gains back.
    std::size_t body = lead - head(lead).size();
    body += lead - head(body).size() - body;
    std::string const upload = head(body) + lettered_body(body);
    if (!expect_true(!ring || 2 * pool.receive_pool_buffers + 1 == holders, "{} buffers for {} holders",
                     pool.receive_pool_buffers, holders))
        return;
    // Every upload is on its way before the loop reads, so each first receive takes a buffer's
    // worth rather than whatever a busy host delivered first.
    std::vector<raw_client_t> streams(holders);
    std::vector<std::thread> writers;
    for (auto& stream : streams) {
        if (!expect_true(stream.connect(fixture.address))) break;
        // A loop pausing a held stream may stop reading before a large upload is in.
        writers.emplace_back([&stream, &upload] {
            [[maybe_unused]] ssize_t const sent = ::send(stream.descriptor, upload.data(), upload.size(), 0);
        });
    }
    fixture.serve_in_background();
    std::vector<ucall_received_http_request_t> held;
    for (std::size_t holder = 0; holder != writers.size(); ++holder) {
        auto* request = take_oldest_held(fixture);
        if (!expect_true(request != nullptr, "stream {} was not held", held.size())) break;
        std::string_view view;
        ucall_status_t const status = pull_view(fixture, request, view);
        expect_true(status == ucall_status_success_k && !view.empty(), "stream {} first pulled {}", held.size(),
                    ucall_status_name(status));
        held.push_back(request);
    }
    std::uint64_t const refused = loop_statistics(fixture).receive_slices_refused;
    expect_true(!ring || refused, "{} views held over {} buffers of {} bytes and the pool refused no slice",
                held.size(), pool.receive_pool_buffers, pool.receive_pool_buffer_bytes);
    raw_client_t quick;
    if (expect_true(quick.connect(fixture.address))) {
        std::string_view const echo = "POST /echo/1 HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nhi";
        for (std::size_t index = 0; index != holders; ++index) {
            std::size_t const offset = quick.received.size();
            expect_true(::send(quick.descriptor, echo.data(), echo.size(), 0) == static_cast<ssize_t>(echo.size()));
            auto const response = read_response(quick, offset);
            if (!expect_true(response.status == 200 && response.body == "hi",
                             "echo {} beside {} held views answered {}", index, held.size(), response.status))
                break;
        }
    }
    for (auto* request : held) {
        std::size_t pulls = 0;
        std::string const rest = pull_body(fixture, request, pulls);
        reply_length(fixture, request, rest.size());
    }
    for (auto& writer : writers) writer.join();
    fixture.stop();
}

/** A buffered request pipelined behind a streamed body, framed by length or in chunks, is answered
 *  as soon as the body before it was pulled, even when one receive took the end of that body and
 *  the whole request behind it: a body shorter than a page arrives after its head, which then
 *  waits for it, so the receive taking both lands in the pool rather than in place. */
static void test_buffered_behind_streamed(sweep_cell_t const& cell) {
    split_mix_generator_t generator {case_stream_key()};
    std::string_view const body = "hello";
    for (std::string_view const behind :
         {"POST /echo/1 HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nhi",
          "POST /echo/1 HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n"}) {
        fixture_t fixture {cell, {.pipelined_requests = 2}};
        if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status)))
            return;
        fixture.serve_in_background();
        raw_client_t client;
        std::string const head = fmt::format("PUT /stream HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n",
                                             body.size());
        if (!expect_true(client.connect(fixture.address) &&
                         client.write(byte_span(head), head.size(), generator, steady_clock::now() + wait_limit_k)))
            return;
        auto* held = take_oldest_held(fixture);
        if (!expect_true(held != nullptr, "the stream was not held")) return;
        std::string const rest = std::string {body} + std::string {behind};
        ucall_event_loop_statistics_t const before = loop_statistics(fixture);
        if (!expect_true(client.write(byte_span(rest), rest.size(), generator, steady_clock::now() + wait_limit_k)))
            return;
        std::size_t pulls = 0;
        std::string const received = pull_body(fixture, held, pulls);
        reply_length(fixture, held, received.size());
        expect_true(received == body, "the stream pulled {:?}", received);
        // Both answers leave within the pass that pulled the body, well before the loop's linger
        // timer, the next thing that would step a stalled connection again.
        auto const deadline = steady_clock::now() + std::chrono::microseconds {linger_microseconds_k / 2};
        while (
            parse_response(std::string_view {client.received}.substr(parse_response(client.received).length)).length ==
                0 &&
            client.read(client.received.size() + 1, deadline) == read_end_t::filled_k) {}
        auto const first = parse_response(client.received);
        auto const second = parse_response(std::string_view {client.received}.substr(first.length));
        expect_true(first.status == 200 && second.status == 200 && second.body == "hi",
                    "answered {} and {} {:?} behind a streamed body", first.status, second.status, second.body);
        // A ring holds the slice the rest landed in: the body is pulled where it landed, the
        // request behind it moves once to start `input`, its exchange takes it whole, and the two
        // replies copy into their segments. A copy of the slice into `input` would add the body
        // and the request a second time.
        std::size_t const replied = first.length + second.length;
        std::uint64_t copied = 0;
        spin_until([&] {
            copied = loop_statistics(fixture).bytes_copied - before.bytes_copied;
            return copied >= behind.size() + first.body.size() + second.body.size();
        });
        bool const ring = fixture.resolved.backend == ucall_io_backend_linux_uring612_k ||
                          fixture.resolved.backend == ucall_io_backend_linux_uring618_k;
        expect_true(!ring || copied <= behind.size() + replied,
                    "{} bytes copied for a {}-byte body, {} behind it and {} replied", copied, body.size(),
                    behind.size(), replied);
        fixture.stop();
    }
}

/** Pulls @p request until @p wanted bytes arrived or a pull failed, answering the last status. */
static ucall_status_t pull_until(fixture_t& fixture, ucall_received_http_request_t request, std::size_t wanted,
                                 std::string& received) {
    ucall_status_t status = ucall_status_success_k;
    while (received.size() < wanted && status == ucall_status_success_k) {
        ucall_outcome_t outcome {};
        ucall_bytes_view_t data {};
        ucall_server_request_body_chunk_t pull {fixture.server, &outcome, request, &data};
        ucall_server_request_body_chunk(&pull);
        status = ucall_outcome_wait(&outcome);
        received += text_view(data);
    }
    return status;
}

/** A streamed body landing in place, cut after its first half: a peer leaving ends the next pull
 *  with @c ucall_status_connection_closed_k, a drain lets the second half land and the reply leave,
 *  and a stop cutting the loop ends the pull as the peer's leaving does. */
static void test_upload_in_place_cut(sweep_cell_t const& cell) {
    split_mix_generator_t generator {case_stream_key()};
    std::string const body = lettered_body();
    std::string_view const first = std::string_view {body}.substr(0, body.size() / 2);
    std::string_view const second = std::string_view {body}.substr(first.size());
    for (std::string_view const cut : {"peer leaves", "server drains", "server cuts"}) {
        fixture_t fixture {cell, {}};
        if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status)))
            return;
        fixture.serve_in_background();
        raw_client_t client;
        if (!expect_true(client.connect(fixture.address)) || !send_upload_head(fixture, client, "/stream", body.size()))
            return;
        auto* held = take_oldest_held(fixture);
        if (!expect_true(held != nullptr, "the stream was not held")) return;
        bool written = false;
        std::thread writer {
            [&] { written = client.write(byte_span(first), 65536, generator, steady_clock::now() + wait_limit_k); }};
        std::string received;
        ucall_status_t status = pull_until(fixture, held, first.size(), received);
        // A pull that failed stops the loop reading, so the writer is freed by the close.
        if (received.size() != first.size()) client.close();
        writer.join();
        expect_true(written && status == ucall_status_success_k && received == first,
                    "{}: {} of {} bytes pulled, then {}", cut, received.size(), first.size(),
                    ucall_status_name(status));
        if (cut == "server drains") {
            ucall_server_stop(fixture.server);
            // The loop reads only as far as pulls ask, so the rest is written while pulled.
            bool rest_written = false;
            std::thread rest {[&] {
                rest_written = client.write(byte_span(second), 65536, generator, steady_clock::now() + wait_limit_k);
            }};
            status = pull_until(fixture, held, body.size(), received);
            rest.join();
            expect_true(rest_written, "a draining server stopped reading the body");
            expect_true(status == ucall_status_success_k && received == body, "{}: {} of {} bytes pulled, then {}", cut,
                        received.size(), body.size(), ucall_status_name(status));
            reply_length(fixture, held, received.size());
            auto const response = read_response(client, 0);
            expect_true(response.status == 200, "{}: answered {}", cut, response.status);
            fixture.stop();
            continue;
        }
        if (cut == "peer leaves") client.close();
        // The first stop drains, and the second cuts what the drain still waits for.
        else {
            ucall_server_stop(fixture.server);
            fixture.stop();
        }
        std::string past;
        status = pull_until(fixture, held, 1, past);
        expect_true(status == ucall_status_connection_closed_k && past.empty(),
                    "{}: the pull past the cut ended with {}", cut, ucall_status_name(status));
        // A reply to a peer that left reports its leaving, and lets a drain finish.
        ucall_outcome_t outcome {};
        ucall_server_reply_content_t reply {fixture.server, &outcome, &held, ucall_http_status_ok_k, nullptr, 0, {}};
        if (cut == "peer leaves") ucall_server_reply_content(&reply);
        fixture.stop();
    }
}

/** Small calls are copied at most once each, as a ring takes them out of its pool, and the loop
 *  copies nothing more than their replies; other queues land them in their exchanges uncopied. */
static void test_small_calls_copied_once(sweep_cell_t const& cell) {
    fixture_t fixture {cell, {}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    raw_client_t client;
    if (!expect_true(client.connect(fixture.address))) return;
    std::string_view const call = "POST /echo/1 HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nhi";
    auto exchange_once = [&] {
        std::size_t const offset = client.received.size();
        expect_true(::send(client.descriptor, call.data(), call.size(), 0) == static_cast<ssize_t>(call.size()));
        return read_response(client, offset);
    };
    // The first call sizes the connection's buffers.
    exchange_once();
    ucall_event_loop_statistics_t const before = loop_statistics(fixture);
    std::size_t const calls = scaled_iterations(100);
    std::size_t replied = 0;
    for (std::size_t index = 0; index != calls; ++index) {
        auto const response = exchange_once();
        if (!expect_true(response.status == 200 && response.body == "hi", "call {} answered {}", index,
                         response.status))
            break;
        replied += response.length;
    }
    ucall_io_backend_t const backend = fixture.resolved.backend;
    bool const pooled = backend == ucall_io_backend_linux_uring612_k || backend == ucall_io_backend_linux_uring618_k ||
                        backend == ucall_io_backend_windows_rio_k;
    std::uint64_t copied = 0;
    std::uint64_t const limit = replied + (pooled ? calls * call.size() : 0);
    // Each reply's copy is counted once its send completes, which can trail the peer's read.
    spin_until([&] {
        ucall_event_loop_statistics_t const now = loop_statistics(fixture);
        copied = now.bytes_copied - before.bytes_copied;
        return now.bytes_sent - before.bytes_sent >= replied && copied >= calls * std::string_view {"hi"}.size();
    });
    expect_true(copied <= limit, "{} bytes copied for {} calls of {} bytes and {} reply bytes", copied, calls,
                call.size(), replied);
    fixture.stop();
}

/** Uploads pipelined back to back on one connection stream through pulls whole and in order, and
 *  the bytes queued behind each body never move per body: copies, every move of a buffer included,
 *  stay a few times what arrived, however many uploads wait behind the one being pulled. The
 *  server reads sixteen requests ahead, as deep as the client cases pipeline, and four times as
 *  many uploads are written at once, so most wait behind that depth as well. */
static void test_streamed_body_pipelined(sweep_cell_t const& cell) {
    split_mix_generator_t generator {case_stream_key()};
    std::string const body = lettered_body();
    std::size_t const depth = 16, uploads = scaled_iterations(4 * depth);
    fixture_t fixture {cell, {.pipelined_requests = depth}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    std::string wire;
    for (std::size_t upload = 0; upload != uploads; ++upload)
        wire += fmt::format("PUT /stream HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n{}", body.size(), body);
    raw_client_t client;
    if (!expect_true(client.connect(fixture.address))) return;
    ucall_event_loop_statistics_t const before = loop_statistics(fixture);
    bool written = false;
    std::thread writer {
        [&] { written = client.write(byte_span(wire), wire.size(), generator, steady_clock::now() + wait_limit_k); }};
    std::size_t pulled = 0;
    for (; pulled != uploads; ++pulled) {
        // A body that arrived whole ends before its pulls, so the uploads behind it may wait too.
        auto* held = take_oldest_held(fixture);
        if (!held) break;
        std::size_t pulls = 0;
        std::string const received = pull_body(fixture, held, pulls);
        if (!expect_true(received == body, "upload {} arrived as {} bytes", pulled, received.size())) break;
        reply_length(fixture, held, received.size());
    }
    writer.join();
    expect_true(written && pulled == uploads, "{} of {} uploads pulled", pulled, uploads);
    for (std::size_t answered = 0, offset = 0; answered != pulled; ++answered) {
        auto const response = read_response(client, offset);
        if (!expect_true(response.status == 200 && response.body == fmt::format("{}", body.size()),
                         "upload {} answered {} {}", answered, response.status, response.body))
            break;
        offset += response.length;
    }
    ucall_event_loop_statistics_t const after = loop_statistics(fixture);
    // A ring's pool copies what it took, a 6.18 backlog once more, a body sharing its receive with
    // those behind it is copied out once, and buffers doubling as bytes arrive move less than that.
    ucall_io_backend_t const backend = fixture.resolved.backend;
    std::uint64_t const pool_copies = backend == ucall_io_backend_linux_uring618_k ? 2
                                      : backend == ucall_io_backend_linux_uring612_k ||
                                              backend == ucall_io_backend_windows_rio_k
                                          ? 1
                                          : 0;
    std::uint64_t const copied = after.bytes_copied - before.bytes_copied;
    expect_true(copied <= (pool_copies + 2) * wire.size(), "{} bytes copied for {} pipelined bytes", copied,
                wire.size());
    fixture.stop();
}

/** A chunk size that is not hexadecimal ends the waiting pull as malformed and the stream. */
static void test_streamed_body_malformed(sweep_cell_t const& cell) {
    fixture_t fixture {cell, {}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    raw_client_t client;
    if (!expect_true(client.connect(fixture.address))) return;
    std::string_view const request =
        "POST /stream HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\nzz\r\n";
    expect_true(::send(client.descriptor, request.data(), request.size(), 0) == static_cast<ssize_t>(request.size()));
    await_held_in_background(fixture, 1);
    auto* held = fixture.take_held();
    ucall_status_t status = ucall_status_success_k;
    for (std::size_t pulls = 0; held && status == ucall_status_success_k && pulls != 3; ++pulls) {
        ucall_outcome_t outcome {};
        ucall_bytes_view_t data {};
        ucall_server_request_body_chunk_t pull {fixture.server, &outcome, held, &data};
        ucall_server_request_body_chunk(&pull);
        status = ucall_outcome_wait(&outcome);
    }
    expect_true(status == ucall_status_malformed_k, "the bad chunk ended the pull with {}", ucall_status_name(status));
    expect_true(client.read_until_close(steady_clock::now() + wait_limit_k) == read_end_t::closed_k,
                "the connection stayed open");
    fixture.stop();
}

/** A chunk-size line that never ends ends the waiting pull with @c ucall_status_overflow_k once it
 *  passes the request cap, and the connection closes, rather than buffering without bound. */
static void test_streamed_chunk_line_bounded(sweep_cell_t const& cell, split_mix_generator_t& generator) {
    fixture_t fixture {cell, {.max_request_bytes = 64 * 1024}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    std::string const request = fmt::format(
        "POST /stream HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n1;{}", std::string(256 * 1024, 'e'));
    raw_client_t client;
    if (!expect_true(client.connect(fixture.address))) return;
    std::thread writer {[&] {
        [[maybe_unused]] bool const written = client.write(byte_span(request), 65536, generator,
                                                           steady_clock::now() + wait_limit_k);
    }};
    await_held_in_background(fixture, 1);
    auto* held = fixture.take_held();
    if (held) {
        ucall_outcome_t outcome {};
        ucall_bytes_view_t data {};
        ucall_server_request_body_chunk_t pull {fixture.server, &outcome, held, &data};
        ucall_server_request_body_chunk(&pull);
        ucall_status_t const status = await_outcome(fixture, outcome);
        expect_true(status == ucall_status_overflow_k, "the endless size line ended the pull with {}",
                    ucall_status_name(status));
        auto const end = client.read_until_close(steady_clock::now() + wait_limit_k);
        expect_true(end == read_end_t::closed_k || end == read_end_t::failed_k, "the connection ended as {}",
                    static_cast<int>(end));
        // The connection is gone, so the reply only releases the request.
        ucall_server_reply_content_t reply {fixture.server, &outcome, &held, ucall_http_status_ok_k, nullptr, 0, {}};
        ucall_server_reply_content(&reply);
    }
    writer.join();
    client.close();
    fixture.stop();
}

/** A client expecting <tt>100-continue</tt> is told to send at once for a buffered body, and for a
 *  streamed one only once its handler pulls, after which the body arrives as usual. */
static void test_expect_continue(sweep_cell_t const& cell, split_mix_generator_t& generator) {
    fixture_t fixture {cell, {}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    std::string_view const interim = "HTTP/1.1 100 Continue\r\n\r\n";
    auto send = [&](raw_client_t& client, std::string_view bytes) {
        expect_true(client.write(byte_span(bytes), 0, generator, steady_clock::now() + wait_limit_k));
    };
    auto await_interim = [&](raw_client_t& client) {
        auto const end = client.read(interim.size(), steady_clock::now() + 500ms);
        expect_true(end == read_end_t::filled_k && client.received == interim, "awaited the 100 as {}: {:?}",
                    static_cast<int>(end), client.received);
    };
    {
        raw_client_t client;
        if (!expect_true(client.connect(fixture.address))) return;
        send(client, "POST /echo/1 HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n");
        await_interim(client);
        send(client, "hello");
        auto const response = read_response(client, interim.size());
        expect_true(response.status == 200 && response.body == "hello", "answered {} {}", response.status,
                    response.body);
    }
    {
        raw_client_t client;
        if (!expect_true(client.connect(fixture.address))) return;
        send(client, "POST /stream HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n");
        await_held_in_background(fixture, 1);
        auto* held = fixture.take_held();
        if (!expect_true(held)) return;
        expect_true(client.read(1, steady_clock::now() + 200ms) == read_end_t::timed_out_k,
                    "the 100 left before any pull: {:?}", client.received);
        ucall_outcome_t pulled {};
        ucall_bytes_view_t data {};
        ucall_server_request_body_chunk_t pull {fixture.server, &pulled, held, &data};
        ucall_server_request_body_chunk(&pull);
        await_interim(client);
        send(client, "hello");
        expect_true(ucall_outcome_wait(&pulled) == ucall_status_success_k, "the pull ended with {}",
                    ucall_status_name(pulled.status));
        std::string body {text_view(data)};
        std::size_t pulls = 1;
        body += pull_body(fixture, held, pulls);
        expect_true(body == "hello", "the stream pulled {:?}", body);
        reply_length(fixture, held, body.size());
        auto const response = read_response(client, interim.size());
        expect_true(response.status == 200 && response.body == "5", "answered {} {}", response.status, response.body);
    }
    fixture.stop();
}

/** Bodies past the request cap get 413 and an orderly close, framed by length or in chunks, and so
 *  does a head past it; the resolved configuration reports the cap. */
static void test_oversized_request_refused(sweep_cell_t const& cell, split_mix_generator_t& generator) {
    std::size_t const cap = 64 * 1024;
    fixture_t fixture {cell, {.max_request_bytes = cap}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    expect_true(fixture.resolved.interfaces[0].max_request_bytes == cap, "resolved a cap of {}",
                fixture.resolved.interfaces[0].max_request_bytes);
    fixture.serve_in_background();
    std::string const body(2 * cap, 'b');
    std::string const field(cap, 'h');
    std::string const requests[] {
        fmt::format("POST /echo/1 HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n{}", body.size(), body),
        fmt::format("POST /echo/1 HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n{}",
                    chunked_body(body, generator)),
        fmt::format("GET /echo/1 HTTP/1.1\r\nHost: a\r\nX-Long: {}\r\n\r\n", field),
    };
    for (std::string const& request : requests) {
        raw_client_t client;
        if (!expect_true(client.connect(fixture.address))) return;
        bool written = false;
        std::thread writer {
            [&] { written = client.write(byte_span(request), 65536, generator, steady_clock::now() + wait_limit_k); }};
        auto const response = read_response(client, 0);
        expect_true(response.status == 413, "answered {}", response.status);
        expect_true(client.read_until_close(steady_clock::now() + wait_limit_k) == read_end_t::closed_k,
                    "the refusal did not end in an orderly close");
        writer.join();
    }
    // A cap of zero takes what the kernel grants, which a mebibyte echo needs on stock settings.
    fixture_t derived {cell, {}};
    if (!expect_true(derived.status == ucall_status_success_k, "setup: {}", ucall_status_name(derived.status))) return;
    expect_true(derived.resolved.interfaces[0].max_request_bytes > 0, "no cap was derived");
    fixture.stop();
}

/** Parts split on the boundary only where a delimiter line starts, keep quoted names whole, may be
 *  empty or headerless, and a body missing its closing delimiter answers as malformed. */
static void test_multipart_parts(sweep_cell_t const& cell) {
    fixture_t fixture {cell, {}};
    if (!expect_true(fixture.status == ucall_status_success_k, "setup: {}", ucall_status_name(fixture.status))) return;
    fixture.serve_in_background();
    struct row_t {
        std::string_view name, type, body, expected;
    };
    row_t const rows[] {
        {"quoted boundary", "multipart/form-data; boundary=\"b-1\"",
         "--b-1\r\nContent-Disposition: form-data; name=\"a;b\"\r\nContent-Type: text/plain\r\n\r\nx--b-1y\r\n" //
         "--b-1\r\nContent-Disposition: form-data; name=empty\r\n\r\n\r\n--b-1\r\n\r\nheaderless\r\n--b-1--\r\n",
         "3;a;b=text/plain=x--b-1y;empty==;==headerless;"},
        {"preamble and padding", "Multipart/Form-Data; charset=utf-8; boundary=zz",
         "preamble\r\n--zz  \r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nv\r\n--zz--epilogue", "1;f==v;"},
        {"no closing delimiter", "multipart/form-data; boundary=q",
         "--q\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nv\r\n", "0;malformed;"},
        {"not multipart", "application/json", "{}", "0;malformed;"},
    };
    raw_client_t client;
    if (!expect_true(client.connect(fixture.address))) return;
    for (auto const& row : rows) {
        std::string const request = fmt::format(
            "POST /parts HTTP/1.1\r\nHost: a\r\nContent-Type: {}\r\nContent-Length: {}\r\n\r\n{}", row.type,
            row.body.size(), row.body);
        std::size_t const offset = client.received.size();
        expect_true(::send(client.descriptor, request.data(), request.size(), 0) ==
                    static_cast<ssize_t>(request.size()));
        auto const response = read_response(client, offset);
        expect_true(response.status == 200 && response.body == row.expected, "{} answered {} `{}`", row.name,
                    response.status, response.body);
    }
    fixture.stop();
}

#endif // UCALL_OS_POSIX_
#pragma endregion Request Bodies

void test_exchanges_cell(sweep_cell_t const& cell, split_mix_generator_t& generator) {
    test_exchanges(cell);
    test_echo_completions(cell);
    test_pipelined_calls(cell);
    test_reply_vectored(cell);
    test_streamed_reply(cell);
    test_pipelined_streams(cell);
    if (cell.security == ucall_security_noise_kk_k) test_server_kk_wrong_initiator(cell);
    if (cell.security != ucall_security_none_k) test_server_pre_shared_key(cell);
#if UCALL_OS_POSIX_
    if (cell.security == ucall_security_noise_xx_k) test_streamed_body_noise(cell);
#endif
    if (cell.security == ucall_security_none_k) {
        test_cross_thread_replies(cell);
        test_client_dials_for_depth(cell);
        test_pipelined_call_loss(cell);
        test_bodiless_responses_keep_connection(cell);
        test_head_replies(cell);
        test_caller_listener_backend(cell);
    }
#if UCALL_OS_POSIX_
    if (cell.security == ucall_security_none_k) {
        test_log_lines(cell);
        test_streamed_reply_would_block(cell);
        test_streamed_reply_detach(cell);
        test_streamed_reply_http10(cell);
        test_streamed_reply_identity(cell);
        test_pipelined_delivery(cell);
        test_fragmented_headers_delivery(cell, generator);
        test_megabyte_echo_delivery(cell, generator);
        test_smuggling(cell, generator);
        test_leading_empty_line_ignored(cell, generator);
        test_chunk_extension_whitespace(cell, generator);
        test_header_lookup(cell, generator);
        test_request_fields_in_order(cell);
        test_request_query(cell);
        test_method_routing(cell, generator);
        test_reply_connection_header_refused(cell);
        test_cross_thread_teardown_delivery(cell, generator);
        test_drain_closes_listener(cell, generator);
        test_pipelined_burst(cell, generator);
        test_pipelined_replies_gathered(cell);
        test_gathered_replies_resume(cell, generator);
        test_orphaned_exchanges_bounded(cell, generator);
        test_interface_listen_descriptor(cell, generator);
        test_configuration_byte_views(cell);
        test_streamed_body(cell, generator);
        test_streamed_body_slow_puller(cell, generator);
        test_body_chunk_would_block_on_polling_thread(cell, generator);
        test_streamed_body_barrier(cell, generator);
        test_streamed_body_malformed(cell);
        test_streamed_chunk_line_bounded(cell, generator);
        test_oversized_request_refused(cell, generator);
        test_expect_continue(cell, generator);
        test_multipart_parts(cell);
    }
#endif
}

void run_exchanges_cases(sweep_cell_t const& cell, std::string const& cell_label) {
    if (cell.security != ucall_security_none_k) return;
    run_cell_case(cell_label, "test_multiloop_retention", test_multiloop_retention, cell);
#if UCALL_OS_POSIX_
    run_cell_case(cell_label, "test_request_peer_ipv6", test_request_peer_ipv6, cell);
    run_cell_case(cell_label, "test_streamed_body_pipelined", test_streamed_body_pipelined, cell);
    run_cell_case(cell_label, "test_upload_in_place", test_upload_in_place, cell);
    run_cell_case(cell_label, "test_upload_in_place_cut", test_upload_in_place_cut, cell);
    run_cell_case(cell_label, "test_upload_with_head", test_upload_with_head, cell);
    run_cell_case(cell_label, "test_pulled_view_outlives_arrivals", test_pulled_view_outlives_arrivals, cell);
    run_cell_case(cell_label, "test_buffered_behind_streamed", test_buffered_behind_streamed, cell);
    run_cell_case(cell_label, "test_held_views_spare_the_pool", test_held_views_spare_the_pool, cell);
    run_cell_case(cell_label, "test_small_calls_copied_once", test_small_calls_copied_once, cell);
    run_cell_case(cell_label, "test_streamed_reply_detach_racing_begin", test_streamed_reply_detach_racing_begin, cell);
#endif
}

} // namespace unum::ucall::test::network
