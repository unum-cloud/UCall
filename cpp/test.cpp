/**
 *  @file cpp/test.cpp
 *  @author Ash Vardanian
 *  @date November 18, 2026
 *  @brief The C++ interface over a loopback server: a greeting round trip polled from a ForkUnion
 *      pool, then a file reply and a streamed upload, each awaited on one thread through a fixed
 *      ring of posted polls.
 *
 *  @c --source-directory, overriding @c UCALL_SOURCE_DIRECTORY, names the directory holding this
 *  suite's build script, which the file reply serves and the suite reads back to compare. The
 *  stand-in serves no network, so against it the suite registers routes and runs the cases without
 *  any round trip at all.
 */
#undef NDEBUG // ! A test's oracle must stay live in every build

#include <cstdio>  // `std::printf`, `std::snprintf`, `std::fprintf`, `std::fopen`, `std::fread`
#include <cstdlib> // `std::abort`, `std::getenv`
#include <cstring> // `std::strncmp`

#include <array>       // `std::array`
#include <chrono>      // `std::chrono::milliseconds`, `std::chrono::steady_clock`
#include <coroutine>   // `std::suspend_never`
#include <filesystem>  // `std::filesystem::temp_directory_path`, `create_directories`, `remove_all`
#include <span>        // `std::span`, `std::as_bytes`
#include <string>      // `std::string`
#include <string_view> // `std::string_view`

#include <forkunion/forkunion.hpp> // `fu::topology_t`, `fu::pool_t`

#include "ucall/ucall.hpp"

namespace uc = unum::ucall;
namespace fu = ashvardanian::forkunion;

/** The text of a setting: its @p flag when given, else its environment @p variable , else null. */
inline char const* setting_text(int argc, char** argv, char const* variable, std::string_view flag) noexcept {
    for (int index = 1; index < argc; ++index) {
        std::string_view const argument {argv[index]};
        if (argument == flag)
            return index + 1 < argc && std::strncmp(argv[index + 1], "--", 2) != 0 ? argv[index + 1] : "1";
        if (argument.size() > flag.size() && argument.starts_with(flag) && argument[flag.size()] == '=')
            return argv[index] + flag.size() + 1;
    }
    char const* text = std::getenv(variable);
    return text && *text ? text : nullptr;
}

static void check(bool is_satisfied, char const* what) {
    if (is_satisfied) return;
    std::fprintf(stderr, "%s failed\n", what);
    std::abort();
}

static void check(uc::status_t const& status, char const* what) {
    if (!status.failed()) return;
    std::string_view const name = uc::status_name(status.code);
    std::fprintf(stderr, "%s failed: %.*s: %s\n", what, static_cast<int>(name.size()), name.data(),
                 status.note ? status.note : "");

    std::abort();
}

/** A fixed ring of posted polls, run one round at a time between the server's polls. */
struct test_loop_t {
    struct posted_t {
        void (*poll)(void*) noexcept;
        void* poll_state;
    };
    std::array<posted_t, 64> ring {};
    std::size_t head = 0, tail = 0;

    void post(void (*poll)(void*) noexcept, void* state) noexcept {
        check(tail - head < ring.size(), "keeping the ring from overflowing");
        ring[tail++ % ring.size()] = {poll, state};
    }

    /** Runs what was posted before the round began, so a poll posting itself waits for the next. */
    void run() noexcept {
        std::size_t const last = tail;
        while (head != last) {
            posted_t const next = ring[head++ % ring.size()];
            next.poll(next.poll_state);
        }
    }
};

/** A coroutine that starts at once and frees itself at its end. */
struct detached_t {
    struct promise_type {
        detached_t get_return_object() noexcept { return {}; }
        std::suspend_never initial_suspend() noexcept { return {}; }
        std::suspend_never final_suspend() noexcept { return {}; }
        void return_void() noexcept {}
        void unhandled_exception() noexcept { std::abort(); }
    };
};

/** The body of a buffered @p response, which the suite expects readable. */
static std::string_view body_of(uc::response_t const& response) {
    auto [body, body_status] = response.body();
    check(body_status, "reading a body");
    return body;
}

/** Formats the URL of @p path on @p address into @p url, answering the written text. */
static std::string_view url_of(std::array<char, 128>& url, std::string_view address, char const* path) {
    int const length = std::snprintf(url.data(), url.size(), "http://%.*s%s", static_cast<int>(address.size()),
                                     address.data(), path);
    return {url.data(), static_cast<std::size_t>(length)};
}

/** Drives event loop @p thread of the server @p context names, one pool thread per loop. */
static void serve(void* context, std::size_t thread, std::size_t) noexcept {
    check(static_cast<uc::server_t const*>(context)->take_calls(thread), "polling");
}

/** Spawns @p pool with one caller-exclusive thread per loop of @p server and starts polling them,
 *  answering the dispatch the caller joins once it stopped the server. */
static fu_generation_t serve_on(fu::pool_t& pool, uc::server_t& server) {
    fu::topology_t topology;
    check(!fu::failed(topology.harvest()), "harvesting the topology");
    check(!fu::failed(pool.spawn(topology, server.event_loops(), fu::caller_exclusive_k)), "spawning the pool");
    fu_generation_t serving = 0;
    check(!fu::failed(pool.unsafe_for_threads(serve, &server, serving)), "dispatching the loops");
    return serving;
}

/** Answers each request with what it holds, so endpoints register a member with its object. */
struct echo_service_t {
    std::size_t answered = 0;

    void echo_query(uc::server_t const& server, uc::request_t request) noexcept {
        auto [query, query_status] = server.request_query(request);
        if (query_status.failed()) return;
        ++answered;
        [[maybe_unused]] uc::status_t const replied = server.reply_content(std::move(request), ucall_http_status_ok_k,
                                                                           {}, query);
    }
};

/** Counts the peers it admitted, which no two polling loops may do at once. */
struct counting_authorizer_t {
    std::size_t admitted = 0;
    bool operator()(ucall_noise_key_t const&) noexcept { return ++admitted != 0; }
};
static_assert(!uc::a_peer_authorizer<counting_authorizer_t>, "a stateful authorizer races across polling loops");

/** Counts the lines it heard, which no two logging threads may do at once. */
struct counting_log_handler_t {
    std::size_t lines = 0;
    void operator()(ucall_log_level_t, std::string_view) noexcept { ++lines; }
};
static_assert(!uc::a_log_handler<counting_log_handler_t>, "a stateful log handler races across logging threads");

/** Counts the requests it answered, which no two polling loops may do at once. */
struct counting_request_handler_t {
    std::size_t answered = 0;
    void operator()(uc::server_t const&, uc::request_t) noexcept { ++answered; }
};
static_assert(!uc::a_request_handler<counting_request_handler_t>,
              "a stateful endpoint handler races across polling loops");

static void greet(uc::server_t const& server, uc::request_t request) noexcept {
    auto [name, name_status] = server.request_path_parameter(request, "name");
    if (name_status.failed()) return;
    ucall_reply_part_t const parts[] {uc::bytes_part("Hello, "), uc::bytes_part(name)};
    // Final on return, as the parts are bytes alone.
    uc::deferred<> sent = server.reply_vectored(std::move(request), ucall_http_status_ok_k, {}, parts);
}

static void greet_batch(uc::server_t const& server, uc::batch_t batch) noexcept {
    for (uc::request_t request : batch) greet(server, std::move(request));
}

static void test_greeting_round_trip() {
    uc::interface_t const interfaces[] {{.address = "127.0.0.1:0"}};
    auto [server, server_status] = uc::server_t::make(interfaces);
    check(server_status, "starting the server");
    echo_service_t service;
    check(server.get<greet>("/hello/{name}"), "routing the greeting");
    check(server.get<&echo_service_t::echo_query>("/echo", service), "routing the echo");
    auto [address, address_status] = server.address(0);
    check(address_status, "reading the address");
    check(server.event_loops() == 1, "running one event loop");
    auto [domain, domain_status] = server.memory_domain(0);
    check(domain_status, "reading the memory domain");
    check(domain == -1, "reporting no memory domain for loopback");

    fu::pool_t pool;
    fu_generation_t const serving = serve_on(pool, server);
    auto [client, client_status] = uc::client_t::make({.max_concurrent_connections = 2});
    check(client_status, "starting the client");
    std::array<char, 128> greeting_url {};
    auto [response, response_status] = client.get(url_of(greeting_url, address, "/hello/world"));
    check(response_status, "greeting");
    check(response.status_code() == ucall_http_status_ok_k, "answering the greeting with 200");
    check(body_of(response) == "Hello, world", "greeting the world");

    // A submitted call and a blocking one: the library keeps the other's completion queued.
    std::array<char, 128> first_url {}, second_url {};
    int first_context = 0;
    check(client.submit({.url = url_of(first_url, address, "/echo?first")}, &first_context), "submitting");
    auto [second, second_status] = client.get(url_of(second_url, address, "/echo?second"));
    check(second_status, "calling while another call is in flight");
    check(body_of(second) == "second", "echoing the blocking call");
    std::array<ucall_completed_call_t, 2> storage {};
    std::size_t taken = 0;
    while (taken == 0) {
        auto [finished, finished_status] = client.take_completed(storage, std::chrono::milliseconds(100));
        check(finished_status, "taking completions");
        for (uc::completed_t completed : finished) {
            check(completed.context == &first_context, "completing the submitted context");
            auto [first, first_status] = std::move(completed.response);
            check(first_status, "the submitted call");
            check(body_of(first) == "first", "echoing the submitted call");
            ++taken;
        }
    }
    check(taken == 1 && service.answered == 2, "answering both echoes once");

    server.stop();
    pool.unsafe_join(serving);
    auto [statistics, statistics_status] = server.event_loop_statistics(0);
    check(statistics_status, "reading statistics");
    check(statistics.requests == 3, "counting three requests");
    std::printf("passed greeting round trip\n");
}

/** A plaintext interface or call carrying a pre-shared key is refused, by either library. */
static void test_pre_shared_key_refusals() {
    ucall_noise_key_t const pre_shared_key {0xA5};
    uc::interface_t const interfaces[] {{.address = "127.0.0.1:0", .noise_pre_shared_key = &pre_shared_key}};
    auto [server, server_status] = uc::server_t::make(interfaces);
    check(server_status == uc::status_code_t::invalid_argument_k, "refusing a plaintext interface with a psk");
    auto [client, client_status] = uc::client_t::make({.max_concurrent_connections = 1});
    check(client_status, "starting the client");
    auto [response, response_status] = client.call(
        {.url = "http://127.0.0.1:1/", .options = {.noise_pre_shared_key = &pre_shared_key}});
    check(response_status == uc::status_code_t::invalid_argument_k, "refusing a plaintext call with a psk");
    std::printf("passed pre-shared key refusals\n");
}

/** The server refuses what it cannot take: a negative reply timeout, an empty request as
 *  uninitialized, and a batch endpoint of another server, until that server moves into it. */
static void test_handle_refusals() {
    uc::interface_t const interfaces[] {{.address = "127.0.0.1:0"}};
    auto [negative, negative_status] = uc::server_t::make(interfaces, {.reply_timeout = std::chrono::microseconds(-1)});
    check(negative_status == uc::status_code_t::invalid_argument_k, "refusing a negative reply timeout");
    auto [server, server_status] = uc::server_t::make(interfaces);
    check(server_status, "starting the server");
    auto [other, other_status] = uc::server_t::make(interfaces);
    check(other_status, "starting the other server");
    check(server.request_path(uc::request_t {}).status == uc::status_code_t::uninitialized_k,
          "reading an empty request as uninitialized");
    auto [batch, batch_status] = other.add_http_pooled_batch_endpoint<greet_batch>("/batch", ucall_verb_get_k, {});
    check(batch_status, "batching on the other server");
    check(server.batch_endpoint_statistics(batch).status == uc::status_code_t::invalid_argument_k,
          "refusing the other server's endpoint");
    server = std::move(other);
    check(server.batch_endpoint_statistics(batch).status, "reading the endpoint of the server moved in");
    std::printf("passed handle refusals\n");
}

/** A hybrid IK interface with a pre-shared key answers its holders and fails other handshakes. */
static void test_pre_shared_key_round_trip() {
    auto [server_keys, server_keys_status] = uc::noise_key_generate();
    check(server_keys_status, "generating the server keys");
    auto [client_keys, client_keys_status] = uc::noise_key_generate();
    check(client_keys_status, "generating the client keys");
    ucall_noise_key_t const pre_shared_key {0xA5}, other_key {0x5A};
    uc::interface_t const interfaces[] {{.address = "127.0.0.1:0",
                                         .security = ucall_security_noise_ik_k,
                                         .noise_private_key = &server_keys.private_key,
                                         .noise_pre_shared_key = &pre_shared_key}};
    auto [server, server_status] = uc::server_t::make(interfaces);
    check(server_status, "starting the sealed server");
    echo_service_t service;
    check(server.get<&echo_service_t::echo_query>("/echo", service), "routing the echo");
    auto [address, address_status] = server.address(0);
    check(address_status, "reading the address");
    fu::pool_t pool;
    fu_generation_t const serving = serve_on(pool, server);
    auto [client, client_status] = uc::client_t::make({.max_concurrent_connections = 2});
    check(client_status, "starting the client");
    std::array<char, 128> url {};
    auto call = [&](ucall_noise_key_t const* key, ucall_key_exchange_t key_exchange) {
        return client.call({.url = url_of(url, address, "/echo?psk"),
                            .options = {.security = ucall_security_noise_ik_k,
                                        .noise_private_key = &client_keys.private_key,
                                        .noise_peer_key = &server_keys.public_key,
                                        .noise_pre_shared_key = key,
                                        .key_exchange = key_exchange}});
    };
    auto [admitted, admitted_status] = call(&pre_shared_key, ucall_key_exchange_x25519_mlkem768_k);
    check(admitted_status, "calling with the shared key");
    check(body_of(admitted) == "psk", "answering the holder of the key");
    auto [stranger, stranger_status] = call(&other_key, ucall_key_exchange_x25519_mlkem768_k);
    check(stranger_status.failed(), "failing another key's handshake");
    auto [classical, classical_status] = call(&pre_shared_key, ucall_key_exchange_x25519_k);
    check(classical_status.failed(), "failing another key exchange's handshake");
    check(service.answered == 1, "answering no mismatched call");
    server.stop();
    pool.unsafe_join(serving);
    std::printf("passed pre-shared key round trip\n");
}

static detached_t send_build_script(uc::server_t const& server, uc::request_t request, test_loop_t& loop,
                                    uc::status_t& sent_status) {
    ucall_reply_part_t const parts[] {
        uc::path_part({.directory_index = 0, .relative_path = uc::bytes_view("CMakeLists.txt")})};
    uc::deferred<> sent = server.reply_vectored(std::move(request), ucall_http_status_ok_k, {}, parts);
    check(sent.status() == uc::status_code_t::deferred_k, "deferring the file reply");
    sent_status = co_await sent.wait(loop);
}

/** The build script's bytes, read through C stdio to compare with what the server sent. */
struct script_t {
    std::array<char, 4096> bytes {};
    std::size_t length = 0;
};

static void test_awaited_file_reply(char const* directory) {
    std::array<char, 1024> script_path {};
    std::snprintf(script_path.data(), script_path.size(), "%s/CMakeLists.txt", directory);
    std::FILE* const script_file = std::fopen(script_path.data(), "rb");
    check(script_file != nullptr, "opening the build script");
    script_t script;
    script.length = std::fread(script.bytes.data(), 1, script.bytes.size(), script_file);
    std::fclose(script_file);

    ucall_bytes_view_t const directories[] {uc::bytes_view(directory)};
    uc::interface_t const interfaces[] {{.address = "127.0.0.1:0", .reply_directories = directories}};
    auto [server, server_status] = uc::server_t::make(interfaces);
    check(server_status, "starting the file server");
    test_loop_t loop;
    uc::status_t sent_status {uc::status_code_t::deferred_k};
    // The coroutine outlives the call, so it answers through the owner, not the callback's server.
    auto send = [&server, &loop, &sent_status](uc::server_t const&, uc::request_t request) noexcept {
        send_build_script(server, std::move(request), loop, sent_status);
    };
    check(server.get("/script", send), "routing the file");
    auto [address, address_status] = server.address(0);
    check(address_status, "reading the address");

    // A client bound to the loop advances as the loop polls, so one thread drives everything.
    auto [client, client_status] = uc::client_t::make({.max_concurrent_connections = 1, .server = &server});
    check(client_status, "binding the client");
    std::array<char, 128> url {};
    check(client.submit({.url = url_of(url, address, "/script")}, nullptr), "submitting the file call");

    std::array<ucall_completed_call_t, 1> storage {};
    uc::completed_t completed {};
    std::size_t taken = 0;
    while (taken == 0 || sent_status == uc::status_code_t::deferred_k) {
        check(server.take_call(0, std::chrono::milliseconds(1)), "polling the file server");
        loop.run();
        if (taken != 0) continue;
        auto [finished, finished_status] = client.take_completed(storage, std::chrono::microseconds(0));
        check(finished_status, "taking the file completion");
        taken = finished.size();
        if (taken != 0) completed = finished.take(0);
    }
    check(sent_status, "sending the file");
    auto [response, response_status] = std::move(completed.response);
    check(response_status, "the file call");
    check(body_of(response) == std::string_view(script.bytes.data(), script.length), "sending the build script");
    std::printf("passed awaited file reply\n");
}

/** A local batch of two fires inside the loop's own poll, which then sends both replies. */
static void test_local_batch() {
    uc::interface_t const interfaces[] {{.address = "127.0.0.1:0"}};
    auto [server, server_status] = uc::server_t::make(interfaces);
    check(server_status, "starting the batching server");
    uc::batching_t const batching {.min_batch_size = 2, .max_batch_size = 2};
    auto [endpoint, endpoint_status] = server.add_http_local_batch_endpoint<greet_batch>("/pair/{name}",
                                                                                         ucall_verb_get_k, batching);
    check(endpoint_status, "batching locally");
    auto [address, address_status] = server.address(0);
    check(address_status, "reading the address");

    auto [client, client_status] = uc::client_t::make({.max_concurrent_connections = 2, .server = &server});
    check(client_status, "binding the client");
    std::array<char, 128> first_url {}, second_url {};
    check(client.submit({.url = url_of(first_url, address, "/pair/first")}, nullptr), "submitting the first call");
    check(client.submit({.url = url_of(second_url, address, "/pair/second")}, nullptr), "submitting the second call");

    std::array<ucall_completed_call_t, 2> storage {};
    std::size_t taken = 0;
    while (taken != 2) {
        check(server.take_call(0, std::chrono::milliseconds(1)), "polling the batching server");
        auto [finished, finished_status] = client.take_completed(storage, std::chrono::microseconds(0));
        check(finished_status, "taking the batched completions");
        for (uc::completed_t completed : finished) {
            auto [response, response_status] = std::move(completed.response);
            check(response_status, "a batched call");
            check(body_of(response).starts_with("Hello, "), "greeting from the batch");
            ++taken;
        }
    }
    auto [statistics, statistics_status] = server.batch_endpoint_statistics(endpoint);
    check(statistics_status, "reading the batch statistics");
    check(statistics.batches == 1 && statistics.requests == 2, "firing one batch of two");
    std::printf("passed local batch\n");
}

/** What a stored upload left behind: the bytes and the pulls it took. */
struct stored_upload_t {
    std::size_t received_bytes = 0, chunks = 0;
    bool answered = false;
};

/** Pulls @p upload's body chunk by chunk, awaiting each on @p loop between the server's rounds,
 *  then streams back how many bytes arrived. */
static detached_t store(uc::server_t const& server, uc::request_t upload, test_loop_t& loop, stored_upload_t& stored) {
    for (;;) {
        uc::deferred<std::string_view> pulled = server.request_body_chunk(upload);
        auto [chunk, chunk_status] = co_await pulled.wait(loop);
        check(chunk_status, "receiving the upload");
        if (chunk.empty()) break;
        stored.received_bytes += chunk.size();
        ++stored.chunks;
    }
    std::array<char, 24> total {};
    int const length = std::snprintf(total.data(), total.size(), "%zu", stored.received_bytes);
    ucall_bytes_view_t const headers[] {uc::bytes_view("content-type: text/plain")};
    ucall_reply_part_t const parts[] {uc::bytes_part({total.data(), static_cast<std::size_t>(length)})};
    uc::reply_stream_t stream = server.reply_begin(std::move(upload), ucall_http_status_ok_k, headers);
    check(stream.status() == uc::status_code_t::deferred_k, "beginning the upload's reply");
    check(server.reply_append(stream, parts), "appending the byte count");
    check(server.reply_end(stream), "ending the upload's reply");
    check(co_await stream.wait(loop), "sending the upload's reply");
    stored.answered = true;
}

/** A 1 MiB upload to a streamed endpoint: its handler only hands the request over, and a coroutine
 *  pulls the body across the loop's rounds, then streams back its byte count. */
static void test_awaited_streamed_upload() {
    constexpr std::size_t upload_bytes_k = 1 << 20;
    uc::interface_t const interfaces[] {{.address = "127.0.0.1:0"}};
    auto [server, server_status] = uc::server_t::make(interfaces);
    check(server_status, "starting the upload server");
    uc::request_t handed;
    std::size_t handed_count = 0;
    auto hand = [&handed, &handed_count](uc::server_t const&, uc::request_t upload) noexcept {
        handed = std::move(upload);
        ++handed_count;
    };
    check(server.add_http_endpoint("/upload", ucall_verb_post_k, hand, ucall_body_delivery_streamed_k),
          "routing the upload");
    auto [address, address_status] = server.address(0);
    check(address_status, "reading the address");
    auto [client, client_status] = uc::client_t::make({.max_concurrent_connections = 1, .server = &server});
    check(client_status, "binding the client");
    std::string const body(upload_bytes_k, 'u');
    std::array<char, 128> url {};
    check(client.submit({.verb = ucall_verb_post_k, .url = url_of(url, address, "/upload"), .body = body}, nullptr),
          "submitting the upload");

    test_loop_t loop;
    stored_upload_t stored;
    std::size_t stored_count = 0;
    std::array<ucall_completed_call_t, 1> storage {};
    uc::completed_t completed {};
    std::size_t taken = 0;
    auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (taken == 0 || !stored.answered) {
        check(std::chrono::steady_clock::now() < deadline, "finishing the upload in time");
        check(server.take_call(0, std::chrono::milliseconds(1)), "polling the upload server");
        // Coroutines start and resume between rounds, where no pull meets the loop's claim.
        if (stored_count != handed_count) {
            store(server, std::move(handed), loop, stored);
            ++stored_count;
        }
        loop.run();
        if (taken != 0) continue;
        auto [finished, finished_status] = client.take_completed(storage, std::chrono::microseconds(0));
        check(finished_status, "taking the upload completion");
        taken = finished.size();
        if (taken != 0) completed = finished.take(0);
    }
    check(stored.received_bytes == upload_bytes_k, "pulling every byte of the upload");
    check(stored.chunks > 1, "pulling the upload across rounds");
    auto [response, response_status] = std::move(completed.response);
    check(response_status, "the upload call");
    check(body_of(response) == "1048576", "answering the upload's byte count");
    std::printf("passed awaited streamed upload\n");
}

/** A stand-in for the library that finishes one call after a few turns of the loop. */
struct late_engine_t {
    ucall_outcome_t* outcome = nullptr;
    ucall_bytes_view_t* written = nullptr;
    std::size_t turns_left = 3;
    test_loop_t* loop = nullptr;

    static void turn(void* engine_state) noexcept {
        late_engine_t& engine = *static_cast<late_engine_t*>(engine_state);
        if (--engine.turns_left != 0) return engine.loop->post(&turn, engine_state);
        *engine.written = uc::bytes_view("late");
        engine.outcome->status = ucall_status_success_k;
    }
};

/** Awaits a call @p engine finishes later on @p loop and copies its answer's length out. */
static detached_t awaited_late_call(late_engine_t& engine, test_loop_t& loop, std::size_t& answered) {
    uc::deferred<std::string_view> call([&](ucall_outcome_t* outcome, uc::outputs<std::string_view>* written) noexcept {
        engine.outcome = outcome;
        engine.written = &written->value;
        outcome->status = ucall_status_deferred_k;
    });
    loop.post(&late_engine_t::turn, &engine);
    auto [value, status] = co_await call.wait(loop);
    check(status, "awaiting a call that finishes later");
    answered = value.size();
}

/** A coroutine suspends only while its call is not final, and resumes with its outputs. */
static void test_awaited_late_call() {
    test_loop_t loop;
    late_engine_t engine {.loop = &loop};
    std::size_t answered = 0;
    awaited_late_call(engine, loop, answered);
    check(answered == 0, "suspending until the call is final");
    while (loop.head != loop.tail) loop.run();
    check(answered == 4 && engine.turns_left == 0, "resuming with the late answer");
    std::printf("passed awaited late call\n");
}

static void test_names_and_keys() {
    auto [code, code_status] = uc::status_from_name(uc::status_name(uc::status_code_t::connection_failed_k));
    check(code_status, "parsing a status name");
    check(code == ucall_status_connection_failed_k, "round-tripping a status name");
    auto [unknown, unknown_status] = uc::status_from_name("no-such-status");
    check(unknown_status == uc::status_code_t::invalid_argument_k, "refusing an unknown status name");

    auto [keypair, keypair_status] = uc::noise_key_generate();
    check(keypair_status, "generating a keypair");
    auto [derived, derived_status] = uc::noise_key_derive(keypair.private_key);
    check(derived_status, "deriving a public key");
    check(uc::noise_keys_equal(derived.public_key, keypair.public_key), "deriving the same public key");

    std::array<char, 16> decoded {};
    auto [text, text_status] = uc::decode_percent("a%20b+c", decoded, ucall_percent_query_k);
    check(text_status, "decoding percent escapes");
    check(text == "a b c", "decoding to spaces");
    std::printf("passed names and keys\n");
}

/** Routes register against either library, and the linked one tells whether it serves sockets:
 *  the stand-in answers a poll with @c status_code_t::unsupported_k. */
static bool test_routes_and_network() {
    uc::interface_t const interfaces[] {{.address = "127.0.0.1:0"}};
    auto [server, server_status] = uc::server_t::make(interfaces);
    check(server_status, "starting the probing server");
    echo_service_t service;
    auto echo = [&service](uc::server_t const& server, uc::request_t request) noexcept {
        service.echo_query(server, std::move(request));
    };
    check(server.get<greet>("/hello/{name}"), "routing a function");
    check(server.post<&echo_service_t::echo_query>("/echo", service), "routing a member");
    check(server.put("/echo", echo), "routing a callable");
    check(server.get<greet>("/hello/{name}") == uc::status_code_t::already_exists_k, "refusing a second route");
    uc::batching_t const batching {};
    auto [batch, batch_status] = server.add_http_pooled_batch_endpoint<greet_batch>("/batch/{name}", ucall_verb_get_k,
                                                                                    batching);
    check(batch_status, "batching a function");
    auto [client, client_status] = uc::client_t::make({.max_concurrent_connections = 1});
    check(client_status, "starting the probing client");
    uc::status_t const polled = server.take_call(0, std::chrono::microseconds(0));
    std::printf("passed routes and network probe\n");
    if (polled == uc::status_code_t::unsupported_k) return false;
    check(polled, "polling the probing server");
    return true;
}

/** Three replicas on loopback, each a server this thread polls in turn, elect a leader, commit a
 *  command proposed through a follower or the leader alike, and every replica takes it in place. */
static void test_raft_group() {
    std::filesystem::path const root = std::filesystem::temp_directory_path() / "ucall-cpp-raft";
    std::filesystem::remove_all(root);
    uc::interface_t const interfaces[] {{.address = "127.0.0.1:0"}};
    // A short reply deadline, the round trip assumed until probes measure one.
    uc::server_options_t const options {.reply_timeout = std::chrono::milliseconds(100)};
    std::array<uc::server_t, 3> servers;
    std::string_view addresses[3] {};
    std::array<std::string, 3> directories;
    for (std::size_t index = 0; index != servers.size(); ++index) {
        auto [server, server_status] = uc::server_t::make(interfaces, options);
        check(server_status, "starting a replica's server");
        servers[index] = std::move(server);
        auto [address, address_status] = servers[index].address(0);
        check(address_status, "reading a replica's address");
        addresses[index] = address;
        directories[index] = (root / std::to_string(index)).string();
        std::filesystem::create_directories(directories[index]);
    }
    // The first replica passes views it lowered, as a list sized at run time arrives.
    std::array<ucall_bytes_view_t, 3> const lowered {uc::bytes_view(addresses[0]), uc::bytes_view(addresses[1]),
                                                     uc::bytes_view(addresses[2])};
    std::array<uc::raft_group_t, 3> groups;
    for (std::size_t index = 0; index != groups.size(); ++index) {
        auto [group, group_status] =
            index ? uc::raft_group_t::make(servers[index].handle(), 0, addresses, index, directories[index])
                  : uc::raft_group_t::make(servers[index].handle(), 0, std::span {lowered}, index, directories[index]);
        check(group_status, "opening a replica");
        groups[index] = std::move(group);
    }
    auto const pump = [&servers] {
        for (uc::server_t& server : servers)
            check(server.take_call(0, std::chrono::milliseconds(1)), "polling a replica");
    };
    std::string_view const command = "first";
    uc::raft_proposal_id_t const proposal_id {1};
    uc::deferred<uc::raft_generation_t> committed = groups[1].propose(std::as_bytes(std::span {command}), proposal_id);
    auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    while (committed.status() == uc::status_code_t::deferred_k) {
        check(std::chrono::steady_clock::now() < deadline, "committing in time");
        pump();
    }
    auto [generation, generation_status] = committed.wait();
    check(generation_status, "committing the command");
    std::array<uc::raft_entry_t, 4> storage {};
    for (uc::raft_group_t& group : groups) {
        std::span<uc::raft_entry_t const> taken {};
        while (taken.empty()) {
            check(std::chrono::steady_clock::now() < deadline, "taking the entry in time");
            pump();
            taken = group.take_committed(storage);
        }
        check(taken.size() == 1 && taken[0].generation == generation &&
                  std::string_view(reinterpret_cast<char const*>(taken[0].command.data), taken[0].command.length) ==
                      command,
              "taking the committed command");
    }
    std::size_t leaders = 0;
    for (uc::raft_group_t const& group : groups) {
        auto [description, description_status] = group.describe();
        check(description_status, "describing a replica");
        leaders += description.role == ucall_raft_role_leader_k;
        check(description.broadcast_microseconds != 0, "describing a measured broadcast time");
    }
    check(leaders == 1, "electing one leader");
    std::printf("passed raft group\n");
}

int main(int argc, char** argv) {
    test_names_and_keys();
    test_awaited_late_call();
    test_pre_shared_key_refusals();
    test_handle_refusals();
    if (!test_routes_and_network()) {
        std::printf("skipped the round trips, which the stand-in does not serve\n");
        return 0;
    }
    test_greeting_round_trip();
    test_pre_shared_key_round_trip();
    test_raft_group();
    char const* source_directory = setting_text(argc, argv, "UCALL_SOURCE_DIRECTORY", "--source-directory");
    test_awaited_file_reply(source_directory ? source_directory : "cpp");
    test_awaited_streamed_upload();
    test_local_batch();
    return 0;
}
