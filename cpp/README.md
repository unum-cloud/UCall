# UCall for C++

The C++ interface is header-only over the C ABI: `cpp/ucall/*.hpp` include only `c/ucall/*.h` and the standard library, and throw nothing.
Handlers are `noexcept` functions, members or callables the caller keeps, and every fallible verb answers a `status_t` or an `expected<T>`.

## Installation

Build the static library from a checkout; the C++ headers sit over it and need nothing else:

```sh
cmake -B build_release -D CMAKE_BUILD_TYPE=Release
cmake --build build_release --target ucall_static
```

In CMake, link `ucall::cpp`, which carries the C headers of `ucall::abi` and the archive `ucall::static`, and which `find_package(ucall)` names once installed, or add the repository as a subdirectory.
The examples poll from a ForkUnion pool, which `forkunion::cpp` links.
[Build Controls](../cmake/README.md) lists the C++23 toolchains and the build switches.

## Quickstart

A server answers on one or more interfaces, and a client calls it; neither starts a thread, so the application polls each event loop from a thread of its own ForkUnion pool.

```cpp
#include <forkunion/forkunion.hpp> // links forkunion::cpp
#include <ucall/ucall.hpp>

namespace fu = ashvardanian::forkunion;
namespace uc = unum::ucall;

void greet(uc::server_t const& server, uc::request_t request) noexcept {
    auto [name, name_status] = server.request_path_parameter(request, "name");
    if (name_status.failed()) return;
    ucall_bytes_view_t const headers[] {uc::bytes_view("content-type: text/plain")};
    ucall_reply_part_t const parts[] {uc::bytes_part("Hello, "), uc::bytes_part(name)};
    uc::deferred<> sent; // final on return, as the parts are bytes alone
    [[maybe_unused]] uc::status_t const replied =
        server.reply_vectored(std::move(request), ucall_http_status_ok_k, headers, parts, sent);
}

/** Drives event loop @p thread of the server @p context names, one pool thread per loop. */
void serve(void* context, std::size_t thread, std::size_t) noexcept {
    [[maybe_unused]] uc::status_t const polled = static_cast<uc::server_t*>(context)->take_calls(thread);
}

int main() {
    uc::interface_t const interfaces[] {{.address = "127.0.0.1:0"}};
    auto [server, server_status] = uc::server_t::make(interfaces);
    if (server_status.failed() || server.get<greet>("/hello/{name}").failed()) return 1;
    auto [address, address_status] = server.address(0);
    auto [client, client_status] = uc::client_t::make({.max_concurrent_connections = 1});

    fu::topology_t topology;
    fu::pool_t pool;
    fu_generation_t serving = 0;
    if (fu::failed(topology.harvest()) ||
        fu::failed(pool.spawn(topology, server.event_loops(), fu::caller_exclusive_k)) ||
        fu::failed(pool.unsafe_for_threads(serve, &server, serving)))
        return 1;
    char url[128];
    std::snprintf(url, sizeof url, "http://%.*s/hello/world", int(address.size()), address.data());
    auto [response, response_status] = client.get(url);
    server.stop();
    pool.unsafe_join(serving);
    auto [body, body_status] = response.body();
    return response_status.failed() || body_status.failed() || body != "Hello, world";
}
```

The caller-exclusive pool gives each event loop one thread of its own, so an io_uring ring keeps its single issuer, and the calling thread stays free for the client.
The pool thread runs the handler, the client blocks in `get` until its response arrives, and `stop` ends every `take_calls`, so `unsafe_join` returns.
Every fallible verb answers a `status_t` or an `expected<T>`, unpacked as `auto [value, status]`.

## Serving

`server_t::make` takes the interfaces to answer on, as an array whose size the compiler knows, and optionally `server_options_t`: the backend, a CPU class ceiling, a `log_t` sink, a StatsD endpoint and the reply deadline.
It fails rather than substituting when the backend is unavailable or the CPU does not run the class.
An `interface_t` is an address with its own security and admission limits, 1024 connections by default, so one server answers plaintext on loopback and Noise on the wire at once.
`server_t::address` reports the port a zero port bound, and `server_t::memory_domain` the NUMA node of an interface's device.

```cpp
void list_files(uc::server_t const& server, uc::request_t request) noexcept {
    auto [user, user_status] = server.request_path_parameter(request, "user");
    auto [path, path_status] = server.request_path_parameter(request, "path");
    ucall_reply_part_t const parts[] {uc::bytes_part(user), uc::bytes_part(":"), uc::bytes_part(path)};
    uc::deferred<> sent;
    [[maybe_unused]] uc::status_t const replied =
        server.reply_vectored(std::move(request), ucall_http_status_ok_k, {}, parts, sent);
}

void not_served(uc::server_t const& server, uc::request_t request) noexcept {
    [[maybe_unused]] uc::status_t const replied =
        server.reply_error(std::move(request), ucall_http_status_not_implemented_k, "This method is not served");
}

auto log_line = [](ucall_log_level_t level, std::string_view line) noexcept {
    std::fprintf(stderr, "%d %.*s\n", int(level), int(line.size()), line.data());
};
uc::interface_t const interfaces[] {
    {.address = "0.0.0.0:8545", .event_loops = 4, .max_concurrent_connections = 16'384, .max_pipelined_requests = 16},
    {.address = "127.0.0.1:8546", .max_concurrent_connections = 4},
};
uc::server_options_t const options {
    .log = {log_line, ucall_log_format_human_k, ucall_log_level_warning_k},
    .metrics_address = "127.0.0.1:8125",
    .metrics_prefix = "myapp",
    .cpu_class_ceiling = ucall_cpu_class_serial_k,
    .reply_timeout = std::chrono::seconds(5),
};
auto [server, server_status] = uc::server_t::make(interfaces, options);
std::printf("%zu event loops on %.*s\n", server.event_loops(), int(uc::io_backend_name(server.backend()).size()),
            uc::io_backend_name(server.backend()).data());

uc::status_t const listed = server.get<list_files>("/users/{user}/files/{*path}");
uc::status_t const fallback = server.add_http_endpoint<not_served>("/anything", ucall_verb_any_k);
```

`add_http_endpoint` takes any verb, while `get`, `post`, `put`, `delete_` and `patch` name one; `delete_` carries an underscore, as `delete` is a keyword.
A handler is a `noexcept` function taking the server and the request, named as a template argument, as in `server.get<greet>(path)`.
A member function is named the same way with its object, as in `server.post<&service_t::echo>(path, service)`, and a callable with state, such as a lambda with captures, is passed as an argument.
The server a handler receives lives for that call alone, so work outliving the handler answers through the server the application owns.
The caller keeps a member's object, a callable, a log sink and a peer authorizer until the server is destroyed.
Every polling loop may call them at once, so callables are called through a const call operator, and a member's object must be safe to call from several threads.
Registration, routing and admission follow the [C rules](../c/README.md#serving), failing with codes such as `status_code_t::contended_k` and `status_code_t::already_exists_k`.
`server_t::event_loop_statistics` copies one loop's counters from any thread while it runs; divided by `requests`, they price one call.

## Requests

A `request_t` is a move-only handle, and the server's verbs read and answer it, each named after its C verb and taking the request as its first argument.
The reads view the received bytes: `request_verb`, `request_path`, `request_query`, `request_path_parameter`, `request_query_parameter`, `request_header` and `request_body`, with `request_peer` naming the interface it arrived on, the client's authenticated Noise key and its socket address.
Every read that can fail answers an `expected`, so a missing header answers `status_code_t::not_found_k` and a body read on a streamed endpoint `status_code_t::invalid_argument_k`, while the counts answer plain numbers.
`uc::decode_percent` decodes the path and query values, which stay percent-encoded as sent.
`request_fields_count` and `request_field` walk the header fields, `request_path_segments_count` and `request_path_segment` the path, and `request_parts_count` and `request_part` a `multipart/form-data` body as `request_part_t`s.

```cpp
void order(uc::server_t const& server, uc::request_t request) noexcept {
    auto [token, token_status] = server.request_header(request, "authorization");
    if (token_status.failed()) {
        [[maybe_unused]] uc::status_t const refused =
            server.reply_error(std::move(request), ucall_http_status_unauthorized_k, "sign in first");
        return;
    }
    auto [order_id, order_status] = server.request_path_parameter(request, "order");
    ucall_bytes_view_t const headers[] {uc::bytes_view("content-type: text/plain"),
                                        uc::bytes_view("cache-control: no-store")};
    ucall_reply_part_t const parts[] {uc::bytes_part(order_id), uc::bytes_part(" by "), uc::bytes_part(token)};
    uc::deferred<> sent;
    [[maybe_unused]] uc::status_t const replied =
        server.reply_vectored(std::move(request), ucall_http_status_created_k, headers, parts, sent);
}
```

`reply_content`, `reply_error`, `reply_vectored` and `reply_begin` take the request, spelled `server.reply_content(std::move(request), ...)`, and a reply copies the bytes it sends before it returns.
A request moves to any thread, so a handler may hand it to a worker and return, and the worker replies through the server whenever it is done.
The library clears the moved-in handle once a reply took it, and a refused reply keeps it for another.
Dropping a request does nothing, as its loop answers it 504 at `reply_timeout`, and `release` answers 500 at once; the [C rules](../c/README.md#requests) cover deadlines and refusals.

## Files & Streams

A reply or a pull that finishes later runs in a `deferred` slot the caller keeps, which the polling thread finishes as it keeps polling.
Await it through a scheduler between the polling thread's rounds, or wait on it from another thread; waiting on the polling thread inside a round never ends.
A verb taking a slot answers a refusal at once, or success while the call runs, and the slot reports the final status.
A slot is reused for the next call, waiting first only if its previous call still runs, so a server keeps a ring of slots rather than one per request.

| Verb                                                    | Returns                    | Final when                  |
| :------------------------------------------------------ | :------------------------- | :-------------------------- |
| `reply_vectored(request, status, headers, parts, into)` | `status_t`                 | every part is sent          |
| `reply_begin(request, status, headers, into)`           | `expected<reply_stream_t>` | the stream ended or was cut |
| `request_body_chunk(request, into)`                     | `status_t`                 | the next bytes arrived      |

A scheduler is any type with `post(void (*poll)(void*) noexcept, void* state)`, which runs `poll(state)` later on its own loop and stores those two words, so awaiting allocates nothing in the binding.

### Serving a File

Reply with a file beneath a served directory, which the event loop opens and sends, while a coroutine awaits the send:

```cpp
task_t send_video(uc::server_t const& server, uc::request_t request, ring_t& ring) {
    auto [name, name_status] = server.request_path_parameter(request, "name");
    ucall_reply_part_t const parts[] {uc::path_part({.directory_index = 0, .relative_path = uc::bytes_view(name)})};
    uc::deferred<> sent;
    if (server.reply_vectored(std::move(request), ucall_http_status_ok_k, {}, parts, sent).failed()) co_return;
    uc::status_t const sent_status = co_await sent.wait(ring); // or: sent.wait()
}

ucall_bytes_view_t const directories[] {uc::bytes_view("/srv/videos")};
uc::interface_t const interfaces[] {{.address = "0.0.0.0:8080", .reply_directories = directories}};
auto [server, server_status] = uc::server_t::make(interfaces);
// The coroutine outlives the handler's call, so it answers through the owner, not the callback's server.
auto serve = [&server, &ring](uc::server_t const&, uc::request_t request) noexcept {
    send_video(server, std::move(request), ring);
};
uc::status_t const routed = server.get("/videos/{name}", serve); // the caller keeps `serve` until the server is destroyed
while (server.take_call(0, std::chrono::milliseconds(1)).succeeded()) ring.run();
```

`reply_vectored` concatenates `bytes_part`, `memory_part`, `path_part` and `file_part` parts into one body, resolved and sized as the [C rules](../c/README.md#files--streams) describe.
`deferred::status` polls, `deferred::wait()` blocks, `co_await deferred.wait(ring)` re-polls through the ring between other tasks, and a `deferred` waits as it is destroyed, so the coroutine frame, the stack or the ring holding it must outlive the call.

### Streaming a Reply

Send a reply of unknown length row by row, as a chunked stream:

```cpp
uc::status_t send_rows(uc::server_t const& server, uc::request_t request,
                       std::span<std::string_view const> rows) noexcept {
    ucall_bytes_view_t const headers[] {uc::bytes_view("content-type: text/csv")};
    uc::deferred<> sent;
    auto [stream, stream_status] = server.reply_begin(std::move(request), ucall_http_status_ok_k, headers, sent);
    if (stream_status.failed()) return stream_status;
    for (std::string_view row : rows) {
        ucall_reply_part_t const parts[] {uc::bytes_part(row)};
        if (uc::status_t const appended = server.reply_append(stream, parts); appended.failed()) return appended;
    }
    if (uc::status_t const ended = server.reply_end(std::move(stream)); ended.failed()) return ended;
    return sent.wait();
}
```

The slot `reply_begin` filled stays deferred for the stream's whole life, so the memory and files appended stay valid until it is final.
`reply_append` refuses with `status_code_t::would_block_k` while the peer lags behind, and `reply_end` answers at once.

### Streaming an Upload

Take a large upload chunk by chunk as it arrives, rather than buffered whole, here only counting its bytes.
The handler only hands the request over, and a coroutine on a pool thread pulls and answers it between that thread's rounds:

```cpp
task_t store(uc::server_t const& server, uc::request_t upload, ring_t& ring) {
    std::size_t received_bytes = 0;
    uc::deferred<std::string_view> pulled;
    for (;;) {
        if (server.request_body_chunk(upload, pulled).failed()) co_return;
        auto [chunk, chunk_status] = co_await pulled.wait(ring);
        if (chunk_status.failed() || chunk.empty()) break;
        received_bytes += chunk.size();
    }
    std::array<char, 24> total {};
    int const length = std::snprintf(total.data(), total.size(), "%zu", received_bytes);
    ucall_bytes_view_t const headers[] {uc::bytes_view("content-type: text/plain")};
    ucall_reply_part_t const parts[] {uc::bytes_part({total.data(), std::size_t(length)})};
    uc::deferred<> sent;
    auto [stream, stream_status] = server.reply_begin(std::move(upload), ucall_http_status_ok_k, headers, sent);
    if (stream_status.failed()) co_return;
    // An open stream keeps `sent` deferred, so it ends whatever the append answered.
    [[maybe_unused]] uc::status_t const appended = server.reply_append(stream, parts);
    [[maybe_unused]] uc::status_t const ended = server.reply_end(std::move(stream));
    [[maybe_unused]] uc::status_t const delivered = co_await sent.wait(ring);
}

/** One pool thread per loop: a round of polling, then the uploads its handlers handed over start on
 *  this thread's own ring, which resumes the pulls that finished. */
void serve(void* context, std::size_t thread, std::size_t) noexcept {
    application_t& application = *static_cast<application_t*>(context);
    ring_t ring;
    while (application.server.take_call(thread, std::chrono::milliseconds(1)).succeeded()) {
        for (uc::request_t upload; application.uploads.pop(upload);) store(application.server, std::move(upload), ring);
        ring.run();
    }
}

auto hand = [&application](uc::server_t const&, uc::request_t upload) noexcept {
    application.uploads.push(std::move(upload)); // any multi-producer queue the application owns
};
uc::status_t const routed = server.add_http_endpoint("/upload", ucall_verb_post_k, hand, ucall_body_delivery_streamed_k);
```

An endpoint registered with `ucall_body_delivery_streamed_k` runs its handler once the headers arrive, and each `request_body_chunk` takes the bytes decoded since the last pull, as the [C rules](../c/README.md#files--streams) describe.
The coroutines answer through the owner server, since the one a handler receives lives only for that call.
The ring lives on its pool thread's stack, so nothing is shared between threads but the queue.

## Batches

A pooled batch endpoint gathers matching requests from every event loop into one queue and hands them to its handler in batches, which suits work that is cheaper per request in bulk, like GPU inference.

```cpp
void infer(uc::server_t const& server, uc::batch_t batch) noexcept {
    for (uc::request_t request : batch) {
        auto [body, body_status] = server.request_body(request);
        std::array<char, 24> score {};
        int const length = std::snprintf(score.data(), score.size(), "%zu", body.size());
        [[maybe_unused]] uc::status_t const replied =
            server.reply_content(std::move(request), ucall_http_status_ok_k, {}, {score.data(), std::size_t(length)});
    }
}

/** The pool's first threads poll the loops, and the last one takes the batches. */
void serve(void* context, std::size_t thread, std::size_t) noexcept {
    application_t const& application = *static_cast<application_t const*>(context);
    [[maybe_unused]] uc::status_t const polled =
        thread < application.server.event_loops() ? application.server.take_calls(thread)
                                                  : application.server.take_pooled_batches(application.endpoint);
}

uc::interface_t const interfaces[] {{.address = "127.0.0.1:0", .max_pipelined_requests = 8}};
auto [server, server_status] = uc::server_t::make(interfaces);
uc::batching_t const batching {.min_batch_size = 16, .max_batch_size = 64, .max_latency = std::chrono::milliseconds(2)};
auto [endpoint, endpoint_status] = server.add_http_pooled_batch_endpoint<infer>("/infer", ucall_verb_post_k, batching);
// Spawn `server.event_loops() + 1` caller-exclusive threads and dispatch `serve` on them, as in the quickstart.
```

`batching_t` holds `min_batch_size`, `max_batch_size` and `max_latency`, which dispatch as the [C rules](../c/README.md#batches) describe.
The handler runs on the thread inside `take_pooled_batch` or `take_pooled_batches` for its endpoint, never on an event loop, so a slow batch never stalls the network.
A `batch_t` is a view of the library's array, valid during the callback, yielding each request by value in arrival order, by iterating or by index.
`add_http_local_batch_endpoint` takes the same handlers and `batching_t`, but each event loop fires its own batches inside `take_call` or `take_calls`; its `local_batch_endpoint_t` serves only `batch_endpoint_statistics`.

## Calling

A `client_t` submits calls without driving the network, and polls to drive them and collect what finished.
It holds up to `max_concurrent_connections` connections, reusing them across calls, and carries up to `max_pipelined_calls` calls on each.

```cpp
auto [client, client_status] = uc::client_t::make({.max_concurrent_connections = 4, .max_pipelined_calls = 16});
std::array<std::uint64_t, 64> contexts {};
std::array<char, 64> bodies {};
for (std::size_t index = 0; index != contexts.size(); ++index) {
    contexts[index] = index, bodies[index] = char(index);
    uc::client_call_t const call {.verb = ucall_verb_post_k, .url = "http://127.0.0.1:8545/infer",
                                  .body = {&bodies[index], 1}};
    uc::status_t const submitted = client.submit(call, &contexts[index]);
}
std::array<ucall_completed_call_t, 16> storage {};
for (std::size_t remaining = contexts.size(); remaining != 0;) {
    auto [finished, finished_status] = client.take_completed(storage, std::chrono::seconds(1));
    for (uc::completed_t done : finished) {
        auto [response, response_status] = std::move(done.response);
        std::printf("call %llu answered %u\n", *static_cast<unsigned long long*>(done.context),
                    response_status.failed() ? 0u : unsigned(response.status_code()));
    }
    remaining -= finished.size();
}

auto [health, health_status] = client.get("http://127.0.0.1:8545/health");
auto [cache_control, cache_control_status] = health.header("cache-control");
```

`submit` takes a `client_call_t`, whose URL, header lines and body the caller keeps until the call completes, and tags it with a `void*` context.
`take_completed` fills the front of the storage the caller passes with finished calls, answering a `completed_view_t` that hands each `completed_t` over once and frees the responses never taken.
`get`, `post`, `put`, `delete_`, `patch` and `call` submit one call and wait for it alone, and `client_call_t::options` carries its own `client_call_options_t`.
A `response_t` owns its received bytes, frees them when destroyed, stays readable after its `client_t` is destroyed and may move to another thread.
Admission, completion and pipelining follow the [C rules](../c/README.md#calling).

### Streamed Response Bodies

Download a body larger than the client buffers by pulling it chunk by chunk as it lands:

```cpp
uc::client_call_t const call {.url = "http://127.0.0.1:8545/dataset.bin",
                              .options = {.body_delivery = ucall_body_delivery_streamed_k}};
auto [response, response_status] = client.call(call);
std::size_t received_bytes = 0;
for (;;) {
    auto [chunk, chunk_status] = response.body_chunk();
    if (chunk_status == uc::status_code_t::would_block_k) {
        auto [advanced, advanced_status] = client.take_completed({}, std::chrono::milliseconds(1));
        continue;
    }
    if (chunk_status.failed() || chunk.empty()) break;
    received_bytes += chunk.size();
}
```

A call whose `body_delivery` is `ucall_body_delivery_streamed_k` is pulled through `response_t::body_chunk`, while `response_t::body` reads empty.
A pull never waits: with nothing decoded yet it answers `status_code_t::would_block_k`, and an empty `take_completed` advances the client.
Destroy the response early to close its connection, as the [C rules](../c/README.md#streamed-response-bodies) describe.

## Noise Keys

Interfaces and calls can run over the Noise protocol instead of plain TCP, authenticating both sides by 32-byte Curve25519 static keys.

```cpp
auto [server_keys, server_keys_status] = uc::noise_key_generate();
auto [client_keys, client_keys_status] = uc::noise_key_generate();

auto admit_client = [&client_keys](ucall_noise_key_t const& key) noexcept {
    return uc::noise_keys_equal(key, client_keys.public_key);
};
uc::interface_t const interfaces[] {{.address = "0.0.0.0:8546",
                                     .security = ucall_security_noise_xx_k,
                                     .noise_private_key = &server_keys.private_key,
                                     .peer_authorizer = admit_client}};
auto [server, server_status] = uc::server_t::make(interfaces);

auto admit_server = [&server_keys](ucall_noise_key_t const& key) noexcept {
    return uc::noise_keys_equal(key, server_keys.public_key);
};
auto [client, client_status] = uc::client_t::make(
    {.max_concurrent_connections = 1, .noise_private_key = &client_keys.private_key, .peer_authorizer = admit_server});
```

`noise_key_generate` draws from the operating system's entropy and fails with `status_code_t::io_k` when it is refused.
`noise_key_derive` recovers the public half of a stored private key, which peers compare in their authorizers.
IK and KK name the peer through `client_call_options_t::noise_peer_key` and `interface_t::noise_peer_key`, and both sides may share a `noise_pre_shared_key`, as the [C rules](../c/README.md#noise-keys) describe.
A handler reads the client's authenticated key through `server_t::request_peer`.

## Errors

Every fallible verb answers a `status_t`, or an `expected<T>`, a plain pair of a value and its `status_t` unpacked as `auto [value, status]`, whose value is default-constructed on failure.
A `status_t` carries a `status_code_t` and an optional static `note` beside it, so nothing allocates on the failure path, and `status == status_code_t::timeout_k` compares the code.
Recovery branches on the code, while the note names the broken step or resource for logs, falling back to the status name.
A mistake the binding catches before calling the library, like asking for an interface the server lacks, reports the status the library would have used.

```cpp
auto [client, client_status] = uc::client_t::make({.max_concurrent_connections = 1});
auto [response, status] = client.get("http://127.0.0.1:1/");
if (status == uc::status_code_t::connection_failed_k) fmt::println(stderr, "nobody listens: {}", status.note);

```

A submitted call that fails completes with a failed `completed_t::response`, and HTTP error statuses are ordinary responses; the [status table](../c/README.md#errors) lists every code.
`status_name`, `io_backend_name` and `cpu_class_name` spell stable names, like "linux-uring618" and "intel-icelake", and their `_from_name` twins parse them back, failing with `status_code_t::invalid_argument_k` on a name no value has.
`version_name()` spells the linked library's version, candidate suffix included, and `decode_percent` decodes a path or a query value, which requests hold still percent-encoded.

## Threads & Polling

The interface starts no threads and needs no runtime: every callback runs on a thread the application gave to a polling call, typically a thread of its own ForkUnion pool.
Each event loop and each pooled batch endpoint has one polling owner at a time, so a caller-exclusive pool spawns one thread per loop and one per pooled endpoint.
A deferred reply or pull finishes as its event loop polls, so its awaiter re-polls through the caller's scheduler, which a pool thread runs between its `take_call` rounds.
A client bound to a server through `client_options_t::server` is used on that loop's thread, where its blocking calls would wait forever.
Stops, drains and the CPU class rule follow the [C rules](../c/README.md#threads--polling), so `ucall_cpu_class_serial_k` is the safe ceiling on machines mixing CPU generations.

## Design

The interface is a thin layer over UCall's native library, and every rule below follows from that.

- __Blocking stays simple, deferring stays symmetric.__
  A reply that is final on return answers a `status_t`, and one that may finish later answers a `deferred` that `wait`s, is awaited through `co_await call.wait(loop)`, or waits as it is destroyed, as Rust's `Deferred` does when dropped.
- __Ownership is a type, not a flag.__
  A reply takes its `request_t`, a dropped request waits for its loop's deadline, a `response_t` frees itself, and a `deferred` never moves, so the stack or the coroutine frame holding it outlives the call.
- __Handlers stay the caller's, never boxed.__
  A function or a member is a template argument and an object or a callable with state stays the caller's until the server or client is destroyed, so registration copies no closure, and every handler is `noexcept`, as no fault can unwind through the library.
- __Polling allocates nothing.__
  Blocking verbs keep their outcome on the stack, a deferred call keeps it inside itself, and an awaiter posts two words, a function and its own address, into the caller's scheduler, as Rust's waker does.
  A server and a client hold their handles alone: the library hands each callback its server, and a blocking call takes its own completion out of the library's queue.

Heap allocations per path, beside the Rust crate's:

| Path                       | Rust          | C++                                   |
| :------------------------- | :------------ | :------------------------------------ |
| Blocking verb              | 0             | 0                                     |
| Each handler call          | 0             | 0                                     |
| Deferred reply or pull     | 0             | 0, the `deferred` lives in the caller |
| Await                      | 0             | 0 in the binding                      |
| Endpoint registration      | 0             | 0                                     |
| Client start               | call tables   | 0                                     |
