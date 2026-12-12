# UCall for C

The C ABI is UCall's one versioned interface: one named argument struct per verb, and a `ucall_outcome_t` for every failure.
The [C++](../cpp/README.md), [Python](../python/README.md), [Rust](../rust/README.md), [Go](../golang/README.md) and [Mojo](../mojo/README.md) bindings wrap it and keep its polling model, in which the application starts every thread.
Each section below also holds the rules every binding shares, and the other guides link to it.

## Installation

Include `ucall/ucall.h` for the whole interface, or `types.h`, `client.h` and `server.h` beneath `ucall/` separately.
Link `ucall::static` or `ucall::shared`, each one library holding every enabled backend.
An installed tree or the SDK archive finds them through `find_package(ucall)`, and the shared library through `pkg-config --libs ucall` too.
[Build Controls](../cmake/README.md) lists the toolchains, switches and install components.

```sh
cmake -B build -D UCALL_BUILD_TEST=ON -D UCALL_BUILD_EXAMPLES=ON && cmake --build build
build/ucall_test_c && build/ucall_example_hello
```

## Quickstart

A server on a free loopback port greets whoever `GET /hello/{name}` names, and a client bound to the server's event loop calls `/hello/world` on the same thread.
Each `ucall_server_take_call()` round advances both, until the completion arrives.
The program prints the body and exits nonzero unless it reads "Hello, world"; it is [`examples/hello.c`](../examples/hello.c).

```c
#include <stdio.h>
#include <string.h>

#include "ucall/ucall.h"

static int failed(ucall_outcome_t const* outcome) {
    if (outcome->status == ucall_status_success_k) return 0;
    fprintf(stderr, "%s: %s\n", ucall_status_name(outcome->status), outcome->message);
    return 1;
}

static void hello(ucall_server_t server, ucall_received_http_request_t request, void* context) {
    char const* greeting = (char const*)context;
    ucall_outcome_t outcome = {0};
    ucall_bytes_view_t name = {0};
    ucall_server_request_path_parameter_t parameter = {.server = server,
                                                       .outcome = &outcome,
                                                       .request = request,
                                                       .name = {(ucall_byte_t const*)"name", 4},
                                                       .value = &name};
    ucall_server_request_path_parameter(&parameter);
    ucall_reply_part_t parts[2] = {
        {.kind = ucall_reply_part_bytes_k, .data.bytes = {(ucall_byte_t const*)greeting, strlen(greeting)}},
        {.kind = ucall_reply_part_bytes_k, .data.bytes = name}};
    ucall_server_reply_vectored_t reply = {.server = server,
                                           .outcome = &outcome,
                                           .request = &request,
                                           .parts = parts,
                                           .parts_count = 2};
    ucall_server_reply_vectored(&reply);
}

static char greeting[] = "Hello, ";

int main(void) {
    ucall_network_interface_t listener = {.address = {(ucall_byte_t const*)"127.0.0.1:0", 11},
                                          .max_concurrent_connections = 1};
    ucall_server_options_t options = {.interfaces = &listener, .interfaces_count = 1}, resolved = {0};
    ucall_server_t server = NULL;
    ucall_outcome_t outcome = {0};
    ucall_server_init_t init = {.server = &server, .outcome = &outcome, .options = &options, .resolved = &resolved};
    ucall_server_init(&init);
    if (failed(&outcome)) return 1;
    ucall_server_add_http_endpoint_t route = {.server = server,
                                              .outcome = &outcome,
                                              .uri_template = {(ucall_byte_t const*)"/hello/{name}", 13},
                                              .verb = ucall_verb_get_k,
                                              .callback = hello,
                                              .context = greeting};
    ucall_server_add_http_endpoint(&route);
    if (failed(&outcome)) return 1;

    // A client bound to the server's event loop advances whenever that loop is polled.
    ucall_client_options_t client_options = {.max_concurrent_connections = 1, .server = server};
    ucall_client_t client = NULL;
    ucall_client_init_t client_init = {.client = &client, .outcome = &outcome, .options = &client_options};
    ucall_client_init(&client_init);
    if (failed(&outcome)) return 1;
    char url[128];
    ucall_bytes_view_t address = resolved.interfaces[0].address;
    snprintf(url, sizeof url, "http://%.*s/hello/world", (int)address.length, (char const*)address.data);
    ucall_client_call_t call = {.client = client,
                                .outcome = &outcome,
                                .url = {(ucall_byte_t const*)url, strlen(url)},
                                .verb = ucall_verb_get_k};
    ucall_client_call(&call);
    if (failed(&outcome)) return 1;

    ucall_completed_call_t completed = {0};
    ucall_server_take_call_t poll = {.server = server, .outcome = &outcome, .timeout_microseconds = 1000};
    ucall_client_take_completed_call_t take = {.client = client, .outcome = &outcome, .call = &completed};
    do {
        ucall_server_take_call(&poll);
        if (failed(&outcome)) return 1;
        ucall_client_take_completed_call(&take);
    } while (outcome.status == ucall_status_would_block_k);
    if (failed(&outcome) || failed(&completed.outcome)) return 1;
    ucall_bytes_view_t body = {0};
    ucall_client_response_body_t body_read = {.response = completed.response, .outcome = &outcome, .body = &body};
    ucall_client_response_body(&body_read);
    printf("%.*s\n", (int)body.length, (char const*)body.data);
    int greeted = body.length == 12 && memcmp(body.data, "Hello, world", 12) == 0;

    ucall_client_response_free(completed.response);
    ucall_client_free(client);
    ucall_server_stop(server);
    ucall_server_free(server);
    return greeted ? 0 : 1;
}
```

## Serving

Initialize the server, then register routes from any thread until the first loop opens or the first stop; later registrations answer `ucall_status_contended_k`.
Templates capture `{name}` segments and a greedy `{*name}` tail, and registering one template and verb twice answers `ucall_status_already_exists_k`.
Routing is exact: empty segments are segments and a trailing slash is significant, so `/users` and `/users/` are different paths.
Literal segments match before captures, and captures before a trailing wildcard.
A path no route takes answers 404, and a path whose routes take other verbs answers 405 with `allow`.
GET routes serve HEAD, `OPTIONS` answers 204 with `allow`, and a request that cannot be parsed answers 400, 413 or 501 before reaching any handler.
`Expect: 100-continue` gets its interim response once the request is next and its body is wanted.

`ucall_server_take_call()` drives one loop with a bounded wait, and a zero timeout performs one nonblocking progress round.
`ucall_server_take_calls()` drives it continuously until `ucall_server_stop()` or failure.
An interface's `listen_descriptor` accepts on a listening socket the caller opened, such as one systemd passed in, instead of binding `address`; UCall accepts on duplicates and never closes it.
The resolved options fill each interface's `memory_domain` with the NUMA node the kernel ties its device to, or -1, so the application inits and polls from threads there; UCall places nothing by it.
The `metrics_*` configuration reports StatsD counters, and `log` receives every line the server writes.

Once an interface holds its whole `max_concurrent_connections` budget, a new peer evicts the idle keep-alive connection that progressed least recently.
A connection that has not yet carried a request is never idle in this sense, so it is never evicted: its peer may have sent that request already.
A server interface's `max_pipelined_requests` bounds the requests one connection holds at once; zero means one, and replies leave in request order.
Replies shorter than a page and ready together leave in one gathered send, up to what the socket's send buffer takes, on every POSIX backend; IOCP and Registered I/O send them one at a time.
`max_request_bytes` caps a request's head and buffered body, answering 413 past it.

The first `ucall_server_stop()` drains: listeners and idle connections close, and every held request gets its reply before its connection closes.
That reply is its handler's own, or the loop's 504 once the reply deadline passed, and a second stop cuts what is still in flight.
`ucall_server_close()` stops accepting requests and drains as that first stop does.
Each loop retires on the thread that polled it, whose takes keep polling it until one answers `ucall_status_connection_closed_k`, or in the close when no thread did.
Backends other than io_uring let the close poll a loop once the take polling it on another thread returned.
An io_uring ring admits only the thread that first entered it, so there the close waits for that thread's next take, unless a second stop cut the server first, as every free does.
The requests the server already handed out stay answerable until the drain ends, while a later stop still cuts.
Once every loop retired, the close releases their sockets and listeners, queues and buffers, then the routes, reply directories and batch buffers, at once, leaving a shell whose later takes answer `ucall_status_uninitialized_k`.
A close never runs from a callback of a call it holds, such as an endpoint or batch callback of its server, as the drain waits for that call.
Statistics reads, registrations and binds on a closed server, every verb on a request it handed out, and every call and take on its bound clients answer `ucall_status_uninitialized_k`.
`ucall_client_close()` cancels the client's calls in flight and releases its connections and buffers, and its later calls, takes and streamed body pulls answer the same way.
A bound client's loop cancels its calls on its next round, and the responses a client already returned stay readable, as they live in a pool that outlives it.
Both closes return nothing, do nothing for `NULL` or a repeat, and leave the free to delete the handle.
They exist for languages whose handles are shared references; C, C++ and Rust may call the free alone, which does the close's work first.
Stop the server, join its polling threads, and finish application use of retained requests before freeing it; native I/O retirement during teardown can block.

## Requests

Request handles own immutable received bytes and can outlive their callback until a reply or `ucall_server_release()` consumes them or the server is freed.
Each request can be replied to independently, from any thread, including after the callback returns, while responses still leave each connection in request order.
A request no reply claims within the server's `reply_timeout_microseconds`, 30 seconds unless set, is answered 504 by its loop, a drain included.
The holder's later reply then answers `ucall_status_already_exists_k`, and a reply or a release gives the handle back, so a forgotten request costs its peer a timeout and never hangs a stop.
`ucall_server_release()` answers 500 at once, for a holder that knows it will not reply, and leaves a begun streamed reply for its holder to end.
`ucall_server_identity()` numbers each server uniquely, so every binding stamps its requests with it and refuses a verb naming another server, with `ucall_status_invalid_argument_k`, before touching the request.

`ucall_server_request_path()` answers the request target without its query, still percent-encoded, beside the segment and parameter accessors, and `ucall_server_request_query()` answers the raw query after the first `?`.
`ucall_decode_percent()` decodes the `%XX` escapes of either, and `+` as a space in a query.
`ucall_server_request_fields_count()` and `ucall_server_request_field()` walk the header fields in arrival order, names lowercased and values trimmed, beside the case-insensitive `ucall_server_request_header()`; responses offer the same pair.
`ucall_server_request_peer()` reports which configured interface a request arrived on, the peer's authenticated Noise static key, zero on plaintext interfaces, and its `ucall_peer_address_t`: IPv4, IPv6 with its scope, or AF_UNIX.
Multipart bodies are read part by part through `ucall_server_request_parts_count()` and `ucall_server_request_part()`.
The body arrives whole, decoded from chunked framing if it was sent that way, and every byte view has an explicit length, including empty and binary values.
Every reply takes a pointer to the request handle and clears it once it took the request, on success, on connection closure, or with a reply left deferred, so a caller holding a non-null handle knows it still owes a reply.

## Files & Streams

A streamed reply opens with `ucall_server_reply_begin()`, takes any number of `ucall_server_reply_append()` calls, and closes with exactly one `ucall_server_reply_end()`:

```c
/** The stream's outcome, which lives until the loop makes it final, as a request's context may. */
static ucall_outcome_t streamed;

static void rows(ucall_server_t server, ucall_received_http_request_t request, void* context) {
    ucall_bytes_view_t headers[1] = {{(ucall_byte_t const*)"content-type: text/csv", 22}};
    ucall_server_reply_begin_t begin = {
        .server = server, .outcome = &streamed, .request = &request, .headers = headers, .headers_count = 1};
    ucall_server_reply_begin(&begin);
    if (ucall_outcome_status(&streamed) != ucall_status_deferred_k) return; // refused, or the peer left
    ucall_outcome_t outcome = {0};
    for (int row = 0; row != 3 && outcome.status == ucall_status_success_k; ++row) {
        char line[32];
        int length = snprintf(line, sizeof line, "%d,%d\n", row, row * row);
        ucall_reply_part_t part = {.kind = ucall_reply_part_bytes_k,
                                   .data.bytes = {(ucall_byte_t const*)line, (size_t)length}};
        ucall_server_reply_append_t append = {
            .server = server, .outcome = &outcome, .request = request, .parts = &part, .parts_count = 1};
        ucall_server_reply_append(&append);
    }
    ucall_server_reply_end_t end = {.server = server, .request = &request};
    ucall_status_t ended = ucall_server_reply_end(&end); // `streamed` turns final once every part is sent
}
```

The begin's outcome stays `ucall_status_deferred_k` for the stream's whole life, so the memory and files appended stay the caller's until it is final: success once the end and every part were sent, or the failure that cut the stream.
A lost connection cuts a stream, and so does a reply deadline passing without a part, which closes its connection after what was sent, so a stream its holder abandons still becomes final.
The stream is chunked for HTTP/1.1 peers, keeps identity framing when its headers declare `Content-Length`, and is delimited by the close for HTTP/1.0 peers.
An append reports `ucall_status_would_block_k`, queueing nothing, while the socket lags too far behind; retry once the peer catches up.

Vectored replies and stream chunks take reply parts of four kinds.
Bytes are copied before the call returns, and memory is sent in place until the kernel let go of it.
A file part is a range of a descriptor the caller keeps open until the outcome is final, and a path part a range of a file opened beneath one of the interface's `reply_directories`.
A worker thread holding a retained request answers with a header and a file, while another thread polls the loop that sends it:

```c
ucall_outcome_t sent = {0}; // kept alive until it leaves ucall_status_deferred_k
ucall_reply_part_t parts[2] = {
    {.kind = ucall_reply_part_bytes_k, .data.bytes = {(ucall_byte_t const*)"frame:", 6}},
    {.kind = ucall_reply_part_path_k, .data.path = {.directory_index = 0, .relative_path = name}},
};
ucall_server_reply_vectored_t reply = {
    .server = server, .outcome = &sent, .request = &request, .parts = parts, .parts_count = 2};
ucall_server_reply_vectored(&reply);
if (ucall_outcome_wait(&sent) != ucall_status_success_k)
    fprintf(stderr, "%s: %s\n", ucall_status_name(sent.status), sent.message);
```

The event loop opens path parts unbuffered and switches a caller's descriptor to unbuffered, blocking reads when its part is queued: `O_DIRECT` on Linux and FreeBSD and `F_NOCACHE` on macOS, while Windows reopens the file unbuffered.
It refuses a descriptor that cannot switch, and reads aligned extents itself before sending the requested slice.
Paths are copied before the call returns, and empty or absolute paths, `..` components and any resolution leaving the directory are refused.
A reply with file or path parts publishes its outcome as `ucall_status_deferred_k`, then success once they are sent, or the cause.
A part failing before the head replaces the reply with 404 for a missing, unreadable or irregular file, 416 for a range past its end and 500 otherwise, while a failure after the head resets the connection.
Windows and reply segments of a page or more leave through zero-copy sends where the backend has them, so a connection closes only once the kernel let go of what it sent, and resets a peer that stops acknowledging by the linger deadline.
Shorter segments copy, as pinning them costs more than the copy.

An endpoint registered with `body_delivery` set to `ucall_body_delivery_streamed_k` runs once the head is parsed, and each `ucall_server_request_body_chunk()` takes every byte decoded since the last pull.
The view stays valid until the next pull, and reads empty once the body ended; on a buffered endpoint the first pull answers the whole body.
The connection reads on only once the previous bytes were pulled, so a slow handler slows its own peer alone, and no request pipelined behind the body parses before it ended.
A pull from another thread finishes later through its outcome, while a pull on the request's polling thread with nothing decoded answers `ucall_status_would_block_k`, as nothing arrives while that round runs.
So handlers hand streamed requests over to be pulled between rounds or on another thread, rather than pull them inside the callback.

## Batches

Batch callbacks receive the server, a counted array of retained request handles, and the registered context, as request callbacks receive the server, one request and the context.
The array is valid only during the callback; copy its handles into application-owned storage to defer work without copying request bytes.
A batch is due as soon as `min_batch_size` requests wait, holds at most `max_batch_size`, and goes smaller once its oldest request waited `max_latency_microseconds`; zeros mean 1, 32 and 10 milliseconds.
Every loop deposits into one queue per pooled batch endpoint, so batches mix requests from all loops, and the callback runs on the thread polling the endpoint through `ucall_server_take_pooled_batch()` or `ucall_server_take_pooled_batches()`, never on an event loop.
The queue holds as many requests as the interfaces admit at once, connections times pipelined requests, and refuses more with 503.
A stop answers the requests still queued without calling the callback, and a request a callback neither answers nor keeps is answered 504 at its deadline.
`ucall_server_batch_endpoint_statistics()` counts batches and requests, and splits the batches into those __filled__ on reaching the maximum, __ready__ on reaching the minimum, and __expired__ once the latency passed.
A local batch endpoint, from `ucall_server_add_http_local_batch_endpoint()`, keeps one batch per event loop instead and fires it inside `ucall_server_take_call()` on that loop, with no polling owner, and its callback must not take calls itself.

The batch endpoint's polling owner can also manage the queues the batch feeds, with no thread of its own per queue.
Each USearch, UStore and UForm executor runs one call at a time, and a deferred call on a caller-exclusive executor finishes on that executor's threads, so the owner submits one deferred call per executor and replies from the status words:

```c
ucall_server_take_pooled_batch(&take);              // its callback copies the request handles out
search.completion = usearch_completion_deferred_k;  // every query of the batch, in one call
usearch_dense_search(&search);
read.completion = ustore_completion_deferred_k;     // every document of the batch, in one call
ustore_docs_read(&read);
while (usearch_outcome_status(search.outcome) == usearch_status_deferred_k ||
       ustore_outcome_status(read.outcome) == ustore_status_deferred_k)
    ucall_server_take_call(&call);                  // a round of the plain endpoints, up to its timeout
reply_to_each(requests, &search, &read);            // ucall_server_reply_content per request
```

## Calling

`ucall_client_call()` submits without driving the network, and `ucall_client_take_completed()` drives every accepted call and retrieves a batch of finished ones:

```c
ucall_client_options_t options = {.max_concurrent_connections = 4, .max_pipelined_calls = 16};
ucall_client_t client = NULL;
ucall_outcome_t outcome = {0};
ucall_client_init_t init = {.client = &client, .outcome = &outcome, .options = &options};
ucall_client_init(&init);

static char const url[] = "http://127.0.0.1:8545/echo";
static ucall_byte_t const bodies[64] = {0};
size_t accepted = 0;
for (size_t index = 0; index != 64; ++index) {
    ucall_client_call_t call = {.client = client,
                                .outcome = &outcome,
                                .url = {(ucall_byte_t const*)url, sizeof url - 1},
                                .verb = ucall_verb_post_k,
                                .body = {bodies + index, 1},
                                .context = (void*)index};
    ucall_client_call(&call);
    accepted += outcome.status == ucall_status_success_k; // a refusal produces no completion
}

ucall_completed_call_t completed[16];
size_t count = 0;
ucall_client_take_completed_t take = {.client = client,
                                      .outcome = &outcome,
                                      .calls = completed,
                                      .capacity = 16,
                                      .count = &count,
                                      .timeout_microseconds = 1000000};
for (; accepted != 0; accepted -= count) {
    ucall_client_take_completed(&take);
    for (size_t index = 0; index != count; ++index) {
        ucall_completed_call_t* done = &completed[index];
        printf("call %zu: %s, HTTP %u\n", (size_t)done->context, ucall_status_name(done->outcome.status),
               (unsigned)ucall_client_response_status(done->response));
        ucall_client_response_free(done->response);
    }
}
ucall_client_free(client);
```

Success of `ucall_client_call()` guarantees exactly one completion, and refusal produces none; a client holding its whole call budget of unretrieved calls refuses more with `ucall_status_contended_k`.
`ucall_client_take_completed_call()` waits for the one call submitted with a given context, as a blocking call does, leaving every other completion queued for the next `ucall_client_take_completed()`.
Keep the URL, headers, body, and security-key inputs allocated and unchanged until completion retrieval, which also returns the call's admission credit.
The connection budget must be positive; a zero call budget uses the connection budget times `max_pipelined_calls`.
Retrieved responses belong to the caller until `ucall_client_response_free()`, and stay readable after the client is freed; client teardown discards unretrieved results.
A client whose `server` option names a server shares that server's event loop, as the Quickstart's does, and its `ucall_client_take_completed()` only pops what that loop finished.
HTTP calls support connection reuse, pipelining, chunked receive framing, redirects, and request deadlines.
Each call's `ucall_client_call_options_t` carries its own timeout in place of the client's, 3 retries and 5 redirect hops by default, its security, and the client and server keys.
A client's `max_pipelined_calls` bounds the calls one connection holds at once, and no call is pipelined behind one that is not idempotent or that sends `Connection: close`.
A pipelined connection lost mid-flight retries its unanswered idempotent calls and finishes the rest with `ucall_status_connection_closed_k`.
Calls a server left unread when it announced a close are sent again on a new connection.
Host names go through a built-in stub resolver driven by the client's own queue: `/etc/resolv.conf` with `search` and `ndots` and `/etc/hosts` on POSIX, the adapters' settings on Windows, AAAA and A over UDP with TCP on truncation, CNAME chains, and answers cached for their TTL.
Connections race the answered addresses as RFC 8305's Happy Eyeballs does.
`max_response_bytes` caps what a call buffers, failing with `ucall_status_overflow_k` past it, and the client's `log` reports failed dials, refused handshakes and refused redirects.

### Streamed Response Bodies

A call whose options set `body_delivery` to `ucall_body_delivery_streamed_k` completes once its head arrived, so a download larger than `max_response_bytes` is pulled through `ucall_client_response_body_chunk()` as it lands:

```c
ucall_bytes_view_t data = {0};
ucall_client_response_body_chunk_t pull = {
    .client = client, .outcome = &outcome, .response = completed[0].response, .data = &data};
size_t polled = 0;
ucall_client_take_completed_t advance = {.client = client, .outcome = &outcome, .count = &polled};
for (;;) {
    ucall_client_response_body_chunk(&pull);
    if (outcome.status == ucall_status_would_block_k) {
        ucall_client_take_completed(&advance); // moves the bytes, retrieving nothing
        continue;
    }
    if (outcome.status != ucall_status_success_k || !data.length) break; // a failure, or the end
    fwrite(data.data, 1, data.length, stdout);
}
ucall_client_response_free(completed[0].response);
```

Each pull hands every byte decoded since the last one, valid until the next pull or the response's free, and an empty view once the body ended; bytes decoded before a failure come out before it.
A pull never blocks: it runs on the client's owner thread, the one polling `ucall_client_take_completed()`, and answers `ucall_status_would_block_k` while nothing new arrived.
The connection reads on only once the previous bytes were pulled, so the cap bounds the head and each framing line rather than the body, and a body has no deadline once its head arrived.
A streamed body is a barrier: the connection takes no new call and answers none pipelined behind it until the body ended.
Redirects stay buffered so they can be followed, and a body already whole with its head, as with bodiless statuses, `HEAD` and small bodies, comes whole from the first pull, then the end.
`ucall_client_response_body()` refuses a streamed response with `ucall_status_invalid_argument_k`, and the pull refuses a buffered one the same way.
Bad chunk framing answers `ucall_status_malformed_k`, and a connection closing early `ucall_status_connection_closed_k`.
The response may be freed on any thread; freeing it before its body ended closes its connection and ends the calls pipelined behind it with `ucall_status_connection_closed_k`, never sending them again.
Freeing the client drops the unpulled bytes of a body still arriving, whose next pull answers `ucall_status_connection_closed_k`.

## Noise Keys

`ucall_noise_key_generate()` draws a static keypair from the operating system's entropy, reporting `ucall_status_io_k` when it is refused, and `ucall_noise_key_derive()` recovers the public key of a stored private key.
An XX interface and an XX client each vet the other's key through a `ucall_peer_authorizer_t`:

```c
static ucall_status_t admit(ucall_noise_key_t const* peer_static_key, void* expected_key) {
    return memcmp(*peer_static_key, expected_key, sizeof(ucall_noise_key_t)) == 0 ? ucall_status_success_k
                                                                                    : ucall_status_peer_rejected_k;
}

ucall_noise_key_t server_private_key, server_public_key, client_private_key, client_public_key;
ucall_outcome_t outcome = {0};
ucall_noise_key_generate_t server_keys = {
    .outcome = &outcome, .private_key = &server_private_key, .public_key = &server_public_key};
ucall_noise_key_generate(&server_keys);
ucall_noise_key_generate_t client_keys = {
    .outcome = &outcome, .private_key = &client_private_key, .public_key = &client_public_key};
ucall_noise_key_generate(&client_keys);
ucall_noise_key_derive_t derive = {.outcome = &outcome, .private_key = &server_private_key, .public_key = &server_public_key};
ucall_noise_key_derive(&derive); // what a restarted server does with its stored private key

ucall_network_interface_t sealed = {.address = {(ucall_byte_t const*)"0.0.0.0:8546", 12},
                                    .max_concurrent_connections = 1024,
                                    .security = ucall_security_noise_xx_k,
                                    .noise_private_key = &server_private_key,
                                    .peer_authorizer = admit,
                                    .peer_authorizer_context = client_public_key};
ucall_client_options_t client_options = {.max_concurrent_connections = 1,
                                         .noise_private_key = &client_private_key,
                                         .peer_authorizer = admit,
                                         .peer_authorizer_context = server_public_key};
```

The client calls `http+noise://` URLs, which imply Noise XX, and a handler reads the client's authenticated key through `ucall_server_request_peer()`.
Under XX both sides learn each other's key during the handshake, so both need an authorizer.
IK clients name the server's key in advance through the call's `noise_peer_key`.
KK has both sides know each other in advance: a KK server interface names its one initiator in `noise_peer_key`, and the call presents its own `noise_private_key` or the client's.
Both sides may also hold a 32-byte `noise_pre_shared_key`, and must match their `key_exchange`, whose zero value is the post-quantum `ucall_key_exchange_x25519_mlkem768_k`.
An authorizer returning any status but success refuses the peer, and that status becomes the connection's outcome.

## Errors

Every verb that can fail writes a `ucall_outcome_t`: a `ucall_status_t` to branch on, and a static `message` naming what broke, else the status's own name, never freed and `NULL` exactly on success.
Statuses 0 to 19 are numbered as in every Unum library, and 20 up are UCall's own, from `ucall_status_connection_failed_k` to `ucall_status_would_block_k`.
`ucall_status_name()` spells a status in lowercase with dashes, as in "already-exists", and `ucall_status_from_name()` reads it back.
Every binding maps the same statuses to its own error type:

| Status                | Meaning                                                           |
| :-------------------- | :---------------------------------------------------------------- |
| `deferred`            | A submitted call has not finished, the only status never final    |
| `out-of-memory`       | An allocation or reservation could not be satisfied               |
| `io`                  | A socket, file or entropy source refused to open, read or write   |
| `malformed`           | The peer sent bytes that do not decode as the expected protocol   |
| `internal`            | The library broke its contract, which points at a defect          |
| `overflow`            | A size exceeds its cap or its representable range                 |
| `uninitialized`       | The handle is `NULL`, never initialized, or closed                |
| `contended`           | A busy handle or a full budget refused the call rather than wait  |
| `unsupported`         | The build, backend or machine lacks the requested feature         |
| `invalid-argument`    | An argument is null, out of range or contradicts another          |
| `not-found`           | The endpoint, header, parameter or file does not exist            |
| `already-exists`      | Registered twice, or the request was already answered             |
| `connection-failed`   | DNS lookup or connection establishment failed                     |
| `connection-closed`   | The connection closed before the exchange completed               |
| `timeout`             | The operation exceeded its time budget                            |
| `handshake-failed`    | The Noise handshake failed to authenticate or agree on keys       |
| `peer-rejected`       | The peer authorizer declined the authenticated static key         |
| `would-block`         | A nonblocking call had no progress to report                      |

```c
ucall_server_add_http_endpoint(&route);
if (outcome.status == ucall_status_already_exists_k)
    fprintf(stderr, "registered twice: %s\n", outcome.message);
else if (outcome.status != ucall_status_success_k)
    fprintf(stderr, "%s: %s\n", ucall_status_name(outcome.status), outcome.message);
```

A verb answers `ucall_status_uninitialized_k` for a `NULL` handle before it reads anything else, then checks its arguments and the state they meet, as each verb's documented statuses list them.
A refusal leaves the server, client and request as they were: a refused reply keeps its request, except one to a closed connection, and a refused call produces no completion.
A deferred outcome reads `ucall_status_deferred_k` until the event loop publishes its final status; poll it with `ucall_outcome_status()` or block with `ucall_outcome_wait()`, never by reading the field.
A completed client call has its own outcome, independent of the acceptance one, and HTTP error statuses are ordinary responses.

## Threads & Polling

UCall creates no threads, and every callback runs on a thread the application gave to a polling call.

- An endpoint callback, and a local batch callback, runs on the thread inside `ucall_server_take_call()` or `ucall_server_take_calls()` for the loop that received the request.
- A pooled batch callback runs on the thread calling `ucall_server_take_pooled_batch()` or `ucall_server_take_pooled_batches()` with the handle its registration returned.
- A server's peer authorizer runs on the polling thread completing the handshake, and a client's on the thread driving the client.
- A deferred reply or pull finishes as its event loop polls, so waiting for one inside a round of that loop's thread waits on itself.

Each loop and each pooled batch endpoint has one polling owner at a time, and a deadline cannot preempt a callback.
The continuous takes run until a stop, while the single takes return after one round, waiting up to their timeout, so a loop of them interleaves polling with other work.
`ucall_server_stop()` works from any thread, callbacks included, and wakes every polling thread.
One owner at a time may submit, poll, or free a client, on any thread, and a client bound to a server advances only as that loop polls, so its blocking waits belong on that loop's thread between rounds.
CPU classes select compiled string, cryptographic, and atomic kernels once, at initialization, under the `cpu_class_ceiling` intersected with the initialization thread's capabilities.
The application keeps those threads on CPUs supporting the picked class; `serial` is the conservative choice for differing capabilities.
Server shutdown uses baseline atomics and native wakeups, so another thread can stop it without entering CPU-specific code.

## Design

- __One name per verb across languages.__
  The bindings put the C verbs on their server and client handles under the same names, such as `take_call`, `request_body_chunk`, `reply_content`, `submit` and `take_completed`, and Go capitalizes them.
- __Backends.__
  Select `automatic`, `posix`, `linux-epollaio`, `linux-uring612`, `linux-uring618`, `bsd-kqueue`, `windows-iocp`, or `windows-rio` in the server or client configuration; explicit unavailable selections fail.
  All variants use the same HTTP/1.1 and Noise connection automata.
- __Zero-copy where the kernel offers it.__
  Both io_uring variants and `linux-epollaio` send file windows and reply segments of a page or more without copying and read files unbuffered on the event loop, while `posix`, `kqueue` and IOCP send by copying.
- __One argument struct per verb.__
  Fields are named at the call site, zeroed fields take their documented defaults, and every fallible verb reports through the outcome its struct points at.
- __Bound clients.__
  A client made with a server's handle runs on that server's event loop, so one thread serves and calls without a second queue.
