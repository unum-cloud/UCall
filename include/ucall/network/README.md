# Network Headers

`network/` turns the queues of [`io/`](../io/README.md), the framing of [`http/`](../http/README.md) and the records of [`tunnel/`](../tunnel/README.md) into servers and clients.
Every template here takes the `network_variant` descriptor from `network.hpp`, which names one queue and one CPU class, and the library instantiates it once per pair.

## Files

- `types.hpp`: the server, client, request and batch handles the C faces cast to, the connection, exchange and reply enums, the linger and unsent limits, and the loop and interface statistics.
- `transports.hpp`: `transport`, one socket's receive and transmit state through handshakes, records, receives and sends, shared by servers and clients.
- `exchanges.hpp`: `endpoint`, `batch_endpoint` and `server_exchange`, one request and the reply it awaits.
- `loops.hpp`: `network_interface`, `interface_acceptor`, `file_window_pool`, `loop_metrics` and `event_loop`, one thread's queue, connections and wakeups.
- `formatting.hpp`: address and acceptor setup, status lines, dates, reply heads, log lines and the range and part checks.
- `replies.hpp`: the reply and file segment lifecycle, from claim and append through the replied queue to sends, file reads and releases.
- `metrics.hpp`: the StatsD lines each event loop times and emits.
- `serving.hpp`: `server_connection` and `serving`, admission, dispatch, streamed bodies and each connection's progress.
- `server.hpp`: `server`, the server handle with its C entry points.
- `resolving.hpp`: the client's asynchronous stub resolver and the Happy Eyeballs order of its answers.
- `client.hpp`: `response`, `response_pool`, `client_connection` and `client`, the client handle with its C entry points.

## Synchronous Handlers

Talking to a remote service often costs more than the work it asks for, and every packet between the application and the network card adds context switches and kernel calls.
The loops hide that cost behind asynchronous queues, while handlers stay ordinary synchronous functions, with no `async`, `await`, futures or promises.
A handler runs on the thread polling its loop, and a deadline cannot preempt it.
For slow work there is no secret pill, only the usual latency-hiding trick: batching.

## Server-Side Batching

Client-side batching packs many calls into one request, which the server must split, dispatch and reassemble itself.
Server-side batching instead collects independent requests from different clients and every loop into one queue per batch endpoint, and hands them to the callback as a counted array of retained handles.
Each request keeps its own reply and transaction boundary, as the [key-value and ledger examples](../../../examples/README.md) show.

```c
ucall_http_batch_endpoint_t infer = NULL;
ucall_server_add_http_pooled_batch_endpoint_t route = {
    .server = server, .outcome = &outcome, .uri_template = {(ucall_byte_t const*)"/infer", 6},
    .verb = ucall_verb_post_k, .callback = score_batch, .context = model,
    .min_batch_size = 16, .max_batch_size = 64, .max_latency_microseconds = 2000, .endpoint = &infer};
ucall_server_add_http_pooled_batch_endpoint(&route);
ucall_server_take_pooled_batches_t drain = {.server = server, .outcome = &outcome, .endpoint = infer};
ucall_server_take_pooled_batches(&drain); // on a thread of its own, never on an event loop
```

A batch is due once `min_batch_size` requests wait, holds at most `max_batch_size`, and goes out smaller once its oldest request waited `max_latency_microseconds`.
Each pooled endpoint has one application thread draining it, so a slow endpoint never holds another's batches or the network.
A local batch endpoint keeps one batch per loop instead and fires it inside that loop's poll.
With `max_pipelined_requests` on an interface and `max_pipelined_calls` on a client, one connection holds several requests at once, so a single client can fill a batch, while replies still leave in request order.
Replies ready together leave in one gathered send, as many as the socket's send buffer takes, on every POSIX backend.

## Caller-Owned Polling

UCall creates no threads.
`ucall_server_take_call()` advances one loop with a bounded wait, a zero timeout performing one nonblocking round, and `ucall_server_take_calls()` drives it until shutdown.
Each loop has one application owner, which must run on a CPU supporting the CPU class picked at initialization, so `serial` is the conservative ceiling when cores differ.
Routes register from any thread until the first loop opens or the first stop, and later registrations answer `ucall_status_contended_k`.

`ucall_server_stop()` wakes the loops from any thread.
The first stop drains: listeners close, idle connections close, and every request already held gets its reply, announced as its connection's last.
A request no handler replied to by the reply deadline is answered 504 by its loop, and a second stop cuts the replies still in flight.
An interface may take a `listen_descriptor` in place of an address, accepting on a TCP or AF_UNIX socket systemd or a supervisor passed in, and never closing it.

## Admission

Once an interface holds its whole connection budget, a new peer evicts the idle keep-alive connection that progressed least recently.
A connection that has not yet carried a request is never idle in this sense, as its peer may have sent that request already.
With none idle, the new peer parks, and a second arrival evicts a connection whose finished reply sent nothing since the parking.
Connections waiting on a handler are never cut, and nothing is cut by a deadline.
A server sets deadlines only on its handlers: a request no reply claimed within `reply_timeout_microseconds`, 30 seconds unless set, is answered 504, and a reply after that answers `ucall_status_already_exists_k`.

## Clients

`ucall_client_call()` submits an exchange without driving the network, and each accepted call produces one final record through `ucall_client_take_completed()`.
A client is initialized, polled and freed by one owner at a time, its request inputs stay unchanged until their completion is retrieved, and each response stays the caller's until `ucall_client_response_free()`, even past the client.
A client made with a server's handle runs on that server's event loop, so one thread serves and calls.

Host names resolve through a stub resolver the client's own loop drives, so a lookup never blocks the polling thread.
It reads `/etc/resolv.conf` with its `search` and `ndots` options and `/etc/hosts` on POSIX, and the adapters' settings on Windows.
Queries for AAAA and A go over UDP and retry over TCP when truncated, follow CNAME chains, and cache answers and refusals for their TTL.
Connections race the answered addresses Happy Eyeballs style, alternating IPv6 and IPv4, waiting 50 ms for an AAAA answer behind an A one and starting the next address 250 ms after the previous one.

## Observability

Every event loop sends StatsD and DogStatsD datagrams to an endpoint the operator names, on a connected UDP socket its own queue drives.
Metrics are opt-in: an empty `metrics_address` sends nothing, as a server should never send packets to a port nobody asked for.
Each `metrics_interval_microseconds`, one second by default, a loop reports the deltas of its counters since its last delivered datagram, its live connections per interface and its refusals by status, and loop zero adds every batch endpoint's queue:

```statsd
myapp.requests:1830|c|#env:prod,region:us-east,loop:0
myapp.connections:127|g|#env:prod,region:us-east,loop:0,interface:0
myapp.refused:4|c|#env:prod,region:us-east,loop:0,interface:0,status:413
myapp.latency:0.045|ms|@0.1|#env:prod,region:us-east,endpoint:/sum,method:POST,status:200
myapp.batch.queue:8|g|#env:prod,region:us-east,endpoint:/infer
```

Request latencies, sampled at `metrics_sample_rate`, ride the same datagrams, under the `metrics_prefix` and `metrics_tags` the options name.
A datagram that fails to send is dropped, and the next one carries its counters, so collectors see every request counted once.
`ucall_server_event_loop_statistics()` and `ucall_server_batch_endpoint_statistics()` read the same counters in process, and the server and client `log` sinks write human or JSON lines.

## Limits

- __No threads:__ every loop and batch endpoint needs an application thread to poll it.
- __No preemption:__ a handler that blocks holds its loop until it returns.
- __HTTP/1.1 over TCP:__ no HTTP/2 multiplexing, QUIC or WebRTC data channels.
- __No peer deadlines:__ a slow peer costs a connection slot, never a cut, until eviction needs it.
