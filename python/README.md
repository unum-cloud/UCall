# UCall for Python

## Installation

The `ucall` package on PyPI serves and calls HTTP, in plaintext or over Noise, from Python:

```sh
pip install ucall
```

Wheels cover CPython 3.12 to 3.15 on Linux, macOS and Windows, plus the free-threaded 3.14t and 3.15t, where the module declares it runs without the interpreter lock, and a source build needs CMake and a C++23 compiler: GCC 15, Clang 22 with libstdc++ 15 or libc++ 22, Xcode 26 or VS 2026.
The package picks its I/O backend and CPU kernels when a server or client starts, so one wheel adapts to the kernel and CPU it runs on.

## Quickstart

A server answers on one or more interfaces, and a client calls it; neither starts a thread.

```python
import concurrent.futures

import ucall

server = ucall.Server(ucall.Interface("127.0.0.1:0"))


@server.get("/hello/{name}")
def hello(name: str):
    return f"Hello, {name}"


with concurrent.futures.ThreadPoolExecutor(max_workers=server.event_loops) as pool:
    polling = [pool.submit(server.take_calls, loop) for loop in range(server.event_loops)]
    client = ucall.Client(max_concurrent_connections=1)
    response = client.get(f"http://{server.addresses[0]}/hello/world")
    server.stop()
assert bytes(response.body) == b"Hello, world"
```

One pool worker polls each event loop, the client blocks in `get` until its response arrives, and `stop` releases the workers, which the pool joins as the block ends.
`server.run()` serves a server of one event loop on the calling thread instead.

## Serving

`ucall.Server` takes the interfaces to answer on, and `backend` and `cpu_class_ceiling` keywords naming a `ucall.Backend` member and a `ucall.CPUClass` member or `None`.
The ceiling caps the CPU class rather than demanding it: the newest compiled class fitting both it and the machine runs, and `server.cpu_class_ceiling` reports that class.
Leaving a `with ucall.Server(...) as server:` block calls `server.close()`, which drains the server as a first `stop()` does.
Requests already received can still reply, while the server's other verbs and those of the clients bound to it raise `UninitializedError`.
Never close a server from its own handler, as the drain waits for the call running it.
`client.close()` refuses the client's later verbs and the pulls of its streamed bodies the same way, while its responses stay readable.
Either close releases its sockets, buffers and threads at once, after the server's drain.
An `Interface` is an address, optionally pinned to a Linux device, with its own security and admission limits, so one server answers plaintext on loopback and Noise on the wire at once.
`server.memory_domains` reports the NUMA node the kernel ties each interface's device to, or -1, so the application inits and polls from threads there; UCall places nothing by it.
It admits 1024 connections by default and reads one request per connection at a time unless `max_pipelined_requests` allows more, while replies still leave in request order.
Once an interface holds its whole `max_concurrent_connections=` budget, a new peer evicts the idle keep-alive connection that progressed least recently.
A connection that has not yet carried a request is never idle in this sense, so it is never evicted: its peer may have sent that request already.
`max_request_bytes=` answers 413 past its size, `reply_directories=` names the directories a `ucall.Path` part resolves beneath, and `descriptor=` takes a listening socket that systemd or a supervisor opened in place of an address, which the server never closes.
Without interfaces the server answers on `ucall.DEFAULT_ADDRESS`, "127.0.0.1:8545", and port zero binds a free port, which `server.addresses` reports.

```python
import ucall

public = ucall.Interface("0.0.0.0:0", event_loops=4, max_concurrent_connections=16_384, max_pipelined_requests=16)
health = ucall.Interface("127.0.0.1:0", max_concurrent_connections=4)
server = ucall.Server(public, health, backend=ucall.Backend.AUTOMATIC, cpu_class_ceiling=ucall.CPUClass.SERIAL)
print(f"{server.event_loops} event loops on {server.backend.name} with {server.cpu_class_ceiling.name} kernels")


@server.get("/users/{user}/files/{*path}")
def listing(user: str, path: str):
    return {"user": user, "path": path}
```

Endpoints register before the first loop opens, with `add_http_endpoint` taking any `Verb` and `get`, `post`, `put`, `delete` and `patch` naming one; `add_http_endpoint` without a handler decorates, and each decorator returns the function unchanged.
Templates capture `{name}` segments and a greedy `{*name}` tail, literal segments match before captures, and registering one template and verb twice raises `ucall.Error` with `Status.ALREADY_EXISTS`.
Routing is exact, so `/users` and `/users/` are different paths.
A path no endpoint matches answers 404, one whose endpoints take other verbs answers 405 with an `allow` header, a GET endpoint also serves HEAD, `OPTIONS` answers 204 with the same `allow` list, and a request that cannot be parsed answers 400, 413 or 501 before reaching any handler.

### Typed Parameters

Annotate a handler's parameters, and each binds by name from the path, the query or a JSON body, converted to its type:

```python
@server.get("/search/{index}")
def search(index: str, query: str, limit: int = 10, exact: bool = False):
    return {"index": index, "query": query, "limit": limit, "exact": exact}


@server.post("/scale")
def scale(value: float, factor: float = 2.0):
    return value * factor
```

Registration reads a handler's signature once, and each parameter annotated `str`, `int`, `float`, `bool` or `bytes`, or left bare, binds by name from the first place that has it: a template placeholder, the percent-decoded query, a JSON object body parsed once in C, or its default.
So `GET /search/docs?query=cats&exact=yes` calls `search("docs", "cats", 10, True)`, and `POST /scale` with `{"value": 1.5}` answers `3.0`.
Text converts as `int(text)` and `float(text)` do, `bool` reads "1", "true", "yes" and "on" or "0", "false", "no" and "off" in any case, and a JSON value must already have the annotated type, except that an integer widens to `float` and a string encodes to `bytes`.
A missing or malformed value answers 400 with the reason as plain text, such as "missing parameter 'limit'", without calling the handler.
Registration raises `TypeError` for `*args`, `**kwargs`, more than 16 parameters, an annotation outside that list, or an `async def` handler, since handlers run on the polling thread.
A returned `bytes`, `bytearray` or `memoryview` replies as application/octet-stream, a `str` as UTF-8 text/plain, anything else as application/json, and None as 204.

### Raw Requests

Take the request itself when a handler needs its verb, headers or body as they arrived:

```python
@server.add_http_endpoint("/anything", ucall.Verb.ANY)
def anything(server: ucall.Server, request: ucall.Request):
    server.reply_error(request, 501, f"{server.request_verb(request).name} is not served\n")
```

A handler taking `(server, request)`, the second annotated `ucall.Request`, receives the server and the request, as the C callback does, and answers through the server's verbs, as [Requests](#requests) shows; a coroutine it starts answers later, as [Files & Streams](#files--streams) shows.
A handler's exception reaches `sys.unraisablehook` and answers 500, and the loop keeps serving.
`log=` on the server receives each line it writes as a `ucall.LogLevel` and a `str`, filtered by `log_level=` and shaped by `log_format=`, and `metrics=ucall.Metrics(address, sample_rate, prefix, tags, interval_microseconds)` sends StatsD datagrams from every event loop.
`server.event_loop_statistics(loop)` copies one loop's counters as a dict, from any thread while the loop runs; divided by `requests`, they price one call.

## Requests

A `Request` is a handle: the C request and the identity of the server that received it.
Every read and reply is a verb on that `Server`, named after its C verb and taking the request first, and each checks the identity before touching the handle, so a request passed to another server raises `ucall.InvalidArgumentError`.
The reads copy out of the received bytes: `request_verb`, `request_path`, `request_query`, `request_path_parameter(request, name)`, `request_query_parameter(request, name)` and `request_header(request, name)`, with `request_peer` naming where it came from.
Paths, queries, path parameters and query values stay percent-encoded as sent, header names match case-insensitively, a lookup that finds nothing answers None, and the body arrives whole, decoded from chunked framing if it was sent that way.
`request_fields` lists every header field in arrival order as `(name, value)` bytes, names lowercased and values trimmed, as a proxy forwards a head.
`request_peer` is a tuple of the interface's index in the server's arguments, the client's 32-byte static key, 32 zero bytes on a plaintext interface, and its address: an `(ipaddress, port)` pair, "" for an AF_UNIX peer, or None.

```python
import ucall

server = ucall.Server(ucall.Interface("127.0.0.1:0"))


@server.post("/orders/{order}")
def order(server: ucall.Server, request: ucall.Request):
    token = server.request_header(request, "authorization")
    if token is None:
        server.reply_error(request, 401, "sign in first\n")
        return
    receipt = f"{server.request_path_parameter(request, 'order')} by {token}".encode()
    server.reply_content(request, receipt, status=201, headers=("content-type: text/plain", "cache-control: no-store"))
```

`server.request_body(request)` is a read-only `memoryview` over the received bytes, so `bytes(...)` copies the body and `numpy.frombuffer(...)` views it without a copy.
Such a view stays valid until the reply, which frees those bytes, so a reply is refused with `BufferError` while any is alive.
The one view a reply accepts is the body view itself passed as the reply body, which it releases first, so `server.reply_content(request, server.request_body(request))` echoes without a copy.

`reply_content(request, body, status, headers)` sends any bytes-like body, copied before it returns, with "name: value" header lines, and Content-Length, Date and Server are generated; `reply_error(request, status, message)` sends a plain-text error.
Either consumes the request, so a second reply raises `ucall.AlreadyExistsError`, and later reads raise `ucall.Error`.
A request may be kept past its handler and answered later, from any thread, once, while responses still leave each connection in request order.
Dropping a request does nothing: its event loop answers it 504 once `reply_timeout_microseconds=`, a `Server` keyword defaulting to 30 seconds, passed without a reply, and a later reply raises `ucall.AlreadyExistsError`, while `server.release(request)` answers 500 sooner and a stop answers every request still held.
A reply to a closed connection still consumes the request silently; any other failed reply raises `ucall.Error` and keeps it.

`server.request_path_segments(request)` is a tuple of the path's components as `bytes`, and `server.request_parts(request)` a tuple of `ucall.RequestPart(name, content_type, data)` for a `multipart/form-data` body.
Each part's `data` views the received bytes like the body does, and refuses the request's reply until every such view is gone.

## Files & Streams

Handlers run inside the polling call, so a reply or a pull that finishes later belongs to a coroutine: the handler hands it to a queue the application owns, and the thread polling the loop runs it between rounds, where no pull waits on its own loop.

```python
import asyncio
import collections

import ucall

handed = collections.deque()


async def serve(server: ucall.Server, event_loop: int):
    """Polls one event loop and runs the coroutines its handlers hand over between rounds."""
    running = set()
    while server.take_call(event_loop, timeout_microseconds=1_000):
        while handed:
            task = asyncio.create_task(handed.popleft())
            running.add(task)
            task.add_done_callback(running.discard)
        await asyncio.sleep(0)
```

Each pool worker runs `asyncio.run(serve(server, loop))` for its loop in place of `server.take_calls(loop)`, and these verbs answer what the coroutines await.

| Verb                                              | Returns             | Final when         |
| :------------------------------------------------ | :------------------ | :----------------- |
| `reply_vectored(request, parts, status, headers)` | a `ucall.Deferred`  | every part is sent |
| `reply_begin`, `reply_append`, then `reply_end`   | a `ucall.Deferred`¹ | every part is sent |
| `request_body_chunks(request)`                    | `memoryview`s²      | the body ended     |

> ¹ From `reply_begin`, the other two answering None.
> ² Through an async iterator, or an iterator on any other thread.

### Serving a File

Reply with a file beneath a served directory, while the event loop opens and sends it:

```python
server = ucall.Server(ucall.Interface("0.0.0.0:8080", reply_directories=["/srv/videos"]))


async def send_video(server: ucall.Server, request: ucall.Request, name: str):
    await server.reply_vectored(request, [ucall.Path(0, name)])


@server.get("/videos/{name}")
def video(server: ucall.Server, request: ucall.Request):
    handed.append(send_video(server, request, server.request_path_parameter(request, "name")))
```

`reply_vectored` concatenates bytes-like objects, `ucall.Memory(buffer)`, `ucall.Path(directory, path, offset=0, length=0)` and `ucall.File(descriptor, offset=0, length=0)` into one body whose Content-Length is measured from the files.
A `Path` resolves beneath the named `reply_directories` entry, and the event loop opens, reads and closes it unbuffered.
A `File` is the caller's regular file, or an object whose `fileno()` answers one; UCall never closes it, and the `Deferred` keeps it open until the reply is final.
Queuing it switches the open file description it shares with the caller to unbuffered, blocking reads, `O_DIRECT` on Linux and FreeBSD and `F_NOCACHE` on macOS, while Windows reopens the file unbuffered.
`deferred.status` reads the outcome without waiting, `await deferred` re-polls the status on the next turn of the running loop through `loop.call_soon`, never sleeping, and `deferred.wait()` blocks a thread other than the polling one without the interpreter lock; either raises the failure, such as `Status.NOT_FOUND` after a 404.
Releasing an unfinished `Deferred` waits for it, so a handler never drops one inside the polling call.

### Streaming a Reply

Send a reply of unknown length row by row, as a stream:

```python
async def send_rows(server: ucall.Server, request: ucall.Request, rows):
    sent = server.reply_begin(request, headers=("content-type: text/csv",))
    for row in rows:
        server.reply_append(request, [row.encode()])
    server.reply_end(request)
    await sent
```

`reply_append` queues more parts and raises `ucall.Error` with `Status.WOULD_BLOCK` while the peer lags behind what is queued; its `Memory` and `File` parts stay alive with the `Deferred` of `reply_begin`, final once the last part is sent or a cut, the reply deadline or a stop ended the reply.

### Streaming an Upload

Take a large upload chunk by chunk as it arrives, rather than buffered whole, here hashing it:

```python
import hashlib


async def store(server: ucall.Server, upload: ucall.Request):
    digest = hashlib.sha256()
    async for chunk in server.request_body_chunks(upload):
        digest.update(chunk)
    server.reply_content(upload, digest.hexdigest().encode())


@server.post("/uploads", body_delivery=ucall.BodyDelivery.STREAMED)
def upload(server: ucall.Server, request: ucall.Request):
    handed.append(store(server, request))
```

An endpoint registered with `body_delivery=ucall.BodyDelivery.STREAMED`, on `add_http_endpoint` and every verb decorator, runs its handler once the headers arrived.
`request_body_chunks` yields each chunk as a `memoryview` valid until the next pull, which releases it.
`async for` over it returns a chunk already decoded at once and polls for one still arriving between the loop's other tasks, as `await deferred` does, while `for` waits without the interpreter lock on a thread other than the polling one.

## Batches

A pooled batch endpoint gathers matching requests from every event loop into one queue and hands them to its handler in batches, which suits work that is cheaper per request in bulk, like GPU inference.

```python
import concurrent.futures
import time

import ucall

server = ucall.Server(ucall.Interface("127.0.0.1:0", max_pipelined_requests=8))


@server.add_http_pooled_batch_endpoint("/infer", ucall.Verb.POST, min_size=16, max_size=64, max_latency_microseconds=2_000)
def infer(server: ucall.Server, requests: list[ucall.Request]):
    scores = [str(len(server.request_body(request))).encode() for request in requests]
    for request, score in zip(requests, scores, strict=True):
        server.reply_content(request, score)


with concurrent.futures.ThreadPoolExecutor(max_workers=server.event_loops + 1) as pool:
    polling = [pool.submit(server.take_calls, loop) for loop in range(server.event_loops)]
    polling.append(pool.submit(server.take_pooled_batches, infer))
    time.sleep(0.1)
    print(server.batch_endpoint_statistics(infer))
    server.stop()
```

`add_http_pooled_batch_endpoint` without a handler decorates, replacing the function with its `PooledBatchEndpoint`, a plain handle that `server.pooled_batch_endpoints` lists too.
A batch is due as soon as `min_size` requests wait, holds at most `max_size`, and goes smaller once its oldest request waited `max_latency_microseconds`; zeros mean 1, 32 and 10 milliseconds.
The handler runs on the thread draining the endpoint through `server.take_pooled_batch(endpoint, timeout_microseconds)` or `server.take_pooled_batches(endpoint)`, one more pool worker, never on an event loop, so a slow batch never stalls the network.
It receives the server and a list of `Request` handles in arrival order, and may reply in any order or keep requests to answer later from any thread.
When the handler raises, every request it left unanswered answers 500, and one it keeps unanswered is answered 504 at the reply deadline.
`add_http_local_batch_endpoint` takes the same arguments, but each event loop batches its own requests and runs the handler inside `take_call` or `take_calls`, with nothing draining the endpoint.
It returns a `LocalBatchEndpoint`, which stays out of `server.pooled_batch_endpoints`, so `server.run()` serves it, and its handler must not take calls itself.

The queue holds as many requests as the interfaces admit at once, connections times pipelined requests, and refuses more with 503.
`server.stop()` answers the requests still queued without calling the handler.
`server.batch_endpoint_statistics(endpoint)` counts `batches` and `requests`, and how many batches were `filled_batches` on reaching `max_size`, `ready_batches` on reaching `min_size`, or `expired_batches` once `max_latency_microseconds` passed, from any thread while the endpoint is drained.

## Calling

A `Client` submits calls without driving the network, and polls to drive them and collect what finished.
It holds up to `max_concurrent_connections` connections, reusing them across calls, and pipelines up to `max_pipelined_calls` calls on each.

```python
import concurrent.futures

import ucall

server = ucall.Server(ucall.Interface("127.0.0.1:0", max_pipelined_requests=16))


@server.post("/echo")
def echo(server: ucall.Server, request: ucall.Request):
    return server.request_body(request)


@server.post("/sum")
def total(a: int, b: int):
    return a + b


pool = concurrent.futures.ThreadPoolExecutor(max_workers=server.event_loops)
polling = [pool.submit(server.take_calls, loop) for loop in range(server.event_loops)]
base = f"http://{server.addresses[0]}"

client = ucall.Client(max_concurrent_connections=4, max_pipelined_calls=16)
for index in range(64):
    client.submit(ucall.Verb.POST, f"{base}/echo", bytes([index]), context=index)
remaining = 64
while remaining:
    for completed in client.take_completed(timeout_microseconds=1_000_000):
        assert completed.status == ucall.Status.SUCCESS
        assert bytes(completed.response.body) == bytes([completed.context])
        remaining -= 1

response = client.post(f"{base}/sum", json={"a": 1, "b": 2})
print(response.status_code, response.header("content-type"), bytes(response.body))
server.stop()
pool.shutdown()
```

`submit(verb, url, body, headers, security=..., noise_peer_key=..., context=...)` reads its URL, header lines, body and key until the call completes, and keeps them alive, and tags it with any `context` object.
A call admitted once completes exactly once, and a client already holding `max_concurrent_calls` unretrieved calls refuses more with `ucall.Error` and `Status.CONTENDED`; `max_concurrent_calls` defaults to `max_concurrent_connections` times `max_pipelined_calls`, and `client.max_concurrent_calls` reports it, beside the `backend` and `cpu_class_ceiling` it picked.
`take_completed(timeout_microseconds, capacity)` drives every admitted call and returns up to `capacity` finished ones as `Completed` objects, waiting up to its timeout for the first, and a zero timeout performs one nonblocking round.
A `Completed` holds the `context`, the final `status`, a `message` on failure, and the `response`, None on failure.

`request`, `get`, `post`, `put`, `delete` and `patch` submit one call and poll until it finishes, keeping the completions of other calls they retrieve meanwhile for the next `take_completed`, which hands those out first.
They take `json=` to send a value as JSON with its content type, and raise `ucall.Error` when the exchange fails.
Every calling method also takes this call's `timeout_microseconds=`, `max_retries=` and `max_redirects=` in place of the client's, and a `noise_private_key=` private key in place of its own.
An `Interface` and every calling method take a 32-byte `noise_pre_shared_key=`, which both sides must hold, and a `key_exchange=` that defaults to the post-quantum `KeyExchange.X25519_MLKEM768`; an `Interface` never reads its psk back.

A `Client` takes `log=`, `log_level=` and `log_format=` as a server does, reporting dials that fail every address, refused handshakes and refused redirects.
`max_response_bytes=` caps the response a call buffers, failing the call with `Status.OVERFLOW` past it, and zero takes the largest receive buffer the kernel grants a socket.
Host names resolve through the library's own stub resolver, never blocking the calling thread on the system's, and connections race the answered addresses as Happy Eyeballs does.

Every received response is a `Response`, whatever its HTTP status, and only a failed exchange is an error; `fields()` lists its header fields in arrival order as a request's does.
A `Response` owns its received bytes, so it stays readable after its `Client` is gone, and supports the buffer protocol: `bytes(response)` copies its body and `response.body` views it.
Releasing the client cancels the calls still in flight and discards completions not yet retrieved.

### Streamed Response Bodies

Download a body larger than the client buffers by writing it to a file chunk by chunk as it lands:

```python
response = client.get(f"{base}/dataset.bin", body_delivery=ucall.BodyDelivery.STREAMED)
with open("dataset.bin", "wb") as file:
    for chunk in response.body_chunks():  # or: async for chunk in response.body_chunks()
        file.write(chunk)
```

A call with `body_delivery=ucall.BodyDelivery.STREAMED`, on `submit`, `request` and every verb, completes once its head arrived, so a download larger than `max_response_bytes` is pulled through `response.body_chunks()` as it lands, while `response.body` raises `Status.INVALID_ARGUMENT`.
Each chunk is a `memoryview` valid until the next pull, which releases it, and the bytes decoded before a failure come out before the failure is raised.
Pulls run on the client's thread and never wait in the library: `for` advances the client while nothing was decoded, and `async for` advances it between the loop's other tasks, as `await deferred` polls.
A client bound to a server advances only as that server's loop polls, so there `for` raises `Status.WOULD_BLOCK` and `async for` yields until the loop polled.
Its blocking verbs, `request` and `get` among them, raise `Status.WOULD_BLOCK` at once, so it calls through `submit` and `take_completed`.
Every streamed response is pulled to its end or released, bodiless ones too, as its connection holds no other call meanwhile; releasing it early closes that connection and fails the calls pipelined behind it with `Status.CONNECTION_CLOSED`.
Redirects stay buffered so they can be followed, and only the final response streams.

## Noise Keys

Interfaces and calls can run over the Noise protocol instead of plain TCP, authenticating both sides by 32-byte Curve25519 static keys.

```python
import concurrent.futures

import ucall

server_private_key, server_public_key = ucall.generate_noise_keypair()
client_private_key, _ = ucall.generate_noise_keypair()
client_public_key = ucall.derive_noise_public_key(client_private_key)

sealed = ucall.Interface(
    "127.0.0.1:0",
    security=ucall.Security.NOISE_XX,
    noise_private_key=server_private_key,
    peer_authorizer=lambda key: key == client_public_key,
)
server = ucall.Server(sealed)


@server.get("/whoami")
def whoami(server: ucall.Server, request: ucall.Request):
    _, static_key, _ = server.request_peer(request)
    return static_key


with concurrent.futures.ThreadPoolExecutor(max_workers=server.event_loops) as pool:
    polling = [pool.submit(server.take_calls, loop) for loop in range(server.event_loops)]
    client = ucall.Client(
        max_concurrent_connections=1,
        noise_private_key=client_private_key,
        peer_authorizer=lambda key: key == server_public_key,
    )
    response = client.get(f"http+noise://{server.addresses[0]}/whoami")
    server.stop()
assert bytes(response.body) == client_public_key
```

`generate_noise_keypair` draws from the operating system's entropy and raises `ucall.Error` with `Status.IO` when it is refused.
`derive_noise_public_key` recovers the public half of a stored private key, which peers compare in their authorizers.
Under Noise XX both sides learn each other's key during the handshake, so both need an authorizer; Noise IK has the client name the server's key in advance through `noise_peer_key=`.
Noise KK has both sides name each other in advance: the interface admits one caller through `noise_peer_key=`, and the call names its own private key with `noise_private_key=` and the server's with `noise_peer_key=`.
An `http+noise://` URL implies Noise XX, and a handler reads the client's authenticated key through `server.request_peer(request)`.

## Errors

A failed operation raises `ucall.Error`, a `RuntimeError` whose `status` is the `ucall.Status` it reported and whose `message` is a static detail beside it.
Each failing status raises a subclass of its own, named after the status, such as `ucall.ConnectionFailedError` or `ucall.NotFoundError`; `overflow` raises `ucall.CapacityOverflowError`, so the built-in name stays free.
Where a built-in exception names the same fault, the subclass derives it too: `ConnectionError` for connection failures, `TimeoutError`, `MemoryError`, `OSError`, `ValueError` for invalid or malformed input, `KeyError`, `NotImplementedError`, `OverflowError`, `BufferError` for a contended call and `BlockingIOError`.
`str(error)` joins the two, as in "CONNECTION_FAILED: connection-failed".
Arguments of the wrong type raise `TypeError`, a string in place of an enum member included, a key of the wrong length raises `ValueError`, an integer no member is valued at raises `ucall.InvalidArgumentError` from the library, and a reply while views over the body are alive raises `BufferError`.

```python
import ucall

client = ucall.Client(max_concurrent_connections=1)
try:
    response = client.get("http://127.0.0.1:1/")
    print("answered", response.status_code)
except ucall.ConnectionFailedError as error:  # or: except ConnectionError
    assert error.status == ucall.Status.CONNECTION_FAILED
    print("nobody listens:", error)
```

`ucall.Status`, `Backend`, `CPUClass`, `Security`, `Verb`, `BodyDelivery` and `LogLevel` are `enum.IntEnum` classes, and every argument taking one takes a member.
`ucall.version()` numbers the linked library, and `ucall.__version__` spells it with any candidate suffix.
A submitted call that fails completes with that status in `Completed.status`, such as `CONNECTION_FAILED`, `CONNECTION_CLOSED`, `TIMEOUT`, `HANDSHAKE_FAILED` or `PEER_REJECTED`, and HTTP error statuses are ordinary responses.
On the serving side, failures become replies rather than exceptions: 400 for parameters that do not bind, 500 for a handler that raised or a request released unanswered, and 504 for one still unanswered at the reply deadline.

## Threads & Polling

The package starts no threads and needs no event loop of its own: a route handler runs on the thread inside `take_call`, `take_calls` or `run` for its event loop, a pooled batch handler on the thread inside `take_pooled_batch` or `take_pooled_batches` for its endpoint, and a peer authorizer on the thread completing the handshake.
Each event loop and each pooled batch endpoint has one polling owner at a time, so the application's pool gives each one worker, as a ForkUnion pool gives each loop one thread.
`take_calls` and `take_pooled_batches` run until `server.stop()`, while `take_call` and `take_pooled_batch` return after one round, waiting up to their timeout.
`server.stop()` works from any thread, handlers included, and wakes every polling thread; the first stop drains the requests already held, answering those no handler replied to, and a second cuts the replies still in flight.

```python
import concurrent.futures

import ucall

server = ucall.Server(ucall.Interface("127.0.0.1:0", event_loops=4))
endpoints = server.pooled_batch_endpoints
with concurrent.futures.ThreadPoolExecutor(max_workers=server.event_loops + len(endpoints)) as pool:
    polling = [pool.submit(server.take_calls, loop) for loop in range(server.event_loops)]
    polling += [pool.submit(server.take_pooled_batches, endpoint) for endpoint in endpoints]
    server.stop()
```

Every polling call releases the interpreter lock while it waits on the network and takes it back only to run Python code, so loops parse, route and send in parallel while Python handlers take turns on the lock; on a free-threaded interpreter they run at once.
`server.run()` serves one event loop and no pooled batch endpoints on the calling thread, polling in slices of 100 milliseconds so Ctrl+C raises `KeyboardInterrupt`, and the blocking client calls wait in the same slices.
Signals reach Python only on the main thread, so `take_calls` and `take_pooled_batches` belong on pool workers.
A `Client` belongs to the thread that created it, and any other thread calling it gets `Status.INVALID_ARGUMENT`, while a `Request` and a `Response` move freely between threads.
A blocking `wait()`, a `for` over body chunks, or dropping a pending `Deferred` on a polling thread waits on its own loop, so those run only on other threads, and coroutines await instead.
Every thread that polls, replies or reads must run on a CPU supporting the resolved CPU class, so `CPUClass.SERIAL` is the safe choice on machines mixing CPU generations.

## Design

- __Processing stays native.__
  Parameter binding, percent-decoding, conversion, reply serialization and the blocking client calls run in the extension, and a handler's signature is resolved once at registration, so a typed handler never sees a `Request` object at all.
- __Verbs mirror the C layer.__
  Reads and replies are `Server` verbs named after their C verbs, taking a `Request` handle that carries no release logic: a reply consumes it, its loop answers a forgotten one 504 at the deadline, views over its bytes pin it until released, and a `Response` frees itself.
- __Deferred replies are awaited.__
  Only `reply_vectored` and `reply_begin` answer a `Deferred`, which a coroutine awaits between polling rounds, re-polling once per turn of the running loop, while `wait()` blocks another thread and releasing an unfinished one waits.
- __No life of its own.__
  The binding starts no threads, keeps no global state beyond imported helpers and needs no async runtime, and an exception inside a handler or an authorizer reaches `sys.unraisablehook` rather than stopping a loop.
