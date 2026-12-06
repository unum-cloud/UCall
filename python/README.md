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
import threading

import ucall

server = ucall.Server(ucall.Interface("127.0.0.1:0"))


@server.get("/hello/{name}")
def hello(name: str):
    return f"Hello, {name}"


runner = threading.Thread(target=server.run)
runner.start()
client = ucall.Client(max_concurrent_connections=1)
response = client.get(f"http://{server.addresses[0]}/hello/world")
server.stop()
runner.join()
assert bytes(response.body) == b"Hello, world"
```

`run` serves the one event loop on the thread the application runs it on, the client blocks in `get` until its response arrives, and `stop` releases the serving thread.

## Serving

`ucall.Server` takes the interfaces to answer on, and `backend` and `cpu_class_ceiling` keywords naming a `ucall.Backend` and a `ucall.CPUClass`, by member or by name such as "linux-epollaio".
The ceiling caps the CPU class rather than demanding it: the newest compiled class fitting both it and the machine runs, and `server.cpu_class_ceiling` reports that class.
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
server = ucall.Server(public, health, backend="automatic", cpu_class_ceiling=ucall.CPUClass.SERIAL)
print(f"{server.event_loops} event loops on {server.backend.name} with {server.cpu_class_ceiling.name} kernels")


@server.get("/users/{user}/files/{*path}")
def listing(user: str, path: str):
    return {"user": user, "path": path}
```

Endpoints register before any loop is polled, with `route` taking any `Verb` and `get`, `post`, `put`, `delete` and `patch` naming one; each decorator returns the function unchanged.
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
@server.route("/anything", ucall.Verb.ANY)
def anything(request: ucall.Request):
    request.reply_error(501, f"{request.verb.name} is not served\n")
```

A handler taking one parameter annotated `ucall.Request` receives the request itself and replies through it, as [Requests](#requests) shows; a coroutine application calls `request.detach()` and replies from its own event loop.
A handler's exception reaches `sys.unraisablehook` and answers 500, and the loop keeps serving.
`log=` on the server receives each line it writes as a `ucall.LogLevel` and a `str`, filtered by `log_level=` and shaped by `log_format=`, and `metrics=ucall.Metrics(address, sample_rate, prefix, tags, interval_microseconds)` sends StatsD datagrams from every event loop.
`server.event_loop_statistics(loop)` copies one loop's counters as a dict, from any thread while the loop runs; divided by `requests`, they price one call.

## Requests

A `Request` is what a handler annotated to take one receives.
Its reads copy out of the received bytes: `verb`, `path`, `query_string`, `path_parameter(name)`, `query(name)` and `header(name)`, with `peer` naming where it came from.
`path`, `query_string`, path parameters and query values stay percent-encoded as sent, header names match case-insensitively, a lookup that finds nothing answers None, and the body arrives whole, decoded from chunked framing if it was sent that way.
`fields()` lists every header field in arrival order as `(name, value)` bytes, names lowercased and values trimmed, as a proxy forwards a head.
`peer` is a tuple of the interface's index in the server's arguments, the client's 32-byte static key, 32 zero bytes on a plaintext interface, and its address: an `(ipaddress, port)` pair, "" for an AF_UNIX peer, or None.

```python
import ucall

server = ucall.Server(ucall.Interface("127.0.0.1:0"))


@server.post("/orders/{order}")
def order(request: ucall.Request):
    token = request.header("authorization")
    if token is None:
        request.reply_error(401, "sign in first\n")
        return
    receipt = f"{request.path_parameter('order')} by {token}".encode()
    request.reply(receipt, status=201, headers=("content-type: text/plain", "cache-control: no-store"))
```

`request.body` is a read-only `memoryview` over the received bytes, and the request itself supports the buffer protocol, so `bytes(request)` copies the body and `numpy.frombuffer(request, numpy.int8)` views it without a copy.
Both views stay valid until the reply, which frees those bytes, so a reply is refused with `BufferError` while any of them is alive.
The one view a reply accepts is `request.body` itself passed as the reply body, which it releases first, so `request.reply(request.body)` echoes without a copy.

`reply(body, status, headers)` sends any bytes-like body, copied before it returns, with "name: value" header lines, and Content-Length, Date and Server are generated; `reply_error(status, message)` sends a plain-text error.
Either consumes the request, so a second reply raises `ucall.Error` with `Status.ALREADY_EXISTS`, and later reads raise `ucall.Error` or, for the body, `BufferError`.
A request may be kept past its handler and answered later, from any thread, once, while responses still leave each connection in request order.
A request released without a reply answers 500.
A reply to a closed connection still consumes the request silently; any other failed reply raises `ucall.Error` and keeps it.

`request.path_segments` is a tuple of the path's components as `bytes`, and `request.parts` a tuple of `ucall.RequestPart(name, content_type, data)` for a `multipart/form-data` body.
Each part's `data` views the received bytes like `body` does, and keeps the request alive and unanswered until every such view is gone.

## Files & Streams

Handlers run on the polling thread, so a reply or a pull that finishes later runs on a worker: `request.detach()` hands the request over as a `ucall.DetachedRequest`, which reads and replies like a `Request` and alone has the three verbs below.

| Verb                                  | Returns                | Final when                             |
| :------------------------------------ | :--------------------- | :------------------------------------- |
| `reply_parts(parts, status, headers)` | a `ucall.Deferred`¹    | every part is sent                     |
| `reply_stream(status, headers)`       | a `ucall.ReplyStream`² | `end()` returns `None` or a `Deferred` |
| `body_chunks()`                       | `memoryview`s³         | the body ended                         |

> ¹ Or `None` for bytes parts alone.
> ² With `append(parts)` and `end()`.
> ³ Through an iterator and an async iterator.

### Serving a File

Reply with a file beneath a served directory from a worker thread, while the event loop opens and sends it:

```python
import concurrent.futures

import ucall

workers = concurrent.futures.ThreadPoolExecutor()
server = ucall.Server(ucall.Interface("0.0.0.0:8080", reply_directories=["/srv/videos"]))


def send_video(detached: ucall.DetachedRequest, name: str):
    deferred = detached.reply_parts([ucall.Path(0, name)])
    deferred.wait()  # or: await deferred


@server.get("/videos/{name}")
def video(request: ucall.Request):
    workers.submit(send_video, request.detach(), request.path_parameter("name"))
```

`reply_parts` concatenates bytes-like objects, `ucall.Path(directory, path, offset=0, length=0)` and `ucall.File(descriptor, offset=0, length=0)` into one body whose Content-Length is measured from the files.
A `Path` resolves beneath the named `reply_directories` entry, and the event loop opens, reads and closes it unbuffered.
A `File` is the caller's regular file opened with `os.O_DIRECT`, or an object whose `fileno()` answers one; UCall never closes it, and the `Deferred` keeps it open until the reply is final.
`deferred.status` reads the outcome without waiting, `deferred.wait()` blocks without the interpreter lock and raises the failure, such as `Status.NOT_FOUND` after a 404, and `await deferred` re-polls the status on the next turn of the running loop through `loop.call_soon`, never sleeping, so no thread waits on it.
Releasing an unfinished `Deferred` waits for it, which is why only a detached request makes one.

### Streaming a Reply

Send a reply of unknown length row by row, as a stream:

```python
def send_rows(detached: ucall.DetachedRequest, rows):
    stream = detached.reply_stream(headers=("content-type: text/csv",))
    for row in rows:
        stream.append([row.encode()])
    stream.end()
```

`append` queues more parts and raises `ucall.Error` with `Status.WOULD_BLOCK` while the peer lags behind what is queued; `end()` answers `None` or a `Deferred` as `reply_parts` does, and a stream released without `end()` ends itself.

### Streaming an Upload

Take a large upload chunk by chunk as it arrives, rather than buffered whole, here hashing it:

```python
import hashlib


def store(detached: ucall.DetachedRequest):
    digest = hashlib.sha256()
    for chunk in detached.body_chunks():  # or: async for chunk in detached.body_chunks()
        digest.update(chunk)
    detached.reply(digest.hexdigest().encode())


@server.post("/uploads", body_delivery=ucall.BodyDelivery.STREAMED)
def upload(request: ucall.Request):
    workers.submit(store, request.detach())
```

An endpoint registered with `body_delivery=ucall.BodyDelivery.STREAMED`, on `add_endpoint`, `route` and every verb decorator, runs its handler once the headers arrived.
`body_chunks()` yields each chunk as a `memoryview` valid until the next pull, which releases it, and waits for bytes without the interpreter lock.
`async for` over it returns a chunk already decoded at once and polls for one still arriving between the loop's other tasks, as `await deferred` does.

## Batches

A pooled batch endpoint gathers matching requests from every event loop into one queue and hands them to its handler in batches, which suits work that is cheaper per request in bulk, like GPU inference.

```python
import threading
import time

import ucall

server = ucall.Server(ucall.Interface("127.0.0.1:0", max_pipelined_requests=8))


@server.pooled_batch("/infer", min_size=16, max_size=64, max_latency_microseconds=2_000)
def infer(requests: list[ucall.Request]):
    scores = [str(len(request.body)).encode() for request in requests]
    for request, score in zip(requests, scores, strict=True):
        request.reply(score)


threads = [threading.Thread(target=server.take_calls), threading.Thread(target=infer.take_batches)]
for thread in threads:
    thread.start()
time.sleep(0.1)
print(infer.statistics())
server.stop()
for thread in threads:
    thread.join()
```

`server.pooled_batch` registers the function through `add_pooled_batch_endpoint` and replaces it with its `PooledBatchEndpoint`, which `server.pooled_batch_endpoints` lists too.
A batch is due as soon as `min_size` requests wait, holds at most `max_size`, and goes smaller once its oldest request waited `max_latency_microseconds`; zeros mean 1, 32 and 10 milliseconds.
The handler runs on the thread polling the endpoint through `take_batch` or `take_batches`, never on an event loop, so a slow batch never stalls the network.
It receives a list of `Request` objects in arrival order, and may reply in any order or keep requests to answer later from any thread.
When the handler raises, every request it left unanswered answers 500.
`server.local_batch` takes the same arguments, registering through `add_local_batch_endpoint`, but each event loop batches its own requests and runs the handler inside `take_call` or `take_calls`, with no thread polling the endpoint.
It returns a `LocalBatchEndpoint`, which only counts through `statistics()` and stays out of `server.pooled_batch_endpoints`, so `server.run()` serves it, and its handler must not take calls itself.

The queue holds as many requests as the interfaces admit at once, connections times pipelined requests, and refuses more with 503.
`server.stop()` releases the requests still queued without a reply.
`endpoint.statistics()` counts `batches` and `requests`, and how many batches were `filled_batches` on reaching `max_size`, `ready_batches` on reaching `min_size`, or `expired_batches` once `max_latency_microseconds` passed, from any thread while the endpoint is polled.

## Calling

A `Client` submits calls without driving the network, and polls to drive them and collect what finished.
It holds up to `max_concurrent_connections` connections, reusing them across calls, and pipelines up to `max_pipelined_calls` calls on each.

```python
import threading

import ucall

server = ucall.Server(ucall.Interface("127.0.0.1:0", max_pipelined_requests=16))


@server.post("/echo")
def echo(request: ucall.Request):
    return request.body


@server.post("/sum")
def total(a: int, b: int):
    return a + b


runner = threading.Thread(target=server.run)
runner.start()
base = f"http://{server.addresses[0]}"

client = ucall.Client(max_concurrent_connections=4, max_pipelined_calls=16)
for index in range(64):
    client.submit("POST", f"{base}/echo", bytes([index]), context=index)
remaining = 64
while remaining:
    for completed in client.take_completed(timeout_microseconds=1_000_000):
        assert completed.status == ucall.Status.SUCCESS
        assert bytes(completed.response.body) == bytes([completed.context])
        remaining -= 1

response = client.post(f"{base}/sum", json={"a": 1, "b": 2})
print(response.status_code, response.header("content-type"), bytes(response.body))
server.stop()
runner.join()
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
A `Response` owns its received bytes, so it stays readable after its `Client` is gone, and supports the buffer protocol as a request does: `bytes(response)` copies its body and `response.body` views it.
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
Every streamed response is pulled to its end or released, bodiless ones too, as its connection holds no other call meanwhile; releasing it early closes that connection and fails the calls pipelined behind it with `Status.CONNECTION_CLOSED`.
Redirects stay buffered so they can be followed, and only the final response streams.

## Noise Keys

Interfaces and calls can run over the Noise protocol instead of plain TCP, authenticating both sides by 32-byte Curve25519 static keys.

```python
import threading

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
def whoami(request: ucall.Request):
    _, static_key, _ = request.peer
    return static_key


runner = threading.Thread(target=server.run)
runner.start()
client = ucall.Client(
    max_concurrent_connections=1,
    noise_private_key=client_private_key,
    peer_authorizer=lambda key: key == server_public_key,
)
response = client.get(f"http+noise://{server.addresses[0]}/whoami")
server.stop()
runner.join()
assert bytes(response.body) == client_public_key
```

`generate_noise_keypair` draws from the operating system's entropy and raises `ucall.Error` with `Status.IO` when it is refused.
`derive_noise_public_key` recovers the public half of a stored private key, which peers compare in their authorizers.
Under Noise XX both sides learn each other's key during the handshake, so both need an authorizer; Noise IK has the client name the server's key in advance through `noise_peer_key=`.
Noise KK has both sides name each other in advance: the interface admits one caller through `noise_peer_key=`, and the call names its own private key with `noise_private_key=` and the server's with `noise_peer_key=`.
An `http+noise://` URL implies Noise XX, and a handler reads the client's authenticated key through `request.peer`.

## Errors

A failed operation raises `ucall.Error`, a `RuntimeError` whose `status` is the `ucall.Status` it reported and whose `message` is a static detail beside it.
Each failing status raises a subclass of its own, named after the status, such as `ucall.ConnectionFailedError` or `ucall.NotFoundError`; `overflow` raises `ucall.CapacityOverflowError`, so the built-in name stays free.
Where a built-in exception names the same fault, the subclass derives it too: `ConnectionError` for connection failures, `TimeoutError`, `MemoryError`, `OSError`, `ValueError` for invalid or malformed input, `KeyError`, `NotImplementedError`, `OverflowError`, `BufferError` for a contended call and `BlockingIOError`.
`str(error)` joins the two, as in "CONNECTION_FAILED: connection-failed".
Arguments of the wrong type raise `TypeError`, a key of the wrong length or an unknown enum name raises `ValueError`, and a reply while views over the body are alive raises `BufferError`.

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

`ucall.Status`, `Backend`, `CPUClass`, `Security`, `Verb`, `BodyDelivery` and `LogLevel` are `enum.IntEnum` classes, and every argument taking one also takes its name in any case, with "-" or "_" between words.
`ucall.Status.from_name("out-of-memory")` reads a status back from the spelling the library gives it, `ucall.version()` numbers the linked library, and `ucall.__version__` spells it with any candidate suffix.
A submitted call that fails completes with that status in `Completed.status`, such as `CONNECTION_FAILED`, `CONNECTION_CLOSED`, `TIMEOUT`, `HANDSHAKE_FAILED` or `PEER_REJECTED`, and HTTP error statuses are ordinary responses.
On the serving side, failures become replies rather than exceptions: 400 for parameters that do not bind, 500 for a handler that raised or a request released unanswered.

## Threads & Polling

The package starts no threads and needs no event loop of its own: a route handler runs on the thread inside `take_call`, `take_calls` or `run` for its event loop, a pooled batch handler on the thread inside `take_batch` or `take_batches` for its endpoint, and a peer authorizer on the thread completing the handshake.
Each event loop and each pooled batch endpoint has one polling owner at a time.
`take_calls` and `take_batches` run until `server.stop()`, while `take_call` and `take_batch` return after one round, waiting up to their timeout.
`server.stop()` works from any thread, handlers included, and wakes every polling thread; the first stop drains the requests already held, and a second cuts the replies still in flight.

```python
import threading

import ucall

server = ucall.Server(ucall.Interface("127.0.0.1:0", event_loops=4))
threads = [threading.Thread(target=server.take_calls, args=(loop,)) for loop in range(server.event_loops)]
threads += [threading.Thread(target=endpoint.take_batches) for endpoint in server.pooled_batch_endpoints]
for thread in threads:
    thread.start()
server.stop()
for thread in threads:
    thread.join()
```

Every polling call releases the interpreter lock while it waits on the network and takes it back only to run Python code, so loops parse, route and send in parallel while Python handlers take turns on the lock; on a free-threaded interpreter they run at once.
`server.run()` serves one event loop and no pooled batch endpoints on the calling thread, polling in slices of 100 milliseconds so Ctrl+C raises `KeyboardInterrupt`, and the blocking client calls wait in the same slices.
Signals reach Python only on the main thread, so `take_calls` and `take_batches` belong on other threads.
A `Client` belongs to the thread that created it, and any other thread calling it gets `Status.INVALID_ARGUMENT`, while a `Request` and a `Response` move freely between threads.
Every thread that polls, replies or reads must run on a CPU supporting the resolved CPU class, so `CPUClass.SERIAL` is the safe choice on machines mixing CPU generations.

## Design

- __Processing stays native.__
  Parameter binding, percent-decoding, conversion, reply serialization and the blocking client calls run in the extension, and a handler's signature is resolved once at registration, so a typed handler never sees a `Request` object at all.
- __Ownership follows the request.__
  A reply consumes its `Request`, a released request answers 500, views over a body pin it until released, and a `Response` frees itself.
- __Deferred replies only where they can wait.__
  Every method looks as it would without asynchrony, and only a reply with file or path parts on a `DetachedRequest` answers a `Deferred`, so no polling thread waits on its own loop; `wait()` blocks, `await` re-polls once per turn of the running loop, and releasing one waits.
- __No life of its own.__
  The binding starts no threads, keeps no global state beyond imported helpers and needs no async runtime, and an exception inside a handler or an authorizer reaches `sys.unraisablehook` rather than stopping a loop.
