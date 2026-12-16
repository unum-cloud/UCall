# UCall for Python

The `ucall` package serves and calls HTTP from Python, in plaintext or over Noise, with typed handlers bound in C and no event loop of its own.
Handlers stay plain synchronous functions on the polling thread, and the interpreter lock is released whenever the network waits.

## Installation

Install the wheel from PyPI:

```sh
pip install ucall
```

Wheels cover CPython 3.12 to 3.15 on Linux, macOS and Windows.
The free-threaded 3.14t and 3.15t get wheels too, where the module declares it runs without the interpreter lock.
One wheel picks its I/O backend and CPU kernels when a server or client starts, and a source build needs the toolchain [Build Controls](../cmake/README.md) lists.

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
The ceiling caps the CPU class rather than demanding it, and `server.cpu_class_ceiling` reports the class that runs.
An `Interface` is an address with its own security and admission limits, 1024 connections by default, so one server answers plaintext on loopback and Noise on the wire at once.
`max_request_bytes=`, `max_pipelined_requests=`, `reply_directories=` and `descriptor=` spell the C interface fields, and `server.memory_domains` reports each interface's NUMA node.
Without interfaces the server answers on `ucall.DEFAULT_ADDRESS`, "127.0.0.1:8545", and port zero binds a free port, which `server.addresses` reports.
Leaving a `with ucall.Server(...) as server:` block calls `server.close()`, which drains as a first `stop()` does, so never close a server from its own handler.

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

Endpoints register before the first loop opens, with `add_http_endpoint` taking any `Verb` and `get`, `post`, `put`, `delete` and `patch` naming one.
`add_http_endpoint` without a handler decorates, and each decorator returns the function unchanged.
Templates, routing and closing follow the [C rules](../c/README.md#serving), and a template registered twice raises `ucall.AlreadyExistsError`.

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

Registration reads a handler's signature once, and each parameter annotated `str`, `int`, `float`, `bool` or `bytes`, or left bare, binds by name from the first place that has it.
Those places are a template placeholder, the percent-decoded query, a JSON object body parsed once in C, and its default.
So `GET /search/docs?query=cats&exact=yes` calls `search("docs", "cats", 10, True)`, and `POST /scale` with `{"value": 1.5}` answers `3.0`.
Text converts as `int(text)` and `float(text)` do, and `bool` reads "1", "true", "yes" and "on" or "0", "false", "no" and "off" in any case.
A JSON value must already have the annotated type, except that an integer widens to `float` and a string encodes to `bytes`.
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

A handler taking `(server, request)`, the second annotated `ucall.Request`, receives both, as the C callback does, and answers through the server's verbs, as [Requests](#requests) shows.
A handler's exception reaches `sys.unraisablehook` and answers 500, and the loop keeps serving.
`log=` receives each line the server writes as a `ucall.LogLevel` and a `str`, and `metrics=ucall.Metrics(address, sample_rate, prefix, tags, interval_microseconds)` sends StatsD datagrams from every event loop.
`server.event_loop_statistics(loop)` copies one loop's counters as a dict; divided by `requests`, they price one call.

## Requests

A `Request` is a handle: the C request and the identity of the server that received it.
Every read and reply is a verb on that `Server`, named after its C verb and taking the request first, and a request passed to another server raises `ucall.InvalidArgumentError`.
The reads copy out of the received bytes: `request_verb`, `request_path`, `request_query`, `request_path_parameter(request, name)`, `request_query_parameter(request, name)` and `request_header(request, name)`.
A lookup that finds nothing answers None, and `request_fields` lists every header field as `(name, value)` bytes.
`request_peer` is a tuple of the interface's index, the client's 32-byte static key, zeros on a plaintext interface, and an `(ipaddress, port)` pair, "" for an AF_UNIX peer, or None.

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

`reply_content(request, body, status, headers)` sends any bytes-like body, copied before it returns, with "name: value" header lines, and `reply_error(request, status, message)` sends a plain-text error.
Either consumes the request, so a second reply raises `ucall.AlreadyExistsError`, and a failed reply other than to a closed connection raises `ucall.Error` and keeps it.
A request may be kept past its handler and answered later from any thread, and a dropped one is answered 504 at `reply_timeout_microseconds=`, as the [C rules](../c/README.md#requests) describe.

`server.request_path_segments(request)` is a tuple of the path's components as `bytes`, and `server.request_parts(request)` a tuple of `ucall.RequestPart(name, content_type, data)` for a `multipart/form-data` body.
Each part's `data` views the received bytes like the body does, and refuses the request's reply until every such view is gone.

## Files & Streams

Handlers run inside the polling call, so a reply or a pull that finishes later belongs to a coroutine.
The handler hands it to a queue the application owns, and the thread polling the loop runs it between rounds, where no pull waits on its own loop.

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

| Verb                                              | Returns                 | Final when         |
| :------------------------------------------------ | :---------------------- | :----------------- |
| `reply_vectored(request, parts, status, headers)` | a `ucall.Deferred`      | every part is sent |
| `reply_begin`, `reply_append`, then `reply_end`   | a `ucall.ReplyStream` ¹ | every part is sent |
| `request_body_chunks(request)`                    | `memoryview`s ²         | the body ended     |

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

`reply_vectored` concatenates bytes-like objects, `ucall.Memory(buffer)`, `ucall.Path(directory, path, offset=0, length=0)` and `ucall.File(descriptor, offset=0, length=0)` into one body, as the [C rules](../c/README.md#files--streams) describe.
A `File` is the caller's regular file, or an object whose `fileno()` answers one, which the `Deferred` keeps open until the reply is final.
`deferred.status` reads the outcome without waiting, and `await deferred` re-polls it on the next turn of the running loop through `loop.call_soon`, never sleeping.
`deferred.wait()` blocks a thread other than the polling one without the interpreter lock, and either raises the failure, such as `Status.NOT_FOUND` after a 404.
Releasing an unfinished `Deferred` waits for it, so a handler never drops one inside the polling call.

### Streaming a Reply

Send a reply of unknown length row by row, as a stream:

```python
async def send_rows(server: ucall.Server, request: ucall.Request, rows):
    stream = server.reply_begin(request, headers=("content-type: text/csv",))
    for row in rows:
        server.reply_append(stream, [row.encode()])
    server.reply_end(stream)
    await stream
```

`reply_begin` moves the request into a `ucall.ReplyStream`, which `reply_append` borrows and `reply_end` consumes, and a refused begin leaves the request for another reply.
The stream is awaited, waited on and read like a `Deferred`.
`reply_append` raises `ucall.Error` with `Status.WOULD_BLOCK` while the peer lags behind, and its `Memory` and `File` parts stay alive with the stream.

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

`body_delivery=ucall.BodyDelivery.STREAMED`, on `add_http_endpoint` and every verb decorator, runs the handler once the headers arrived, and `request_body_chunks` yields each chunk as a `memoryview` valid until the next pull.
`async for` polls for chunks between the loop's other tasks, as `await deferred` does, while `for` waits without the interpreter lock on a thread other than the polling one.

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

`add_http_pooled_batch_endpoint` without a handler decorates, replacing the function with its `PooledBatchEndpoint`, which `server.pooled_batch_endpoints` lists too.
`min_size`, `max_size` and `max_latency_microseconds` dispatch as the [C rules](../c/README.md#batches) describe, and the handler runs on the pool worker inside `take_pooled_batch` or `take_pooled_batches`.
It receives the server and a list of `Request` handles in arrival order, and when it raises, every request it left unanswered answers 500.
`add_http_local_batch_endpoint` takes the same arguments, but each event loop runs the handler inside `take_call` or `take_calls`, so `server.run()` serves its `LocalBatchEndpoint`.
`server.batch_endpoint_statistics(endpoint)` answers `batches`, `requests`, `filled_batches`, `ready_batches` and `expired_batches` as a dict.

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

`submit(verb, url, body, headers, security=..., noise_peer_key=..., context=...)` keeps its inputs alive until the call completes and tags it with any `context` object.
`take_completed(timeout_microseconds, capacity)` returns up to `capacity` finished calls as `Completed` objects, holding the `context`, the final `status`, a `message` and the `response`, None on failure.
`request`, `get`, `post`, `put`, `delete` and `patch` submit one call and poll until it finishes, take `json=` to send a value as JSON, and raise `ucall.Error` when the exchange fails.
Every calling method also takes this call's `timeout_microseconds=`, `max_retries=`, `max_redirects=` and `noise_private_key=` in place of the client's.
A `Response` owns its received bytes and supports the buffer protocol: `bytes(response)` copies its body and `response.body` views it.
Admission, pipelining, resolving and `max_response_bytes=` follow the [C rules](../c/README.md#calling).

### Streamed Response Bodies

Download a body larger than the client buffers by writing it to a file chunk by chunk as it lands:

```python
response = client.get(f"{base}/dataset.bin", body_delivery=ucall.BodyDelivery.STREAMED)
with open("dataset.bin", "wb") as file:
    for chunk in client.response_body_chunks(response):  # or: async for chunk in ...
        file.write(chunk)
```

A call with `body_delivery=ucall.BodyDelivery.STREAMED`, on `submit`, `request` and every verb, is pulled through `client.response_body_chunks(response)`, while `response.body` raises `Status.INVALID_ARGUMENT`.
Each chunk is a `memoryview` valid until the next pull: `for` advances the client while nothing was decoded, and `async for` advances it between the loop's other tasks.
A client bound to a server raises `Status.WOULD_BLOCK` from `for` and its blocking verbs, so it calls through `submit` and `take_completed`, as the [C rules](../c/README.md#streamed-response-bodies) describe.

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

`generate_noise_keypair` draws from the operating system's entropy, and `derive_noise_public_key` recovers the public half of a stored private key.
IK and KK name the peer through `noise_peer_key=`, and an `Interface` and every calling method take a `noise_pre_shared_key=` and a `key_exchange=`, as the [C rules](../c/README.md#noise-keys) describe.

## Errors

A failed operation raises `ucall.Error`, a `RuntimeError` whose `status` is the `ucall.Status` it reported and whose `message` is a static detail beside it.
Each failing status raises a subclass of its own, named after the status, such as `ucall.ConnectionFailedError` or `ucall.NotFoundError`; `overflow` raises `ucall.CapacityOverflowError`, so the built-in name stays free.
Where a built-in exception names the same fault, the subclass derives it too: `ConnectionError` for connection failures, `TimeoutError`, `MemoryError`, `OSError`, `ValueError` for invalid or malformed input, `KeyError`, `NotImplementedError`, `OverflowError`, `BufferError` for a contended call and `BlockingIOError`.
`str(error)` joins the two, as in "CONNECTION_FAILED: connection-failed".
Arguments of the wrong type raise `TypeError`, a string in place of an enum member included, and a key of the wrong length raises `ValueError`.
An integer no member is valued at raises `ucall.InvalidArgumentError` from the library, and a reply while views over the body are alive raises `BufferError`.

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

`ucall.Status`, `Backend`, `CPUClass`, `Security`, `Verb`, `BodyDelivery` and `LogLevel` are `enum.IntEnum` classes, and `ucall.__version__` spells the linked library's version.
A submitted call that fails completes with its status in `Completed.status`, from the [status table](../c/README.md#errors), and HTTP error statuses are ordinary responses.
On the serving side, failures become replies rather than exceptions: 400 for parameters that do not bind, 500 for a handler that raised, and 504 at the reply deadline.

## Threads & Polling

The package starts no threads and needs no event loop of its own, so handlers run on the threads inside `take_call`, `take_calls`, `run` and the batch takes, as the [C rules](../c/README.md#threads--polling) describe.
Each event loop and each pooled batch endpoint has one polling owner at a time, so the application's pool gives each one worker:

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

Every polling call releases the interpreter lock while it waits on the network and takes it back only to run Python code.
So loops parse, route and send in parallel while Python handlers take turns on the lock, and on a free-threaded interpreter they run at once.
`server.run()` serves one event loop and no pooled batch endpoints on the calling thread, polling in slices of 100 milliseconds so Ctrl+C raises `KeyboardInterrupt`, and the blocking client calls wait in the same slices.
Signals reach Python only on the main thread, so `take_calls` and `take_pooled_batches` belong on pool workers.
A `Client` belongs to the thread that created it, and any other thread calling it gets `Status.INVALID_ARGUMENT`, while a `Request` and a `Response` move freely between threads.
A blocking `wait()`, a `for` over body chunks, or dropping a pending `Deferred` on a polling thread waits on its own loop, so those run only on other threads, and coroutines await instead.
`CPUClass.SERIAL` is the safe ceiling on machines mixing CPU generations.

## Design

- __Processing stays native.__
  Parameter binding, percent-decoding, conversion, reply serialization and the blocking client calls run in the extension, and a handler's signature is resolved once at registration, so a typed handler never sees a `Request` object at all.
- __Verbs mirror the C layer.__
  Reads and replies are `Server` verbs named after their C verbs, taking a `Request` handle that carries no release logic: a reply consumes it, its loop answers a forgotten one 504 at the deadline, views over its bytes pin it until released, and a `Response` frees itself.
- __Deferred replies are awaited.__
  Only `reply_vectored` and `reply_begin` answer an awaitable, a `Deferred` or a `ReplyStream`, which a coroutine awaits between polling rounds, re-polling once per turn of the running loop, while `wait()` blocks another thread and releasing an unfinished one waits.
- __Exceptions never stop a loop.__
  An exception inside a handler or an authorizer reaches `sys.unraisablehook`, and the binding keeps no global state beyond imported helpers.
