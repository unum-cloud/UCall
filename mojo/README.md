# UCall for Mojo

The Mojo package binds the C ABI in `c/ucall/`, opening the library's shared object with `dlopen` rather than linking it, so a consumer builds with no linker flags of its own.
It needs Mojo 1.2 through pixi, on Linux x86-64, Linux AArch64 or macOS on Apple silicon, and glibc 2.39 or newer on Linux.
It exposes servers with their routes, batch endpoints and replies, and clients with their calls and responses.

## Installation

Let Pixi build the package from source, with no channel to add and no linker flag to pass; the library arrives as its run dependency, in the environment prefix `mojo build` bakes as runpath.

```toml
[workspace]
preview = ["pixi-build"]

[dependencies]
ucall_mojo = { git = "https://github.com/unum-cloud/UCall", subdirectory = "mojo", tag = "v1.0.0-rc.1" }
```

The examples serve from the application's own ForkUnion pool, which UCall never starts for you; add `forkunion = { git = "https://github.com/ashvardanian/ForkUnion", tag = "v4.0.0-rc.1" }` beside it.
From a checkout, `pixi run test` builds the library through the tree's own CMake, builds ForkUnion's core from the `forkunion` submodule, and runs `mojo/test.mojo` against both.
Either way, that build takes CMake 4.3 and a C++23 compiler: GCC 15, Clang 22 with libstdc++ 15 or libc++ 22, or Xcode 26.

## Quickstart

A server on a free loopback port greets the name `GET /hello/{name}` captures, its event loops polled by a ForkUnion pool with one exclusive thread per loop, while a client calls `/hello/world` from the main thread.
`Library()` opens the shared object once, and every server, client and response created through it keeps it mapped.

```mojo
from std.testing import assert_equal

from forkunion import CallerExclusivity, Library as ForkUnion, Pool, Topology
from ucall import Client, ClientOptions, HTTPStatus, Interface, Library, Request, Server


def say_hello(server: Server, var request: Request):
    try:
        var greeting = List[Byte](capacity=64)
        greeting.extend("Hello, ".as_bytes())
        greeting.extend(server.request_path_parameter(request, "name"))  # copied, as the reply takes the request
        server.reply_content(request^, HTTPStatus.OK, greeting)
    except error:
        print(error)


def serve[origin: ImmOrigin](event_loop: Int, compute_domain: Int, mut server: Pointer[Server, origin]):
    try:
        server[].take_calls(event_loop)
    except error:
        print(error)


def main() raises:
    var server = Server(Library(), [Interface("127.0.0.1:0")])
    server.get["/hello/{name}", say_hello]()
    var polled = Pointer[Server, ImmOrigin(origin_of(server))](to=server)
    var pool = Pool(Topology(ForkUnion()), threads=server.event_loops(), exclusivity=CallerExclusivity.EXCLUSIVE)
    var client = Client(Library(), ClientOptions(connections=1))
    var body: String
    with pool.unsafe_for_threads[serve[ImmOrigin(origin_of(server))]](polled):  # a pool thread per event loop
        try:
            var response = client.get(String("http://", server.address(0).value(), "/hello/world"))
            body = String(unsafe_from_utf8=response.body())
        finally:
            server.stop()  # each pool thread returns once its loop drained
    print(body)
    assert_equal(body, "Hello, world")
```

Every verb lives on the `Server` and takes the request, as the C ones take the server first, and a handler receives the server beside each request.
The pointer the pool threads share carries the server's origin, so the server outlives the join.

## Serving

A server takes the interfaces it answers on and its `ServerOptions`; each `Interface` holds its own security and admission limits, so one server answers plaintext on loopback and Noise on the wire at once.
`Server.memory_domain` reports the NUMA node the kernel ties an interface's device to, or -1, so the application inits and polls from threads there; UCall places nothing by it.
Once an interface holds its whole `connections` budget, a new peer evicts the idle keep-alive connection that progressed least recently.
A connection that has not yet carried a request is never idle in this sense, so it is never evicted: its peer may have sent that request already.

```mojo
def listing(server: Server, var request: Request):
    try:
        var user = String(unsafe_from_utf8=server.request_path_parameter(request, "user"))
        var path = String(unsafe_from_utf8=server.request_path_parameter(request, "path"))
        server.reply_content(request^, HTTPStatus.OK, String(user, ":", path).as_bytes())
    except error:
        print(error)


def anything(server: Server, var request: Request):
    try:
        server.reply_error(request^, HTTPStatus.NOT_IMPLEMENTED, "not served")
    except error:
        print(error)


def main() raises:
    var library = Library()
    var public = Interface("0.0.0.0:0", connections=16_384, event_loops=4)
    public.pipelined_requests = 16
    var health = Interface("127.0.0.1:0", connections=4)
    var options = ServerOptions()
    options.cpu_class_ceiling = CPUClass.SERIAL
    var server = Server(library, [public^, health^], options)
    print(server.event_loops(), "event loops on", library.io_backend_name(server.backend()))
    server.get["/users/{user}/files/{*path}", listing]()
    server.add_http_endpoint["/anything", anything](Verb.ANY)
```

A handler is a compile-time parameter of its endpoint, `server.get["/users/{name}", handler]()` and likewise `post`, `put`, `delete` and `patch`, or `add_http_endpoint[path, handler](verb, delivery)` for any other.
Mojo hands C no closures and has no globals, so a handler that keeps its request past its call registers with application state, as the C context carries it: `add_http_endpoint[path, handler](verb, delivery, state)` calls `handler(request^, state)`, and the state outlives the server.
Registration ends once a loop was polled, and later registrations raise `CONTENDED`.
Templates capture `{name}` segments and a greedy `{*name}` tail, literal segments match before captures, and port zero binds a free port, which `server.address` reports.

UCall writes nothing on its own; a server's or a client's `log` option hands every line to a handler, with state of your own that must outlive the server or client:

```mojo
def count(level: LogLevel, line: StringSlice[ImmUntrackedOrigin], mut lines: Int):
    lines += 1

var options = ServerOptions()
options.log = Log.to[count](lines, level=LogLevel.INFO)
```

## Requests

Each handler runs on the thread polling the event loop, and reads its `Request` through the server:

```mojo
def greet(server: Server, var request: Request):
    try:
        var agent = server.request_header(request, "user-agent")  # case-insensitive
        var name = server.request_path_parameter(request, "name")  # case-sensitive
        if len(name) == 0:
            server.reply_error(request^, HTTPStatus.BAD_REQUEST, "no name")
            return
        server.reply_content(request^, HTTPStatus.OK, [BytesView.of("content-type: text/plain")], "Hello!".as_bytes())
    except error:
        print(error)  # `NOT_FOUND` for a header or capture the request lacks
```

Every read points into the received bytes with the request's origin.
`request_fields_count` and `request_field` walk every header line in arrival order, `request_path_segments_count` and `request_path_segment` walk the path, `request_parts_count` and `request_part` walk a `multipart/form-data` body, and `request_peer` reports the interface, the authenticated Noise key and the socket address.
A `Request` is a move-only handle with its server's identity, kept anywhere and dropped freely: `reply_content`, `reply_error`, `reply_vectored` and `reply_end` take it, `release` takes it unless a streamed reply began, which `reply_end` still ends, and every verb refuses a request of another server with `INVALID_ARGUMENT` before reading it.
One nobody answers is answered 504 by its event loop once `ServerOptions.reply_timeout_microseconds` passed, 30 seconds by default, a stop's drain included, and `release` answers 500 sooner.
Handlers never raise, so each catches its own errors.

## Files & Streams

Take a large upload chunk by chunk as it arrives, rather than buffered whole, here only counting its bytes.
Nothing more of a body arrives while a handler runs, so the handler hands its request to state of its own, and the pool thread polling the loop pulls and answers it between rounds:

```mojo
struct Uploads(Movable):
    var pending: List[Request]

    def __init__(out self):
        self.pending = List[Request]()


def hand(var request: Request, mut uploads: Uploads):
    uploads.pending.append(request^)


def store(server: Server, var upload: Request, event_loop: Int) raises Error:
    var received_bytes = 0
    var pulled = RequestBodyChunk(server)
    while True:
        server.request_body_chunk(upload, pulled)
        while pulled.status() == Status.DEFERRED:
            _ = server.take_call(event_loop, 1_000)  # this thread's loop receives the bytes
        var chunk = pulled.wait()
        if len(chunk) == 0:
            break
        received_bytes += len(chunk)
    var total = String(received_bytes)
    var sent = Deferred(server)
    server.reply_begin(upload, HTTPStatus.OK, [BytesView.of("content-type: text/plain")], sent)
    server.reply_append(upload, [ReplyPart.bytes(total.as_bytes())])
    server.reply_end(upload^)
    while sent.status() == Status.DEFERRED:
        _ = server.take_call(event_loop, 1_000)  # and sends the stream
    sent.wait()


@fieldwise_init
struct Serving[server_origin: ImmOrigin, uploads_origin: MutOrigin](Movable):
    var server: Pointer[Server, Self.server_origin]
    var uploads: Pointer[Uploads, Self.uploads_origin]


def serve_uploads[
    server_origin: ImmOrigin, uploads_origin: MutOrigin
](event_loop: Int, compute_domain: Int, mut serving: Serving[server_origin, uploads_origin]):
    try:
        while serving.server[].take_call(event_loop, 1_000) != Polling.RETIRED:
            while len(serving.uploads[].pending) != 0:
                store(serving.server[], serving.uploads[].pending.pop(), event_loop)
    except error:
        print(error)
```

The pool runs `serve_uploads[ImmOrigin(origin_of(server)), origin_of(uploads)]` over `Serving(Pointer[Server, ImmOrigin(origin_of(server))](to=server), Pointer(to=uploads))`, as the Quickstart runs `serve`.
A `RequestBodyChunk` and a `Deferred` hold inline the outcome the event loop writes, so the caller declares each once, hands it to every pull or reply, and keeps it in place while its `status` reads `DEFERRED`; Mojo copies a returned value, so no verb hands one out.
Each yields to Mojo's runtime under `await`, and `wait` blocks; both raise the failure, and a pull hands out the bytes, valid until the next pull.
The thread polling a loop finishes that loop's pulls and sends, so there it polls until `status` reads final, as `store` does, rather than waiting or dropping an unfinished slot, both of which wait.
A pull inside a handler that finds nothing decoded yet raises `WOULD_BLOCK`; on a buffered endpoint the first pull is the whole body.

`reply_begin` opens a body that `reply_append` extends and `reply_end` ends, chunked or of a declared Content-Length, and its slot stays `DEFERRED` until every part was sent, so the memory and files the parts name stay put until then.
A stream nobody ends is cut once no part was appended within the reply deadline, which finishes its slot with `TIMEOUT`.
`reply_vectored` sends `ReplyPart.bytes`, `ReplyPart.memory`, `ReplyPart.file` and `ReplyPart.path` parts in one reply, final at once for bytes alone; a path resolves beneath the interface's `reply_directories`, and a part failing before the head replaces the reply with 404, 416 or 500, which the slot reports.
`ReplyPart.file` takes a `FileRange` of a regular file the caller opened and keeps open until the reply is final.
Queuing it switches the descriptor to unbuffered reads: `O_DIRECT` on Linux and FreeBSD, `F_NOCACHE` on macOS, and a reopen of its own on Windows.
`reply_append` raises `WOULD_BLOCK`, queueing nothing, while the peer lags behind what is queued.

## Batches

Answer requests in batches, as a model serving many queries at once would, here replying with each body's length:

```mojo
def score(server: Server, var batch: Batch):
    for var request in batch^:
        try:
            var length = String(len(server.request_body(request)))
            server.reply_content(request^, HTTPStatus.OK, length.as_bytes())
        except error:
            print(error)


@fieldwise_init
struct Scoring[origin: ImmOrigin](ImplicitlyCopyable):
    var server: Pointer[Server, Self.origin]
    var scores: PooledBatchEndpoint


def serve[origin: ImmOrigin](thread: Int, compute_domain: Int, mut scoring: Scoring[origin]):
    try:
        if thread < scoring.server[].event_loops():
            scoring.server[].take_calls(thread)
        else:
            scoring.server[].take_pooled_batches(scoring.scores)
    except error:
        print(error)


def main() raises:
    var server = Server(Library(), [Interface("127.0.0.1:0")])
    var scores = server.add_http_pooled_batch_endpoint["/score", score](Verb.POST, Batching(16, 64, 2_000))
    var scoring = Scoring(Pointer[Server, ImmOrigin(origin_of(server))](to=server), scores)
    var pool = Pool(Topology(ForkUnion()), threads=server.event_loops() + 1, exclusivity=CallerExclusivity.EXCLUSIVE)
    with pool.unsafe_for_threads[serve[ImmOrigin(origin_of(server))]](scoring):  # one more thread drains the batches
        pass  # this thread's own work, until server.stop()
```

`Batching(min_size, max_size, max_latency_microseconds)` dispatches as soon as `min_size` requests wait, never more than `max_size` at once, and a smaller batch once the oldest waited the latency; zeros mean 1, 32 and 10 milliseconds.
Requests from every event loop share one queue per pooled endpoint, drained by whichever thread polls it through `server.take_pooled_batch(endpoint, timeout_microseconds)` or `server.take_pooled_batches(endpoint)`.
A `Batch` hands out each request once by iterating, and one the handler neither answers nor keeps is answered 504 at the deadline.
`server.batch_endpoint_statistics(endpoint)` counts the batches and requests it handed out.
`server.add_http_local_batch_endpoint["/score", score](Verb.POST, batching)` takes the same handler and `Batching`, but each event loop fires its own batches inside `take_call` or `take_calls`, so no thread drains them, and its `LocalBatchEndpoint` serves only `batch_endpoint_statistics`.

## Calling

Call a server with one blocking request, or submit eight and collect their answers as they complete:

```mojo
def main() raises:
    var client = Client(Library(), ClientOptions(connections=2))
    var response = client.get("http://127.0.0.1:8545/hello/world")
    print(response.status_code().code, String(unsafe_from_utf8=response.body()))

    for index in range(8):
        client.submit(ClientCall.post("http://127.0.0.1:8545/echo", "ping".as_bytes()), UInt64(index))
    var completed = List[Completed]()
    var remaining = 8
    while remaining > 0:
        client.take_completed(completed, timeout_microseconds=1_000_000)
        for position in range(len(completed)):
            ref done = completed[position]  # `Completed` is not `Copyable`, so it is read in place
            if done.error:
                print(done.context, "failed:", done.error.value())
            else:
                print(done.context, "answered", done.response.value().status_code().code)
            remaining -= 1
```

`submit` admits a call without driving the network, `take_completed` drives every admitted call and hands back what finished, and `call`, with `get`, `post`, `put`, `delete` and `patch`, submits one and polls until its own response arrives.
A client owns every input until its call completes, in slots sized once by the resolved call budget, and a `Response` stays readable after its client is dropped.
`Client(server, options, event_loop=0)` binds the client to a server's event loop instead, so that loop's `take_call` drives both on the thread polling it.

### Streamed Response Bodies

Download a body larger than the client buffers by pulling it chunk by chunk as it lands:

```mojo
def download(mut client: Client) raises:
    var call = ClientCall.get("http://127.0.0.1:8545/dataset.bin")
    call.options.body_delivery = BodyDelivery.STREAMED
    var response = client.call(call^)
    var received_bytes = 0
    while True:
        var chunk = response.body_chunk()
        if len(chunk) == 0:
            break
        received_bytes += len(chunk)
```

A call whose `ClientCallOptions.body_delivery` is `BodyDelivery.STREAMED` completes once its head arrived, so a download larger than `max_response_bytes` is pulled through `Response.body_chunk` as it lands, while `Response.body` raises `INVALID_ARGUMENT`.
Each chunk points into the response until the next pull, and the bytes decoded before a failure come out before the failure is raised.
Pulls run on the client's thread and never wait in the library: `body_chunk` advances the client while nothing was decoded.
A client bound to a server advances only as that server's loop polls, so there `body_chunk` raises `WOULD_BLOCK`, to be pulled again after the next `take_call`.
Every streamed response is pulled to its end or dropped, bodiless ones too, as its connection holds no other call meanwhile; dropping it early closes that connection and fails the calls pipelined behind it with `CONNECTION_CLOSED`.
Redirects stay buffered so they can be followed, and only the final response streams.

## Noise Keys

An interface with `Security.NOISE_XX` learns client keys during the handshake, so it vets them through a `PeerAuthorizer`, and a client calling an "http+noise://" URL vets the server's the same way:

```mojo
def admit(peer_static_key: NoiseKey) -> Bool:
    return peer_static_key == trusted_key

var keys = library.generate_noise_keypair()
var sealed = Interface("0.0.0.0:8546")
sealed.security = Security.NOISE_XX
sealed.noise_private_key = keys[0]
sealed.peer_authorizer = PeerAuthorizer.to[admit]()
var server = Server(library, [sealed^])

var client_keys = library.generate_noise_keypair()
var options = ClientOptions(connections=1)
options.noise_private_key = client_keys[0]
options.peer_authorizer = PeerAuthorizer.to[admit]()
var client = Client(server, options)
client.submit(ClientCall.get(String("http+noise://", server.address(0).value(), "/hello")))
```

`generate_noise_keypair` draws a private and public key from the operating system's entropy, and `derive_noise_public_key` recovers the public half of a stored private key, which is what a peer's authorizer compares.
Noise IK has the client name the server's key in advance through the call's options, and Noise KK has both sides name each other, the interface through `noise_peer_key`.
Both sides may also hold a 32-byte `noise_pre_shared_key`, and must match their `key_exchange`, which defaults to the post-quantum `KeyExchange.X25519_MLKEM768`.

The authorizer returns a value through the C calling convention, which Mojo 1.2 was confirmed to lower correctly on Linux x86-64; the CI matrix confirms Linux AArch64 and macOS.

## Errors

Every fallible entry point raises `Error` and nothing else, carrying a `Status` shared with the C interface:

```mojo
try:
    server.get["/hello", hello]()
except error:
    if error.status == Status.ALREADY_EXISTS:
        pass  # the template and verb were registered before
    print(error)  # UCall: already-exists [ucall_server_add_http_endpoint]: ...
```

## Threads & Polling

UCall starts no threads and keeps no queues: the application polls every event loop, batch endpoint and client on threads it owns, and the examples above take them from a ForkUnion pool with one exclusive thread per event loop, so each loop keeps its single polling thread, plus one per pooled endpoint.
A handler runs on the thread inside `take_call` or `take_calls` for its event loop, a pooled batch handler on the thread inside `take_pooled_batch` or `take_pooled_batches` for its endpoint, and a local batch handler inside `take_call` or `take_calls` for the loop whose requests it holds.
On the polling thread nothing arrives while a handler runs, so a pull finding nothing there raises `WOULD_BLOCK` instead of waiting, while between rounds a pull is deferred and finished by the next round.
`take_calls` runs until `server.stop()`, while `take_call` returns after one round, so a thread interleaves polling with its other work:

```mojo
while server.take_call(0, 100_000) != Polling.RETIRED:
    pass  # this thread's other work goes between rounds, until server.stop()
```

`take_call` answers `Polling.RETIRED` once the loop drained or cut everything after a stop; the first stop drains the requests already held, answering those nobody replies to at their deadline, and a second cuts the replies still in flight.
A client bound to a server's event loop is used only on that loop's polling thread, and is dropped before its server.
Its blocking `call` and the verbs built on it raise `WOULD_BLOCK`, submitting nothing, as only that loop advances it, so it submits and takes completions between rounds.

## Design

- __A thin layer over the C ABI.__
  Every name follows `c/ucall/`, and enums mirror C enums, never strings.
  Every exported function is bound but `ucall_server_close`, which serves languages sharing one handle, and so are both callback types, the log sink and the peer authorizer; typed JSON handlers stay Python's, and Mojo handlers read and write bytes.
- __Handlers are compile-time parameters.__
  One `thin abi("C")` trampoline is instantiated per handler, and the context the library passes back addresses the `Server`, which is not `Movable` for that reason, or the application state a stateful endpoint names.
- __Verbs live on the server.__
  A `Request`, a `Batch` and an endpoint are plain handles stamped with their server's identity, and the binding buffers nothing and releases nothing: the event loop answers what nobody did.
- __Pointers keep their types and their origins.__
  A C pointer that may be null is an `Optional[Pointer]`, a view names the origin of the storage it points into, and only opaque handles and `void *` state cross as an integer `Address`.
