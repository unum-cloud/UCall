# UCall for Rust

The `ucall` crate serves and calls HTTP from Rust, in plaintext or over Noise, with no async runtime and no threads of its own.
Handlers are plain closures the server borrows, so the borrow checker orders setup before serving and keeps every handler alive while the server is.

## Installation

Add the crate to your manifest; it carries the library's sources rather than a prebuilt binary:

```sh
cargo add ucall
```

Its build script compiles the UCall library through CMake, taking StringZilla, ForkUnion and SmashTable from the trees of those crates rather than fetching them again.
[Build Controls](../cmake/README.md) lists the C++23 toolchains it needs.

## Quickstart

A server answers on one or more interfaces, and a client calls it; neither starts a thread.

```rust
use forkunion as fu;
use ucall::*;

let greet = |server: &Server<'_>, request: Request| {
    let name = server.request_path_parameter(&request, "name").unwrap_or_default();
    let greeting = [b"Hello, ", name].concat();
    let _ = server.reply_content(request, HTTPStatus::OK, &["content-type: text/plain".into()], &greeting);
};
let mut server = Server::new(&[Interface::new("127.0.0.1:0")])?;
server.get("/hello/{name}", &greet)?;
let address = server.address(0).unwrap().to_owned();

let mut client = Client::new(ClientOptions { connections: 1, ..Default::default() })?;
let topology = fu::Topology::new()?;
let exclusive = fu::CallerExclusivity::Exclusive;
let mut pool = fu::ThreadPool::spawn_with_exclusivity(&topology, server.event_loops(), exclusive)?;
let response = pool.for_threads(
    |event_loop, _| {
        let _ = server.take_calls(event_loop);
    },
    |polling| {
        let response = client.get(format!("http://{address}/hello/world"));
        server.stop();
        polling.join();
        response
    },
);
assert_eq!(response?.body()?, b"Hello, world");
```

The server refers to `greet` until it is freed, a thread of the application's ForkUnion pool polls its event loop and runs `greet`, the client blocks in `get` until its response arrives, and `stop` releases the pool thread so `join` returns.
The examples take that pool from the `forkunion` crate, which the application adds beside `ucall`.

## Serving

`Server::new` takes the interfaces to answer on, and `Server::with_options` also takes `ServerOptions`: the `Backend`, an optional `CPUClass` ceiling, the `reply_timeout`, a `Log` sink and a StatsD endpoint in `Metrics`.
It fails rather than substituting when the backend is unavailable or the CPU does not run the class.
An `Interface` is an address with its own security and admission limits, 1024 connections by default, so one server answers plaintext on loopback and Noise on the wire at once.
`Interface::listening` accepts on a `TcpListener`, a `UnixListener` or one systemd passed in, instead of binding an address, and never closes it.
`Server::address` reports the port a zero port bound, and `Server::memory_domain` the NUMA node of an interface's device.

```rust
use ucall::*;

let print = |level: LogLevel, line: &[u8]| eprintln!("{level:?} {}", String::from_utf8_lossy(line));
let list = |server: &Server<'_>, request: Request| {
    let user = server.request_path_parameter(&request, "user").unwrap_or_default();
    let path = server.request_path_parameter(&request, "path").unwrap_or_default();
    let listing = [user, b":".as_slice(), path].concat();
    let _ = server.reply_content(request, HTTPStatus::OK, &[], &listing);
};
let refuse = |server: &Server<'_>, request: Request| {
    let message = format!("{:?} is not served", server.request_verb(&request).unwrap_or(Verb::Any));
    let _ = server.reply_error(request, HTTPStatus::NOT_IMPLEMENTED, &message);
};

let public = Interface::new("0.0.0.0:8545").event_loops(4).connections(16_384).pipelined_requests(16);
let health = Interface::new("127.0.0.1:8546").connections(4);
let log = Log::new(&print, LogFormat::Human, LogLevel::Warning);
let metrics = Metrics { address: "127.0.0.1:8125".into(), prefix: "myapp".into(), ..Default::default() };
let options = ServerOptions { cpu_class_ceiling: Some(CPUClass::Serial), log: Some(log), metrics: Some(metrics), ..Default::default() };
let mut server = Server::with_options(&[public, health], options)?;
println!("{} event loops on {} with {} kernels", server.event_loops(), server.backend(), server.cpu_class_ceiling());

server.get("/users/{user}/files/{*path}", &list)?;
server.add_http_endpoint("/anything", Verb::Any, BodyDelivery::Buffered, &refuse)?;
```

Endpoints register through `&mut Server` before any loop is polled, with `add_http_endpoint` taking any `Verb` and a `BodyDelivery`, and `get`, `post`, `put`, `delete` and `patch` naming one verb and buffering the body.
A `Server<'handlers>` refers to its authorizer, log and endpoint handlers until it is freed, so they are declared before it, each crossing to the library as a callback monomorphized for its type with nothing boxed.
Registration, routing and admission follow the [C rules](../c/README.md#serving), failing with `Status::Contended` or `Status::AlreadyExists`.
`Server::event_loop_statistics` copies one loop's counters from any thread while it runs; divided by `requests`, they price one call.

## Requests

A handler receives the server beside each `Request`, as `Fn(&Server<'_>, Request)`, since every read and reply is a verb of the server taking the request.
Reads point into the received bytes, valid until the reply: `request_verb`, `request_path`, `request_query`, `request_path_parameter`, `request_query_parameter`, `request_header` and `request_body`.
`request_peer` names the interface, the client's authenticated Noise key and its `PeerAddress`: `Ip` with the port and IPv6 scope, `Unix`, or `Unknown`.
`request_field`, `request_path_segment` and `request_part` walk the header fields, the path and a `multipart/form-data` body, and `ucall::decode_percent` decodes percent-encoded values.

```rust
use ucall::*;

let order = |server: &Server<'_>, request: Request| {
    let Ok(token) = server.request_header(&request, "authorization") else {
        let _ = server.reply_error(request, HTTPStatus::UNAUTHORIZED, "sign in first");
        return;
    };
    let receipt = [server.request_path_parameter(&request, "order").unwrap_or_default(), b" by ", token].concat();
    let headers = ["content-type: text/plain".into(), "cache-control: no-store".into()];
    let _ = server.reply_content(request, HTTPStatus::CREATED, &headers, &receipt);
};
let mut server = Server::new(&[Interface::new("127.0.0.1:0")])?;
server.post("/orders/{order}", &order)?;
```

`reply_content` and `reply_error` consume the request, so a request is answered at most once, and a body made of the request's bytes is assembled first, as `receipt` is above.
A reply refused before it took the request answers `Err(Refused { error, request })`, handing the request back for another reply, and `?` passes the refusal on as its `Error`.
A `Request` is a plain handle, `Send` and dropped freely, so a handler may hand it to another thread or task and return, and that one answers it through the server.
A request nobody answers is answered 504 at `ServerOptions::reply_timeout`, `release` answers 500 at once, and a handler that panics aborts the process; the [C rules](../c/README.md#requests) cover the rest.

## Files & Streams

A reply or a pull that finishes later takes the request like any other verb, and is awaited between polling rounds or waited for off the polling thread.

| Verb                                                    | Returns                              | Final when                         |
| :------------------------------------------------------ | :----------------------------------- | :--------------------------------- |
| `reply_vectored(request, status, headers, parts, into)` | `Ok(())` once queued ¹               | every part is sent                 |
| `reply_begin(request, status, headers, into)`           | a `ReplyStream` once the head left ² | the last part is sent              |
| `request_body_chunk(&mut request)`                      | a `RequestBodyChunk` future ³        | an empty chunk once the body ended |

> ¹ The reply lands in the `Deferred`.
> ² Then `reply_append(&mut reply, parts)` and `reply_end(reply)`.
> ³ Awaited, or `wait`ed for on a thread off the polling one.

A reply that may finish after it returns takes `into`, a `Deferred` slot the caller pins, so the library writes its outcome in the caller's memory and nothing is allocated.
A slot is reused for the next reply, waiting first only while its previous one still sends.

### Serving a File

Reply with a file beneath a served directory, while the event loop opens and sends it, awaiting each reply between the polling rounds of the pool thread that took it:

```rust
use std::sync::{Mutex, mpsc};
use std::task::{Context, Waker};
use std::time::Duration;
use forkunion as fu;
use ucall::*;

async fn send(server: &Server<'_>, video: Request) -> Result<()> {
    let name = server.request_path_parameter(&video, "name")?.to_vec();
    let path = PathRange { directory: 0, path: name.as_slice().into(), offset: 0, length: 0 };
    let mut sent = std::pin::pin!(Deferred::new());
    server.reply_vectored(video, HTTPStatus::OK, &[], &[ReplyPart::path(path)], sent.as_mut())?;
    sent.await
}

let (handed, videos) = mpsc::channel::<Request>();
let hand = move |_: &Server<'_>, request: Request| handed.send(request).unwrap();
let interface = Interface::new("0.0.0.0:8080").event_loops(4).reply_directories(["/srv/videos"]);
let mut server = Server::new(&[interface])?;
server.get("/videos/{name}", &hand)?;

let videos = Mutex::new(videos);
let topology = fu::Topology::new()?;
let exclusive = fu::CallerExclusivity::Exclusive;
let mut pool = fu::ThreadPool::spawn_with_exclusivity(&topology, server.event_loops(), exclusive)?;
pool.broadcast(|event_loop, _| {
    let mut context = Context::from_waker(Waker::noop());
    let mut sending = Vec::new();
    while let Ok(Polling::Serving) = server.take_call(event_loop, Duration::from_millis(1)) {
        sending.extend(videos.lock().unwrap().try_iter().map(|video| Box::pin(send(&server, video))));
        sending.retain_mut(|sent| sent.as_mut().poll(&mut context).is_pending());
    }
});
```

`reply_vectored` concatenates `ReplyPart::bytes`, `ReplyPart::path` and `ReplyPart::file` parts into one body, as the [C rules](../c/README.md#files--streams) describe, and `ReplyPart::from` turns a `std::io::IoSlice` into a bytes part.
A `File` names the caller's `O_DIRECT` descriptor for the slot's lifetime.
`Deferred::status` polls, `Deferred::wait` blocks, `.await` on the pinned slot polls between other tasks, yielding to the executor until the reply is final, and dropping a `Deferred` waits for it.
The polling thread is the one sending, so it awaits its slots between rounds, as above, and never waits on one inside a handler.

### Streaming a Reply

Send a reply of unknown length row by row, as a chunked stream:

```rust
fn send_rows(
    server: &Server<'_>,
    request: Request,
    rows: &[String],
    into: std::pin::Pin<&mut Deferred<'_>>,
) -> Result<()> {
    let mut reply = server.reply_begin(request, HTTPStatus::OK, &["content-type: text/csv".into()], into)?;
    for row in rows {
        server.reply_append(&mut reply, &[ReplyPart::bytes(row.as_bytes())])?;
    }
    server.reply_end(reply)
}
```

`reply_begin` arms its `Deferred` for the stream's whole life and turns the request into a `ReplyStream<'f>`, whose appended memory and file parts stay borrowed for `'f`, the lifetime of that slot, so they cannot be freed or closed while the loop still sends them.
A `ReplyStream` dropped unended is cut with `Status::Timeout` once no part was appended within `ServerOptions::reply_timeout`, so the slot's drop never waits forever.

### Streaming an Upload

Take a large upload chunk by chunk as it arrives, rather than buffered whole, here counting its bytes and streaming the count back:

```rust
async fn store(server: &Server<'_>, mut upload: Request) -> Result<()> {
    let mut received_bytes = 0;
    loop {
        let chunk = server.request_body_chunk(&mut upload).await?;
        if chunk.is_empty() {
            break;
        }
        received_bytes += chunk.len();
    }
    let total = received_bytes.to_string();
    let mut sent = std::pin::pin!(Deferred::new());
    let mut reply = server.reply_begin(upload, HTTPStatus::OK, &["content-type: text/plain".into()], sent.as_mut())?;
    server.reply_append(&mut reply, &[ReplyPart::bytes(total.as_bytes())])?;
    server.reply_end(reply)?;
    sent.await
}

let (handed, uploads) = mpsc::channel::<Request>();
let hand = move |_: &Server<'_>, request: Request| handed.send(request).unwrap();
let mut server = Server::new(&[Interface::new("0.0.0.0:8080").event_loops(4)])?;
server.add_http_endpoint("/uploads", Verb::Post, BodyDelivery::Streamed, &hand)?;
```

An endpoint registered with `BodyDelivery::Streamed` runs its handler once the headers arrive, and the handler hands the request to a pool thread, which resumes the pull between its polling rounds, as it resumes `send` above.
Each poll of the pull yields while the bytes have not arrived, and `RequestBodyChunk::wait` blocks for them instead, on a thread off the polling one.

## Batches

A pooled batch endpoint gathers matching requests from every event loop into one queue and hands them to its handler in batches, which suits work that is cheaper per request in bulk, like GPU inference.

```rust
use std::time::Duration;
use forkunion as fu;
use ucall::*;

let score = |server: &Server<'_>, batch: Batch<'_>| {
    let requests: Vec<Request> = batch.collect();
    let inputs: Vec<&[u8]> = requests.iter().map(|request| server.request_body(request).unwrap_or_default()).collect();
    let scores: Vec<String> = inputs.iter().map(|input| input.len().to_string()).collect();
    for (request, score) in requests.into_iter().zip(scores) {
        let _ = server.reply_content(request, HTTPStatus::OK, &[], score.as_bytes());
    }
};
let mut server = Server::new(&[Interface::new("127.0.0.1:0").pipelined_requests(8)])?;
let batching = Batching { min_size: 16, max_size: 64, max_latency: Duration::from_millis(2) };
let infer = server.add_http_pooled_batch_endpoint("/infer", Verb::Post, batching, &score)?;

let topology = fu::Topology::new()?;
let exclusive = fu::CallerExclusivity::Exclusive;
let mut pool = fu::ThreadPool::spawn_with_exclusivity(&topology, server.event_loops() + 1, exclusive)?;
pool.for_threads(
    |thread, _| {
        let _ = if thread < server.event_loops() {
            server.take_calls(thread)
        } else {
            server.take_pooled_batches(infer)
        };
    },
    |polling| {
        std::thread::sleep(Duration::from_millis(100));
        println!("{:?}", server.batch_endpoint_statistics(infer));
        server.stop();
        polling.join();
    },
);
```

`Batching` holds `min_size`, `max_size` and `max_latency`, which dispatch as the [C rules](../c/README.md#batches) describe.
The handler runs on the thread polling the endpoint through `take_pooled_batch` or `take_pooled_batches`, never on an event loop, so a slow batch never stalls the network.
A `Batch` views the library's array of the batch's requests in arrival order, and iterating it by value takes them once, in that order.
`Server::add_http_local_batch_endpoint` takes the same arguments, but each event loop runs the handler inside `take_call` or `take_calls`, and the `LocalBatchEndpoint` it returns only counts.

## Calling

A `Client` submits calls without driving the network, and polls to drive them and collect what finished.
It holds up to `connections` connections, reusing them across calls, and pipelines up to `pipelined_calls` calls on each.

```rust
use std::time::Duration;
use ucall::*;

let mut client = Client::new(ClientOptions { connections: 4, pipelined_calls: 16, ..Default::default() })?;
for index in 0..64u64 {
    client.submit(ClientCall::post("http://127.0.0.1:8545/infer", vec![index as u8]), index)?;
}
let mut completed: [Completed; 16] = Default::default();
let mut remaining = 64;
while remaining != 0 {
    for done in client.take_completed(&mut completed, Duration::from_secs(1))? {
        match &done.response {
            Ok(response) => println!("call {} answered {}", done.context, response.status_code().0),
            Err(error) => println!("call {} failed: {error}", done.context),
        }
        remaining -= 1;
    }
}

let response = client.get("http://127.0.0.1:8545/health")?;
let keep = response.header("cache-control").map(<[u8]>::to_vec);
drop(client);
println!("{:?} {:?}", response.body(), keep);
```

`submit` takes a `ClientCall`, which owns its URL, header lines, body and security until the call completes, and tags it with a `u64` context.
`take_completed` fills a caller-provided buffer with finished calls, and `get`, `post`, `put`, `delete`, `patch` and `call` submit one call and wait for it alone.
`ClientCall::options` holds the call's own `ClientCallOptions`, and a `Response` owns its received bytes and is `Send`, so it outlives its `Client`.
Admission, pipelining, resolving and `max_response_bytes` follow the [C rules](../c/README.md#calling).

### Streamed Response Bodies

Download a body larger than the client buffers by pulling it chunk by chunk as it lands:

```rust
let mut call = ClientCall::get("http://127.0.0.1:8545/dataset.bin");
call.options.body_delivery = BodyDelivery::Streamed;
let mut response = client.call(call)?;
let mut received_bytes = 0usize;
loop {
    let chunk = client.response_body_chunk(&mut response).wait()?; // or: .await?
    if chunk.is_empty() {
        break;
    }
    received_bytes += chunk.len();
}
```

A call whose `ClientCallOptions::body_delivery` is `BodyDelivery::Streamed` is pulled through `Client::response_body_chunk`, while `Response::body` fails with `Status::InvalidArgument`.
The pull borrows the client, so it runs on the client's thread: `wait` advances the client while nothing was decoded, and each poll of the future advances it once and yields.
A client bound to a server gets `Status::WouldBlock` from `wait` until its loop polled, as the [C rules](../c/README.md#streamed-response-bodies) describe.

## Noise Keys

Interfaces and calls can run over the Noise protocol instead of plain TCP, authenticating both sides by 32-byte Curve25519 static keys.

```rust
use ucall::*;

let (server_private_key, server_public_key) = generate_noise_keypair()?;
let (client_private_key, _) = generate_noise_keypair()?;
let client_public_key = derive_noise_public_key(&client_private_key);
let admit_client = move |key: &NoiseKey| *key == client_public_key;
let admit_server = move |key: &NoiseKey| *key == server_public_key;

let sealed = Interface::new("0.0.0.0:8546")
    .security(Security::NoiseXX, server_private_key)
    .peer_authorizer(PeerAuthorizer::new(&admit_client));
let server = Server::new(&[sealed])?;

let client = Client::new(ClientOptions {
    connections: 1,
    noise_private_key: Some(client_private_key),
    peer_authorizer: Some(PeerAuthorizer::new(&admit_server)),
    ..Default::default()
})?;
```

`generate_noise_keypair` draws from the operating system's entropy, and `derive_noise_public_key` recovers the public half of a stored private key.
IK and KK name the peer through `ClientCallOptions::noise_peer_key` and `Interface::noise_peer_key`, and `noise_pre_shared_key` and `KeyExchange::X25519MLKEM768` work as the [C rules](../c/README.md#noise-keys) describe.

## Errors

Every fallible call answers `ucall::Result`, whose `Error` holds the `Status` the library reported and a static message beside it, so nothing allocates on the failure path.
A mistake the binding catches before calling the library, like polling an event loop the server lacks, reports the status the library would have used.
`Status` prints its stable spelling, such as "connection-failed", and a status a newer library added reads as `Status::Internal`.

```rust
use ucall::*;

let mut client = Client::new(ClientOptions { connections: 1, ..Default::default() })?;
match client.get("http://127.0.0.1:1/") {
    Ok(response) => println!("answered {}", response.status_code().0),
    Err(error) if error.status == Status::ConnectionFailed => println!("nobody listens: {error}"),
    Err(error) => return Err(error.into()),
}
```

A submitted call that fails completes with `Err` in `Completed::response`, with a status from the [status table](../c/README.md#errors), and HTTP error statuses are ordinary responses.
`Backend` and `CPUClass` print and parse their stable names, like "linux-uring618" and "intel-icelake", and `Status::from_name` reads a status back from its spelling.

## Threads & Polling

The crate starts no threads and needs no async runtime: every callback runs on a thread the application runs a polling call on.
The examples run those calls on a ForkUnion pool spawned caller-exclusive, one thread per event loop and one per pooled batch endpoint, so each loop keeps one thread for its life.

Each event loop and each pooled batch endpoint has one polling owner at a time, and the library answers a second call polling it concurrently with `Status::Contended`.
A loop of `take_call` rounds interleaves polling with resuming the futures that pull bodies and send files, and dropping the `Server` stops it.
Registration takes `&mut Server`, and polling, reading, answering, stopping and statistics take `&Server`.
A `Request` and a `Response` move between threads, while a `Client` stays on the thread that created it.
Callbacks, stops and the CPU class rule follow the [C rules](../c/README.md#threads--polling), so `CPUClass::Serial` is the safe ceiling on machines mixing CPU generations.

## Design

The crate is a thin layer over UCall's native library, and every rule below follows from that.

- __Blocking stays simple, deferring stays symmetric.__
  A reply that is final on return takes no slot, a deferred one fills a `Deferred` the caller pins, which `wait`s, `.await`s or waits as it drops, and a body pull is a future that `wait`s too.
- __Ownership is a type, not a flag.__
  A reply consumes its `Request` or hands it back in `Refused`, a `Response` frees itself, and a `Client` is neither `Send` nor `Sync`, so misuse does not compile.
  A request answered nowhere is its event loop's to answer at the deadline, so dropping one needs nothing from the binding.
- __Single owners are claimed, never assumed.__
  Event loops and batch endpoints take `&self`, and the library's own claim answers `Status::Contended` to a second poller instead of racing it.
- __Handlers are plain closures, kept by the caller.__
  An endpoint, a batch handler, an authorizer and a log handler cross as their C callback and context, monomorphized per handler type, and the server or client refers to them until it is freed.
  A panic inside a handler, an authorizer or a log callback aborts the process, because it cannot unwind through C and a half-run handler leaves no state worth serving from.
  Report an expected failure as a reply or a rejection instead.
- __Polling allocates nothing.__
  A client sizes its tables by its call budget once, a batch views the library's own array of requests, and a deferred reply writes into a `Deferred` the caller pins.
