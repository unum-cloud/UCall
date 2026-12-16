# UCall for Go

The Go package serves and calls HTTP, in plaintext or over Noise, through cgo over the C ABI, starting no goroutines of its own.
Handlers run on goroutines the application locks to their threads, and a deferred reply or pull parks a worker goroutine until it is final.

## Installation

Fetch the module:

```sh
go get github.com/unum-cloud/ucall/golang@main
```

The package links the `ucall_static` archive, so building needs Go 1.24 or newer with cgo enabled, and the archive needs the C++23 toolchain [Build Controls](../cmake/README.md) lists.
Build it from a checkout and point cgo at it for the current shell, or install it where the linker looks:

```sh
cmake -B build_release -D CMAKE_BUILD_TYPE=Release
cmake --build build_release --target ucall_static
export CGO_LDFLAGS="-L$PWD/build_release"
```

On Linux the archive's io_uring backends also link the `liburing` archive the same build leaves beside it.
Pin a branch or a commit, as in `@main` or `@<commit>`, which `go.sum` records as a pseudo-version.

## Quickstart

A server answers on one or more interfaces, and a client calls it; neither starts a goroutine.

```go
package main

import (
	"fmt"
	"log"
	"runtime"
	"sync"

	ucall "github.com/unum-cloud/ucall/golang"
)

func main() {
	server, err := ucall.NewServer([]ucall.Interface{ucall.NewInterface("127.0.0.1:0")}, nil)
	if err != nil {
		log.Fatal(err)
	}
	defer server.Close()
	err = server.Get("/hello/{name}", func(server *ucall.Server, request *ucall.Request) {
		name, _ := server.RequestPathParameter(request, "name")
		greeting := append([]byte("Hello, "), name...)
		_ = server.ReplyContent(request, ucall.HTTPStatusOK, []string{"content-type: text/plain"}, greeting)
	})
	if err != nil {
		log.Fatal(err)
	}
	address, _ := server.Address(0)
	var polling sync.WaitGroup
	for eventLoop := range server.EventLoops() {
		polling.Add(1)
		go func() {
			defer polling.Done()
			runtime.LockOSThread() // one OS thread per loop, as a ForkUnion worker owns one
			_ = server.TakeCalls(eventLoop)
		}()
	}

	client, err := ucall.NewClient(&ucall.ClientOptions{Connections: 1})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()
	response, err := client.Get("http://" + address + "/hello/world")
	server.Stop()
	polling.Wait()
	if err != nil {
		log.Fatal(err)
	}
	defer response.Close()
	body, err := response.Body()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(body))
}
```

One goroutine locked to its thread polls each event loop and runs its handlers, the client blocks in `Get` until its response arrives, and `Stop` releases the polling goroutines, which the `WaitGroup` joins.
`golang/example_test.go` compiles and runs this Quickstart.

## Serving

`NewServer` takes the interfaces to answer on and optional `ServerOptions`: the `Backend`, a `CPUClass` ceiling, a `Log` sink, a StatsD endpoint in `Metrics`, and the `ReplyTimeout`.
It fails rather than substituting when the backend is unavailable or the CPU does not run the class.
An `Interface` from `NewInterface` is an address with its own security and admission limits, 1024 connections by default, so one server answers plaintext on loopback and Noise on the wire at once.
`SendPolicy` picks how replies of a page or more leave: `SendPolicyAutomatic` copies to peers on this host and pins for the rest, while `SendPolicyZeroCopy` and `SendPolicyCopying` pin or copy for every peer.
`Server.Address` reports the port a zero port bound, and `Server.MemoryDomain` the NUMA node of an interface's device.

```go
public := ucall.NewInterface("0.0.0.0:8545")
public.EventLoops, public.Connections, public.PipelinedRequests = 4, 16_384, 16
health := ucall.NewInterface("127.0.0.1:8546")
health.Connections = 4
sink := &ucall.Log{
	Callback: func(level ucall.LogLevel, line []byte) { fmt.Fprintf(os.Stderr, "%d %s\n", level, line) },
	Format:   ucall.LogHuman,
	Level:    ucall.LogWarning,
}
options := &ucall.ServerOptions{
	CPUClassCeiling: ucall.CPUClassSerial,
	Log:             sink,
	Metrics:         &ucall.Metrics{Address: "127.0.0.1:8125", Prefix: "myapp"},
}
server, err := ucall.NewServer([]ucall.Interface{public, health}, options)
if err != nil {
	return err
}
fmt.Println(server.EventLoops(), "event loops on", server.Backend(), "with", server.CPUClassCeiling(), "kernels")

err = server.Get("/users/{user}/files/{*path}", func(server *ucall.Server, request *ucall.Request) {
	user, _ := server.RequestPathParameter(request, "user")
	path, _ := server.RequestPathParameter(request, "path")
	_ = server.ReplyContent(request, ucall.HTTPStatusOK, nil, append(append(user, ':'), path...))
})
err = server.AddHTTPEndpoint("/anything", ucall.VerbAny, ucall.BodyBuffered, func(server *ucall.Server, request *ucall.Request) {
	_ = server.ReplyError(request, ucall.HTTPStatusNotImplemented, "This method is not served")
})
```

Endpoints register before the first loop opens, with `AddHTTPEndpoint` taking any `Verb` and its `BodyDelivery`, and `Get`, `Post`, `Put`, `Delete` and `Patch` naming one verb with a buffered body.
Each handler receives the server and the request, as the C callback does, and answers through the server's verbs.
Registration, routing and admission follow the [C rules](../c/README.md#serving), and a template registered twice fails with `StatusAlreadyExists`.
`Server.EventLoopStatistics` copies one loop's counters from any goroutine while it runs; divided by `Requests`, they price one call.

## Requests

A handler receives its `*Server` and each `*Request`, a handle holding the C request and the identity of the server that received it.
Every read and reply is a `Server` verb named after its C verb, taking the request first.
The reads view the received bytes until the reply: `RequestVerb`, `RequestPath`, `RequestQuery`, `RequestPathParameter`, `RequestQueryParameter`, `RequestHeader`, `RequestBody` and `RequestPeer`.
Every read that can fail answers its value beside an error, so a missing header or parameter reports `StatusNotFound`.
`RequestFields`, `RequestPathSegment` and `RequestPart` walk the header fields, the path and a `multipart/form-data` body, and `ucall.DecodePercent` decodes percent-encoded values.

```go
err = server.Post("/orders/{order}", func(server *ucall.Server, request *ucall.Request) {
	token, err := server.RequestHeader(request, "authorization")
	if err != nil {
		_ = server.ReplyError(request, ucall.HTTPStatusUnauthorized, "sign in first")
		return
	}
	order, _ := server.RequestPathParameter(request, "order")
	receipt := append(append(append([]byte{}, order...), " by "...), token...)
	headers := []string{"content-type: text/plain", "cache-control: no-store"}
	_ = server.ReplyContent(request, ucall.HTTPStatusCreated, headers, receipt)
})
```

`ReplyContent` and `ReplyError` take the request, so a request is answered at most once, and a reply copies what it sends before it returns, so a body may view the request's bytes.
A request may be kept past its handler and answered later from any goroutine, and a dropped one is answered 504 at `ReplyTimeout`, as the [C rules](../c/README.md#requests) describe.
`Release` answers 500 sooner, and a handler that panics crashes the process, as a panic cannot unwind through the library.

## Files & Streams

Handlers run on the polling goroutine, so a reply or a pull that finishes later runs on a worker goroutine: the handler hands its `*Request` over a channel the application owns, and the worker answers through the server's verbs below.

| Verb                                             | Returns                | Final when             |
| :----------------------------------------------- | :--------------------- | :--------------------- |
| `ReplyVectored(request, status, headers, parts)` | `*Deferred[struct{}]`  | every part is sent     |
| `ReplyBegin`, `ReplyAppend`, then `ReplyEnd`     | `*ReplyStream` ¹       | every part is sent     |
| `RequestBodyChunk(request)`                      | `*Deferred[BodyChunk]` | the next bytes arrived |

> ¹ From `ReplyBegin`, the other two answering an `error`.

### Serving a File

Reply with a file beneath a served directory from a worker goroutine, while the event loop opens and sends it:

```go
handed := make(chan *ucall.Request, 16)
videos := ucall.NewInterface("0.0.0.0:8080")
videos.ReplyDirectories = []string{"/srv/videos"}
server, err := ucall.NewServer([]ucall.Interface{videos}, nil)
if err != nil {
	return err
}
err = server.Get("/videos/{name}", func(_ *ucall.Server, request *ucall.Request) { handed <- request })
go func() {
	runtime.LockOSThread()
	_ = server.TakeCalls(0)
}()
for request := range handed {
	name, _ := server.RequestPathParameter(request, "name")
	parts := []ucall.ReplyPart{ucall.PathPart(ucall.PathRange{Directory: 0, Path: string(name)})}
	if sent, err := server.ReplyVectored(request, ucall.HTTPStatusOK, nil, parts); err == nil {
		_, _ = sent.Wait()
	}
}
```

`ReplyVectored` concatenates `BytesPart`, `MemoryPart`, `PathPart` and `FilePart` parts into one body, as the [C rules](../c/README.md#files--streams) describe.
A memory part stays pinned and unchanged until the `Deferred` of `ReplyVectored`, or the `ReplyStream` for an appended one, is final.
`Deferred.Status` polls, `Deferred.Wait` parks the goroutine in the library until the call is final, and `Deferred.Close` waits and drops it.
A `Deferred` dropped without either is released by the collector once final, and a refusal comes back as the error beside a nil `Deferred`.

### Streaming a Reply

Send a reply of unknown length row by row, as a chunked stream:

```go
func sendRows(server *ucall.Server, request *ucall.Request, rows []string) error {
	stream, err := server.ReplyBegin(request, ucall.HTTPStatusOK, []string{"content-type: text/csv"})
	if err != nil {
		return err
	}
	for _, row := range rows {
		if err := server.ReplyAppend(stream, []ucall.ReplyPart{ucall.BytesPart([]byte(row))}); err != nil {
			return err
		}
	}
	if err := server.ReplyEnd(stream); err != nil {
		return err
	}
	_, err = stream.Wait()
	return err
}
```

`ReplyBegin` moves the request into a `ReplyStream`, which `ReplyAppend` borrows and `ReplyEnd` consumes, and a refused begin leaves the request with the caller.
`ReplyAppend` refuses with `StatusWouldBlock` while the peer lags behind, and the stream's `Status`, `Wait` and `Close` read it as a `Deferred`'s do, final once the last part is sent or the stream was cut.

### Streaming an Upload

Take a large upload chunk by chunk as it arrives, rather than buffered whole, here only counting its bytes:

```go
func store(server *ucall.Server, upload *ucall.Request) error {
	receivedBytes := 0
	for {
		pulled, err := server.RequestBodyChunk(upload)
		if err != nil {
			return err
		}
		chunk, err := pulled.Wait()
		if err != nil {
			return err
		}
		if len(chunk.Bytes()) == 0 {
			break
		}
		receivedBytes += len(chunk.Bytes())
	}
	return server.ReplyContent(upload, ucall.HTTPStatusOK, nil, []byte(strconv.Itoa(receivedBytes)))
}
```

An endpoint registered through `Server.AddHTTPEndpoint` with `BodyStreamed` runs its handler once the headers arrive, and the handler hands the request to a worker, whose pulls wait for the next bytes.

## Batches

A pooled batch endpoint gathers matching requests from every event loop into one queue and hands them to its handler in batches, which suits work that is cheaper per request in bulk, like GPU inference.

```go
network := ucall.NewInterface("127.0.0.1:0")
network.PipelinedRequests = 8
server, err := ucall.NewServer([]ucall.Interface{network}, nil)
if err != nil {
	return err
}
batching := ucall.Batching{MinSize: 16, MaxSize: 64, MaxLatency: 2 * time.Millisecond}
infer, err := server.AddHTTPPooledBatchEndpoint("/infer", ucall.VerbPost, batching, func(server *ucall.Server, batch ucall.Batch) {
	for request := range batch.Requests() {
		body, err := server.RequestBody(request)
		if err != nil {
			_ = server.ReplyError(request, ucall.HTTPStatusBadRequest, err.Error())
			continue
		}
		_ = server.ReplyContent(request, ucall.HTTPStatusOK, nil, []byte(strconv.Itoa(len(body))))
	}
})
if err != nil {
	return err
}
var polling sync.WaitGroup
for _, poll := range []func() error{func() error { return server.TakeCalls(0) }, func() error { return server.TakePooledBatches(infer) }} {
	polling.Add(1)
	go func() {
		defer polling.Done()
		runtime.LockOSThread()
		_ = poll()
	}()
}
```

`Batching` holds `MinSize`, `MaxSize` and `MaxLatency`, which dispatch as the [C rules](../c/README.md#batches) describe.
The handler runs on the goroutine inside `Server.TakePooledBatch` or `Server.TakePooledBatches`, one more locked goroutine beside the loops', never on an event loop.
A `Batch` holds its requests in arrival order, and one pass over `Requests` hands each over once, to be replied to then or later from any goroutine.
`Server.AddHTTPLocalBatchEndpoint` takes the same handler and `Batching`, but each event loop fires its own batches inside `TakeCall` or `TakeCalls`, and its `BatchEndpoint` handle only counts.

## Calling

A `Client` submits calls without driving the network, and polls to drive them and collect what finished.
It holds up to `Connections` connections, reusing them across calls, and carries up to `PipelinedCalls` calls on each.

```go
client, err := ucall.NewClient(&ucall.ClientOptions{Connections: 4, PipelinedCalls: 16})
if err != nil {
	return err
}
defer client.Close()
for index := range uint64(64) {
	call := ucall.ClientCall{Verb: ucall.VerbPost, URL: "http://127.0.0.1:8545/infer", Body: []byte{byte(index)}}
	if err := client.Submit(call, index); err != nil {
		return err
	}
}
completed := make([]ucall.Completed, 16)
for remaining := 64; remaining != 0; {
	finished, err := client.TakeCompleted(completed, time.Second)
	if err != nil {
		return err
	}
	for _, done := range finished {
		if done.Err != nil {
			fmt.Println("call", done.Context, "failed:", done.Err)
			continue
		}
		fmt.Println("call", done.Context, "answered", done.Response.StatusCode())
		_ = done.Response.Close()
	}
	remaining -= len(finished)
}

health, err := client.Get("http://127.0.0.1:8545/health")
if err != nil {
	return err
}
defer health.Close()
cacheControl, _ := health.Header("cache-control")
```

`Submit` takes a `ClientCall`, whose URL, header lines and body the client pins until the call completes, and tags it with a `uint64` context.
`TakeCompleted` fills a caller-provided slice with finished calls, and `Get`, `Post`, `Put`, `Delete`, `Patch` and `Call` submit one call and poll until it finishes.
`ClientCall.Options` carries the call's own `ClientCallOptions`.
A `Response` owns its received bytes, stays readable after its `Client` is closed and may move to another goroutine; `Close` frees it, and the collector frees one dropped.
Admission, pipelining and resolving follow the [C rules](../c/README.md#calling).

### Streamed Response Bodies

Download a body larger than the client buffers by pulling it chunk by chunk as it lands:

```go
call := ucall.ClientCall{Verb: ucall.VerbGet, URL: "http://127.0.0.1:8545/dataset.bin"}
call.Options.BodyDelivery = ucall.BodyStreamed
response, err := client.Call(call)
if err != nil {
	return err
}
defer response.Close()
receivedBytes := 0
for {
	chunk, err := client.ResponseBodyChunk(response)
	if errors.Is(err, ucall.StatusWouldBlock) {
		_, _ = client.TakeCompleted(nil, time.Millisecond)
		continue
	}
	if err != nil {
		return err
	}
	if len(chunk) == 0 {
		break
	}
	receivedBytes += len(chunk)
}
```

A call whose `BodyDelivery` is `BodyStreamed` is pulled through `Client.ResponseBodyChunk`, while `Response.Body` reads empty.
A pull never waits: with nothing decoded yet it fails with `StatusWouldBlock`, and an empty `TakeCompleted` advances the client.
Close the response early to close its connection, as the [C rules](../c/README.md#streamed-response-bodies) describe.

## Noise Keys

Interfaces and calls can run over the Noise protocol instead of plain TCP, authenticating both sides by 32-byte Curve25519 static keys.

```go
serverPrivateKey, serverPublicKey, err := ucall.GenerateNoiseKeypair()
if err != nil {
	return err
}
clientPrivateKey, _, err := ucall.GenerateNoiseKeypair()
if err != nil {
	return err
}
clientPublicKey, err := ucall.DeriveNoisePublicKey(clientPrivateKey)
if err != nil {
	return err
}

sealed := ucall.NewInterface("0.0.0.0:8546")
sealed.Security, sealed.NoisePrivateKey = ucall.SecurityNoiseXX, &serverPrivateKey
sealed.PeerAuthorizer = func(key ucall.NoiseKey) bool { return key == clientPublicKey }
server, err := ucall.NewServer([]ucall.Interface{sealed}, nil)
if err != nil {
	return err
}

client, err := ucall.NewClient(&ucall.ClientOptions{
	Connections:     1,
	NoisePrivateKey: &clientPrivateKey,
	PeerAuthorizer:  func(key ucall.NoiseKey) bool { return key == serverPublicKey },
})
```

`GenerateNoiseKeypair` draws from the operating system's entropy, and `DeriveNoisePublicKey` recovers the public half of a stored private key.
IK and KK name the peer through `ClientCallOptions.NoisePeerKey` and `Interface.NoisePeerKey`, and `NoisePreSharedKey` and `KeyExchange` work as the [C rules](../c/README.md#noise-keys) describe.

## Errors

Every fallible call answers an `error`, an `*ucall.Error` carrying the `Status` the library reported and its static message, which `errors.Is` matches against a bare `Status`.
A mistake the binding catches before calling the library, like a client closed before a call, reports the status the library would have used.
`Status` prints its stable spelling, such as "connection-failed".

```go
client, err := ucall.NewClient(&ucall.ClientOptions{Connections: 1})
if err != nil {
	return err
}
defer client.Close()
response, err := client.Get("http://127.0.0.1:1/")
switch {
case errors.Is(err, ucall.StatusConnectionFailed):
	fmt.Println("nobody listens:", err)
case err != nil:
	return err
default:
	defer response.Close()
	fmt.Println("answered", response.StatusCode())
}
```

A submitted call that fails completes with `Completed.Err`, with a status from the [status table](../c/README.md#errors), and HTTP error statuses are ordinary responses.
`BackendFromName`, `CPUClassFromName` and `StatusFromName` parse the stable names back, and `ucall.Version()` spells the linked library's version.

## Threads & Polling

The package starts no goroutines: every callback runs on a goroutine the application gave to a polling call, which stays on one thread for that call.

Each event loop and each pooled batch endpoint has one polling owner at a time: one goroutine each, locked to its thread with `runtime.LockOSThread` as a ForkUnion worker owns one, joined by a `sync.WaitGroup`.
`TakeCall` answers `PollingRetired` once the loop drained after a stop, and `Server.Close` frees the server once the polling goroutines returned.
A `Request` and a `Response` move between goroutines, while a `Client` is used by one goroutine at a time.
Callbacks, stops and the CPU class rule follow the [C rules](../c/README.md#threads--polling), so `CPUClassSerial` is the safe ceiling on machines mixing CPU generations.

## Design

The package is a thin layer over UCall's native library, and every rule below follows from that.

- __Blocking stays simple, deferring stays symmetric.__
  A reply that is final on return answers an `error`, and one that may finish later answers `(*Deferred[T], error)`, as Rust's `Deferring::answer` hands back its refusal before submitting anything.
- __Requests are handles.__
  A `Request` carries its C handle, its server's identity and a reference keeping that server unfreed, and no release logic.
  A reply takes it, its loop answers a forgotten one 504 at the deadline, and a `Response` is freed by `Close` or the collector.
- __Callbacks cross as handles.__
  Routes, batch endpoints, log sinks and authorizers reach C as `cgo.Handle`s the server or client deletes when closed, never as Go pointers; a route's handle holds its handler alone, as each callback receives its server from the library.
- __One pinned frame per call.__
  Each call pins one allocation holding its outcome, its argument structure and its result, polls included, and a refusal the binding catches allocates only its `Error`, before anything is pinned.
- __No locks of its own.__
  The package keeps no locks or counters and recovers no panics, so it drops into any concurrency model.

Heap allocations per path, beside the Rust crate's:

| Path                     | Go                                      | Rust    |
| :----------------------- | :-------------------------------------- | :------ |
| Blocking call            | 1 frame                                 | 0       |
| Refusal before the call  | 1 `Error`                               | 1 error |
| Deferred submit and wait | 4: frame, `Deferred`, 2 in `AddCleanup` | 0       |
| Each callback            | 1 `Request`                             | 0       |

A completion `TakeCompleted` lifts adds its `Response` and that response's cleanup, and header lines or reply parts add the one array they cross as.
`TestCallsAllocateOnlyTheirFrames` holds the first three rows.
