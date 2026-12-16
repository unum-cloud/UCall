// File: golang/server_test.go
// Author: Ash Vardanian
// Date: November 18, 2026

package ucall_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ucall "github.com/unum-cloud/ucall/golang"
)

// serving starts a loopback server with routes registered by setup, polls it, and answers its URL
// prefix; the cleanup stops and closes it.
func serving(t *testing.T, network ucall.Interface, setup func(server *ucall.Server)) string {
	t.Helper()
	server, err := ucall.NewServer([]ucall.Interface{network}, nil)
	if err != nil {
		t.Fatal(err)
	}
	setup(server)
	domain, ok := server.MemoryDomain(0)
	if !ok {
		t.Fatal("the server has no memory domain for its interface")
	}
	if network.DeviceName == "" && domain != -1 {
		t.Fatal("an interface without a device reports a memory domain")
	}
	return polling(t, server)
}

// polling drives each event loop of server and drains each pooled endpoint on a goroutine locked to
// its thread, as a ForkUnion worker owns one, and answers the server's URL prefix; the cleanup
// stops the server, joins the goroutines and closes it.
func polling(t *testing.T, server *ucall.Server, endpoints ...ucall.BatchEndpoint) string {
	t.Helper()
	address, ok := server.Address(0)
	if !ok {
		t.Fatal("the server has no address")
	}
	var polled sync.WaitGroup
	poll := func(drive func() error) {
		polled.Add(1)
		go func() {
			defer polled.Done()
			runtime.LockOSThread()
			if err := drive(); err != nil {
				t.Error(err)
			}
		}()
	}
	for eventLoop := range server.EventLoops() {
		poll(func() error { return server.TakeCalls(eventLoop) })
	}
	for _, endpoint := range endpoints {
		poll(func() error { return server.TakePooledBatches(endpoint) })
	}
	t.Cleanup(func() {
		server.Stop()
		polled.Wait()
		_ = server.Close()
	})
	return "http://" + address
}

// bodyOf reads a buffered response's body, which every test here expects readable.
func bodyOf(t *testing.T, response *ucall.Response) string {
	t.Helper()
	body, err := response.Body()
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func client(t *testing.T, connections uint) *ucall.Client {
	t.Helper()
	client, err := ucall.NewClient(&ucall.ClientOptions{Connections: connections})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// A greeting reads its path parameter and replies through its server, which another server refuses,
// as every server refuses a nil request.
func TestGreetingRoundTrip(t *testing.T) {
	stranger, err := ucall.NewServer([]ucall.Interface{ucall.NewInterface("127.0.0.1:0")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Close()
	if verb, err := stranger.RequestVerb(nil); verb != ucall.VerbUnknown || !errors.Is(err, ucall.StatusUninitialized) {
		t.Fatalf("a nil request read %v: %v", verb, err)
	}
	url := serving(t, ucall.NewInterface("127.0.0.1:0"), func(server *ucall.Server) {
		err := server.Get("/hello/{name}", func(server *ucall.Server, request *ucall.Request) {
			if err := stranger.ReplyContent(request, ucall.HTTPStatusOK, nil, nil); !errors.Is(err, ucall.StatusInvalidArgument) {
				t.Errorf("another server's reply answered %v", err)
			}
			name, err := server.RequestPathParameter(request, "name")
			if err != nil {
				_ = server.ReplyError(request, ucall.HTTPStatusBadRequest, err.Error())
				return
			}
			_ = server.ReplyContent(request, ucall.HTTPStatusOK, []string{"content-type: text/plain"}, append([]byte("Hello, "), name...))
		})
		if err != nil {
			t.Fatal(err)
		}
	})
	response, err := client(t, 1).Get(url + "/hello/world")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Close()
	if body := bodyOf(t, response); response.StatusCode() != ucall.HTTPStatusOK || body != "Hello, world" {
		t.Fatalf("answered %d %q", response.StatusCode(), body)
	}
	if kind, err := response.Header("Content-Type"); err != nil || string(kind) != "text/plain" {
		t.Fatalf("content type %q: %v", kind, err)
	}
	if _, err := response.Header("X-Absent"); !errors.Is(err, ucall.StatusNotFound) {
		t.Fatalf("an absent header answered %v", err)
	}
}

func TestPreSharedKeyAdmitsOnlyItsHolders(t *testing.T) {
	serverPrivate, serverPublic, err := ucall.GenerateNoiseKeypair()
	if err != nil {
		t.Fatal(err)
	}
	clientPrivate, _, err := ucall.GenerateNoiseKeypair()
	if err != nil {
		t.Fatal(err)
	}
	preSharedKey, otherKey := ucall.NoiseKey{0xA5}, ucall.NoiseKey{0x5A}
	sealed := ucall.NewInterface("127.0.0.1:0")
	sealed.Security, sealed.NoisePrivateKey, sealed.NoisePreSharedKey = ucall.SecurityNoiseIK, &serverPrivate, &preSharedKey
	var answered atomic.Int32
	url := serving(t, sealed, func(server *ucall.Server) {
		err := server.Get("/ping", func(server *ucall.Server, request *ucall.Request) {
			answered.Add(1)
			_ = server.ReplyContent(request, ucall.HTTPStatusOK, nil, []byte("pong"))
		})
		if err != nil {
			t.Fatal(err)
		}
	})
	call := func(key *ucall.NoiseKey, exchange ucall.KeyExchange) error {
		response, err := client(t, 1).Call(ucall.ClientCall{Verb: ucall.VerbGet, URL: url + "/ping", Options: ucall.ClientCallOptions{
			Security: ucall.SecurityNoiseIK, NoisePrivateKey: &clientPrivate, NoisePeerKey: &serverPublic,
			NoisePreSharedKey: key, KeyExchange: exchange,
		}})
		if err == nil {
			response.Close()
		}
		return err
	}
	if err := call(&preSharedKey, ucall.KeyExchangeX25519MLKEM768); err != nil {
		t.Fatalf("the shared key answered %v", err)
	}
	if err := call(&otherKey, ucall.KeyExchangeX25519MLKEM768); err == nil {
		t.Fatalf("another key answered %v", err)
	}
	if err := call(&preSharedKey, ucall.KeyExchangeX25519); err == nil {
		t.Fatalf("another key exchange answered %v", err)
	}
	if count := answered.Load(); count != 1 {
		t.Fatalf("%d calls reached the route", count)
	}
	plain := ucall.ClientCall{Verb: ucall.VerbGet, URL: url + "/ping", Options: ucall.ClientCallOptions{NoisePreSharedKey: &preSharedKey}}
	if _, err := client(t, 1).Call(plain); !errors.Is(err, ucall.StatusInvalidArgument) {
		t.Fatalf("a plaintext call with a pre-shared key answered %v", err)
	}
	refused := ucall.NewInterface("127.0.0.1:0")
	refused.NoisePreSharedKey = &preSharedKey
	if _, err := ucall.NewServer([]ucall.Interface{refused}, nil); !errors.Is(err, ucall.StatusInvalidArgument) {
		t.Fatalf("a plaintext interface with a pre-shared key answered %v", err)
	}
}

// A request no handler answers is answered 504 once the reply deadline passed, and a later reply
// on it is refused at once. A negative deadline is refused.
func TestUnrepliedRequestsAnswer504AtTheDeadline(t *testing.T) {
	if _, err := ucall.NewServer([]ucall.Interface{ucall.NewInterface("127.0.0.1:0")},
		&ucall.ServerOptions{ReplyTimeout: -time.Millisecond}); !errors.Is(err, ucall.StatusInvalidArgument) {
		t.Fatalf("a negative reply timeout answered %v", err)
	}
	server, err := ucall.NewServer([]ucall.Interface{ucall.NewInterface("127.0.0.1:0")},
		&ucall.ServerOptions{ReplyTimeout: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	held := make(chan *ucall.Request, 1)
	if err := server.Get("/silent", func(_ *ucall.Server, request *ucall.Request) { held <- request }); err != nil {
		t.Fatal(err)
	}
	url := polling(t, server)
	response, err := client(t, 1).Get(url + "/silent")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Close()
	if response.StatusCode() != ucall.HTTPStatusGatewayTimeout {
		t.Fatalf("answered %d", response.StatusCode())
	}
	late, err := server.ReplyVectored(<-held, ucall.HTTPStatusOK, nil, []ucall.ReplyPart{ucall.BytesPart([]byte("late"))})
	if late != nil || !errors.Is(err, ucall.StatusAlreadyExists) {
		t.Fatalf("a reply past the deadline answered %v", err)
	}
	statistics, err := server.EventLoopStatistics(0)
	if err != nil || statistics.RepliesTimedOut != 1 {
		t.Fatalf("counted %d replies timed out: %v", statistics.RepliesTimedOut, err)
	}
}

func TestRegisteringTwiceFails(t *testing.T) {
	server, err := ucall.NewServer([]ucall.Interface{ucall.NewInterface("127.0.0.1:0")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	handler := func(*ucall.Server, *ucall.Request) {}
	if err := server.Get("/twice", handler); err != nil {
		t.Fatal(err)
	}
	if err := server.Get("/twice", handler); !errors.Is(err, ucall.StatusAlreadyExists) {
		t.Fatalf("a second registration answered %v", err)
	}
	if err := server.Get("/none", nil); !errors.Is(err, ucall.StatusInvalidArgument) {
		t.Fatalf("a route without a handler answered %v", err)
	}
}

// A pooled batch answered in reverse reaches a pipelining client in submission order, and the
// endpoint's statistics count it.
func TestPooledBatchRepliesInReverse(t *testing.T) {
	network := ucall.NewInterface("127.0.0.1:0")
	network.Connections, network.PipelinedRequests = 1, 4
	server, err := ucall.NewServer([]ucall.Interface{network}, nil)
	if err != nil {
		t.Fatal(err)
	}
	batching := ucall.Batching{MinSize: 4, MaxSize: 4, MaxLatency: 5 * time.Second}
	endpoint, err := server.AddHTTPPooledBatchEndpoint("/batch", ucall.VerbPut, batching, func(server *ucall.Server, batch ucall.Batch) {
		requests := slices.Collect(batch.Requests())
		for index := batch.Len() - 1; index >= 0; index-- {
			request := requests[index]
			body, err := server.RequestBody(request)
			if err != nil {
				t.Error(err)
			}
			_ = server.ReplyContent(request, ucall.HTTPStatusOK, nil, body)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	url := polling(t, server, endpoint)
	client, err := ucall.NewClient(&ucall.ClientOptions{Connections: 1, PipelinedCalls: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for index := range 4 {
		call := ucall.ClientCall{Verb: ucall.VerbPut, URL: url + "/batch", Body: []byte{byte('0' + index)}}
		if err := client.Submit(call, uint64(index)); err != nil {
			t.Fatal(err)
		}
	}
	bodies := ""
	completed := make([]ucall.Completed, 4)
	for len(bodies) != 4 {
		taken, err := client.TakeCompleted(completed, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		for _, call := range taken {
			if call.Err != nil {
				t.Fatal(call.Err)
			}
			bodies += bodyOf(t, call.Response)
			call.Response.Close()
		}
	}
	if bodies != "0123" {
		t.Fatalf("answered %q", bodies)
	}
	statistics, err := server.BatchEndpointStatistics(endpoint)
	if err != nil || statistics.Batches != 1 || statistics.Requests != 4 || statistics.FilledBatches != 1 {
		t.Fatalf("counted %+v: %v", statistics, err)
	}
}

// Vectored and streamed replies finish on the polling goroutine, so a worker waits on them while
// the route's handler stays registered: the wait claims nocallback, and a handler run inside it
// would crash the process. Forced zero-copy sends pin the memory parts even on loopback, a begun
// stream holds its request, which a release then finds taken, and the client pulls it streamed.
func TestVectoredAndStreamedReplies(t *testing.T) {
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "clip"), []byte("frame"), 0o644); err != nil {
		t.Fatal(err)
	}
	tensor := bytes.Repeat([]byte("0123456789abcdef"), 1<<16)
	network := ucall.NewInterface("127.0.0.1:0")
	network.ReplyDirectories, network.SendPolicy = []string{directory}, ucall.SendPolicyZeroCopy
	handed := make(chan *ucall.Request, 1)
	var replying *ucall.Server
	url := serving(t, network, func(server *ucall.Server) {
		replying = server
		if err := server.Get("/clip", func(_ *ucall.Server, request *ucall.Request) { handed <- request }); err != nil {
			t.Fatal(err)
		}
	})
	sent := make(chan error, 1)
	go func() {
		parts := []ucall.ReplyPart{ucall.BytesPart([]byte("key")), ucall.PathPart(ucall.PathRange{Path: "clip"}), ucall.MemoryPart(tensor)}
		deferred, err := replying.ReplyVectored(<-handed, ucall.HTTPStatusOK, nil, parts)
		if err != nil {
			sent <- err
			return
		}
		t.Logf("the vectored reply polls %v before the wait", deferred.Status())
		if _, err = deferred.Wait(); err != nil {
			sent <- err
			return
		}
		request := <-handed
		stream, err := replying.ReplyBegin(request, ucall.HTTPStatusOK, nil)
		if err != nil {
			sent <- err
			return
		}
		if err := replying.Release(request); !errors.Is(err, ucall.StatusUninitialized) {
			sent <- fmt.Errorf("a release of a request moved into its stream answered %v", err)
			return
		}
		if err := replying.ReplyAppend(stream, []ucall.ReplyPart{ucall.MemoryPart(tensor), ucall.BytesPart([]byte("|"))}); err != nil {
			sent <- err
			return
		}
		if err := replying.ReplyEnd(stream); err != nil {
			sent <- err
			return
		}
		_, err = stream.Wait()
		sent <- err
	}()
	client := client(t, 1)
	whole, err := client.Get(url + "/clip")
	if err != nil {
		t.Fatal(err)
	}
	defer whole.Close()
	if body := bodyOf(t, whole); body != "keyframe"+string(tensor) {
		t.Fatalf("answered %d bytes", len(body))
	}
	streamed, err := client.Call(ucall.ClientCall{Verb: ucall.VerbGet, URL: url + "/clip",
		Options: ucall.ClientCallOptions{BodyDelivery: ucall.BodyStreamed}})
	if err != nil {
		t.Fatal(err)
	}
	defer streamed.Close()
	var body []byte
	for {
		chunk, err := client.ResponseBodyChunk(streamed)
		if errors.Is(err, ucall.StatusWouldBlock) {
			_, _ = client.TakeCompleted(nil, time.Millisecond)
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if len(chunk) == 0 {
			break
		}
		body = append(body, chunk...)
	}
	if string(body) != string(tensor)+"|" {
		t.Fatalf("streamed %d bytes", len(body))
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
}

// A blocking read allocates its frame alone, a refusal its Error alone, and a deferred pull adds
// only its Deferred's cleanup.
func TestCallsAllocateOnlyTheirFrames(t *testing.T) {
	measured := make(chan [2]float64, 1)
	url := serving(t, ucall.NewInterface("127.0.0.1:0"), func(server *ucall.Server) {
		err := server.Post("/measure", func(server *ucall.Server, request *ucall.Request) {
			path := testing.AllocsPerRun(100, func() { _, _ = server.RequestPath(request) })
			pull := testing.AllocsPerRun(100, func() {
				chunk, err := server.RequestBodyChunk(request)
				if err == nil {
					_, _ = chunk.Wait()
				}
			})
			measured <- [2]float64{path, pull}
			_ = server.ReplyContent(request, ucall.HTTPStatusNoContent, nil, nil)
		})
		if err != nil {
			t.Fatal(err)
		}
	})
	response, err := client(t, 1).Post(url+"/measure", []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Close()
	allocations := <-measured
	closed := client(t, 1)
	_ = closed.Close()
	refused := testing.AllocsPerRun(100, func() { _ = closed.Submit(ucall.ClientCall{Verb: ucall.VerbGet, URL: url}, 0) })
	// The holder stands for the Deferred, whose cleanup the runtime registers the same way.
	cleanup := testing.AllocsPerRun(100, func() { runtime.AddCleanup(new([2]uintptr), func(uint) {}, 0) })
	t.Logf("allocations: %v per blocking read, %v per refusal, %v per deferred pull and wait", allocations[0], refused, allocations[1])
	if allocations[0] != 1 {
		t.Errorf("a blocking read allocated %v times", allocations[0])
	}
	if refused != 1 {
		t.Errorf("a refused submit allocated %v times", refused)
	}
	if allocations[1] != 1+cleanup {
		t.Errorf("a deferred pull allocated %v times, %v of them registering its cleanup", allocations[1], cleanup)
	}
}

// A server and a client bound to it, dropped together, are freed client first, so collecting them
// never frees a client into a deleted server.
func TestDroppedServerAndBoundClientFreeClientFirst(t *testing.T) {
	for range 3 {
		server, err := ucall.NewServer([]ucall.Interface{ucall.NewInterface("127.0.0.1:0")}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ucall.NewClient(&ucall.ClientOptions{Connections: 1, Server: server}); err != nil {
			t.Fatal(err)
		}
	}
	// The client's finalizer runs in one cycle and its server's in a later one.
	for range 5 {
		runtime.GC()
		time.Sleep(10 * time.Millisecond)
	}
}
