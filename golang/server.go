// Servers, their routes and batch endpoints, and the requests handlers receive and reply to.
//
// File: golang/server.go
// Author: Ash Vardanian
// Date: November 18, 2026

package ucall

import (
	"iter"
	"runtime"
	"runtime/cgo"
	"sync/atomic"
	"time"
	"unsafe"
	"weak"
)

/*
// Request reads and replies carry no callback field, so each claims both promises.
#cgo noescape ucall_server_request_path
#cgo nocallback ucall_server_request_path
#cgo noescape ucall_server_request_query
#cgo nocallback ucall_server_request_query
#cgo noescape ucall_server_request_body
#cgo nocallback ucall_server_request_body
#cgo noescape ucall_server_request_body_chunk
#cgo nocallback ucall_server_request_body_chunk
#cgo noescape ucall_server_request_path_parameter
#cgo nocallback ucall_server_request_path_parameter
#cgo noescape ucall_server_request_query_parameter
#cgo nocallback ucall_server_request_query_parameter
#cgo noescape ucall_server_request_header
#cgo nocallback ucall_server_request_header
#cgo noescape ucall_server_request_fields_count
#cgo nocallback ucall_server_request_fields_count
#cgo noescape ucall_server_request_field
#cgo nocallback ucall_server_request_field
#cgo noescape ucall_server_request_peer
#cgo nocallback ucall_server_request_peer
#cgo noescape ucall_server_request_path_segment
#cgo nocallback ucall_server_request_path_segment
#cgo noescape ucall_server_request_part
#cgo nocallback ucall_server_request_part
#cgo noescape ucall_server_reply_content
#cgo nocallback ucall_server_reply_content
#cgo noescape ucall_server_reply_error
#cgo nocallback ucall_server_reply_error
#cgo noescape ucall_server_reply_vectored
#cgo nocallback ucall_server_reply_vectored
#cgo noescape ucall_server_reply_begin
#cgo nocallback ucall_server_reply_begin
#cgo noescape ucall_server_reply_append
#cgo nocallback ucall_server_reply_append
#cgo noescape ucall_server_reply_end
#cgo nocallback ucall_server_reply_end
#cgo noescape ucall_server_event_loop_statistics
#cgo nocallback ucall_server_event_loop_statistics
#cgo noescape ucall_server_batch_endpoint_statistics
#cgo nocallback ucall_server_batch_endpoint_statistics
#cgo noescape ucall_server_options
#cgo nocallback ucall_server_options
#cgo noescape ucall_server_identity
#cgo nocallback ucall_server_identity

// Starting a server and adding endpoints carry the callbacks they register, and polling and the
// close's drain run them with no callback field of their own, so each claims only noescape.
#cgo noescape ucall_server_close
#cgo noescape ucall_server_init
#cgo noescape ucall_server_add_http_endpoint
#cgo noescape ucall_server_add_http_pooled_batch_endpoint
#cgo noescape ucall_server_add_http_local_batch_endpoint
#cgo noescape ucall_server_take_call
#cgo noescape ucall_server_take_calls
#cgo noescape ucall_server_take_pooled_batch
#cgo noescape ucall_server_take_pooled_batches

#include "shim.h"
*/
import "C"

// region: Options

// SendPolicy is how an interface sends replies of a page or more.
type SendPolicy int32

// The send policies, the zero value telling peers on this host apart.
const (
	// SendPolicyAutomatic copies to a peer on this host, whose delivery copies every send anyway,
	// and pins the pages of sends to every other peer until the kernel lets go of them.
	SendPolicyAutomatic SendPolicy = C.ucall_send_policy_automatic_k
	// SendPolicyZeroCopy pins for every peer, as a test of the zero-copy path over loopback needs.
	SendPolicyZeroCopy SendPolicy = C.ucall_send_policy_zero_copy_k
	// SendPolicyCopying copies for every peer.
	SendPolicyCopying SendPolicy = C.ucall_send_policy_copying_k
)

// Interface is one address a server answers on, with the security and admission limits of the
// connections arriving there, so one server answers plaintext on loopback and Noise on the wire.
type Interface struct {
	// Address is the listening address in "host:port" form; port zero binds a free one, which
	// Server.Address reports.
	Address string
	// ListenDescriptor is a listening stream socket another owner opened, accepted on instead of
	// Address and never closed.
	ListenDescriptor *uintptr
	// DeviceName pins the interface to a physical device, like "eth0", on Linux only.
	DeviceName string
	// Security is the transport connections accepted here run over.
	Security Security
	// NoisePrivateKey is the server identity every Noise mode needs.
	NoisePrivateKey *NoiseKey
	// NoisePeerKey is the one initiator's static public key Noise KK admits.
	NoisePeerKey *NoiseKey
	// NoisePreSharedKey is a secret every client also holds, mixed first into every handshake;
	// refused on a plaintext interface.
	NoisePreSharedKey *NoiseKey
	// KeyExchange is the key exchange of Noise handshakes, which clients must match.
	KeyExchange KeyExchange
	// PeerAuthorizer vets each client's authenticated static key; Noise XX needs one.
	PeerAuthorizer PeerAuthorizer
	// EventLoops accepting here; zero means one, or a named device's receive queues.
	EventLoops uint
	// Connections open at once across this interface's loops; zero is refused.
	Connections uint
	// PipelinedRequests one connection may have in flight; zero means one.
	PipelinedRequests uint
	// MaxRequestBytes caps a request head and buffered body, answering 413 past it; zero takes
	// the largest receive buffer the kernel grants a socket.
	MaxRequestBytes uint
	// ReplyDirectories are the directories path parts of replies resolve beneath, by position.
	ReplyDirectories []string
	// SendPolicy is how replies of a page or more leave.
	SendPolicy SendPolicy
}

// NewInterface listens on address, admitting 1024 connections at once.
func NewInterface(address string) Interface {
	return Interface{Address: address, Connections: 1024}
}

// Metrics is the StatsD endpoint a server sends each event loop's counters and sampled request
// latencies to.
type Metrics struct {
	// Address is the endpoint in "host:port" form.
	Address string
	// SampleRate is the fraction of finished requests whose latency is reported; zero means all.
	SampleRate float32
	// Prefix starts every metric name; empty means "ucall".
	Prefix string
	// Tags go on every metric, each "key:value".
	Tags []string
	// Interval is the time between one event loop's datagrams; zero means one second.
	Interval time.Duration
}

// ServerOptions is what a server runs on and reports through, beside its interfaces.
type ServerOptions struct {
	// Backend is the requested I/O backend, failing rather than substituting when unavailable.
	Backend Backend
	// CPUClassCeiling caps the CPU class; CPUClassUnknown sets no ceiling.
	CPUClassCeiling CPUClass
	// Log is where log lines go; nil keeps the server silent.
	Log *Log
	// Metrics is where StatsD datagrams go; nil sends none.
	Metrics *Metrics
	// ReplyTimeout is how long a request may stay unreplied before its loop answers it 504 itself;
	// zero takes 30 seconds, and a negative one fails with StatusInvalidArgument.
	ReplyTimeout time.Duration
}

// endregion: Options

// region: Server

// Server is an HTTP server over one or more interfaces, polled by application goroutines, whose
// verbs read and answer the requests it hands out.
//
// Register every endpoint before the first loop opens, then poll each event loop from one goroutine
// locked to its thread, as the README's WaitGroup does. Close it once those goroutines returned.
type Server struct {
	handle C.ucall_server_t
	// identity is the process-unique number every Request the server hands out carries.
	identity uint64
	owned    *serverOwned
}

// serverOwned is what freeing a server lets go of. Its finalizer frees the server once neither the
// Server nor a bound client's owner, which the runtime finalizes first, references it.
type serverOwned struct {
	handle      C.ucall_server_t
	log         cgo.Handle
	authorizers []cgo.Handle
	// routes is pushed to without a lock, as endpoints may be registered from several goroutines.
	routes atomic.Pointer[routeHandle]
}

// routeHandle is the callback context of one endpoint, deleted once the server is freed.
type routeHandle struct {
	handle cgo.Handle
	next   *routeHandle
}

// free frees the server, then deletes the handles the library called back through.
func (owned *serverOwned) free() {
	C.ucall_server_free(owned.handle)
	owned.release()
}

// route keeps the handle of an endpoint's callback context until the server is freed.
func (owned *serverOwned) route(handle cgo.Handle) {
	route := &routeHandle{handle: handle}
	for {
		route.next = owned.routes.Load()
		if owned.routes.CompareAndSwap(route.next, route) {
			return
		}
	}
}

// release deletes the handles the library calls back through, after the handle they serve is freed.
func (owned *serverOwned) release() {
	deleteHandles(owned.log)
	deleteHandles(owned.authorizers...)
	for route := owned.routes.Swap(nil); route != nil; route = route.next {
		route.handle.Delete()
	}
	owned.log, owned.authorizers = 0, nil
}

// routedHandler is what an endpoint's callback context names: its handler, and the server it hands
// over, held weakly, as the server's own handles would otherwise never let it go; a polling verb
// keeps the server alive while its callbacks run.
type routedHandler[Handler any] struct {
	handler Handler
	server  weak.Pointer[Server]
}

// started is what initialization reads and writes: the options and the server.
type started struct {
	server  C.ucall_server_t
	options C.ucall_server_options_t
}

// NewServer starts a server answering on interfaces, with the backend, CPU class, log sink and
// StatsD endpoint options name; nil options take every default.
func NewServer(interfaces []Interface, config *ServerOptions) (*Server, error) {
	options := configOf(config)
	if options.ReplyTimeout < 0 {
		return nil, fail(StatusInvalidArgument, "the reply timeout is negative")
	}
	metrics := configOf(options.Metrics)
	server := &Server{owned: &serverOwned{}}
	var call callWithResult[started]
	arguments := open[C.ucall_server_init_t](&call)
	lowered := make([]C.ucall_network_interface_t, len(interfaces))
	for position := range interfaces {
		lowered[position] = server.lower(&call.call, &interfaces[position])
	}
	tags, tagsCount := call.texts(metrics.Tags)
	log, logHandle := options.Log.lowered()
	server.owned.log = logHandle
	call.result.options = C.ucall_server_options_t{
		interfaces:                    (*C.ucall_network_interface_t)(call.pinSlice(unsafe.Pointer(unsafe.SliceData(lowered)), len(lowered))),
		interfaces_count:              C.size_t(len(lowered)),
		log:                           log,
		metrics_address:               call.text(metrics.Address),
		metrics_sample_rate:           C.float(metrics.SampleRate),
		metrics_prefix:                call.text(metrics.Prefix),
		metrics_tags:                  tags,
		metrics_tags_count:            tagsCount,
		metrics_interval_microseconds: microseconds(metrics.Interval),
		backend:                       C.ucall_io_backend_t(options.Backend),
		cpu_class_ceiling:             C.ucall_cpu_class_t(options.CPUClassCeiling),
		reply_timeout_microseconds:    microseconds(options.ReplyTimeout),
	}
	*arguments = C.ucall_server_init_t{
		server:  &call.result.server,
		outcome: call.outcome(),
		options: &call.result.options,
	}
	C.ucall_server_init(arguments)
	result, err := block(&call, nil)
	if err != nil {
		server.owned.release()
		return nil, err
	}
	server.handle, server.owned.handle = result.server, result.server
	server.identity = uint64(C.ucall_server_identity(server.handle))
	runtime.SetFinalizer(server.owned, (*serverOwned).free)
	return server, nil
}

// lower pins one interface's strings, keys and directories until initialization copies them, and
// keeps its authorizer behind a handle the server deletes.
func (server *Server) lower(call *call, network *Interface) C.ucall_network_interface_t {
	directories, directoriesCount := call.texts(network.ReplyDirectories)
	authorize, authorizeContext, authorizeHandle := authorizer(network.PeerAuthorizer)
	server.owned.authorizers = append(server.owned.authorizers, authorizeHandle)
	var descriptor *C.intptr_t
	if network.ListenDescriptor != nil {
		descriptor = (*C.intptr_t)(call.pin(unsafe.Pointer(network.ListenDescriptor)))
	}
	return C.ucall_network_interface_t{
		address:                    call.text(network.Address),
		listen_descriptor:          descriptor,
		device_name:                call.text(network.DeviceName),
		security:                   C.ucall_security_t(network.Security),
		noise_private_key:          C.ucall_go_key(call.key(network.NoisePrivateKey)),
		noise_peer_key:             C.ucall_go_key(call.key(network.NoisePeerKey)),
		noise_pre_shared_key:       C.ucall_go_key(call.key(network.NoisePreSharedKey)),
		key_exchange:               C.ucall_key_exchange_t(network.KeyExchange),
		peer_authorizer:            authorize,
		peer_authorizer_context:    authorizeContext,
		event_loops:                C.size_t(network.EventLoops),
		max_concurrent_connections: C.size_t(network.Connections),
		max_pipelined_requests:     C.size_t(network.PipelinedRequests),
		max_request_bytes:          C.size_t(network.MaxRequestBytes),
		reply_directories:          directories,
		reply_directories_count:    directoriesCount,
		send_policy:                C.ucall_send_policy_t(network.SendPolicy),
	}
}

// Close stops the server accepting requests and drains it: the requests it handed out stay
// answerable, and each loop retires once it answered them, polled by the goroutine polling it,
// which keeps polling until TakeCall answers PollingRetired, or by Close itself when none did; then
// it releases what the loops and the server hold. Later calls on the server, on the requests it
// handed out and on its bound clients fail with StatusUninitialized, and a finalizer frees the rest
// once the server, every client bound to it and every request it handed out are unreachable, the
// clients first. Never call it from a handler, as the drain waits for the call running it. It is
// idempotent.
func (server *Server) Close() error {
	C.ucall_server_close(server.handle)
	runtime.KeepAlive(server)
	return nil
}

// interfaces views the interfaces as the library resolved them, every default filled in.
func (server *Server) interfaces() []C.ucall_network_interface_t {
	resolved := C.ucall_server_options(server.handle)
	if resolved == nil {
		return nil
	}
	return unsafe.Slice(resolved.interfaces, int(resolved.interfaces_count))
}

// EventLoops is how many event loops the server runs, each polled by one goroutine at a time.
func (server *Server) EventLoops() uint {
	var count uint
	for _, network := range server.interfaces() {
		count = max(count, uint(network.event_loops))
	}
	runtime.KeepAlive(server)
	return count
}

// Backend is the I/O backend the server resolved to, and BackendAutomatic for a server never
// started.
func (server *Server) Backend() Backend {
	var backend Backend
	if resolved := C.ucall_server_options(server.handle); resolved != nil {
		backend = Backend(resolved.backend)
	}
	runtime.KeepAlive(server)
	return backend
}

// CPUClassCeiling is the CPU class the server resolved to under its ceiling, and CPUClassUnknown
// for a server never started.
func (server *Server) CPUClassCeiling() CPUClass {
	var class CPUClass
	if resolved := C.ucall_server_options(server.handle); resolved != nil {
		class = CPUClass(resolved.cpu_class_ceiling)
	}
	runtime.KeepAlive(server)
	return class
}

// Address is the numeric address interface index listens on, with the port it bound, and false
// past the last interface.
func (server *Server) Address(index uint) (string, bool) {
	interfaces := server.interfaces()
	if index >= uint(len(interfaces)) {
		return "", false
	}
	address := string(viewed(interfaces[index].address))
	runtime.KeepAlive(server)
	return address, true
}

// MemoryDomain is the NUMA node the kernel ties interface index's device to, or -1, and false past
// the last interface; init and poll from goroutines locked to threads there.
func (server *Server) MemoryDomain(index uint) (int32, bool) {
	interfaces := server.interfaces()
	if index >= uint(len(interfaces)) {
		return 0, false
	}
	domain := int32(interfaces[index].memory_domain)
	runtime.KeepAlive(server)
	return domain, true
}

//export ucallServes
func ucallServes(_ C.ucall_server_t, request C.ucall_received_http_request_t, context unsafe.Pointer) {
	route := handled[routedHandler[func(*Server, *Request)]](context)
	server := route.server.Value()
	route.handler(server, &Request{handle: request, identity: server.identity, owned: server.owned})
}

// AddHTTPEndpoint sends requests matching path and verb to handler, which runs on the polling
// goroutine, once the body is buffered, or with BodyStreamed as soon as the headers arrived, the
// body still to be pulled through Server.RequestBodyChunk.
//
// Templates capture {name} segments and a greedy {*name} tail, read back through
// Server.RequestPathParameter; literal segments match before captures. A request the handler
// neither answers nor keeps is answered 504 at the reply deadline, and a handler that panics
// crashes the process.
func (server *Server) AddHTTPEndpoint(path string, verb Verb, delivery BodyDelivery, handler func(*Server, *Request)) error {
	handle := cgo.NewHandle(routedHandler[func(*Server, *Request)]{handler, weak.Make(server)})
	// A missing handler crosses as a missing callback, which C refuses after a closed server.
	callback := C.ucall_go_serves()
	if handler == nil {
		callback = nil
	}
	var call callWithResult[struct{}]
	arguments := open[C.ucall_server_add_http_endpoint_t](&call)
	*arguments = C.ucall_server_add_http_endpoint_t{
		server:        server.handle,
		outcome:       call.outcome(),
		uri_template:  call.text(path),
		verb:          C.ucall_verb_t(verb),
		callback:      callback,
		context:       contextOf(handle),
		body_delivery: C.ucall_body_delivery_t(delivery),
	}
	C.ucall_server_add_http_endpoint(arguments)
	if _, err := block(&call, nil); err != nil {
		handle.Delete()
		return err
	}
	server.owned.route(handle)
	return nil
}

// Get routes buffered GET requests on path to handler.
func (server *Server) Get(path string, handler func(*Server, *Request)) error {
	return server.AddHTTPEndpoint(path, VerbGet, BodyBuffered, handler)
}

// Post routes buffered POST requests on path to handler.
func (server *Server) Post(path string, handler func(*Server, *Request)) error {
	return server.AddHTTPEndpoint(path, VerbPost, BodyBuffered, handler)
}

// Put routes buffered PUT requests on path to handler.
func (server *Server) Put(path string, handler func(*Server, *Request)) error {
	return server.AddHTTPEndpoint(path, VerbPut, BodyBuffered, handler)
}

// Delete routes buffered DELETE requests on path to handler.
func (server *Server) Delete(path string, handler func(*Server, *Request)) error {
	return server.AddHTTPEndpoint(path, VerbDelete, BodyBuffered, handler)
}

// Patch routes buffered PATCH requests on path to handler.
func (server *Server) Patch(path string, handler func(*Server, *Request)) error {
	return server.AddHTTPEndpoint(path, VerbPatch, BodyBuffered, handler)
}

// Polling is what Server.TakeCall found of its event loop.
type Polling int

// The states of a polled event loop.
const (
	// PollingServing means the loop serves, or drains what it holds after a stop.
	PollingServing Polling = iota
	// PollingRetired means the loop drained or cut everything after Server.Stop.
	PollingRetired
)

// TakeCall advances one event loop, running the handlers of the requests it completes on this
// goroutine, and waits up to timeout for progress; zero performs one nonblocking round.
func (server *Server) TakeCall(eventLoop uint, timeout time.Duration) (Polling, error) {
	var call callWithResult[struct{}]
	arguments := open[C.ucall_server_take_call_t](&call)
	*arguments = C.ucall_server_take_call_t{
		server:               server.handle,
		outcome:              call.outcome(),
		event_loop_index:     C.size_t(eventLoop),
		timeout_microseconds: microseconds(timeout),
	}
	C.ucall_server_take_call(arguments)
	runtime.KeepAlive(server)
	_, err := block(&call, nil)
	if Status(call.slots.outcome.status) == StatusConnectionClosed {
		return PollingRetired, nil
	}
	return PollingServing, err
}

// TakeCalls drives one event loop on this goroutine until Server.Stop or an I/O failure.
func (server *Server) TakeCalls(eventLoop uint) error {
	var call callWithResult[struct{}]
	arguments := open[C.ucall_server_take_calls_t](&call)
	*arguments = C.ucall_server_take_calls_t{
		server:           server.handle,
		outcome:          call.outcome(),
		event_loop_index: C.size_t(eventLoop),
	}
	C.ucall_server_take_calls(arguments)
	runtime.KeepAlive(server)
	_, err := block(&call, nil)
	return err
}

// Stop requests shutdown from any goroutine, handlers included: the first call drains, answering
// the requests already held, those no handler replied to included, and a second one cuts the
// replies still in flight.
func (server *Server) Stop() {
	C.ucall_server_stop(server.handle)
	runtime.KeepAlive(server)
}

// EventLoopStatistics are the counters of one event loop since the server started; divided by
// Requests, they price one call.
type EventLoopStatistics struct {
	Polls                  uint64
	EmptyPolls             uint64
	KernelEnters           uint64
	Submissions            uint64
	Completions            uint64
	KernelEntries          uint64
	Cancellations          uint64
	Accepts                uint64
	Requests               uint64
	ReceiveRearms          uint64
	BytesReceived          uint64
	BytesSent              uint64
	BytesCopied            uint64
	ZeroCopySends          uint64
	ZeroCopyFallbacks      uint64
	CopyingSends           uint64
	FileReadsAsynchronous  uint64
	FileReadsBlocking      uint64
	BytesRead              uint64
	FileWindowOverlaps     uint64
	LingerResets           uint64
	RepliesTimedOut        uint64
	ReadyPasses            uint64
	ReplicaDequeues        uint64
	RefusedRequests        uint64
	HandshakeFailures      uint64
	AuthorizerRefusals     uint64
	ShedConnections        uint64
	WindowsUnpinned        uint64
	ReceiveSlicesRefused   uint64
	ReceivePoolBuffers     uint64
	ReceivePoolBufferBytes uint64
}

// EventLoopStatistics copies one loop's counters, from any goroutine while it is polled.
func (server *Server) EventLoopStatistics(eventLoop uint) (EventLoopStatistics, error) {
	var call callWithResult[EventLoopStatistics]
	arguments := open[C.ucall_server_event_loop_statistics_t](&call)
	*arguments = C.ucall_server_event_loop_statistics_t{
		server:           server.handle,
		outcome:          call.outcome(),
		event_loop_index: C.size_t(eventLoop),
		statistics:       (*C.ucall_event_loop_statistics_t)(unsafe.Pointer(call.result)),
	}
	C.ucall_server_event_loop_statistics(arguments)
	runtime.KeepAlive(server)
	return block(&call, nil)
}

// endregion: Server

// region: Requests

// Request is one received request: a handle the server's verbs read and answer, kept anywhere and
// dropped freely, as its loop answers a forgotten one 504 at the reply deadline and the stop
// answers every one still held. A dropped request then holds its slot until the server is freed,
// and a loop holding too many answers new requests 503. Its reads view the received bytes until the
// reply, which consumes it.
type Request struct {
	handle C.ucall_received_http_request_t
	// identity is the identity of the server that received it, which every verb compares with its own.
	identity uint64
	// owned keeps the server that received it from being freed while the request is reachable.
	owned *serverOwned
}

// Peer is who sent a request: the interface it arrived on, the client's authenticated static
// key, zeroed in plaintext, and its socket address.
type Peer struct {
	NetworkInterfaceIndex uint
	StaticKey             NoiseKey
	Address               PeerAddress
}

// PeerAddress is a socket address: IPv4 in the first 4 bytes, IPv6 in all 16, both in network
// order, with the port and the IPv6 scope; a local socket carries only its family.
type PeerAddress struct {
	Bytes  [16]byte
	Scope  uint32
	Port   uint16
	Family AddressFamily
	_      uint8
}

// AddressFamily is the family of a peer's socket address.
type AddressFamily uint8

// The address families a peer arrives from.
const (
	// AddressUnknown means no address was read.
	AddressUnknown AddressFamily = C.ucall_address_family_unknown_k
	// AddressIPv4 is an IPv4 peer.
	AddressIPv4 AddressFamily = C.ucall_address_family_ipv4_k
	// AddressIPv6 is an IPv6 peer.
	AddressIPv6 AddressFamily = C.ucall_address_family_ipv6_k
	// AddressUnix is a local socket peer.
	AddressUnix AddressFamily = C.ucall_address_family_unix_k
)

// RequestPart is one part of a multipart/form-data body, viewing the received bytes.
type RequestPart struct {
	Name        []byte
	ContentType []byte
	Data        []byte
}

// received refuses a missing request and one another server received, before its handle is read.
func (server *Server) received(request *Request) error {
	if request == nil {
		return fail(StatusUninitialized, "the request is nil")
	}
	if request.identity != server.identity {
		return fail(StatusInvalidArgument, "the request was received by another server")
	}
	return nil
}

// RequestVerb is the HTTP method, which tells apart the requests of a VerbAny endpoint.
func (server *Server) RequestVerb(request *Request) (Verb, error) {
	if err := server.received(request); err != nil {
		return VerbUnknown, err
	}
	verb := Verb(C.ucall_server_request_verb(server.handle, request.handle))
	runtime.KeepAlive(server)
	return verb, nil
}

// RequestPath is the path as sent, still percent-encoded, without the query.
func (server *Server) RequestPath(request *Request) ([]byte, error) {
	if err := server.received(request); err != nil {
		return nil, err
	}
	var call callWithResult[C.ucall_bytes_view_t]
	arguments := open[C.ucall_server_request_path_t](&call)
	*arguments = C.ucall_server_request_path_t{
		server: server.handle, outcome: call.outcome(), request: request.handle, path: call.result}
	C.ucall_server_request_path(arguments)
	runtime.KeepAlive(server)
	path, err := block(&call, nil)
	return viewed(path), err
}

// RequestQuery is the query after the first '?', still percent-encoded, or empty without one.
func (server *Server) RequestQuery(request *Request) ([]byte, error) {
	if err := server.received(request); err != nil {
		return nil, err
	}
	var call callWithResult[C.ucall_bytes_view_t]
	arguments := open[C.ucall_server_request_query_t](&call)
	*arguments = C.ucall_server_request_query_t{
		server: server.handle, outcome: call.outcome(), request: request.handle, query: call.result}
	C.ucall_server_request_query(arguments)
	runtime.KeepAlive(server)
	query, err := block(&call, nil)
	return viewed(query), err
}

// RequestBody is the body, decoded from chunked framing if it arrived that way; a streamed
// endpoint refuses it, as Server.RequestBodyChunk pulls its body.
func (server *Server) RequestBody(request *Request) ([]byte, error) {
	if err := server.received(request); err != nil {
		return nil, err
	}
	var call callWithResult[C.ucall_bytes_view_t]
	arguments := open[C.ucall_server_request_body_t](&call)
	*arguments = C.ucall_server_request_body_t{
		server: server.handle, outcome: call.outcome(), request: request.handle, body: call.result}
	C.ucall_server_request_body(arguments)
	runtime.KeepAlive(server)
	body, err := block(&call, nil)
	return viewed(body), err
}

// RequestPathParameter is the value the endpoint's template captured under name, case-sensitive,
// failing with StatusNotFound without one.
func (server *Server) RequestPathParameter(request *Request, name string) ([]byte, error) {
	if err := server.received(request); err != nil {
		return nil, err
	}
	var call callWithResult[C.ucall_bytes_view_t]
	arguments := open[C.ucall_server_request_path_parameter_t](&call)
	*arguments = C.ucall_server_request_path_parameter_t{
		server: server.handle, outcome: call.outcome(), request: request.handle,
		name: call.text(name), value: call.result}
	C.ucall_server_request_path_parameter(arguments)
	runtime.KeepAlive(server)
	value, err := block(&call, nil)
	return viewed(value), err
}

// RequestQueryParameter is the value of query parameter name, case-sensitive and still
// percent-encoded, failing with StatusNotFound without one.
func (server *Server) RequestQueryParameter(request *Request, name string) ([]byte, error) {
	if err := server.received(request); err != nil {
		return nil, err
	}
	var call callWithResult[C.ucall_bytes_view_t]
	arguments := open[C.ucall_server_request_query_parameter_t](&call)
	*arguments = C.ucall_server_request_query_parameter_t{
		server: server.handle, outcome: call.outcome(), request: request.handle,
		name: call.text(name), value: call.result}
	C.ucall_server_request_query_parameter(arguments)
	runtime.KeepAlive(server)
	value, err := block(&call, nil)
	return viewed(value), err
}

// RequestHeader is the value of header name, matched case-insensitively, failing with
// StatusNotFound without one.
func (server *Server) RequestHeader(request *Request, name string) ([]byte, error) {
	if err := server.received(request); err != nil {
		return nil, err
	}
	var call callWithResult[C.ucall_bytes_view_t]
	arguments := open[C.ucall_server_request_header_t](&call)
	*arguments = C.ucall_server_request_header_t{
		server: server.handle, outcome: call.outcome(), request: request.handle,
		name: call.text(name), value: call.result}
	C.ucall_server_request_header(arguments)
	runtime.KeepAlive(server)
	value, err := block(&call, nil)
	return viewed(value), err
}

// RequestFields yields every header field line in arrival order, repeated names apart, each name
// lowercased as the parser keeps it and its value trimmed; another server's request yields none.
func (server *Server) RequestFields(request *Request) iter.Seq2[[]byte, []byte] {
	return func(yield func(name, value []byte) bool) {
		if server.received(request) != nil {
			return
		}
		count := C.ucall_server_request_fields_count(server.handle, request.handle)
		for index := C.size_t(0); index < count; index++ {
			var call callWithResult[[2]C.ucall_bytes_view_t]
			arguments := open[C.ucall_server_request_field_t](&call)
			*arguments = C.ucall_server_request_field_t{
				server: server.handle, outcome: call.outcome(), request: request.handle, index: index,
				name: &call.result[0], value: &call.result[1]}
			C.ucall_server_request_field(arguments)
			runtime.KeepAlive(server)
			field, err := block(&call, nil)
			if err != nil || !yield(viewed(field[0]), viewed(field[1])) {
				return
			}
		}
	}
}

// RequestPeer is the interface the request arrived on, the client's key and its address, readable
// after its connection closed.
func (server *Server) RequestPeer(request *Request) (Peer, error) {
	if err := server.received(request); err != nil {
		return Peer{}, err
	}
	var call callWithResult[Peer]
	arguments := open[C.ucall_server_request_peer_t](&call)
	*arguments = C.ucall_server_request_peer_t{
		server: server.handle, outcome: call.outcome(), request: request.handle,
		network_interface_index: (*C.size_t)(unsafe.Pointer(&call.result.NetworkInterfaceIndex)),
		static_key:              (*C.ucall_noise_key_t)(unsafe.Pointer(&call.result.StaticKey)),
		address:                 (*C.ucall_peer_address_t)(unsafe.Pointer(&call.result.Address))}
	C.ucall_server_request_peer(arguments)
	runtime.KeepAlive(server)
	return block(&call, nil)
}

// RequestPathSegmentsCount is how many path components the request has, as sent, and zero for
// another server's request.
func (server *Server) RequestPathSegmentsCount(request *Request) uint {
	if server.received(request) != nil {
		return 0
	}
	count := uint(C.ucall_server_request_path_segments_count(server.handle, request.handle))
	runtime.KeepAlive(server)
	return count
}

// RequestPathSegment is path component index, counting from zero, failing with StatusNotFound
// past the last one.
func (server *Server) RequestPathSegment(request *Request, index uint) ([]byte, error) {
	if err := server.received(request); err != nil {
		return nil, err
	}
	var call callWithResult[C.ucall_bytes_view_t]
	arguments := open[C.ucall_server_request_path_segment_t](&call)
	*arguments = C.ucall_server_request_path_segment_t{
		server: server.handle, outcome: call.outcome(), request: request.handle,
		index: C.size_t(index), segment: call.result}
	C.ucall_server_request_path_segment(arguments)
	runtime.KeepAlive(server)
	segment, err := block(&call, nil)
	return viewed(segment), err
}

// RequestPartsCount is how many parts a multipart/form-data body has, zero for any other body and
// for another server's request.
func (server *Server) RequestPartsCount(request *Request) uint {
	if server.received(request) != nil {
		return 0
	}
	count := uint(C.ucall_server_request_parts_count(server.handle, request.handle))
	runtime.KeepAlive(server)
	return count
}

// RequestPart is part index of a multipart/form-data body, its payload undecoded.
func (server *Server) RequestPart(request *Request, index uint) (RequestPart, error) {
	if err := server.received(request); err != nil {
		return RequestPart{}, err
	}
	var call callWithResult[[3]C.ucall_bytes_view_t]
	arguments := open[C.ucall_server_request_part_t](&call)
	*arguments = C.ucall_server_request_part_t{
		server: server.handle, outcome: call.outcome(), request: request.handle, index: C.size_t(index),
		name: &call.result[0], content_type: &call.result[1], data: &call.result[2]}
	C.ucall_server_request_part(arguments)
	runtime.KeepAlive(server)
	part, err := block(&call, nil)
	return RequestPart{Name: viewed(part[0]), ContentType: viewed(part[1]), Data: viewed(part[2])}, err
}

// BodyChunk is the body bytes a pull answered, valid until the next pull.
type BodyChunk struct {
	view C.ucall_bytes_view_t
}

// Bytes are the pulled bytes, empty once the body ended.
func (chunk BodyChunk) Bytes() []byte { return viewed(chunk.view) }

// RequestBodyChunk pulls the body bytes decoded since the last pull, final once they arrive and
// empty once the body ended; on a buffered endpoint the first pull is the whole body. A pull inside
// a handler finding nothing fails with StatusWouldBlock instead, so a worker goroutine pulls.
func (server *Server) RequestBodyChunk(request *Request) (*Deferred[BodyChunk], error) {
	deferred := new(Deferred[BodyChunk])
	if err := server.received(request); err != nil {
		return submitted(deferred, err)
	}
	call := &deferred.call
	arguments := open[C.ucall_server_request_body_chunk_t](call)
	*arguments = C.ucall_server_request_body_chunk_t{
		server: server.handle, outcome: call.outcome(), request: request.handle, data: &call.result.view}
	C.ucall_server_request_body_chunk(arguments)
	runtime.KeepAlive(server)
	return submitted(deferred, nil)
}

// taken passes a request's handle to a reply through the frame, which the reply clears once it took
// the request, so the Request itself, holding Go pointers, never crosses to C.
func (call *call) taken(request *Request) *C.ucall_received_http_request_t {
	call.slots.request = request.handle
	return &call.slots.request
}

// kept reads back the handle a reply left in the frame, so a handle still held after a refusal
// answers a later reply.
func (call *call) kept(server *Server, request *Request) {
	request.handle = call.slots.request
	runtime.KeepAlive(server)
}

// ReplyContent answers request with status, full header lines like "content-type: text/plain"
// and body, and consumes it; the length, date and server lines are generated. A request its loop
// answered past the deadline fails with StatusAlreadyExists.
func (server *Server) ReplyContent(request *Request, status HTTPStatus, headers []string, body []byte) error {
	if err := server.received(request); err != nil {
		return err
	}
	var call callWithResult[struct{}]
	lines, linesCount := call.texts(headers)
	arguments := open[C.ucall_server_reply_content_t](&call)
	*arguments = C.ucall_server_reply_content_t{
		server: server.handle, outcome: call.outcome(), request: call.taken(request),
		http_status: C.ucall_http_status_t(status), headers: lines, headers_count: linesCount,
		body: call.bytes(body)}
	C.ucall_server_reply_content(arguments)
	call.kept(server, request)
	_, err := block(&call, nil)
	return err
}

// ReplyError answers request with an error status, 400 or above, and a plain-text message, and
// consumes it.
func (server *Server) ReplyError(request *Request, status HTTPStatus, message string) error {
	if err := server.received(request); err != nil {
		return err
	}
	var call callWithResult[struct{}]
	arguments := open[C.ucall_server_reply_error_t](&call)
	*arguments = C.ucall_server_reply_error_t{
		server: server.handle, outcome: call.outcome(), request: call.taken(request),
		http_status: C.ucall_http_status_t(status), message: call.text(message)}
	C.ucall_server_reply_error(arguments)
	call.kept(server, request)
	_, err := block(&call, nil)
	return err
}

// Release answers 500 at once for a request never replied to, rather than at its reply deadline,
// and consumes it. A request a reply took, ReplyBegin included, and a request of a closed server
// fail with StatusUninitialized.
func (server *Server) Release(request *Request) error {
	if err := server.received(request); err != nil {
		return err
	}
	status := Status(C.ucall_server_release(server.handle, request.handle))
	runtime.KeepAlive(server)
	if status != StatusUninitialized {
		request.handle = nil
	}
	if status == StatusSuccess || status == StatusConnectionClosed {
		return nil
	}
	return fail(status, "the request could not be released")
}

// ReplyPart is one part of a reply body: bytes copied now, bytes sent in place, a range of the
// caller's unbuffered descriptor, or a range of a file beneath one of the interface's reply
// directories.
type ReplyPart struct {
	kind       C.ucall_reply_part_kind_t
	bytes      []byte
	path       string
	directory  uint
	descriptor int
	offset     uint64
	length     uint64
}

// BytesPart is bytes in memory, copied before the reply returns.
func BytesPart(bytes []byte) ReplyPart {
	return ReplyPart{kind: C.ucall_reply_part_bytes_k, bytes: bytes}
}

// MemoryPart is bytes the event loop sends in place after the call returns, without copying where
// the kernel allows, so they stay unchanged until the reply is final; under Noise they are sealed
// into the loop's own records before the call returns. The reply keeps them pinned until then.
func MemoryPart(bytes []byte) ReplyPart {
	return ReplyPart{kind: C.ucall_reply_part_memory_k, bytes: bytes}
}

// FileRange is a range of the caller's unbuffered descriptor, open until the reply is final.
type FileRange struct {
	Descriptor int
	Offset     uint64
	// Length is the range's byte count; zero sends through the end of the file.
	Length uint64
}

// FilePart is a range of a regular file the event loop reads unbuffered after the call returns.
func FilePart(file FileRange) ReplyPart {
	return ReplyPart{kind: C.ucall_reply_part_file_k, descriptor: file.Descriptor, offset: file.Offset, length: file.Length}
}

// PathRange is a range of a file beneath one of the interface's reply directories.
type PathRange struct {
	Directory uint
	Path      string
	Offset    uint64
	// Length is the range's byte count; zero sends through the end of the file.
	Length uint64
}

// PathPart is a range of a file the event loop opens beneath a reply directory and closes once
// sent.
func PathPart(path PathRange) ReplyPart {
	return ReplyPart{kind: C.ucall_reply_part_path_k, directory: path.Directory, path: path.Path, offset: path.Offset, length: path.Length}
}

// parts passes reply parts as the array the library reads, their bytes and paths until the call is
// final, writing each part's union member in place, as cgo reads the union only as bytes.
func (call *call) parts(parts []ReplyPart) (*C.ucall_reply_part_t, C.size_t) {
	if len(parts) == 0 {
		return nil, 0
	}
	lowered := make([]C.ucall_reply_part_t, len(parts))
	for position, part := range parts {
		lowered[position].kind = part.kind
		data := unsafe.Pointer(&lowered[position].data)
		switch part.kind {
		case C.ucall_reply_part_file_k:
			*(*C.ucall_file_range_t)(data) = C.ucall_file_range_t{
				file_descriptor: C.int(part.descriptor), offset: C.uint64_t(part.offset), length: C.uint64_t(part.length)}
		case C.ucall_reply_part_path_k:
			*(*C.ucall_path_range_t)(data) = C.ucall_path_range_t{
				directory_index: C.size_t(part.directory), relative_path: call.text(part.path),
				offset: C.uint64_t(part.offset), length: C.uint64_t(part.length)}
		default:
			*(*C.ucall_bytes_view_t)(data) = call.bytes(part.bytes)
		}
	}
	return (*C.ucall_reply_part_t)(call.pinSlice(unsafe.Pointer(unsafe.SliceData(lowered)), len(lowered))), C.size_t(len(lowered))
}

// ReplyVectored answers request with status, header lines and parts concatenated into the body,
// its length measured from the files, and consumes it. It is final at once for bytes alone, and
// with a memory, file or path part stays deferred until every part is sent; a part failing before
// the head left replaces the reply with 404, 416 or 500, and the Deferred reports the cause.
func (server *Server) ReplyVectored(request *Request, status HTTPStatus, headers []string, parts []ReplyPart) (*Deferred[struct{}], error) {
	deferred := new(Deferred[struct{}])
	if err := server.received(request); err != nil {
		return submitted(deferred, err)
	}
	call := &deferred.call
	lines, linesCount := call.texts(headers)
	lowered, loweredCount := call.parts(parts)
	arguments := open[C.ucall_server_reply_vectored_t](call)
	*arguments = C.ucall_server_reply_vectored_t{
		server: server.handle, outcome: call.outcome(), request: call.taken(request),
		http_status: C.ucall_http_status_t(status), headers: lines, headers_count: linesCount,
		parts: lowered, parts_count: loweredCount}
	C.ucall_server_reply_vectored(arguments)
	call.kept(server, request)
	if status := call.status(); status != StatusSuccess && status != StatusDeferred {
		return nil, call.settle()
	}
	return submitted(deferred, nil)
}

// ReplyStream is an open streamed reply: the request ReplyBegin moved in, which ReplyAppend borrows
// and ReplyEnd consumes, and the begin's call, deferred for the stream's whole life, so the memory
// parts appended stay pinned until it is final. Status, Wait and Close read it as a Deferred's do:
// final once the last part is sent, or once a cut, the reply deadline or a stop ended the stream.
type ReplyStream struct {
	Deferred[struct{}]
	request Request
}

// streaming refuses a missing stream and one another server's request opened.
func (server *Server) streaming(stream *ReplyStream) error {
	if stream == nil {
		return fail(StatusUninitialized, "the reply stream is nil")
	}
	return server.received(&stream.request)
}

// ReplyBegin sends the status line and header lines and moves request into a stream, whose body
// ReplyAppend extends part by part, chunked unless a Content-Length line declares its length, until
// ReplyEnd. A refusal leaves the request with the caller, unless a closed connection took it.
func (server *Server) ReplyBegin(request *Request, status HTTPStatus, headers []string) (*ReplyStream, error) {
	if err := server.received(request); err != nil {
		return nil, err
	}
	stream := &ReplyStream{request: Request{identity: request.identity, owned: request.owned}}
	call := &stream.call
	lines, linesCount := call.texts(headers)
	arguments := open[C.ucall_server_reply_begin_t](call)
	*arguments = C.ucall_server_reply_begin_t{
		server: server.handle, outcome: call.outcome(), request: call.taken(request),
		http_status: C.ucall_http_status_t(status), headers: lines, headers_count: linesCount}
	C.ucall_server_reply_begin(arguments)
	call.kept(server, request)
	if status := call.status(); status != StatusSuccess && status != StatusDeferred {
		// A stream its loop cut before this read still holds the request, so it ends here.
		if request.handle != nil && (status == StatusConnectionClosed || status == StatusTimeout) {
			stream.request.handle, request.handle = request.handle, nil
			_ = server.ReplyEnd(stream)
		}
		return nil, call.settle()
	}
	stream.request.handle, request.handle = request.handle, nil
	stream.cleanup = runtime.AddCleanup(&stream.Deferred, release, stream.call.call)
	return stream, nil
}

// ReplyAppend queues parts on stream, all of them or none, failing with StatusWouldBlock while the
// peer lags behind the parts already queued. Memory parts stay pinned by the stream until it is
// final.
func (server *Server) ReplyAppend(stream *ReplyStream, parts []ReplyPart) error {
	if err := server.streaming(stream); err != nil {
		return err
	}
	var call callWithResult[struct{}]
	lowered, loweredCount := call.parts(parts)
	arguments := open[C.ucall_server_reply_append_t](&call)
	*arguments = C.ucall_server_reply_append_t{
		server: server.handle, outcome: call.outcome(), request: stream.request.handle,
		parts: lowered, parts_count: loweredCount}
	for _, part := range parts {
		if part.kind == C.ucall_reply_part_memory_k && len(part.bytes) != 0 && !stream.call.settled {
			stream.call.pin(unsafe.Pointer(unsafe.SliceData(part.bytes)))
		}
	}
	C.ucall_server_reply_append(arguments)
	runtime.KeepAlive(server)
	_, err := block(&call, nil)
	return err
}

// ReplyEnd ends stream and consumes it, answering at once; the stream turns final once the last
// part is sent.
func (server *Server) ReplyEnd(stream *ReplyStream) error {
	if err := server.streaming(stream); err != nil {
		return err
	}
	var call callWithResult[struct{}]
	arguments := open[C.ucall_server_reply_end_t](&call)
	*arguments = C.ucall_server_reply_end_t{server: server.handle, request: call.taken(&stream.request)}
	status := Status(C.ucall_server_reply_end(arguments))
	call.kept(server, &stream.request)
	if err := call.settle(); err != nil {
		return err
	}
	if status != StatusSuccess && status != StatusConnectionClosed {
		return fail(status, "the streamed reply could not end")
	}
	return nil
}

// endregion: Requests

// region: Batches

// Batching says when a batch endpoint dispatches; zero fields take 1, 32 and 10 milliseconds.
type Batching struct {
	// MinSize is how many waiting requests dispatch a batch at once.
	MinSize uint
	// MaxSize is how many requests one batch holds at most.
	MaxSize uint
	// MaxLatency is how long the oldest request of a smaller batch waits before it dispatches.
	MaxLatency time.Duration
}

// Batch views the requests one batch callback received, valid during the callback, which Requests
// drains once. A request never taken is answered 504 at the reply deadline.
type Batch struct {
	requests []C.ucall_received_http_request_t
	identity uint64
	owned    *serverOwned
}

// Len is how many requests the batch holds.
func (batch Batch) Len() int { return len(batch.requests) }

// Requests hands over each request once, in arrival order, for its taker to answer through the
// server; one pass drains the batch, which is never indexed.
func (batch Batch) Requests() iter.Seq[*Request] {
	return func(yield func(*Request) bool) {
		for _, handle := range batch.requests {
			if !yield(&Request{handle: handle, identity: batch.identity, owned: batch.owned}) {
				return
			}
		}
	}
}

//export ucallBatches
func ucallBatches(_ C.ucall_server_t, requests *C.ucall_received_http_request_t, count C.size_t, context unsafe.Pointer) {
	batches := handled[routedHandler[func(*Server, Batch)]](context)
	server := batches.server.Value()
	batches.handler(server, Batch{requests: unsafe.Slice(requests, int(count)), identity: server.identity, owned: server.owned})
}

// BatchEndpoint is the handle of one pooled or local batch endpoint, which the server's batch verbs
// take, as the C interface keeps one handle type for both.
type BatchEndpoint struct {
	handle   C.ucall_http_batch_endpoint_t
	identity uint64
}

// addBatchEndpoint registers handler through add, the pooled or the local registration.
func (server *Server) addBatchEndpoint(path string, verb Verb, options Batching, handler func(*Server, Batch),
	add func(*C.ucall_server_add_http_pooled_batch_endpoint_t)) (BatchEndpoint, error) {
	handle := cgo.NewHandle(routedHandler[func(*Server, Batch)]{handler, weak.Make(server)})
	// A missing handler crosses as a missing callback, which C refuses after a closed server.
	callback := C.ucall_go_batches()
	if handler == nil {
		callback = nil
	}
	var call callWithResult[C.ucall_http_batch_endpoint_t]
	arguments := open[C.ucall_server_add_http_pooled_batch_endpoint_t](&call)
	*arguments = C.ucall_server_add_http_pooled_batch_endpoint_t{
		server:                   server.handle,
		outcome:                  call.outcome(),
		uri_template:             call.text(path),
		verb:                     C.ucall_verb_t(verb),
		callback:                 callback,
		context:                  contextOf(handle),
		min_batch_size:           C.size_t(options.MinSize),
		max_batch_size:           C.size_t(options.MaxSize),
		max_latency_microseconds: microseconds(options.MaxLatency),
		endpoint:                 call.result,
	}
	add(arguments)
	endpoint, err := block(&call, nil)
	if err != nil {
		handle.Delete()
		return BatchEndpoint{}, err
	}
	server.owned.route(handle)
	return BatchEndpoint{handle: endpoint, identity: server.identity}, nil
}

// AddHTTPPooledBatchEndpoint collects requests matching path and verb from every event loop into
// one queue, which Server.TakePooledBatches drains into handler on whichever goroutine polls it.
func (server *Server) AddHTTPPooledBatchEndpoint(path string, verb Verb, options Batching, handler func(*Server, Batch)) (BatchEndpoint, error) {
	return server.addBatchEndpoint(path, verb, options, handler, func(arguments *C.ucall_server_add_http_pooled_batch_endpoint_t) {
		C.ucall_server_add_http_pooled_batch_endpoint(arguments)
	})
}

// AddHTTPLocalBatchEndpoint batches requests matching path and verb per event loop into handler,
// which each loop runs on its own requests inside TakeCall or TakeCalls, where it may reply; it
// must not take calls itself. Every polling loop may run it at once.
func (server *Server) AddHTTPLocalBatchEndpoint(path string, verb Verb, options Batching, handler func(*Server, Batch)) (BatchEndpoint, error) {
	return server.addBatchEndpoint(path, verb, options, handler, func(arguments *C.ucall_server_add_http_pooled_batch_endpoint_t) {
		C.ucall_server_add_http_local_batch_endpoint(arguments)
	})
}

// registered refuses an endpoint another server registered.
func (server *Server) registered(endpoint BatchEndpoint) error {
	if endpoint.identity != server.identity {
		return fail(StatusInvalidArgument, "the endpoint was registered on another server")
	}
	return nil
}

// TakePooledBatch runs the pooled endpoint's handler on this goroutine if a batch is due, waiting
// up to timeout for one; zero performs one nonblocking round.
func (server *Server) TakePooledBatch(endpoint BatchEndpoint, timeout time.Duration) error {
	if err := server.registered(endpoint); err != nil {
		return err
	}
	var call callWithResult[struct{}]
	arguments := open[C.ucall_server_take_pooled_batch_t](&call)
	*arguments = C.ucall_server_take_pooled_batch_t{
		server: server.handle, outcome: call.outcome(), endpoint: endpoint.handle,
		timeout_microseconds: microseconds(timeout)}
	C.ucall_server_take_pooled_batch(arguments)
	runtime.KeepAlive(server)
	_, err := block(&call, nil)
	return err
}

// TakePooledBatches runs the pooled endpoint's handler on this goroutine for every due batch until
// the server stops.
func (server *Server) TakePooledBatches(endpoint BatchEndpoint) error {
	if err := server.registered(endpoint); err != nil {
		return err
	}
	var call callWithResult[struct{}]
	arguments := open[C.ucall_server_take_pooled_batches_t](&call)
	*arguments = C.ucall_server_take_pooled_batches_t{
		server: server.handle, outcome: call.outcome(), endpoint: endpoint.handle}
	C.ucall_server_take_pooled_batches(arguments)
	runtime.KeepAlive(server)
	_, err := block(&call, nil)
	return err
}

// BatchEndpointStatistics count a batch endpoint's batches and requests, and why each batch
// dispatched: on reaching the maximum size, the minimum size, or the latency.
type BatchEndpointStatistics struct {
	Batches        uint64
	Requests       uint64
	FilledBatches  uint64
	ReadyBatches   uint64
	ExpiredBatches uint64
}

// BatchEndpointStatistics copies the endpoint's counters, from any goroutine while it is polled.
func (server *Server) BatchEndpointStatistics(endpoint BatchEndpoint) (BatchEndpointStatistics, error) {
	if err := server.registered(endpoint); err != nil {
		return BatchEndpointStatistics{}, err
	}
	var call callWithResult[BatchEndpointStatistics]
	arguments := open[C.ucall_server_batch_endpoint_statistics_t](&call)
	*arguments = C.ucall_server_batch_endpoint_statistics_t{
		server: server.handle, outcome: call.outcome(), endpoint: endpoint.handle,
		statistics: (*C.ucall_batch_endpoint_statistics_t)(unsafe.Pointer(call.result))}
	C.ucall_server_batch_endpoint_statistics(arguments)
	runtime.KeepAlive(server)
	return block(&call, nil)
}

// endregion: Batches
