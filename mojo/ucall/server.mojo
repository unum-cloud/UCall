"""The HTTP server: interfaces, routes, batch endpoints, received requests and their replies.

A server has no pull model: `take_call` runs one round of an event loop on the calling thread and
invokes the handlers of the requests it completes there. Mojo cannot hand C a capturing closure,
so every handler is a compile-time parameter of its endpoint, and one `thin abi("C")` trampoline is
instantiated per handler. The context the library passes back addresses the `Server`, which is
not `Movable`, so that address holds for as long as the server does.

The verbs live on the `Server`, as the C ones take the server first: a `Request` is a move-only
handle with its server's identity, kept anywhere and dropped freely, which every verb compares
before touching the handle. A request nobody answers is answered 504 by its event loop past the
server's reply deadline, a stop's drain included, so the binding holds no release logic.

File: mojo/ucall/server.mojo
Author: Ash Vardanian
Date: November 8, 2026
"""

from std.builtin._coroutine import AnyCoroutine, _suspend_async
from std.ffi import c_int, c_size_t
from std.memory import OwnedPointer, stack_allocation
from std.runtime._asyncrt import _async_execute

from ucall.library import Library
from ucall.types import (
    Address,
    Backend,
    BodyDelivery,
    BytesView,
    CPUClass,
    Entry,
    Error,
    HTTPStatus,
    Log,
    NULL_ADDRESS,
    NoiseKey,
    Outcome,
    PeerAddress,
    PeerAuthorizer,
    KeyExchange,
    Security,
    Status,
    Verb,
    _address_of,
    _cross,
)

# region Signatures

comptime RequestVerb = def(Address, Address) thin abi("C") -> c_int
"""`ucall_server_request_verb`: the method of a received request."""

comptime RequestRelease = def(Address, Address) thin abi("C") -> c_int
"""`ucall_server_release`: answers 500 for a request no reply began, and lets go of it."""

comptime ServerIdentity = def(Address) thin abi("C") -> UInt64
"""`ucall_server_identity`: a number no other server of this process was given."""

comptime ServerOptionsOf = def(Address) thin abi("C") -> Optional[Pointer[ServerOptionsArguments, ImmUntrackedOrigin]]
"""`ucall_server_options`: the options as initialization resolved them, owned by the server."""

comptime RequestCount = def(Address, Address) thin abi("C") -> c_size_t
"""`ucall_server_request_path_segments_count`, `ucall_server_request_parts_count` and
`ucall_server_request_fields_count`."""

comptime ServerInit = Entry[ServerInitArguments]
"""`ucall_server_init`."""
comptime ServerTakeCall = Entry[ServerTakeCallArguments]
"""`ucall_server_take_call`."""
comptime ServerTakeCalls = Entry[ServerTakeCallsArguments]
"""`ucall_server_take_calls`."""
comptime ServerEventLoopStatistics = Entry[ServerEventLoopStatisticsArguments]
"""`ucall_server_event_loop_statistics`."""
comptime ServerTakePooledBatch = Entry[ServerTakePooledBatchArguments]
"""`ucall_server_take_pooled_batch`."""
comptime ServerTakePooledBatches = Entry[ServerTakePooledBatchesArguments]
"""`ucall_server_take_pooled_batches`."""
comptime ServerBatchEndpointStatistics = Entry[ServerBatchEndpointStatisticsArguments]
"""`ucall_server_batch_endpoint_statistics`."""
comptime ServerAddHttpEndpoint = Entry[ServerAddHttpEndpointArguments]
"""`ucall_server_add_http_endpoint`."""
comptime ServerAddHttpBatchEndpoint = Entry[ServerAddHttpBatchEndpointArguments]
"""`ucall_server_add_http_pooled_batch_endpoint` and `_local_batch_endpoint`, which share one layout."""
comptime ServerRequestView = Entry[ServerRequestViewArguments]
"""`ucall_server_request_path`, `_query`, `_body` and `_body_chunk`, which share one layout."""
comptime ServerRequestPathSegment = Entry[ServerRequestPathSegmentArguments]
"""`ucall_server_request_path_segment`."""
comptime ServerRequestNamed = Entry[ServerRequestNamedArguments]
"""`ucall_server_request_path_parameter`, `_query_parameter` and `_header`, which share one layout."""
comptime ServerRequestField = Entry[ServerRequestFieldArguments]
"""`ucall_server_request_field`."""
comptime ServerRequestPeer = Entry[ServerRequestPeerArguments]
"""`ucall_server_request_peer`."""
comptime ServerRequestPart = Entry[ServerRequestPartArguments]
"""`ucall_server_request_part`."""
comptime ServerReplyContent = Entry[ServerReplyContentArguments]
"""`ucall_server_reply_content`."""
comptime ServerReplyError = Entry[ServerReplyErrorArguments]
"""`ucall_server_reply_error`."""
comptime ServerReplyVectored = Entry[ServerReplyVectoredArguments]
"""`ucall_server_reply_vectored`."""
comptime ServerReplyBegin = Entry[ServerReplyBeginArguments]
"""`ucall_server_reply_begin`."""
comptime ServerReplyAppend = Entry[ServerReplyAppendArguments]
"""`ucall_server_reply_append`."""
comptime ServerReplyEnd = def(Pointer[ServerReplyEndArguments, MutAnyOrigin]) thin abi("C") -> c_int
"""`ucall_server_reply_end`, which answers its status directly."""

# endregion Signatures

# region Arguments


@fieldwise_init
struct NetworkInterfaceArguments(ImplicitlyCopyable):
    """`ucall_network_interface_t`, laid out as the ABI declares it."""

    var address: BytesView[ImmUntrackedOrigin]
    var listen_descriptor: Optional[Pointer[Int, ImmUntrackedOrigin]]
    var device_name: BytesView[ImmUntrackedOrigin]
    var security: Security
    var memory_domain: Int32
    var noise_private_key: Optional[Pointer[NoiseKey, ImmUntrackedOrigin]]
    var noise_peer_key: Optional[Pointer[NoiseKey, ImmUntrackedOrigin]]
    var noise_pre_shared_key: Optional[Pointer[NoiseKey, ImmUntrackedOrigin]]
    var key_exchange: KeyExchange
    var peer_authorizer: Address
    var peer_authorizer_context: Address
    var event_loops: c_size_t
    var max_concurrent_connections: c_size_t
    var max_pipelined_requests: c_size_t
    var max_request_bytes: c_size_t
    var reply_directories: Optional[Pointer[BytesView[ImmUntrackedOrigin], ImmUntrackedOrigin]]
    var reply_directories_count: c_size_t
    var send_policy: SendPolicy


@fieldwise_init
struct ServerOptionsArguments(ImplicitlyCopyable):
    """`ucall_server_options_t`, laid out as the ABI declares it."""

    var interfaces: Optional[Pointer[NetworkInterfaceArguments, ImmUntrackedOrigin]]
    var interfaces_count: c_size_t
    var log: Log
    var metrics_address: BytesView[ImmUntrackedOrigin]
    var metrics_sample_rate: Float32
    var metrics_prefix: BytesView[ImmUntrackedOrigin]
    var metrics_tags: Optional[Pointer[BytesView[ImmUntrackedOrigin], ImmUntrackedOrigin]]
    var metrics_tags_count: c_size_t
    var metrics_interval_microseconds: c_size_t
    var backend: Backend
    var cpu_class_ceiling: CPUClass
    var reply_timeout_microseconds: c_size_t


@fieldwise_init
struct ServerInitArguments(ImplicitlyCopyable):
    """`ucall_server_init_t`, laid out as the ABI declares it."""

    var server: Pointer[Address, MutUntrackedOrigin]
    var outcome: Pointer[Outcome, MutUntrackedOrigin]
    var options: Pointer[ServerOptionsArguments, ImmUntrackedOrigin]
    var resolved: Optional[Pointer[ServerOptionsArguments, MutUntrackedOrigin]]


@fieldwise_init
struct ServerTakeCallArguments(ImplicitlyCopyable):
    """`ucall_server_take_call_t`, laid out as the ABI declares it."""

    var server: Address
    var outcome: Pointer[Outcome, MutUntrackedOrigin]
    var event_loop_index: c_size_t
    var timeout_microseconds: c_size_t


@fieldwise_init
struct ServerTakeCallsArguments(ImplicitlyCopyable):
    """`ucall_server_take_calls_t`, laid out as the ABI declares it."""

    var server: Address
    var outcome: Pointer[Outcome, MutUntrackedOrigin]
    var event_loop_index: c_size_t


@fieldwise_init
struct ServerEventLoopStatisticsArguments(ImplicitlyCopyable):
    """`ucall_server_event_loop_statistics_t`, laid out as the ABI declares it."""

    var server: Address
    var outcome: Pointer[Outcome, MutUntrackedOrigin]
    var event_loop_index: c_size_t
    var statistics: Pointer[EventLoopStatistics, MutUntrackedOrigin]


@fieldwise_init
struct ServerTakePooledBatchArguments(ImplicitlyCopyable):
    """`ucall_server_take_pooled_batch_t`, laid out as the ABI declares it."""

    var server: Address
    var outcome: Pointer[Outcome, MutUntrackedOrigin]
    var endpoint: Address
    var timeout_microseconds: c_size_t


@fieldwise_init
struct ServerTakePooledBatchesArguments(ImplicitlyCopyable):
    """`ucall_server_take_pooled_batches_t`, laid out as the ABI declares it."""

    var server: Address
    var outcome: Pointer[Outcome, MutUntrackedOrigin]
    var endpoint: Address


@fieldwise_init
struct ServerBatchEndpointStatisticsArguments(ImplicitlyCopyable):
    """`ucall_server_batch_endpoint_statistics_t`, laid out as the ABI declares it."""

    var server: Address
    var outcome: Pointer[Outcome, MutUntrackedOrigin]
    var endpoint: Address
    var statistics: Pointer[BatchEndpointStatistics, MutUntrackedOrigin]


@fieldwise_init
struct ServerAddHttpEndpointArguments(ImplicitlyCopyable):
    """`ucall_server_add_http_endpoint_t`, laid out as the ABI declares it."""

    var server: Address
    var outcome: Pointer[Outcome, MutUntrackedOrigin]
    var uri_template: BytesView[ImmUntrackedOrigin]
    var verb: Verb
    var callback: Address
    var context: Address
    var body_delivery: BodyDelivery


@fieldwise_init
struct ServerAddHttpBatchEndpointArguments(ImplicitlyCopyable):
    """`ucall_server_add_http_pooled_batch_endpoint_t`, laid out as the ABI declares it."""

    var server: Address
    var outcome: Pointer[Outcome, MutUntrackedOrigin]
    var uri_template: BytesView[ImmUntrackedOrigin]
    var verb: Verb
    var callback: Address
    var context: Address
    var min_batch_size: c_size_t
    var max_batch_size: c_size_t
    var max_latency_microseconds: c_size_t
    var endpoint: Pointer[Address, MutUntrackedOrigin]


@fieldwise_init
struct ServerRequestViewArguments(ImplicitlyCopyable):
    """`ucall_server_request_path_t`, `_query_t`, `_body_t` and `_body_chunk_t`, laid out alike."""

    var server: Address
    var outcome: Pointer[Outcome, MutUntrackedOrigin]
    var request: Address
    var view: Pointer[BytesView[ImmUntrackedOrigin], MutUntrackedOrigin]


@fieldwise_init
struct ServerRequestPathSegmentArguments(ImplicitlyCopyable):
    """`ucall_server_request_path_segment_t`, laid out as the ABI declares it."""

    var server: Address
    var outcome: Pointer[Outcome, MutUntrackedOrigin]
    var request: Address
    var index: c_size_t
    var segment: Pointer[BytesView[ImmUntrackedOrigin], MutUntrackedOrigin]


@fieldwise_init
struct ServerRequestNamedArguments(ImplicitlyCopyable):
    """`ucall_server_request_path_parameter_t`, `_query_parameter_t` and `_header_t`, laid out alike."""

    var server: Address
    var outcome: Pointer[Outcome, MutUntrackedOrigin]
    var request: Address
    var name: BytesView[ImmUntrackedOrigin]
    var value: Pointer[BytesView[ImmUntrackedOrigin], MutUntrackedOrigin]


@fieldwise_init
struct ServerRequestFieldArguments(ImplicitlyCopyable):
    """`ucall_server_request_field_t`, laid out as the ABI declares it."""

    var server: Address
    var outcome: Pointer[Outcome, MutUntrackedOrigin]
    var request: Address
    var index: c_size_t
    var name: Pointer[BytesView[ImmUntrackedOrigin], MutUntrackedOrigin]
    var value: Pointer[BytesView[ImmUntrackedOrigin], MutUntrackedOrigin]


@fieldwise_init
struct ServerRequestPeerArguments(ImplicitlyCopyable):
    """`ucall_server_request_peer_t`, laid out as the ABI declares it."""

    var server: Address
    var outcome: Pointer[Outcome, MutUntrackedOrigin]
    var request: Address
    var network_interface_index: Pointer[c_size_t, MutUntrackedOrigin]
    var static_key: Pointer[NoiseKey, MutUntrackedOrigin]
    var address: Pointer[PeerAddress, MutUntrackedOrigin]


@fieldwise_init
struct ServerRequestPartArguments(ImplicitlyCopyable):
    """`ucall_server_request_part_t`, laid out as the ABI declares it."""

    var server: Address
    var outcome: Pointer[Outcome, MutUntrackedOrigin]
    var request: Address
    var index: c_size_t
    var name: Pointer[BytesView[ImmUntrackedOrigin], MutUntrackedOrigin]
    var content_type: Pointer[BytesView[ImmUntrackedOrigin], MutUntrackedOrigin]
    var data: Pointer[BytesView[ImmUntrackedOrigin], MutUntrackedOrigin]


@fieldwise_init
struct ServerReplyContentArguments(ImplicitlyCopyable):
    """`ucall_server_reply_content_t`, laid out as the ABI declares it."""

    var server: Address
    var outcome: Pointer[Outcome, MutUntrackedOrigin]
    var request: Pointer[Address, MutUntrackedOrigin]
    var http_status: HTTPStatus
    var headers: Optional[Pointer[BytesView[ImmUntrackedOrigin], ImmUntrackedOrigin]]
    var headers_count: c_size_t
    var body: BytesView[ImmUntrackedOrigin]


@fieldwise_init
struct ServerReplyErrorArguments(ImplicitlyCopyable):
    """`ucall_server_reply_error_t`, laid out as the ABI declares it."""

    var server: Address
    var outcome: Pointer[Outcome, MutUntrackedOrigin]
    var request: Pointer[Address, MutUntrackedOrigin]
    var http_status: HTTPStatus
    var message: BytesView[ImmUntrackedOrigin]


@fieldwise_init
struct ServerReplyVectoredArguments(ImplicitlyCopyable):
    """`ucall_server_reply_vectored_t`, laid out as the ABI declares it."""

    var server: Address
    var outcome: Pointer[Outcome, MutUntrackedOrigin]
    var request: Pointer[Address, MutUntrackedOrigin]
    var http_status: HTTPStatus
    var headers: Optional[Pointer[BytesView[ImmUntrackedOrigin], ImmUntrackedOrigin]]
    var headers_count: c_size_t
    var parts: Optional[Pointer[ReplyPart[ImmUntrackedOrigin], ImmUntrackedOrigin]]
    var parts_count: c_size_t


@fieldwise_init
struct ServerReplyBeginArguments(ImplicitlyCopyable):
    """`ucall_server_reply_begin_t`, laid out as the ABI declares it."""

    var server: Address
    var outcome: Pointer[Outcome, MutUntrackedOrigin]
    var request: Pointer[Address, MutUntrackedOrigin]
    var http_status: HTTPStatus
    var headers: Optional[Pointer[BytesView[ImmUntrackedOrigin], ImmUntrackedOrigin]]
    var headers_count: c_size_t


@fieldwise_init
struct ServerReplyAppendArguments(ImplicitlyCopyable):
    """`ucall_server_reply_append_t`, laid out as the ABI declares it."""

    var server: Address
    var outcome: Pointer[Outcome, MutUntrackedOrigin]
    var request: Address
    var parts: Optional[Pointer[ReplyPart[ImmUntrackedOrigin], ImmUntrackedOrigin]]
    var parts_count: c_size_t


@fieldwise_init
struct ServerReplyEndArguments(ImplicitlyCopyable):
    """`ucall_server_reply_end_t`, laid out as the ABI declares it."""

    var server: Address
    var request: Pointer[Address, MutUntrackedOrigin]


def _pointer_in[T: Copyable](ref value: Optional[T]) -> Optional[Pointer[T, ImmUntrackedOrigin]]:
    """The address of an optional value the caller keeps alive, or `None` for the null the ABI takes."""
    if value:
        return Pointer[T, ImmUntrackedOrigin](unsafe_from_address=Int(Pointer(to=value.value())))
    return None


def _array[T: Copyable](ref items: List[T]) -> Optional[Pointer[T, ImmUntrackedOrigin]]:
    """The first element of an array the caller keeps alive, or `None` for an empty one."""
    if len(items) == 0:
        return None
    return Pointer[T, ImmUntrackedOrigin](unsafe_from_address=Int(items.unsafe_ptr()))


def _headers[
    origin: ImmOrigin
](headers: Span[BytesView[origin], _]) -> Optional[Pointer[BytesView[ImmUntrackedOrigin], ImmUntrackedOrigin]]:
    """The header lines as the ABI's array, their origin erased inside the verb that crosses."""
    if len(headers) == 0:
        return None
    return Pointer[BytesView[ImmUntrackedOrigin], ImmUntrackedOrigin](unsafe_from_address=Int(headers.unsafe_ptr()))


def _parts[
    origin: ImmOrigin
](parts: Span[ReplyPart[origin], _]) -> Optional[Pointer[ReplyPart[ImmUntrackedOrigin], ImmUntrackedOrigin]]:
    """The reply parts as the ABI's array, their origin erased inside the verb that crosses."""
    if len(parts) == 0:
        return None
    return Pointer[ReplyPart[ImmUntrackedOrigin], ImmUntrackedOrigin](unsafe_from_address=Int(parts.unsafe_ptr()))


# endregion Arguments

# region Configuration


@fieldwise_init
struct SendPolicy(Equatable, ImplicitlyCopyable, TrivialRegisterPassable):
    """How an interface sends replies of a page or more, `ucall_send_policy_t` in C."""

    var code: c_int
    """The raw `ucall_send_policy_t` value the ABI exchanges."""
    comptime AUTOMATIC = Self(0)
    """Copies to a peer on this host, whose delivery copies every send anyway, and pins the pages of
    sends to every other peer until the kernel lets go of them."""
    comptime ZERO_COPY = Self(1)
    """Pins for every peer, as a test of the zero-copy path over loopback needs."""
    comptime COPYING = Self(2)
    """Copies for every peer."""


@fieldwise_init
struct Interface(Copyable, Movable):
    """One address the server answers on, with the security and admission limits of what arrives there.

    Several live under one server, so it may answer plaintext on loopback and Noise on the wire at once.
    """

    var address: String
    """Listening address in "host:port" form; port zero picks a free one, which `Server.address` reports."""
    var listen_descriptor: Optional[Int]
    """A listening stream socket another owner opened, accepted on instead of binding `address`."""
    var device_name: String
    """A physical device to pin the interface to, like "eth0", on Linux only; empty binds by address."""
    var security: Security
    """Encryption for connections accepted here; `NOISE_XX` also needs `peer_authorizer`."""
    var noise_private_key: Optional[NoiseKey]
    """The server identity for handshakes, required unless `security` is `NONE`."""
    var noise_peer_key: Optional[NoiseKey]
    """The one initiator's static public key a `NOISE_KK` interface admits."""
    var noise_pre_shared_key: Optional[NoiseKey]
    """A secret every client also holds, mixed first into every handshake; refused when `security` is `NONE`."""
    var key_exchange: KeyExchange
    """The key exchange of Noise handshakes, which clients must match; X25519 with ML-KEM-768 by default."""
    var peer_authorizer: PeerAuthorizer
    """Vets each client's authenticated static key before any of its requests is read."""
    var event_loops: Int
    """Event loops accepting here; zero means one, or the receive-queue count of a named device."""
    var connections: Int
    """Connections open at once across this interface's loops."""
    var pipelined_requests: Int
    """Requests one connection may have in flight before the server stops reading it; zero means one."""
    var max_request_bytes: Int
    """The largest request head and buffered body; zero takes the largest socket receive buffer."""
    var reply_directories: List[String]
    """Directories the path parts of replies to this interface's requests resolve beneath, by position."""
    var send_policy: SendPolicy
    """How replies of a page or more leave; `AUTOMATIC` copies to peers on this host and pins for the rest."""

    def __init__(out self, address: String, *, connections: Int = 1024, event_loops: Int = 0):
        """An interface listening on `address` with the default security and limits.

        Args:
            address: Where to listen, in "host:port" form.
            connections: Connections open at once.
            event_loops: Event loops accepting here; zero means one.
        """
        self.address = address
        self.listen_descriptor = None
        self.device_name = String()
        self.security = Security.NONE
        self.noise_private_key = None
        self.noise_peer_key = None
        self.noise_pre_shared_key = None
        self.key_exchange = KeyExchange.X25519_MLKEM768
        self.peer_authorizer = PeerAuthorizer()
        self.event_loops = event_loops
        self.connections = connections
        self.pipelined_requests = 0
        self.max_request_bytes = 0
        self.reply_directories = List[String]()
        self.send_policy = SendPolicy.AUTOMATIC


@fieldwise_init
struct Metrics(Copyable, Defaultable, Movable):
    """The StatsD endpoint a server sends each event loop's counters and sampled latencies to."""

    var address: String
    """The endpoint in "host:port" form; empty sends nothing."""
    var sample_rate: Float32
    """The fraction of finished requests whose latency is reported, in (0, 1]; zero means 1."""
    var prefix: String
    """The metric name prefix; empty means "ucall"."""
    var tags: List[String]
    """Tags on every metric, each "key:value"."""
    var interval_microseconds: Int
    """The time between one event loop's datagrams; zero means one second."""

    def __init__(out self):
        """No endpoint, so no datagram leaves."""
        self = Self(String(), 0, String(), List[String](), 0)


@fieldwise_init
struct ServerOptions(Copyable, Defaultable, Movable):
    """What a server runs on and reports through, beside its interfaces."""

    var backend: Backend
    """The requested I/O backend, failing rather than substituting when it is unavailable."""
    var cpu_class_ceiling: CPUClass
    """A ceiling on the CPU class, intersected with what the constructing thread's CPU runs: the
    newest compiled class fitting both runs, and `UNKNOWN` sets no ceiling."""
    var log: Log
    """Where log lines go; the default keeps the server silent."""
    var metrics: Metrics
    """Where StatsD datagrams go; the default sends none."""
    var reply_timeout_microseconds: Int
    """How long a received request may stay unreplied before its event loop answers it 504 itself;
    zero means 30 seconds, and a negative one raises `Status.INVALID_ARGUMENT`."""

    def __init__(out self):
        """The automatic backend and CPU class, silent, without metrics, and a 30-second reply deadline."""
        self = Self(Backend.AUTOMATIC, CPUClass.UNKNOWN, Log(), Metrics(), 0)


@fieldwise_init
struct Polling(Equatable, ImplicitlyCopyable, TrivialRegisterPassable):
    """What `Server.take_call` found of its event loop. Binding-only."""

    var code: c_int
    """Which of the two it is."""
    comptime SERVING = Self(0)
    """The loop serves, or drains what it holds after a stop."""
    comptime RETIRED = Self(1)
    """The loop drained or cut everything after `Server.stop`, so a caller polling in slices stops."""


@fieldwise_init
struct Batching(Defaultable, ImplicitlyCopyable, TrivialRegisterPassable):
    """When a batch endpoint hands its queue to the handler; zero fields take 1, 32 and 10 milliseconds."""

    var min_size: Int
    """Dispatch as soon as this many requests wait."""
    var max_size: Int
    """Never hand the handler more than this many requests at once."""
    var max_latency_microseconds: Int
    """Dispatch a smaller batch once its oldest request waited this long."""

    def __init__(out self):
        """Every default."""
        self = Self(0, 0, 0)


@fieldwise_init
struct EventLoopStatistics(Defaultable, ImplicitlyCopyable):
    """Counters of one event loop since the server started, `ucall_event_loop_statistics_t` in C.

    Divided by `requests`, they price one call. Each counter is read on its own, so a snapshot of a
    running loop is not one instant.
    """

    var polls: UInt64
    """Queue polls the loop issued, each taking zero or more completions."""
    var empty_polls: UInt64
    """Queue polls that took no completion."""
    var kernel_enters: UInt64
    """System calls: io_uring enters, or other backends' waits, registrations and socket calls."""
    var submissions: UInt64
    """Operations queued."""
    var completions: UInt64
    """Results taken."""
    var kernel_entries: UInt64
    """Submission and completion entries of io_uring; zero elsewhere."""
    var cancellations: UInt64
    """Pending operations, or io_uring multishot receives, the queue asked to cancel."""
    var accepts: UInt64
    """Connections accepted and handed to this loop."""
    var requests: UInt64
    """HTTP requests parsed and dispatched to an endpoint or an error reply."""
    var receive_rearms: UInt64
    """Multishot receives armed again on a socket that already streamed."""
    var bytes_received: UInt64
    """Bytes the kernel reported received, ciphertext under Noise."""
    var bytes_sent: UInt64
    """Bytes the kernel reported sent, ciphertext under Noise."""
    var bytes_copied: UInt64
    """Bytes UCall copied: receive appends, reply bodies, Noise records and parked receives."""
    var zero_copy_sends: UInt64
    """Sends that left without copying."""
    var zero_copy_fallbacks: UInt64
    """Zero-copy sends the kernel copied anyway or refused to pin."""
    var copying_sends: UInt64
    """Sends that copied instead of pinning."""
    var file_reads_asynchronous: UInt64
    """File reads the kernel finishes later."""
    var file_reads_blocking: UInt64
    """File reads the loop issued itself and blocked on."""
    var bytes_read: UInt64
    """Bytes the kernel reported read from files into the loop's file windows."""
    var file_window_overlaps: UInt64
    """File reads submitted while an earlier window of the same stream waited to send or sent."""
    var linger_resets: UInt64
    """Lingering closes reset at their deadline because the kernel still held what they sent."""
    var replies_timed_out: UInt64
    """Requests the loop answered 504 itself, as no reply took them within the reply deadline."""
    var ready_passes: UInt64
    """Passes the loop made over a ready connection."""
    var replied_dequeues: UInt64
    """Replied exchanges the loop took from its queue to adopt their reply segments."""
    var refused_requests: UInt64
    """Requests the loop answered itself with 400, 404, 405, 413, 501, 503 or 505."""
    var handshake_failures: UInt64
    """Connections whose Noise handshake failed."""
    var authorizer_refusals: UInt64
    """Connections whose authenticated peer key the interface's authorizer refused."""
    var shed_connections: UInt64
    """Peers refused while the process was out of descriptors: a 503 in plaintext, a reset under Noise."""
    var windows_unpinned: UInt64
    """File windows the queue left unpinned, whose sends pin or copy on their own."""
    var receive_slices_refused: UInt64
    """Received io_uring pool slices copied rather than kept, as the pool spared no buffer."""
    var receive_pool_buffers: UInt64
    """Buffers the loop's io_uring receive pool is cut into; zero elsewhere."""
    var receive_pool_buffer_bytes: UInt64
    """Bytes of each buffer of the loop's io_uring receive pool; zero elsewhere."""

    def __init__(out self):
        """Every counter at zero, as a failed read leaves them."""
        self = Self(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)


@fieldwise_init
struct BatchEndpointStatistics(Defaultable, ImplicitlyCopyable):
    """Counters of one batch endpoint since registration, `ucall_batch_endpoint_statistics_t` in C."""

    var batches: UInt64
    """Batches handed to the handler."""
    var requests: UInt64
    """Requests across those batches."""
    var filled_batches: UInt64
    """Batches dispatched on reaching `Batching.max_size`."""
    var ready_batches: UInt64
    """Batches dispatched on reaching `Batching.min_size`, below the maximum."""
    var expired_batches: UInt64
    """Batches dispatched below `Batching.min_size` once `Batching.max_latency_microseconds` passed."""

    def __init__(out self):
        """Every counter at zero, as a failed read leaves them."""
        self = Self(0, 0, 0, 0, 0)


# endregion Configuration

# region Server


struct _ServerCore(Movable):
    """The library's server handle, freeing the server as it drops."""

    var library: Library
    var handle: Address

    def __init__(out self, library: Library, handle: Address):
        self.library = library
        self.handle = handle

    def __deinit__(deinit self):
        """Frees the server. Calls `ucall_server_free`.

        The loader reference is surrendered only after the call, so Mojo cannot unmap the library
        between loading the entry point and branching to it.
        """
        self.library.symbols().server_free(self.handle)
        _ = self.library^


def _outcome_in[origin: MutOrigin](slot: Pointer[Outcome, origin]) -> Pointer[Outcome, MutAnyOrigin]:
    """Zeroes an outcome slot the caller allocated, as a callee's `alloca` dies with its frame."""
    var outcome = slot.unsafe_origin_cast[MutAnyOrigin]()
    outcome[unsafe_offset=0] = Outcome()
    return outcome


def _view_in[
    origin: MutOrigin
](slot: Pointer[BytesView[ImmUntrackedOrigin], origin]) -> Pointer[BytesView[ImmUntrackedOrigin], MutAnyOrigin]:
    """Empties a byte-view slot the caller allocated, for the library to overwrite."""
    var view = slot.unsafe_origin_cast[MutAnyOrigin]()
    view[unsafe_offset=0] = BytesView.empty()
    return view


def _handle_in[origin: MutOrigin](slot: Pointer[Address, origin], request: Address) -> Pointer[Address, MutAnyOrigin]:
    """Holds `request` in a slot the caller allocated, which a reply clears once it took the request."""
    var handle = slot.unsafe_origin_cast[MutAnyOrigin]()
    handle[unsafe_offset=0] = request
    return handle


def _endpoint_trampoline[
    handler: def(Server, var Request) thin -> None
](server: Address, request: Address, context: Pointer[Server, MutAnyOrigin]) abi("C"):
    """The `ucall_received_http_request_callback_t` of one endpoint, instantiated per handler."""
    ref owner = context[]
    handler(owner, Request(request, owner._identity()))


@fieldwise_init
struct _Stateful(Movable):
    """What a stateful endpoint's trampoline reads: the server and the application state its handler
    takes, at the heap address the library was handed."""

    var server: Address
    var state: Address


def _stateful_trampoline[
    State: AnyType, //, handler: def(var Request, mut State) thin -> None
](server: Address, request: Address, context: Pointer[_Stateful, MutAnyOrigin]) abi("C"):
    """The `ucall_received_http_request_callback_t` of one stateful endpoint, instantiated per handler."""
    var owner = Pointer[Server, ImmUntrackedOrigin](unsafe_from_address=context[].server)
    var state = Pointer[State, MutAnyOrigin](unsafe_from_address=context[].state)
    handler(Request(request, owner[]._identity()), state[])


def _batch_trampoline[
    handler: def(Server, var Batch) thin -> None
](
    server: Address,
    requests: Pointer[Address, ImmUntrackedOrigin],
    count: c_size_t,
    context: Pointer[Server, MutAnyOrigin],
) abi("C"):
    """The `ucall_received_http_batch_callback_t` of one batch endpoint, pooled or local, instantiated per handler."""
    ref owner = context[]
    handler(owner, Batch(requests, Int(count), owner._identity()))


struct Server:
    """An HTTP server over one or more interfaces, polled by application threads, and the owner of
    every verb on the requests and batch endpoints it hands out.

    Register every endpoint first, then poll each event loop from one thread at a time. Not
    `Movable`, as every endpoint hands the library this server's address. Dropping it frees the
    server, which its bound clients keep alive through their origins.
    """

    var core: _ServerCore
    """The handle, freed as the server drops."""
    var _stateful: List[OwnedPointer[_Stateful]]
    """What each stateful endpoint's trampoline reads, at addresses that never move."""

    def __init__(
        out self, library: Library, interfaces: Span[Interface, _], options: ServerOptions = ServerOptions()
    ) raises Error:
        """Starts a server answering on `interfaces`. Calls `ucall_server_init`.

        Args:
            library: The loaded library, kept so the shared object stays mapped.
            interfaces: At least one interface; their addresses, keys and directories are copied.
            options: The backend, CPU class, log sink, StatsD endpoint and reply deadline.

        Raises:
            `Error` if an interface is unusable, the reply deadline is negative, no backend serves
            the configuration, or an address cannot be bound.
        """
        if options.reply_timeout_microseconds < 0:
            raise Error(Status.INVALID_ARGUMENT, "the reply timeout is negative")
        var directories = List[List[BytesView[ImmUntrackedOrigin]]](capacity=len(interfaces))
        for ref interface in interfaces:
            var views = List[BytesView[ImmUntrackedOrigin]](capacity=len(interface.reply_directories))
            for ref path in interface.reply_directories:
                views.append(BytesView.of(StringSlice(path)).arguments())
            directories.append(views^)
        var raw = List[NetworkInterfaceArguments](capacity=len(interfaces))
        for index in range(len(interfaces)):
            ref interface = interfaces[index]
            raw.append(
                NetworkInterfaceArguments(
                    BytesView.of(StringSlice(interface.address)).arguments(),
                    _pointer_in(interface.listen_descriptor),
                    BytesView.of(StringSlice(interface.device_name)).arguments(),
                    interface.security,
                    Int32(-1),
                    _pointer_in(interface.noise_private_key),
                    _pointer_in(interface.noise_peer_key),
                    _pointer_in(interface.noise_pre_shared_key),
                    interface.key_exchange,
                    interface.peer_authorizer.callback,
                    interface.peer_authorizer.context,
                    c_size_t(interface.event_loops),
                    c_size_t(interface.connections),
                    c_size_t(interface.pipelined_requests),
                    c_size_t(interface.max_request_bytes),
                    _array(directories[index]),
                    c_size_t(len(directories[index])),
                    interface.send_policy,
                )
            )
        var tags = List[BytesView[ImmUntrackedOrigin]](capacity=len(options.metrics.tags))
        for ref tag in options.metrics.tags:
            tags.append(BytesView.of(StringSlice(tag)).arguments())

        var config = stack_allocation[1, ServerOptionsArguments]().unsafe_origin_cast[MutAnyOrigin]()
        config[unsafe_offset=0] = ServerOptionsArguments(
            _array(raw),
            c_size_t(len(raw)),
            options.log,
            BytesView.of(StringSlice(options.metrics.address)).arguments(),
            options.metrics.sample_rate,
            BytesView.of(StringSlice(options.metrics.prefix)).arguments(),
            _array(tags),
            c_size_t(len(tags)),
            c_size_t(options.metrics.interval_microseconds),
            options.backend,
            options.cpu_class_ceiling,
            c_size_t(options.reply_timeout_microseconds),
        )
        var created = stack_allocation[1, Address]().unsafe_origin_cast[MutAnyOrigin]()
        created[unsafe_offset=0] = NULL_ADDRESS
        var outcome = _outcome_in(stack_allocation[1, Outcome]())
        _cross(
            ServerInitArguments(
                created.unsafe_origin_cast[MutUntrackedOrigin](),
                outcome.unsafe_origin_cast[MutUntrackedOrigin](),
                Pointer[ServerOptionsArguments, ImmUntrackedOrigin](unsafe_from_address=Int(config)),
                None,
            ),
            library.symbols().server_init,
        )
        # Moved only after the call, as the library reads what they point at during it.
        _ = raw^
        _ = directories^
        _ = tags^
        var core = _ServerCore(library, created[unsafe_offset=0])
        library._check(outcome[unsafe_offset=0], "ucall_server_init")
        self.core = core^
        self._stateful = List[OwnedPointer[_Stateful]]()

    def _identity(self) -> UInt64:
        """The number every request and endpoint of this server carries. Calls `ucall_server_identity`."""
        return self.core.library.symbols().server_identity(self.core.handle)

    def _refuse_foreign(self, identity: UInt64) raises Error:
        """Refuses a request or endpoint of another server before its handle is read."""
        if identity != self._identity():
            raise Error(Status.INVALID_ARGUMENT, "the handle belongs to another server")

    def _resolved(self) -> Pointer[ServerOptionsArguments, ImmUntrackedOrigin]:
        """The options as initialization resolved them, read in place. Calls `ucall_server_options`."""
        return self.core.library.symbols().server_options(self.core.handle).value()

    def _interface(self, index: Int) -> Optional[NetworkInterfaceArguments]:
        """Resolved interface `index`, or `None` past the last one."""
        var resolved = self._resolved()
        if index < 0 or index >= Int(resolved[].interfaces_count):
            return None
        if case .Some(interfaces) = resolved[].interfaces:
            return interfaces[unsafe_offset=index]
        return None

    def event_loops(self) -> Int:
        """Event loops this server runs, the largest count among its interfaces, each polled by one
        thread at a time."""
        var resolved = self._resolved()
        var event_loops = 0
        if case .Some(interfaces) = resolved[].interfaces:
            for index in range(Int(resolved[].interfaces_count)):
                event_loops = max(event_loops, Int(interfaces[unsafe_offset=index].event_loops))
        return event_loops

    def backend(self) -> Backend:
        """The I/O backend the server resolved to."""
        return self._resolved()[].backend

    def cpu_class_ceiling(self) -> CPUClass:
        """The CPU class the server resolved to under its ceiling."""
        return self._resolved()[].cpu_class_ceiling

    def address(self, index: Int) -> Optional[String]:
        """The numeric address interface `index` listens on, with the port it bound.

        Args:
            index: The interface's position among those the server was started with.

        Returns:
            The bound address, or `None` past the last interface.
        """
        if case .Some(interface) = self._interface(index):
            return String(unsafe_from_utf8=interface.address.span[ImmUntrackedOrigin]())
        return None

    def memory_domain(self, index: Int) -> Optional[Int32]:
        """The NUMA node the kernel ties interface `index`'s device to, or -1.

        Args:
            index: The interface's position among those the server was started with.

        Returns:
            The memory domain to init and poll from, or `None` past the last interface.
        """
        if case .Some(interface) = self._interface(index):
            return interface.memory_domain
        return None

    def _add_http_endpoint(
        mut self, path: StaticString, verb: Verb, delivery: BodyDelivery, callback: Address, context: Address
    ) raises Error:
        """Crosses `ucall_server_add_http_endpoint` with a trampoline and its context."""
        var outcome = _outcome_in(stack_allocation[1, Outcome]())
        _cross(
            ServerAddHttpEndpointArguments(
                self.core.handle,
                outcome.unsafe_origin_cast[MutUntrackedOrigin](),
                BytesView.of(path).arguments(),
                verb,
                callback,
                context,
                delivery,
            ),
            self.core.library.symbols().server_add_http_endpoint,
        )
        self.core.library._check(outcome[unsafe_offset=0], "ucall_server_add_http_endpoint")

    def add_http_endpoint[
        path: StaticString, handler: def(Server, var Request) thin -> None
    ](mut self, verb: Verb, delivery: BodyDelivery = BodyDelivery.BUFFERED) raises Error:
        """Routes requests matching `path` and `verb` to `handler`, which runs on the thread polling
        the event loop that received each request. Calls `ucall_server_add_http_endpoint`.

        Templates capture `{name}` segments and a greedy `{*name}` tail, read back through
        `request_path_parameter`. With `BodyDelivery.STREAMED` the handler runs once the headers
        arrived, the body still to be pulled through `request_body_chunk`. The handler handles its
        own errors.

        Parameters:
            path: The URI template.
            handler: Receives this server and each matching request.

        Args:
            verb: The HTTP method, or `Verb.ANY`.
            delivery: When the handler runs.

        Raises:
            `Error` with `ALREADY_EXISTS` for a template and verb registered before,
            `INVALID_ARGUMENT` for a malformed template, or `CONTENDED` once a loop was polled.
        """
        self._add_http_endpoint(path, verb, delivery, _address_of(_endpoint_trampoline[handler]), Int(Pointer(to=self)))

    def add_http_endpoint[
        State: AnyType, //, path: StaticString, handler: def(var Request, mut State) thin -> None
    ](mut self, verb: Verb, delivery: BodyDelivery, mut state: State) raises Error:
        """Routes requests matching `path` and `verb` to `handler` with application `state`, as the
        C context carries it, so a handler may hand its request over. Calls `ucall_server_add_http_endpoint`.

        Parameters:
            State: The state's type, inferred from the argument.
            path: The URI template.
            handler: Receives each matching request and the state.

        Args:
            verb: The HTTP method, or `Verb.ANY`.
            delivery: When the handler runs.
            state: What `handler` writes into; it must outlive the server, which keeps its address.

        Raises:
            `Error` as the stateless registration does.
        """
        var stateful = OwnedPointer(_Stateful(Int(Pointer(to=self)), Int(Pointer(to=state))))
        var context = Int(Pointer(to=stateful[]))
        self._stateful.append(stateful^)
        self._add_http_endpoint(path, verb, delivery, _address_of(_stateful_trampoline[handler]), context)

    def get[path: StaticString, handler: def(Server, var Request) thin -> None](mut self) raises Error:
        """Routes GET requests on `path` to `handler`, once their bodies are buffered."""
        self.add_http_endpoint[path, handler](Verb.GET)

    def post[path: StaticString, handler: def(Server, var Request) thin -> None](mut self) raises Error:
        """Routes POST requests on `path` to `handler`, once their bodies are buffered."""
        self.add_http_endpoint[path, handler](Verb.POST)

    def put[path: StaticString, handler: def(Server, var Request) thin -> None](mut self) raises Error:
        """Routes PUT requests on `path` to `handler`, once their bodies are buffered."""
        self.add_http_endpoint[path, handler](Verb.PUT)

    def delete[path: StaticString, handler: def(Server, var Request) thin -> None](mut self) raises Error:
        """Routes DELETE requests on `path` to `handler`, once their bodies are buffered."""
        self.add_http_endpoint[path, handler](Verb.DELETE)

    def patch[path: StaticString, handler: def(Server, var Request) thin -> None](mut self) raises Error:
        """Routes PATCH requests on `path` to `handler`, once their bodies are buffered."""
        self.add_http_endpoint[path, handler](Verb.PATCH)

    def _add_batch_endpoint[
        handler: def(Server, var Batch) thin -> None
    ](
        mut self,
        register: ServerAddHttpBatchEndpoint,
        symbol: StaticString,
        path: StaticString,
        verb: Verb,
        batching: Batching,
    ) raises Error -> Address:
        """Registers a batch endpoint of the kind `register` adds, answering its handle."""
        var created = stack_allocation[1, Address]().unsafe_origin_cast[MutAnyOrigin]()
        created[unsafe_offset=0] = NULL_ADDRESS
        var outcome = _outcome_in(stack_allocation[1, Outcome]())
        _cross(
            ServerAddHttpBatchEndpointArguments(
                self.core.handle,
                outcome.unsafe_origin_cast[MutUntrackedOrigin](),
                BytesView.of(path).arguments(),
                verb,
                _address_of(_batch_trampoline[handler]),
                Int(Pointer(to=self)),
                c_size_t(batching.min_size),
                c_size_t(batching.max_size),
                c_size_t(batching.max_latency_microseconds),
                created.unsafe_origin_cast[MutUntrackedOrigin](),
            ),
            register,
        )
        self.core.library._check(outcome[unsafe_offset=0], symbol)
        return created[unsafe_offset=0]

    def add_http_pooled_batch_endpoint[
        path: StaticString, handler: def(Server, var Batch) thin -> None
    ](mut self, verb: Verb, batching: Batching = Batching()) raises Error -> PooledBatchEndpoint:
        """Collects requests matching `path` and `verb` from every event loop into one queue, which
        `take_pooled_batch` and `take_pooled_batches` drain into `handler` on the thread polling the
        returned endpoint. Calls `ucall_server_add_http_pooled_batch_endpoint`.

        Parameters:
            path: The URI template.
            handler: Receives this server and each due batch.

        Args:
            verb: The HTTP method, or `Verb.ANY`.
            batching: When a batch is due.

        Returns:
            The endpoint, polled by one thread at a time.

        Raises:
            `Error` as `add_http_endpoint` does, or with `INVALID_ARGUMENT` for a minimum above the maximum.
        """
        var handle = self._add_batch_endpoint[handler](
            self.core.library.symbols().server_add_http_pooled_batch_endpoint,
            "ucall_server_add_http_pooled_batch_endpoint",
            path,
            verb,
            batching,
        )
        return PooledBatchEndpoint(handle, self._identity())

    def add_http_local_batch_endpoint[
        path: StaticString, handler: def(Server, var Batch) thin -> None
    ](mut self, verb: Verb, batching: Batching = Batching()) raises Error -> LocalBatchEndpoint:
        """Batches requests matching `path` and `verb` per event loop into `handler`, which each loop
        runs on its own requests inside `take_call` or `take_calls`, where it may reply; it must not
        take calls itself. Calls `ucall_server_add_http_local_batch_endpoint`.

        Parameters:
            path: The URI template.
            handler: Receives this server and each due batch, on several loops at once.

        Args:
            verb: The HTTP method, or `Verb.ANY`.
            batching: When a loop's batch is due.

        Returns:
            The endpoint, whose counters `batch_endpoint_statistics` reads.

        Raises:
            `Error` as `add_http_pooled_batch_endpoint` does.
        """
        var handle = self._add_batch_endpoint[handler](
            self.core.library.symbols().server_add_http_local_batch_endpoint,
            "ucall_server_add_http_local_batch_endpoint",
            path,
            verb,
            batching,
        )
        return LocalBatchEndpoint(handle, self._identity())

    def take_call(self, event_loop: Int, timeout_microseconds: Int = 0) raises Error -> Polling:
        """Advances one event loop, running the handlers of the requests it completes on this thread,
        and waits up to `timeout_microseconds` for progress. Calls `ucall_server_take_call`.

        Args:
            event_loop: The loop's index; each has one polling thread at a time.
            timeout_microseconds: The longest wait; zero performs one nonblocking round.

        Returns:
            `RETIRED` once the loop has nothing left to take after `stop`, `SERVING` otherwise.

        Raises:
            `Error` with `INVALID_ARGUMENT` past the last loop, `CONTENDED` while another thread
            polls it, or for an I/O failure.
        """
        var outcome = _outcome_in(stack_allocation[1, Outcome]())
        _cross(
            ServerTakeCallArguments(
                self.core.handle,
                outcome.unsafe_origin_cast[MutUntrackedOrigin](),
                c_size_t(event_loop),
                c_size_t(timeout_microseconds),
            ),
            self.core.library.symbols().server_take_call,
        )
        if Status.of(outcome[unsafe_offset=0].status) == Status.CONNECTION_CLOSED:
            return Polling.RETIRED
        self.core.library._check(outcome[unsafe_offset=0], "ucall_server_take_call")
        return Polling.SERVING

    def take_calls(self, event_loop: Int) raises Error:
        """Drives one event loop on this thread until `stop` or an I/O failure. Calls `ucall_server_take_calls`.

        Args:
            event_loop: The loop's index; each has one polling thread at a time.

        Raises:
            `Error` as `take_call` does.
        """
        var outcome = _outcome_in(stack_allocation[1, Outcome]())
        _cross(
            ServerTakeCallsArguments(
                self.core.handle, outcome.unsafe_origin_cast[MutUntrackedOrigin](), c_size_t(event_loop)
            ),
            self.core.library.symbols().server_take_calls,
        )
        self.core.library._check(outcome[unsafe_offset=0], "ucall_server_take_calls")

    def take_pooled_batch(self, endpoint: PooledBatchEndpoint, timeout_microseconds: Int = 0) raises Error:
        """Runs `endpoint`'s handler on this thread if a batch is due, waiting up to
        `timeout_microseconds` for one. Calls `ucall_server_take_pooled_batch`.

        Args:
            endpoint: A pooled batch endpoint of this server.
            timeout_microseconds: The longest wait; zero performs one nonblocking round.

        Raises:
            `Error` with `INVALID_ARGUMENT` for another server's endpoint, or `CONTENDED` while
            another thread drains it.
        """
        self._refuse_foreign(endpoint._identity)
        var outcome = _outcome_in(stack_allocation[1, Outcome]())
        _cross(
            ServerTakePooledBatchArguments(
                self.core.handle,
                outcome.unsafe_origin_cast[MutUntrackedOrigin](),
                endpoint._handle,
                c_size_t(timeout_microseconds),
            ),
            self.core.library.symbols().server_take_pooled_batch,
        )
        self.core.library._check(outcome[unsafe_offset=0], "ucall_server_take_pooled_batch")

    def take_pooled_batches(self, endpoint: PooledBatchEndpoint) raises Error:
        """Runs `endpoint`'s handler on this thread for every due batch until `stop`.
        Calls `ucall_server_take_pooled_batches`.

        Raises:
            `Error` as `take_pooled_batch` does.
        """
        self._refuse_foreign(endpoint._identity)
        var outcome = _outcome_in(stack_allocation[1, Outcome]())
        _cross(
            ServerTakePooledBatchesArguments(
                self.core.handle, outcome.unsafe_origin_cast[MutUntrackedOrigin](), endpoint._handle
            ),
            self.core.library.symbols().server_take_pooled_batches,
        )
        self.core.library._check(outcome[unsafe_offset=0], "ucall_server_take_pooled_batches")

    def _batch_endpoint_statistics(self, handle: Address, identity: UInt64) raises Error -> BatchEndpointStatistics:
        """Crosses `ucall_server_batch_endpoint_statistics` for an endpoint of either kind."""
        self._refuse_foreign(identity)
        var statistics = stack_allocation[1, BatchEndpointStatistics]().unsafe_origin_cast[MutAnyOrigin]()
        statistics[unsafe_offset=0] = BatchEndpointStatistics()
        var outcome = _outcome_in(stack_allocation[1, Outcome]())
        _cross(
            ServerBatchEndpointStatisticsArguments(
                self.core.handle,
                outcome.unsafe_origin_cast[MutUntrackedOrigin](),
                handle,
                statistics.unsafe_origin_cast[MutUntrackedOrigin](),
            ),
            self.core.library.symbols().server_batch_endpoint_statistics,
        )
        self.core.library._check(outcome[unsafe_offset=0], "ucall_server_batch_endpoint_statistics")
        return statistics[unsafe_offset=0]

    def batch_endpoint_statistics(self, endpoint: PooledBatchEndpoint) raises Error -> BatchEndpointStatistics:
        """A snapshot of a pooled endpoint's counters, readable from any thread while it is polled.
        Calls `ucall_server_batch_endpoint_statistics`.

        Raises:
            `Error` with `INVALID_ARGUMENT` for another server's endpoint.
        """
        return self._batch_endpoint_statistics(endpoint._handle, endpoint._identity)

    def batch_endpoint_statistics(self, endpoint: LocalBatchEndpoint) raises Error -> BatchEndpointStatistics:
        """A snapshot of a local endpoint's counters, readable from any thread while its loops run.
        Calls `ucall_server_batch_endpoint_statistics`.

        Raises:
            `Error` with `INVALID_ARGUMENT` for another server's endpoint.
        """
        return self._batch_endpoint_statistics(endpoint._handle, endpoint._identity)

    def stop(self):
        """Requests shutdown and wakes every polling thread, from any thread or handler. Calls `ucall_server_stop`.

        The first call drains: no new connections, and the requests already held are answered,
        504 at their reply deadline for those nobody replies to; a second one cuts the replies in flight.
        """
        self.core.library.symbols().server_stop(self.core.handle)

    def event_loop_statistics(self, event_loop: Int) raises Error -> EventLoopStatistics:
        """A snapshot of one event loop's counters, readable from any thread while it is polled.
        Calls `ucall_server_event_loop_statistics`.

        Raises:
            `Error` with `INVALID_ARGUMENT` past the last loop.
        """
        var statistics = stack_allocation[1, EventLoopStatistics]().unsafe_origin_cast[MutAnyOrigin]()
        statistics[unsafe_offset=0] = EventLoopStatistics()
        var outcome = _outcome_in(stack_allocation[1, Outcome]())
        _cross(
            ServerEventLoopStatisticsArguments(
                self.core.handle,
                outcome.unsafe_origin_cast[MutUntrackedOrigin](),
                c_size_t(event_loop),
                statistics.unsafe_origin_cast[MutUntrackedOrigin](),
            ),
            self.core.library.symbols().server_event_loop_statistics,
        )
        self.core.library._check(outcome[unsafe_offset=0], "ucall_server_event_loop_statistics")
        return statistics[unsafe_offset=0]

    # region Request Reads

    def _view(
        self, entry: ServerRequestView, symbol: StaticString, request: Request
    ) raises Error -> BytesView[ImmUntrackedOrigin]:
        """One of the reads sharing `ServerRequestViewArguments`."""
        self._refuse_foreign(request._identity)
        var view = _view_in(stack_allocation[1, BytesView[ImmUntrackedOrigin]]())
        var outcome = _outcome_in(stack_allocation[1, Outcome]())
        _cross(
            ServerRequestViewArguments(
                self.core.handle,
                outcome.unsafe_origin_cast[MutUntrackedOrigin](),
                request._handle,
                view.unsafe_origin_cast[MutUntrackedOrigin](),
            ),
            entry,
        )
        self.core.library._check(outcome[unsafe_offset=0], symbol)
        return view[unsafe_offset=0]

    def _named(
        self, entry: ServerRequestNamed, symbol: StaticString, request: Request, name: StringSlice
    ) raises Error -> BytesView[ImmUntrackedOrigin]:
        """One of the lookups sharing `ServerRequestNamedArguments`."""
        self._refuse_foreign(request._identity)
        var value = _view_in(stack_allocation[1, BytesView[ImmUntrackedOrigin]]())
        var outcome = _outcome_in(stack_allocation[1, Outcome]())
        _cross(
            ServerRequestNamedArguments(
                self.core.handle,
                outcome.unsafe_origin_cast[MutUntrackedOrigin](),
                request._handle,
                BytesView.of(name).arguments(),
                value.unsafe_origin_cast[MutUntrackedOrigin](),
            ),
            entry,
        )
        self.core.library._check(outcome[unsafe_offset=0], symbol)
        return value[unsafe_offset=0]

    def request_verb(self, request: Request) raises Error -> Verb:
        """The HTTP method of `request`, which tells apart the requests of a `Verb.ANY` endpoint.
        Calls `ucall_server_request_verb`."""
        self._refuse_foreign(request._identity)
        return Verb(self.core.library.symbols().server_request_verb(self.core.handle, request._handle))

    def request_path(self, ref request: Request) raises Error -> Span[Byte, ImmOrigin(origin_of(request))]:
        """The path of `request` as sent, still percent-encoded, without the query.
        Calls `ucall_server_request_path`."""
        return self._view(self.core.library.symbols().server_request_path, "ucall_server_request_path", request).span[
            ImmOrigin(origin_of(request))
        ]()

    def request_query(self, ref request: Request) raises Error -> Span[Byte, ImmOrigin(origin_of(request))]:
        """The query of `request` after the first '?', still percent-encoded, or empty without one.
        Calls `ucall_server_request_query`."""
        return self._view(self.core.library.symbols().server_request_query, "ucall_server_request_query", request).span[
            ImmOrigin(origin_of(request))
        ]()

    def request_body(self, ref request: Request) raises Error -> Span[Byte, ImmOrigin(origin_of(request))]:
        """The buffered body of `request`, decoded from chunked framing if it arrived that way.
        Calls `ucall_server_request_body`.

        Raises:
            `Error` with `INVALID_ARGUMENT` on a streamed endpoint, whose body `request_body_chunk` pulls.
        """
        return self._view(self.core.library.symbols().server_request_body, "ucall_server_request_body", request).span[
            ImmOrigin(origin_of(request))
        ]()

    def request_path_parameter(
        self, ref request: Request, name: StringSlice
    ) raises Error -> Span[Byte, ImmOrigin(origin_of(request))]:
        """The value the endpoint's template captured under `name`, case-sensitive.
        Calls `ucall_server_request_path_parameter`.

        Raises:
            `Error` with `NOT_FOUND` when the template has no such capture.
        """
        return self._named(
            self.core.library.symbols().server_request_path_parameter,
            "ucall_server_request_path_parameter",
            request,
            name,
        ).span[ImmOrigin(origin_of(request))]()

    def request_query_parameter(
        self, ref request: Request, name: StringSlice
    ) raises Error -> Span[Byte, ImmOrigin(origin_of(request))]:
        """The value of query parameter `name`, case-sensitive and still percent-encoded.
        Calls `ucall_server_request_query_parameter`.

        Raises:
            `Error` with `NOT_FOUND` when the query has no such parameter.
        """
        return self._named(
            self.core.library.symbols().server_request_query_parameter,
            "ucall_server_request_query_parameter",
            request,
            name,
        ).span[ImmOrigin(origin_of(request))]()

    def request_header(
        self, ref request: Request, name: StringSlice
    ) raises Error -> Span[Byte, ImmOrigin(origin_of(request))]:
        """The value of header `name`, matched case-insensitively. Calls `ucall_server_request_header`.

        Raises:
            `Error` with `NOT_FOUND` when the request has no such header.
        """
        return self._named(
            self.core.library.symbols().server_request_header, "ucall_server_request_header", request, name
        ).span[ImmOrigin(origin_of(request))]()

    def request_fields_count(self, request: Request) raises Error -> Int:
        """Header field lines of `request` in arrival order, repeated names included.
        Calls `ucall_server_request_fields_count`."""
        self._refuse_foreign(request._identity)
        return Int(self.core.library.symbols().server_request_fields_count(self.core.handle, request._handle))

    def request_field(
        self, ref request: Request, index: Int
    ) raises Error -> Tuple[Span[Byte, ImmOrigin(origin_of(request))], Span[Byte, ImmOrigin(origin_of(request))]]:
        """Header field line `index`: its name, lowercased as the parser keeps it, and its trimmed value.
        Calls `ucall_server_request_field`.

        Raises:
            `Error` with `NOT_FOUND` past the last line.
        """
        self._refuse_foreign(request._identity)
        var name = _view_in(stack_allocation[1, BytesView[ImmUntrackedOrigin]]())
        var value = _view_in(stack_allocation[1, BytesView[ImmUntrackedOrigin]]())
        var outcome = _outcome_in(stack_allocation[1, Outcome]())
        _cross(
            ServerRequestFieldArguments(
                self.core.handle,
                outcome.unsafe_origin_cast[MutUntrackedOrigin](),
                request._handle,
                c_size_t(index),
                name.unsafe_origin_cast[MutUntrackedOrigin](),
                value.unsafe_origin_cast[MutUntrackedOrigin](),
            ),
            self.core.library.symbols().server_request_field,
        )
        self.core.library._check(outcome[unsafe_offset=0], "ucall_server_request_field")
        return (
            name[unsafe_offset=0].span[ImmOrigin(origin_of(request))](),
            value[unsafe_offset=0].span[ImmOrigin(origin_of(request))](),
        )

    def request_peer(self, request: Request) raises Error -> Peer:
        """The interface `request` arrived on, the sender's authenticated key and its socket address,
        readable after its connection closed. Calls `ucall_server_request_peer`."""
        self._refuse_foreign(request._identity)
        var index = stack_allocation[1, c_size_t]().unsafe_origin_cast[MutAnyOrigin]()
        index[unsafe_offset=0] = c_size_t(0)
        var key = stack_allocation[1, NoiseKey]().unsafe_origin_cast[MutAnyOrigin]()
        key[unsafe_offset=0] = NoiseKey(0)
        var address = stack_allocation[1, PeerAddress]().unsafe_origin_cast[MutAnyOrigin]()
        address[unsafe_offset=0] = PeerAddress()
        var outcome = _outcome_in(stack_allocation[1, Outcome]())
        _cross(
            ServerRequestPeerArguments(
                self.core.handle,
                outcome.unsafe_origin_cast[MutUntrackedOrigin](),
                request._handle,
                index.unsafe_origin_cast[MutUntrackedOrigin](),
                key.unsafe_origin_cast[MutUntrackedOrigin](),
                address.unsafe_origin_cast[MutUntrackedOrigin](),
            ),
            self.core.library.symbols().server_request_peer,
        )
        self.core.library._check(outcome[unsafe_offset=0], "ucall_server_request_peer")
        return Peer(Int(index[unsafe_offset=0]), key[unsafe_offset=0], address[unsafe_offset=0])

    def request_path_segments_count(self, request: Request) raises Error -> Int:
        """Path components of `request` in order, as sent. Calls `ucall_server_request_path_segments_count`."""
        self._refuse_foreign(request._identity)
        return Int(self.core.library.symbols().server_request_path_segments_count(self.core.handle, request._handle))

    def request_path_segment(
        self, ref request: Request, index: Int
    ) raises Error -> Span[Byte, ImmOrigin(origin_of(request))]:
        """Path component `index`, still percent-encoded. Calls `ucall_server_request_path_segment`.

        Raises:
            `Error` with `NOT_FOUND` past the last component.
        """
        self._refuse_foreign(request._identity)
        var segment = _view_in(stack_allocation[1, BytesView[ImmUntrackedOrigin]]())
        var outcome = _outcome_in(stack_allocation[1, Outcome]())
        _cross(
            ServerRequestPathSegmentArguments(
                self.core.handle,
                outcome.unsafe_origin_cast[MutUntrackedOrigin](),
                request._handle,
                c_size_t(index),
                segment.unsafe_origin_cast[MutUntrackedOrigin](),
            ),
            self.core.library.symbols().server_request_path_segment,
        )
        self.core.library._check(outcome[unsafe_offset=0], "ucall_server_request_path_segment")
        return segment[unsafe_offset=0].span[ImmOrigin(origin_of(request))]()

    def request_parts_count(self, request: Request) raises Error -> Int:
        """Parts in a `multipart/form-data` body, zero for any other body.
        Calls `ucall_server_request_parts_count`."""
        self._refuse_foreign(request._identity)
        return Int(self.core.library.symbols().server_request_parts_count(self.core.handle, request._handle))

    def request_part(self, ref request: Request, index: Int) raises Error -> RequestPart[ImmOrigin(origin_of(request))]:
        """Part `index` of a `multipart/form-data` body, its payload undecoded. Calls `ucall_server_request_part`.

        Raises:
            `Error` with `INVALID_ARGUMENT` past the last part, or `MALFORMED` for a malformed body.
        """
        self._refuse_foreign(request._identity)
        var name = _view_in(stack_allocation[1, BytesView[ImmUntrackedOrigin]]())
        var content_type = _view_in(stack_allocation[1, BytesView[ImmUntrackedOrigin]]())
        var data = _view_in(stack_allocation[1, BytesView[ImmUntrackedOrigin]]())
        var outcome = _outcome_in(stack_allocation[1, Outcome]())
        _cross(
            ServerRequestPartArguments(
                self.core.handle,
                outcome.unsafe_origin_cast[MutUntrackedOrigin](),
                request._handle,
                c_size_t(index),
                name.unsafe_origin_cast[MutUntrackedOrigin](),
                content_type.unsafe_origin_cast[MutUntrackedOrigin](),
                data.unsafe_origin_cast[MutUntrackedOrigin](),
            ),
            self.core.library.symbols().server_request_part,
        )
        self.core.library._check(outcome[unsafe_offset=0], "ucall_server_request_part")
        return RequestPart[ImmOrigin(origin_of(request))](
            name[unsafe_offset=0].span[ImmOrigin(origin_of(request))](),
            content_type[unsafe_offset=0].span[ImmOrigin(origin_of(request))](),
            data[unsafe_offset=0].span[ImmOrigin(origin_of(request))](),
        )

    def request_body_chunk(self, mut request: Request, mut into: RequestBodyChunk) raises Error:
        """Pulls the body bytes of `request` decoded since its last pull into `into`, empty once the
        body ended; on a buffered endpoint the first pull is the whole body.
        Calls `ucall_server_request_body_chunk`.

        The pull is final at once with bytes already decoded, and otherwise finishes as the loop
        receives them: awaited in a task, waited for on another thread, or polled through its
        `status` between rounds of the thread polling its loop. Inside a handler, where nothing can
        arrive while it runs, a pull finding nothing reads `WOULD_BLOCK` instead.

        Raises:
            `Error` with `INVALID_ARGUMENT` for another server's request.
        """
        self._refuse_foreign(request._identity)
        _ = self.core.library.symbols().outcome_wait(into._outcome())
        into.outcome = Outcome()
        _cross(
            ServerRequestViewArguments(
                self.core.handle,
                into._outcome().unsafe_origin_cast[MutUntrackedOrigin](),
                request._handle,
                into._data().unsafe_origin_cast[MutUntrackedOrigin](),
            ),
            self.core.library.symbols().server_request_body_chunk,
        )

    # endregion Request Reads

    # region Replies

    def reply_content[
        origin: ImmOrigin
    ](
        self, mut request: Request, status: HTTPStatus, headers: Span[BytesView[origin], _], body: Span[Byte, _]
    ) raises Error:
        """Replies to `request` with `status`, full header lines like "content-type: text/plain", and
        `body`, final on return, taking `request`. Calls `ucall_server_reply_content`.

        Content-Length, Date and Server are generated.

        Raises:
            `Error` if the reply is refused, leaving `request` with the caller for another reply, or
            `CONNECTION_CLOSED` once the peer left, taking it.
        """
        self._refuse_foreign(request._identity)
        var outcome = _outcome_in(stack_allocation[1, Outcome]())
        var handle = _handle_in(stack_allocation[1, Address](), request._handle)
        _cross(
            ServerReplyContentArguments(
                self.core.handle,
                outcome.unsafe_origin_cast[MutUntrackedOrigin](),
                handle.unsafe_origin_cast[MutUntrackedOrigin](),
                status,
                _headers(headers),
                c_size_t(len(headers)),
                BytesView.of(body).arguments(),
            ),
            self.core.library.symbols().server_reply_content,
        )
        request._handle = handle[unsafe_offset=0]
        self.core.library._check(outcome[unsafe_offset=0], "ucall_server_reply_content")

    def reply_content(self, mut request: Request, status: HTTPStatus, body: Span[Byte, _]) raises Error:
        """Replies to `request` with `status` and `body` and no header lines of its own.
        Calls `ucall_server_reply_content`."""
        self.reply_content(request, status, Span[BytesView[ImmUntrackedOrigin], ImmUntrackedOrigin](), body)

    def reply_error(self, mut request: Request, status: HTTPStatus, message: StringSlice) raises Error:
        """Replies to `request` with an error `status`, 400 or above, and a plain-text `message`,
        final on return, taking `request`. Calls `ucall_server_reply_error`.

        Raises:
            `Error` as `reply_content` does.
        """
        self._refuse_foreign(request._identity)
        var outcome = _outcome_in(stack_allocation[1, Outcome]())
        var handle = _handle_in(stack_allocation[1, Address](), request._handle)
        _cross(
            ServerReplyErrorArguments(
                self.core.handle,
                outcome.unsafe_origin_cast[MutUntrackedOrigin](),
                handle.unsafe_origin_cast[MutUntrackedOrigin](),
                status,
                BytesView.of(message).arguments(),
            ),
            self.core.library.symbols().server_reply_error,
        )
        request._handle = handle[unsafe_offset=0]
        self.core.library._check(outcome[unsafe_offset=0], "ucall_server_reply_error")

    def reply_vectored[
        headers_origin: ImmOrigin, parts_origin: ImmOrigin
    ](
        self,
        mut request: Request,
        status: HTTPStatus,
        headers: Span[BytesView[headers_origin], _],
        parts: Span[ReplyPart[parts_origin], _],
        mut into: Deferred,
    ) raises Error:
        """Replies to `request` with `status`, full header lines, and `parts` concatenated into the
        body, its Content-Length measured, into the slot `into`, which stays `DEFERRED` while a
        memory, file or path part still sends, taking `request`. Calls `ucall_server_reply_vectored`.

        A part failing before the head left replaces the reply with 404 for a missing, unreadable or
        irregular file, 416 for a range past its end, or 500, and the slot reports the cause.

        Raises:
            `Error` if the reply is refused, leaving `request` with the caller, or fails at once.
        """
        self._refuse_foreign(request._identity)
        var outcome = into._arm("ucall_server_reply_vectored")
        var handle = _handle_in(stack_allocation[1, Address](), request._handle)
        _cross(
            ServerReplyVectoredArguments(
                self.core.handle,
                outcome.unsafe_origin_cast[MutUntrackedOrigin](),
                handle.unsafe_origin_cast[MutUntrackedOrigin](),
                status,
                _headers(headers),
                c_size_t(len(headers)),
                _parts(parts),
                c_size_t(len(parts)),
            ),
            self.core.library.symbols().server_reply_vectored,
        )
        request._handle = handle[unsafe_offset=0]
        if into.status() != Status.DEFERRED:
            into.wait()

    def reply_begin[
        origin: ImmOrigin
    ](
        self, mut request: Request, status: HTTPStatus, headers: Span[BytesView[origin], _], mut into: Deferred
    ) raises Error -> ReplyStream:
        """Sends the status line and header lines of `request`'s reply, and opens a body appended
        through `reply_append` until `reply_end`: chunked, or of the length a Content-Length header
        declares. Calls `ucall_server_reply_begin`.

        The slot `into` stays `DEFERRED` for the stream's whole life, so the memory and files its
        parts name stay the caller's until then. It becomes final once the end and every part were
        sent, or with the failure that cut the stream: a lost connection, a second stop, or no part
        appended within the reply deadline, so a stream its holder abandons still ends.

        Returns:
            The stream, which `request` moved into.

        Raises:
            `Error` if the head is refused, leaving `request` with the caller, or `CONNECTION_CLOSED`
            once the peer left, which ends the reply and takes the request.
        """
        self._refuse_foreign(request._identity)
        var outcome = into._arm("ucall_server_reply_begin")
        var handle = _handle_in(stack_allocation[1, Address](), request._handle)
        _cross(
            ServerReplyBeginArguments(
                self.core.handle,
                outcome.unsafe_origin_cast[MutUntrackedOrigin](),
                handle.unsafe_origin_cast[MutUntrackedOrigin](),
                status,
                _headers(headers),
                c_size_t(len(headers)),
            ),
            self.core.library.symbols().server_reply_begin,
        )
        request._handle = handle[unsafe_offset=0]
        if into.status() != Status.DEFERRED:
            into.wait()
        var stream = ReplyStream(request._handle, request._identity)
        request._handle = NULL_ADDRESS
        return stream^

    def reply_append[origin: ImmOrigin](self, stream: ReplyStream, parts: Span[ReplyPart[origin], _]) raises Error:
        """Queues `parts` on the body of `stream` together, or none of them.
        Calls `ucall_server_reply_append`.

        Raises:
            `Error` with `WOULD_BLOCK`, queueing nothing, while the peer lags behind the parts
            already queued; retry once it catches up.
        """
        self._refuse_foreign(stream._identity)
        var outcome = _outcome_in(stack_allocation[1, Outcome]())
        _cross(
            ServerReplyAppendArguments(
                self.core.handle,
                outcome.unsafe_origin_cast[MutUntrackedOrigin](),
                stream._handle,
                _parts(parts),
                c_size_t(len(parts)),
            ),
            self.core.library.symbols().server_reply_append,
        )
        self.core.library._check(outcome[unsafe_offset=0], "ucall_server_reply_append")

    def reply_end(self, var stream: ReplyStream) raises Error:
        """Ends the body of `stream`, answering at once; the slot `reply_begin` armed becomes final
        once every part was sent. Calls `ucall_server_reply_end`.

        Raises:
            `Error` with `MALFORMED` for a body short of its declared Content-Length, which closes
            the connection after the bytes already sent.
        """
        self._refuse_foreign(stream._identity)
        var arguments = stack_allocation[1, ServerReplyEndArguments]().unsafe_origin_cast[MutAnyOrigin]()
        var handle = _handle_in(stack_allocation[1, Address](), stream._handle)
        arguments[unsafe_offset=0] = ServerReplyEndArguments(
            self.core.handle, handle.unsafe_origin_cast[MutUntrackedOrigin]()
        )
        var status = self.core.library.symbols().server_reply_end(arguments)
        self.core.library._check(Outcome(status, None), "ucall_server_reply_end")

    def release(self, mut request: Request) raises Error:
        """Answers `request` 500 at once, as no reply will, and takes it. Calls `ucall_server_release`.

        Raises:
            `Error` with `UNINITIALIZED` for a request a reply or a stream already took, or
            `CONNECTION_CLOSED` once the peer left.
        """
        self._refuse_foreign(request._identity)
        var status = Status.of(self.core.library.symbols().server_release(self.core.handle, request._handle))
        if status != Status.UNINITIALIZED:
            request._handle = NULL_ADDRESS
        self.core.library._check(Outcome(status.code, None), "ucall_server_release")

    # endregion Replies


# endregion Server

# region Batches


struct PooledBatchEndpoint(ImplicitlyCopyable):
    """A pooled batch endpoint of the server that registered it, whose queue `Server.take_pooled_batch`
    and `Server.take_pooled_batches` drain, one thread at a time."""

    var _handle: Address
    """The `ucall_http_batch_endpoint_t`, alive until the server is freed."""
    var _identity: UInt64
    """The identity of the server that registered it."""

    def __init__(out self, handle: Address, identity: UInt64):
        self._handle = handle
        self._identity = identity


struct LocalBatchEndpoint(ImplicitlyCopyable):
    """A local batch endpoint of the server that registered it, fired by each event loop on its own
    requests, whose counters only `Server.batch_endpoint_statistics` reads."""

    var _handle: Address
    """The `ucall_http_batch_endpoint_t`, alive until the server is freed."""
    var _identity: UInt64
    """The identity of the server that registered it."""

    def __init__(out self, handle: Address, identity: UInt64):
        self._handle = handle
        self._identity = identity


struct Batch(Iterator, Movable, Sized):
    """The requests of one due batch, from every event loop for a pooled endpoint or from one loop
    for a local one, taken by value in arrival order by iterating.

    It views the library's array for the handler's call alone, so the requests it hands out are the
    only handles left; one the handler neither answers nor keeps is answered 504 at the deadline.
    """

    comptime Element = Request
    """What iterating hands out."""

    var _requests: Pointer[Address, ImmUntrackedOrigin]
    """The library's array of request handles, valid for the call."""
    var _count: Int
    """Requests in the batch."""
    var _next: Int
    """The next request iterating hands out."""
    var _identity: UInt64
    """The identity of the server whose endpoint fired."""

    def __init__(out self, requests: Pointer[Address, ImmUntrackedOrigin], count: Int, identity: UInt64):
        self._requests = requests
        self._count = count
        self._next = 0
        self._identity = identity

    def __len__(self) -> Int:
        """Requests not handed out yet."""
        return self._count - self._next

    def __iter__(var self) -> Self:
        """The batch itself, consumed by iterating."""
        return self^

    def __next__(mut self) raises StopIteration -> Request:
        """The next request in arrival order."""
        if self._next == self._count:
            raise StopIteration()
        self._next += 1
        return Request(self._requests[unsafe_offset=self._next - 1], self._identity)


# endregion Batches

# region Requests


@fieldwise_init
struct Peer(ImplicitlyCopyable):
    """Which interface a request arrived on, and who sent it."""

    var network_interface_index: Int
    """The position of its interface among those the server was started with."""
    var static_key: NoiseKey
    """The client's authenticated Noise static key, zeroed on plaintext interfaces."""
    var address: PeerAddress
    """The socket address the connection was accepted from."""


@fieldwise_init
struct RequestPart[origin: Origin](ImplicitlyCopyable):
    """One part of a `multipart/form-data` request body, pointing into the received bytes."""

    var name: Span[Byte, Self.origin]
    """The name its `Content-Disposition` gives."""
    var content_type: Span[Byte, Self.origin]
    """Its `Content-Type`, empty when absent."""
    var data: Span[Byte, Self.origin]
    """Its payload, undecoded."""


struct Request(Movable):
    """A received request: a handle kept anywhere, moved to any thread and dropped freely, which the
    verbs of its `Server` read and answer.

    A reply or `Server.release` takes it, leaving it empty, and a refused reply leaves it with the
    caller; `Server.reply_begin` moves it into a `ReplyStream`. One nobody answers is answered 504
    by its event loop once the reply deadline passed, a stop's drain included. A dropped request
    then holds its slot until the server is freed, and a loop holding too many answers new requests
    503. Its reads point into the received bytes with the request's origin, and every verb refuses
    a request of another server with `INVALID_ARGUMENT` before reading it.
    """

    var _handle: Address
    """The `ucall_received_http_request_t`."""
    var _identity: UInt64
    """The identity of the server that received it."""

    def __init__(out self, handle: Address, identity: UInt64):
        self._handle = handle
        self._identity = identity


struct ReplyStream(Movable):
    """A begun streamed reply, holding the request `Server.reply_begin` moved into it:
    `Server.reply_append` borrows it, and `Server.reply_end` consumes it.

    One dropped unended is cut by its event loop once no part was appended within the reply deadline.
    """

    var _handle: Address
    """The `ucall_received_http_request_t` whose body is open."""
    var _identity: UInt64
    """The identity of the server that received it."""

    def __init__(out self, handle: Address, identity: UInt64):
        self._handle = handle
        self._identity = identity


def _requeue(handle: AnyCoroutine):
    """Hands a suspended coroutine back to the runtime, which resumes it as soon as it can."""
    _async_execute[NoneType](handle, -1)


struct Deferred:
    """The outcome of a reply that may finish after its verb returned, held inline where the event
    loop writes it.

    The caller declares one and hands it to `Server.reply_vectored` or `Server.reply_begin`, which
    arm it in place after waiting for what it held, so it stays where it was declared while
    `DEFERRED`; one slot serves reply after reply. `status` reads `DEFERRED` until the reply is
    final without blocking, `await` yields to the runtime until then, and `wait` blocks until then;
    both raise its failure. Dropping one that is not final waits for it, as does every wait on the
    thread polling its loop, which is the one finishing it, so that thread polls until `status`
    reads final instead.
    """

    var library: Library
    """The loaded library, held so the wait can still reach `ucall_outcome_wait`."""
    var outcome: Outcome
    """The outcome the event loop writes."""
    var symbol: StaticString
    """The entry point the reply went through, passed into its failure."""

    def __init__(out self, server: Server):
        """A final, empty slot for replies of `server`."""
        self.library = server.core.library
        self.outcome = Outcome()
        self.symbol = "ucall_outcome_wait"

    def __deinit__(deinit self):
        """Waits until the reply is final. Calls `ucall_outcome_wait`."""
        _ = self.library.symbols().outcome_wait(self._outcome())
        _ = self.library^

    def _outcome(self) -> Pointer[Outcome, MutAnyOrigin]:
        """The outcome, through the origin the event loop's writes need."""
        return Pointer[Outcome, MutAnyOrigin](unsafe_from_address=Int(Pointer(to=self.outcome)))

    def _arm(mut self, symbol: StaticString) -> Pointer[Outcome, MutAnyOrigin]:
        """Waits for the previous reply, and hands out the outcome for the next one."""
        var outcome = self._outcome()
        _ = self.library.symbols().outcome_wait(outcome)
        outcome[] = Outcome()
        self.symbol = symbol
        return outcome

    def status(self) -> Status:
        """`DEFERRED` until the reply is final, then its final status; never blocks. Calls `ucall_outcome_status`."""
        return Status.of(self.library.symbols().outcome_status(self._outcome()))

    def wait(self) raises Error:
        """Blocks until the reply is final, and raises its failure. Calls `ucall_outcome_wait`.

        Raises:
            `Error` carrying the reply's failure.
        """
        var outcome = self._outcome()
        _ = self.library.symbols().outcome_wait(outcome)
        self.library._check(outcome[], self.symbol)

    @always_inline
    def __await__(self) raises Error:
        """Yields to the runtime until the reply is final, then raises its failure as `wait` does.
        Calls `ucall_outcome_status`."""
        while self.status() == Status.DEFERRED:
            _suspend_async(_requeue)
        self.wait()


struct RequestBodyChunk:
    """One pull of a request body, holding inline the outcome and the view the event loop writes.

    The caller declares one and hands it to `Server.request_body_chunk`, which arms it in place
    after waiting for the previous pull, so it stays where it was declared while `DEFERRED`; one
    slot serves pull after pull. `status` reads `DEFERRED` until the bytes arrived without
    blocking, `await` yields to the runtime until then, and `wait` blocks until then; both hand out
    the bytes, valid until the next pull, or raise the failure. Dropping one that is not final waits
    for it, as does every wait on the thread polling its loop, which is the one finishing it, so
    that thread polls until `status` reads final instead.
    """

    var library: Library
    """The loaded library, held so the wait can still reach `ucall_outcome_wait`."""
    var outcome: Outcome
    """The outcome the event loop writes."""
    var data: BytesView[ImmUntrackedOrigin]
    """The bytes the event loop points at once the outcome is final."""

    def __init__(out self, server: Server):
        """A final, empty slot for pulls of `server`'s requests."""
        self.library = server.core.library
        self.outcome = Outcome()
        self.data = BytesView.empty()

    def __deinit__(deinit self):
        """Waits until the pull is final. Calls `ucall_outcome_wait`."""
        _ = self.library.symbols().outcome_wait(self._outcome())
        _ = self.library^

    def _outcome(self) -> Pointer[Outcome, MutAnyOrigin]:
        """The outcome, through the origin the event loop's writes need."""
        return Pointer[Outcome, MutAnyOrigin](unsafe_from_address=Int(Pointer(to=self.outcome)))

    def _data(self) -> Pointer[BytesView[ImmUntrackedOrigin], MutAnyOrigin]:
        """The view, through the origin the event loop's writes need."""
        return Pointer[BytesView[ImmUntrackedOrigin], MutAnyOrigin](unsafe_from_address=Int(Pointer(to=self.data)))

    def status(self) -> Status:
        """`DEFERRED` until the bytes arrived, then the pull's final status; never blocks.
        Calls `ucall_outcome_status`."""
        return Status.of(self.library.symbols().outcome_status(self._outcome()))

    def wait(ref self) raises Error -> Span[Byte, ImmOrigin(origin_of(self))]:
        """Blocks until the bytes arrived, and hands them out. Calls `ucall_outcome_wait`.

        Raises:
            `Error` with `CONNECTION_CLOSED` for a body cut short, `MALFORMED` for a malformed one,
            or `WOULD_BLOCK` for a pull inside a handler that found nothing.
        """
        var outcome = self._outcome()
        _ = self.library.symbols().outcome_wait(outcome)
        self.library._check(outcome[], "ucall_server_request_body_chunk")
        return self._data()[].span[ImmOrigin(origin_of(self))]()

    @always_inline
    def __await__(ref self) raises Error -> Span[Byte, ImmOrigin(origin_of(self))]:
        """Yields to the runtime until the bytes arrived, then hands them out as `wait` does.
        Calls `ucall_outcome_status`."""
        while self.status() == Status.DEFERRED:
            _suspend_async(_requeue)
        return self.wait()


# endregion Requests

# region Replies


@fieldwise_init
struct FileRange(ImplicitlyCopyable, TrivialRegisterPassable):
    """A byte range of a regular file the caller opened, which queuing switches to unbuffered reads:
    `O_DIRECT` on Linux and FreeBSD, `F_NOCACHE` on macOS, and a reopen of its own on Windows."""

    var file_descriptor: c_int
    """The open file, which the caller owns and UCall never closes, valid until the reply is final."""
    var offset: UInt64
    """The range's first byte."""
    var length: UInt64
    """The range's byte count; zero sends through the end of the file."""


@fieldwise_init
struct ReplyPart[origin: ImmOrigin = ImmUntrackedOrigin](ImplicitlyCopyable, TrivialRegisterPassable):
    """One part of a reply body, `ucall_reply_part_t` in C: bytes copied now, bytes sent in place, or a
    byte range of a file.

    Mojo has no unions, so the union's five words are spelled out, as the ABI lays them for each kind
    on the little-endian targets this binding runs on.

    Parameters:
        origin: The bytes or path a part points into, named so they outlive the reply call.
    """

    var kind: c_int
    """`ucall_reply_part_kind_t`: 0 for bytes, 1 for a file, 2 for a path, 3 for memory."""
    var first: UInt64
    var second: UInt64
    var third: UInt64
    var fourth: UInt64
    var fifth: UInt64

    @staticmethod
    def bytes[bytes_origin: ImmOrigin, //](bytes: Span[Byte, bytes_origin]) -> ReplyPart[bytes_origin]:
        """Bytes in memory, copied before the reply call returns.

        Args:
            bytes: The content.

        Returns:
            The part.
        """
        return ReplyPart[bytes_origin](c_int(0), UInt64(Int(bytes.unsafe_ptr())), UInt64(len(bytes)), 0, 0, 0)

    @staticmethod
    def memory[memory_origin: ImmOrigin, //](bytes: Span[Byte, memory_origin]) -> ReplyPart[memory_origin]:
        """Bytes the event loop sends in place after the call returns, without copying where the kernel
        allows; under Noise they are sealed into the loop's own records before the call returns.

        The origin keeps `bytes` alive only through the reply call, while the kernel may read them until
        the reply is final, so the caller keeps them alive and unchanged until the `Deferred` that
        `reply_vectored` or `reply_begin` armed is final.

        Args:
            bytes: The content.

        Returns:
            The part.
        """
        return ReplyPart[memory_origin](c_int(3), UInt64(Int(bytes.unsafe_ptr())), UInt64(len(bytes)), 0, 0, 0)

    @staticmethod
    def file[part_origin: ImmOrigin = ImmUntrackedOrigin](range: FileRange) -> ReplyPart[part_origin]:
        """A range of a caller's file, which the event loop reads unbuffered after the call returns.

        Parameters:
            part_origin: The origin of the parts it shares an array with.

        Args:
            range: The file and the range.

        Returns:
            The part.
        """
        return ReplyPart[part_origin](c_int(1), UInt64(UInt32(range.file_descriptor)), range.offset, range.length, 0, 0)

    @staticmethod
    def path[
        path_origin: ImmOrigin, //
    ](directory: Int, relative_path: StringSlice[path_origin], offset: UInt64 = 0, length: UInt64 = 0) -> ReplyPart[
        path_origin
    ]:
        """A range of a file beneath one of the interface's reply directories, opened by the event loop.

        Args:
            directory: The position of the directory among the interface's reply directories.
            relative_path: The file beneath it, copied before the call returns.
            offset: The range's first byte.
            length: The range's byte count; zero sends through the end of the file.

        Returns:
            The part.
        """
        return ReplyPart[path_origin](
            c_int(2),
            UInt64(directory),
            UInt64(Int(relative_path.unsafe_ptr())),
            UInt64(relative_path.byte_length()),
            offset,
            length,
        )


# endregion Replies
