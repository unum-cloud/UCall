"""Native HTTP and Noise networking with caller-owned polling and request batching.

A `Server` answers on one or more `Interface`s, and a `Client` calls other servers. Neither
starts a thread: the application polls each event loop with `Server.take_calls`, drains each
`PooledBatchEndpoint` with `Server.take_pooled_batches`, and drives each `Client` from the
thread that made it. Handlers registered with `Server.get` and its siblings bind typed
parameters from the path, the query and a JSON body, and what they return becomes the reply.

Example:
  >>> import concurrent.futures, ucall
  >>> server = ucall.Server(ucall.Interface("127.0.0.1:0"))
  >>> @server.get("/sum")
  ... def sum(a: int, b: int):
  ...     return a + b
  >>> with concurrent.futures.ThreadPoolExecutor(max_workers=server.event_loops) as pool:
  ...     polling = [pool.submit(server.take_calls, loop) for loop in range(server.event_loops)]
  ...     client = ucall.Client(max_concurrent_connections=1)
  ...     print(bytes(client.get(f"http://{server.addresses[0]}/sum?a=1&b=2").body))
  ...     server.stop()
  b'3'

File: python/ucall/lib.pyi
Author: Ash Vardanian
Date: October 25, 2026
"""

import builtins
import enum
import os
import socket
from collections.abc import AsyncIterator, Awaitable, Buffer, Callable, Generator, Iterator, Sequence
from ipaddress import IPv4Address, IPv6Address
from types import TracebackType
from typing import Any, Final, Self, TypeVar, overload

F = TypeVar("F", bound=Callable[..., object])

__version__: Final[str]
DEFAULT_ADDRESS: Final[str]
"""The address a `Server` without interfaces answers on, "127.0.0.1:8545"."""

def generate_noise_keypair() -> tuple[bytes, bytes]:
    """Draws a fresh Noise identity from the operating system's entropy.

    Returns:
      tuple[bytes, bytes]: The 32-byte private key, for `Interface` and `Client`, and
        the 32-byte public key that peer authorizers compare.

    Raises:
      Error: The operating system refused the entropy.

    Example:
      >>> private_key, public_key = ucall.generate_noise_keypair()
      >>> len(private_key), len(public_key)
      (32, 32)
    """

def derive_noise_public_key(private_key: bytes, /) -> bytes:
    """Recovers the public half of a stored Noise private key.

    Args:
      private_key (bytes): The 32-byte private key.

    Returns:
      bytes: The 32-byte public key, as a peer authorizer on the other side sees it.

    Raises:
      ValueError: `private_key` is not 32 bytes long.

    Example:
      >>> private_key, public_key = ucall.generate_noise_keypair()
      >>> ucall.derive_noise_public_key(private_key) == public_key
      True
    """

def version() -> str:
    """Calls `ucall_version_name`, the linked library's version, candidate suffix included.

    Example:
      >>> ucall.version()
      '1.0.0-rc.1'
    """

class Status(enum.IntEnum):
    """The outcome of a verb, which `Error.status` and `Completed.status` hold.

    Example:
      >>> ucall.Status.CONTENDED.name
      'CONTENDED'
    """

    SUCCESS = 0
    DEFERRED = 1
    OUT_OF_MEMORY = 2
    IO = 7
    MALFORMED = 9
    INTERNAL = 10
    OVERFLOW = 11
    UNINITIALIZED = 12
    CONTENDED = 14
    UNSUPPORTED = 16
    INVALID_ARGUMENT = 17
    NOT_FOUND = 18
    ALREADY_EXISTS = 19
    CONNECTION_FAILED = 20
    CONNECTION_CLOSED = 21
    TIMEOUT = 22
    HANDSHAKE_FAILED = 23
    PEER_REJECTED = 24
    WOULD_BLOCK = 25

class Backend(enum.IntEnum):
    """An I/O implementation for `Server` and `Client`; `AUTOMATIC` picks the best one available.

    Example:
      >>> ucall.Server(ucall.Interface("127.0.0.1:0"), backend=ucall.Backend.POSIX).backend
      <Backend.POSIX: 1>
    """

    AUTOMATIC = 0
    POSIX = 1
    LINUX_EPOLLAIO = 2
    LINUX_URING612 = 3
    LINUX_URING618 = 4
    BSD_KQUEUE = 5
    WINDOWS_IOCP = 6
    WINDOWS_RIO = 7

class CPUClass(enum.IntEnum):
    """A bundle of CPU kernels for `Server` and `Client`, named as a ceiling; `None` sets none.

    Example:
      >>> server = ucall.Server(ucall.Interface("127.0.0.1:0"), cpu_class_ceiling=ucall.CPUClass.SERIAL)
      >>> server.cpu_class_ceiling
      <CPUClass.SERIAL: 1>
    """

    SERIAL = 1
    MONOVERSIONED = 2
    INTEL_HASWELL = 3
    INTEL_SKYLAKE = 5
    INTEL_ICELAKE = 6
    INTEL_ALDER = 11
    AWS_G2 = 12
    APPLE_M4 = 14
    AWS_G5 = 15
    ALIBABA_C930 = 17
    IBM_POWER10 = 18

class Security(enum.IntEnum):
    """Transport encryption of an `Interface` or a client call: plaintext or a Noise pattern.

    Example:
      >>> ucall.Security["NOISE_XX"]
      <Security.NOISE_XX: 1>
    """

    NONE = 0
    NOISE_XX = 1
    NOISE_IK = 2
    NOISE_KK = 3

class KeyExchange(enum.IntEnum):
    """The key exchange of a Noise handshake, which both sides must match. The default,
    `X25519_MLKEM768`, keeps recorded traffic private unless both X25519 and ML-KEM-768
    break; `X25519` alone speaks to standard Noise peers.

    Example:
      >>> ucall.KeyExchange["X25519"]
      <KeyExchange.X25519: 1>
    """

    X25519_MLKEM768 = 0
    X25519 = 1

class SendPolicy(enum.IntEnum):
    """How an `Interface` sends replies of a page or more: copied to peers on this host, whose
    delivery copies anyway, and pinned for the rest, or pinned or copied for every peer.

    Example:
      >>> ucall.Interface("127.0.0.1:0", send_policy=ucall.SendPolicy.ZERO_COPY).send_policy
      <SendPolicy.ZERO_COPY: 1>
    """

    AUTOMATIC = 0
    ZERO_COPY = 1
    COPYING = 2

class Verb(enum.IntEnum):
    """An HTTP method; `ANY` registers an endpoint for every method and never arrives itself.

    Example:
      >>> ucall.Verb.POST == 2
      True
    """

    UNKNOWN = 0
    GET = 1
    POST = 2
    PUT = 3
    DELETE = 4
    PATCH = 5
    HEAD = 6
    OPTIONS = 7
    ANY = 8

class BodyDelivery(enum.IntEnum):
    """When a body is handed over: once it is buffered, or at headers time with the body pulled
    through `Server.request_body_chunks` on a server and `Client.response_body_chunks` on a
    client.

    Example:
      >>> @server.post("/upload", body_delivery=ucall.BodyDelivery.STREAMED)
      ... def upload(server: ucall.Server, request: ucall.Request):
      ...     uploads.put_nowait(request)  # a coroutine pulls and replies between rounds
    """

    BUFFERED = 0
    STREAMED = 1

class LogLevel(enum.IntEnum):
    """The severity of a line the `Server` log callback receives, from the most verbose up.

    Example:
      >>> ucall.LogLevel.WARNING > ucall.LogLevel.INFO
      True
    """

    DEBUG = 0
    INFO = 1
    WARNING = 2
    ERROR = 3
    FATAL = 4

class LogFormat(enum.IntEnum):
    """How the library spells a log line: as human-readable fields, or as one JSON object.

    Example:
      >>> ucall.LogFormat.JSON
      <LogFormat.JSON: 1>
    """

    HUMAN = 0
    JSON = 1

class Error(RuntimeError):
    """A failed verb, raised with the `Status` it reported and a static detail.

    Each failing status raises its own subclass, like `ConnectionFailedError`,
    which derives the built-in naming the same fault, here `ConnectionError`.

    Args:
      status (Status): The failure, such as `Status.CONTENDED`.
      message (str): The detail of the failure, or the status name without one.

    Example:
      >>> error = ucall.Error(ucall.Status.TIMEOUT, "no reply")
      >>> error.status, error.message, str(error)
      (<Status.TIMEOUT: 22>, 'no reply', 'TIMEOUT: no reply')
    """
    def __init__(self, status: Status, message: str, /) -> None: ...
    @property
    def status(self) -> Status:
        """The `Status` of the failure."""
    @property
    def message(self) -> str:
        """The detail of the failure."""

class OutOfMemoryError(Error, MemoryError):
    """An allocation could not be satisfied."""

class InputOutputError(Error, OSError):
    """A file or socket could not be opened, read, written, or closed."""

class MalformedError(Error, ValueError):
    """The peer sent bytes that do not decode as the expected protocol."""

class InternalError(Error):
    """The library violated its contract, which points at a defect."""

class CapacityOverflowError(Error, OverflowError):
    """A requested size exceeds the representable range."""

class UninitializedError(Error):
    """The call needs a handle that was never initialized."""

class ContendedError(Error, BufferError):
    """The call was refused rather than waited for, like a submission to a full client."""

class UnsupportedError(Error, NotImplementedError):
    """The build, backend, or machine does not implement the requested feature."""

class InvalidArgumentError(Error, ValueError):
    """An argument is missing, out of range, or contradicts another argument."""

class NotFoundError(Error, KeyError):
    """The requested endpoint, header, parameter, or file does not exist."""

class AlreadyExistsError(Error, ValueError):
    """An endpoint with the same template and verb is already registered."""

class ConnectionFailedError(Error, ConnectionError):
    """DNS lookup or connection establishment failed."""

class ConnectionClosedError(Error, ConnectionError):
    """The connection closed before the exchange completed."""

class TimeoutError(Error, builtins.TimeoutError):
    """The exchange did not finish within its deadline."""

class HandshakeFailedError(Error):
    """The Noise handshake failed to authenticate or agree on keys."""

class PeerRejectedError(Error):
    """The peer authorizer declined the authenticated static key."""

class WouldBlockError(Error, BlockingIOError):
    """Nothing was ready, like a body pull on the polling thread before any bytes arrived."""

class Interface:
    """One address a server answers on, with the security and admission of what arrives there.

    Args:
      address (str): The "host:port" to listen on; port 0 takes a free one, which
        `Server.addresses` reports. Required unless `descriptor` is given.
      descriptor (int | socket.socket, optional): A listening stream socket to accept on
        instead, such as an AF_UNIX one; the server accepts on duplicates and never closes it.
      device_name (str, optional): A network device to pin the socket to, such as "eth0";
        None binds by address alone.
      security (Security, optional): Encryption of accepted connections. Defaults to
        `Security.NONE`.
      noise_private_key (bytes, optional): The 32-byte Noise identity, required under Noise.
      peer_authorizer (Callable[[bytes], bool], optional): Admits a Noise peer by its 32-byte
        static key, required under `Security.NOISE_XX`; None admits every peer.
      noise_peer_key (bytes, optional): The one caller's 32-byte static public key, required
        under `Security.NOISE_KK`.
      noise_pre_shared_key (bytes, optional): A 32-byte secret every client also holds, mixed
        first into each handshake; refused under `Security.NONE`, and never read back.
      key_exchange (KeyExchange, optional): The Noise key exchange, which clients must match.
        Defaults to `KeyExchange.X25519_MLKEM768`.
      event_loops (int, optional): Loops accepting here; 0 takes one for an address and one per
        receive queue for a device.
      max_concurrent_connections (int, optional): Connections open at once. Defaults to 1024.
      max_pipelined_requests (int, optional): Requests one connection holds before the server
        stops reading from it; 0 means one.
      max_request_bytes (int, optional): The largest request head and buffered body, past which
        the reply is 413; 0 takes the largest receive buffer the kernel grants a socket.
      reply_directories (Sequence[str | bytes | os.PathLike], optional): The directories a
        `Path` part names by position, each opened once by the server.
      send_policy (SendPolicy, optional): How replies of a page or more leave. Defaults to
        `SendPolicy.AUTOMATIC`, copying to peers on this host and pinning for the rest.

    Raises:
      TypeError: An argument of the wrong type.
      ValueError: A key other than 32 bytes long.

    Example:
      >>> interface = ucall.Interface("127.0.0.1:0", max_concurrent_connections=64,
      ...     max_pipelined_requests=16)
      >>> interface.max_concurrent_connections, interface.security
      (64, <Security.NONE: 0>)
    """
    def __new__(
        cls,
        address: str = "",
        /,
        *,
        descriptor: int | socket.socket | None = None,
        device_name: str | None = None,
        security: Security = Security.NONE,
        noise_private_key: bytes | None = None,
        peer_authorizer: Callable[[bytes], bool] | None = None,
        noise_peer_key: bytes | None = None,
        noise_pre_shared_key: bytes | None = None,
        key_exchange: KeyExchange = KeyExchange.X25519_MLKEM768,
        event_loops: int = 0,
        max_concurrent_connections: int = 1024,
        max_pipelined_requests: int = 0,
        max_request_bytes: int = 0,
        reply_directories: Sequence[str | bytes | os.PathLike[str] | os.PathLike[bytes]] = (),
        send_policy: SendPolicy = SendPolicy.AUTOMATIC,
    ) -> Interface: ...
    @property
    def address(self) -> str:
        """The "host:port" to listen on."""
    @property
    def device_name(self) -> str | None:
        """The pinned device, or None."""
    @property
    def security(self) -> Security:
        """Encryption of accepted connections."""
    @property
    def key_exchange(self) -> KeyExchange:
        """The key exchange of Noise handshakes."""
    @property
    def send_policy(self) -> SendPolicy:
        """How replies of a page or more leave."""
    @property
    def noise_private_key(self) -> bytes | None:
        """The 32-byte Noise identity, or None."""
    @property
    def peer_authorizer(self) -> Callable[[bytes], bool] | None:
        """The Noise peer vetting, or None."""
    @property
    def event_loops(self) -> int:
        """Requested loops; 0 chooses."""
    @property
    def max_concurrent_connections(self) -> int:
        """Connections open at once."""
    @property
    def max_pipelined_requests(self) -> int:
        """Requests one connection holds at once; 0 means one."""
    @property
    def noise_peer_key(self) -> bytes | None:
        """The 32-byte static key KK expects, or None."""
    @property
    def max_request_bytes(self) -> int:
        """The largest request head and buffered body; 0 takes the kernel's receive buffer."""
    @property
    def reply_directories(self) -> tuple[str | bytes, ...]:
        """The directories `Path` parts name by position."""

class Metrics:
    """Where a `Server` sends StatsD datagrams, each event loop on its own schedule.

    Args:
      address (str | bytes): The StatsD UDP endpoint, "host:port".
      sample_rate (float, optional): The fraction of finished requests whose latency is
        reported, in (0, 1]; 0 takes 1.
      prefix (str | bytes, optional): The metric name prefix; empty takes "ucall".
      tags (Sequence[str | bytes], optional): Global "key:value" tags.
      interval_microseconds (int, optional): Microseconds between datagrams; 0 takes one second.

    Example:
      >>> metrics = ucall.Metrics("127.0.0.1:8125", tags=("service:inference",))
      >>> server = ucall.Server(ucall.Interface("127.0.0.1:0"), metrics=metrics)
    """
    def __new__(
        cls,
        address: str | bytes,
        sample_rate: float = 0.0,
        prefix: str | bytes | None = None,
        tags: Sequence[str | bytes] = (),
        interval_microseconds: int = 0,
    ) -> Metrics: ...
    @property
    def address(self) -> str | bytes:
        """The StatsD "host:port"."""
    @property
    def sample_rate(self) -> float:
        """Latencies reported; 0 takes 1."""
    @property
    def prefix(self) -> str | bytes | None:
        """The metric name prefix, or None for "ucall"."""
    @property
    def tags(self) -> tuple[str | bytes, ...]:
        """Global "key:value" tags."""
    @property
    def interval_microseconds(self) -> int:
        """Microseconds between datagrams."""

class Request:
    """One received HTTP request: a handle the `Server` verbs read and answer.

    A handler taking `(server, request)`, the second annotated `Request`, receives it on the
    polling thread, and may keep it anywhere to answer later from any thread, once. Every verb
    checks that its server received the request first. Dropping one does nothing: its event loop
    answers it 504 once the server's `reply_timeout_microseconds` passed, and the server's stop
    answers every one still held. A dropped request then holds its slot until the server is
    freed, and a loop holding too many answers new requests 503.

    Example:
      >>> @server.put("/echo/{name}")
      ... def echo(server: ucall.Server, request: ucall.Request):
      ...     greeting = f"{server.request_verb(request).name} "
      ...     greeting += server.request_path_parameter(request, "name")
      ...     server.reply_content(request, server.request_body(request),
      ...                          headers=(f"x-greeting: {greeting}",))
    """

class RequestPart:
    """One part of a `multipart/form-data` request body, from `Server.request_parts`.

    `data` views the received bytes without a copy, so the request refuses its reply until every
    such view is gone, as it does for views over its body.

    Example:
      >>> @server.post("/upload")
      ... def upload(server: ucall.Server, request: ucall.Request):
      ...     return {part.name: len(part.data) for part in server.request_parts(request)}
    """
    @property
    def name(self) -> str:
        """The name from Content-Disposition."""
    @property
    def content_type(self) -> str:
        """The part's Content-Type, empty if absent."""
    @property
    def data(self) -> memoryview:
        """A read-only memoryview of the payload, which refuses the request's reply while alive."""

class File:
    """A byte range of a file the caller opened, as one part of `Server.reply_vectored`.

    The event loop reads it unbuffered after the call returns, so the reply defers, and the
    `Deferred` keeps this part, and through it a file object, alive until it is final. UCall
    never closes the descriptor.

    Args:
      descriptor (int | HasFileno): A regular file, or an object whose `fileno()` answers one.
        Queuing the part switches the shared open file description to unbuffered, blocking
        reads: `O_DIRECT` on Linux and FreeBSD, `F_NOCACHE` on macOS; Windows reopens it.
      offset (int, optional): The range's first byte. Defaults to 0.
      length (int, optional): The range's byte count; 0 sends through the end of the file.

    Example:
      >>> part = ucall.File(os.open("/srv/videos/intro.mp4", os.O_RDONLY))
    """
    def __new__(cls, descriptor: Any, offset: int = 0, length: int = 0) -> File: ...
    @property
    def descriptor(self) -> Any:
        """The descriptor or its file object."""
    @property
    def offset(self) -> int:
        """The range's first byte."""
    @property
    def length(self) -> int:
        """The range's bytes; 0 runs to the end."""

class Memory:
    """A buffer the event loop sends in place, as one part of `Server.reply_vectored` or
    `Server.reply_append`.

    In plaintext the loop sends from the buffer after the call returns, without copying where
    the kernel allows, so the reply defers, and the `Deferred` keeps this part, and through it
    the buffer's owner, alive until it is final; the owner cannot resize meanwhile, and its
    bytes must stay unchanged. Under Noise the call copies them to seal.

    Args:
      buffer (Buffer): The bytes, such as `bytes`, a `memoryview` or a NumPy array.

    Example:
      >>> part = ucall.Memory(weights)
    """
    def __new__(cls, buffer: Buffer) -> Memory: ...
    @property
    def buffer(self) -> Any:
        """The object owning the bytes."""
    @property
    def nbytes(self) -> int:
        """The bytes the part sends."""

class Path:
    """A byte range of a file beneath a reply directory, as one part of `reply_vectored`.

    The event loop opens it unbuffered beneath the directory and closes it once sent, so the
    reply defers. Absolute paths, ".." and any resolution leaving the directory are refused.

    Args:
      directory (int): A position in the `reply_directories` of the interface the request
        arrived on.
      path (str | bytes | os.PathLike): The file beneath that directory.
      offset (int, optional): The range's first byte. Defaults to 0.
      length (int, optional): The range's byte count; 0 sends through the end of the file.

    Example:
      >>> part = ucall.Path(0, "intro.mp4", offset=1 << 20)
    """
    def __new__(
        cls,
        directory: int,
        path: str | bytes | os.PathLike[str] | os.PathLike[bytes],
        offset: int = 0,
        length: int = 0,
    ) -> Path: ...
    @property
    def directory(self) -> int:
        """The position of the reply directory."""
    @property
    def path(self) -> str | bytes:
        """The file beneath the directory."""
    @property
    def offset(self) -> int:
        """The range's first byte."""
    @property
    def length(self) -> int:
        """The range's bytes; 0 runs to the end."""

class Deferred(Awaitable[None]):
    r"""A reply's outcome, from `Server.reply_vectored` or `Server.reply_begin`.

    It keeps the `Memory` and `File` parts the loop reads alive until the outcome is final.
    `await` it in a coroutine running between polling rounds, or call `wait()` off the polling
    thread; released unfinished, it waits, so never drop a pending one inside a handler.

    Example:
      >>> sent = server.reply_vectored(request, [b"--frame\r\n", ucall.Path(0, "intro.mp4")])
      >>> await sent  # or, off the polling thread: sent.wait()
    """
    @property
    def status(self) -> Status:
        """The reply's outcome, read without waiting.

        `Status.DEFERRED` while parts still send, then the final one.

        Example:
          >>> deferred.status in [ucall.Status.DEFERRED, ucall.Status.SUCCESS]
          True
        """
    def wait(self) -> None:
        """Blocks until every part is sent, without the interpreter lock.

        Raises:
          Error: The reply failed, such as `Status.NOT_FOUND` for a missing file, which answered
            404, or `Status.CONNECTION_CLOSED` for a peer that left.

        Example:
          >>> deferred.wait()
        """
    def __await__(self) -> Generator[Any]: ...

class ReplyStream(Awaitable[None]):
    r"""An open streamed reply, from `Server.reply_begin`, holding the request the begin moved in.

    `Server.reply_append` borrows it and `Server.reply_end` consumes it. Its `status`, `wait()`
    and `await` read the stream's outcome as a `Deferred`'s do, final once the last part is sent
    after `reply_end`, or once a cut, the reply deadline or a stop ended it; it keeps the appended
    `Memory` and `File` parts alive until then.

    Example:
      >>> stream = server.reply_begin(request, headers=("content-type: text/event-stream",))
      >>> server.reply_append(stream, [b"data: 1\n\n"])
      >>> server.reply_end(stream)
      >>> await stream  # or, off the polling thread: stream.wait()
    """
    @property
    def status(self) -> Status:
        """The reply's outcome, read without waiting.

        `Status.DEFERRED` while parts still send, then the final one.
        """
    def wait(self) -> None:
        """Blocks until every part is sent, without the interpreter lock.

        Raises:
          Error: The reply failed, such as `Status.NOT_FOUND` for a missing file, which answered
            404, or `Status.CONNECTION_CLOSED` for a peer that left.
        """
    def __await__(self) -> Generator[Any]: ...


class BodyChunks(Iterator[memoryview], AsyncIterator[memoryview]):
    """The iterator `Server.request_body_chunks` returns, yielding memoryviews of the body.

    `async for` returns a chunk already decoded at once and polls for one still arriving between
    the running loop's other tasks; `for` waits on the calling thread.

    Example:
      >>> async for chunk in server.request_body_chunks(request):
      ...     digest.update(chunk)
    """
    def __iter__(self) -> BodyChunks: ...
    def __next__(self) -> memoryview: ...
    def __aiter__(self) -> BodyChunks: ...
    def __anext__(self) -> Awaitable[memoryview]: ...

class PooledBatchEndpoint:
    """One pooled batching route of a server, drained by one application thread.

    Requests matching it from every event loop share one queue, which `Server.take_pooled_batch`
    and `Server.take_pooled_batches` hand to `handler(server, requests)` once enough arrived or the
    oldest waited long enough. The handler runs on the draining thread and replies to each
    request, in any order.

    Example:
      >>> @server.add_http_pooled_batch_endpoint("/infer", ucall.Verb.POST, min_size=8, max_size=64)
      ... def infer(server: ucall.Server, requests: list[ucall.Request]):
      ...     for request in requests:
      ...         server.reply_content(request, bytes(server.request_body(request)))
      >>> infer in server.pooled_batch_endpoints
      True
    """
    @property
    def handler(self) -> Callable[[Server, list[Request]], object]:
        """The function handed each batch."""

class LocalBatchEndpoint:
    """One local batching route of a server, which each event loop fires on its own requests.

    The handler runs inside `take_call` or `take_calls` on the loop that collected the batch, so no
    thread drains the endpoint and its batches mix no two loops; the handler must not take calls.

    Example:
      >>> @server.add_http_local_batch_endpoint("/infer", ucall.Verb.POST, min_size=8, max_size=64)
      ... def infer(server: ucall.Server, requests: list[ucall.Request]):
      ...     for request in requests:
      ...         server.reply_content(request, bytes(server.request_body(request)))
      >>> infer in server.pooled_batch_endpoints
      False
    """
    @property
    def handler(self) -> Callable[[Server, list[Request]], object]:
        """The function handed each batch."""

class Server:
    """An HTTP server over one or more interfaces, polled by threads the application starts.

    It starts no threads: each event loop needs one owner calling `take_calls`, and each pooled
    batch endpoint one calling `take_pooled_batches`, as one `ThreadPoolExecutor` worker each,
    while `run` serves the simplest server on the calling thread. Register every endpoint before
    the first loop opens. Its verbs read and answer the `Request` handles it hands out.

    A subclass that defines `__del__` calls `super().__del__()`, which closes the server before
    a collected cycle clears the endpoints, interfaces and log it calls into.

    Args:
      *interfaces (Interface): Where to answer; none answers on `DEFAULT_ADDRESS`.
      backend (Backend, optional): The I/O implementation. Defaults to `Backend.AUTOMATIC`.
      cpu_class_ceiling (CPUClass, optional): The newest CPU kernels to use; the newest compiled
        class fitting both it and this machine runs. None sets no ceiling.
      log (Callable[[LogLevel, str], object], optional): Receives every line the server writes,
        on whichever thread wrote it, holding the interpreter lock; None writes nothing.
      log_level (LogLevel, optional): The least severe line `log` receives. Defaults to DEBUG.
      log_format (LogFormat, optional): How lines are spelled. Defaults to `LogFormat.HUMAN`.
      metrics (Metrics, optional): Where to send StatsD datagrams; None sends none.
      reply_timeout_microseconds (int, optional): How long a request may stay unreplied before its
        event loop answers it 504 itself; 0 takes 30 seconds.

    Raises:
      Error: An interface that cannot be bound, such as an address in use, or a reply directory
        that cannot be opened.

    Example:
      >>> server = ucall.Server(ucall.Interface("127.0.0.1:0"), backend=ucall.Backend.POSIX)
      >>> server.event_loops, server.backend
      (1, <Backend.POSIX: 1>)
    """
    def __new__(
        cls,
        *interfaces: Interface,
        backend: Backend = Backend.AUTOMATIC,
        cpu_class_ceiling: CPUClass | None = None,
        log: Callable[[LogLevel, str], object] | None = None,
        log_level: LogLevel = LogLevel.DEBUG,
        log_format: LogFormat = LogFormat.HUMAN,
        metrics: Metrics | None = None,
        reply_timeout_microseconds: int = 0,
    ) -> Server: ...
    @property
    def event_loops(self) -> int:
        """Resolved loops, each needing one polling thread."""
    @property
    def backend(self) -> Backend:
        """The I/O implementation initialization chose."""
    @property
    def cpu_class_ceiling(self) -> CPUClass | None:
        """The CPU kernels initialization chose under the ceiling."""
    @property
    def addresses(self) -> tuple[str, ...]:
        """The resolved "host:port" of each interface."""
    @property
    def memory_domains(self) -> tuple[int, ...]:
        """The NUMA node each interface's device is tied to, or -1; init and poll from threads there."""
    @property
    def pooled_batch_endpoints(self) -> tuple[PooledBatchEndpoint, ...]:
        """Pooled batch endpoints, each needing a draining owner."""
    @overload
    def add_http_endpoint(
        self,
        path: str | bytes,
        verb: Verb,
        handler: F,
        /,
        *,
        body_delivery: BodyDelivery = BodyDelivery.BUFFERED,
    ) -> F: ...
    @overload
    def add_http_endpoint(
        self,
        path: str | bytes,
        verb: Verb,
        /,
        *,
        body_delivery: BodyDelivery = BodyDelivery.BUFFERED,
    ) -> Callable[[F], F]: ...
    def add_http_endpoint(
        self,
        path: str | bytes,
        verb: Verb,
        handler: F | None = None,
        /,
        *,
        body_delivery: BodyDelivery = BodyDelivery.BUFFERED,
    ) -> F | Callable[[F], F]:
        """Routes `verb` requests matching the URI template `path` to `handler`, on the polling thread.

        A handler taking `(server, request)`, the second annotated `Request`, receives the request,
        which it may answer later from any thread through the server, and what it returns other than
        None is the reply. Any other handler's parameters, annotated `str`, `int`, `float`, `bool` or
        `bytes` or left bare, bind by name from a path placeholder, then the query, then a JSON object
        body, then their defaults; a missing or malformed value answers 400, and None returned answers
        204. Returned bytes-like objects reply as binary, `str` as UTF-8 text, and anything else as
        JSON. An exception answers 500.

        Args:
          path (str): A URI template such as `/users/{name}` or `/files/{*path}`.
          verb (Verb): The method to answer; `Verb.ANY` answers every one.
          handler (Callable, optional): The function to route to; omitted, the call returns a
            decorator registering the function it decorates.
          body_delivery (BodyDelivery, optional): `BodyDelivery.STREAMED` runs the handler once the
            headers arrived, its body pulled through `request_body_chunks`. Defaults to buffered.

        Returns:
          Callable: `handler` itself, or the decorator without one.

        Raises:
          TypeError: A parameter that cannot bind, such as `*args` or one annotated `list`.
          Error: A duplicate route or an invalid template.

        Example:
          >>> def scale(value: float, factor: float = 2.0):
          ...     return value * factor
          >>> server.add_http_endpoint("/scale/{value}", ucall.Verb.GET, scale) is scale
          True
        """
    @overload
    def add_http_pooled_batch_endpoint(
        self,
        path: str | bytes,
        verb: Verb,
        handler: Callable[[Server, list[Request]], object],
        /,
        min_size: int = 0,
        max_size: int = 0,
        max_latency_microseconds: int = 0,
    ) -> PooledBatchEndpoint: ...
    @overload
    def add_http_pooled_batch_endpoint(
        self,
        path: str | bytes,
        verb: Verb,
        /,
        *,
        min_size: int = 0,
        max_size: int = 0,
        max_latency_microseconds: int = 0,
    ) -> Callable[[Callable[[Server, list[Request]], object]], PooledBatchEndpoint]: ...
    def add_http_pooled_batch_endpoint(
        self,
        path: str | bytes,
        verb: Verb,
        handler: Callable[[Server, list[Request]], object] | None = None,
        /,
        min_size: int = 0,
        max_size: int = 0,
        max_latency_microseconds: int = 0,
    ) -> PooledBatchEndpoint | Callable[[Callable[[Server, list[Request]], object]], PooledBatchEndpoint]:
        """Queues matching requests from every event loop for `handler(server, requests)`, in batches.

        A batch is due once `min_size` requests arrived, `max_size` are queued, or the oldest waited
        `max_latency_microseconds`. The handler runs on the thread draining the returned endpoint with
        `take_pooled_batch` or `take_pooled_batches`, and replies to each request.

        Args:
          path (str): A URI template such as "/infer".
          verb (Verb): The method to answer; `Verb.ANY` answers every one.
          handler (Callable[[Server, list[Request]], object], optional): The function handed each
            batch; omitted, the call returns a decorator registering the function it decorates.
          min_size (int, optional): Requests that make a batch due at once; 0 means 1.
          max_size (int, optional): Requests one batch holds at most; 0 means 32.
          max_latency_microseconds (int, optional): The longest the oldest request waits for a batch to
            fill, in microseconds; 0 means 10 ms.

        Returns:
          PooledBatchEndpoint: The endpoint to drain, or the decorator returning it.

        Raises:
          Error: A duplicate route or an invalid template.

        Example:
          >>> endpoint = server.add_http_pooled_batch_endpoint("/sizes", ucall.Verb.POST,
          ...                                                  lambda server, requests: None, 4)
          >>> endpoint in server.pooled_batch_endpoints
          True
        """
    @overload
    def add_http_local_batch_endpoint(
        self,
        path: str | bytes,
        verb: Verb,
        handler: Callable[[Server, list[Request]], object],
        /,
        min_size: int = 0,
        max_size: int = 0,
        max_latency_microseconds: int = 0,
    ) -> LocalBatchEndpoint: ...
    @overload
    def add_http_local_batch_endpoint(
        self,
        path: str | bytes,
        verb: Verb,
        /,
        *,
        min_size: int = 0,
        max_size: int = 0,
        max_latency_microseconds: int = 0,
    ) -> Callable[[Callable[[Server, list[Request]], object]], LocalBatchEndpoint]: ...
    def add_http_local_batch_endpoint(
        self,
        path: str | bytes,
        verb: Verb,
        handler: Callable[[Server, list[Request]], object] | None = None,
        /,
        min_size: int = 0,
        max_size: int = 0,
        max_latency_microseconds: int = 0,
    ) -> LocalBatchEndpoint | Callable[[Callable[[Server, list[Request]], object]], LocalBatchEndpoint]:
        """Batches matching requests on each event loop apart for `handler(server, requests)`.

        Takes the bounds of `add_http_pooled_batch_endpoint`, but each event loop runs the handler on
        its own requests inside `take_call` or `take_calls`, so nothing drains the endpoint, its
        batches mix no two loops, and the handler must not take calls.

        Returns:
          LocalBatchEndpoint: The endpoint to count, or the decorator returning it.

        Raises:
          Error: A duplicate route or an invalid template.

        Example:
          >>> endpoint = server.add_http_local_batch_endpoint("/sizes", ucall.Verb.POST,
          ...                                                 lambda server, requests: None, 4)
          >>> endpoint in server.pooled_batch_endpoints
          False
        """
    def get(self, path: str | bytes, /, *, body_delivery: BodyDelivery = BodyDelivery.BUFFERED) -> Callable[[F], F]:
        """Registers the decorated function for GET requests matching the URI template `path`.

        Args:
          path (str): A URI template such as "/users/{name}".
          body_delivery (BodyDelivery, optional): When the handler runs, as `add_http_endpoint` takes it.

        Returns:
          Callable[[F], F]: A decorator calling `add_http_endpoint`, returning the function.

        Example:
          >>> @server.get("/users/{name}")
          ... def user(name: str, verbose: bool = False):
          ...     return {"name": name, "verbose": verbose}
        """
    def post(self, path: str | bytes, /, *, body_delivery: BodyDelivery = BodyDelivery.BUFFERED) -> Callable[[F], F]:
        """Registers the decorated function for POST requests matching the URI template `path`.

        Args:
          path (str): A URI template such as "/sum".
          body_delivery (BodyDelivery, optional): When the handler runs, as `add_http_endpoint` takes it.

        Returns:
          Callable[[F], F]: A decorator calling `add_http_endpoint`, returning the function.

        Example:
          >>> @server.post("/sum")
          ... def sum(a: int, b: float = 0.5):
          ...     return a + b
        """
    def put(self, path: str | bytes, /, *, body_delivery: BodyDelivery = BodyDelivery.BUFFERED) -> Callable[[F], F]:
        """Registers the decorated function for PUT requests matching the URI template `path`.

        Args:
          path (str): A URI template such as `/files/{*path}`.
          body_delivery (BodyDelivery, optional): When the handler runs, as `add_http_endpoint` takes it.

        Returns:
          Callable[[F], F]: A decorator calling `add_http_endpoint`, returning the function.

        Example:
          >>> @server.put("/files/{*path}")
          ... def store(server: ucall.Server, request: ucall.Request):
          ...     return len(server.request_body(request))
        """
    def delete(self, path: str | bytes, /, *, body_delivery: BodyDelivery = BodyDelivery.BUFFERED) -> Callable[[F], F]:
        """Registers the decorated function for DELETE requests matching the URI template `path`.

        Args:
          path (str): A URI template such as `/files/{*path}`.
          body_delivery (BodyDelivery, optional): When the handler runs, as `add_http_endpoint` takes it.

        Returns:
          Callable[[F], F]: A decorator calling `add_http_endpoint`, returning the function.

        Example:
          >>> @server.delete("/files/{*path}")
          ... def remove(path: str):
          ...     return None
        """
    def patch(self, path: str | bytes, /, *, body_delivery: BodyDelivery = BodyDelivery.BUFFERED) -> Callable[[F], F]:
        """Registers the decorated function for PATCH requests matching the URI template `path`.

        Args:
          path (str): A URI template such as "/users/{name}".
          body_delivery (BodyDelivery, optional): When the handler runs, as `add_http_endpoint` takes it.

        Returns:
          Callable[[F], F]: A decorator calling `add_http_endpoint`, returning the function.

        Example:
          >>> @server.patch("/users/{name}")
          ... def rename(name: str, alias: str):
          ...     return f"{name} is {alias}"
        """
    def take_call(self, event_loop: int = 0, timeout_microseconds: int = 0) -> bool:
        """Advances one event loop and runs its ready handlers on this thread.

        Each loop has one polling owner, and handlers run inside the call, so a slow one delays
        its return past `timeout_microseconds`.

        Args:
          event_loop (int, optional): The loop to advance, below `event_loops`. Defaults to 0.
          timeout_microseconds (int, optional): The longest wait for I/O in microseconds; 0 polls once.

        Returns:
          bool: False once the loop retired after `stop()`, with nothing left to take.

        Raises:
          Error: An `event_loop` past the last one, or an I/O failure.

        Example:
          >>> while server.take_call(0, timeout_microseconds=1_000): pass
        """
    def take_calls(self, event_loop: int = 0) -> None:
        """Drives one event loop on this thread until `stop()` or an I/O failure.

        The interpreter lock is released meanwhile and taken back only to run handlers, so one
        thread per loop serves in parallel with the others. Signals reach Python only once it
        returns, so call it from threads other than the main one.

        Args:
          event_loop (int, optional): The loop to drive, below `event_loops`. Defaults to 0.

        Raises:
          Error: An `event_loop` past the last one, or an I/O failure.

        Example:
          >>> with concurrent.futures.ThreadPoolExecutor(max_workers=server.event_loops) as pool:
          ...     polling = [pool.submit(server.take_calls, loop) for loop in range(server.event_loops)]
        """
    def take_pooled_batch(self, endpoint: PooledBatchEndpoint, timeout_microseconds: int = 0) -> None:
        """Runs the endpoint's handler on this thread if a batch is due, waiting for one at most `timeout_microseconds`.

        Each pooled batch endpoint has one polling owner, and the wait polls no event loop.

        Args:
          endpoint (PooledBatchEndpoint): An endpoint this server registered.
          timeout_microseconds (int, optional): The longest wait in microseconds; 0 checks once.

        Raises:
          Error: The server failed, or another server registered the endpoint.

        Example:
          >>> server.take_pooled_batch(endpoint, timeout_microseconds=1_000)
        """
    def take_pooled_batches(self, endpoint: PooledBatchEndpoint, /) -> None:
        """Runs every due batch on this thread, sleeping in between, until `stop()`.

        Requests still queued at the stop are answered without a call to the handler.

        Raises:
          Error: The server failed, or another server registered the endpoint.

        Example:
          >>> with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
          ...     draining = pool.submit(server.take_pooled_batches, endpoint)
        """
    def request_verb(self, request: Request, /) -> Verb:
        """The `Verb` the request arrived with, never `Verb.ANY`."""
    def request_path(self, request: Request, /) -> str:
        """The path as sent, still percent-encoded, without the query."""
    def request_query(self, request: Request, /) -> str:
        """The query after the first `?`, still percent-encoded, or "" without one."""
    def request_query_parameter(self, request: Request, name: str | bytes, /) -> str | None:
        """Looks up a query parameter of the request by its case-sensitive name.

        Returns:
          str | None: The value still percent-encoded, which `urllib.parse.unquote_plus`
            decodes, or None when the query has no such parameter.

        Example:
          >>> @server.get("/search")
          ... def search(server: ucall.Server, request: ucall.Request):
          ...     return urllib.parse.unquote_plus(server.request_query_parameter(request, "q") or "")
        """
    def request_path_parameter(self, request: Request, name: str | bytes, /) -> str | None:
        """Looks up a placeholder the endpoint's URI template captured, "path" for `{*path}`.

        Returns:
          str | None: The captured text as sent, or None when the template has no such
            placeholder.

        Example:
          >>> @server.get("/files/{*path}")
          ... def files(server: ucall.Server, request: ucall.Request):
          ...     return server.request_path_parameter(request, "path")
        """
    def request_path_segments(self, request: Request, /) -> tuple[bytes, ...]:
        """The path's components between slashes, as sent."""
    def request_header(self, request: Request, name: str | bytes, /) -> str | None:
        """Looks up a header of the request by its case-insensitive name.

        Returns:
          str | None: The value as sent, or None when the request has no such header.

        Example:
          >>> @server.get("/agent")
          ... def agent(server: ucall.Server, request: ucall.Request):
          ...     return server.request_header(request, "user-agent") or "unknown"
        """
    def request_fields(self, request: Request, /) -> list[tuple[bytes, bytes]]:
        """Every header field line in arrival order, repeated names apart, as a proxy forwards a head.

        Returns:
          list[tuple[bytes, bytes]]: Each name, lowercased as the parser keeps it, with its value
            trimmed.
        """
    def request_peer(self, request: Request, /) -> tuple[int, bytes, tuple[IPv4Address | IPv6Address, int] | str | None]:
        """The index of the interface it arrived on, the peer's 32-byte Noise key, zeros on plaintext, and its address: (ipaddress, port), "" for AF_UNIX, or None."""
    def request_body(self, request: Request, /) -> memoryview:
        """A read-only view of the body without a copy, decoded from chunked framing.

        While the view is alive the request refuses every reply but one passing this very view as
        its body, which the reply releases; a streamed endpoint refuses it, as its body is pulled
        through `request_body_chunks`.

        Example:
          >>> @server.post("/echo")
          ... def echo(server: ucall.Server, request: ucall.Request):
          ...     server.reply_content(request, server.request_body(request))
        """
    def request_body_chunks(self, request: Request, /) -> BodyChunks:
        """Iterates the request body as it arrives, each chunk the bytes decoded since the last pull.

        Each chunk is a read-only memoryview valid until the next pull, which releases it. `async
        for` awaits each pull through the running loop, and `for` waits without the interpreter
        lock. On a buffered endpoint the first chunk is the whole body.

        Raises:
          BufferError: From a pull, while a view derived from the last chunk is still alive.
          Error: From a pull, `Status.CONNECTION_CLOSED` or `Status.MALFORMED` for a body cut short
            or badly framed, or `Status.WOULD_BLOCK` inside a handler with nothing decoded.

        Example:
          >>> async for chunk in server.request_body_chunks(request):
          ...     digest.update(chunk)
        """
    def request_parts(self, request: Request, /) -> tuple[RequestPart, ...]:
        """The parts of a multipart/form-data body, each viewing the received bytes, else empty."""
    def reply_content(
        self, request: Request, body: Buffer = b"", status: int = 200, headers: Sequence[str | bytes] = ()
    ) -> None:
        """Answers the request, once, from any thread; a peer that disconnected consumes it silently.

        Args:
          request (Request): The request to answer.
          body (Buffer, optional): Any bytes-like object, copied before the call returns; the
            request's own `request_body` view passes without a copy and is released by the reply.
          status (int, optional): The HTTP status. Defaults to 200.
          headers (Sequence[str | bytes], optional): "name: value" lines; the server adds
            Content-Length, Date and Server itself.

        Raises:
          BufferError: A view over the request's bytes, other than the one passed, is still alive.
          Error: The request was already answered, with `Status.ALREADY_EXISTS`, or another server
            received it, with `Status.INVALID_ARGUMENT`.

        Example:
          >>> @server.post("/echo")
          ... def echo(server: ucall.Server, request: ucall.Request):
          ...     server.reply_content(request, server.request_body(request),
          ...                          headers=("content-type: application/octet-stream",))
        """
    def reply_error(self, request: Request, status: int, message: str | bytes) -> None:
        r"""Answers the request with an error status and a plain-text message, once.

        Raises:
          BufferError: A view over the request's bytes is still alive.
          Error: The request was already answered, with `Status.ALREADY_EXISTS`.

        Example:
          >>> @server.get("/teapot")
          ... def teapot(server: ucall.Server, request: ucall.Request):
          ...     server.reply_error(request, 418, "short and stout\n")
        """
    def reply_vectored(
        self,
        request: Request,
        parts: Sequence[Buffer | Memory | File | Path],
        status: int = 200,
        headers: Sequence[str | bytes] = (),
    ) -> Deferred:
        r"""Answers the request, once, with `parts` concatenated into the body.

        Bytes-like parts are copied before the call returns, and the reply is then final. A `Memory`
        part is sent in place afterwards, and its reply defers until the kernel let go of it. A `File`
        or `Path` part is read by the event loop afterwards, sized first so Content-Length is
        measured, and its reply defers: one failing before the head replaces the reply with 404 or
        416, and one failing after it resets the connection.

        Returns:
          Deferred: The reply's outcome, final at once for bytes alone, which keeps the `Memory` and
            `File` parts alive until it is final.

        Raises:
          BufferError: A view over the request's bytes is still alive.
          Error: A refused part, such as a socket for a file, or a request already
            answered, with `Status.ALREADY_EXISTS`.

        Example:
          >>> sent = server.reply_vectored(request, [b"--frame\r\n", ucall.Path(0, "intro.mp4")])
          >>> await sent  # or, off the polling thread: sent.wait()
        """
    def reply_begin(self, request: Request, status: int = 200, headers: Sequence[str | bytes] = ()) -> ReplyStream:
        r"""Answers the request with a body sent in parts, emitting the status line and headers now.

        The body is chunked for HTTP/1.1 peers, unless `headers` declare Content-Length, which the
        parts must then sum to. The request moves into the returned stream, on which `reply_append`
        queues the parts and `reply_end` completes it.

        Returns:
          ReplyStream: The open stream, final once its last part is sent after `reply_end`, or once
            a cut, the reply deadline or a stop ended it.

        Raises:
          BufferError: A view over the request's bytes is still alive.
          Error: A malformed header, which leaves the request for another reply, a peer that left,
            which consumes it, or a request already answered, with `Status.ALREADY_EXISTS`.

        Example:
          >>> stream = server.reply_begin(request, headers=("content-type: text/event-stream",))
          >>> server.reply_append(stream, [b"data: 1\n\n"])
          >>> server.reply_end(stream)
          >>> await stream
        """
    def reply_append(self, stream: ReplyStream, parts: Sequence[Buffer | Memory | File | Path], /) -> None:
        r"""Queues `parts` on a stream `reply_begin` opened, after the ones before, all of them or none.

        Bytes-like parts are copied before the call returns; `Memory` and `File` parts stay alive
        with the stream until it is final.

        Raises:
          Error: `Status.WOULD_BLOCK` while the peer lags, to retry once it caught up, or
            `Status.CONNECTION_CLOSED` once it left; nothing was queued either way.

        Example:
          >>> server.reply_append(stream, [b"data: ", payload, b"\n\n"])
        """
    def reply_end(self, stream: ReplyStream, /) -> None:
        """Completes a stream `reply_begin` opened, consuming it whatever happens.

        The stream turns final once the last part is sent.

        Raises:
          Error: The parts fell short of a declared Content-Length, with `Status.MALFORMED`,
            or the stream already ended, with `Status.UNINITIALIZED`.

        Example:
          >>> server.reply_end(stream)
        """
    def release(self, request: Request, /) -> None:
        """Answers 500 at once for a request never replied to, rather than at its reply deadline.

        Raises:
          BufferError: A view over the request's bytes is still alive.
          Error: The request was already answered or moved into a `ReplyStream`, with
            `Status.UNINITIALIZED`.
        """
    def run(self) -> None:
        """Serves a server of one event loop and no pooled batch endpoints on the calling thread.

        It returns after `stop()` or `KeyboardInterrupt`, polling in slices of 100 ms and checking
        for signals between them, and once stopped it lets the loop finish the requests in flight;
        a second `KeyboardInterrupt` cuts them.

        Raises:
          RuntimeError: The server has more than one event loop or any pooled batch endpoint.
          KeyboardInterrupt: Ctrl+C arrived while serving.
          Error: An I/O failure, `Status.CONTENDED` while another call polls the loop, which keeps
            serving, or `Status.UNINITIALIZED` once the server was closed.

        Example:
          >>> with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
          ...     running = pool.submit(server.run)
          ...     server.stop()
        """
    def stop(self) -> None:
        """Asks the server to stop, waking every polling caller, of loops and batch endpoints, to return.

        The first call drains: no new connections, idle ones close, and it waits for the
        requests already held, which close their connections after their replies. A second call
        cuts: requests still held are abandoned and their connections reset. A request no handler
        replied to is answered by the stop.

        Safe from any thread and from a handler. Join the polling threads before releasing
        the server.

        Example:
          >>> server.stop()
        """
    def close(self) -> None:
        """Drains the server as a first `stop` does, so requests already received can still reply, while the
        thread polling each loop keeps polling it until it retires, or this thread polls it when none did;
        never call it from a handler.

        Its other verbs and those of the clients bound to it raise `UninitializedError`, and `run` on another
        thread returns. A second call does nothing, a `stop` after it still cuts, and it never raises. Once
        the drain ends, its sockets, buffers and threads are released at once.

        Example:
          >>> with ucall.Server(ucall.Interface("127.0.0.1:0")) as server:
          ...     server.addresses[0].startswith("127.0.0.1:")
          True
        """
    def __del__(self) -> None: ...
    def __enter__(self) -> Self: ...
    def __exit__(
        self, kind: type[BaseException] | None, value: BaseException | None, traceback: TracebackType | None, /
    ) -> None: ...
    def event_loop_statistics(self, event_loop: int, /) -> dict[str, int]:
        """Counts what one event loop did since initialization.

        Divided by `requests`, the counters price one call.

        Args:
          event_loop (int): The loop to read, below `event_loops`.

        Returns:
          dict[str, int]: `polls`, `empty_polls`, `kernel_enters`, `submissions`, `completions`,
            `kernel_entries`, `cancellations`, `accepts`, `requests`, `receive_rearms`, `bytes_received`,
            `bytes_sent`, `bytes_copied`, `zero_copy_sends`, `zero_copy_fallbacks`,
            `copying_sends`, `file_reads_asynchronous`, `file_reads_blocking`, `bytes_read`,
            `file_window_overlaps`, `linger_resets`, `ready_passes`, `replied_dequeues`,
            `refused_requests`, `handshake_failures`, `authorizer_refusals`, `shed_connections`,
            `windows_unpinned`, `receive_slices_refused`, `receive_pool_buffers`,
            `receive_pool_buffer_bytes` and `replies_timed_out`, each read on its own.

        Raises:
          Error: An `event_loop` past the last one.

        Example:
          >>> server.event_loop_statistics(0)["requests"]
          0
        """
    def batch_endpoint_statistics(self, endpoint: PooledBatchEndpoint | LocalBatchEndpoint, /) -> dict[str, int]:
        """Counts the batches the endpoint handed out since registration, and why each fired.

        Each counter is read on its own, so a snapshot of an endpoint being polled is not one
        instant, and batches a stop released count nowhere.

        Returns:
          dict[str, int]: `batches` handed to the handler and the `requests` in them, then the
            `filled_batches` that reached `max_size`, the `ready_batches` that reached `min_size`,
            and the `expired_batches` that waited out `max_latency_microseconds`.

        Example:
          >>> counters = server.batch_endpoint_statistics(endpoint)
          >>> counters["requests"] / max(counters["batches"], 1)
          0.0
        """

class Response(Buffer):
    """One received HTTP response, which owns its bytes and outlives its client.

    `body` and the buffer protocol view the received bytes without a copy, and a streamed
    call's body is pulled through `Client.response_body_chunks` instead.

    Example:
      >>> response = client.post("http://127.0.0.1:8545/sum", json={"a": 1, "b": 2})
      >>> response.status_code, bytes(response.body), json.loads(bytes(response))
      (200, b'3', 3)
    """
    @property
    def status_code(self) -> int:
        """The HTTP status the server sent."""
    @property
    def body(self) -> memoryview:
        """A read-only memoryview of the body, alive as long as it is; a streamed call's raises."""
    def header(self, name: str | bytes, /) -> str | None:
        """Looks up a header of the response by its case-insensitive name.

        Args:
          name (str | bytes): The header name, such as "Content-Type".

        Returns:
          str | None: The value as sent, or None when the response has no such header.

        Example:
          >>> response.header("content-type")
          'application/json'
        """
    def fields(self) -> list[tuple[bytes, bytes]]:
        """Every header field line of the response in arrival order, repeated names apart.

        Returns:
          list[tuple[bytes, bytes]]: Each name, lowercased as the parser keeps it, with its value
            trimmed.

        Example:
          >>> dict(client.get(url).fields())[b'content-type']
          b'text/plain'
        """
    def __buffer__(self, flags: int, /) -> memoryview: ...

class ResponseBodyChunks(Iterator[memoryview], AsyncIterator[memoryview]):
    """The iterator `Client.response_body_chunks` returns, yielding memoryviews of a streamed body.

    `for` advances the client on this thread until bytes arrive, and `async for` returns a
    chunk already decoded at once and advances the client between the running loop's other
    tasks otherwise.

    Example:
      >>> async for chunk in client.response_body_chunks(response):  # or: for chunk in ...
      ...     digest.update(chunk)
    """
    def __iter__(self) -> ResponseBodyChunks: ...
    def __next__(self) -> memoryview: ...
    def __aiter__(self) -> ResponseBodyChunks: ...
    def __anext__(self) -> Awaitable[memoryview]: ...

class Completed:
    """The final result of one accepted client call, from `Client.take_completed`.

    `status` is `Status.SUCCESS` once any response arrived, whatever its HTTP status, and the
    failure otherwise, such as `Status.TIMEOUT`, with `response` None.

    Example:
      >>> client.submit(ucall.Verb.GET, "http://127.0.0.1:8545/health", context="health")
      >>> for completed in client.take_completed(timeout_microseconds=1_000_000):
      ...     print(completed.context, completed.status.name)
      health SUCCESS
    """
    @property
    def context(self) -> Any:
        """The `context` given to `submit`."""
    @property
    def status(self) -> Status:
        """The final `Status` of the exchange."""
    @property
    def message(self) -> str | None:
        """The detail of a failure, or None."""
    @property
    def response(self) -> Response | None:
        """The `Response`, or None on failure."""

class Client:
    """An HTTP client that belongs to the thread creating it, which alone may submit and poll.

    A subclass that defines `__del__` calls `super().__del__()`, which closes the client before
    a collected cycle clears the log and authorizer it calls into.

    Args:
      max_concurrent_connections (int): Connections open at once, across every server it calls.
      max_pipelined_calls (int, optional): Calls one connection holds at once; 0 means one.
      max_concurrent_calls (int, optional): Calls accepted at once, retrieved or not; 0 means
        `max_concurrent_connections` times `max_pipelined_calls`.
      connect_timeout_microseconds (int, optional): The budget to connect, in microseconds;
        0 means 5 s.
      call_timeout_microseconds (int, optional): The budget of a whole exchange, in microseconds;
        0 means 30 s.
      noise_private_key (bytes, optional): The 32-byte Noise identity, required to call over Noise.
      peer_authorizer (Callable[[bytes], bool], optional): Admits a Noise server by its 32-byte
        static key, required to call under `Security.NOISE_XX`.
      backend (Backend, optional): The I/O implementation. Defaults to `Backend.AUTOMATIC`.
      cpu_class_ceiling (CPUClass, optional): The newest CPU kernels to use; the newest compiled
        class fitting both it and this machine runs. None sets no ceiling.
      log (Callable[[LogLevel, str], object], optional): Receives every line the client writes,
        such as a dial that failed every address; None writes nothing.
      log_level (LogLevel, optional): The least severe line `log` receives. Defaults to DEBUG.
      log_format (LogFormat, optional): How lines are spelled. Defaults to `LogFormat.HUMAN`.
      max_response_bytes (int, optional): The largest response a call buffers, past which it
        fails with `Status.OVERFLOW`; 0 takes the largest receive buffer the kernel grants.
      server (Server, optional): A server whose event loop drives this client, sharing its
        queue: bound before that loop first polls, used on its polling thread, and its
        `take_completed` only hands out what the loop finished. None gives it its own queue.
      event_loop (int, optional): Which of `server`'s event loops. Defaults to 0.

    Raises:
      TypeError: A missing `max_concurrent_connections`, or an argument of the wrong type.
      Error: The backend cannot start.

    Example:
      >>> client = ucall.Client(max_concurrent_connections=4, max_pipelined_calls=16)
      >>> client.get("http://127.0.0.1:8545/health").status_code
      200
    """
    def __new__(
        cls,
        *,
        max_concurrent_connections: int,
        max_pipelined_calls: int = 0,
        max_concurrent_calls: int = 0,
        connect_timeout_microseconds: int = 0,
        call_timeout_microseconds: int = 0,
        noise_private_key: bytes | None = None,
        peer_authorizer: Callable[[bytes], bool] | None = None,
        backend: Backend = Backend.AUTOMATIC,
        cpu_class_ceiling: CPUClass | None = None,
        log: Callable[[LogLevel, str], object] | None = None,
        log_level: LogLevel = LogLevel.DEBUG,
        log_format: LogFormat = LogFormat.HUMAN,
        max_response_bytes: int = 0,
        server: Server | None = None,
        event_loop: int = 0,
    ) -> Client: ...
    @property
    def backend(self) -> Backend:
        """The I/O implementation initialization chose."""
    @property
    def cpu_class_ceiling(self) -> CPUClass | None:
        """The CPU kernels initialization chose under the ceiling."""
    @property
    def max_concurrent_calls(self) -> int:
        """Calls accepted at once, with the default filled in."""
    def close(self) -> None:
        """Cancels the calls in flight, which `take_completed` returns with `Status.CONNECTION_CLOSED`.

        Its later verbs and pulls of its streamed bodies raise `UninitializedError`, while responses already
        received stay readable. A second call does nothing, and it never raises.

        Example:
          >>> with ucall.Client(max_concurrent_connections=1) as client:
          ...     client.get("http://127.0.0.1:8545/health").status_code
          200
        """
    def __del__(self) -> None: ...
    def __enter__(self) -> Self: ...
    def __exit__(
        self, kind: type[BaseException] | None, value: BaseException | None, traceback: TracebackType | None, /
    ) -> None: ...
    def request(
        self,
        verb: Verb,
        url: str | bytes,
        /,
        body: Buffer = b"",
        *,
        json: object = None,
        headers: Sequence[str | bytes] = (),
        security: Security = Security.NONE,
        noise_peer_key: bytes | None = None,
        noise_private_key: bytes | None = None,
        noise_pre_shared_key: bytes | None = None,
        key_exchange: KeyExchange = KeyExchange.X25519_MLKEM768,
        timeout_microseconds: int = 0,
        max_retries: int = 0,
        max_redirects: int = 0,
        body_delivery: BodyDelivery = BodyDelivery.BUFFERED,
    ) -> Response:
        """Sends one exchange and waits for its response on this thread.

        It polls in slices of 100 ms, checking for signals between them, and leaves every other
        call it finishes meanwhile for the next `take_completed`.

        Args:
          verb (Verb): The method, such as `Verb.POST`.
          url (str | bytes): The full URL, "http://" or "http+noise://" and the server.
          body (Buffer, optional): Any bytes-like object to send.
          json (object, optional): A value to send as JSON in place of `body`, with its content
            type; None sends `body`.
          headers (Sequence[str | bytes], optional): "name: value" lines.
          security (Security, optional): The handshake for this call. Defaults to `Security.NONE`.
          noise_peer_key (bytes, optional): The server's 32-byte static key, for `Security.NOISE_IK`
            and `Security.NOISE_KK`.
          noise_private_key (bytes, optional): This call's 32-byte Noise private key in place of the
            client's own, as `Security.NOISE_KK` names the caller to the server.
          noise_pre_shared_key (bytes, optional): The 32-byte secret the server's interface also
            holds; refused on a plaintext call.
          key_exchange (KeyExchange, optional): The Noise key exchange, which the server must match.
            Defaults to `KeyExchange.X25519_MLKEM768`.
          timeout_microseconds (int, optional): The budget of this call, queueing and redirects included;
            0 takes the client's `call_timeout_microseconds`.
          max_retries (int, optional): Connection attempts before sending; 0 takes 3.
          max_redirects (int, optional): Redirect hops followed before failing; 0 takes 5.
          body_delivery (BodyDelivery, optional): `BodyDelivery.STREAMED` completes once the head
            arrived, the body pulled through `response_body_chunks` past `max_response_bytes`.
            Defaults to buffered.

        Returns:
          Response: The response, whatever its HTTP status.

        Raises:
          Error: The exchange failed, such as `Status.CONNECTION_FAILED` or `Status.TIMEOUT`, or
            `Status.WOULD_BLOCK` on a client bound to a server, whose loop alone advances it.
          KeyboardInterrupt: Ctrl+C arrived while waiting; the call completes later, unclaimed.

        Example:
          >>> response = client.request(ucall.Verb.POST, "http://127.0.0.1:8545/sum", json={"a": 1, "b": 2})
          >>> response.status_code
          200
        """
    def get(
        self,
        url: str | bytes,
        /,
        *,
        body: Buffer = b"",
        json: object = None,
        headers: Sequence[str | bytes] = (),
        security: Security = Security.NONE,
        noise_peer_key: bytes | None = None,
        noise_private_key: bytes | None = None,
        noise_pre_shared_key: bytes | None = None,
        key_exchange: KeyExchange = KeyExchange.X25519_MLKEM768,
        timeout_microseconds: int = 0,
        max_retries: int = 0,
        max_redirects: int = 0,
        body_delivery: BodyDelivery = BodyDelivery.BUFFERED,
    ) -> Response:
        """Sends a GET and waits for its response, as `request` does.

        Args:
          url (str | bytes): The full URL.
          **options: `body`, `json`, `headers`, `security`, the keys and limits, as `request` takes them.

        Returns:
          Response: The response, whatever its HTTP status.

        Raises:
          Error: The exchange failed.

        Example:
          >>> bytes(client.get("http://127.0.0.1:8545/sum?a=1&b=2").body)
          b'3'
        """
    def post(
        self,
        url: str | bytes,
        /,
        body: Buffer = b"",
        *,
        json: object = None,
        headers: Sequence[str | bytes] = (),
        security: Security = Security.NONE,
        noise_peer_key: bytes | None = None,
        noise_private_key: bytes | None = None,
        noise_pre_shared_key: bytes | None = None,
        key_exchange: KeyExchange = KeyExchange.X25519_MLKEM768,
        timeout_microseconds: int = 0,
        max_retries: int = 0,
        max_redirects: int = 0,
        body_delivery: BodyDelivery = BodyDelivery.BUFFERED,
    ) -> Response:
        """Sends a POST and waits for its response, as `request` does.

        Args:
          url (str | bytes): The full URL.
          body (Buffer, optional): Any bytes-like object to send.
          **options: `json`, `headers`, `security`, the keys and limits, as `request` takes them.

        Returns:
          Response: The response, whatever its HTTP status.

        Raises:
          Error: The exchange failed.

        Example:
          >>> bytes(client.post("http://127.0.0.1:8545/sum", json={"a": 1, "b": 2}).body)
          b'3.0'
        """
    def put(
        self,
        url: str | bytes,
        /,
        body: Buffer = b"",
        *,
        json: object = None,
        headers: Sequence[str | bytes] = (),
        security: Security = Security.NONE,
        noise_peer_key: bytes | None = None,
        noise_private_key: bytes | None = None,
        noise_pre_shared_key: bytes | None = None,
        key_exchange: KeyExchange = KeyExchange.X25519_MLKEM768,
        timeout_microseconds: int = 0,
        max_retries: int = 0,
        max_redirects: int = 0,
        body_delivery: BodyDelivery = BodyDelivery.BUFFERED,
    ) -> Response:
        """Sends a PUT and waits for its response, as `request` does.

        Args:
          url (str | bytes): The full URL.
          body (Buffer, optional): Any bytes-like object to send.
          **options: `json`, `headers`, `security`, the keys and limits, as `request` takes them.

        Returns:
          Response: The response, whatever its HTTP status.

        Raises:
          Error: The exchange failed.

        Example:
          >>> client.put("http://127.0.0.1:8545/files/notes.txt", b"hello").status_code
          200
        """
    def delete(
        self,
        url: str | bytes,
        /,
        *,
        body: Buffer = b"",
        json: object = None,
        headers: Sequence[str | bytes] = (),
        security: Security = Security.NONE,
        noise_peer_key: bytes | None = None,
        noise_private_key: bytes | None = None,
        noise_pre_shared_key: bytes | None = None,
        key_exchange: KeyExchange = KeyExchange.X25519_MLKEM768,
        timeout_microseconds: int = 0,
        max_retries: int = 0,
        max_redirects: int = 0,
        body_delivery: BodyDelivery = BodyDelivery.BUFFERED,
    ) -> Response:
        """Sends a DELETE and waits for its response, as `request` does.

        Args:
          url (str | bytes): The full URL.
          **options: `body`, `json`, `headers`, `security`, the keys and limits, as `request` takes them.

        Returns:
          Response: The response, whatever its HTTP status.

        Raises:
          Error: The exchange failed.

        Example:
          >>> client.delete("http://127.0.0.1:8545/files/notes.txt").status_code
          204
        """
    def patch(
        self,
        url: str | bytes,
        /,
        body: Buffer = b"",
        *,
        json: object = None,
        headers: Sequence[str | bytes] = (),
        security: Security = Security.NONE,
        noise_peer_key: bytes | None = None,
        noise_private_key: bytes | None = None,
        noise_pre_shared_key: bytes | None = None,
        key_exchange: KeyExchange = KeyExchange.X25519_MLKEM768,
        timeout_microseconds: int = 0,
        max_retries: int = 0,
        max_redirects: int = 0,
        body_delivery: BodyDelivery = BodyDelivery.BUFFERED,
    ) -> Response:
        """Sends a PATCH and waits for its response, as `request` does.

        Args:
          url (str | bytes): The full URL.
          body (Buffer, optional): Any bytes-like object to send.
          **options: `json`, `headers`, `security`, the keys and limits, as `request` takes them.

        Returns:
          Response: The response, whatever its HTTP status.

        Raises:
          Error: The exchange failed.

        Example:
          >>> client.patch("http://127.0.0.1:8545/users/ada", json={"alias": "countess"}).status_code
          200
        """
    def submit(
        self,
        verb: Verb,
        url: str | bytes,
        /,
        body: Buffer = b"",
        headers: Sequence[str | bytes] = (),
        *,
        security: Security = Security.NONE,
        noise_peer_key: bytes | None = None,
        noise_private_key: bytes | None = None,
        noise_pre_shared_key: bytes | None = None,
        key_exchange: KeyExchange = KeyExchange.X25519_MLKEM768,
        timeout_microseconds: int = 0,
        max_retries: int = 0,
        max_redirects: int = 0,
        body_delivery: BodyDelivery = BodyDelivery.BUFFERED,
        context: object = None,
    ) -> None:
        """Queues one exchange without driving I/O.

        `take_completed` later returns exactly one `Completed` carrying `context`.

        Args:
          verb (Verb): The method, such as `Verb.POST`.
          url (str | bytes): The full URL, "http://" or "http+noise://" and the server.
          body (Buffer, optional): Any bytes-like object the call keeps alive until it completes.
          headers (Sequence[str | bytes], optional): "name: value" lines; the client adds Host,
            Content-Length and User-Agent itself.
          security (Security, optional): The handshake for this call. Defaults to `Security.NONE`,
            and an "http+noise://" URL calls over Noise XX.
          noise_peer_key (bytes, optional): The server's 32-byte static key, required for
            `Security.NOISE_IK` and `Security.NOISE_KK`.
          noise_private_key (bytes, optional): This call's 32-byte Noise private key in place of the
            client's own, as `Security.NOISE_KK` names the caller to the server.
          noise_pre_shared_key (bytes, optional): The 32-byte secret the server's interface also
            holds; refused on a plaintext call.
          key_exchange (KeyExchange, optional): The Noise key exchange, which the server must match.
            Defaults to `KeyExchange.X25519_MLKEM768`.
          timeout_microseconds (int, optional): The budget of this call, queueing and redirects included;
            0 takes the client's `call_timeout_microseconds`.
          max_retries (int, optional): Connection attempts before sending; 0 takes 3.
          max_redirects (int, optional): Redirect hops followed before failing; 0 takes 5.
          body_delivery (BodyDelivery, optional): `BodyDelivery.STREAMED` completes once the head
            arrived, the body pulled through `response_body_chunks` past `max_response_bytes`.
            Defaults to buffered.
          context (object, optional): Anything, handed back as `Completed.context`.

        Raises:
          Error: The call was refused and will not complete, such as `Status.CONTENDED` once
            `max_concurrent_calls` are in flight, or `Status.INVALID_ARGUMENT` from another thread.

        Example:
          >>> for index in range(4):
          ...     client.submit(ucall.Verb.POST, "http://127.0.0.1:8545/echo", b"payload", context=index)
        """
    def take_completed(self, timeout_microseconds: int = 0, capacity: int = 64) -> list[Completed]:
        """Drives the client's I/O on this thread and returns the calls that finished.

        Args:
          timeout_microseconds (int, optional): The longest wait for the first, in microseconds;
            0 polls once.
          capacity (int, optional): The most to return. Defaults to 64.

        Returns:
          list[Completed]: The finished calls in the order they finished, maybe none.

        Raises:
          Error: An I/O failure, or `Status.INVALID_ARGUMENT` from another thread.

        Example:
          >>> finished = []
          >>> while len(finished) != 4:
          ...     finished += client.take_completed(timeout_microseconds=1_000_000)
        """
    def response_body_chunks(self, response: Response, /) -> ResponseBodyChunks:
        """Iterates the body of a `BodyDelivery.STREAMED` call as it arrives, each chunk the bytes
        decoded since the last pull.

        Each chunk is a read-only memoryview valid until the next pull, which releases it. Pulls
        run on the client's thread and advance the client while nothing was decoded; a client
        bound to a server advances only as its loop polls, so there a pull finding nothing
        raises `Status.WOULD_BLOCK`, and `async for` yields until it polled. Every streamed
        response is pulled to its end or released, bodiless ones too, as its connection holds
        no other call meanwhile; releasing it early closes that connection, failing the calls
        pipelined behind it with `Status.CONNECTION_CLOSED`.

        Args:
          response (Response): A response this client received.

        Returns:
          ResponseBodyChunks: The iterator, ending once the body did.

        Raises:
          BufferError: From a pull, while a view derived from the last chunk is still alive.
          Error: From a pull, `Status.CONNECTION_CLOSED` or `Status.MALFORMED` for a body cut short
            or badly framed, or `Status.INVALID_ARGUMENT` for a buffered response or another
            thread.

        Example:
          >>> response = client.get(url, body_delivery=ucall.BodyDelivery.STREAMED)
          >>> for chunk in client.response_body_chunks(response):  # or: async for chunk in ...
          ...     file.write(chunk)
        """
