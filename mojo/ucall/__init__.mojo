"""Native HTTP and Noise networking with caller-owned polling and request batching, bound over its C ABI.

UCall serves and calls HTTP over plaintext or Noise, with synchronous handlers run on the threads
the application polls with. This package binds the whole C interface: servers with their routes,
batch endpoints and replies, clients with their calls and responses, and the shared vocabulary.

The library is reached by `dlopen`, so a consumer builds with no linker flags at all:

```mojo
from ucall import HTTPStatus, Interface, Library, Request, Server

def echo(server: Server, var request: Request):
    try:
        var body = List[Byte](server.request_body(request))  # copied, as the reply takes the request
        server.reply_content(request, HTTPStatus.OK, body)
    except error:
        print(error)

def main() raises:
    var server = Server(Library(), [Interface("127.0.0.1:8545")])
    server.post["/echo", echo]()
    server.take_calls(0)
```

Handlers are compile-time parameters of their endpoints, run on the thread polling the event loop,
and receive the server beside each request, as every verb lives on the server. This package root re-exports every public symbol from
the modules that mirror the C headers, so `from ucall import X` resolves whatever module X lives in.

File: mojo/ucall/__init__.mojo
Author: Ash Vardanian
Date: November 8, 2026
"""

from ucall.client import (
    Client,
    ClientCall,
    ClientCallOptions,
    ClientOptions,
    Completed,
    Response,
)
from ucall.library import Library
from ucall.server import (
    Batch,
    BatchEndpointStatistics,
    Batching,
    Deferred,
    EventLoopStatistics,
    FileRange,
    Interface,
    LocalBatchEndpoint,
    Metrics,
    Peer,
    Polling,
    PooledBatchEndpoint,
    ReplyPart,
    ReplyStream,
    Request,
    RequestBodyChunk,
    RequestPart,
    SendPolicy,
    Server,
    ServerOptions,
)
from ucall.types import (
    AddressFamily,
    Backend,
    BodyDelivery,
    BytesView,
    CPUClass,
    Error,
    HTTPStatus,
    KeyExchange,
    Log,
    LogFormat,
    LogLevel,
    NoiseKey,
    PeerAddress,
    PeerAuthorizer,
    PercentMode,
    Security,
    Status,
    Verb,
)
