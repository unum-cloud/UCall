<h1 align="center">UCall</h1>
<h3 align="center">
Low-Latency Client-Server Communication Engine<br/>
Built around Noise, io_uring &amp; SIMD
</h3>
<br/>

<p align="center">
<a href="https://discord.gg/4mxGrenbNt"><img height="25" src="https://github.com/unum-cloud/.github/raw/main/assets/discord.svg" alt="Discord"></a>
&nbsp;&nbsp;&nbsp;
<a href="https://www.linkedin.com/company/unum-cloud/"><img height="25" src="https://github.com/unum-cloud/.github/raw/main/assets/linkedin.svg" alt="LinkedIn"></a>
&nbsp;&nbsp;&nbsp;
<a href="https://twitter.com/unum_cloud"><img height="25" src="https://github.com/unum-cloud/.github/raw/main/assets/twitter.svg" alt="Twitter"></a>
&nbsp;&nbsp;&nbsp;
<a href="https://www.unum.cloud/blog"><img height="25" src="https://github.com/unum-cloud/.github/raw/main/assets/blog.svg" alt="Blog"></a>
&nbsp;&nbsp;&nbsp;
<a href="https://github.com/unum-cloud/UCall"><img height="25" src="https://github.com/unum-cloud/.github/raw/main/assets/github.svg" alt="GitHub"></a>
</p>

<p align="center">
HTTP/1.1 • Noise • Batches • Files &amp; Streams
<br/>
<a href="https://github.com/unum-cloud/UCall/blob/main/c/README.md">C</a> •
<a href="https://github.com/unum-cloud/UCall/blob/main/cpp/README.md">C++</a> •
<a href="https://github.com/unum-cloud/UCall/blob/main/python/README.md">Python</a> •
<a href="https://github.com/unum-cloud/UCall/blob/main/rust/README.md">Rust</a> •
<a href="https://github.com/unum-cloud/UCall/blob/main/golang/README.md">Go</a> •
<a href="https://github.com/unum-cloud/UCall/blob/main/mojo/README.md">Mojo</a>
<br/>
<a href="https://www.unum.cloud/docs/ucall">Documentation</a> •
<a href="https://www.unum.cloud/engines/ucall">Overview</a>
<br/>
Linux • macOS • FreeBSD • Windows
<br/>
x86 • Arm • RISC-V • POWER
</p>

---

Talking to a remote service often costs more than the work it asks for.
UCall hides that cost: io_uring, kqueue & IOCP state machines overlap the network, while handlers stay plain synchronous functions.
One server thread answers __an order of magnitude__ more requests than FastAPI, even with handlers written in Python.

Slow endpoints, like GPU inference or OLAP queries, get server-side batching across clients.
And the twist: encrypted connections speak Noise instead of TLS, with hybrid post-quantum handshakes.

- ✔ __Synchronous Handlers:__ no `async`, futures or callbacks to chain.
- ✔ __Server-Side Batching:__ requests from many clients reach one callback.
- ✔ __Noise Encryption:__ XX, IK & KK handshakes with ML-KEM-768 by default.
- ✔ __Files & Streams:__ zero-copy file replies and streamed bodies both ways.
- ✔ __No Hidden Threads:__ the application owns every polling thread.
- ✔ __Native SDKs:__ C, C++, Python, Rust, Go & Mojo over one C ABI.

## Quickstart

A typed endpoint reads the same in FastAPI and in UCall, while UCall binds its parameters in C and answers on the polling thread:

<table width="100%">
<tr>
<th width="50%">FastAPI</th><th width="50%">UCall</th>
</tr>
<tr>
<td>

```sh
pip install fastapi uvicorn
```

</td>
<td>

```sh
pip install ucall
```

</td>
</tr>
<tr>
<td valign="top">

```python
from fastapi import FastAPI

server = FastAPI()

@server.get('/sum')
def sum(a: int, b: int):
    return a + b

import uvicorn
uvicorn.run(server, port=8545)
```

</td>
<td valign="top">

```python
import ucall

server = ucall.Server()

@server.get('/sum')
def sum(a: int, b: int):
    return a + b

server.run()
```

</td>
</tr>
</table>

Each binding's guide opens with a server and a client in one program, in [C](https://github.com/unum-cloud/UCall/blob/main/c/README.md#quickstart), [C++](https://github.com/unum-cloud/UCall/blob/main/cpp/README.md#quickstart), [Python](https://github.com/unum-cloud/UCall/blob/main/python/README.md#quickstart), [Rust](https://github.com/unum-cloud/UCall/blob/main/rust/README.md#quickstart), [Go](https://github.com/unum-cloud/UCall/blob/main/golang/README.md#quickstart) and [Mojo](https://github.com/unum-cloud/UCall/blob/main/mojo/README.md#quickstart).

## Performance

These are guidance numbers for rough expectations, not percent-accurate measurements.
[ServEval](https://github.com/ashvardanian/ServEval) now drives every framework with its own client, and keeps these earlier single-driver rows in its changelog.

| Requests per second from 1 server core, over HTTP or gRPC on loopback | 1&nbsp;KB&nbsp;echo | Typed&nbsp;sum |
| :-------------------------------------------------------------------- | ------------------: | -------------: |
| UCall in C                                                            |               291 k |          440 k |
| UCall in Rust                                                         |               278 k |          403 k |
| UCall in Python                                                       |               268 k |          367 k |
| actix-web                                                             |               247 k |          281 k |
| axum                                                                  |               227 k |          265 k |
| gRPC over tonic                                                       |              82.7 k |          108 k |
| gRPC in Python                                                        |              14.8 k |         15.0 k |
| FastAPI                                                               |              20.8 k |         13.9 k |

> Measured on 1 core of an Intel Core i9-13950HX on October 25, 2026, with every reply verified.

The native server answers 14 times the echoes and 32 times the sums of FastAPI.
The Python bindings stay within 8% of it, as the handler runs on the polling thread with no event loop in between.
The [benchmark guide](https://github.com/unum-cloud/UCall/blob/main/bench/README.md#results) prices each backend, pipelining depth, Noise pattern and loop count on its own.

## Architecture

UCall is a C ABI over C++23 templates, with one library holding every backend and CPU class a build keeps.
Each part below is a few sentences here and a guide of its own beside the headers.

### Synchronous Handlers

Handlers are plain synchronous functions, running on the thread that polls their event loop, so a lightweight endpoint costs no more than the function itself.
Slow endpoints register as batch endpoints instead: requests from every client and loop gather in one queue, and one callback takes a whole batch on an application thread of its own.
Each request keeps its own reply, so a batch is a performance choice, never a transaction, as the [network guide](https://github.com/unum-cloud/UCall/blob/main/include/ucall/network/README.md#server-side-batching) and the [inference example](https://github.com/unum-cloud/UCall/blob/main/examples/inference/README.md#batch-amortization) show.

### Caller-Owned Polling

UCall creates no threads: the application polls each event loop from a thread it owns.
A server or client picks its I/O backend at initialization, from io_uring 6.12 or 6.18, epoll with AIO, kqueue, IOCP, Registered I/O or plain POSIX, and the newest CPU class under a ceiling the caller names.
The first stop drains every request already held, and a full interface evicts its least recently active idle connection rather than refusing a new peer.
The [I/O queues](https://github.com/unum-cloud/UCall/blob/main/include/ucall/io/README.md) and [event loops](https://github.com/unum-cloud/UCall/blob/main/include/ucall/network/README.md#caller-owned-polling) spell out each backend and rule.

### Noise Encryption

Encrypted connections speak the [Noise Protocol Framework](https://noiseprotocol.org) under `http+noise://` URLs, with XX, IK and KK handshakes.
Every handshake adds ML-KEM-768 to X25519 by default, and an optional pre-shared key holds against a quantum attacker as well.
The one suite, AES-256-GCM with SHA-256, runs on [StringZilla](https://github.com/ashvardanian/StringZilla)'s kernels, and no OpenSSL, libsodium or third-party Noise code is linked.
The [tunnel guide](https://github.com/unum-cloud/UCall/blob/main/include/ucall/tunnel/README.md) tabulates what each setting protects.

> 🚧 The hybrid patterns may change their wire format if the Noise HFS extension settles otherwise.

### HTTP Surface

Routes match exactly, literals before parameters before a trailing wildcard, and the server answers 404, 405, HEAD, OPTIONS and `100 Continue` on its own.
Handlers read path and query parameters, header fields, the peer's address and Noise key, and `multipart/form-data` parts, each a view into the receive buffer.
Replies stream from any thread and carry file ranges read with `O_DIRECT` and sent without copying, while request bodies can stream in as the handler pulls them.
The [HTTP guide](https://github.com/unum-cloud/UCall/blob/main/include/ucall/http/README.md) covers routing, multipart and streaming.

### Observability

Every event loop can send StatsD and DogStatsD datagrams to an endpoint the operator names, and sends nothing otherwise.
Counters, live connections, refusals by status and sampled latencies share each datagram, and a dropped datagram's counts ride the next one.
The same counters read in process through the loop and batch statistics, and log sinks write human or JSON lines, as the [network guide](https://github.com/unum-cloud/UCall/blob/main/include/ucall/network/README.md#observability) shows.

## Differences & Limitations

UCall makes opinionated choices: it speaks HTTP/1.1 over TCP, in plaintext or over Noise, and leaves the rest of the web stack to tools built for it.

- __No TLS:__ encrypted connections speak Noise, and TLS terminates in a proxy in front.
- __No HTTP/2 or HTTP/3:__ a connection pipelines HTTP/1.1 requests and answers them in order.
- __No async handlers:__ slow work goes to batch endpoints or to threads the application owns.

### Why No TLS

TLS is the most widespread encryption standard on the Internet, and a massive one: several versions, dozens of cipher suites and a certificate infrastructure on top.
Integrating it properly, over OpenSSL, BoringSSL, LibreSSL and mbedTLS, failed twice over two years.
Deployments needing TLS put Nginx or Envoy in front of a plaintext interface, as this `nginx.conf` does for an application on port 8080:

```nginx
upstream ucall_backend {
    server ucall:8080;
}

server {
    listen 443 ssl http2;
    server_name api.example.com;

    ssl_certificate /etc/nginx/certs/fullchain.pem;
    ssl_certificate_key /etc/nginx/certs/privkey.pem;

    location / {
        proxy_pass http://ucall_backend;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

The [Noise cost](https://github.com/unum-cloud/UCall/blob/main/bench/README.md#noise-cost) runs price that proxy hop beside Noise itself.

### Why No HTTP/2

HTTP/2 multiplexes streams over one connection, compresses headers with HPACK and tunnels other protocols through extended `CONNECT`.
Each of those adds state: dynamic HPACK tables, and a nested state machine for every `CONNECT` stream, many alive at once in one connection.
That state widens the attack surface and the room for bugs, so UCall pipelines HTTP/1.1 instead.

### Why No QUIC

Building around UDP has been an ambition at Unum since 2015, and a QUIC-like protocol with Noise encryption makes a lot of sense.
It is also far less compatible with existing infrastructure, so UCall stays on TCP and HTTP/1.1 for now.

### Why Not WebRTC

WebRTC data channels deliver messages with configurable reliability, a different tradeoff from UCall's TCP byte streams.
When TCP loses a packet, every later one waits for its retransmission, and that head-of-line blocking matters on lossy networks.
On reliable networks there should be no noticeable difference.

### Missing From FastAPI

FastAPI comes with plugins for authentication, databases, OpenAPI schemas and more.
UCall matches routes like `/users/{id}` natively, with named parameters and greedy suffixes, and binds typed handler parameters in Python.
It generates no schema, ships no authentication integrations, and hands Python bodies over as a `memoryview` rather than NumPy arrays or images.

## Compatibility

Every binding wraps the same C ABI, so the features below differ only where a language has no way to spell one.

| Feature                                      |  C  | C++ | Python | Rust | Go  | Mojo |
| :------------------------------------------- | :-: | :-: | :----: | :--: | :-: | :--: |
| Routes with path parameters                  |  ✔  |  ✔  |   ✔    |  ✔   |  ✔  |  ✔   |
| Handlers with typed parameters               |     |     |   ✔    |      |     |      |
| Batch endpoints                              |  ✔  |  ✔  |   ✔    |  ✔   |  ✔  |  ✔   |
| File, path and streamed replies              |  ✔  |  ✔  |   ✔    |  ✔   |  ✔  |  ✔   |
| Streamed request bodies                      |  ✔  |  ✔  |   ✔    |  ✔   |  ✔  |  ✔   |
| Pipelined client calls                       |  ✔  |  ✔  |   ✔    |  ✔   |  ✔  |  ✔   |
| Noise XX, IK, KK and psk0, hybrid by default |  ✔  |  ✔  |   ✔    |  ✔   |  ✔  |  ✔   |
| Peer authorizers                             |  ✔  |  ✔  |   ✔    |  ✔   |  ✔  |  ✔   |
| Loop and batch statistics                    |  ✔  |  ✔  |   ✔    |  ✔   |  ✔  |  ✔   |
| StatsD metrics and log sinks                 |  ✔  |  ✔  |   ✔    |  ✔   |  ✔  |  ✔   |
| `await` on deferred replies                  |     |  ✔  |   ✔    |  ✔   |     |      |

Each platform builds the backends its kernel offers, and a server or client picks among them at runtime.

| Platform | Backends                                      | Architectures           |
| :------- | :-------------------------------------------- | :---------------------- |
| Linux    | io_uring 6.12 and 6.18, epoll with AIO, POSIX | x86, Arm, RISC-V, POWER |
| macOS    | kqueue, POSIX                                 | Arm, x86                |
| FreeBSD  | kqueue, POSIX                                 | x86, Arm                |
| Windows  | Registered I/O, IOCP                          | x86, Arm                |

Building takes CMake 4.3 and a C++23 compiler: GCC 15, Clang 22 with libstdc++ 15 or libc++ 22, Xcode 26 or VS 2026.

## Build Variants

A source build needs CMake 4.3 and a C++23 compiler, and grows with the I/O backends, CPU classes and extras it keeps.
Multiversioned builds, the shape of the Python wheels and the Rust crate, pick the best CPU class at runtime, while monoversioned builds keep one machine's code for the leanest binary.
The [build controls](https://github.com/unum-cloud/UCall/blob/main/cmake/README.md) list every target, switch and preset, and the [tools guide](https://github.com/unum-cloud/UCall/blob/main/tools/README.md) the `ucall` command-line client an install ships.

## Repository Layout

The C ABI, the templates behind it, the compiled library and each binding keep a top-level folder of their own:

```bash
ucall/
├── c/                the C ABI headers, a C caller & the rules every binding shares
├── include/ucall/    the C++23 templates, one folder per layer
│   ├── utilities/    sockets & the shared types
│   ├── io/           the io_uring, epoll, kqueue & IOCP queues
│   ├── dns/          asynchronous name resolution
│   ├── http/         parsing, routing, multipart & streamed bodies
│   ├── tunnel/       Noise handshakes & encrypted framing
│   └── network/      servers, clients, batching & polling
├── src/              the library exporting the C ABI, one unit per CPU class
├── src_stub/         a stand-in answering the same calls
├── cmake/            the build controls, helpers & cross toolchains
├── tools/            the `ucall` command-line client & a shared server
├── examples/         `hello.c`, and echo, key-value, ledger & inference servers
├── bench/            the benchmark driver & server
├── test/             native, Python & fuzzing suites
├── verification/     Spin & GenMC models of the concurrent protocols
├── cpp/              the C++ SDK over the C ABI
├── python/           the CPython extension
├── rust/             the crate over the C ABI
├── golang/           the cgo package over the C ABI
└── mojo/             the Mojo package, opening the shared library at runtime
```

Each binding folder holds its package, its suite and its guide, all over the C ABI in `c/ucall/`.
Conventions, hooks and the commit format are described in [`CONTRIBUTING.md`](https://github.com/unum-cloud/UCall/blob/main/CONTRIBUTING.md).

## Citation

If UCall helps your research or product, please cite it:

```bibtex
@software{Vardanian_UCall,
  author = {Vardanian, Ash},
  title = {{UCall: Low-Latency Client-Server Communication Engine Built around Noise, io\_uring \& SIMD}},
  doi = {10.5281/zenodo.7951496},
  url = {https://github.com/unum-cloud/UCall},
  license = {Apache-2.0}
}
```

## License

Licensed under the Apache License, Version 2.0.
See `LICENSE` for details.
