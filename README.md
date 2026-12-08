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
HTTP/1.1 • Noise • Batches • Files & Streams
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

> What would a client-server communication engine look like built around Noise, io_uring, and SIMD?
> UCall keeps application handlers synchronous while its connection state machines overlap network I/O.

UCall is a ¹ performance-oriented, ² portable, and ³ compact client-server communication engine, with a ⁴ twist!
How ¹ fast?
About 291,000 1 KB echoes per second from one server thread natively, about 278,000 through its Rust bindings and about 268,000 through its Python bindings, against about 83,000 for gRPC on tonic, 21,000 for FastAPI and 15,000 for Python gRPC, in the [framework comparison](https://github.com/unum-cloud/UCall/blob/main/bench/README.md#framework-comparison).
How ² portable?
A C ABI fronts a C++23 core with POSIX, Linux epoll with AIO and io_uring, macOS and FreeBSD kqueue, and Windows IOCP and Registered I/O backends.
IOCP runs one event loop per interface.
C++, Python, Rust, Go and Mojo bindings wrap that ABI directly, with the same caller-owned polling threads.
How ³ compact?
HTTP framing, routing, and transport state live in templated headers, with one native library exporting the C interface.
What's the ⁴ twist?
For encrypted native connections, it uses the Noise secure communication protocol instead of implementing TLS.

Moreover, it's easy to use synchronous handlers, even when the underlying backend uses asynchronous IO like Linux `io_uring`.
And it provides server-side batching for high-latency batch-processing endpoints, like GPU inference tasks and OLAP database queries.
The [native examples](https://github.com/unum-cloud/UCall/blob/main/examples/README.md) demonstrate binary echo, conditional key-value writes, atomic ledger transfers, and batched inference through the C ABI.

## Performance

Requests per second from one server core, every reply verified, and each framework's multiple of FastAPI.

| Framework        |       1 KB echo |       Typed sum |
| :--------------- | --------------: | --------------: |
| UCall, C         | 291 k/s · 14.0× | 440 k/s · 31.7× |
| UCall, Rust      | 278 k/s · 13.4× | 403 k/s · 29.1× |
| UCall, Python    | 268 k/s · 12.9× | 367 k/s · 26.4× |
| actix-web        | 247 k/s · 11.9× | 281 k/s · 20.2× |
| axum             | 227 k/s · 10.9× | 265 k/s · 19.1× |
| gRPC, Rust tonic | 82.7 k/s · 4.0× |  108 k/s · 7.8× |
| gRPC, Python     | 14.8 k/s · 0.7× | 15.0 k/s · 1.1× |
| FastAPI          | 20.8 k/s · 1.0× | 13.9 k/s · 1.0× |

The Python bindings stay within 8% of the native server, as the handler runs on the polling thread with no event loop in between.
Measured on one core of an Intel Core i9-13950HX; four-core runs and latency percentiles are in the [benchmark guide](https://github.com/unum-cloud/UCall/blob/main/bench/README.md#framework-comparison).

## Quickstart

Python, Rust and Go install from their registries, while C and C++ build from a checkout with CMake, and Mojo through Pixi:

```sh
pip install ucall                                # Python
cargo add ucall                                  # Rust
go get github.com/unum-cloud/ucall/golang@main   # Go
```

Every binding tells one story: a server routes `GET /hello/{name}`, a client in the same program calls `/hello/world`, and the program checks the answer reads `Hello, world`.
In C, one thread drives both, since a client bound to the server's event loop advances whenever that loop is polled:

```c
#include <stdio.h>
#include <string.h>

#include "ucall/ucall.h"

static int failed(ucall_outcome_t const* outcome) {
    if (outcome->status == ucall_status_success_k) return 0;
    fprintf(stderr, "%s: %s\n", ucall_status_name(outcome->status), outcome->message);
    return 1;
}

static void hello(ucall_server_t server, ucall_received_http_request_t request, void* context) {
    char const* greeting = (char const*)context;
    ucall_outcome_t outcome = {0};
    ucall_bytes_view_t name = {0};
    ucall_server_request_path_parameter_t parameter = {.server = server,
                                                       .outcome = &outcome,
                                                       .request = request,
                                                       .name = {(ucall_byte_t const*)"name", 4},
                                                       .value = &name};
    ucall_server_request_path_parameter(&parameter);
    ucall_reply_part_t parts[2] = {
        {.kind = ucall_reply_part_bytes_k, .data.bytes = {(ucall_byte_t const*)greeting, strlen(greeting)}},
        {.kind = ucall_reply_part_bytes_k, .data.bytes = name}};
    ucall_server_reply_vectored_t reply = {.server = server,
                                           .outcome = &outcome,
                                           .request = &request,
                                           .parts = parts,
                                           .parts_count = 2};
    ucall_server_reply_vectored(&reply);
}

static char greeting[] = "Hello, ";

int main(void) {
    ucall_network_interface_t listener = {.address = {(ucall_byte_t const*)"127.0.0.1:0", 11},
                                          .max_concurrent_connections = 1};
    ucall_server_options_t options = {.interfaces = &listener, .interfaces_count = 1}, resolved = {0};
    ucall_server_t server = NULL;
    ucall_outcome_t outcome = {0};
    ucall_server_init_t init = {.server = &server, .outcome = &outcome, .options = &options, .resolved = &resolved};
    ucall_server_init(&init);
    if (failed(&outcome)) return 1;
    ucall_server_add_http_endpoint_t route = {.server = server,
                                              .outcome = &outcome,
                                              .uri_template = {(ucall_byte_t const*)"/hello/{name}", 13},
                                              .verb = ucall_verb_get_k,
                                              .callback = hello,
                                              .context = greeting};
    ucall_server_add_http_endpoint(&route);
    if (failed(&outcome)) return 1;

    // A client bound to the server's event loop advances whenever that loop is polled.
    ucall_client_options_t client_options = {.max_concurrent_connections = 1, .server = server};
    ucall_client_t client = NULL;
    ucall_client_init_t client_init = {.client = &client, .outcome = &outcome, .options = &client_options};
    ucall_client_init(&client_init);
    if (failed(&outcome)) return 1;
    char url[128];
    ucall_bytes_view_t address = resolved.interfaces[0].address;
    snprintf(url, sizeof url, "http://%.*s/hello/world", (int)address.length, (char const*)address.data);
    ucall_client_call_t call = {.client = client,
                                .outcome = &outcome,
                                .url = {(ucall_byte_t const*)url, strlen(url)},
                                .verb = ucall_verb_get_k};
    ucall_client_call(&call);
    if (failed(&outcome)) return 1;

    ucall_completed_call_t completed = {0};
    ucall_server_take_call_t poll = {.server = server, .outcome = &outcome, .timeout_microseconds = 1000};
    ucall_client_take_completed_call_t take = {.client = client, .outcome = &outcome, .call = &completed};
    do {
        ucall_server_take_call(&poll);
        if (failed(&outcome)) return 1;
        ucall_client_take_completed_call(&take);
    } while (outcome.status == ucall_status_would_block_k);
    if (failed(&outcome) || failed(&completed.outcome)) return 1;
    ucall_bytes_view_t body = {0};
    ucall_client_response_body_t body_read = {.response = completed.response, .outcome = &outcome, .body = &body};
    ucall_client_response_body(&body_read);
    printf("%.*s\n", (int)body.length, (char const*)body.data);
    int greeted = body.length == 12 && memcmp(body.data, "Hello, world", 12) == 0;

    ucall_client_response_free(completed.response);
    ucall_client_free(client);
    ucall_server_stop(server);
    ucall_server_free(server);
    return greeted ? 0 : 1;
}
```

Compile it against the installed library through `pkg-config`, then run it:

```sh
cc examples/hello.c $(pkg-config --cflags --libs ucall) -o hello && ./hello
```

The same program in [C++](https://github.com/unum-cloud/UCall/blob/main/cpp/README.md#quickstart), [Python](https://github.com/unum-cloud/UCall/blob/main/python/README.md#quickstart), [Rust](https://github.com/unum-cloud/UCall/blob/main/rust/README.md#quickstart), [Go](https://github.com/unum-cloud/UCall/blob/main/golang/README.md#quickstart) and [Mojo](https://github.com/unum-cloud/UCall/blob/main/mojo/README.md#quickstart) opens each binding's guide.

## Architecture

### Asynchronous Engine for Synchronous Applications

Talking to remote services over a network can cost much more than the local computation that handles a request.
Moreover, the packet exchange between the application and the network card involves multiple context switches and kernel calls.
To mitigate these latencies, UCall uses several asynchronous IO mechanisms under the hood, like `io_uring`.
Now the question is, how to expose this asynchrony to the user code?

The UCall way is to keep the application code synchronous.
No `async`/`await` keywords or `future`/`promise` handles.
For lightweight operations, a handler stays an ordinary synchronous function.
For heavy operations, there is no secret pill, but there is a common "latency hiding" trick - batching.

Batch endpoints group independent requests by their configured size and latency budgets.
Endpoint callbacks run synchronously on the application polling caller; a deadline cannot preempt a callback.
Registering a batch endpoint returns its `ucall_http_batch_endpoint_t` handle.
Each batch endpoint has one queue fed by every event loop and one application thread polling that handle through `ucall_server_take_pooled_batches()`, so its callback never runs on an event loop.
With `max_pipelined_requests` on an interface and `max_pipelined_calls` on a client, one connection holds several requests at once, so a single client can fill a batch; replies still leave in request order.
Replies ready together leave in one gathered send, as many as the socket's send buffer takes, where the backend gathers, as every POSIX one does.

### Caller-Owned Polling

Select the backend and a CPU class ceiling in the server or client configuration; the newest compiled class fitting both the ceiling and the machine runs, and the resolved options name it.
The polling threads must support the picked CPU class; `serial` is a conservative choice when their capabilities differ from the initialization thread's.
UCall creates no threads.

Register server routes from any thread until the first loop opens or the first stop; later registrations answer `ucall_status_contended_k`.
`ucall_server_take_call()` advances one loop with a bounded wait; a zero timeout performs one nonblocking progress round.
`ucall_server_take_calls()` drives that loop continuously until shutdown.
Each loop has one application owner, and `ucall_server_stop()` can wake it from another thread.
The first stop drains: listeners close, idle connections close, and every request already held gets its reply, announced as its connection's last, the loop answering 504 itself for those no handler replied to by the reply deadline.
A second stop cuts the replies still in flight; there is no drain timeout.
An interface takes a `listen_descriptor` in place of an address, accepting on a socket systemd or a supervisor passed in, TCP or AF_UNIX, and never closing it.
Once an interface holds its whole connection budget, a new peer evicts the idle keep-alive connection that progressed least recently.
A connection that has not yet carried a request is never idle in this sense, so it is never evicted: its peer may have sent that request already.
With none idle, the new peer parks, and a second arrival evicts a connection whose finished reply sent nothing since the parking; connections waiting on a handler are never cut, and nothing is cut by a deadline.
A server sets no deadlines on its peers, only on its handlers: a request no reply claimed within `reply_timeout_microseconds`, 30 seconds unless set, is answered 504 by its loop, and a reply after that answers `ucall_status_already_exists_k`.
A client bounds its own calls with `timeout_microseconds`.

`ucall_client_call()` submits an exchange and returns its acceptance result.
Each accepted call produces one final record through `ucall_client_take_completed()`, which drives I/O and retrieves completion batches.
Initialize, submit, poll, and free a client on the same owner thread.
Keep request inputs allocated and unchanged until their completion is retrieved.
After retrieval, the caller owns each response until `ucall_client_response_free()`, even past client teardown.
A response is capped by the client's `max_response_bytes`, which takes the kernel's largest receive buffer by default, as `max_request_bytes` caps a server's requests.
Stop and join server polling threads before freeing the server.

The client resolves host names itself, through a stub resolver its own event loop drives, so a lookup never blocks the polling thread.
It reads `/etc/resolv.conf` with its `search` and `ndots` options and `/etc/hosts` on POSIX, and the adapters' settings on Windows.
Queries for AAAA and A go over UDP and retry over TCP when truncated, follow CNAME chains, and cache answers and refusals for their TTL.
Connections race the answered addresses Happy Eyeballs style, alternating IPv6 and IPv4 from IPv6, waiting 50 ms for an AAAA answer behind an A one, and starting the next address 250 ms after the previous one.
The client's `log` sink reports dials that fail every address, refused handshakes and refused redirects, in the same human or JSON lines the server writes.

### Encryption: From TLS to Noise

There is a good reason to implement TLS in a networking library - it's the most widespread encryption standard on the Internet.
There is also every reason not to - TLS is a massive and complex standard, with multiple versions, dozens of cipher suites, countless configuration options, error-prone details, and poor ergonomics.
Integrating TLS properly even using OpenSSL, BoringSSL, LibreSSL, and mbedTLS in a clean & performant way in line with principles of Unum - failed twice over two years.

Moreover, the certificate management, PKI, and trust chains are an absolute ergonomic nightmare.
There is a better way... that is broadly deployed, but little known.
The Noise Protocol Framework!

UCall uses a `protocol+transport` URL scheme convention (like Docker's `http+unix://`) to explicitly specify the transport: `http://` or `http+noise://`.
Noise uses a Diffie-Hellman __(DH)__ key exchange to establish a shared secret between the client and server, with the handshake pattern determining which keys each side must know.
Several handshake patterns are defined, each suitable for different use cases:

- __XX__: Full mutual authentication where both parties authenticate each other during the handshake.
  Best for peer-to-peer scenarios or when the server doesn't have a fixed identity known in advance.
- __IK__: Client knows the server's public key in advance (Identity Known).
  Provides faster handshakes and is ideal for typical client-server architectures, similar to TLS with certificate pinning.
- __KK__: Both parties know each other's public keys beforehand (Known Known).
  A server interface names the one initiator key it admits through `noise_peer_key`, and a client names the server's key per call.

`ucall_noise_key_generate()` draws static keys from the operating system's entropy, and `ucall_noise_key_derive()` recovers the public key that peers see from a stored private one.

Noise can be implemented in several ways, depending on the choice of three cryptographic primitives: Diffie-Hellman key exchange, symmetric cipher, and hash function.
Examples of primitive combinations are:

| Name                       | Key exchange |            Cipher |    Hash |
| :------------------------- | -----------: | ----------------: | ------: |
| `25519_AESGCM_SHA256`      |   Curve25519 |       AES-256-GCM | SHA-256 |
| `25519_ChaChaPoly_SHA256`  |   Curve25519 | ChaCha20-Poly1305 | SHA-256 |
| `25519_ChaChaPoly_BLAKE2s` |   Curve25519 | ChaCha20-Poly1305 | BLAKE2s |
| `448_ChaChaPoly_SHA512`    |     Curve448 | ChaCha20-Poly1305 | SHA-512 |

UCall implements exclusively the `25519_AESGCM_SHA256` suite, and by default runs it as the hybrid `25519+MLKEM768_AESGCM_SHA256`, adding ML-KEM-768 to every handshake.
The classical suite alone is opt-in, for standard Noise peers, as [Post-Quantum](#post-quantum-hybrid-ml-kem-and-pre-shared-keys) explains.
First, it uses the [Curve25519](https://en.wikipedia.org/wiki/Curve25519) elliptic curve for the DH asymmetric key exchange to produce a shared secret.
Then, it uses the [AES-256-GCM](https://en.wikipedia.org/wiki/Advanced_Encryption_Standard) authenticated symmetric cipher for encrypting and decrypting the data.
Finally, it uses the [SHA-256](https://en.wikipedia.org/wiki/SHA-2) hash function for hashing operations during the handshake and key derivation.

Why choose AES-256-GCM and SHA-256?
Both primitives ship in [StringZilla][stringzilla], so the transport shares the engine's capability-selected kernels rather than maintaining a separate cryptographic backend.
The selected CPU class selects matching string searches, AES-GCM, SHA-256, and atomic operations together.
SHA-256 and AES-GCM have x86, Arm and Power VSX kits over each one's cryptographic instructions, X25519 has x86 and Arm kits, and ML-KEM-768 has x86, Arm, Power VSX and RVV kits, each with a serial fallback for the baseline class.

Noise itself sits __beneath__ HTTP, independently of the socket backend.
Payloads split into independently authenticated records, invisible to the protocol above.
The record bound comes from its two-byte length prefix and authentication overhead; it does not become an application message-size limit.

### Post-Quantum: Hybrid ML-KEM and Pre-Shared Keys

An attacker can record handshakes today and decrypt them once a quantum computer breaks X25519.
Two independent settings guard against that, on every interface and every call:

- __`key_exchange`__ picks the key exchange, and both sides must match.
  The default, `ucall_key_exchange_x25519_mlkem768_k`, adds ML-KEM-768 to every X25519 exchange through Noise HFS, as TLS does with `X25519MLKEM768`.
  `ucall_key_exchange_x25519_k` speaks to standard Noise peers.
- __`noise_pre_shared_key`__ is a 32-byte secret both sides hold, mixed first into the handshake as `psk0`.
  A peer without it is refused at the first message, and a plaintext interface or call carrying one is refused with `ucall_status_invalid_argument_k`.

Against an attacker who records today and owns a quantum computer later, each setting holds as follows:

| Property                                 | Classical | + psk0    | + hybrid  | Both      |
| :--------------------------------------- | :-------- | :-------- | :-------- | :-------- |
| Session confidentiality                  | broken    | holds¹    | holds²    | holds³    |
| Confidentiality after a psk theft        | n/a       | broken    | n/a       | holds     |
| Confidentiality after a static key theft | broken    | holds¹    | holds     | holds     |
| XX identities hidden                     | no        | yes⁴      | yes⁵      | yes       |
| IK initiator identity hidden             | no        | yes       | no⁶       | yes       |
| KK identities                            | none sent | none sent | none sent | none sent |
| Quantum impersonation in a handshake     | possible  | blocked⁷  | possible⁸ | blocked⁷  |

> ¹ While the psk stays secret.
> ² Unless ML-KEM breaks.
> ³ Unless both fail.
> ⁴ Sealed under the psk.
> ⁵ Both statics follow the KEM.
> ⁶ Its static precedes the KEM.
> ⁷ For anyone not holding the psk.
> ⁸ As the statics stay X25519.

What holds regardless of the setting:

- __Symmetric primitives.__ AES-256-GCM and HMAC-SHA-256 keep about 128-bit security under Grover's algorithm.
- __Combined secrets.__ The X25519 secrets, the ML-KEM secret and the psk each enter the chaining key through HKDF, and every public value enters the transcript hash, so breaking one input alone yields nothing.
- __No downgrade.__ The full pattern name, such as `Noise_IKhfs+psk0_25519+MLKEM768_AESGCM_SHA256`, is hashed first, and nothing negotiates the exchange, so a man in the middle stripping ML-KEM fails the first tag.
- __Fresh coins.__ ML-KEM seeds and coins come from the operating system and are never reused.

Static identities stay X25519, so `ucall_noise_key_t`, authorizers and key files keep their 32-byte shape.

### Authentication: Macaroons, Biscuits, and Other Pastries

__Roadmap:__ Native Macaroon and Biscuit parsers are not implemented.
The following describes the authorization model being considered; current applications inspect headers and apply their own policy.

Traditional web authentication often combines OAuth2 flows, JWTs, and session cookies.
Delegating access to part of a service can require additional token issuance, scopes, and consent flows; capability tokens offer another way to express those restrictions.

There is a better way, pioneered by Google in 2014: [Macaroons][macaroons].
A Macaroon is a bearer token built on chained HMACs that supports __attenuation__ - anyone holding a token can add restrictions to it, but nobody can remove them.
No database lookup required for verification, just the server's secret key.

```
Original token:  user=alice, account=12345
                        ↓
Alice restricts: user=alice, account=12345, time < 2025-01-01, method = GET
                        ↓
Alice gives to Bob - Bob can only read, only until January
                        ↓
Bob restricts:   user=alice, account=12345, time < 2025-01-01, method = GET, path = /api/reports/*
                        ↓
Bob gives to Carol - Carol can only read reports, nothing else
```

The cryptography (HMAC chain) guarantees that restrictions can never be removed - only added.
The server verifies the signature, then evaluates each restriction against the current request.
No round-trip to a database, no OAuth dance for delegation.

[Biscuit][biscuit] is the modern successor, replacing free-form restriction strings with a proper [Datalog][datalog] query language and swapping HMAC (symmetric) for Ed25519 (asymmetric).
This means verification requires only the server's __public__ key - multiple services can verify tokens without sharing secrets.

```datalog
// Biscuit token with Datalog restrictions
user("alice");
role("viewer");
check if time($t), $t < 2025-01-01T00:00:00Z;
check if operation($op), ["read", "list"].contains($op);
check if resource($r), $r.starts_with("/api/");
```

The proposed integration would cover time bounds, path patterns, HTTP methods, IP ranges, and application-defined restrictions.
A possible `Authorization` header format is `Authorization: Macaroon <base64>` or `Authorization: Biscuit <base64>`; the current engine does not interpret either token.

Why "pastries"?
Because capability-based tokens are delicious - they're self-contained, offline-verifiable, and delegation-friendly.
Macaroons are used by the Lightning Network for Bitcoin payments.
Biscuits power Clever Cloud's infrastructure.
Both are battle-tested at scale.

[macaroons]: https://research.google/pubs/macaroons-cookies-with-contextual-caveats-for-decentralized-authorization-in-the-cloud/
[biscuit]: https://biscuitsec.org
[datalog]: https://en.wikipedia.org/wiki/Datalog

### Protocol Identity: SPIFFE

__Roadmap:__ SPIFFE integration and SVID binding to Noise keys are not implemented.

Authentication tokens answer "what can this request do?" but not "who is making it?"
In traditional deployments, workloads authenticate using static credentials - API keys, service account tokens, or certificates manually provisioned by operators.
These secrets end up in config files, environment variables, and CI/CD pipelines, creating a sprawling attack surface.

[SPIFFE][spiffe] (Secure Production Identity Framework for Everyone) takes a different approach: workloads prove their identity through __attestation__, not secrets.
Instead of "here's my password", it's "here's cryptographic proof of what I am" - verified by inspecting process attributes, Kubernetes pod labels, AWS instance metadata, or other environmental signals.

A SPIFFE identity is a URI: `spiffe://example.com/service/api-server`.
The workload receives a short-lived identity document (SVID - SPIFFE Verifiable Identity Document), with its issuer and deployment policy controlling renewal.
No secrets in config files.
No manual certificate management.
If the workload dies and restarts, it re-attests and gets fresh credentials.

```
┌─────────────────────────────────────────────────────────────────┐
│  Traditional: Static secrets in config                          │
│  API_KEY=sk_live_abc123... ← Leaked? Game over.                 │
├─────────────────────────────────────────────────────────────────┤
│  SPIFFE: Identity from attestation                              │
│  Process starts → Agent inspects (PID, UID, k8s labels)         │
│                 → Issues a short-lived identity document        │
│                 → Renews before expiry                          │
│  No application API keys in config; workload attestation        │
│  provides the basis for issuing its identity.                   │
└─────────────────────────────────────────────────────────────────┘
```

A future integration would need to verify a binding between the SPIFFE identity and the Noise static key.
After an authenticated exchange, an application could authorize based on the client's SPIFFE ID pattern: `spiffe://prod.example.com/service/*` allows any production service, while `spiffe://prod.example.com/service/payment-*` restricts to payment services only.

The intended separation is Noise for channel encryption, SPIFFE for workload identity, and Macaroons or Biscuits for delegated capabilities.
Only the Noise transport and application peer-authorization callbacks are implemented today.

[spiffe]: https://spiffe.io

### Engineered for Performance

The shared connection automata consume completions and emit I/O requests for POSIX, Linux epoll with AIO, Linux io_uring 6.12 or 6.18, kqueue, IOCP, and Registered I/O.
HTTP framing, routing, and Noise stay in templated headers under `include/ucall/`.
One library exposes the C ABI once; server and client configuration select the backend and a compiled CPU class.
Per-CPU instantiation units specialize every enabled native queue, while ordinary C calls use their handle's fixed operation table.

The implementation uses:

- [StringZilla](https://github.com/ashvardanian/StringZilla) for SIMD searches, header normalization, SHA-256, and AES-256-GCM.
- [ForkUnion](https://github.com/ashvardanian/ForkUnion) for capability checks and extended atomic references.
- [SmashTable](https://github.com/ashvardanian/SmashTable) for fallible containers and the examples' strictly serializable transactions.
- [mlkem-native](https://github.com/pq-code-package/mlkem-native) for ML-KEM-768, compiled unmodified once per kit, with HOL-Light proofs of its x86 and Arm assembly.

There is no OpenSSL, no libsodium, and no third-party Noise implementation.
The Curve25519 implementation lives separately from StringZilla's symmetric cipher and hash kernels.

[stringzilla]: https://github.com/ashvardanian/StringZilla

### REST Interface

The C ABI exposes path, query, header, and body views for REST-style APIs:

- __Path Parameters__: Captured by URI templates, e.g., `/users/{user_id}/posts/{post_id}`, through `ucall_server_request_path_parameter()`
- __Query Parameters__: Looked up by name, e.g., `/search?q=rust&limit=10`, through `ucall_server_request_query_parameter()`
- __JSON Body__: Applications parse raw body bytes, e.g., `{"temperature": 0.7, "max_tokens": 100}`, and the Python bindings bind typed handler parameters from it
- __Multipart Body__: Files and metadata in one request, read part by part through `ucall_server_request_part()`
- __Header Fields__: Looked up by case-insensitive name through `ucall_server_request_header()`, or walked in arrival order through `ucall_server_request_fields_count()` and `ucall_server_request_field()`, as a proxy forwards a head whole
- __Raw Query__: The whole query after the first `?` through `ucall_server_request_query()`
- __Peer Address__: The IPv4, IPv6 or AF_UNIX address a connection came from, beside its interface and authenticated Noise key, through `ucall_server_request_peer()`

Paths and query values arrive as sent, and `ucall_decode_percent()` decodes their `%XX` escapes, reading `+` as a space in a query and refusing a `%` without two hexadecimal digits.
Field names arrive lowercased, as the parser keeps them, and values trimmed; a client response's fields read the same way through `ucall_client_response_fields_count()` and `ucall_client_response_field()`.

Routing is exact, as in axum and Envoy: an empty segment is a segment, so `/users`, `/users/` and `//users` are three different paths.
Literal segments match before parameters, which never take an empty segment, and both before a trailing wildcard.
A path no route takes answers 404, and a path whose routes take other verbs answers 405 with an `allow` header listing them.
A GET route serves HEAD as well, an `OPTIONS` request answers 204 with the same `allow` list, and `OPTIONS *` lists every verb.
A request sending `Expect: 100-continue` gets its interim `100 Continue` once the requests before it on its connection were answered, or on a streamed endpoint once its handler first pulls the body.

### Multipart Data & Rich Types

__Roadmap:__ Python rich-type conversion and the following SDK example await implementation or migration.

A `multipart/form-data` body lets an application send files and metadata in a single HTTP request.
The client supplies the boundary parameter, and `ucall_server_request_parts_count()` and `ucall_server_request_part()` split the buffered body on it the first time a handler asks.
Each part keeps its own `Content-Disposition` name and `Content-Type`, and its payload is a view into the receive buffer, never copied, so an image or audio decoder reads it in place.
The intended Python SDK could decode `numpy.ndarray` and `PIL.Image` inputs and outputs.
The following is an illustrative design sketch, requiring future SDK support and application-provided model and index setup, for a multi-modal semantic search platform built on top of Unum's [UForm](https://github.com/unum-cloud/UForm) models and [USearch](https://github.com/unum-cloud/USearch) engine.

```python
from ucall import Server
from usearch import Index
from uform import get_model

server = Server()
model = get_model('unum-cloud/uform-vl-multilingual')

@server
def vectorize(description: str, photo: PIL.Image.Image) -> numpy.ndarray:
    image = model.preprocess_image(photo)
    tokens = model.preprocess_text(description)
    joint_embedding = model.encode_multimodal(image=image, text=tokens)

    return joint_embedding.cpu().detach().numpy()

@server
def search(vector: numpy.ndarray, top_k: int = 10):
    matches = index.search(vector, top_k)
    return matches.keys.tolist()
```

The intended wire interface could be called with standard tools like `curl`; this route is part of the sketch above:

```sh
curl -X POST http://localhost:8545/vectorize \
  -F "description=A cat in a hat" \
  -F "photo=@image.jpg"
```

### Client-Side Batching ≠ Server-Side Batching

When building high-throughput applications, it's common to batch multiple requests together on the client side to reduce network overhead.
That batch is one request from one client, which the server must split, dispatch and reassemble itself.
Server-side batching instead collects independent HTTP requests from different clients and every polling loop into each batch endpoint's queue, and passes their retained handles as a counted array.
Each request keeps its own response and transaction boundary, as the [key-value and ledger examples](https://github.com/unum-cloud/UCall/blob/main/examples/README.md) demonstrate.

### Resumable Uploads & Downloads

__Roadmap:__ Resumable-transfer policies and streaming multipart access are not implemented.

There is no one unique way to deal with resumable or chunked uploads and downloads.
The most common approaches for uploads and downloads are sadly not symmetric.

|          | Upload                            | Download                                  |
| -------- | --------------------------------- | ----------------------------------------- |
| Standard | Tus.io                            | HTTP range requests (RFC 7233)            |
| State    | Stateful (server tracks progress) | Stateless (client decides ranges)         |
| Headers  | `Upload-Offset`, `Tus-Resumable`  | `Range`, `Accept-Ranges`, `Content-Range` |
| Methods  | `POST`, `PATCH`, `HEAD`           | `GET` with `Range` header                 |
| Usage    | Vimeo                             | Browsers and download clients             |

Streaming multipart is another upload design, but continuation after a failure requires an application-level protocol rather than multipart framing alone.

Replies can include byte ranges of files, as descriptors or as paths beneath directories an interface registers, which is what a `Range` response needs.
The event loop reads them with `O_DIRECT`, past the page cache, into windows taken from its pool, reading the next window while the previous one sends.
Every window and every reply segment of a page or more leaves through zero-copy sends wherever the kernel offers them, and a window returns to the pool once the kernel let go of it.
A shorter segment copies, as pinning it, waiting for the kernel's notification and releasing it cost more than the copy.
Under Noise each read leaves a gap behind every record's payload for its tag and the next record's header, so records seal in place inside the window.
IOCP does not yet send file parts over Noise connections.

### Other Functional HTTP Headers

The C ABI exposes request headers and accepts application-supplied response headers.
The following are useful application-level conventions; they do not imply built-in rate limiting, caching, tracing, or security policies.

__Rate Limiting & Flow Control__ (Server → Client):

- `X-RateLimit-Limit`: Maximum requests allowed per time window
- `X-RateLimit-Remaining`: Remaining requests before hitting the limit
- `X-RateLimit-Reset`: Unix timestamp when the rate limit counter resets
- `Retry-After`: Seconds to wait before retrying (with 429/503 status codes)
- `X-Backoff-Ms`: Custom millisecond-precision backoff hint
- `X-Queue-Depth`: Current server queue depth for client-side load awareness

__Request Correlation & Tracing__ (Bidirectional):

- `X-Request-ID` / `X-Correlation-ID`: Unique identifier linking logs and metrics across services
- `X-Trace-ID` / `X-Span-ID`: Application-defined distributed tracing identifiers

__Caching & Validation__:

- `ETag` (Server → Client): Resource fingerprint for cache validation
- `If-None-Match` (Client → Server): Conditional request using ETag, returns 304 if unchanged
- `Last-Modified` (Server → Client): Resource modification timestamp
- `If-Modified-Since` (Client → Server): Conditional request using timestamp
- `Cache-Control`: Caching directives (`max-age`, `no-cache`, `no-store`, `private`, `public`)
- `Vary`: Indicates which request headers affect response caching

__Performance & Observability__ (Server → Client):

- `X-Response-Time`: Server-side processing time in milliseconds
- `Server`: Server software identification (e.g., `UCall/1.0`)

__Security__ (Server → Client):

- `X-Content-Type-Options: nosniff`: Prevents MIME-type sniffing attacks
- `X-Frame-Options`: Clickjacking protection (`DENY`, `SAMEORIGIN`)
- `Content-Security-Policy`: Controls resource loading to prevent XSS attacks

### Streaming

Streamed replies are implemented: `ucall_server_reply_begin()`, `ucall_server_reply_append()` and `ucall_server_reply_end()` send a chunked body from any thread, long after the callback returned.
Streamed request bodies are implemented too: an endpoint registered with `ucall_body_delivery_streamed_k` runs once the head parsed, and each `ucall_server_request_body_chunk()` takes every byte decoded since the last one, finishing later through its outcome when none arrived yet.
The C++ binding exposes both on a `request_t`, which one thread at a time owns, and the Python, Rust, Go and Mojo bindings through a detached request a worker finishes, each described in its Files & Streams section.
The connection reads on only as the handler pulls, so a slow handler slows its own peer and nobody else, and no request pipelined behind the body parses before the body ended.
Buffered requests are capped by `max_request_bytes`, which defaults to the largest receive buffer the kernel grants a socket; past it the reply is 413.

### Observability & Metrics

Every event loop sends StatsD/DogStatsD datagrams to an explicitly configured endpoint, on a connected UDP socket of its own driven by the loop's I/O backend.
Metrics are __opt-in__: `metrics_address` names an endpoint such as `127.0.0.1:8125`, and an empty view sends nothing.
A server should never send packets to a port its operator didn't ask for.

Each `metrics_interval_microseconds`, one second by default, a loop reports the deltas of its counters since its last delivered datagram, its live connections per interface, and its refusals by status.
Loop zero also reports every batch endpoint's queue and counters.
Request latencies, sampled at `metrics_sample_rate`, ride the same datagrams, which never pass the path MTU:

```statsd
myapp.requests:1830|c|#env:prod,region:us-east,loop:0
myapp.connections:127|g|#env:prod,region:us-east,loop:0,interface:0
myapp.refused:4|c|#env:prod,region:us-east,loop:0,interface:0,status:413
myapp.latency:0.045|ms|@0.1|#env:prod,region:us-east,endpoint:/sum,method:POST,status:200
myapp.batch.queue:8|g|#env:prod,region:us-east,endpoint:/infer
```

A server names the endpoint, prefix, tags and latency sample rate in its options, as this C configuration does for the lines above:

```c
ucall_bytes_view_t const tags[] = {{(ucall_byte_t const*)"env:prod", 8}, {(ucall_byte_t const*)"region:us-east", 14}};
ucall_server_options_t config = {
    .metrics_address = {(ucall_byte_t const*)"127.0.0.1:8125", 14},
    .metrics_sample_rate = 0.1,                          // A latency line for one request in ten
    .metrics_prefix = {(ucall_byte_t const*)"myapp", 5}, // Metric names become "myapp.requests"
    .metrics_tags = tags,                                // Global tags for every line
    .metrics_tags_count = 2,
};
```

A datagram that fails to send is dropped, and the next one includes its counters, so collectors see every request counted once.

## FastAPI UX Comparison

Both columns serve the same typed endpoint; UCall's [Python bindings](https://github.com/unum-cloud/UCall/blob/main/python/README.md) bind its parameters in C and answer on the polling thread.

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
<td>

```python
from fastapi import FastAPI

server = FastAPI()

@server.get('/sum')
def sum(a: int, b: int):
    return a + b

import uvicorn
uvicorn.run(server, host='0.0.0.0', port=8000)
```

</td>
<td>

```python
import ucall

server = ucall.Server(ucall.Interface('0.0.0.0:8000'))

@server.get('/sum')
def sum(a: int, b: int):
    return a + b

server.run()
```

</td>
</tr>
</table>

## Differences & Limitations

### Where Would You Prefer WebRTC?

WebRTC DataChannels offer message-oriented communication with configurable reliability.
That is a different tradeoff from UCall's TCP byte streams.

TCP's head-of-line blocking matters on lossy networks.
In TCP, if a packet is lost, all subsequent packets are held back until the lost packet is retransmitted and received.
On reliable networks, there should be no noticeable difference.
In the future, WebRTC DataChannels may be added.

### What About HTTP/2?

UCall currently supports HTTP/1.1.
HTTP/2 adds several important features:

- Extended `CONNECT` for protocols that tunnel bidirectional traffic.
- Multiplexing multiple streams over a single TCP connection to improve resource utilization.
- Header compression using `HPACK` to reduce bandwidth usage for common and repetitive headers.

Those are all useful features.
Still, maintaining dynamic decompression tables for `HPACK` isn't trivial.
Moreover, the `CONNECT` has its own nested state machine inside each stream.
Many such streams can be active simultaneously within the same TCP connection.
All of that increases the attack surface and the potential for bugs and didn't align with UCall's design goals.

### Why not HTTP/3 and QUIC?

UCall currently only operates on top of TCP.
Building around UDP has been a long-standing ambition for Unum since inception in 2015, and a QUIC-like protocol with Noise encryption makes a lot of sense, but it's far less compatible with existing infrastructure.
So for now, UCall focuses on TCP-based communication and HTTP/1.1 interoperability.

### What Will You Miss From FastAPI?

FastAPI comes with a rich ecosystem of plugins and extensions for authentication, database integration, OpenAPI schema generation, and more.

UCall supports routes like `/users/{id}` natively, including named parameters and greedy suffixes, matched exactly as the [REST Interface](#rest-interface) section describes.
The current gaps are higher-level SDK ergonomics, automatic schema generation, rich-type conversion, and the authentication integrations discussed above.

### What If You Love TLS?!

If you really need TLS, you can always deploy UCall behind a reverse proxy, like Nginx or Envoy.
They will handle all the TLS termination and forward decrypted HTTP traffic to UCall over a local network interface.
This is a common pattern in production deployments, as it allows to offload TLS processing from the application server.
The following deployment template assumes your application image binds plaintext HTTP on port 8080; replace the image and certificate paths for your deployment:

```yaml
services:
  nginx:
    image: nginx:alpine
    ports:
      - "443:443"
      - "80:80"
    volumes:
      - ./nginx.conf:/etc/nginx/nginx.conf:ro
      - ./certs:/etc/nginx/certs:ro
    depends_on:
      - ucall

  ucall:
    image: your-ucall-application:latest
    expose:
      - "8080"
```

And the corresponding `nginx.conf`:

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

server {
    listen 80;
    server_name api.example.com;
    return 301 https://$server_name$request_uri;
}
```

## Compatibility

Every binding wraps the same C ABI, so the features below differ only where a language has no way to spell one.

| Feature                                      |  C  | C++ | Python | Rust | Go  | Mojo |
| :------------------------------------------- | :-: | :-: | :----: | :--: | :-: | :--: |
| Routes with path parameters                  |  ✓  |  ✓  |   ✓    |  ✓   |  ✓  |  ✓   |
| Handlers with typed parameters               |     |     |   ✓    |      |     |      |
| Batch endpoints                              |  ✓  |  ✓  |   ✓    |  ✓   |  ✓  |  ✓   |
| File, path and streamed replies              |  ✓  |  ✓  |   ✓    |  ✓   |  ✓  |  ✓   |
| Streamed request bodies                      |  ✓  |  ✓  |   ✓    |  ✓   |  ✓  |  ✓   |
| Pipelined client calls                       |  ✓  |  ✓  |   ✓    |  ✓   |  ✓  |  ✓   |
| Noise XX, IK, KK and psk0, hybrid by default |  ✓  |  ✓  |   ✓    |  ✓   |  ✓  |  ✓   |
| Peer authorizers                             |  ✓  |  ✓  |   ✓    |  ✓   |  ✓  |  ✓   |
| Loop and batch statistics                    |  ✓  |  ✓  |   ✓    |  ✓   |  ✓  |  ✓   |
| StatsD metrics and log sinks                 |  ✓  |  ✓  |   ✓    |  ✓   |  ✓  |  ✓   |
| `await` on deferred replies                  |     |  ✓  |   ✓    |  ✓   |     |      |

| Platform | Backends                                      | Architectures           |
| :------- | :-------------------------------------------- | :---------------------- |
| Linux    | io_uring 6.12 and 6.18, epoll with AIO, POSIX | x86, Arm, RISC-V, POWER |
| macOS    | kqueue, POSIX                                 | Arm, x86                |
| FreeBSD  | kqueue, POSIX                                 | x86, Arm                |
| Windows  | Registered I/O, IOCP                          | x86, Arm                |

### Build From Source

A source build needs a C++23 compiler: GCC 15, Clang 22 with libstdc++ 15 or libc++ 22, Xcode 26 or VS 2026.
Building from source needs CMake 4.3.
It pulls StringZilla, ForkUnion and SmashTable as submodules:

```sh
git clone --recursive https://github.com/unum-cloud/UCall.git && cd UCall
cmake -B build_release -D CMAKE_BUILD_TYPE=Release -D UCALL_BUILD_LIBRARIES=ON
cmake --build build_release --parallel
cmake --install build_release --prefix ~/.local
```

> The install holds the C and C++ headers, `libucall_static`, `libucall_shared`, a `ucall.pc`, and a CMake package naming `ucall::abi`, `ucall::cpp`, `ucall::static` and `ucall::shared`, which a C program links like any C library.
> It also holds `ucall`, a command-line client for one HTTP or Noise call, as in `ucall -d @body.json http://127.0.0.1:8080/echo`.
> `-H` adds a header line, `-d @-` reads the body from standard input, `-i` prints the status line and every response field before the body, and `--server-key` pins the server for an `http+noise://` URL.
> `ucall keygen FILE` writes a fresh Noise private key and prints its public half, and the exit code is 0 for a 2xx answer and the status's hundreds digit otherwise.
> Leaving `UCALL_BUILD_LIBRARIES` off still declares both libraries, but builds them only for a target that links them and installs neither.

`pip install .` builds the Python bindings from the same checkout, and `cargo build` the Rust crate; the [contributing guide](https://github.com/unum-cloud/UCall/blob/main/CONTRIBUTING.md) lists the presets, tests and cross builds.

## Build Variants

UCall grows with the I/O backends, CPU classes and extras a build keeps, and a backend or class left out answers `ucall_status_unsupported_k` when a server or client asks for it.

- __One backend.__
  `UCALL_WITH_POSIX`, `UCALL_WITH_LINUX_EPOLLAIO`, `UCALL_WITH_BSD_KQUEUE`, `UCALL_WITH_WINDOWS_IOCP` and `UCALL_WITH_WINDOWS_RIO` take `OFF`, and each queue left out drops its instantiation from every CPU class, shrinking the library and its compile time.
- __io_uring.__
  `UCALL_WITH_LINUX_URING`, on for Linux, adds both io_uring variants and fetches liburing, built as a static archive with the same compilers, so neither the build nor the installed library needs a system liburing.
- __Multiversioning.__
  `UCALL_MULTIVERSIONED`, on by default, compiles a unit per CPU class, an X25519 unit per kit, and an unmodified mlkem-native copy per ML-KEM-768 kit, making the largest library and the longest compile.
  Off, the build keeps the one class `UCALL_MARCH` implies and its kits, the leanest library.
- __Examples and tools.__
  `UCALL_BUILD_EXAMPLES`, `UCALL_BUILD_BENCH` and `UCALL_BUILD_TOOLS` add executables over {fmt}, taken from the system or fetched, the examples also fetch NumKong for the inference server, and `UCALL_BUILD_PYTHON` fetches yyjson for JSON bodies.

### Multiversioned and Monoversioned Builds

UCall compiles in one of two shapes, picked by `UCALL_MULTIVERSIONED`.

- __Multiversioned builds are for distribution.__
  One binary runs well across diverse machines, because each CPU picks its own class at runtime.
  This is the default, and the shape of the Python wheels and the Rust crate.
- __Monoversioned builds are for throughput.__
  For common hardware and data-center deployments, the binary includes only the best code for one machine.
  These are the leanest binaries: they start fast and take little memory and disk.
  Outside that machine they refuse cleanly with `ucall_status_unsupported_k`, never crashing and never falling back to slower code in silence.
- __The switches.__
  `UCALL_MULTIVERSIONED=OFF` picks the second shape and `UCALL_MARCH` names its CPU floor.
  The `xeon4`, `xeon6`, `grace`, `vera` and `venice` presets spell whole machines by their CPUs.

A monoversioned build compiles the single `monoversioned` CPU class in place of the ladder of named ones.

## Experimental Parts

Experimental parts work today.
What we reserve is the right to change them before the final release: their ABI, what the default binaries include, the compilation matrix, and the set of metrics and backends.

- __Hybrid handshakes.__
  The `hfs` patterns follow the Noise HFS extension's prose rule where its table disagrees, on `KKhfs`, as snow does, so their wire format may change if the extension settles otherwise.
- __Windows queues.__
  A Windows interface, over IOCP or Registered I/O, accepts on one event loop and answers `ucall_status_unsupported_k` to more, as a socket belongs to one completion port.
- __Header-only templates.__
  `include/ucall/` makes no stability promise, and only the C ABI in `c/ucall/` is versioned.

## Repository Layout

| Directory                                      | Holds                                                            |
| :--------------------------------------------- | :--------------------------------------------------------------- |
| `c/`                                           | The C ABI headers and a C caller¹                                |
| `include/ucall/`                               | The C++23 templates: HTTP, DNS, Noise, I/O queues and loops      |
| `src/`                                         | The library exporting the C ABI, one unit per compiled CPU class |
| `cpp/`, `python/`, `rust/`, `golang/`, `mojo/` | The bindings, each with its own guide                            |
| `tools/`                                       | The `ucall` command-line client and a shared server²             |
| `examples/`                                    | `hello.c`, and echo, key-value, ledger and inference servers     |
| `bench/`                                       | The benchmark driver and the framework comparison                |
| `test/`                                        | Native, Python and fuzzing suites                                |
| `verification/`                                | Spin models of the concurrent protocols                          |
| `cmake/`                                       | Build helpers and cross toolchains                               |

> ¹ `ucall.h`, `types.h`, `server.h` and `client.h`.
> ² The server the examples and the benchmarks share.

## Citation

If UCall helps your research or product, please cite it:

```bibtex
@software{Vardanian_UCall,
  author = {Vardanian, Ash},
  title = {{UCall: Low-Latency Client-Server Communication Engine Built around Noise, io\_uring \& SIMD}},
  doi = {10.5281/zenodo.7951496},
  url = {https://www.unum.cloud/docs/ucall},
  license = {Apache-2.0}
}
```

## License

Licensed under the Apache License, Version 2.0.
See `LICENSE` for details.
