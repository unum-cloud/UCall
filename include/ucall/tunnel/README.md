# Tunnel Headers

`tunnel/` is one connection's record layer: plaintext, or a Noise handshake followed by authenticated records.
It sits beneath HTTP and beside the socket backends, so the [`network/`](../network/README.md) transports wrap any queue in it.

## Files

- `types.hpp`: Noise modes, roles, requests, states, faults and record kinds, the record geometry, the tunnel configuration, and the step and opened results.
- `crypto.hpp`: the SHA-256, AES-256-GCM and X25519 kits and their ladders, and `secure_tunnel_crypto`, the Noise primitives and pattern state over them.
- `secure_tunnel.hpp`: `secure_tunnel`, one connection's handshake and records.
- `curve25519.hpp`: Curve25519 scalar multiplication for the Noise key exchange.
- `mlkem768.hpp`: FIPS 203 ML-KEM-768 key generation, encapsulation and decapsulation, one set per serial, Haswell, NEON, Power VSX and RVV kit.

## Noise Instead of TLS

TLS is the most widespread encryption standard on the Internet, and also a massive one: several versions, dozens of cipher suites, countless options and a certificate infrastructure on top.
Integrating it cleanly over OpenSSL, BoringSSL, LibreSSL and mbedTLS failed twice over two years.
The [Noise Protocol Framework](https://noiseprotocol.org) is broadly deployed and little known: a Diffie-Hellman handshake whose pattern decides which static keys each side knows in advance.
A URL names the transport the way Docker's `http+unix://` does, as `http://` or `http+noise://`.

| Pattern | Who knows what in advance         | Typical use                                      |
| :------ | :-------------------------------- | :----------------------------------------------- |
| XX      | Nobody; both sides authenticate   | Peers without fixed identities                   |
| IK      | The client knows the server's key | Client-server, like TLS with certificate pinning |
| KK      | Both know each other's keys       | A server admitting one named initiator           |

`ucall_noise_key_generate()` draws static keys from the operating system's entropy, and `ucall_noise_key_derive()` recovers the public key peers see from a stored private one.

## One Suite

A Noise suite names its key exchange, cipher and hash, as in `25519_ChaChaPoly_BLAKE2s` or `448_ChaChaPoly_SHA512`.
UCall implements exactly one, `25519_AESGCM_SHA256`, and by default runs it as the hybrid `25519+MLKEM768_AESGCM_SHA256`:

```text
Noise_XXhfs_25519+MLKEM768_AESGCM_SHA256       the default XX
Noise_IKhfs+psk0_25519+MLKEM768_AESGCM_SHA256  IK with a pre-shared key
Noise_KK_25519_AESGCM_SHA256                   classical KK, for standard Noise peers
```

AES-256-GCM and SHA-256 ship in [StringZilla](https://github.com/ashvardanian/StringZilla), so the tunnel shares the engine's capability-selected kernels rather than a separate cryptographic backend.
One CPU class selects matching string searches, AES-GCM, SHA-256 and atomics together.
SHA-256 and AES-GCM have x86, Arm and Power VSX kits, X25519 has x86 and Arm kits, and ML-KEM-768 has x86, Arm, Power VSX and RVV kits, each with a serial fallback.
Curve25519 lives here rather than in StringZilla, as its carries between limbs share nothing with byte-stream transforms, and ML-KEM-768 is mlkem-native compiled unmodified once per kit, with HOL-Light proofs of its x86 and Arm assembly.
There is no OpenSSL, no libsodium and no third-party Noise implementation.

## Post-Quantum Settings

An attacker can record handshakes today and decrypt them once a quantum computer breaks X25519.
Two independent settings guard against that, on every interface and every call.
`key_exchange` picks the exchange, and both sides must match: the default `ucall_key_exchange_x25519_mlkem768_k` adds ML-KEM-768 to every X25519 exchange through Noise HFS, as TLS does with `X25519MLKEM768`, while `ucall_key_exchange_x25519_k` speaks to standard Noise peers.
`noise_pre_shared_key` is a 32-byte secret both sides hold, mixed first into the handshake as `psk0`, so a peer without it is refused at the first message.
A plaintext interface or call carrying one is refused with `ucall_status_invalid_argument_k`.

Against an attacker who records today and owns a quantum computer later, each setting holds as follows.

| What the attacker wants                  | Classical | + psk0    | + hybrid   | Both      |
| :--------------------------------------- | :-------- | :-------- | :--------- | :-------- |
| Session confidentiality                  | broken    | holds ¹   | holds ²    | holds ³   |
| Confidentiality after a psk theft        | n/a       | broken    | n/a        | holds     |
| Confidentiality after a static key theft | broken    | holds ¹   | holds      | holds     |
| XX identities hidden                     | no        | yes ⁴     | yes ⁵      | yes       |
| IK initiator identity hidden             | no        | yes       | no ⁶       | yes       |
| KK identities                            | none sent | none sent | none sent  | none sent |
| Quantum impersonation in a handshake     | possible  | blocked ⁷ | possible ⁸ | blocked ⁷ |

> ¹ While the psk stays secret.
> ² Unless ML-KEM breaks.
> ³ Unless both fail.
> ⁴ Sealed under the psk.
> ⁵ Both statics follow the KEM.
> ⁶ Its static precedes the KEM.
> ⁷ For anyone not holding the psk.
> ⁸ As the statics stay X25519.

Some properties hold whatever the setting.

- __Symmetric primitives:__ AES-256-GCM and HMAC-SHA-256 keep about 128-bit security under Grover's algorithm.
- __Combined secrets:__ the X25519 secrets, the ML-KEM secret and the psk each enter the chaining key through HKDF, and every public value enters the transcript hash, so breaking one input alone yields nothing.
- __No downgrade:__ the full pattern name is hashed first and nothing negotiates the exchange, so a man in the middle stripping ML-KEM fails the first tag.
- __Fresh coins:__ ML-KEM seeds and coins come from the operating system and are never reused.

Static identities stay X25519, so `ucall_noise_key_t`, authorizers and key files keep their 32-byte shape.

## Records

Payloads split into independently authenticated records, invisible to the protocol above.
A record's two-byte length prefix bounds it at 65,535 bytes, its kind and 16-byte tag included, and that bound never becomes an application message limit.
`secure_tunnel_headroom_k` and `secure_tunnel_tailroom_k` name the gaps a sender leaves around each payload, so replies and file windows seal in place without a copy.

## Limits

- __One suite:__ no ChaCha20-Poly1305, BLAKE2 or Curve448, and no negotiation between suites.
- __No TLS:__ deployments needing it terminate TLS in a proxy, as [Why No TLS](../../../README.md#why-no-tls) shows.
- __X25519 identities:__ static keys stay classical, so a quantum attacker can impersonate a peer without a psk.

> 🚧 The `hfs` patterns follow the Noise HFS extension's prose rule where its table disagrees, on `KKhfs`, as snow does, so their wire format may change if the extension settles otherwise.
