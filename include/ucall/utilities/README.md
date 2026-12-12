# Utilities Headers

`utilities/` holds what every other UCall layer leans on: platform identities, byte views, and the socket, clock and file calls each operating system spells its own way.
Nothing here knows about HTTP, Noise or a server.

## Files

- `types.hpp`: platform and system-call identities, page and sentinel constants, `cpu_ceiling_t`, `publish`, allocator-aware ownership and `highest_kit`.
- `sockets.hpp`: `monotonic_ns`, `deadline_after`, `socket_open`, `socket_option`, `socket_poll`, `socket_close` and host address enumeration.

## One Spelling

Linux, macOS, FreeBSD and Windows agree on what a socket does and disagree on how to ask for it.
`sockets.hpp` gives each call one name and one error convention, so the I/O backends in [`io/`](../io/README.md) differ only where the kernels differ.
`socket_error` folds Windows error codes into the `errno` values every other system already reports.

## Kit Selection

`highest_kit` picks, at compile time, the first kernel kit that this build compiled and the given capabilities run, falling back to a floor.
Each kit states its own needs, so a ladder names kits whose bodies this build lacks without compiling them.
`cpu_ceiling_t` is what one server or client may use, picked once at init: the StringZilla kernels its kits run and the ForkUnion atomics it synchronizes with.

## Fallible Storage

UCall never throws and never aborts on a failed allocation.
`allocator_delete` and its helpers build and free objects through a caller's allocator, and `publish` records a status and a message into `ucall_outcome_t` for the binding to raise in its own language.

## Limits

- __Current systems only:__ the calls target today's Linux, macOS, FreeBSD and Windows, with no shims for older ones.
- __No ownership of descriptors:__ a socket opened here is closed by the layer that asked for it.
