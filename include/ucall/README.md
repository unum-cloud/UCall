# UCall Templates

`include/ucall/` holds the header-only templates UCall's servers and clients are built from: I/O queues, HTTP framing and routing, a stub DNS resolver, the Noise tunnel, and the event loops over them.
They serve advanced users composing their own queues, kits or networks rather than calling the library.

## Getting Them

`ucall::header` is the whole `include/ucall/` tree, linking `ucall::abi` and the header targets of StringZilla, ForkUnion and SmashTable that the tree includes.
Vendoring UCall through `FetchContent` fetches those siblings at the commits UCall pins, and the one target brings them all:

```cmake
FetchContent_Declare(ucall GIT_REPOSITORY https://github.com/unum-cloud/UCall.git GIT_SHALLOW TRUE)
FetchContent_MakeAvailable(ucall)
target_link_libraries(your_target PRIVATE ucall::header)
```

An install carries the tree, the siblings and the `ucall::header` export only when configured with `UCALL_INSTALL_HEADER=ON`, as [the build controls](../../cmake/README.md#installing) describe.
These headers carry no stability promise: their names, layouts and signatures change with the queues that instantiate them, in any release.
The C ABI of `c/ucall/*.h` and the C++ SDK of `cpp/ucall/*.hpp` are the versioned surfaces, so pin a commit, not a version, when building on the templates.

## Layers

Each folder builds on the ones above it, opens `unum::ucall::<folder>` and is spelled `"ucall/<folder>/..."` in includes.

| Folder                          | Holds                                                                    |
| :------------------------------ | :----------------------------------------------------------------------- |
| `utilities/`                    | Outcomes, byte views, descriptors, CPU ceilings and per-OS socket calls  |
| [`io/`](io/README.md)           | One queue per kernel interface, from POSIX `poll` to io_uring and IOCP   |
| [`http/`](http/README.md)       | Incremental framing, routing, multipart and percent-decoding over views  |
| `dns/`                          | The stub resolver's records, query composition and per-OS configuration  |
| [`tunnel/`](tunnel/README.md)   | The Noise record layer, its SHA-256, AES-GCM, X25519 and ML-KEM-768 kits |
| [`network/`](network/README.md) | Event loops, admission, replies, batching, metrics, servers and clients  |

`network.hpp` is the umbrella, holding `network_variant`, the alias-only descriptor every `network/` template takes, and `serial_network`.
`utilities/types.hpp` re-exports the names every folder and the C entry points share into `unum::ucall`, along with the `fu`, `st` and `uc` aliases.

## Deeper Layers

`src/` keeps the C entry points and one instantiation unit per compiled CPU class, which pair each enabled queue with each class's kits.
`tools/ucall.cpp` is the [`ucall` command-line client](../../tools/README.md), one HTTP or Noise call over the C ABI.
`test/properties.hpp` holds the oracles over these parsers that the seeded suite cases and the libFuzzer harnesses in `test/fuzz/` share, and [`verification/`](../../verification/README.md) model-checks the words the loops share across threads.
