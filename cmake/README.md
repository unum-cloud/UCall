# Build Controls

Every switch that shapes a UCall build, from the CMake targets a consumer links to the backends, CPU classes and extras a library keeps.
It serves packagers, contributors and anyone trimming a build for one machine.

## Targets

A build names five targets, and a consumer links one of the last four.
A source build needs CMake 4.3 and a C++23 compiler: GCC 15, Clang 22 with libstdc++ 15 or libc++ 22, Xcode 26 or VS 2026.

| Target          | What it carries                                                                  |
| :-------------- | :------------------------------------------------------------------------------- |
| `ucall::abi`    | The C headers of `c/ucall/`, with no library behind them                         |
| `ucall::static` | The `ucall_static` archive, every enabled backend and CPU class in one library   |
| `ucall::shared` | The `ucall_shared` library, compiled from the same units                         |
| `ucall::cpp`    | The header-only C++ SDK of `cpp/ucall/` over the C headers and the archive       |
| `ucall::header` | The templates of `include/ucall/`, with the headers of the siblings they include |

`ucall::header` links StringZilla, ForkUnion and SmashTable at the commits `cmake/ucall_siblings.cmake` pins, so vendoring UCall through `FetchContent` brings them along.
Each sibling builds from its submodule when one is checked out, and from a fetch of the pinned commit otherwise.
The [library map](../include/ucall/README.md) shows how the templates layer.

## Backends

Each operating system's I/O queues compile into the one library, and a server or client picks among them at runtime.
`UCALL_WITH_POSIX`, `UCALL_WITH_LINUX_EPOLLAIO`, `UCALL_WITH_BSD_KQUEUE`, `UCALL_WITH_WINDOWS_IOCP` and `UCALL_WITH_WINDOWS_RIO` take `AUTO`, `ON` or `OFF`.
`AUTO` lets `c/ucall/types.h` derive the backend from the target, while `ON` on an operating system lacking it stops the build.
Each queue left out drops its instantiation from every CPU class, shrinking the library and its compile time.
`UCALL_WITH_LINUX_URING`, on for Linux, adds both io_uring variants and fetches liburing, built as a static archive with the same compilers, so neither the build nor the installed library needs a system liburing.
A backend left out answers `ucall_status_unsupported_k` when a server or client asks for it by name.

## CPU Classes

A CPU class is one bundle of StringZilla string and cryptographic kernels and ForkUnion atomics, compiled in a unit of its own.
`UCALL_MULTIVERSIONED`, on by default, keeps every class the toolchain compiles, so one binary picks the best class for each machine at initialization.
That is the shape of the Python wheels and the Rust crate, and the largest library with the longest compile.

| Family   | Classes                                                          |
| :------- | :--------------------------------------------------------------- |
| Portable | `serial`                                                         |
| x86      | `intel_haswell`, `intel_skylake`, `intel_icelake`, `intel_alder` |
| Arm      | `aws_g2`, `aws_g5`, `apple_m4`                                   |
| RISC-V   | `alibaba_c930`                                                   |
| POWER    | `ibm_power10`                                                    |

Each kept class also keeps one X25519 kit, Haswell, NEON or serial, and one unmodified mlkem-native copy for its ML-KEM-768 kit, Haswell, NEON, Power VSX, RVV or serial.
`UCALL_MULTIVERSIONED=OFF` compiles the single `monoversioned` class instead, over every capability `UCALL_MARCH` implies, for the leanest binary that starts fast and takes little memory and disk.
Outside its machine a monoversioned build refuses with `ucall_status_unsupported_k`, never crashing and never falling back to slower code in silence.
`UCALL_MARCH` names the `-march` floor of UCall's units and the siblings: empty, an ISA level, `native` or a CPU name, seeded from the environment at the first configure.

## Optional Builds

Everything beyond the libraries stays off unless asked for.

| Switch                   | Adds                                                                 |
| :----------------------- | :------------------------------------------------------------------- |
| `UCALL_BUILD_LIBRARIES`  | Both libraries in the default build and the install                  |
| `UCALL_BUILD_TOOLS`      | The [`ucall` command-line client](../tools/README.md)                |
| `UCALL_BUILD_EXAMPLES`   | `hello.c` and the echo, key-value, ledger and inference servers      |
| `UCALL_BUILD_BENCH`      | The benchmark driver and server of [`bench/`](../bench/README.md)    |
| `UCALL_BUILD_TEST`       | The C ABI and native correctness suites                              |
| `UCALL_BUILD_FUZZ`       | libFuzzer harnesses for the parsers, under Clang                     |
| `UCALL_BUILD_PYTHON`     | The CPython extension, which `pyproject.toml` switches on            |
| `UCALL_BUILD_STUB`       | A stand-in for the C interface that serves no network                |
| `UCALL_BUILD_SANITIZERS` | `address` with undefined behavior, or `thread`, for UCall's own code |
| `UCALL_WERROR`           | Compiler warnings as errors                                          |

Leaving `UCALL_BUILD_LIBRARIES` off still declares both libraries, but builds them only for a target that links them and installs neither.
Tools, benchmarks, examples and tests print through {fmt}, taken from the system or fetched.
The examples also fetch NumKong for the inference server, and the Python extension fetches yyjson for JSON bodies.

## Installing

An install with `UCALL_BUILD_LIBRARIES=ON` lands everything a C or C++ program needs, under the `sdk` component:

```sh
cmake -B build_release -D CMAKE_BUILD_TYPE=Release -D UCALL_BUILD_LIBRARIES=ON
cmake --build build_release --parallel
cmake --install build_release --prefix ~/.local
```

The tree holds the C and C++ headers, `libucall_static`, `libucall_shared`, the `ucall` client, a `ucall.pc` naming the shared library, and a CMake package for `find_package(ucall)`.
The package exports `ucall::abi`, `ucall::cpp`, `ucall::static` and `ucall::shared`, and the archive's consumers on Linux link the liburing installed beside it as `ucall::uring`.
`UCALL_INSTALL_HEADER=ON` adds `include/ucall/`, exports `ucall::header` and installs the siblings it includes.
`cpack --config build_release/CPackConfig.cmake` archives the `sdk` component alone as `ucall-<version>-<platform>-sdk.tar.gz`, or a `.zip` on Windows.

## Presets

`CMakePresets.json` names the configurations the repository builds and tests.

- __Host builds:__ `debug`, `check`, `relwithdebinfo`, `release` and `profile`, plus `asan`, `tsan` and `fuzz`.
- __Cross builds:__ `linux_arm64`, `linux_armv7`, `linux_riscv64` and `linux_ppc64le` run their tests under QEMU, and `macos_x86_64`, `android_arm64` and `android_armv7` compile only.
- __Windows:__ `msvc2026_x64` and `msvc2026_arm64` build with Visual Studio 2026.
- __Whole machines:__ `xeon4`, `xeon6`, `grace`, `vera` and `venice` are monoversioned builds for one CPU each.

The cross presets read the `toolchain-*.cmake` files in this folder, one per target triple.
Machine specifics, such as a compiler path, go into a gitignored `CMakeUserPresets.json` whose presets inherit these.

## Binding Builds

Each binding builds the same library through this tree's CMake.

- __Python:__ `pip install .` runs scikit-build-core with `UCALL_BUILD_PYTHON=ON`, and `CMAKE_ARGS="-DUCALL_WITH_LINUX_URING=OFF"` or `--config-settings=cmake.define.UCALL_WITH_LINUX_URING=OFF` passes a switch.
- __Rust:__ `build.rs` builds `ucall_static` from the source trees of the sibling crates, and `UCALL_LIBRARY_DIR` names a directory holding an archive already built to link instead.
- __Go:__ cgo links the `ucall_static` archive that `CGO_LDFLAGS` points at, built with `--target ucall_static`.
- __Mojo:__ `pixi run test` builds the shared library through this tree and opens it with `dlopen`.

Cargo and scikit-build-core both honor `UCALL_MARCH` from the environment, so `UCALL_MARCH=native pip install .` builds for the machine at hand.
