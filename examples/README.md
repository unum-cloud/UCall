# UCall Examples

Small services that show what UCall's handlers, batch endpoints and retained requests look like in an application.
They serve integrators looking for a pattern to copy, while the [benchmarks](../bench/README.md) run their own servers for measurement.

## The Examples

Every example but `hello.c` is one `server.cpp` over the [C++ interface](../cpp/README.md), registering its service's member functions as handlers that take a `uc::request_t` and reply through `server.reply_content(std::move(request), ...)`.

| Example                            | Shows                                        |
| :--------------------------------- | :------------------------------------------- |
| [`hello.c`](hello.c)               | The C ABI, a server and a client on 1 thread |
| [Echo](echo/README.md)             | The transport alone, and retained replies    |
| [Key-value store](redis/README.md) | Conditional writes over ETags                |
| [Ledger](ledger/README.md)         | Atomic transfers between accounts            |
| [Inference](inference/README.md)   | What batching buys a compute-heavy service   |

Each server answers its routes one request at a time and, under `/batch/` or a `/batch` suffix, many at once:

- __`hello.c`:__ `GET /hello/{name}`.
- __Echo:__ `POST /echo` and `POST /echo/reordered`, batched as `POST /echo/batch`.
- __Key-value store:__ `GET`, `PUT` and `DELETE /kv/{key}`, batched at `/batch/kv/{key}`.
- __Ledger:__ `GET /accounts/{id}` and `POST /transfers/{from}/{to}`, batched as `POST /batch/transfers/{from}/{to}`.
- __Inference:__ `POST /infer`, batched as `POST /infer/batch` and `POST /slow/batch`.

`hello.c` is the C Quickstart: one route on a free loopback port, called by a client bound to the server's event loop, taking no flags.
Every other example also answers `GET /health` with `ready`.

## Batch Endpoints

Each batch handler receives a `uc::batch_t` and takes every request from it in arrival order, and the echo, key-value and ledger batch handlers reuse the individual handler for each request.
These routes coalesce requests from every polling loop under the `--batch-min`, `--batch-max` and `--batch-latency-us` budgets.
Every batch endpoint gets a pool thread of its own, so batch callbacks never run on a polling loop and a slow endpoint never holds another's batches.
Each request keeps its own response, and ledger transfers and key-value operations keep their individual transaction boundaries.

## Running

Build with `UCALL_BUILD_EXAMPLES=ON` and select `ucall_example_hello`, `ucall_example_echo`, `ucall_example_redis`, `ucall_example_ledger` or `ucall_example_inference`:

```sh
cmake -B build_release -D CMAKE_BUILD_TYPE=Release -D UCALL_BUILD_EXAMPLES=ON
cmake --build build_release --target ucall_example_echo
build_release/ucall_example_echo --threads 1 --port 8545
```

The servers share the flag parsing, polling loops and shutdown of `tools/server.hpp`, which the native benchmark server shares too.
They bind loopback unless `--host` names another address, and take `--backend`, `--cpu-class-ceiling`, `--threads`, `--port`, `--connections` and the pipelining, Noise, batch-budget and `--stats` flags the [benchmark guide](../bench/README.md#server-counters) lists.
The backend defaults to automatic, the CPU class ceiling to serial, the polling loops to one and the port to 8545.
The application dispatches those loops through its own ForkUnion pool, as UCall creates no threads.
`SIGINT` or `SIGTERM` sets a flag the main thread checks every 100 ms, after which the examples drain, join their threads and exit with 130, while a second signal ends them at once.
