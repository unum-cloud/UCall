# Binary Echo

The smallest UCall service: every route returns what it received, so the transport is all there is to watch.

## What It Shows

`POST /echo` answers on the polling thread that parsed the request, with the body unchanged, embedded zero bytes included.
`POST /echo/batch` routes the same work through a batch endpoint, polled by a pool thread of its own.
`POST /echo/reordered` exercises retained replies: it holds a tagged request until its partner arrives, then answers the second before the first without blocking the polling caller.
The benchmark driver's `--reorder` flag sends such pairs, so socket arrival and completion order stay independently observable.

## Running

Start the server and call each route:

```sh
build_release/ucall_example_echo --threads 1 --port 8545
curl http://127.0.0.1:8545/health
curl -X POST http://127.0.0.1:8545/echo --data-binary 'hello'
curl -X POST http://127.0.0.1:8545/echo/batch --data-binary 'hello'
```

## Registering Routes

The batch handler reuses the individual one, and the shared `tools/server.hpp` polls every loop and batch endpoint:

```cpp
void echo_batch(uc::server_t const& server, uc::batch_t batch) noexcept {
    for (uc::request_t& request : batch) echo(server, std::move(request));
}

auto [batch, batch_status] = server.add_http_pooled_batch_endpoint<&service_t::echo_batch>(
    "/echo/batch", ucall_verb_post_k, application.batching, service);
if (server.post<&service_t::echo>("/echo", service).failed() ||
    server.post<&service_t::reordered>("/echo/reordered", service).failed() || batch_status.failed())
    return 1;
uc::pooled_batch_endpoint_t const batches[] {batch};
return application.run(batches);
```

A pair member whose partner never arrives is answered at the reply deadline, or at the stop.
