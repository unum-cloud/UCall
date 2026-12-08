"""UCall's Python bindings serving the echo and sum workloads, one pool worker per event loop.

Handlers run on the polling thread that received the request, with no event loop or coroutine in between.
The bindings start no threads, so this script's pool gives each event loop one worker.

File: bench/ucall_server.py
Author: Ash Vardanian
Date: October 25, 2026
"""

import concurrent.futures
import signal
import threading

import arguments

import ucall


def main() -> None:
    """Serve `/echo`, `/sum` and `/health` until SIGINT or SIGTERM."""
    port, threads = arguments.parse(__doc__)
    server = ucall.Server(ucall.Interface(f"127.0.0.1:{port}", event_loops=threads))

    @server.post("/echo")
    def echo(server: ucall.Server, request: ucall.Request) -> None:
        """Return the request body unchanged, including embedded zero bytes."""
        server.reply_content(request, server.request_body(request), headers=("content-type: application/octet-stream",))

    @server.get("/sum")
    def sum(a: int, b: int) -> str:
        """Add two query parameters, which the bindings parse and bind in C."""
        return str(a + b)

    @server.get("/health")
    def health() -> str:
        """Report readiness."""
        return "ready\n"

    stopping = threading.Event()
    for signal_number in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signal_number, lambda *_: stopping.set())
    with concurrent.futures.ThreadPoolExecutor(max_workers=server.event_loops) as pool:
        for loop in range(server.event_loops):
            pool.submit(server.take_calls, loop)
        print(f"Listening on {server.addresses[0]} using {server.backend.name}, {server.event_loops} event loops")
        stopping.wait()
        server.stop()


if __name__ == "__main__":
    main()
