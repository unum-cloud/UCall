"""Exercises `ucall.Server` against in-process clients on loopback, polled by pools the tests
start.

Run:
    python -m pytest test/server.py -v
    UCALL_SEED=random python -m pytest test/server.py

File: test/server.py
Author: Ash Vardanian
Date: October 25, 2026
"""

import _thread
import asyncio
import concurrent.futures
import dataclasses
import gc
import hashlib
import json
import os
import socket
import sys
import sysconfig
import threading
import time
import weakref

import pytest

import ucall


@pytest.mark.any_backend
def test_typed_handlers_sum_from_the_query_and_a_json_body(backend, loopback):
    """A typed handler binds from the query or a JSON body, takes its defaults, and answers 400 to a bad value."""
    server = ucall.Server(loopback(), backend=backend)

    @server.get("/sum")
    def sum_query(a: int, b: int):
        return a + b

    @server.post("/sum")
    def sum_json(a: int, b: float = 0.5):
        return a + b

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        running = pool.submit(server.run)
        try:
            client = ucall.Client(max_concurrent_connections=1, backend=backend)
            url = f"http://{server.addresses[0]}/sum"
            assert server.memory_domains == (-1,)
            response = client.get(f"{url}?a=1&b=2")
            assert (response.status_code, bytes(response.body)) == (200, b"3")
            assert response.header("Content-Type") == "application/json"
            assert bytes(client.post(url, json={"a": 1, "b": 2}).body) == b"3.0"
            assert bytes(client.post(url, json={"a": 1}).body) == b"1.5"
            assert client.get(f"{url}?a=one&b=2").status_code == 400
            assert client.post(url, json={"b": 2}).status_code == 400
        finally:
            server.stop()
    running.result()


@pytest.mark.any_backend
def test_typed_parameters_bind_from_path_query_and_json(backend, loopback, serving):
    """Typed parameters bind from the path, the query and a JSON body, and each refusal names its reason."""
    server = ucall.Server(loopback(), backend=backend)

    def describe(word: str, times: int = 1, loud: bool = False, ratio: float = 1.0, raw: bytes = b"", note=None):
        return {"word": word, "times": times, "loud": loud, "ratio": ratio, "raw": raw.decode(), "note": note}

    assert server.add_http_endpoint("/describe/{word}", ucall.Verb.ANY, describe) is describe

    @server.get("/scale/{value}")
    def scale(value: float, /, factor: float = 2.0):
        return value * factor

    @server.get("/need")
    def need(value: int):
        return value

    with serving(server) as base:
        client = ucall.Client(max_concurrent_connections=1, backend=backend)

        def answer(response: ucall.Response) -> tuple[int, object]:
            body = bytes(response.body)
            return response.status_code, json.loads(body) if response.status_code == 200 else body.decode()

        defaults = {"word": "hi", "times": 1, "loud": False, "ratio": 1.0, "raw": "", "note": None}
        assert answer(client.get(f"{base}/describe/hi")) == (200, defaults)
        query = "times=3&ratio=2.5&raw=a%2Bb+c&note=x%20y%E2%82%AC&word=ignored"
        bound = {**defaults, "times": 3, "ratio": 2.5, "raw": "a+b c", "note": "x y€"}
        assert answer(client.get(f"{base}/describe/hi?{query}")) == (200, bound)
        for spelling, truth in [("1", True), ("true", True), ("Yes", True), ("ON", True), ("0", False), ("off", False)]:
            assert answer(client.get(f"{base}/describe/hi?loud={spelling}"))[1]["loud"] is truth
        document = {"times": 2, "ratio": 3, "raw": "z", "loud": True, "note": [1]}
        widened = {**defaults, "times": 2, "ratio": 3.0, "raw": "z", "loud": True, "note": [1]}
        assert answer(client.post(f"{base}/describe/hi?times=2", json=document)) == (200, widened)
        nested = {"deep": {"exact": 2**60, "wide": -(2**70), "items": [1.5, None, True, "naïve"]}}
        assert answer(client.post(f"{base}/describe/hi", json={"note": nested}))[1]["note"] == nested
        for ratio in (sys.float_info.max, float("inf"), float("-inf"), float("nan")):
            status, document = answer(client.post(f"{base}/describe/hi", json={"ratio": ratio}))
            assert status == 200
            assert repr(document["ratio"]) == repr(ratio)
        assert bytes(client.get(f"{base}/scale/1.5?factor=3").body) == b"4.5"

        refusals = [
            client.get(f"{base}/describe/hi?times=one"),
            client.get(f"{base}/describe/hi?loud=maybe"),
            client.post(f"{base}/describe/hi", json={"times": "2"}),
            client.post(f"{base}/describe/hi", b"[1]"),
            client.post(f"{base}/describe/hi", b"{"),
            client.get(f"{base}/need"),
            client.get(f"{base}/describe/hi?note=100%"),
        ]
        assert [response.status_code for response in refusals] == [400] * len(refusals)


@pytest.mark.any_backend
def test_replies_serialize_by_returned_type(backend, loopback, serving):
    """What a handler returns picks the content type: bytes are binary, text is UTF-8, the rest JSON, None 204."""
    server = ucall.Server(loopback(), backend=backend)
    results = {
        "bytes": b"\x00raw",
        "bytearray": bytearray(b"grown"),
        "memoryview": memoryview(b"viewed"),
        "text": "naïve",
        "json": {"list": [1, 2.5, None]},
        "keyed": {1: "one"},
    }

    @server.get("/typed/{kind}")
    def typed(kind: str):
        return results.get(kind)

    @server.get("/raw")
    def raw(server: ucall.Server, request: ucall.Request):
        return "from the request"

    binary, text, document = "application/octet-stream", "text/plain; charset=utf-8", "application/json"
    with serving(server) as base:
        client = ucall.Client(max_concurrent_connections=1, backend=backend)
        replies = {
            kind: client.get(f"{base}/typed/{kind}")
            for kind in ("bytes", "bytearray", "memoryview", "text", "json", "keyed")
        }
        replies["none"] = client.get(f"{base}/typed/none")
        replies["raw"] = client.get(f"{base}/raw")
        observed = {
            kind: (reply.status_code, reply.header("content-type"), bytes(reply.body))
            for kind, reply in replies.items()
        }
    assert observed == {
        "bytes": (200, binary, b"\x00raw"),
        "bytearray": (200, binary, b"grown"),
        "memoryview": (200, binary, b"viewed"),
        "text": (200, text, "naïve".encode()),
        "json": (200, document, b'{"list":[1,2.5,null]}'),
        "keyed": (200, document, b'{"1": "one"}'),
        "none": (204, None, b""),
        "raw": (200, text, b"from the request"),
    }


def test_registration_refuses_unbindable_parameters(loopback):
    """Registering a handler whose parameters no request binds, or a coroutine function, raises TypeError."""
    server = ucall.Server(loopback())

    def variadic(*values: int):
        return values

    def keywords(**values: int):
        return values

    def listed(values: list):
        return values

    def wide(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, a16):
        return a0

    async def awaited(value: int):
        return value

    for handler in (variadic, keywords, listed, wide, awaited):
        with pytest.raises(TypeError):
            server.get(f"/{handler.__name__}")(handler)


@pytest.mark.any_backend
def test_raw_requests_echo_their_verb_path_query_and_headers(backend, loopback, serving):
    """A raw handler reads its verb, path, query and headers, and replies once, never while a body view lives nor
    through another server."""
    server, stranger = ucall.Server(loopback(), backend=backend), ucall.Server(loopback(), backend=backend)
    refusals = []

    @server.add_http_endpoint("/echo/{name}", ucall.Verb.ANY)
    def echo(server: ucall.Server, request: ucall.Request):
        view = server.request_body(request)[1:]
        try:
            server.reply_content(request, b"too early")
        except BufferError as error:
            refusals.append(error)
        del view
        try:
            stranger.reply_content(request, b"stranger")
        except ucall.Error as error:
            refusals.append(error.status)
        try:
            server.reply_content(request, b"wrapped", status=2**32 + 200)
        except ucall.Error as error:
            refusals.append(error.status)
        server.reply_content(
            request,
            server.request_body(request),
            headers=(
                f"x-verb: {server.request_verb(request).name}",
                f"x-path: {server.request_path(request)}",
                f"x-name: {server.request_path_parameter(request, 'name')}",
                f"x-query: {server.request_query_parameter(request, 'q')}",
                f"x-header: {server.request_header(request, 'X-Custom')}",
                f"x-segments: {b'|'.join(server.request_path_segments(request)).decode()}",
                f"x-field: {dict(server.request_fields(request))[b'x-custom'].decode()}",
                f"x-query-string: {server.request_query(request)}",
            ),
        )
        try:
            server.reply_content(request, b"again")
        except ucall.Error as error:
            refusals.append(error.status)

    with serving(server) as base:
        client = ucall.Client(max_concurrent_connections=1, backend=backend)
        lines = ["".join(("x-custom: ", "yes"))]
        client.submit(ucall.Verb.PUT, f"{base}/echo/alpha?q=1", b"\x00binary\xff", lines)
        # A freed line's block goes to the next string of its size, which would forge the header.
        lines.clear()
        forged = "".join(("x-custom: ", "nop"))
        completed = []
        while not completed:
            completed = client.take_completed(timeout_microseconds=100_000)
        response = completed[0].response
        del client, forged
        assert bytes(response.body) == b"\x00binary\xff"
        names = ("verb", "path", "name", "query", "header", "segments", "field", "query-string")
        headers = {name: response.header(f"x-{name}") for name in names}
        assert headers == {
            "verb": "PUT",
            "path": "/echo/alpha",
            "name": "alpha",
            "query": "1",
            "header": "yes",
            "segments": "echo|alpha",
            "field": "yes",
            "query-string": "q=1",
        }
        assert [name for name, _ in response.fields() if name.startswith(b"x-")] == [f"x-{n}".encode() for n in names]
        assert response.header("x-missing") is None
    assert type(refusals[0]) is BufferError
    assert refusals[1:] == [ucall.Status.INVALID_ARGUMENT, ucall.Status.INVALID_ARGUMENT, ucall.Status.ALREADY_EXISTS]


def test_pooled_batches_reply_in_reverse_while_responses_stay_ordered(backend, loopback, serving):
    """A pooled batch answered in reverse reaches a pipelining client in submission order, and its statistics count it."""
    server = ucall.Server(loopback(max_concurrent_connections=1, max_pipelined_requests=4), backend=backend)
    batches = []

    @server.add_http_pooled_batch_endpoint(
        "/batch", ucall.Verb.PUT, min_size=4, max_size=4, max_latency_microseconds=5_000_000
    )
    def reverse(server: ucall.Server, requests: list[ucall.Request]):
        batches.append(len(requests))
        for request in reversed(requests):
            server.reply_content(request, server.request_body(request))

    assert server.pooled_batch_endpoints == (reverse,)
    assert server.batch_endpoint_statistics(reverse) == dict.fromkeys(
        ("batches", "requests", "filled_batches", "ready_batches", "expired_batches"), 0
    )
    with serving(server) as base:
        client = ucall.Client(
            max_concurrent_connections=1, max_pipelined_calls=4, max_concurrent_calls=4, backend=backend
        )
        for index in range(4):
            client.submit(ucall.Verb.PUT, f"{base}/batch", str(index).encode(), context=index)
        finished = []
        while len(finished) != 4:
            finished += client.take_completed(timeout_microseconds=1_000_000)
    assert batches == [4]
    assert [completed.context for completed in finished] == [0, 1, 2, 3]
    assert all(completed.status == ucall.Status.SUCCESS for completed in finished)
    assert [bytes(completed.response.body) for completed in finished] == [b"0", b"1", b"2", b"3"]
    assert server.batch_endpoint_statistics(reverse) == {
        "batches": 1,
        "requests": 4,
        "filled_batches": 1,
        "ready_batches": 0,
        "expired_batches": 0,
    }


def test_local_batches_fire_inside_run(backend, loopback):
    """A local batch fires on the thread running its event loop, and its endpoint only counts."""
    server = ucall.Server(loopback(max_concurrent_connections=2), backend=backend)
    batches = []

    @server.add_http_local_batch_endpoint(
        "/batch", ucall.Verb.POST, min_size=2, max_size=2, max_latency_microseconds=5_000_000
    )
    def echo(server: ucall.Server, requests: list[ucall.Request]):
        batches.append((len(requests), threading.get_ident()))
        for request in requests:
            server.reply_content(request, server.request_body(request))

    assert type(echo) is ucall.LocalBatchEndpoint
    assert server.pooled_batch_endpoints == ()
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        # The one worker runs every task, so it names the thread that will run the loop.
        polling_thread = pool.submit(threading.get_ident).result()
        running = pool.submit(server.run)
        try:
            client = ucall.Client(max_concurrent_connections=2, backend=backend)
            for index in range(2):
                url = f"http://{server.addresses[0]}/batch"
                client.submit(ucall.Verb.POST, url, str(index).encode(), context=index)
            finished = []
            while len(finished) != 2:
                finished += client.take_completed(timeout_microseconds=1_000_000)
        finally:
            server.stop()
    running.result()
    assert batches == [(2, polling_thread)]
    assert sorted(bytes(completed.response.body) for completed in finished) == [b"0", b"1"]
    assert server.batch_endpoint_statistics(echo) == {
        "batches": 1,
        "requests": 2,
        "filled_batches": 1,
        "ready_batches": 0,
        "expired_batches": 0,
    }


def test_peers_report_their_interface_and_noise_key(backend, loopback, serving):
    """A request names its interface, its peer's address and the peer's vetted Noise key, all zeros in plaintext."""
    server_private, server_public = ucall.generate_noise_keypair()
    client_private, client_public = ucall.generate_noise_keypair()
    assert ucall.derive_noise_public_key(client_private) == client_public
    vetted = []

    def admit_client(key: bytes) -> bool:
        vetted.append(key)
        return key == client_public

    secure = loopback(security=ucall.Security.NOISE_XX, noise_private_key=server_private, peer_authorizer=admit_client)
    server = ucall.Server(loopback(), secure, backend=backend)

    addresses = []

    @server.get("/peer")
    def peer(server: ucall.Server, request: ucall.Request):
        interface_index, static_key, address = server.request_peer(request)
        addresses.append(address)
        return bytes([interface_index]) + static_key

    with serving(server):
        client = ucall.Client(
            max_concurrent_connections=1,
            noise_private_key=client_private,
            peer_authorizer=lambda key: key == server_public,
            backend=backend,
        )
        secure_body = bytes(client.get(f"http+noise://{server.addresses[1]}/peer").body)
        plain_body = bytes(client.get(f"http://{server.addresses[0]}/peer").body)
    assert secure_body == b"\x01" + client_public
    assert plain_body == b"\x00" + bytes(32)
    assert vetted == [client_public]
    assert [(str(ip), port != 0) for ip, port in addresses] == [("127.0.0.1", True)] * 2


@pytest.mark.any_backend
def test_handler_failures_answer_500(backend, loopback, serving, unraisable):
    """A handler that raises, and one returning what JSON cannot hold, each answer 500."""
    server = ucall.Server(loopback(), backend=backend)

    @server.get("/fail")
    def fail():
        raise ValueError("boom")

    @dataclasses.dataclass
    class Point:
        x: int

    @server.get("/unserializable")
    def unserializable():
        return Point(1)

    with serving(server) as base:
        client = ucall.Client(max_concurrent_connections=1, backend=backend)
        assert client.get(f"{base}/fail").status_code == 500
        assert client.get(f"{base}/unserializable").status_code == 500
        assert client.get(f"{base}/missing").status_code == 404
    assert [type(report.exc_value) for report in unraisable] == [ValueError, TypeError]


def test_run_refuses_more_than_one_loop_or_any_pooled_batch(loopback):
    """`Server.run` refuses more than one event loop or any pooled batch endpoint."""
    several = ucall.Server(loopback(event_loops=2))
    assert several.event_loops == 2
    with pytest.raises(RuntimeError):
        several.run()

    batched = ucall.Server(loopback())
    batched.add_http_pooled_batch_endpoint("/batch", ucall.Verb.POST)(lambda server, requests: None)
    with pytest.raises(RuntimeError):
        batched.run()


def test_a_second_interrupt_cuts_the_draining_run(backend, loopback):
    """The first interrupt of `Server.run` drains held requests, and a second one cuts the drain short at once."""
    server = ucall.Server(loopback(), backend=backend)
    held = []
    arrived, ended = threading.Event(), threading.Event()
    interrupted = {}

    @server.get("/hold")
    def hold(server: ucall.Server, request: ucall.Request):
        held.append(request)
        arrived.set()

    def peer():
        host, _, port = server.addresses[0].rpartition(":")
        with socket.create_connection((host, int(port))) as connection:
            connection.sendall(b"GET /hold HTTP/1.1\r\nHost: a\r\n\r\n")
            if not arrived.wait(5):
                return
            _thread.interrupt_main()
            time.sleep(0.2)
            interrupted["second"] = time.monotonic()
            _thread.interrupt_main()
            # A drain deaf to the second interrupt ends only on this reply, so the case cannot hang.
            if not ended.wait(3):
                server.reply_content(held[0], b"late")

    peering = threading.Thread(target=peer)
    peering.start()
    try:
        with pytest.raises(KeyboardInterrupt):
            server.run()
    finally:
        returned = time.monotonic()
        ended.set()
        peering.join()
    assert returned - interrupted["second"] < 1.0


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="AF_UNIX sockets are missing here")
def test_unix_listener_echoes(backend, serving, tmp_path):
    """A server listening on a Unix socket it was handed echoes a large body, reporting an empty peer address."""
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(tmp_path / "echo.sock"))
    listener.listen()
    server = ucall.Server(ucall.Interface(descriptor=listener, max_concurrent_connections=8), backend=backend)
    peers = []

    @server.post("/echo")
    def echo(server: ucall.Server, request: ucall.Request):
        peers.append(server.request_peer(request)[2])
        return bytes(server.request_body(request))

    body = bytes(range(256)) * 64
    with serving(server), socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.connect(str(tmp_path / "echo.sock"))
        connection.sendall(b"POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
        response = b""
        while not response.endswith(body):
            chunk = connection.recv(65536)
            assert chunk, f"the server closed after {len(response)} bytes"
            response += chunk
    listener.close()
    assert response.startswith(b"HTTP/1.1 200 OK\r\n")
    assert server.addresses == (str(tmp_path / "echo.sock"),)
    assert peers == [""]


def test_reply_vectored_concatenates_bytes_paths_and_files(backend, loopback, serving, direct_directory):
    """Vectored parts join bytes, paths and files in order, final at once for bytes alone and awaited on a worker for files."""
    content = bytes(range(256)) * 32
    (direct_directory / "frame.bin").write_bytes(content)
    # The loop switches the shared description to unbuffered reads itself, on every OS
    descriptor = os.open(direct_directory / "frame.bin", os.O_RDONLY)
    server = ucall.Server(loopback(reply_directories=[direct_directory]), backend=backend)
    answers = []

    def send(request: ucall.Request, parts: list):
        server.reply_vectored(request, parts, headers=("content-type: application/octet-stream",)).wait()

    @server.get("/frame")
    def frame(server: ucall.Server, request: ucall.Request):
        parts = [b"<", ucall.Path(0, "frame.bin", 256, 512), b"|", ucall.File(descriptor, length=256), b">"]
        workers.submit(send, request, parts)

    @server.get("/bytes")
    def memory(server: ucall.Server, request: ucall.Request):
        answers.append(server.reply_vectored(request, [b"in ", memoryview(b"memory")]).status)

    with concurrent.futures.ThreadPoolExecutor(1) as workers, serving(server) as base:
        client = ucall.Client(max_concurrent_connections=1, backend=backend)
        framed = bytes(client.get(f"{base}/frame").body)
        memory_only = bytes(client.get(f"{base}/bytes").body)
    os.close(descriptor)
    assert framed == b"<" + content[256:768] + b"|" + content[:256] + b">"
    assert memory_only == b"in memory"
    assert answers == [ucall.Status.SUCCESS]


def test_memory_parts_send_in_place_and_keep_their_buffers(backend, loopback, serving):
    """Memory parts send their buffers in place, whole and streamed, and the Deferred keeps each buffer until final;
    a begun stream holds its request, which a release then finds answered."""
    tensor = bytearray(bytes(range(256)) * 16384)
    server = ucall.Server(loopback(), backend=backend)
    outcomes = []

    def send(request: ucall.Request):
        part = ucall.Memory(tensor)
        assert part.buffer is tensor
        assert part.nbytes == len(tensor)
        deferred = server.reply_vectored(request, [b"<", part, b">"])
        # The exported buffer refuses resizing while the reply may still read it.
        with pytest.raises(BufferError):
            tensor.extend(b"!")
        outcomes.append(type(deferred))
        deferred.wait()

    def stream(request: ucall.Request):
        opened = server.reply_begin(request)
        with pytest.raises(ucall.UninitializedError):
            server.release(request)
        server.reply_append(opened, [ucall.Memory(memoryview(tensor)[:1000]), b"|"])
        server.reply_end(opened)
        outcomes.append(type(opened))
        opened.wait()

    @server.get("/whole")
    def whole(server: ucall.Server, request: ucall.Request):
        workers.submit(send, request)

    @server.get("/streamed")
    def streamed(server: ucall.Server, request: ucall.Request):
        workers.submit(stream, request)

    with concurrent.futures.ThreadPoolExecutor(1) as workers, serving(server) as base:
        client = ucall.Client(max_concurrent_connections=1, backend=backend)
        sent = bytes(client.get(f"{base}/whole").body)
        streamed_body = bytes(client.get(f"{base}/streamed").body)
    assert sent == b"<" + bytes(tensor) + b">"
    assert streamed_body == bytes(tensor[:1000]) + b"|"
    assert outcomes == [ucall.Deferred, ucall.ReplyStream]


def test_interface_send_policy_picks_how_replies_leave(backend, loopback, serving):
    """Each send policy reads back and delivers a large reply whole, and only a forced zero-copy one pins on loopback."""
    assert ucall.Interface("127.0.0.1:0").send_policy == ucall.SendPolicy.AUTOMATIC
    with pytest.raises(ucall.InvalidArgumentError):
        ucall.Server(ucall.Interface("127.0.0.1:0", send_policy=max(ucall.SendPolicy) + 1), backend=backend)
    with pytest.raises(TypeError):
        ucall.Interface("127.0.0.1:0", send_policy="automatic")
    body = bytes(range(256)) * 4096
    for policy in ucall.SendPolicy:
        interface = loopback(send_policy=policy)
        assert interface.send_policy == policy
        server = ucall.Server(interface, backend=backend)

        @server.get("/large")
        def large(server: ucall.Server, request: ucall.Request):
            server.reply_content(request, body)

        with serving(server) as base:
            replied = bytes(ucall.Client(max_concurrent_connections=1, backend=backend).get(f"{base}/large").body)
        assert replied == body
        if policy != ucall.SendPolicy.ZERO_COPY:
            assert server.event_loop_statistics(0)["zero_copy_sends"] == 0


def test_reply_vectored_rejects_overflowing_range_and_keeps_the_request(backend, loopback, serving, direct_directory):
    """A path range whose end overflows 64 bits is refused as an invalid argument, and the request stays answerable."""
    server = ucall.Server(loopback(reply_directories=[direct_directory]), backend=backend)
    refusals = []

    def send(request: ucall.Request):
        try:
            server.reply_vectored(request, [ucall.Path(0, "clip.bin", 2**64 - 1, 1)])
        except ucall.Error as error:
            refusals.append(error.status)
        server.reply_content(request, b"still answerable")

    @server.get("/clip")
    def clip(server: ucall.Server, request: ucall.Request):
        workers.submit(send, request)

    with concurrent.futures.ThreadPoolExecutor(1) as workers, serving(server) as base:
        response = ucall.Client(max_concurrent_connections=1, backend=backend).get(f"{base}/clip")
        workers.shutdown()
    assert refusals == [ucall.Status.INVALID_ARGUMENT]
    assert (response.status_code, bytes(response.body)) == (200, b"still answerable")


def test_typed_handlers_returning_a_path_answer_500(loopback, serving, unraisable):
    """A typed handler returning a `ucall.Path`, which may defer, answers 500 and reports a TypeError."""
    server = ucall.Server(loopback())

    @server.get("/video")
    def video():
        return ucall.Path(0, "intro.mp4")

    with serving(server) as base:
        assert ucall.Client(max_concurrent_connections=1).get(f"{base}/video").status_code == 500
    assert [type(report.exc_value) for report in unraisable] == [TypeError]


def test_deferred_replies_finish_awaited_or_waited(backend, loopback, serving, direct_directory):
    """A deferred reply finishes alike awaited or waited on: success for a file, not-found for a missing one."""
    (direct_directory / "note.txt").write_bytes(b"deferred note")
    server = ucall.Server(loopback(reply_directories=[direct_directory]), backend=backend)
    finished = {}

    def send(request: ucall.Request, name: str, waiting: str):
        deferred = server.reply_vectored(request, [ucall.Path(0, name)])
        try:
            if waiting == "await":

                async def finish():
                    await deferred

                asyncio.run(finish())
            else:
                deferred.wait()
        except ucall.Error as error:
            finished[name, waiting] = error.status
        else:
            finished[name, waiting] = deferred.status

    @server.get("/{name}/{waiting}")
    def note(server: ucall.Server, request: ucall.Request):
        name, waiting = (
            server.request_path_parameter(request, "name"),
            server.request_path_parameter(request, "waiting"),
        )
        workers.submit(send, request, name, waiting)

    with concurrent.futures.ThreadPoolExecutor(1) as workers, serving(server) as base:
        client = ucall.Client(max_concurrent_connections=1, backend=backend)
        replies = [
            client.get(f"{base}/{name}/{waiting}")
            for name in ("note.txt", "missing.txt")
            for waiting in ("await", "wait")
        ]
        workers.shutdown()
    assert [(reply.status_code, bytes(reply.body)) for reply in replies[:2]] == [(200, b"deferred note")] * 2
    assert [reply.status_code for reply in replies[2:]] == [404, 404]
    assert finished == {
        ("note.txt", "await"): ucall.Status.SUCCESS,
        ("note.txt", "wait"): ucall.Status.SUCCESS,
        ("missing.txt", "await"): ucall.Status.NOT_FOUND,
        ("missing.txt", "wait"): ucall.Status.NOT_FOUND,
    }


def test_streamed_body_pulls_chunks_on_a_worker(backend, loopback, serving):
    """A streamed body pulls on a worker by iteration, then by `async for`, releasing a chunk kept past its turn."""
    server = ucall.Server(loopback(), backend=backend)
    payload = os.urandom(1 << 22)
    observed = []

    def receive(request: ucall.Request):
        hashing = hashlib.sha256()
        chunks = server.request_body_chunks(request)
        first = next(chunks)
        hashing.update(first)

        async def rest():
            async for chunk in chunks:
                hashing.update(chunk)

        asyncio.run(rest())
        try:
            first.tobytes()
        except ValueError:
            observed.append("released")
        server.reply_content(request, hashing.digest())

    @server.post("/upload", body_delivery=ucall.BodyDelivery.STREAMED)
    def upload(server: ucall.Server, request: ucall.Request):
        workers.submit(receive, request)

    with concurrent.futures.ThreadPoolExecutor(1) as workers, serving(server) as base:
        client = ucall.Client(max_concurrent_connections=1, backend=backend)
        response = client.post(f"{base}/upload", payload)
        workers.shutdown()
    assert bytes(response.body) == hashlib.sha256(payload).digest()
    assert observed == ["released"]


def test_a_body_dropped_mid_pull_outlives_the_pull(backend, loopback, serving):
    """An iterator dropped while its awaited pull still waits for bytes is freed only once they arrived."""
    server = ucall.Server(loopback(), backend=backend)
    dropped = []

    def drop(request: ucall.Request):
        async def abandon():
            server.request_body_chunks(request).__anext__().close()

        asyncio.run(abandon())
        dropped.append(time.monotonic())
        server.reply_content(request, b"dropped")

    @server.post("/upload", body_delivery=ucall.BodyDelivery.STREAMED)
    def upload(server: ucall.Server, request: ucall.Request):
        workers.submit(drop, request)

    with concurrent.futures.ThreadPoolExecutor(1) as workers, serving(server):
        host, _, port = server.addresses[0].rpartition(":")
        with socket.create_connection((host, int(port))) as connection:
            connection.sendall(b"POST /upload HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n")
            time.sleep(0.3)
            sent = time.monotonic()
            connection.sendall(b"5\r\nhello\r\n0\r\n\r\n")
            reply = connection.recv(1024)
        workers.shutdown()
    assert dropped[0] >= sent
    assert reply.startswith(b"HTTP/1.1 200")


@pytest.mark.any_backend
def test_parts_pin_the_request(backend, loopback, serving):
    """Multipart parts a handler keeps view the received bytes past its return and refuse the reply until dropped."""
    server = ucall.Server(loopback(), backend=backend)
    body = (
        b"--frontier\r\n"
        b'Content-Disposition: form-data; name="caption"\r\n\r\n'
        b"sunset\r\n"
        b"--frontier\r\n"
        b'Content-Disposition: form-data; name="image"; filename="a.png"\r\n'
        b"Content-Type: image/png\r\n\r\n"
        b"\x89PNG\r\n"
        b"--frontier--\r\n"
    )
    held = []
    arrived = threading.Event()

    @server.post("/upload")
    def upload(server: ucall.Server, request: ucall.Request):
        held.append((request, server.request_parts(request)))
        arrived.set()

    def call(base: str) -> ucall.Response:
        client = ucall.Client(max_concurrent_connections=1, backend=backend)
        return client.post(f"{base}/upload", body, headers=("content-type: multipart/form-data; boundary=frontier",))

    with serving(server) as base, concurrent.futures.ThreadPoolExecutor(max_workers=1) as callers:
        calling = callers.submit(call, base)
        assert arrived.wait(timeout=10)
        request, parts = held.pop()
        observed = [(part.name, part.content_type, bytes(part.data)) for part in parts]
        with pytest.raises(BufferError):
            server.reply_content(request, b"stored")
        del parts
        server.reply_content(request, b"stored")
        response = calling.result()
    assert observed == [("caption", "", b"sunset"), ("image", "image/png", b"\x89PNG")]
    assert (response.status_code, bytes(response.body)) == (200, b"stored")


def test_unreplied_requests_answer_504_at_the_reply_deadline(backend, loopback, serving):
    """A request no handler replies to is answered 504 once the reply deadline passed, and a later reply is refused."""
    server = ucall.Server(loopback(), backend=backend, reply_timeout_microseconds=50_000)
    held = []

    @server.get("/held")
    def hold(server: ucall.Server, request: ucall.Request):
        held.append(request)

    with serving(server) as base:
        response = ucall.Client(max_concurrent_connections=1, backend=backend).get(f"{base}/held")
        with pytest.raises(ucall.AlreadyExistsError):
            server.reply_content(held[0], b"late")
    assert response.status_code == 504
    assert sum(server.event_loop_statistics(loop)["replies_timed_out"] for loop in range(server.event_loops)) == 1


def test_body_delivery_keyword_streams_through_every_decorator(loopback, serving):
    """Every registration path takes the `body_delivery` keyword, and a streamed endpoint refuses the buffered body."""
    server = ucall.Server(loopback())
    seen = {}

    def record(server: ucall.Server, request: ucall.Request):
        path = server.request_path(request)
        try:
            seen[path] = bytes(server.request_body(request))
        except ucall.Error as error:
            seen[path] = error.status
        return b""

    server.post("/buffered")(record)
    server.post("/post", body_delivery=ucall.BodyDelivery.STREAMED)(record)
    server.put("/put", body_delivery=ucall.BodyDelivery.STREAMED)(record)
    server.add_http_endpoint("/route", ucall.Verb.POST, body_delivery=ucall.BodyDelivery.STREAMED)(record)
    server.add_http_endpoint("/add", ucall.Verb.POST, record, body_delivery=ucall.BodyDelivery.STREAMED)
    with pytest.raises(TypeError):
        server.add_http_endpoint("/old", ucall.Verb.POST, record, body=ucall.BodyDelivery.STREAMED)
    with serving(server) as base:
        client = ucall.Client(max_concurrent_connections=1)
        for path in ("/buffered", "/post", "/route", "/add"):
            client.post(f"{base}{path}")
        client.put(f"{base}/put")
    streamed = ucall.Status.INVALID_ARGUMENT
    assert seen == {"/buffered": b"", "/post": streamed, "/put": streamed, "/route": streamed, "/add": streamed}


def test_verb_decorators_route_each_verb(loopback, serving):
    """Each verb decorator routes only its own verb to its handler on a shared path."""
    server = ucall.Server(loopback())

    @server.get("/verb")
    def get(server: ucall.Server, request: ucall.Request):
        return b"get"

    @server.post("/verb")
    def post(server: ucall.Server, request: ucall.Request):
        return b"post"

    @server.put("/verb")
    def put(server: ucall.Server, request: ucall.Request):
        return b"put"

    @server.delete("/verb")
    def delete(server: ucall.Server, request: ucall.Request):
        return b"delete"

    @server.patch("/verb")
    def patch(server: ucall.Server, request: ucall.Request):
        return b"patch"

    with serving(server) as base:
        client = ucall.Client(max_concurrent_connections=1)
        for verb in ("get", "post", "put", "delete", "patch"):
            response = getattr(client, verb)(f"{base}/verb")
            assert (response.status_code, bytes(response.body)) == (200, verb.encode())


def test_kk_interface_admits_its_peer_key(backend, loopback, serving):
    """A Noise KK interface admits the one client key it names and refuses a stranger's."""
    server_private, server_public = ucall.generate_noise_keypair()
    client_private, client_public = ucall.generate_noise_keypair()
    stranger_private, _ = ucall.generate_noise_keypair()
    secure = loopback(security=ucall.Security.NOISE_KK, noise_private_key=server_private, noise_peer_key=client_public)
    assert secure.noise_peer_key == client_public
    server = ucall.Server(secure, backend=backend)

    @server.get("/peer")
    def peer(server: ucall.Server, request: ucall.Request):
        return server.request_peer(request)[1]

    with serving(server):
        client = ucall.Client(max_concurrent_connections=1, backend=backend)
        url = f"http+noise://{server.addresses[0]}/peer"
        known = {"security": ucall.Security.NOISE_KK, "noise_peer_key": server_public}
        admitted = bytes(client.get(url, noise_private_key=client_private, **known).body)
        with pytest.raises(ucall.Error):
            client.get(url, noise_private_key=stranger_private, max_retries=1, **known)
    assert admitted == client_public


def test_pre_shared_key_admits_only_its_holders(backend, loopback, serving):
    """A hybrid IK interface with a pre-shared key answers calls holding it and refuses others, and a plaintext psk is refused."""
    server_private, server_public = ucall.generate_noise_keypair()
    client_private, _ = ucall.generate_noise_keypair()
    pre_shared_key, other_key = os.urandom(32), os.urandom(32)
    secure = loopback(
        security=ucall.Security.NOISE_IK, noise_private_key=server_private, noise_pre_shared_key=pre_shared_key
    )
    assert secure.key_exchange == ucall.KeyExchange.X25519_MLKEM768
    assert not hasattr(secure, "noise_pre_shared_key")
    server = ucall.Server(secure, backend=backend)
    answered = []

    @server.get("/ping")
    def ping(server: ucall.Server, request: ucall.Request):
        answered.append(request)
        return b"pong"

    with serving(server):
        client = ucall.Client(max_concurrent_connections=1, backend=backend, noise_private_key=client_private)
        url = f"http+noise://{server.addresses[0]}/ping"
        known = {"security": ucall.Security.NOISE_IK, "noise_peer_key": server_public}
        assert bytes(client.get(url, noise_pre_shared_key=pre_shared_key, **known).body) == b"pong"
        with pytest.raises(ucall.Error):
            client.get(url, noise_pre_shared_key=other_key, max_retries=1, **known)
        with pytest.raises(ucall.Error):
            client.get(url, noise_pre_shared_key=pre_shared_key, key_exchange=ucall.KeyExchange.X25519, **known)
        assert len(answered) == 1
        with pytest.raises(ucall.InvalidArgumentError):
            client.get(f"http://{server.addresses[0]}/ping", noise_pre_shared_key=pre_shared_key)
    with pytest.raises(ucall.InvalidArgumentError):
        ucall.Server(loopback(noise_pre_shared_key=pre_shared_key), backend=backend)
    with pytest.raises(ValueError) as refused:
        loopback(
            security=ucall.Security.NOISE_IK, noise_private_key=server_private, noise_pre_shared_key=other_key[:31]
        )
    assert repr(other_key[:31]) not in str(refused.value), "a refused key never echoes its bytes"


def test_four_event_loops_serve_four_client_threads(backend, loopback, serving):
    """Four event loops answer four client threads in order, each on its own thread, and keep a free-threaded GIL off."""
    # The kernel may hash every client to one loop, whose share of sixteen then holds all four.
    server = ucall.Server(loopback(event_loops=4, max_concurrent_connections=16), backend=backend)
    loop_threads = set()

    @server.post("/echo")
    def echo(server: ucall.Server, request: ucall.Request):
        loop_threads.add(threading.get_ident())
        return bytes(server.request_body(request))

    def post(sender: int) -> list[bytes]:
        client = ucall.Client(max_concurrent_connections=1, backend=backend)
        return [bytes(client.post(f"{base}/echo", f"{sender}:{index}".encode()).body) for index in range(64)]

    with serving(server) as base, concurrent.futures.ThreadPoolExecutor(4) as pool:
        answers = list(pool.map(post, range(4)))
    assert answers == [[f"{sender}:{index}".encode() for index in range(64)] for sender in range(4)]
    # Each loop that accepted a client answered it on its own polling thread, whichever loops
    # the kernel picked.
    accepting_loops = sum(1 for loop in range(4) if server.event_loop_statistics(loop)["accepts"])
    assert len(loop_threads) == accepting_loops
    if sysconfig.get_config_var("Py_GIL_DISABLED"):
        assert not sys._is_gil_enabled()


def test_cpu_class_ceiling_caps_rather_than_refuses(loopback):
    """Every CPU-class ceiling resolves to a class this machine runs, so a foreign one lands on serial."""
    picked = {}
    for ceiling in ucall.CPUClass:
        ucall.Client(max_concurrent_connections=1, cpu_class_ceiling=ceiling)
        server = ucall.Server(loopback(), cpu_class_ceiling=ceiling)
        picked[ceiling] = server.cpu_class_ceiling
        # The class a ceiling resolves to is one this machine runs, so it picks itself again.
        assert ucall.Server(loopback(), cpu_class_ceiling=picked[ceiling]).cpu_class_ceiling == picked[ceiling]
    # No CPU runs the classes of two architectures, so another one's ceiling lands on serial.
    assert any(
        ceiling != ucall.CPUClass.SERIAL and class_ == ucall.CPUClass.SERIAL for ceiling, class_ in picked.items()
    )
    assert "UNKNOWN" not in ucall.CPUClass.__members__
    assert isinstance(ucall.Server(loopback(), cpu_class_ceiling=None).cpu_class_ceiling, ucall.CPUClass)
    with pytest.raises(TypeError):
        ucall.Server(loopback(), backend="automatic")
    with pytest.raises(ucall.InvalidArgumentError):
        ucall.Server(loopback(), cpu_class_ceiling=max(ucall.CPUClass) + 1)


def test_closed_handles_refuse_verbs(loopback, serving):
    """Closing a server or a client twice is safe, the library refuses its later verbs and its children's,
    and a closed server releases its listener at once, so its address binds again while the object lives.
    A bound client refuses blocking calls its loop alone could finish, and `run` refuses a loop another call
    polls, which keeps serving."""
    with ucall.Server(loopback()) as server:
        bound = ucall.Client(max_concurrent_connections=1, server=server)
        with pytest.raises(ucall.WouldBlockError):
            bound.get("http://127.0.0.1:1/")
        address = server.addresses[0]
    server.close()
    with pytest.raises(ucall.UninitializedError):
        server.run()
    with pytest.raises(ucall.UninitializedError):
        server.add_http_endpoint("/late", ucall.Verb.GET, lambda: None)
    with pytest.raises(ucall.UninitializedError):
        bound.submit(ucall.Verb.GET, "http://127.0.0.1:1/")
    ucall.Server(ucall.Interface(address, max_concurrent_connections=8)).close()

    server = ucall.Server(loopback())
    server.get("/hello")(lambda: "hello")
    with serving(server) as base:
        with ucall.Client(max_concurrent_connections=1) as client:
            response = client.get(f"{base}/hello", body_delivery=ucall.BodyDelivery.STREAMED)
        client.close()
        assert response.status_code == 200
        with pytest.raises(ucall.UninitializedError):
            next(client.response_body_chunks(response))
        with pytest.raises(ucall.UninitializedError):
            client.submit(ucall.Verb.GET, f"{base}/hello")
        with pytest.raises(ucall.ContendedError):
            server.run()
        assert ucall.Client(max_concurrent_connections=1).get(f"{base}/hello").status_code == 200

    # Stopping inside a handler drains: `run` returns without a second stop, so the reply arrives.
    server = ucall.Server(loopback())
    server.get("/bye")(lambda: server.stop() or "bye")
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        running = pool.submit(server.run)
        with ucall.Client(max_concurrent_connections=1) as client:
            response = client.get(f"http://{server.addresses[0]}/bye")
        running.result(timeout=10)
    assert (response.status_code, bytes(response.body)) == (200, b"bye")


def test_cycles_through_handlers_and_logs_are_collected(loopback):
    """A server whose handler holds its bound client, both with logs holding them back, is collected whole."""
    collected = threading.Event()

    def build():
        held = []
        server = ucall.Server(loopback(), log=lambda level, line: held)
        client = ucall.Client(max_concurrent_connections=1, server=server, log=lambda level, line: held)
        anchor = threading.Event()
        weakref.finalize(anchor, collected.set)
        held += [server, client, anchor]
        server.get("/cycle")(lambda: held and "cycle")

    build()
    gc.collect()
    assert collected.is_set()


def test_subclass_finalizers_call_super(loopback):
    """A `Server` or `Client` subclass defining `__del__` replaces the finalizer that closes its handle, so it
    calls `super().__del__()`, and a collected cycle holding both then closes them before clearing their
    callbacks."""
    finalized = []

    class FinalizedServer(ucall.Server):
        def __del__(self):
            finalized.append("server")
            super().__del__()

    class FinalizedClient(ucall.Client):
        def __del__(self):
            finalized.append("client")
            super().__del__()

    def build():
        held = []
        server = FinalizedServer(loopback(), log=lambda level, line: held)
        client = FinalizedClient(max_concurrent_connections=1, server=server, log=lambda level, line: held)
        held += [server, client]
        server.get("/cycle")(lambda: held and "cycle")

    build()
    gc.collect()
    assert sorted(finalized) == ["client", "server"]


def test_close_lets_handlers_take_the_gil(backend, loopback):
    """A close from another thread waits for the request in flight, whose handler needs the GIL to
    reply, then `run` returns."""
    server = ucall.Server(loopback(), backend=backend)
    entered = threading.Event()

    @server.get("/slow")
    def slow():
        entered.set()
        time.sleep(0.2)
        return "late"

    responses = []

    def fetch():
        with ucall.Client(max_concurrent_connections=1) as client:
            responses.append(client.get(f"http://{server.addresses[0]}/slow"))

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        running = pool.submit(server.run)
        caller = threading.Thread(target=fetch)
        caller.start()
        assert entered.wait(timeout=10)
        server.close()
        caller.join(timeout=10)
        running.result(timeout=10)
    assert not caller.is_alive()
    assert (responses[0].status_code, bytes(responses[0].body)) == (200, b"late")


def test_await_yields_one_loop_turn_per_poll():
    """Awaiting a pending outcome re-polls once per turn of the running loop, so other tasks run between polls."""
    turns = []
    polls = iter([True, True, False])

    def pending() -> bool:
        turns.append("poll")
        return next(polls)

    async def other():
        for _ in range(3):
            turns.append("other")
            await asyncio.sleep(0)

    async def main():
        task = asyncio.ensure_future(other())
        finished = await ucall._until_final(pending, lambda: "final")
        await task
        return finished

    assert asyncio.run(main()) == "final"
    assert turns.count("poll") == 3
    assert turns.index("other") < turns.index("poll", turns.index("poll") + 1)
