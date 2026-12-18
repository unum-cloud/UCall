"""The Mojo binding's tests: the library's name tables and helpers, then a server on a loopback port
driven by a client bound to its event loop, all on one thread, and the README's examples, served
from a ForkUnion pool.

Mojo has no test discovery, so every check below is registered in `main`, and one that is not
silently never runs.

File: mojo/test.mojo
Author: Ash Vardanian
Date: November 8, 2026
"""

from std.memory import stack_allocation
from std.runtime._asyncrt import create_raising_task
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from forkunion import CallerExclusivity, Library as ForkUnion, Pool, Topology
from ucall import (
    Backend,
    Batch,
    BodyDelivery,
    BytesView,
    CPUClass,
    Client,
    ClientCall,
    ClientCallOptions,
    ClientOptions,
    Completed,
    Deferred,
    Error,
    HTTPStatus,
    Interface,
    KeyExchange,
    Library,
    Log,
    LogLevel,
    NoiseKey,
    PeerAuthorizer,
    PercentMode,
    Polling,
    ReplyPart,
    Request,
    RequestBodyChunk,
    Response,
    Security,
    SendPolicy,
    Server,
    ServerOptions,
    Status,
    Verb,
)


# region Shared Testing
def _skipped(reason: String):
    """Announces a skipped test, so a run shows what it left out rather than passing in silence."""
    print("skipped:", reason)


def _split_mix_bits(value: UInt64) -> UInt64:
    """SplitMix64's finalizer, a bijection that spreads every input bit over all 64 output bits."""
    var mixed = (value ^ (value >> 30)) * 0xBF58476D1CE4E5B9
    mixed = (mixed ^ (mixed >> 27)) * 0x94D049BB133111EB
    return mixed ^ (mixed >> 31)


def _stream_key(seed: UInt64, name: String, index: UInt64 = 0) -> UInt64:
    """The `index`-th stream of the family `name` under `seed`, identical in C, C++, Rust and Python."""
    var hashed: UInt64 = 0xCBF29CE484222325
    for byte in name.as_bytes():
        hashed = (hashed ^ UInt64(byte)) * 0x100000001B3
    return _split_mix_bits(_split_mix_bits(seed ^ hashed) + index)


# endregion Shared Testing


def _text(bytes: Span[Byte, _]) -> String:
    """The bytes as a string, for comparing a body against the text expected."""
    return String(unsafe_from_utf8=bytes)


# region Library


def test_names_come_from_the_library() raises:
    """Every enumeration is spelled by the library's own tables, and read back from that spelling."""
    var library = Library()
    assert_equal(library.status_name(Status.OUT_OF_MEMORY), "out-of-memory")
    assert_true(library.status_from_name("would-block") == Status.WOULD_BLOCK, "a status reads back")
    assert_equal(library.io_backend_name(Backend.LINUX_URING618), "linux-uring618")
    assert_true(library.io_backend_from_name("linux-epollaio") == Backend.LINUX_EPOLLAIO, "a backend reads back")
    assert_equal(library.cpu_class_name(CPUClass.AWS_G5), "aws-g5")
    assert_equal(library.cpu_class_name(CPUClass.APPLE_M4), "apple-m4")
    assert_true(library.cpu_class_from_name("serial") == CPUClass.SERIAL, "a CPU class reads back")
    assert_equal(library.key_exchange_name(KeyExchange.X25519_MLKEM768), "x25519-mlkem768")
    assert_true(library.key_exchange_from_name("x25519") == KeyExchange.X25519, "a key exchange reads back")
    var refusal = Status.SUCCESS
    try:
        _ = library.status_from_name(StringSpan[ImmUntrackedOrigin]())
    except error:
        refusal = error.status
    assert_true(refusal == Status.INVALID_ARGUMENT, "an empty status name is refused")
    assert_equal(library.version()[0], 1, "the binding loads only its own major")
    assert_true(library.version_name().startswith("1."), "the version name starts with the major")


def test_percent_escapes_decode_by_mode() raises:
    """Only a query spells a space '+', and a '%' without two hexadecimal digits is refused."""
    var library = Library()
    assert_equal(len(library.decode_percent(Span[Byte, ImmUntrackedOrigin](), PercentMode.PATH)), 0)
    assert_equal(_text(library.decode_percent("caf%C3%A9+au+lait".as_bytes(), PercentMode.QUERY)), "café au lait")
    assert_equal(_text(library.decode_percent("a+b".as_bytes(), PercentMode.PATH)), "a+b")
    var refusal = Status.SUCCESS
    try:
        _ = library.decode_percent("100%".as_bytes(), PercentMode.PATH)
    except error:
        refusal = error.status
    assert_true(refusal == Status.INVALID_ARGUMENT, "a dangling '%' is an invalid argument")


def test_generated_noise_keys_derive_back() raises:
    """A generated private key derives the public key generated with it."""
    var library = Library()
    var keys = library.generate_noise_keypair()
    var derived = library.derive_noise_public_key(keys[0])
    for index in range(32):
        assert_equal(derived[index], keys[1][index], "the derived key matches the generated one")


# endregion Library

# region Server and Client


def hello(server: Server, var request: Request):
    """Answers every GET with a fixed greeting."""
    try:
        server.reply_content(request, HTTPStatus.OK, "Hello!".as_bytes())
    except error:
        print("hello:", error)


def echo(server: Server, var request: Request):
    """Answers a POST with its own body."""
    try:
        var body = List[Byte](server.request_body(request))
        server.reply_content(request, HTTPStatus.OK, body)
    except error:
        print("echo:", error)


def missing(server: Server, var request: Request):
    """Answers with an error reply of its own."""
    try:
        server.reply_error(request, HTTPStatus.NOT_FOUND, "no such page")
    except error:
        print("missing:", error)


def unreplied(server: Server, var request: Request):
    """Drops the request unreplied, which its loop answers 504 at the deadline."""
    pass


def parts(server: Server, var request: Request):
    """Answers with two byte parts concatenated, final at once as no memory or file part is left."""
    var no_headers = List[BytesView[ImmUntrackedOrigin]]()
    var pieces = [ReplyPart.bytes("first, ".as_bytes()), ReplyPart.bytes("second".as_bytes())]
    var sent = Deferred(server)
    try:
        server.reply_vectored(request, HTTPStatus.OK, no_headers, pieces, sent)
    except error:
        print("parts:", error)


async def _read_chunk(pulled: RequestBodyChunk[_, _]) raises -> List[Byte]:
    return List[Byte](await pulled)


async def _reply_status(sent: Deferred) raises -> Status:
    await sent
    return sent.status()


def chunks(server: Server, var request: Request):
    """Pulls the body through `request_body_chunk`, which on a buffered endpoint answers it whole, then empty."""
    var body = List[Byte]()
    try:
        while True:
            var pulled = server.request_body_chunk(request)
            var chunk = create_raising_task(_read_chunk(pulled)).wait()
            if len(chunk) == 0:
                break
            body.extend(chunk^)
        server.reply_content(request, HTTPStatus.OK, body)
    except error:
        print("chunks:", error)


def score(server: Server, var batch: Batch):
    """Answers every request of a batch with the length of its body."""
    for var request in batch^:
        try:
            var length = String(len(server.request_body(request)))
            server.reply_content(request, HTTPStatus.OK, length.as_bytes())
        except error:
            print("score:", error)


def count_line(level: LogLevel, line: StringSpan[ImmUntrackedOrigin], mut lines: Int):
    """Counts the server's log lines."""
    lines += 1


def test_cpu_class_ceiling_caps_rather_than_refuses() raises:
    """A ceiling naming a class this machine lacks initializes on a class it runs, which as a
    ceiling picks itself again, and another architecture's ceiling lands on serial."""
    var library = Library()
    var capped = False
    for ceiling in [
        CPUClass.SERIAL,
        CPUClass.MONOVERSIONED,
        CPUClass.INTEL_HASWELL,
        CPUClass.INTEL_SKYLAKE,
        CPUClass.INTEL_ICELAKE,
        CPUClass.INTEL_ALDER,
        CPUClass.AWS_G2,
        CPUClass.APPLE_M4,
        CPUClass.AWS_G5,
        CPUClass.ALIBABA_C930,
        CPUClass.IBM_POWER10,
    ]:
        var options = ServerOptions()
        options.cpu_class_ceiling = ceiling
        var picked = Server(library, [Interface("127.0.0.1:0", connections=1)], options).cpu_class_ceiling()
        options.cpu_class_ceiling = picked
        var again = Server(library, [Interface("127.0.0.1:0", connections=1)], options).cpu_class_ceiling()
        assert_true(again == picked, "the resolved class picks itself")
        capped = capped or (ceiling != CPUClass.SERIAL and picked == CPUClass.SERIAL)
    assert_true(capped, "another architecture's ceiling lands on serial")


def test_server_answers_a_bound_client() raises:
    """A server on a free loopback port answers plain, vectored, chunked and batched endpoints,
    copying every reply, polled on this thread together with the batch endpoint and the client its
    event loop drives, whose blocking call raises `WOULD_BLOCK`."""
    var library = Library()
    var lines = stack_allocation[1, Int]().unsafe_origin_cast[MutAnyOrigin]()
    lines[] = 0
    var server_options = ServerOptions()
    server_options.log = Log.to[count_line](lines[])
    var interface = Interface("127.0.0.1:0", connections=8)
    interface.send_policy = SendPolicy.COPYING
    var server = Server(library, [interface^], server_options)
    server.get["/hello", hello]()
    server.post["/echo", echo]()
    server.get["/missing", missing]()
    server.get["/parts", parts]()
    server.post["/chunks", chunks]()
    var scores = server.add_http_pooled_batch_endpoint["/score", score](Verb.POST)
    var origin = String("http://", server.address(0).value())
    assert_equal(Int(server.memory_domain(0).value()), -1)

    var options = ClientOptions(connections=8)
    options.calls = 6
    var client = Client(server, options, event_loop=0)
    var blocked = Status.SUCCESS
    try:
        _ = client.get(origin + "/hello")
    except error:
        blocked = error.status
    assert_true(blocked == Status.WOULD_BLOCK, "a bound client's blocking call refuses rather than spins")
    client.submit(ClientCall.get(origin + "/hello"), 0)
    var payload = List[Byte]("ping".as_bytes())
    var echo_call = ClientCall.post(origin + "/echo", payload)
    payload[0] = 0
    client.submit(echo_call^, 1)
    client.submit(ClientCall.get(origin + "/missing"), 2)
    client.submit(ClientCall.get(origin + "/parts"), 3)
    client.submit(ClientCall.post(origin + "/chunks", "chunked body".as_bytes()), 4)
    client.submit(ClientCall.post(origin + "/score", "seven..".as_bytes()), 5)

    var expected_status: List[UInt32] = [200, 200, 404, 200, 200, 200]
    var expected_body: List[String] = ["Hello!", "ping", "no such page", "first, second", "chunked body", "7"]
    var remaining = 6
    var completed = [Completed() for _ in range(6)]
    var rounds = 0
    while remaining > 0 and rounds < 500:
        rounds += 1
        _ = server.take_call(0, 10_000)
        server.take_pooled_batch(scores)
        var finished = client.take_completed(completed)
        for position in range(len(finished)):
            ref done = finished[position]
            assert_false(Bool(done.error), "every call completes with a response")
            ref response = done.response.value()
            var index = Int(done.context)
            remaining -= 1
            assert_equal(response.status_code().code, expected_status[index], String("call ", index))
            assert_equal(_text(response.body()), expected_body[index], String("call ", index))
    assert_equal(remaining, 0, "every call was answered within the rounds allowed")
    assert_true(server.event_loop_statistics(0).requests >= 6, "the loop counted every request")
    assert_equal(Int(server.batch_endpoint_statistics(scores).requests), 1, "the batch endpoint took its request")
    assert_true(lines[] > 0, "the log sink heard the server")
    # A bound client must go first, as the server is not freed while one lives.
    _ = completed^
    _ = client^
    server.stop()


def test_reply_deadline_answers_dropped_requests() raises:
    """A request its handler drops is answered 504 by its loop once a 10 ms reply deadline passed,
    and the loop counts it. A negative deadline is refused."""
    var library = Library()
    var options = ServerOptions()
    options.reply_timeout_microseconds = -1
    var refusal = Status.SUCCESS
    try:
        _ = Server(library, [Interface("127.0.0.1:0", connections=1)], options)
    except error:
        refusal = error.status
    assert_true(refusal == Status.INVALID_ARGUMENT, "a negative reply deadline is an invalid argument")
    options.reply_timeout_microseconds = 10_000
    var server = Server(library, [Interface("127.0.0.1:0", connections=1)], options)
    server.get["/unreplied", unreplied]()
    var client = Client(server, ClientOptions(connections=1), event_loop=0)
    client.submit(ClientCall.get(String("http://", server.address(0).value(), "/unreplied")))
    var completed = [Completed()]
    var taken = 0
    var rounds = 0
    while taken == 0 and rounds < 500:
        rounds += 1
        _ = server.take_call(0, 10_000)
        taken = len(client.take_completed(completed))
    assert_equal(taken, 1, "the dropped request was answered within the rounds allowed")
    assert_equal(completed[0].response.value().status_code().code, 504)
    assert_equal(Int(server.event_loop_statistics(0).replies_timed_out), 1, "the loop counted its own answer")
    _ = completed^
    _ = client^
    server.stop()


struct Kept(Movable):
    """Requests a handler handed over, answered later."""

    var requests: List[Request]

    def __init__(out self):
        self.requests = List[Request]()


def keep(var request: Request, mut kept: Kept):
    """Hands every request over unanswered."""
    kept.requests.append(request^)


def test_requests_of_another_server_are_refused() raises:
    """A request and a batch endpoint handed to another server's verbs answer `INVALID_ARGUMENT`
    before their handles are read, and the server that received the request still answers it, as
    refused replies leave it with the caller and only the stream it moves into takes it."""
    var library = Library()
    var kept = Kept()
    var receiving = Server(library, [Interface("127.0.0.1:0", connections=1)])
    receiving.add_http_endpoint["/kept", keep](Verb.POST, BodyDelivery.BUFFERED, kept)
    var scores = receiving.add_http_pooled_batch_endpoint["/score", score](Verb.POST)
    var other = Server(library, [Interface("127.0.0.1:0", connections=1)])
    var client = Client(receiving, ClientOptions(connections=1), event_loop=0)
    client.submit(ClientCall.post(String("http://", receiving.address(0).value(), "/kept"), "data".as_bytes()))
    var rounds = 0
    while len(kept.requests) == 0 and rounds < 500:
        rounds += 1
        _ = receiving.take_call(0, 10_000)
    var request = kept.requests.pop()

    var refusals = List[Status]()
    try:
        _ = other.request_path(request)
    except error:
        refusals.append(error.status)
    try:
        other.reply_content(request, HTTPStatus.OK, "stolen".as_bytes())
    except error:
        refusals.append(error.status)
    try:
        other.take_pooled_batch(scores)
    except error:
        refusals.append(error.status)
    assert_equal(len(refusals), 3, "every foreign handle was refused")
    for refusal in refusals:
        assert_true(refusal == Status.INVALID_ARGUMENT, "a foreign handle is an invalid argument")

    var pull = receiving.request_body_chunk(request)
    var chunk = pull.wait()
    assert_equal(_text(receiving.request_path(request)), "/kept")
    assert_equal(_text(receiving.request_header(request, "content-length")), "4")
    refusals.clear()
    try:
        _ = receiving.request_body_chunk(request)
    except error:
        assert_true(String(error).startswith("UCall: contended ["))
        refusals.append(error.status)
    try:
        receiving.reply_content(request, HTTPStatus.OK, "early".as_bytes())
    except error:
        refusals.append(error.status)
    try:
        receiving.release(request)
    except error:
        refusals.append(error.status)
    assert_equal(len(refusals), 3)
    for refusal in refusals:
        assert_true(refusal == Status.CONTENDED, "a live chunk still borrows the receive buffer")
    assert_equal(_text(chunk), "data")

    var refused = Status.SUCCESS
    try:
        receiving.reply_error(request, HTTPStatus.OK, "not an error")
    except error:
        refused = error.status
    assert_true(refused == Status.INVALID_ARGUMENT, "an error reply below 400 is refused")
    var sent = Deferred(receiving)
    var stream = receiving.reply_begin(request, HTTPStatus.OK, [BytesView.of("content-type: text/plain")], sent)
    var released = Status.SUCCESS
    try:
        receiving.release(request)
    except error:
        released = error.status
    assert_true(released == Status.UNINITIALIZED, "the stream took the request")
    receiving.reply_append(stream, [ReplyPart.bytes("kept".as_bytes())])
    receiving.reply_end(stream^)
    var completed = [Completed()]
    var taken = 0
    rounds = 0
    while taken == 0 and rounds < 500:
        rounds += 1
        _ = receiving.take_call(0, 10_000)
        taken = len(client.take_completed(completed))
    assert_equal(_text(completed[0].response.value().body()), "kept")
    while sent.status() == Status.DEFERRED:
        _ = receiving.take_call(0, 1_000)
    assert_true(create_raising_task(_reply_status(sent)).wait() == Status.SUCCESS)
    _ = completed^
    _ = client^
    receiving.stop()
    _ = kept^


def large(server: Server, var request: Request):
    """Answers with 4 MiB cycling through a prime period, so a misplaced or repeated chunk shows."""
    var body = List[Byte](capacity=4 << 20)
    for index in range(4 << 20):
        body.append(Byte(index % 251))
    try:
        server.reply_content(request, HTTPStatus.OK, body)
    except error:
        print("large:", error)


def nothing(server: Server, var request: Request):
    """Answers with no body at all."""
    try:
        server.reply_content(request, HTTPStatus.NO_CONTENT, List[Byte]())
    except error:
        print("nothing:", error)


def test_streamed_bodies_download_past_the_response_cap() raises:
    """A streamed call completes at its head, and its body, four times the client's response cap, is
    pulled chunk by chunk; a bound client's pull raises `WOULD_BLOCK` until the server's loop polls."""
    var library = Library()
    var server = Server(library, [Interface("127.0.0.1:0", connections=2)])
    server.get["/large", large]()
    server.get["/nothing", nothing]()
    var origin = String("http://", server.address(0).value())
    var options = ClientOptions(connections=1)
    options.calls = 2
    options.max_response_bytes = 1 << 20
    var client = Client(server, options, event_loop=0)
    var streamed = ClientCall.get(origin + "/large")
    streamed.options.body_delivery = BodyDelivery.STREAMED
    client.submit(streamed.copy(), 0)
    var completed = [Completed(), Completed()]
    var taken = 0
    while taken == 0:
        _ = server.take_call(0, 1_000)
        taken = len(client.take_completed(completed))
    assert_false(Bool(completed[0].error), "a streamed call completes at its head")
    ref response = completed[0].response.value()
    assert_equal(response.status_code().code, 200)
    var pulled = 0
    var mismatches = 0
    var waits = 0
    while True:
        try:
            var chunk = client.response_body_chunk(response)
            if len(chunk) == 0:
                break
            for byte in chunk:
                if Int(byte) != pulled % 251:
                    mismatches += 1
                pulled += 1
        except error:
            assert_true(error.status == Status.WOULD_BLOCK, "a bound client's pull waits for its loop")
            waits += 1
            _ = server.take_call(0, 1_000)
    assert_equal(pulled, 4 << 20, "the whole body arrived")
    assert_equal(mismatches, 0, "every byte arrived in place")
    assert_true(waits > 0, "the body outran one receive window")

    # A bodiless response is pulled too, its first pull answering the end at once.
    streamed.url = origin + "/nothing"
    client.submit(streamed.copy(), 1)
    client.submit(ClientCall.get(origin + "/nothing"), 2)
    var answered = [Optional[Response](None), Optional[Response](None)]
    var arrived = 0
    while arrived < 2:
        _ = server.take_call(0, 1_000)
        var finished = client.take_completed(completed)
        for position in range(len(finished)):
            ref done = finished[position]
            answered[Int(done.context) - 1] = done.response.take()  # kept past the next take
            arrived += 1
    for position in range(2):
        ref bodiless = answered[position].value()
        assert_equal(bodiless.status_code().code, 204)
        var refusal = Status.SUCCESS
        var length = -1
        try:
            length = len(client.response_body_chunk(bodiless))
        except error:
            refusal = error.status
        if position == 0:
            assert_true(refusal == Status.SUCCESS, "the streamed response pulls")
            assert_equal(length, 0, "a streamed bodiless response ends at once")
        else:
            assert_true(refusal == Status.INVALID_ARGUMENT, "a buffered response refuses a pull")
    # A bound client must go first, as the server is not freed while one lives.
    _ = answered^
    _ = completed^
    _ = client^
    server.stop()


def admit_every_key(peer_static_key: NoiseKey) -> Bool:
    """Admits every authenticated peer."""
    return True


def reject_every_key(peer_static_key: NoiseKey) -> Bool:
    """Rejects every authenticated peer."""
    return False


def test_noise_authorizers_admit_and_reject() raises:
    """Over Noise XX, an interface whose authorizer admits answers, and one whose authorizer rejects
    fails the call."""
    var library = Library()
    var server_keys = library.generate_noise_keypair()
    var client_keys = library.generate_noise_keypair()
    var admitting = Interface("127.0.0.1:0", connections=8)
    admitting.security = Security.NOISE_XX
    admitting.noise_private_key = server_keys[0]
    admitting.peer_authorizer = PeerAuthorizer.to[admit_every_key]()
    var rejecting = admitting.copy()
    rejecting.peer_authorizer = PeerAuthorizer.to[reject_every_key]()
    var server = Server(library, [admitting^, rejecting^])
    server.get["/hello", hello]()

    var options = ClientOptions(connections=2)
    options.calls = 2
    options.noise_private_key = client_keys[0]
    options.peer_authorizer = PeerAuthorizer.to[admit_every_key]()
    var client = Client(server, options, event_loop=0)
    client.submit(ClientCall.get(String("http+noise://", server.address(0).value(), "/hello")), 0)
    client.submit(ClientCall.get(String("http+noise://", server.address(1).value(), "/hello")), 1)

    var remaining = 2
    var completed = [Completed() for _ in range(2)]
    var rounds = 0
    while remaining > 0 and rounds < 500:
        rounds += 1
        _ = server.take_call(0, 10_000)
        var finished = client.take_completed(completed)
        for position in range(len(finished)):
            ref done = finished[position]
            remaining -= 1
            if done.context == 0:
                assert_false(Bool(done.error), "the admitting interface answers")
                assert_equal(_text(done.response.value().body()), "Hello!")
            else:
                if done.response:
                    assert_false(
                        done.response.value().status_code() == HTTPStatus.OK, "the rejecting interface never answers"
                    )
    assert_equal(remaining, 0, "both calls completed within the rounds allowed")
    _ = completed^
    _ = client^
    server.stop()


def test_pre_shared_key_admits_only_its_holders() raises:
    """Over hybrid Noise IK, an interface with a pre-shared key answers the call holding it, refuses
    another key or key exchange at the handshake, and a plaintext psk is refused outright."""
    var library = Library()
    var server_keys = library.generate_noise_keypair()
    var client_keys = library.generate_noise_keypair()
    var pre_shared_key = NoiseKey(0xA5)
    var sealed = Interface("127.0.0.1:0", connections=4)
    sealed.security = Security.NOISE_IK
    sealed.noise_private_key = server_keys[0]
    sealed.noise_pre_shared_key = pre_shared_key
    var server = Server(library, [sealed^])
    server.get["/hello", hello]()

    var options = ClientOptions(connections=4)
    options.calls = 4
    options.noise_private_key = client_keys[0]
    var client = Client(server, options, event_loop=0)
    var url = String("http://", server.address(0).value(), "/hello")
    for context in range(3):
        var call = ClientCall.get(url)
        call.options.security = Security.NOISE_IK
        call.options.noise_peer_key = server_keys[1]
        call.options.noise_pre_shared_key = NoiseKey(0x5A) if context == 1 else pre_shared_key
        call.options.key_exchange = KeyExchange.X25519 if context == 2 else KeyExchange.X25519_MLKEM768
        client.submit(call^, UInt64(context))

    var remaining = 3
    var completed = [Completed() for _ in range(3)]
    var rounds = 0
    while remaining > 0 and rounds < 500:
        rounds += 1
        _ = server.take_call(0, 10_000)
        var finished = client.take_completed(completed)
        for position in range(len(finished)):
            ref done = finished[position]
            remaining -= 1
            if done.context == 0:
                assert_false(Bool(done.error), "the holder of the key is answered")
                assert_equal(_text(done.response.value().body()), "Hello!")
            else:
                assert_true(Bool(done.error), "a mismatched key or key exchange fails the handshake")
    assert_equal(remaining, 0, "every call completed within the rounds allowed")
    assert_equal(Int(server.event_loop_statistics(0).requests), 1, "no mismatched call reached a route")

    var plain = ClientCall.get(url)
    plain.options.noise_pre_shared_key = pre_shared_key
    var refusal = Status.SUCCESS
    try:
        client.submit(plain^, 3)
    except error:
        refusal = error.status
    assert_true(refusal == Status.INVALID_ARGUMENT, "a plaintext call with a pre-shared key is refused")
    _ = completed^
    _ = client^
    server.stop()

    var unsealed = Interface("127.0.0.1:0", connections=1)
    unsealed.noise_pre_shared_key = pre_shared_key
    refusal = Status.SUCCESS
    try:
        _ = Server(library, [unsealed^])
    except error:
        refusal = error.status
    assert_true(refusal == Status.INVALID_ARGUMENT, "a plaintext interface with a pre-shared key is refused")


# endregion Server and Client


# region Quickstart


def say_hello(server: Server, var request: Request):
    """Greets the name its endpoint captures."""
    try:
        var greeting = List[Byte](capacity=64)
        greeting.extend("Hello, ".as_bytes())
        greeting.extend(server.request_path_parameter(request, "name"))  # copied, as the reply takes the request
        server.reply_content(request, HTTPStatus.OK, greeting)
    except error:
        print(error)


def serve[origin: ImmOrigin](event_loop: Int, compute_domain: Int, mut server: Pointer[Server, origin]):
    """Polls one event loop on its own pool thread until the server stops."""
    try:
        server[].take_calls(event_loop)
    except error:
        print(error)


def test_readme_quickstart() raises:
    """Mirrors the Quickstart of `mojo/README.md`, held equal by `test/readme.py`: the docstrings
    are added, and `main` is named as a test.
    """
    var server = Server(Library(), [Interface("127.0.0.1:0")])
    server.get["/hello/{name}", say_hello]()
    var polled = Pointer[Server, ImmOrigin(origin_of(server))](to=server)
    var pool = Pool(Topology(ForkUnion()), threads=server.event_loops(), exclusivity=CallerExclusivity.EXCLUSIVE)
    var client = Client(Library(), ClientOptions(connections=1))
    var body: String
    with pool.unsafe_for_threads[serve[ImmOrigin(origin_of(server))]](polled):  # a pool thread per event loop
        try:
            var response = client.get(String("http://", server.address(0).value(), "/hello/world"))
            body = String(unsafe_from_utf8=response.body())
        finally:
            server.stop()  # each pool thread returns once its loop drained
    print(body)
    assert_equal(body, "Hello, world")


# endregion Quickstart

# region Files and Streams


struct Uploads(Movable):
    """The uploads a handler handed over, drained by the thread polling their loop."""

    var pending: List[Request]

    def __init__(out self):
        self.pending = List[Request]()


def hand(var request: Request, mut uploads: Uploads):
    """Hands a streamed upload over, as nothing more of its body arrives while a handler runs."""
    uploads.pending.append(request^)


def store(server: Server, var upload: Request, event_loop: Int) raises:
    """Counts an upload's bytes as they arrive and answers the count, polling the upload's own loop
    while it waits."""
    var received_bytes = 0
    while True:
        var pulled = server.request_body_chunk(upload)
        var reading = create_raising_task(_read_chunk(pulled))
        try:
            while pulled.status() == Status.DEFERRED:
                _ = server.take_call(event_loop, 1_000)
        except error:
            _ = reading^.wait()
            raise error
        var chunk = reading^.wait()
        if len(chunk) == 0:
            break
        received_bytes += len(chunk)
    var total = String(received_bytes)
    var sent = Deferred(server)
    var stream = server.reply_begin(upload, HTTPStatus.OK, [BytesView.of("content-type: text/plain")], sent)
    server.reply_append(stream, [ReplyPart.bytes(total.as_bytes())])
    server.reply_end(stream^)
    while sent.status() == Status.DEFERRED:
        _ = server.take_call(event_loop, 1_000)  # and sends the stream
    sent.wait()


@fieldwise_init
struct Serving[server_origin: ImmOrigin, uploads_origin: MutOrigin](Movable):
    """What each pool thread reads: the server it polls and the uploads its handler hands over,
    both kept alive until the pool joins."""

    var server: Pointer[Server, Self.server_origin]
    var uploads: Pointer[Uploads, Self.uploads_origin]


def serve_uploads[
    server_origin: ImmOrigin, uploads_origin: MutOrigin
](event_loop: Int, compute_domain: Int, mut serving: Serving[server_origin, uploads_origin]):
    """Polls one event loop, storing the uploads its handler handed over between rounds."""
    try:
        while serving.server[].take_call(event_loop, 1_000) != Polling.RETIRED:
            while len(serving.uploads[].pending) != 0:
                store(serving.server[], serving.uploads[].pending.pop(), event_loop)
    except error:
        print(error)


def test_readme_streamed_upload() raises:
    """A 1 MiB upload to a streamed endpoint is handed over, pulled between polling rounds and
    answered with its byte count through a streamed reply, as `mojo/README.md` shows."""
    var uploads = Uploads()
    var server = Server(Library(), [Interface("127.0.0.1:0")])
    server.add_http_endpoint["/upload", hand](Verb.POST, BodyDelivery.STREAMED, uploads)
    var serving = Serving(Pointer[Server, ImmOrigin(origin_of(server))](to=server), Pointer(to=uploads))
    var pool = Pool(Topology(ForkUnion()), threads=server.event_loops(), exclusivity=CallerExclusivity.EXCLUSIVE)
    var client = Client(Library(), ClientOptions(connections=1))
    var body: String
    with pool.unsafe_for_threads[serve_uploads[ImmOrigin(origin_of(server)), origin_of(uploads)]](serving):
        try:
            var upload = List[Byte](length=1 << 20, fill=7)
            var url = String("http://", server.address(0).value(), "/upload")
            var response = client.call(ClientCall(Verb.POST, url^, List[String](), upload^, ClientCallOptions()))
            body = String(unsafe_from_utf8=response.body())
        finally:
            server.stop()
    assert_equal(body, String(1 << 20))


# endregion Files and Streams


def main() raises:
    var suite = TestSuite()
    suite.test[test_names_come_from_the_library]()
    suite.test[test_percent_escapes_decode_by_mode]()
    suite.test[test_generated_noise_keys_derive_back]()
    suite.test[test_cpu_class_ceiling_caps_rather_than_refuses]()
    suite.test[test_server_answers_a_bound_client]()
    suite.test[test_reply_deadline_answers_dropped_requests]()
    suite.test[test_requests_of_another_server_are_refused]()
    suite.test[test_streamed_bodies_download_past_the_response_cap]()
    suite.test[test_noise_authorizers_admit_and_reject]()
    suite.test[test_pre_shared_key_admits_only_its_holders]()
    suite.test[test_readme_quickstart]()
    suite.test[test_readme_streamed_upload]()
    suite^.run()
