# HTTP Headers

`http/` frames HTTP/1.1 messages, routes paths to endpoints and splits multipart bodies, all over views into the caller's bytes, with no sockets, loops or allocation of their own.
The event loops of [`network/`](../network/README.md) drive it, and the C ABI exposes what it parses.

## Files

- `messages.hpp`: the string kits and their ladders, incremental request and response framing, and the received response handle.
- `routes.hpp`: immutable URI routing with literal, parameter and trailing wildcard precedence.
- `multipart.hpp`: splitting `multipart/form-data` bodies into parts and the header fields of each.
- `percent.hpp`: `percent_codec` and `percent_kit`, decoding the `%XX` escapes of paths and queries.

## Routing

Routing is exact, as in axum and Envoy: an empty segment is a segment, so `/users`, `/users/` and `//users` are three different paths.
Literal segments match before parameters, which never take an empty segment, and both before a trailing wildcard.
`route_trie_t` matches a path against the URI templates and answers the endpoint registered for the verb:

```cpp
#include "ucall/http/routes.hpp" // `route_trie_t`

namespace uc = unum::ucall;

static int greet = 0; // any address names an endpoint

int main() {
    uc::http::route_trie_t routes {uc::st::default_allocator<uc::http::byte_t> {}};
    if (routes.init() != ucall_status_success_k) return 1;
    // The trie keeps the views it was handed, so a template outlives the trie, as this literal does.
    if (routes.insert("/hello/{name}", ucall_verb_get_k, &greet) != ucall_status_success_k) return 1;
    // A query and a fragment never take part in matching.
    return routes.match("/hello/world?lang=en", ucall_verb_get_k) == &greet ? 0 : 1;
}
```

A path no route takes answers 404, and a path whose routes take other verbs answers 405 with an `allow` header listing them.
A GET route serves HEAD as well, an `OPTIONS` request answers 204 with the same `allow` list, and `OPTIONS *` lists every verb.
A request sending `Expect: 100-continue` gets its interim `100 Continue` once the requests before it on its connection were answered, or on a streamed endpoint once its handler first pulls the body.

## Requests

Every part of a request is a view into the receive buffer, read through the C ABI by name or in order.

| Part             | C entry point                                                                         |
| :--------------- | :------------------------------------------------------------------------------------ |
| Path parameters  | `ucall_server_request_path_parameter()`, for templates like `/users/{user_id}`        |
| Query parameters | `ucall_server_request_query_parameter()`, or `ucall_server_request_query()` whole     |
| Header fields    | `ucall_server_request_header()` by name, or `ucall_server_request_field()` in order   |
| Multipart parts  | `ucall_server_request_parts_count()` and `ucall_server_request_part()`                |
| Peer             | `ucall_server_request_peer()`: interface, Noise key and IPv4, IPv6 or AF_UNIX address |

Paths and query values arrive as sent, and `ucall_decode_percent()` decodes their `%XX` escapes, reading `+` as a space in a query and refusing a `%` without two hexadecimal digits.
Field names arrive lowercased and values trimmed, and a client response's fields read the same way.
JSON bodies stay raw bytes for the application, while the Python binding binds typed handler parameters from them.

## Multipart

A `multipart/form-data` body sends files and metadata in one request.
`split_multipart` splits the buffered body on the boundary the `Content-Type` names the first time a handler asks, recording each part as an offset and a length.
Each part keeps its own `Content-Disposition` name and `Content-Type`, and its payload is a view into the receive buffer, never copied, so an image or audio decoder reads it in place:

```c
ucall_bytes_view_t name = {0}, content_type = {0}, data = {0};
for (size_t index = 0; index != ucall_server_request_parts_count(server, request); ++index) {
    ucall_server_request_part_t part = {.server = server, .outcome = &outcome, .request = request, .index = index,
                                        .name = &name, .content_type = &content_type, .data = &data};
    ucall_server_request_part(&part); // each view points into the received bytes
}
```

## Streaming

A streamed reply opens with `ucall_server_reply_begin()`, takes any number of `ucall_server_reply_append()` calls from any thread and closes with one `ucall_server_reply_end()`, long after the callback returned.
It is chunked for HTTP/1.1 peers, keeps identity framing when its headers declare `Content-Length`, and is delimited by the close for HTTP/1.0 peers.
An endpoint registered with `ucall_body_delivery_streamed_k` runs once the head parsed, and each `ucall_server_request_body_chunk()` takes every byte decoded since the last one.
The connection reads on only as the handler pulls, so a slow handler slows its own peer and nobody else, and no request pipelined behind the body parses before the body ended.
Buffered requests are capped by `max_request_bytes`, which defaults to the largest receive buffer the kernel grants a socket; past it the reply is 413.
Every binding exposes both directions in its Files & Streams section, starting from [the C guide](../../../c/README.md#files--streams).

## Resumable Transfers

There is no one way to resume an upload or a download, and the common approaches are not symmetric.

| Direction | Standard                      | State                                | Headers                                   |
| :-------- | :---------------------------- | :----------------------------------- | :---------------------------------------- |
| Upload    | Tus.io                        | Stateful, the server tracks progress | `Upload-Offset`, `Tus-Resumable`          |
| Download  | HTTP range requests, RFC 7233 | Stateless, client-picked ranges      | `Range`, `Accept-Ranges`, `Content-Range` |

Replies carry byte ranges of files, as descriptors or as paths beneath directories an interface registers, which is what a `Range` response needs.
The event loop reads them with `O_DIRECT`, past the page cache, into windows taken from its pool, reading the next window while the previous one sends.
Every window and every reply segment of a page or more leaves through zero-copy sends wherever the kernel offers them, while a shorter segment copies, as pinning it costs more than the copy.
Under Noise each read leaves a gap behind every record's payload for its tag and the next record's header, so records seal in place inside the window.
The reply side of this lives in `network/replies.hpp`.

## Limits

- __HTTP/1.1 only:__ no HTTP/2 framing, no HPACK and no `CONNECT` tunnels.
- __No transfer policies:__ the application parses `Range` and `Upload-Offset` itself, and streaming multipart access is not implemented.
- __Buffered multipart:__ parts split only once the whole body arrived, so a streamed endpoint reads raw chunks instead.
- __Immutable routes:__ registration ends when the first loop opens.

> 🚧 IOCP does not yet send file parts over Noise connections.
