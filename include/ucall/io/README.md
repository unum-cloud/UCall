# I/O Headers

`io/` holds one queue per kernel interface, each answering the same requests with the same completions.
The event loops of [`network/`](../network/README.md) submit to whichever queue a server or client picked, so HTTP and Noise never see which kernel runs underneath.

## Files

- `types.hpp`: `io_request_t` and the operations it asks for, `io_completion_t`, `io_statistics_t`, `pollable_wakeup_t`, and the readiness helpers the polling queues share.
- `posix_queue.hpp`: `posix_queue`, nonblocking POSIX syscalls completed through `poll` readiness.
- `bsd_kqueue_queue.hpp`: `bsd_kqueue_queue` over `kqueue_readiness`, for Apple and FreeBSD.
- `polled_file_reads.hpp`: `polled_file_reads`, POSIX AIO control blocks the poll thread reaps between waits, for macOS.
- `linux_epollaio_queue.hpp`: `epoll_readiness`, `linux_aio_t` and `linux_epollaio_queue`, with zero-copy sends released from the error queue.
- `linux_uring612_queue.hpp`: the io_uring components both kernel versions compose, and `linux_uring612_queue` with single-shot buffer-select receives.
- `linux_uring618_queue.hpp`: `linux_uring618_queue`, with multishot receive streams over the same components.
- `windows_iocp_queue.hpp`: `windows_iocp_queue`, overlapped sockets and files on an I/O completion port.
- `windows_rio_queue.hpp`: `windows_rio_queue`, Registered I/O sockets beside overlapped accepts, connects and files on one port.

## One Contract

Every queue takes an `io_request_t` through `submit` and hands back `io_completion_t` records through `poll`, waiting until a deadline at most.
A request names its operation, socket and bytes, and stays the submitter's until its completion lands:

```cpp
request.operation = io::io_operation_t::send_k;
request.descriptor = socket, request.data = bytes, request.length = length;
queue.submit(request);
io::io_completion_t landed[64];
int count = queue.poll({landed, 64}, wait_policy, deadline); // each `landed[i].request` names its request
```

The operations cover accepts, connects, receives, copying, zero-copy and vectored sends, shutdowns, closes, and opening and reading files beneath a directory.
A completion carries the bytes moved or a negated errno, and a receive into queue memory carries the slice the kernel filled, returned through its release token.

## What Each Queue Spends

Each queue answers the same requests, and spends what its kernel offers.

- __io_uring:__ both variants use registered files, direct descriptors, an incremental provided receive-buffer ring, a sparse table of registered buffers, `SEND_ZC` zero-copy sends of file windows and segments of a page or more, `SENDMSG` gathered sends of shorter ones, and `READ_FIXED` file reads.
  The 6.18 variant adds multishot receive and vectored `READV_FIXED` file reads.
- __epoll with AIO:__ `linux-epollaio` reads files through Linux AIO completing into its epoll set and sends with `MSG_ZEROCOPY`.
  It refuses to start where `io_setup` is refused, naming `fs.aio-max-nr`.
- __kqueue:__ FreeBSD reads files through `aio_read` landing as `EVFILT_AIO` events.
  macOS, whose kqueue reports no AIO completion, issues `aio_read`, or `lio_listio` batches for a vectored read, and polls them with `aio_error` while its wait shrinks from 1 µs to 1 ms.
- __POSIX:__ `posix` reads files blocking.
- __Windows:__ IOCP reads files through overlapped unbuffered reads, and Registered I/O keeps its sockets on registered buffers beside the same port.

`posix`, kqueue and IOCP send by copying, and a kernel refusing to queue a read has it read blocking.
The readiness queues gather a `send_vectors_k` through `sendmsg`, while IOCP and Registered I/O, whose loops send one span at a time, refuse one.

## Accepts

Accepts stay one-shot operations on every queue.
Multishot direct accept could consume more connections than a finite file table can install before userspace observes a completion, so each accept carries the connection credit its interface has left.

## Limits

- __One owner:__ a queue belongs to the thread polling its loop, and other threads reach it only through the loop's wakeup.
- __No timers of their own:__ a deadline bounds one request or one wait, and nothing fires without a poll.
- __Two io_uring generations:__ kernels older than 6.12 take the epoll, AIO or POSIX queues.

> 🚧 A Windows interface accepts on one event loop and answers `ucall_status_unsupported_k` to more, as a socket belongs to one completion port.
