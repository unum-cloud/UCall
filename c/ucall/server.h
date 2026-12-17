/**
 *  @file c/ucall/server.h
 *  @author Ash Vardanian
 *  @date February 3, 2023
 *  @brief The server lifecycle and HTTP operations of the UCall C interface.
 */
#ifndef UNUM_UCALL_SERVER_H
#define UNUM_UCALL_SERVER_H

#include "ucall/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/** How an interface sends reply segments of a page or more: by copying, or by pinning the pages
 *  until the kernel lets go of them. File windows follow the same choice. */
typedef enum ucall_send_policy_t {

    /** Copies to a peer on this host, whose delivery copies every send anyway, pinning to the
     *  rest: an AF_UNIX peer, a loopback address, or an address of one of this host's interfaces,
     *  as read during @c ucall_server_init(). That list is a snapshot: an address added later, or
     *  a peer in another network namespace on this host, reads as remote, and
     *  @c ucall_send_policy_copying_k serves an interface those reach. */
    ucall_send_policy_automatic_k = 0,

    /** Pins for every peer, as a test of the zero-copy path over loopback needs. */
    ucall_send_policy_zero_copy_k = 1,

    /** Copies for every peer. */
    ucall_send_policy_copying_k = 2,

} ucall_send_policy_t;

/** One virtualized network interface, and every policy applying to what arrives on it.
 *
 *  An interface is an address the server answers on, together with the security posture and
 *  admission limits for the connections it accepts. Several of them live under one server, which
 *  is what lets a single server answer VPN-internal Noise traffic and public plaintext at once,
 *  across as many physical devices as the machine has.
 *
 *  Encryption and admission live on the interface rather than on the server, so one server
 *  serves plaintext on loopback for health checks while requiring Noise on the wire - without
 *  standing up a second server to do it. */
typedef struct ucall_network_interface_t {

    /** Listening address in "host:port" form, required unless @c listen_descriptor is set; the
     *  resolved options report the bound address, or an AF_UNIX socket's path. */
    ucall_bytes_view_t address;

    /** A listening stream socket to accept on instead of binding @c address, such as one systemd
     *  or a supervisor passed in, or NULL to bind. Read during @c ucall_server_init(), which
     *  accepts on duplicates of it: UCall never closes it, though the duplicates share its
     *  @c O_NONBLOCK. Registered I/O accepts only from listeners it creates, so an automatic
     *  backend passes over it and @c ucall_io_backend_windows_rio_k refuses it. Default: NULL. */
    intptr_t const* listen_descriptor;

    /** Physical device to pin this interface to with @c SO_BINDTODEVICE, such as "eth0", or empty
     *  to bind by address alone.
     *
     *  Several interfaces may name one device, and one interface bound to @c 0.0.0.0 spans every
     *  device the machine has - which is why the two are separate fields rather than one. */
    ucall_bytes_view_t device_name;

    /** Encryption for connections accepted here. Default: ucall_security_none_k. */
    ucall_security_t security;

    /** The NUMA node the kernel ties @c device_name to, or -1 for none, an unnamed device or an
     *  operating system that reports none; filled only in the resolved options. UCall places
     *  nothing by it: the caller should init and poll from threads on that node. */
    int32_t memory_domain;

    /** Server identity for handshakes. Required when @c security is not none. */
    ucall_noise_key_t const* noise_private_key;

    /** The initiator's static public key, which KK hashes before the first message. Required for
     *  KK, copied during initialization. Default: NULL. */
    ucall_noise_key_t const* noise_peer_key;

    /** A secret every client of this interface also holds, mixed first into every handshake.
     *  Refused on a plaintext interface, copied during initialization, and NULL in the resolved
     *  options, so the secret never reads back. Default: NULL. */
    ucall_noise_key_t const* noise_pre_shared_key;

    /** Noise key exchange, matched by both sides. Default: X25519 with ML-KEM-768. */
    ucall_key_exchange_t key_exchange;

    /** Vets client static keys. Required for XX. Default: NULL. */
    ucall_peer_authorizer_t peer_authorizer;

    /** Passed verbatim to @c peer_authorizer. */
    void* peer_authorizer_context;

    /**
     *  @brief Event loops accepting on this interface. Zero uses one loop for an address, or the
     *      receive-queue count for a named Linux device, bounded by the connection budget.
     *
     *  Each loop has one application polling owner; UCall creates no threads.
     *  On Linux, each loop of an address listens on a socket of its own in one @c SO_REUSEPORT
     *  group, so the kernel spreads connections across the loops by a hash of each peer's address.
     *  Loop zero binds during @c ucall_server_init() and every later loop at its first poll, so a
     *  loop nobody polls takes no connection.
     *  A loop out of connections evicts its own idle ones for the peers hashed to it, whatever room
     *  the other loops have, as no other loop accepts from its listener.
     *  Where its owner is pinned to one CPU, a loop's listener asks Linux 6.1 and later for the
     *  connections whose handshakes that CPU handled; UCall still pins nothing.
     *  Another process of the same user binding the same address with several loops joins the group
     *  rather than failing to bind.
     *  Kernel port groups are how the io_uring, epoll and POSIX backends spread connections, and a
     *  future user-space backend, such as one over DPDK, will need a balancer of its own.
     *
     *  Elsewhere, and on a caller's @c listen_descriptor, the loops accept on duplicates of one
     *  listener and share its listen queue.
     *  IOCP currently accepts one loop per interface because a socket belongs to one completion
     *  port; requesting more returns @c ucall_status_unsupported_k.
     *  @sa @c ucall_server_init_t::resolved reports the chosen counts.
     */
    size_t event_loops;

    /** Required open-connection budget across this interface's loops.
     *  Accept operations reserve this budget before submission; releasing a connection wakes
     *  the other loops to resume admission. Each loop's share of it sizes the backlog of a
     *  listener of its own, and the OS separately bounds the listen backlog and descriptor
     *  resources. Receive storage grows with the actual framed message. */
    size_t max_concurrent_connections;

    /** Requests one connection may have in flight before UCall stops reading from it; zero means
     *  one. Replies leave in request order, and on POSIX backends those shorter than a page and
     *  ready together leave in one gathered send, from a vector per reply that each connection
     *  reserves at initialization, at most @c IOV_MAX. Batch rings hold
     *  @c max_concurrent_connections times this many requests. */
    size_t max_pipelined_requests;

    /** Largest request head and buffered body; past it the reply is 413 and the connection
     *  lingers closed. Zero takes the largest receive buffer the kernel grants a socket. Streamed
     *  bodies are bounded by the application's pulls instead. */
    size_t max_request_bytes;

    /** Directories that path parts of replies to this interface's requests resolve beneath, by
     *  position, each copied during @c ucall_server_init(). UCall opens each then and closes it in
     *  @c ucall_server_free(); one that cannot be opened fails initialization. Default: NULL. */
    ucall_bytes_view_t const* reply_directories;

    /** Entries in @c reply_directories. */
    size_t reply_directories_count;

    /** How replies of a page or more leave. Default: @c ucall_send_policy_automatic_k. */
    ucall_send_policy_t send_policy;

} ucall_network_interface_t;

/**
 *  @brief Configuration parameters for the UCall server.
 *  @sa Initialize with @c ucall_server_init().
 */
typedef struct ucall_server_options_t {

    /** Interfaces to answer on. At least one is required.
     *
     *  Configuration and identity keys are copied during initialization. Callback contexts must
     *  outlive the server. Parallelism is the largest @c event_loops among the resolved
     *  interfaces, not this count. */
    ucall_network_interface_t const* interfaces;

    /** Entries in @c interfaces. At least one; zero fails with @c
     *  ucall_status_invalid_argument_k. */
    size_t interfaces_count;

    /** Where log lines go. Default: nowhere. */
    ucall_log_t log;

    /** StatsD UDP endpoint "host:port"; empty disables emission. */
    ucall_bytes_view_t metrics_address;

    /** Fraction of finished requests whose latency is reported, in (0.0, 1.0]. Zero takes 1.0. */
    float metrics_sample_rate;

    /** Metric name prefix; empty takes "ucall". */
    ucall_bytes_view_t metrics_prefix;

    /** Global tags, each "key:value". Default: none. */
    ucall_bytes_view_t const* metrics_tags;

    /** Entries in @c metrics_tags. */
    size_t metrics_tags_count;

    /** Microseconds between one event loop's datagrams. Zero takes one second. */
    size_t metrics_interval_microseconds;

    /** Requested I/O backend; automatic chooses an available native backend. */
    ucall_io_backend_t backend;

    /** Ceiling on the CPU class, intersected with the initialization thread's capabilities: the
     *  newest compiled class fitting both runs, and unknown sets no ceiling. A class this machine
     *  lacks still caps it, so serial is the conservative choice. Resolved options report the class
     *  picked, and callers must stay on CPUs running it after first use. */
    ucall_cpu_class_t cpu_class_ceiling;

    /** Microseconds a received request may stay unreplied before its loop answers it 504 itself,
     *  and an open stream may go without a part before its loop cuts it; zero takes 30 seconds.
     *  A drain waits for held requests as long. The request stays readable for its holder, whose
     *  later reply, end or release gives it back, and one never given back is freed with the loop
     *  at the server's close. */
    size_t reply_timeout_microseconds;

} ucall_server_options_t;

/** Arguments of @c ucall_server_init(). */
typedef struct ucall_server_init_t {

    /** Output for the new server. Free with @c ucall_server_free() at the end. */
    ucall_server_t* server;

    /** Synchronous initialization result. */
    ucall_outcome_t* outcome;

    /** Requested configuration. Zeroed fields take their documented defaults. */
    ucall_server_options_t const* options;

    /** Optional output for @c options with every default filled in, including each interface's @c
     *  event_loops. The arrays and strings it points at belong to the server until @c
     *  ucall_server_free(). */
    ucall_server_options_t* resolved;

} ucall_server_init_t;

/**
 *  @brief Initializes the server state.
 *  @note Call during setup only, before any loop is polled.
 *
 *  @par Statuses:
 *  - @c ucall_status_unsupported_k No compiled CPU class fits under the ceiling on this machine, no
 *    I/O backend serves the configuration on it, a device is named outside Linux, or an interface
 *    asks Windows for several loops.
 *  - @c ucall_status_connection_failed_k The metrics address or a listening address does not
 *    resolve, or no socket binds to it.
 *  - @c ucall_status_not_found_k A reply directory does not exist.
 *  - @c ucall_status_overflow_k The connection and pipelining budgets overflow their counters.
 *
 *  @c ucall_status_invalid_argument_k answers a missing output, configuration or interface, a bad
 *  CPU class ceiling, backend, log format, log level, metrics setting, address, device name,
 *  security mode, key, authorizer, key exchange, send policy, connection budget or reply
 *  directory, or a psk on plaintext.
 */
UCALL_EXPORT void ucall_server_init(ucall_server_init_t* arguments);

/**
 *  @brief Frees the server state after its polling callers have returned. Does nothing for @c NULL.
 *  @param[in] server Server from @c ucall_server_init(), or @c NULL.
 *  @note Free every client bound to the server first.
 *
 *  Releases what a @c ucall_server_close() would have released, if none came first, then deletes
 *  the server.
 *  Stop and join polling threads, and finish application use of retained requests before teardown.
 *  Remaining request handles become invalid. Native I/O retirement can block, and on a thread other
 *  than a polling owner it waits for the kernel to end that owner's ring, which a forked child that
 *  never called @c exec prolongs until it exits.
 */
UCALL_EXPORT void ucall_server_free(ucall_server_t server);

/**
 *  @brief Requests shutdown and wakes blocked polling callers and batch polling owners.
 *  @param[in] server Server from @c ucall_server_init(), or @c NULL.
 *
 *  The first call, or a @c ucall_server_close() before it, drains: the server stops accepting,
 *  closes idle connections, and answers the requests it already holds with @c connection: close,
 *  closing each connection after its last reply, a held request at the latest by its reply
 *  deadline, which its loop answers 504 itself, so a later reply on one answers already exists.
 *  Polling callers return once their loop has no connection left, and batch polling owners once
 *  every loop has returned. Any later call, or @c ucall_server_free(), cuts instead: the replies
 *  still in flight are abandoned, and their peers are reset.
 *
 *  Safe from an endpoint callback or a separate thread.
 */
UCALL_EXPORT void ucall_server_stop(ucall_server_t server);

/**
 *  @brief Stops the server accepting requests, drains it, and releases what it holds.
 *  @param[in] server Server from @c ucall_server_init(); @c NULL and repeats do nothing.
 *
 *  The close drains: the requests the server already handed out stay answerable, their reads,
 *  replies, streams and @c ucall_server_release() included, until their handlers answer them or the
 *  reply deadline lets the loop answer or cut them, and each loop retires once those replies left:
 *  by the thread that polled it, whose takes keep polling it until one answers
 *  @c ucall_status_connection_closed_k, or by the close when no thread did. Backends other than
 *  io_uring also let the close poll a loop once the take polling it on another thread returned,
 *  while an io_uring ring admits only the thread that first entered it, so there the close waits
 *  for that thread's next take, unless a second stop cut the server first, as every free does. A
 *  pooled batch endpoint's polling owner keeps taking until the drain ends. The calls its bound
 *  clients still have in flight then end with @c ucall_status_connection_closed_k, which their
 *  takes hand out. From then on, statistics reads, endpoint registrations and binds on the server,
 *  every verb on a request it handed out, and every other call on a client bound to it, answer
 *  @c ucall_status_uninitialized_k, and the close releases every loop's sockets and listeners, its
 *  queue and ring, and its buffers, then the routes, reply directories and batch buffers, at once,
 *  leaving a shell whose later takes answer @c ucall_status_uninitialized_k. A later
 *  @c ucall_server_stop() still cuts, and @c ucall_server_free() deletes the shell.
 *
 *  Never call it from a callback of a call it holds, such as an endpoint or batch callback of this
 *  server, and first answer or release the requests the calling thread holds, as the drain waits
 *  for that call, and for those requests until their reply deadline.
 *
 *  Close exists for languages whose handles are shared references, where no one caller knows that
 *  it holds the last one. C, C++ and Rust may call @c ucall_server_free() alone, which does the
 *  close's work first.
 *
 *  Safe from a separate thread.
 */
UCALL_EXPORT void ucall_server_close(ucall_server_t server);

/**
 *  @brief Returns a number no other server of this process was given, never zero, and zero for a
 *      @c NULL server.
 *  @param[in] server Server from @c ucall_server_init(), or @c NULL.
 *
 *  Bindings stamp each request they hand out with it, so a verb naming another server, even one
 *  reusing a freed server's address, is refused before it touches the request.
 *
 *  Safe from any thread.
 */
UCALL_EXPORT uint64_t ucall_server_identity(ucall_server_t server);

/**
 *  @brief Returns the server's options with every default filled in, as @c ucall_server_init()
 *      resolved them, or @c NULL for @c NULL.
 *  @param[in] server Server from @c ucall_server_init(), or @c NULL.
 *
 *  Each interface's resolved @c address, with the port it bound, its @c event_loops and its
 *  @c memory_domain read from here, so a binding handed only the server, as every callback is,
 *  needs no copy of its own. The metrics address and listening descriptors read empty, as the
 *  caller's views ended with the initialization. Everything it points at belongs to the server
 *  until @c ucall_server_free().
 *
 *  Safe from any thread.
 */
UCALL_EXPORT ucall_server_options_t const* ucall_server_options(ucall_server_t server);

/** Arguments of @c ucall_server_take_call(). */
typedef struct ucall_server_take_call_t {

    /** Initialized server whose routes are ready. */
    ucall_server_t server;

    /** Outcome of this polling round. */
    ucall_outcome_t* outcome;

    /** Zero-based loop index; each loop has one polling owner. */
    size_t event_loop_index;

    /** Maximum wait; zero performs one bounded nonblocking progress round. */
    size_t timeout_microseconds;

} ucall_server_take_call_t;

/**
 *  @brief Advances one server loop and invokes ready callbacks on the calling thread.
 *
 *  Callbacks run synchronously; the timeout cannot preempt them.
 *
 *  @par Statuses:
 *  - @c ucall_status_connection_closed_k The loop retired after a stop: its drain or cut ended.
 *  - @c ucall_status_connection_failed_k The loop's first poll could not bind its own listener to
 *    the address loop zero bound.
 *  - @c ucall_status_uninitialized_k The @c server is @c NULL.
 *  - @c ucall_status_invalid_argument_k The @c event_loop_index is past the last loop.
 *  - @c ucall_status_contended_k Another call polls this loop.
 *  - @c ucall_status_overflow_k The loop's connections, acceptors or pipelined requests overflow
 *    the counters its first poll sizes.
 */
UCALL_EXPORT void ucall_server_take_call(ucall_server_take_call_t* arguments);

/** Arguments of @c ucall_server_take_calls(). */
typedef struct ucall_server_take_calls_t {

    /** Initialized server whose routes are ready. */
    ucall_server_t server;

    /** Final outcome after polling stops or fails. */
    ucall_outcome_t* outcome;

    /** Zero-based loop index; each loop has one polling owner. */
    size_t event_loop_index;

} ucall_server_take_calls_t;

/**
 *  @brief Drives one server loop until a stop or a close retires it, or an I/O failure.
 *
 *  @par Statuses:
 *  - @c ucall_status_connection_failed_k The loop's first poll could not bind its own listener to
 *    the address loop zero bound.
 *  - @c ucall_status_uninitialized_k The @c server is @c NULL.
 *  - @c ucall_status_invalid_argument_k The @c event_loop_index is past the last loop.
 *  - @c ucall_status_contended_k Another call polls this loop.
 *  - @c ucall_status_overflow_k The loop's connections, acceptors or pipelined requests overflow
 *    the counters its first poll sizes.
 */
UCALL_EXPORT void ucall_server_take_calls(ucall_server_take_calls_t* arguments);

/** Counters of one event loop since initialization; divided by @c requests, they price one call.
 *
 *  Only the loop's polling owner advances them. Byte counters cover the bytes UCall itself moves,
 *  never the copies the kernel makes between socket buffers and user memory. */
typedef struct ucall_event_loop_statistics_t {

    /** Queue polls the loop issued, each taking zero or more completions. */
    uint64_t polls;

    /** Queue polls that took no completion. */
    uint64_t empty_polls;

    /** System calls: io_uring enters, or other backends' waits, registrations and socket calls. */
    uint64_t kernel_enters;

    /** Operations the loop asked of its queue. */
    uint64_t submissions;

    /** Results the loop took from its queue, each connection of an accept among them. */
    uint64_t completions;

    /** Submission entries io_uring filled and completion entries it reaped; zero elsewhere. */
    uint64_t kernel_entries;

    /** Pending operations, or io_uring multishot receives, the queue asked to cancel. */
    uint64_t cancellations;

    /** Connections accepted and handed to this loop. */
    uint64_t accepts;

    /** HTTP requests parsed and dispatched to an endpoint or an error reply. */
    uint64_t requests;

    /** Multishot receives armed again on a socket that already streamed, only on io_uring 6.18. */
    uint64_t receive_rearms;

    /** Bytes the kernel reported received on this loop's connections, ciphertext under Noise. */
    uint64_t bytes_received;

    /** Bytes the kernel reported sent from this loop's connections, ciphertext under Noise. */
    uint64_t bytes_sent;

    /** Bytes UCall copied: receive appends, reply bodies, Noise records and parked receives. */
    uint64_t bytes_copied;

    /** Sends that left without copying: reply segments of a page or more, and file windows. */
    uint64_t zero_copy_sends;

    /** Zero-copy sends the kernel copied anyway or refused to pin, as loopback always does; a
     *  count, which changes no later send. */
    uint64_t zero_copy_fallbacks;

    /** Sends that copied instead of pinning: reply segments shorter than a page, one per send or
     *  several gathered into one, every reply segment to a peer on this host, whose delivery copies
     *  anyway, and every send of a socket refusing zero-copy. */
    uint64_t copying_sends;

    /** File reads the kernel finishes later: io_uring, Linux, FreeBSD or macOS AIO, or overlapped
     *  I/O. */
    uint64_t file_reads_asynchronous;

    /** File reads the loop issued itself and blocked on, as the posix backend and a full AIO queue
     *  do. */
    uint64_t file_reads_blocking;

    /** Bytes the kernel reported read from files into the loop's file windows. */
    uint64_t bytes_read;

    /** File reads submitted while an earlier window of the same stream waited to send or sent. */
    uint64_t file_window_overlaps;

    /** Lingering closes reset at their deadline because the kernel still held what they sent. */
    uint64_t linger_resets;

    /** Requests the loop answered itself because their holder had not: 504 past the reply
     *  deadline, and streams it cut after a deadline passed without a part. */
    uint64_t replies_timed_out;

    /** Passes the loop made over a ready connection, each advancing it as far as it goes. */
    uint64_t ready_passes;

    /** Replied exchanges the loop took from its queue to adopt their reply segments. */
    uint64_t replied_dequeues;

    /** Requests the loop answered itself with 400, 404, 405, 413, 501, 503 or 505. */
    uint64_t refused_requests;

    /** Connections whose Noise handshake failed. */
    uint64_t handshake_failures;

    /** Connections whose authenticated peer key the interface's authorizer refused. */
    uint64_t authorizer_refusals;

    /** Peers refused while the process was out of descriptors: a 503 in plaintext, a reset under
     *  Noise. */
    uint64_t shed_connections;

    /** File windows the queue left unpinned, as it pins none, or the locked-memory cap or a full
     *  table refused; their sends pin or copy on their own. */
    uint64_t windows_unpinned;

    /** Received slices of an io_uring pool a connection would have read in place, copied instead
     *  as the pool spared the kernel no buffer to receive into; zero elsewhere. */
    uint64_t receive_slices_refused;

    /** Buffers the loop's io_uring receive pool is cut into, each as large as a socket's receive
     *  buffer and at least two; zero elsewhere. */
    uint64_t receive_pool_buffers;

    /** Bytes of each buffer of the loop's io_uring receive pool; zero elsewhere. */
    uint64_t receive_pool_buffer_bytes;

} ucall_event_loop_statistics_t;

/** Arguments of @c ucall_server_event_loop_statistics(). */
typedef struct ucall_server_event_loop_statistics_t {

    /** Initialized server. */
    ucall_server_t server;

    /** The verb's status, listed on the verb. */
    ucall_outcome_t* outcome;

    /** Zero-based loop index. */
    size_t event_loop_index;

    /** Output for a snapshot of the loop's counters, zeroed on failure. */
    ucall_event_loop_statistics_t* statistics;

} ucall_server_event_loop_statistics_t;

/**
 *  @brief Copies one loop's counters, from any thread whose CPU runs the server's CPU class.
 *
 *  Each counter is read on its own, so a snapshot of a running loop is not one instant.
 *
 *  @par Statuses:
 *  - @c ucall_status_uninitialized_k The @c server is @c NULL or closed.
 *  - @c ucall_status_invalid_argument_k The @c statistics output is @c NULL, or the loop index is
 *    past the last loop.
 */
UCALL_EXPORT void ucall_server_event_loop_statistics(ucall_server_event_loop_statistics_t* arguments);

/** Arguments of @c ucall_server_take_pooled_batch(). */
typedef struct ucall_server_take_pooled_batch_t {

    /** Initialized server that registered @c endpoint. */
    ucall_server_t server;

    /** Outcome of this round. */
    ucall_outcome_t* outcome;

    /** Endpoint from @c ucall_server_add_http_pooled_batch_endpoint(), with one polling owner. */
    ucall_http_batch_endpoint_t endpoint;

    /** Maximum wait for a due batch; zero performs one nonblocking round. */
    size_t timeout_microseconds;

} ucall_server_take_pooled_batch_t;

/**
 *  @brief Invokes one batch endpoint's callback if a batch is due, with requests from every
 *      event loop, on the calling thread.
 *
 *  UCall creates no thread; a bounded wait sleeps until the first request of a batch, the one
 *  reaching @c min_batch_size, the partial batch's deadline, or the timeout, without polling any
 *  event loop. Requests between the first and that one wake nobody, as the deadline collects them.
 *
 *  @par Statuses:
 *  - @c ucall_status_uninitialized_k The @c server or the @c endpoint is @c NULL.
 *  - @c ucall_status_invalid_argument_k The @c endpoint fires on its loops.
 *  - @c ucall_status_contended_k Another call polls this endpoint.
 */
UCALL_EXPORT void ucall_server_take_pooled_batch(ucall_server_take_pooled_batch_t* arguments);

/** Arguments of @c ucall_server_take_pooled_batches(). */
typedef struct ucall_server_take_pooled_batches_t {

    /** Initialized server that registered @c endpoint. */
    ucall_server_t server;

    /** Final outcome after polling stops. */
    ucall_outcome_t* outcome;

    /** Endpoint from @c ucall_server_add_http_pooled_batch_endpoint(), with one polling owner. */
    ucall_http_batch_endpoint_t endpoint;

} ucall_server_take_pooled_batches_t;

/**
 *  @brief Invokes one batch endpoint's due callbacks on the calling thread, sleeping in between,
 *      until @c ucall_server_stop().
 *
 *  Requests still queued then are released without a callback.
 *
 *  @par Statuses:
 *  - @c ucall_status_uninitialized_k The @c server or the @c endpoint is @c NULL.
 *  - @c ucall_status_invalid_argument_k The @c endpoint fires on its loops.
 *  - @c ucall_status_contended_k Another call polls this endpoint.
 */
UCALL_EXPORT void ucall_server_take_pooled_batches(ucall_server_take_pooled_batches_t* arguments);

/**
 *  @brief Counters of one batch endpoint since registration; they say how large its batches were
 *      and why each fired.
 *
 *  Only the endpoint's polling owner advances them. Batches released by a stop fire no callback
 *  and count nowhere.
 */
typedef struct ucall_batch_endpoint_statistics_t {

    /** Callbacks invoked. */
    uint64_t batches;

    /** Requests delivered across those callbacks. */
    uint64_t requests;

    /** Batches that fired on reaching @c max_batch_size. */
    uint64_t filled_batches;

    /** Batches that fired on reaching @c min_batch_size below the maximum. */
    uint64_t ready_batches;

    /** Batches that fired below @c min_batch_size once @c max_latency_microseconds passed. */
    uint64_t expired_batches;

} ucall_batch_endpoint_statistics_t;

/** Arguments of @c ucall_server_batch_endpoint_statistics(). */
typedef struct ucall_server_batch_endpoint_statistics_t {

    /** Initialized server that registered @c endpoint. */
    ucall_server_t server;

    /** The verb's status, listed on the verb. */
    ucall_outcome_t* outcome;

    /** Endpoint from @c ucall_server_add_http_pooled_batch_endpoint(). */
    ucall_http_batch_endpoint_t endpoint;

    /** Output for a snapshot of the endpoint's counters, zeroed on failure. */
    ucall_batch_endpoint_statistics_t* statistics;

} ucall_server_batch_endpoint_statistics_t;

/**
 *  @brief Copies one batch endpoint's counters from any thread on a CPU of the server's class.
 *
 *  Each counter is read on its own, so a snapshot of a polled endpoint is not one instant.
 *
 *  @par Statuses:
 *  - @c ucall_status_uninitialized_k The @c server or the @c endpoint is @c NULL, or the
 *    server is closed.
 *  - @c ucall_status_invalid_argument_k The @c statistics output is @c NULL.
 */
UCALL_EXPORT void ucall_server_batch_endpoint_statistics(ucall_server_batch_endpoint_statistics_t* arguments);

/**
 *  @brief Callback type for handling incoming requests on the server side.
 *  @param[in] server The server that received the request, which every read and reply names.
 *  @param[in] request Retained until a reply or @c ucall_server_release() takes it, until its loop
 *      answers it 504 once @c reply_timeout_microseconds passed, or until the server is freed.
 *  @param[in] context User-supplied context pointer from the endpoint registration.
 */
typedef void (*ucall_received_http_request_callback_t)(ucall_server_t server, ucall_received_http_request_t request,
                                                       void* context);

/** Arguments of @c ucall_server_add_http_endpoint(). */
typedef struct ucall_server_add_http_endpoint_t {

    /** The server this call operates on. */
    ucall_server_t server;

    /** The verb's status, listed on the verb. */
    ucall_outcome_t* outcome;

    /** URI template, with an explicit byte length. */
    ucall_bytes_view_t uri_template;

    /** HTTP method for this endpoint. */
    ucall_verb_t verb;

    /** Function pointer to the callback. */
    ucall_received_http_request_callback_t callback;

    /** Optional payload/tag for metadata (e.g., for CPython runtime). */
    void* context;

    /** Whether the callback runs once the body is buffered, or at headers time with the body
     *  pulled through ucall_server_request_body_chunk(). Default: buffered. */
    ucall_body_delivery_t body_delivery;

} ucall_server_add_http_endpoint_t;

/**
 *  @brief Registers a function callback to be triggered when a matching request arrives.
 *
 *  The @c uri_template field supports URI template syntax (RFC 6570 subset):
 *  - @c "/users/{id}" matches @c "/users/123" or @c "/users/abc"
 *  - @c "/posts/{year}/{month}" matches @c "/posts/2024/03"
 *  - @c "/files/{*path}" matches @c "/files/a/b/c.txt" (greedy, captures @c "a/b/c.txt")
 *
 *  Routing precedence: Literals match before template variables, before greedy wildcards.
 *
 *  @see RFC 6570 Section 3.2.2, simple string expansion: https://www.rfc-editor.org/rfc/rfc6570#section-3.2.2
 *
 *  @note Call from any thread until the first loop opens or the server first stops; registrations
 *      on several threads take turns, and later ones answer @c ucall_status_contended_k.
 *
 *  @par Statuses:
 *  - @c ucall_status_uninitialized_k The @c server is @c NULL or closed.
 *  - @c ucall_status_invalid_argument_k The @c callback is @c NULL, the @c verb or the
 *    @c body_delivery is unknown, or the template is empty, lacks its leading slash, has a query,
 *    a fragment or a malformed segment, or names a placeholder another template names differently
 *    at the same position.
 *  - @c ucall_status_contended_k A loop of the server already opened, or the server stopped.
 *  - @c ucall_status_already_exists_k An endpoint of the same @c verb has the same or an equivalent
 *    template.
 */
UCALL_EXPORT void ucall_server_add_http_endpoint(ucall_server_add_http_endpoint_t* arguments);

/**
 *  @brief Callback type for handling batched requests on the server side.
 *  @param[in] server The server that received the requests, which every read and reply names.
 *  @param[in] requests The library's array of retained request handles, valid only during the
 *      callback; copy the handles to defer work.
 *  @param[in] count Number of requests in the array; always positive.
 *  @param[in] context User-defined context pointer.
 *  @note The array is valid only during the callback. Each request stays valid until a reply
 *      takes it or the server is freed, independently of the array and the other requests.
 */
typedef void (*ucall_received_http_batch_callback_t)( //
    ucall_server_t server, ucall_received_http_request_t const* requests, size_t count, void* context);

/**
 *  @brief Arguments of @c ucall_server_add_http_pooled_batch_endpoint() and
 *      @c ucall_server_add_http_local_batch_endpoint().
 *
 *  Batching improves throughput for high-latency operations (e.g., GPU inference) by
 *  accumulating multiple requests and processing them together.
 */
typedef struct ucall_server_add_http_pooled_batch_endpoint_t {

    /** The server this call operates on. */
    ucall_server_t server;

    /** The verb's status, listed on the verb. */
    ucall_outcome_t* outcome;

    /** URI template, with an explicit byte length. */
    ucall_bytes_view_t uri_template;

    /** HTTP method for this endpoint. */
    ucall_verb_t verb;

    /** Function pointer to the batch callback. */
    ucall_received_http_batch_callback_t callback;

    /** Optional payload/tag for metadata (e.g., for CPython runtime). */
    void* context;

    /** Optimal batch size. Dispatch immediately when reached. Default: 1. */
    size_t min_batch_size;

    /** Maximum requests per batch. Force dispatch when reached. Default: 32. */
    size_t max_batch_size;

    /** Maximum wait time for partial batches. Default: 10'000, i.e. 10 milliseconds. */
    size_t max_latency_microseconds;

    /** Receives the endpoint, which @c ucall_server_take_pooled_batch() and
     *  @c ucall_server_take_pooled_batches() poll, or which reports statistics alone; required. */
    ucall_http_batch_endpoint_t* endpoint;

} ucall_server_add_http_pooled_batch_endpoint_t;

/** Arguments of @c ucall_server_add_http_local_batch_endpoint(), the same as a pooled one's. */
typedef ucall_server_add_http_pooled_batch_endpoint_t ucall_server_add_http_local_batch_endpoint_t;

/**
 *  @brief Registers a pooled batch endpoint: one queue that every event loop's requests join, which
 *      a thread of the caller's drains, as slow batched work such as GPU inference wants. Its twin,
 *      @c ucall_server_add_http_local_batch_endpoint(), batches on each loop instead.
 *
 *  Unlike client-side batching, which packs several calls into one request, the server aggregates
 *  independent requests from different sources and dispatches them together.
 *
 *  Batching behavior:
 *  - Batch size < @c min_batch_size: Wait for more requests (up to @c max_latency_microseconds).
 *  - Batch size >= @c min_batch_size: Dispatch immediately (optimal utilization).
 *  - Batch size >= @c max_batch_size: Force dispatch (prevent unbounded growth).
 *
 *  Requests from every event loop share one queue per batch endpoint. The callback receives a
 *  counted array of request handles on the thread polling that endpoint through
 *  @c ucall_server_take_pooled_batch() or @c ucall_server_take_pooled_batches(), never on an event
 *  loop.
 *  Registration returns the endpoint's handle, so each endpoint can have its own polling thread.
 *  Copy the request handles into application-owned storage to process them later; received bytes
 *  need no copy.
 *
 *  @note Call from any thread until the first loop opens or the server first stops; registrations
 *      on several threads take turns, and later ones answer @c ucall_status_contended_k.
 *
 *  @par Statuses:
 *  - @c ucall_status_uninitialized_k The @c server is @c NULL or closed.
 *  - @c ucall_status_invalid_argument_k The @c endpoint output or @c callback is @c NULL, the batch
 *    bounds are inverted, the @c verb is unknown, or the template is empty, lacks its leading
 *    slash, has a query, a fragment or a malformed segment, or names a conflicting placeholder.
 *  - @c ucall_status_contended_k A loop of the server already opened, or the server stopped.
 *  - @c ucall_status_already_exists_k An endpoint of the same @c verb has the same or an equivalent
 *    template.
 */
UCALL_EXPORT void ucall_server_add_http_pooled_batch_endpoint(ucall_server_add_http_pooled_batch_endpoint_t* arguments);

/**
 *  @brief Registers a local batch endpoint: each event loop batches and fires its own requests,
 *      with no shared queue and no polling thread, as cheap batched work on every core wants. Its
 *      twin, @c ucall_server_add_http_pooled_batch_endpoint(), pools every loop's requests.
 *
 *  Takes the arguments of @c ucall_server_add_http_pooled_batch_endpoint() and its batching bounds,
 *  applied per loop: a loop fires its batch once it holds @c min_batch_size requests or
 *  @c max_batch_size of them, or once its oldest waited @c max_latency_microseconds, so no batch
 *  mixes two loops. The callback runs on the request's loop, inside @c ucall_server_take_call() or
 *  @c ucall_server_take_calls(), and may reply there as an endpoint callback does; it must not take
 *  calls itself. A draining server fires what waits, and a cut ends it unanswered.
 *
 *  @c endpoint receives a handle for @c ucall_server_batch_endpoint_statistics(), which
 *  @c ucall_server_take_pooled_batch() and @c ucall_server_take_pooled_batches() refuse.
 *
 *  @note Call from any thread until the first loop opens or the server first stops; registrations
 *      on several threads take turns, and later ones answer @c ucall_status_contended_k.
 *
 *  @par Statuses:
 *  - The statuses of @c ucall_server_add_http_pooled_batch_endpoint().
 */
UCALL_EXPORT void ucall_server_add_http_local_batch_endpoint(ucall_server_add_http_local_batch_endpoint_t* arguments);

/**
 *  @brief Returns the HTTP method of the received request. Never @c ucall_verb_any_k.
 *  @param[in] server Server handle from @c ucall_server_init().
 *  @param[in] request The received request inside the @c ucall_received_http_request_callback_t.
 *
 *  Needed by endpoints registered with @c ucall_verb_any_k, which match every method.
 *
 *  @note @b Thread-safe across requests. Two threads must not operate on the @b same @p request
 *      concurrently.
 */
UCALL_EXPORT ucall_verb_t ucall_server_request_verb(ucall_server_t server, ucall_received_http_request_t request);

/** Arguments of @c ucall_server_request_path(). */
typedef struct ucall_server_request_path_t {

    /** The server this call operates on. */
    ucall_server_t server;

    /** Output for the outcome. */
    ucall_outcome_t* outcome;

    /** The received request inside the @c ucall_received_http_request_callback_t. */
    ucall_received_http_request_t request;

    /** Output for a view into the request's bytes holding the path, valid until the request is
     *  released. */
    ucall_bytes_view_t* path;

} ucall_server_request_path_t;

/**
 *  @brief Extracts the path of the received request: its target without the query.
 *
 *  The path stays as the peer sent it, percent-encoded. Routing and the segment accessors take it
 *  exactly: @c / holds no segments, every @c / after the first starts one, so @c //a holds an
 *  empty segment before @c a and a trailing slash adds an empty last one.
 *
 *  @note @b Thread-safe across requests, though two threads must not use one @c request at once.
 *
 *  @par Statuses:
 *  - @c ucall_status_uninitialized_k The @c server or the @c request is @c NULL.
 *  - @c ucall_status_invalid_argument_k The @c path output is @c NULL.
 */
UCALL_EXPORT void ucall_server_request_path(ucall_server_request_path_t* arguments);

/** Arguments of @c ucall_server_request_query(). */
typedef struct ucall_server_request_query_t {

    /** The server this call operates on. */
    ucall_server_t server;

    /** The verb's status, listed on the verb. */
    ucall_outcome_t* outcome;

    /** The received request inside the @c ucall_received_http_request_callback_t. */
    ucall_received_http_request_t request;

    /** Output for a view into the request's bytes holding the query, valid until the request is
     *  released. */
    ucall_bytes_view_t* query;

} ucall_server_request_query_t;

/**
 *  @brief Extracts the query of the received request: its target after the first @c ?, as sent and
 *      percent-encoded, or empty when it has none.
 *
 *  @note @b Thread-safe across requests, though two threads must not use one @c request at once.
 *
 *  @par Statuses:
 *  - @c ucall_status_uninitialized_k The @c server or the @c request is @c NULL.
 *  - @c ucall_status_invalid_argument_k The @c query output is @c NULL.
 */
UCALL_EXPORT void ucall_server_request_query(ucall_server_request_query_t* arguments);

/**
 *  @brief Returns the number of path components of the received request.
 *  @param[in] server Server handle from @c ucall_server_init().
 *  @param[in] request The received request inside the @c ucall_received_http_request_callback_t.
 *
 *  @note @b Thread-safe across requests. Two threads must not operate on the @b same @p request
 *      concurrently.
 */
UCALL_EXPORT size_t ucall_server_request_path_segments_count(ucall_server_t server,
                                                             ucall_received_http_request_t request);

/** Arguments of @c ucall_server_request_path_segment(). */
typedef struct ucall_server_request_path_segment_t {

    /** The server this call operates on. */
    ucall_server_t server;

    /** The verb's status, listed on the verb. */
    ucall_outcome_t* outcome;

    /** The received request inside the @c ucall_received_http_request_callback_t. */
    ucall_received_http_request_t request;

    /** The zero-based index of the path component to extract. */
    size_t index;

    /** Output for a view into the request's bytes holding the path component, valid until the
     *  request is released. */
    ucall_bytes_view_t* segment;

} ucall_server_request_path_segment_t;

/**
 *  @brief Extracts an indexed path component from the received request.
 *
 *  Useful for RESTful APIs with path parameters, e.g., "/users/{id}/posts/{postId}".
 *
 *  @note @b Thread-safe across requests, though two threads must not use one @c request at once.
 *
 *  @par Statuses:
 *  - @c ucall_status_uninitialized_k The @c server or the @c request is @c NULL.
 *  - @c ucall_status_invalid_argument_k The @c segment output is @c NULL.
 *  - @c ucall_status_not_found_k The @c index is past the last segment.
 */
UCALL_EXPORT void ucall_server_request_path_segment(ucall_server_request_path_segment_t* arguments);

/** Arguments of @c ucall_server_request_path_parameter(). */
typedef struct ucall_server_request_path_parameter_t {

    /** The server this call operates on. */
    ucall_server_t server;

    /** The verb's status, listed on the verb. */
    ucall_outcome_t* outcome;

    /** The received request inside the @c ucall_received_http_request_callback_t. */
    ucall_received_http_request_t request;

    /** The @b case-sensitive placeholder name, without braces. */
    ucall_bytes_view_t name;

    /** Output for a view into the request's bytes holding the captured value, valid until the
     *  request is released. */
    ucall_bytes_view_t* value;

} ucall_server_request_path_parameter_t;

/**
 *  @brief Extracts a named path parameter captured by the endpoint's URI template.
 *
 *  For an endpoint registered as @c "/users/{id}/posts/{post_id}" receiving @c "/users/7/posts/3",
 *  a @c name of @c "id" yields @c "7". A greedy wildcard @c {*path} captures the remaining segments
 *  including separators.
 *
 *  @note @b Thread-safe across requests, though two threads must not use one @c request at once.
 *
 *  @par Statuses:
 *  - @c ucall_status_uninitialized_k The @c server or the @c request is @c NULL.
 *  - @c ucall_status_invalid_argument_k The @c value output is @c NULL, or the placeholder name
 *    is not a valid view.
 *  - @c ucall_status_not_found_k The template has no such placeholder, or the path ends before it.
 */
UCALL_EXPORT void ucall_server_request_path_parameter(ucall_server_request_path_parameter_t* arguments);

/** Arguments of @c ucall_server_request_query_parameter(). */
typedef struct ucall_server_request_query_parameter_t {

    /** The server this call operates on. */
    ucall_server_t server;

    /** The verb's status, listed on the verb. */
    ucall_outcome_t* outcome;

    /** The received request inside the @c ucall_received_http_request_callback_t. */
    ucall_received_http_request_t request;

    /** The @b case-sensitive name of the parameter to extract. */
    ucall_bytes_view_t name;

    /** Output for a view into the request's bytes holding the parameter value, valid until the
     *  request is released. */
    ucall_bytes_view_t* value;

} ucall_server_request_query_parameter_t;

/**
 *  @brief Extracts the named string parameter from the received request.
 *
 *  Unlike HTTP headers, query parameters are case-sensitive by specification, but server-dependent
 *  in practice. An example would be ASP.NET / IIS, which treats "?id" and "?ID" as same parameters.
 *
 *  @note @b Thread-safe across requests, though two threads must not use one @c request at once.
 *
 *  @par Statuses:
 *  - @c ucall_status_uninitialized_k The @c server or the @c request is @c NULL.
 *  - @c ucall_status_invalid_argument_k The @c value output is @c NULL, or the parameter name is
 *    not a valid view.
 *  - @c ucall_status_not_found_k The query has no such parameter.
 */
UCALL_EXPORT void ucall_server_request_query_parameter(ucall_server_request_query_parameter_t* arguments);

/** Arguments of @c ucall_server_request_header(). */
typedef struct ucall_server_request_header_t {

    /** The server this call operates on. */
    ucall_server_t server;

    /** The verb's status, listed on the verb. */
    ucall_outcome_t* outcome;

    /** The received request inside the @c ucall_received_http_request_callback_t. */
    ucall_received_http_request_t request;

    /** The name of the HTTP header to extract (case-insensitive). */
    ucall_bytes_view_t name;

    /** Output for a view into the request's bytes holding the header value, valid until the request
     *  is released. */
    ucall_bytes_view_t* value;

} ucall_server_request_header_t;

/**
 *  @brief Extracts the named string header from the received request.
 *
 *  @note @b Thread-safe across requests, though two threads must not use one @c request at once.
 *
 *  @par Statuses:
 *  - @c ucall_status_uninitialized_k The @c server or the @c request is @c NULL.
 *  - @c ucall_status_invalid_argument_k The @c value output is @c NULL, or the header name is not
 *    an HTTP token.
 *  - @c ucall_status_not_found_k The request has no such header.
 */
UCALL_EXPORT void ucall_server_request_header(ucall_server_request_header_t* arguments);

/**
 *  @brief Returns the number of header field lines of the received request, repeated names
 *      included, or zero for a @c NULL @p server or @p request.
 *  @param[in] server Server handle from @c ucall_server_init().
 *  @param[in] request The received request inside the @c ucall_received_http_request_callback_t.
 *
 *  @note @b Thread-safe across requests, though two threads must not use one @p request at once.
 */
UCALL_EXPORT size_t ucall_server_request_fields_count(ucall_server_t server, ucall_received_http_request_t request);

/** Arguments of @c ucall_server_request_field(). */
typedef struct ucall_server_request_field_t {

    /** The server this call operates on. */
    ucall_server_t server;

    /** The verb's status, listed on the verb. */
    ucall_outcome_t* outcome;

    /** The received request inside the @c ucall_received_http_request_callback_t. */
    ucall_received_http_request_t request;

    /** Which field line, below @c ucall_server_request_fields_count(). */
    size_t index;

    /** Output for a view into the request's bytes holding its name, lowercased as the parser keeps
     *  every field name, valid until the request is released. */
    ucall_bytes_view_t* name;

    /** Output for a view into the request's bytes holding its value, without surrounding
     *  whitespace, valid until the request is released. */
    ucall_bytes_view_t* value;

} ucall_server_request_field_t;

/**
 *  @brief Extracts one header field line of the received request by its arrival order, as a proxy
 *      forwards a head whole.
 *
 *  @note @b Thread-safe across requests, though two threads must not use one @c request at once.
 *
 *  @par Statuses:
 *  - @c ucall_status_uninitialized_k The @c server or the @c request is @c NULL.
 *  - @c ucall_status_invalid_argument_k The @c name or the @c value output is @c NULL.
 *  - @c ucall_status_not_found_k The @c index is past the last field line.
 */
UCALL_EXPORT void ucall_server_request_field(ucall_server_request_field_t* arguments);

/** Arguments of @c ucall_server_request_peer(). */
typedef struct ucall_server_request_peer_t {

    /** The server this call operates on. */
    ucall_server_t server;

    /** Output for the outcome. */
    ucall_outcome_t* outcome;

    /** A request from any endpoint, plain or batch, until its reply. */
    ucall_received_http_request_t request;

    /** Output for the position of its interface in @c ucall_server_options_t::interfaces, or
     *  @c SIZE_MAX when the call is refused. */
    size_t* network_interface_index;

    /** Output for the peer's authenticated Noise static key; zeroed on plaintext interfaces. */
    ucall_noise_key_t* static_key;

    /** Output for the peer's socket address as accepted. */
    ucall_peer_address_t* address;

} ucall_server_request_peer_t;

/**
 *  @brief Reports which interface a request arrived on, which authenticated key sent it, and from
 *      which socket address.
 *
 *  All three are copied when the request is received, so they remain readable after its
 *  connection closes, as batched requests often outlive theirs. Every output is required, as with
 *  every request verb, and a refusal leaves the interface at @c SIZE_MAX, never a real one.
 *
 *  @note @b Thread-safe across requests, though two threads must not use one @c request at once.
 *
 *  @par Statuses:
 *  - @c ucall_status_uninitialized_k The @c server or the @c request is @c NULL.
 *  - @c ucall_status_invalid_argument_k An output is @c NULL.
 */
UCALL_EXPORT void ucall_server_request_peer(ucall_server_request_peer_t* arguments);

/** Arguments of @c ucall_server_request_body(). */
typedef struct ucall_server_request_body_t {

    /** The server this call operates on. */
    ucall_server_t server;

    /** The verb's status, listed on the verb. */
    ucall_outcome_t* outcome;

    /** The received request inside the @c ucall_received_http_request_callback_t. */
    ucall_received_http_request_t request;

    /** Output for a view into the request's bytes holding the body, valid until the request is
     *  released. */
    ucall_bytes_view_t* body;

} ucall_server_request_body_t;

/**
 *  @brief Extracts the body content from the received request.
 *
 *  A streamed endpoint's body is pulled through @c ucall_server_request_body_chunk() instead.
 *
 *  @note @b Thread-safe across requests, though two threads must not use one @c request at once.
 *
 *  @par Statuses:
 *  - @c ucall_status_uninitialized_k The @c server or the @c request is @c NULL.
 *  - @c ucall_status_invalid_argument_k The @c body output is @c NULL, or the endpoint streams
 *    the body of this request.
 */
UCALL_EXPORT void ucall_server_request_body(ucall_server_request_body_t* arguments);

/** Arguments of @c ucall_server_request_body_chunk(). */
typedef struct ucall_server_request_body_chunk_t {

    /** The server this call operates on. */
    ucall_server_t server;

    /** Final with the next bytes, or deferred until they arrive; a deferred pull finishes on the
     *  request's polling thread, so a pull from that thread with nothing decoded yet answers
     *  @c ucall_status_would_block_k instead and keeps no outcome. */
    ucall_outcome_t* outcome;

    /** The received request inside the @c ucall_received_http_request_callback_t. */
    ucall_received_http_request_t request;

    /** Output for a view into the request's bytes decoded since the last pull, valid until the
     *  next pull and written once the outcome is final; empty once the body ended. */
    ucall_bytes_view_t* data;

} ucall_server_request_body_chunk_t;

/**
 *  @brief Pulls the next chunk of a request body that is still arriving.
 *
 *  Endpoints registered with @c ucall_body_delivery_streamed_k are invoked as soon as headers are
 *  parsed, before the body is complete. Without this, a multi-gigabyte upload must be buffered in
 *  full before the handler runs, which is both a memory hazard and a denial-of-service vector.
 *  Each pull takes every byte decoded since the last one; the connection reads on only once the
 *  previous bytes were pulled, and parses no pipelined request until the body ended. On a buffered
 *  endpoint the first pull answers the whole body and the next one empty.
 *
 *  @warning The returned @c data is valid only until the next call on this @c request. A ring may
 *      hand it out where its receive pool landed the bytes, so reading it later may read bytes
 *      that arrived since for another connection.
 *  @sa Use @c ucall_server_request_body() for endpoints that are not registered as streaming.
 *
 *  @note @b Thread-safe across requests, though two threads must not use one @c request at once.
 *
 *  @par Statuses:
 *  - @c ucall_status_uninitialized_k The @c server or the @c request is @c NULL.
 *  - @c ucall_status_invalid_argument_k The @c data output is @c NULL.
 *  - @c ucall_status_malformed_k The streamed body's framing is malformed.
 *  - @c ucall_status_connection_closed_k The connection closed before the streamed body ended.
 *  - @c ucall_status_would_block_k Called on the request's polling thread with nothing decoded
 *    yet; the next pull takes what arrives by then.
 */
UCALL_EXPORT void ucall_server_request_body_chunk(ucall_server_request_body_chunk_t* arguments);

/**
 *  @brief Returns the number of parts in a @c multipart/form-data request body. Zero if it is not
 *      multipart.
 *  @param[in] server Server handle from @c ucall_server_init().
 *  @param[in] request The received request inside the @c ucall_received_http_request_callback_t.
 *
 *  @note @b Thread-safe across requests. Two threads must not operate on the @b same @p request
 *      concurrently.
 */
UCALL_EXPORT size_t ucall_server_request_parts_count(ucall_server_t server, ucall_received_http_request_t request);

/** Arguments of @c ucall_server_request_part(). */
typedef struct ucall_server_request_part_t {

    /** The server this call operates on. */
    ucall_server_t server;

    /** The verb's status, listed on the verb. */
    ucall_outcome_t* outcome;

    /** The received request inside the @c ucall_received_http_request_callback_t. */
    ucall_received_http_request_t request;

    /** Zero-based index of the part, below @c ucall_server_request_parts_count(). */
    size_t index;

    /** Output for the part name from @c Content-Disposition. */
    ucall_bytes_view_t* name;

    /** Output for the part's @c Content-Type. Empty if absent. */
    ucall_bytes_view_t* content_type;

    /** Output for the part payload. Aliases the receive buffer, never copied. */
    ucall_bytes_view_t* data;

} ucall_server_request_part_t;

/**
 *  @brief Extracts one part of a @c multipart/form-data request body by index.
 *
 *  The payload is handed over without decoding. Media formats are the application's concern - pass
 *  @c data straight to an image or video decoder to keep the path copy-free.
 *
 *  @note @b Thread-safe across requests, though two threads must not use one @c request at once.
 *
 *  @par Statuses:
 *  - @c ucall_status_uninitialized_k The @c server or the @c request is @c NULL.
 *  - @c ucall_status_invalid_argument_k An output is @c NULL, or the @c index is past the last
 *    part.
 *  - @c ucall_status_malformed_k The body is not a well-formed @c multipart/form-data body, or the
 *    part has no blank line closing its headers.
 */
UCALL_EXPORT void ucall_server_request_part(ucall_server_request_part_t* arguments);

/** Arguments of @c ucall_server_reply_content(). */
typedef struct ucall_server_reply_content_t {

    /** The server this call operates on. */
    ucall_server_t server;

    /** Output for the outcome, final once its status leaves ucall_status_deferred_k. */
    ucall_outcome_t* outcome;

    /** The received request to reply to, which the call sets to @c NULL once it takes it: on
     *  success, on @c ucall_status_connection_closed_k, whenever the outcome reads
     *  @c ucall_status_deferred_k on return, and on @c ucall_status_already_exists_k for a request
     *  its loop answered itself. Every other status leaves it, so the request still takes a reply.
     *  Written only before the call returns. */
    ucall_received_http_request_t* request;

    /** Response status. Zero sends @c ucall_http_status_ok_k. */
    ucall_http_status_t http_status;

    /** Every HTTP header line, each as a counted byte view. */
    ucall_bytes_view_t const* headers;

    /** Number of counted header lines. */
    size_t headers_count;

    /** Response body content. Empty for an empty body. */
    ucall_bytes_view_t body;

} ucall_server_reply_content_t;

/**
 *  @brief Sends an HTTP response with custom headers and body.
 *
 *  Automatically sets standard headers: @c Content-Length, @c Date, @c Server, @c Connection.
 *
 *  @note @b Thread-safe across requests, though two threads must not use one @c request at once.
 *
 *  @par Statuses:
 *  - @c ucall_status_uninitialized_k The @c server or @c *request is @c NULL.
 *  - @c ucall_status_invalid_argument_k The @c request is @c NULL, a view is invalid, a 204 or
 *    304 has a body, the @c http_status is outside 200 to 599, or a header line is malformed or
 *    sets a length, a transfer encoding, a date, a server name or a connection.
 *  - @c ucall_status_already_exists_k The request was already answered, by a reply or by its loop
 *    past the deadline.
 *  - @c ucall_status_connection_closed_k The peer left or the server stops.
 *  - @c ucall_status_overflow_k The reply's length overflows its counter.
 */
UCALL_EXPORT void ucall_server_reply_content(ucall_server_reply_content_t* arguments);

/** Arguments of @c ucall_server_reply_error(). */
typedef struct ucall_server_reply_error_t {

    /** The server this call operates on. */
    ucall_server_t server;

    /** Output for the outcome, final once its status leaves ucall_status_deferred_k. */
    ucall_outcome_t* outcome;

    /** The received request to reply to, which the call sets to @c NULL once it takes it: on
     *  success, on @c ucall_status_connection_closed_k, whenever the outcome reads
     *  @c ucall_status_deferred_k on return, and on @c ucall_status_already_exists_k for a request
     *  its loop answered itself. Every other status leaves it, so the request still takes a reply.
     *  Written only before the call returns. */
    ucall_received_http_request_t* request;

    /** HTTP error status code (400, 404, 500, etc.). */
    ucall_http_status_t http_status;

    /** Error message text. */
    ucall_bytes_view_t message;

} ucall_server_reply_error_t;

/**
 *  @brief Sends an error response with plain text message.
 *
 *  Automatically sets @c Content-Type: @c text/plain. For errors requiring custom headers, use @c
 *  ucall_server_reply_content() instead.
 *
 *  @note @b Thread-safe across requests, though two threads must not use one @c request at once.
 *
 *  @par Statuses:
 *  - @c ucall_status_uninitialized_k The @c server or @c *request is @c NULL.
 *  - @c ucall_status_invalid_argument_k The @c request is @c NULL, the @c message is not a valid
 *    view, or the @c http_status is outside 400 to 599.
 *  - @c ucall_status_already_exists_k The request was already answered, by a reply or by its loop
 *    past the deadline.
 *  - @c ucall_status_connection_closed_k The peer left or the server stops.
 *  - @c ucall_status_overflow_k The reply's length overflows its counter.
 */
UCALL_EXPORT void ucall_server_reply_error(ucall_server_reply_error_t* arguments);

/** What one part of a reply body holds. */
typedef enum ucall_reply_part_kind_t {

    /** @c data.bytes, copied before the call returns. */
    ucall_reply_part_bytes_k = 0,

    /** @c data.file, a range of a descriptor the event loop reads unbuffered and sends without
     *  copying where the kernel allows. */
    ucall_reply_part_file_k = 1,

    /** @c data.path, a range of a file the event loop opens beneath a registered directory. */
    ucall_reply_part_path_k = 2,

    /** @c data.memory, bytes the caller keeps unchanged until the reply's outcome leaves
     *  @c ucall_status_deferred_k, which the event loop sends in place, without copying where the
     *  kernel allows. Under Noise the call copies them into the loop's own records to seal. */
    ucall_reply_part_memory_k = 3,

} ucall_reply_part_kind_t;

/** A byte range of a file the caller opened. UCall never closes the descriptor: the caller keeps
 *  it open until the reply's outcome leaves @c ucall_status_deferred_k, and may close it right
 *  after any synchronous refusal. */
typedef struct ucall_file_range_t {

    /** A regular file the caller owns and keeps open until the reply is final. Queuing it switches
     *  the open file description the caller shares to unbuffered, blocking reads: @c O_DIRECT on
     *  and @c O_NONBLOCK off on Linux and FreeBSD, @c F_NOCACHE on macOS. On Windows it is a CRT
     *  descriptor of a disk file, which the loop reopens once for its own unbuffered, overlapped
     *  reads, leaving the caller's untouched. A descriptor that cannot switch is refused with @c
     *  ucall_status_invalid_argument_k. */
    int file_descriptor;

    /** The range's first byte. */
    uint64_t offset;

    /** The range's byte count; zero sends through the end of the file. */
    uint64_t length;

} ucall_file_range_t;

/** A byte range of a file UCall opens unbuffered beneath a registered directory, and closes once
 *  the part is sent or dropped. Empty, absolute paths, @c ".." components and NUL bytes are
 *  refused, and so is any resolution leaving the directory, symbolic links included. */
typedef struct ucall_path_range_t {

    /** A position below the @c reply_directories_count of the interface the request arrived on. */
    size_t directory_index;

    /** The file beneath that directory, copied before the call returns. */
    ucall_bytes_view_t relative_path;

    /** The range's first byte. */
    uint64_t offset;

    /** The range's byte count; zero sends through the end of the file. */
    uint64_t length;

} ucall_path_range_t;

/** One part of a reply body: bytes copied now, bytes the event loop sends from the caller's memory,
 *  or a byte range of a file, which the event loop reads after the call returns. */
typedef struct ucall_reply_part_t {

    /** Which member of @c data the part uses. */
    ucall_reply_part_kind_t kind;

    /** The part's content, as @c kind selects. */
    union {

        /** Content of a @c ucall_reply_part_bytes_k part. */
        ucall_bytes_view_t bytes;

        /** Range of a @c ucall_reply_part_file_k part. */
        ucall_file_range_t file;

        /** Range of a @c ucall_reply_part_path_k part. */
        ucall_path_range_t path;

        /** Content of a @c ucall_reply_part_memory_k part. */
        ucall_bytes_view_t memory;

    } data;

} ucall_reply_part_t;

/** Arguments of @c ucall_server_reply_vectored(). */
typedef struct ucall_server_reply_vectored_t {

    /** The server this call operates on. */
    ucall_server_t server;

    /** Output for the outcome, final once its status leaves ucall_status_deferred_k. Kept alive by
     *  the caller until then. */
    ucall_outcome_t* outcome;

    /** The received request to reply to, which the call sets to @c NULL once it takes it: on
     *  success, on @c ucall_status_connection_closed_k, whenever the outcome reads
     *  @c ucall_status_deferred_k on return, and on @c ucall_status_already_exists_k for a request
     *  its loop answered itself. Every other status leaves it, so the request still takes a reply.
     *  Written only before the call returns. */
    ucall_received_http_request_t* request;

    /** Response status. Zero sends @c ucall_http_status_ok_k. */
    ucall_http_status_t http_status;

    /** Every HTTP header line, each as a counted byte view. */
    ucall_bytes_view_t const* headers;

    /** Number of counted header lines. */
    size_t headers_count;

    /** Parts concatenated, in order, into the body. */
    ucall_reply_part_t const* parts;

    /** Number of entries in @c parts. Empty parts are allowed. */
    size_t parts_count;

} ucall_server_reply_vectored_t;

/**
 *  @brief Sends a response assembled from several non-contiguous buffers and file ranges.
 *
 *  Lets a handler reply with a header, a tensor, and a file without concatenating them into a
 *  staging buffer first. Sets @c Content-Length to the sum of the parts, and sends no body to a
 *  @c HEAD request.
 *
 *  Replies of bytes parts alone are final on return. With any memory part, the outcome reads
 *  @c ucall_status_deferred_k on return, and the event loop publishes success once the kernel let
 *  go of every part, or the cause of a failure. With any file or path part, the outcome reads
 *  @c ucall_status_deferred_k on return: the event loop opens and sizes every part before it sends
 *  the head, so @c Content-Length is measured, then publishes success once every part is sent, or
 *  the cause of a failure. A part failing before the head replaces the whole reply: @c 404 for a
 *  missing, unreadable or irregular file, @c 416 for a range past its end, @c 500 otherwise. A part
 *  failing after the head resets the connection.
 *
 *  @note @b Thread-safe across requests, though two threads must not use one @c request at once.
 *
 *  @par Statuses:
 *  - @c ucall_status_uninitialized_k The @c server or @c *request is @c NULL.
 *  - @c ucall_status_overflow_k A range runs past the end of its file, published by the event loop
 *    once it measured the file.
 *  - @c ucall_status_already_exists_k The request was already answered, by a reply or by its loop
 *    past the deadline.
 *  - @c ucall_status_connection_closed_k The peer left or the server stops.
 *  - @c ucall_status_not_found_k A file is missing, unreadable or irregular.
 *
 *  @c ucall_status_invalid_argument_k answers a @c NULL @c request, an invalid part, view or range
 *  end, a descriptor that reads buffered, a path leaving its directories, a status outside 200 to
 *  599, a 204 or 304 with a body, and a header line that is malformed or sets a length, a transfer
 *  encoding, a date or a server name.
 */
UCALL_EXPORT void ucall_server_reply_vectored(ucall_server_reply_vectored_t* arguments);

/** Arguments of @c ucall_server_reply_begin(). */
typedef struct ucall_server_reply_begin_t {

    /** The server this call operates on. */
    ucall_server_t server;

    /** Output for the whole stream's outcome, kept alive by the caller until final: a refusal is
     *  final on return, and an opened stream reads @c ucall_status_deferred_k until its last part
     *  was sent and the kernel let go of every memory part, or until the stream was cut. */
    ucall_outcome_t* outcome;

    /** The received request to reply to, which the call sets to @c NULL only on
     *  @c ucall_status_connection_closed_k, having ended the reply itself, and on
     *  @c ucall_status_already_exists_k for a request its loop answered itself; on success it stays
     *  for @c ucall_server_reply_append() and @c ucall_server_reply_end(), and every other status
     *  leaves it for another reply. */
    ucall_received_http_request_t* request;

    /** Response status. Zero sends @c ucall_http_status_ok_k. */
    ucall_http_status_t http_status;

    /** Every HTTP header line, each as a counted byte view. May include @c Content-Length. */
    ucall_bytes_view_t const* headers;

    /** Number of counted header lines. */
    size_t headers_count;

} ucall_server_reply_begin_t;

/**
 *  @brief Begins a streamed response, emitting the status line and headers.
 *
 *  Must be followed by zero or more @c ucall_server_reply_append() calls and exactly one @c
 *  ucall_server_reply_end() once the outcome reads @c ucall_status_deferred_k. A closed connection
 *  ends the reply here and takes the request, and any other failure leaves the request unanswered.
 *
 *  The outcome stays deferred for the stream's whole life, so the parts appended to it stay valid
 *  until it is final: success once the end and every part were sent and the kernel let go of every
 *  memory part, or the failure that cut the stream. A lost connection cuts it with
 *  @c ucall_status_connection_closed_k, a stop's second call likewise, and a stream no part was
 *  appended to within the server's @c reply_timeout_microseconds with @c ucall_status_timeout_k,
 *  each closing the connection, so a stream its holder abandons still becomes final.
 *
 *  The body is chunked for HTTP/1.1 peers. Supplying @c Content-Length switches to identity
 *  encoding, which is what @c Range responses need, and @c ucall_server_reply_end() checks the
 *  chunks summed to it. An HTTP/1.0 peer without it gets a body delimited by closing the
 *  connection. A @c HEAD request, @c 204 and @c 304 have no body: chunks for a @c HEAD request are
 *  accepted and dropped.
 *
 *  @note @b Thread-safe across requests, though two threads must not use one @c request at once.
 *
 *  @par Statuses:
 *  - @c ucall_status_uninitialized_k The @c server or @c *request is @c NULL.
 *  - @c ucall_status_invalid_argument_k The @c request is @c NULL, the @c http_status is outside
 *    200 to 599, a header line is malformed or sets @c Transfer-Encoding, @c Date, @c Server or
 *    @c Connection, the declared @c Content-Length is no decimal number, or a status of 204 or 304
 *    declares one.
 *  - @c ucall_status_already_exists_k The request was already answered, by a reply or by its loop
 *    past the deadline.
 *  - @c ucall_status_connection_closed_k The peer left or the server stops, before the stream
 *    opened, or the connection was lost before it ended.
 *  - @c ucall_status_timeout_k No part was appended within the reply deadline, which cut it.
 *  - @c ucall_status_malformed_k The chunks fell short of a declared @c Content-Length.
 *  - @c ucall_status_overflow_k The head's length overflows its counter, or a range runs past the
 *    end of its file, published by the event loop once it measured the file.
 *  - @c ucall_status_not_found_k A file part's file is missing, unreadable or irregular.
 */
UCALL_EXPORT void ucall_server_reply_begin(ucall_server_reply_begin_t* arguments);

/** Arguments of @c ucall_server_reply_append(). */
typedef struct ucall_server_reply_append_t {

    /** The server this call operates on. */
    ucall_server_t server;

    /** Output for the outcome, final once its status leaves ucall_status_deferred_k. */
    ucall_outcome_t* outcome;

    /** The received request being replied to. */
    ucall_received_http_request_t request;

    /** Parts appended, in order, to the body: queued together or not at all. */
    ucall_reply_part_t const* parts;

    /** Number of entries in @c parts. */
    size_t parts_count;

} ucall_server_reply_append_t;

/**
 *  @brief Appends parts to a response opened with @c ucall_server_reply_begin().
 *
 *  Can be called from any thread, long after the request callback returned. Empty bytes and memory
 *  parts send nothing, and so do file ranges of zero bytes. Memory parts and file descriptors stay
 *  the caller's, unchanged, until the outcome @c ucall_server_reply_begin() received is final.
 *
 *  A file or path part that fails once the head left resets the connection.
 *
 *  @note @b Thread-safe across requests, though two threads must not use one @c request at once.
 *
 *  @par Statuses:
 *  - @c ucall_status_uninitialized_k The @c server or the @c request is @c NULL.
 *  - @c ucall_status_overflow_k The parts' length overflows its counter, or parts would run past a
 *    declared @c Content-Length.
 *  - @c ucall_status_connection_closed_k The peer left or the server stops.
 *  - @c ucall_status_would_block_k The bytes and memory parts already queued for this request and
 *    not yet taken by the socket exceed the bytes a reading peer takes per round trip, or too many
 *    file and path parts wait; nothing was queued.
 *
 *  @c ucall_status_invalid_argument_k answers a reply not begun or already ended, an invalid part,
 *  view or range end, a descriptor that reads buffered, a path leaving its directories, a
 *  zero-length file or path part on a stream with a declared length, as its size is unknown, a 204
 *  or 304 that gets a body, and one call bringing more file and path parts than may wait.
 */
UCALL_EXPORT void ucall_server_reply_append(ucall_server_reply_append_t* arguments);

/** Arguments of @c ucall_server_reply_end(). */
typedef struct ucall_server_reply_end_t {

    /** The server this call operates on. */
    ucall_server_t server;

    /** The received request being replied to, which the call sets to @c NULL before it returns on
     *  every status but @c ucall_status_uninitialized_k and @c ucall_status_invalid_argument_k. */
    ucall_received_http_request_t* request;

} ucall_server_reply_end_t;

/**
 *  @brief Marks a response opened with @c ucall_server_reply_begin() complete, answering at once.
 *
 *  Takes the request on every status but the refusals of a missing server or request and of a
 *  reply not open. A response falling short of a declared @c Content-Length closes the connection
 *  after the bytes already sent, so the peer cannot mistake the truncated body for a whole one.
 *  The stream's outcome, which the begin received, becomes final once every part was sent.
 *
 *  @note @b Thread-safe across requests, though two threads must not use one @c request at once.
 *
 *  @par Statuses:
 *  - @c ucall_status_uninitialized_k The @c server or @c *request is @c NULL.
 *  - @c ucall_status_invalid_argument_k The @c arguments or @c request are @c NULL, or its reply
 *    was not begun or already ended.
 *  - @c ucall_status_connection_closed_k The peer left or the server stops.
 *  - @c ucall_status_malformed_k The chunks fell short of a declared @c Content-Length.
 *  - @c ucall_status_overflow_k The last chunk's length overflows its counter.
 */
UCALL_EXPORT ucall_status_t ucall_server_reply_end(ucall_server_reply_end_t* arguments);

/**
 *  @brief Releases a request the application drops, answering it with a 500 unless a reply began.
 *  @param[in] server The server that received the request.
 *  @param[in] request The received request, which the call takes on every status but
 *      @c ucall_status_uninitialized_k and @c ucall_status_already_exists_k. A request a reply or
 *      a release already took must not be passed.
 *
 *  A request with no reply begun is answered 500, "The handler dropped the request without
 *  replying", through the path the reply verbs take; a begun streamed reply, open or cut by its
 *  loop, is left as it is for the caller to end, and one its loop answered past the deadline goes
 *  back to the loop. A request nobody releases is answered all the same, 504 at the deadline, so a
 *  release only answers it sooner, as a handler knowing it will not reply may.
 *
 *  @note @b Thread-safe across requests, though two threads must not use one @c request at once.
 *
 *  @par Statuses:
 *  - @c ucall_status_uninitialized_k The @c server or the @c request is @c NULL, or the server
 *    was closed.
 *  - @c ucall_status_already_exists_k Its streamed reply began, which @c ucall_server_reply_end()
 *    still ends.
 *  - @c ucall_status_connection_closed_k The peer left or the server stops.
 *  - @c ucall_status_out_of_memory_k The 500 could not be serialized, so the request ends
 *    unanswered and its connection closes.
 */
UCALL_EXPORT ucall_status_t ucall_server_release(ucall_server_t server, ucall_received_http_request_t request);

#ifdef __cplusplus
}
#endif

#endif // UNUM_UCALL_SERVER_H
