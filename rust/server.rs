//! Servers: the interfaces they answer on, the endpoints they route to, the requests those
//! endpoints receive, and the verbs that poll, read and answer them.
//!
//! UCall starts no threads. Each event loop is driven by one application thread at a time through
//! [`Server::take_call`] or [`Server::take_calls`], and each pooled batch endpoint by one thread at
//! a time through [`Server::take_pooled_batch`] or [`Server::take_pooled_batches`]. Endpoint and
//! local batch handlers run on the thread polling their event loop, pooled batch handlers on their
//! endpoint's polling owner, and each may hand its [`Request`] to any other thread to answer.
//!
//! File: rust/server.rs
//! Author: Ash Vardanian
//! Date: October 25, 2026

// The C mirror keeps the C spelling of every name.
#![allow(non_camel_case_types, non_upper_case_globals)]

use core::cell::UnsafeCell;
use core::ffi::{c_int, c_void};
use core::fmt;
use core::future::Future;
use core::marker::{PhantomData, PhantomPinned};
use core::mem::ManuallyDrop;
use core::pin::Pin;
use core::ptr;
use core::task::{Context, Poll};
use core::time::Duration;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use crate::types::{
    Backend, BodyDelivery, BytesView, CPUClass, Deferred, Descriptor, Error, HTTPStatus, KeyExchange, Log, NoiseKey,
    PeerAuthorizer, Result, Security, Status, Verb, authorizer_callback, check, descriptor_from_raw, fail,
    log_callback, microseconds, raw_descriptor, ucall_body_delivery_t, ucall_bytes_view_t, ucall_cpu_class_t,
    ucall_http_batch_endpoint_t, ucall_http_status_t, ucall_io_backend_t, ucall_key_exchange_t, ucall_log_t,
    ucall_noise_key_t, ucall_outcome_status, ucall_outcome_t, ucall_outcome_wait, ucall_peer_authorizer_t,
    ucall_received_http_request_t, ucall_security_t, ucall_server_t, ucall_status_deferred_k, ucall_status_t,
    ucall_verb_t, view, viewed,
};

// region: Raw Declarations

#[repr(C)]
#[derive(Clone, Copy)]
struct ucall_network_interface_t {
    address: ucall_bytes_view_t,
    listen_descriptor: *const isize,
    device_name: ucall_bytes_view_t,
    security: ucall_security_t,
    memory_domain: i32,
    noise_private_key: *const ucall_noise_key_t,
    noise_peer_key: *const ucall_noise_key_t,
    noise_pre_shared_key: *const ucall_noise_key_t,
    key_exchange: ucall_key_exchange_t,
    peer_authorizer: ucall_peer_authorizer_t,
    peer_authorizer_context: *mut c_void,
    event_loops: usize,
    max_concurrent_connections: usize,
    max_pipelined_requests: usize,
    max_request_bytes: usize,
    reply_directories: *const ucall_bytes_view_t,
    reply_directories_count: usize,
    send_policy: c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ucall_server_options_t {
    interfaces: *const ucall_network_interface_t,
    interfaces_count: usize,
    log: ucall_log_t,
    metrics_address: ucall_bytes_view_t,
    metrics_sample_rate: f32,
    metrics_prefix: ucall_bytes_view_t,
    metrics_tags: *const ucall_bytes_view_t,
    metrics_tags_count: usize,
    metrics_interval_microseconds: usize,
    backend: ucall_io_backend_t,
    cpu_class_ceiling: ucall_cpu_class_t,
    reply_timeout_microseconds: usize,
}

#[repr(C)]
struct ucall_server_init_t {
    server: *mut ucall_server_t,
    outcome: *mut ucall_outcome_t,
    options: *const ucall_server_options_t,
    resolved: *mut ucall_server_options_t,
}

#[repr(C)]
struct ucall_server_take_call_t {
    server: ucall_server_t,
    outcome: *mut ucall_outcome_t,
    event_loop_index: usize,
    timeout_microseconds: usize,
}

#[repr(C)]
struct ucall_server_take_calls_t {
    server: ucall_server_t,
    outcome: *mut ucall_outcome_t,
    event_loop_index: usize,
}

type ucall_event_loop_statistics_t = EventLoopStatistics;

#[repr(C)]
struct ucall_server_event_loop_statistics_t {
    server: ucall_server_t,
    outcome: *mut ucall_outcome_t,
    event_loop_index: usize,
    statistics: *mut ucall_event_loop_statistics_t,
}

#[repr(C)]
struct ucall_server_take_pooled_batch_t {
    server: ucall_server_t,
    outcome: *mut ucall_outcome_t,
    endpoint: ucall_http_batch_endpoint_t,
    timeout_microseconds: usize,
}

#[repr(C)]
struct ucall_server_take_pooled_batches_t {
    server: ucall_server_t,
    outcome: *mut ucall_outcome_t,
    endpoint: ucall_http_batch_endpoint_t,
}

type ucall_batch_endpoint_statistics_t = BatchEndpointStatistics;

#[repr(C)]
struct ucall_server_batch_endpoint_statistics_t {
    server: ucall_server_t,
    outcome: *mut ucall_outcome_t,
    endpoint: ucall_http_batch_endpoint_t,
    statistics: *mut ucall_batch_endpoint_statistics_t,
}

type ucall_received_http_request_callback_t =
    Option<unsafe extern "C" fn(server: ucall_server_t, request: ucall_received_http_request_t, context: *mut c_void)>;

type ucall_received_http_batch_callback_t = Option<
    unsafe extern "C" fn(
        server: ucall_server_t,
        requests: *const ucall_received_http_request_t,
        count: usize,
        context: *mut c_void,
    ),
>;

#[repr(C)]
struct ucall_server_add_http_endpoint_t {
    server: ucall_server_t,
    outcome: *mut ucall_outcome_t,
    uri_template: ucall_bytes_view_t,
    verb: ucall_verb_t,
    callback: ucall_received_http_request_callback_t,
    context: *mut c_void,
    body_delivery: ucall_body_delivery_t,
}

#[repr(C)]
struct ucall_server_add_http_pooled_batch_endpoint_t {
    server: ucall_server_t,
    outcome: *mut ucall_outcome_t,
    uri_template: ucall_bytes_view_t,
    verb: ucall_verb_t,
    callback: ucall_received_http_batch_callback_t,
    context: *mut c_void,
    min_batch_size: usize,
    max_batch_size: usize,
    max_latency_microseconds: usize,
    endpoint: *mut ucall_http_batch_endpoint_t,
}

type ucall_server_add_http_local_batch_endpoint_t = ucall_server_add_http_pooled_batch_endpoint_t;

#[repr(C)]
struct ucall_server_request_path_t {
    server: ucall_server_t,
    outcome: *mut ucall_outcome_t,
    request: ucall_received_http_request_t,
    path: *mut ucall_bytes_view_t,
}

#[repr(C)]
struct ucall_server_request_path_parameter_t {
    server: ucall_server_t,
    outcome: *mut ucall_outcome_t,
    request: ucall_received_http_request_t,
    name: ucall_bytes_view_t,
    value: *mut ucall_bytes_view_t,
}

// The header declares the three name lookups with one layout.
type ucall_server_request_query_parameter_t = ucall_server_request_path_parameter_t;
type ucall_server_request_header_t = ucall_server_request_path_parameter_t;

#[repr(C)]
struct ucall_server_request_query_t {
    server: ucall_server_t,
    outcome: *mut ucall_outcome_t,
    request: ucall_received_http_request_t,
    query: *mut ucall_bytes_view_t,
}

#[repr(C)]
struct ucall_server_request_field_t {
    server: ucall_server_t,
    outcome: *mut ucall_outcome_t,
    request: ucall_received_http_request_t,
    index: usize,
    name: *mut ucall_bytes_view_t,
    value: *mut ucall_bytes_view_t,
}

#[repr(C)]
struct ucall_server_request_peer_t {
    server: ucall_server_t,
    outcome: *mut ucall_outcome_t,
    request: ucall_received_http_request_t,
    network_interface_index: *mut usize,
    static_key: *mut ucall_noise_key_t,
    address: *mut ucall_peer_address_t,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ucall_peer_address_t {
    bytes: [u8; 16],
    scope: u32,
    port: u16,
    family: u8,
    reserved: u8,
}

#[repr(C)]
struct ucall_server_request_body_t {
    server: ucall_server_t,
    outcome: *mut ucall_outcome_t,
    request: ucall_received_http_request_t,
    body: *mut ucall_bytes_view_t,
}

#[repr(C)]
struct ucall_server_reply_content_t {
    server: ucall_server_t,
    outcome: *mut ucall_outcome_t,
    request: *mut ucall_received_http_request_t,
    http_status: ucall_http_status_t,
    headers: *const ucall_bytes_view_t,
    headers_count: usize,
    body: ucall_bytes_view_t,
}

#[repr(C)]
struct ucall_server_reply_error_t {
    server: ucall_server_t,
    outcome: *mut ucall_outcome_t,
    request: *mut ucall_received_http_request_t,
    http_status: ucall_http_status_t,
    message: ucall_bytes_view_t,
}

#[repr(C)]
struct ucall_server_request_path_segment_t {
    server: ucall_server_t,
    outcome: *mut ucall_outcome_t,
    request: ucall_received_http_request_t,
    index: usize,
    segment: *mut ucall_bytes_view_t,
}

#[repr(C)]
struct ucall_server_request_body_chunk_t {
    server: ucall_server_t,
    outcome: *mut ucall_outcome_t,
    request: ucall_received_http_request_t,
    data: *mut ucall_bytes_view_t,
}

#[repr(C)]
struct ucall_server_request_part_t {
    server: ucall_server_t,
    outcome: *mut ucall_outcome_t,
    request: ucall_received_http_request_t,
    index: usize,
    name: *mut ucall_bytes_view_t,
    content_type: *mut ucall_bytes_view_t,
    data: *mut ucall_bytes_view_t,
}

type ucall_reply_part_kind_t = c_int;

const ucall_reply_part_bytes_k: ucall_reply_part_kind_t = 0;
const ucall_reply_part_file_k: ucall_reply_part_kind_t = 1;
const ucall_reply_part_path_k: ucall_reply_part_kind_t = 2;
const ucall_reply_part_memory_k: ucall_reply_part_kind_t = 3;

#[repr(C)]
#[derive(Clone, Copy)]
struct ucall_file_range_t {
    file_descriptor: c_int,
    offset: u64,
    length: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ucall_path_range_t {
    directory_index: usize,
    relative_path: ucall_bytes_view_t,
    offset: u64,
    length: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
union ucall_reply_part_data_t {
    bytes: ucall_bytes_view_t,
    file: ucall_file_range_t,
    path: ucall_path_range_t,
    memory: ucall_bytes_view_t,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ucall_reply_part_t {
    kind: ucall_reply_part_kind_t,
    data: ucall_reply_part_data_t,
}

#[repr(C)]
struct ucall_server_reply_vectored_t {
    server: ucall_server_t,
    outcome: *mut ucall_outcome_t,
    request: *mut ucall_received_http_request_t,
    http_status: ucall_http_status_t,
    headers: *const ucall_bytes_view_t,
    headers_count: usize,
    parts: *const ucall_reply_part_t,
    parts_count: usize,
}

#[repr(C)]
struct ucall_server_reply_begin_t {
    server: ucall_server_t,
    outcome: *mut ucall_outcome_t,
    request: *mut ucall_received_http_request_t,
    http_status: ucall_http_status_t,
    headers: *const ucall_bytes_view_t,
    headers_count: usize,
}

#[repr(C)]
struct ucall_server_reply_append_t {
    server: ucall_server_t,
    outcome: *mut ucall_outcome_t,
    request: ucall_received_http_request_t,
    parts: *const ucall_reply_part_t,
    parts_count: usize,
}

#[repr(C)]
struct ucall_server_reply_end_t {
    server: ucall_server_t,
    request: *mut ucall_received_http_request_t,
}

unsafe extern "C" {
    fn ucall_server_init(arguments: *mut ucall_server_init_t);
    fn ucall_server_free(server: ucall_server_t);
    fn ucall_server_stop(server: ucall_server_t);
    fn ucall_server_identity(server: ucall_server_t) -> u64;
    fn ucall_server_options(server: ucall_server_t) -> *const ucall_server_options_t;
    fn ucall_server_take_call(arguments: *mut ucall_server_take_call_t);
    fn ucall_server_take_calls(arguments: *mut ucall_server_take_calls_t);
    fn ucall_server_event_loop_statistics(arguments: *mut ucall_server_event_loop_statistics_t);
    fn ucall_server_take_pooled_batch(arguments: *mut ucall_server_take_pooled_batch_t);
    fn ucall_server_take_pooled_batches(arguments: *mut ucall_server_take_pooled_batches_t);
    fn ucall_server_batch_endpoint_statistics(arguments: *mut ucall_server_batch_endpoint_statistics_t);
    fn ucall_server_add_http_endpoint(arguments: *mut ucall_server_add_http_endpoint_t);
    fn ucall_server_add_http_pooled_batch_endpoint(arguments: *mut ucall_server_add_http_pooled_batch_endpoint_t);
    fn ucall_server_add_http_local_batch_endpoint(arguments: *mut ucall_server_add_http_local_batch_endpoint_t);
    fn ucall_server_request_verb(server: ucall_server_t, request: ucall_received_http_request_t) -> ucall_verb_t;
    fn ucall_server_request_path(arguments: *mut ucall_server_request_path_t);
    fn ucall_server_request_path_segments_count(
        server: ucall_server_t,
        request: ucall_received_http_request_t,
    ) -> usize;
    fn ucall_server_request_path_segment(arguments: *mut ucall_server_request_path_segment_t);
    fn ucall_server_request_path_parameter(arguments: *mut ucall_server_request_path_parameter_t);
    fn ucall_server_request_query_parameter(arguments: *mut ucall_server_request_query_parameter_t);
    fn ucall_server_request_header(arguments: *mut ucall_server_request_header_t);
    fn ucall_server_request_fields_count(server: ucall_server_t, request: ucall_received_http_request_t) -> usize;
    fn ucall_server_request_field(arguments: *mut ucall_server_request_field_t);
    fn ucall_server_request_query(arguments: *mut ucall_server_request_query_t);
    fn ucall_server_request_peer(arguments: *mut ucall_server_request_peer_t);
    fn ucall_server_request_body(arguments: *mut ucall_server_request_body_t);
    fn ucall_server_request_body_chunk(arguments: *mut ucall_server_request_body_chunk_t);
    fn ucall_server_request_parts_count(server: ucall_server_t, request: ucall_received_http_request_t) -> usize;
    fn ucall_server_request_part(arguments: *mut ucall_server_request_part_t);
    fn ucall_server_reply_content(arguments: *mut ucall_server_reply_content_t);
    fn ucall_server_reply_error(arguments: *mut ucall_server_reply_error_t);
    fn ucall_server_reply_vectored(arguments: *mut ucall_server_reply_vectored_t);
    fn ucall_server_reply_begin(arguments: *mut ucall_server_reply_begin_t);
    fn ucall_server_reply_append(arguments: *mut ucall_server_reply_append_t);
    fn ucall_server_reply_end(arguments: *mut ucall_server_reply_end_t) -> ucall_status_t;
    fn ucall_server_release(server: ucall_server_t, request: ucall_received_http_request_t) -> ucall_status_t;
}

// endregion: Raw Declarations

/// One address a server answers on, with the security and admission limits of the connections
/// arriving there.
///
/// One server may answer plaintext on loopback and Noise on the wire at once, through two
/// interfaces:
///
/// ```
/// use ucall::*;
///
/// let (private_key, _) = generate_noise_keypair()?;
/// let admit_keyed = |peer_key: &NoiseKey| peer_key != &[0; 32];
/// let plain = Interface::new("127.0.0.1:0");
/// let sealed = Interface::new("127.0.0.1:0")
///     .security(Security::NoiseXX, private_key)
///     .peer_authorizer(PeerAuthorizer::new(&admit_keyed));
/// let server = Server::new(&[plain, sealed])?;
/// assert!(server.address(1).is_some());
/// # Ok::<(), ucall::Error>(())
/// ```
#[derive(Clone)]
pub struct Interface<'handlers> {
    address: String,
    listen_descriptor: Option<isize>,
    device_name: Option<String>,
    security: Security,
    noise_private_key: Option<NoiseKey>,
    noise_peer_key: Option<NoiseKey>,
    noise_pre_shared_key: Option<NoiseKey>,
    key_exchange: KeyExchange,
    peer_authorizer: Option<PeerAuthorizer<'handlers>>,
    event_loops: usize,
    connections: usize,
    pipelined_requests: usize,
    max_request_bytes: usize,
    reply_directories: Vec<String>,
    send_policy: SendPolicy,
}

/// How an interface sends replies of a page or more, `ucall_send_policy_t` in C.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, Default)]
pub enum SendPolicy {
    /// Copies to a peer on this host, whose delivery copies every send anyway, and pins the pages
    /// of sends to every other peer until the kernel lets go of them.
    #[default]
    Automatic,
    /// Pins for every peer, as a test of the zero-copy path over loopback needs.
    ZeroCopy,
    /// Copies for every peer.
    Copying,
}

impl<'handlers> Interface<'handlers> {
    /// An interface listening on `address` in "host:port" form, admitting 1024 connections at
    /// once; port zero picks a free one, which [`Server::address`] reports.
    pub fn new(address: impl Into<String>) -> Self {
        Interface {
            address: address.into(),
            listen_descriptor: None,
            device_name: None,
            security: Security::None,
            noise_private_key: None,
            noise_peer_key: None,
            noise_pre_shared_key: None,
            key_exchange: KeyExchange::X25519MLKEM768,
            peer_authorizer: None,
            event_loops: 0,
            connections: 1024,
            pipelined_requests: 0,
            max_request_bytes: 0,
            reply_directories: Vec::new(),
            send_policy: SendPolicy::Automatic,
        }
    }

    /// Picks how replies of a page or more leave: copied to peers on this host and pinned for the
    /// rest by default.
    pub fn send_policy(mut self, send_policy: SendPolicy) -> Self {
        self.send_policy = send_policy;
        self
    }

    /// An interface accepting on a listening stream socket another owner opened, such as a
    /// `TcpListener`, a `UnixListener` or one systemd passed in; the server accepts on duplicates
    /// and never closes `listener`, which must outlive [`Server::new`].
    #[cfg(unix)]
    pub fn listening(listener: &impl std::os::fd::AsRawFd) -> Self {
        Interface { listen_descriptor: Some(listener.as_raw_fd() as isize), ..Interface::new("") }
    }

    /// An interface accepting on a listening stream socket another owner opened; the server
    /// accepts on duplicates and never closes `listener`, which must outlive [`Server::new`].
    #[cfg(windows)]
    pub fn listening(listener: &impl std::os::windows::io::AsRawSocket) -> Self {
        Interface { listen_descriptor: Some(listener.as_raw_socket() as isize), ..Interface::new("") }
    }

    /// Pins the interface to a physical device, like "eth0"; only Linux supports it.
    pub fn device_name(mut self, name: impl Into<String>) -> Self {
        self.device_name = Some(name.into());
        self
    }

    /// Requires a Noise handshake under this server identity; `NoiseXX` also needs an authorizer,
    /// and `NoiseKK` the initiator's key.
    pub fn security(mut self, security: Security, private_key: NoiseKey) -> Self {
        self.security = security;
        self.noise_private_key = Some(private_key);
        self
    }

    /// The one initiator's static public key a `NoiseKK` interface admits, known in advance.
    pub fn noise_peer_key(mut self, public_key: NoiseKey) -> Self {
        self.noise_peer_key = Some(public_key);
        self
    }

    /// A secret every client of this interface also holds, mixed first into every handshake;
    /// refused on a plaintext interface.
    pub fn noise_pre_shared_key(mut self, pre_shared_key: NoiseKey) -> Self {
        self.noise_pre_shared_key = Some(pre_shared_key);
        self
    }

    /// The key exchange of Noise handshakes, which clients must match; X25519 with ML-KEM-768 by
    /// default.
    pub fn key_exchange(mut self, key_exchange: KeyExchange) -> Self {
        self.key_exchange = key_exchange;
        self
    }

    /// Vets each client's authenticated static key before any of its requests is read, calling the
    /// authorizer's handler, which the caller keeps until the server is freed.
    pub fn peer_authorizer(mut self, authorizer: PeerAuthorizer<'handlers>) -> Self {
        self.peer_authorizer = Some(authorizer);
        self
    }

    /// Event loops accepting on this interface; zero means one, or the receive-queue count of a
    /// named Linux device.
    pub fn event_loops(mut self, count: usize) -> Self {
        self.event_loops = count;
        self
    }

    /// Connections open at once across this interface's loops; further ones wait in the listen
    /// queue until one closes.
    pub fn connections(mut self, count: usize) -> Self {
        self.connections = count;
        self
    }

    /// Requests one connection may have in flight before the server stops reading from it; zero
    /// means one, and replies still leave in request order.
    pub fn pipelined_requests(mut self, count: usize) -> Self {
        self.pipelined_requests = count;
        self
    }

    /// The largest request head and buffered body; past it the reply is 413 and the connection
    /// closes. Zero takes the largest receive buffer the kernel grants a socket, and streamed
    /// bodies are bounded by the handler's pulls instead.
    pub fn max_request_bytes(mut self, bytes: usize) -> Self {
        self.max_request_bytes = bytes;
        self
    }

    /// Directories the [`ReplyPart::path`] parts of replies to this interface's requests resolve
    /// beneath, by position; each is opened when the server starts, failing it if one cannot be.
    pub fn reply_directories(mut self, directories: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.reply_directories = directories.into_iter().map(Into::into).collect();
        self
    }
}

/// What a server runs on and reports through, beside its interfaces.
#[derive(Clone, Default)]
pub struct ServerOptions<'handlers> {
    /// The requested I/O backend, failing rather than substituting when it is unavailable.
    pub backend: Backend,
    /// A ceiling on the CPU class, intersected with what the constructing thread's CPU runs: the
    /// newest compiled class fitting both runs, and `None` sets no ceiling.
    pub cpu_class_ceiling: Option<CPUClass>,
    /// How long a received request may stay unreplied before its event loop answers it 504 itself;
    /// zero takes 30 seconds.
    pub reply_timeout: Duration,
    /// Where log lines go, its handler kept by the caller until the server is freed; `None` keeps
    /// the server silent.
    pub log: Option<Log<'handlers>>,
    /// Where StatsD datagrams go; `None` sends none.
    pub metrics: Option<Metrics>,
}

/// The StatsD endpoint a server sends each event loop's counters and sampled request latencies
/// to, as UDP datagrams.
#[derive(Clone, Debug, Default)]
pub struct Metrics {
    /// The endpoint in "host:port" form.
    pub address: String,
    /// The fraction of finished requests whose latency is reported, in (0, 1]; zero means 1.
    pub sample_rate: f32,
    /// The metric name prefix; empty means "ucall".
    pub prefix: String,
    /// Tags on every metric, each "key:value".
    pub tags: Vec<String>,
    /// The time between one event loop's datagrams; zero means one second.
    pub interval: Duration,
}

/// The server a callback names, valid for that call alone and never freed by it.
fn callback_server(raw: ucall_server_t) -> ManuallyDrop<Server<'static>> {
    ManuallyDrop::new(Server { raw, handlers: PhantomData })
}

/// # Safety
/// `context` must address a live handler of type `F`, and `request` be a retained handle of
/// `server`.
unsafe extern "C" fn endpoint_trampoline<F: Fn(&Server<'_>, Request) + Sync>(
    server: ucall_server_t,
    request: ucall_received_http_request_t,
    context: *mut c_void,
) {
    let handler = unsafe { &*context.cast_const().cast::<F>() };
    let server = callback_server(server);
    // A panic cannot unwind through this C frame, so it aborts the process.
    handler(&server, Request { handle: request, identity: server.identity() });
}

/// # Safety
/// `context` must address a live handler of type `F`, and `requests` a counted array of
/// `server`'s retained handles.
unsafe extern "C" fn batch_trampoline<F: Fn(&Server<'_>, Batch<'_>) + Sync>(
    server: ucall_server_t,
    requests: *const ucall_received_http_request_t,
    count: usize,
    context: *mut c_void,
) {
    let handler = unsafe { &*context.cast_const().cast::<F>() };
    let server = callback_server(server);
    let requests = unsafe { core::slice::from_raw_parts(requests, count) }.iter();
    // A panic cannot unwind through this C frame, so it aborts the process.
    handler(&server, Batch { requests, identity: server.identity() });
}

/// What [`Server::take_call`] found of its event loop.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Polling {
    /// The loop serves, or drains what it holds after a stop.
    Serving,
    /// The loop drained or cut everything after [`Server::stop`], so a caller polling in slices
    /// stops.
    Retired,
}

/// An HTTP server over one or more interfaces, referring to its handlers, authorizers and log for
/// `'handlers`; it registers, polls, reads and answers through its own verbs.
///
/// Register every endpoint first, through `&mut self`, then share `&Server` with the pool threads
/// that poll its event loops. Dropping it stops and frees the server.
///
/// ```
/// use forkunion as fu;
/// use ucall::*;
///
/// let hello = |server: &Server<'_>, request: Request| {
///     let _ = server.reply_content(request, HTTPStatus::OK, &["content-type: text/plain".into()], b"Hello!");
/// };
/// let mut server = Server::new(&[Interface::new("127.0.0.1:0")])?;
/// server.get("/hello", &hello)?;
/// let address = server.address(0).unwrap().to_owned();
///
/// let mut client = Client::new(ClientOptions { connections: 1, ..Default::default() })?;
/// let topology = fu::Topology::new()?;
/// let exclusive = fu::CallerExclusivity::Exclusive;
/// let mut pool = fu::ThreadPool::spawn_with_exclusivity(&topology, server.event_loops(), exclusive)?;
/// let response = pool.for_threads(
///     |event_loop, _| {
///         let _ = server.take_calls(event_loop);
///     },
///     |polling| {
///         let response = client.get(format!("http://{address}/hello"));
///         server.stop();
///         polling.join();
///         response
///     },
/// );
/// assert_eq!(response?.body()?, b"Hello!");
/// assert_eq!(server.event_loop_statistics(0)?.requests, 1);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// The server refers to its handlers until it is freed, so they are declared before it:
///
/// ```compile_fail,E0597
/// use ucall::*;
///
/// let mut server = Server::new(&[Interface::new("127.0.0.1:0")]).unwrap();
/// let hello = |server: &Server<'_>, request: Request| {
///     let _ = server.reply_content(request, HTTPStatus::OK, &[], b"Hello!");
/// };
/// server.get("/hello", &hello).unwrap();
/// ```
///
/// Registration takes the server exclusively, so no endpoint is added while its loops are polled:
///
/// ```compile_fail,E0502
/// use forkunion as fu;
/// use ucall::*;
///
/// let hello = |server: &Server<'_>, request: Request| {
///     let _ = server.reply_content(request, HTTPStatus::OK, &[], b"Hello!");
/// };
/// let mut server = Server::new(&[Interface::new("127.0.0.1:0")]).unwrap();
/// let topology = fu::Topology::new().unwrap();
/// let mut pool = fu::ThreadPool::spawn_with_exclusivity(&topology, 1, fu::CallerExclusivity::Exclusive).unwrap();
/// pool.for_threads(
///     |event_loop, _| {
///         let _ = server.take_calls(event_loop);
///     },
///     |polling| {
///         let _ = server.get("/hello", &hello);
///         server.stop();
///         polling.join();
///     },
/// );
/// ```
pub struct Server<'handlers> {
    raw: ucall_server_t,
    handlers: PhantomData<&'handlers ()>,
}

// The handle's entry points are thread-safe, handlers are `Sync`, and the library refuses a second
// poller of a loop or an endpoint with `Status::Contended`.
unsafe impl Send for Server<'_> {}
unsafe impl Sync for Server<'_> {}

impl<'handlers> Server<'handlers> {
    /// The handle a bound client is initialized against.
    pub(crate) fn raw(&self) -> ucall_server_t {
        self.raw
    }

    /// The options as the library resolved them, every default filled in, which the server owns
    /// until it is freed.
    fn resolved(&self) -> &ucall_server_options_t {
        unsafe { &*ucall_server_options(self.raw) }
    }

    /// The interfaces as the library resolved them.
    fn interfaces(&self) -> &[ucall_network_interface_t] {
        let resolved = self.resolved();
        unsafe { core::slice::from_raw_parts(resolved.interfaces, resolved.interfaces_count) }
    }

    /// The number no other server of this process has, which every request and endpoint carries,
    /// so a verb refuses those of another server.
    fn identity(&self) -> u64 {
        unsafe { ucall_server_identity(self.raw) }
    }

    /// Starts a server answering on `interfaces`, with the automatic backend and CPU class.
    pub fn new(interfaces: &[Interface<'handlers>]) -> Result<Server<'handlers>> {
        Server::with_options(interfaces, ServerOptions::default())
    }

    /// Starts a server answering on `interfaces` with the backend, CPU class, reply deadline, log
    /// sink and StatsD endpoint `options` name.
    pub fn with_options(
        interfaces: &[Interface<'handlers>],
        options: ServerOptions<'handlers>,
    ) -> Result<Server<'handlers>> {
        // The library copies the directories, keys and metric names during initialization.
        let directories: Vec<Vec<ucall_bytes_view_t>> = interfaces
            .iter()
            .map(|interface| {
                let directories = &interface.reply_directories;
                directories.iter().map(|path| view(path.as_bytes())).collect()
            })
            .collect();
        let raw_interfaces: Vec<ucall_network_interface_t> = interfaces
            .iter()
            .zip(&directories)
            .map(|(interface, directories)| {
                let (peer_authorizer, peer_authorizer_context) = authorizer_callback(interface.peer_authorizer);
                ucall_network_interface_t {
                    address: view(interface.address.as_bytes()),
                    listen_descriptor: interface.listen_descriptor.as_ref().map_or(ptr::null(), ptr::from_ref),
                    device_name: view(interface.device_name.as_deref().unwrap_or("").as_bytes()),
                    security: interface.security.to_raw(),
                    memory_domain: -1,
                    noise_private_key: interface.noise_private_key.as_ref().map_or(ptr::null(), ptr::from_ref),
                    noise_peer_key: interface.noise_peer_key.as_ref().map_or(ptr::null(), ptr::from_ref),
                    noise_pre_shared_key: interface.noise_pre_shared_key.as_ref().map_or(ptr::null(), ptr::from_ref),
                    key_exchange: interface.key_exchange.to_raw(),
                    peer_authorizer,
                    peer_authorizer_context,
                    event_loops: interface.event_loops,
                    max_concurrent_connections: interface.connections,
                    max_pipelined_requests: interface.pipelined_requests,
                    max_request_bytes: interface.max_request_bytes,
                    reply_directories: directories.as_ptr(),
                    reply_directories_count: directories.len(),
                    send_policy: interface.send_policy as c_int,
                }
            })
            .collect();

        let metrics = options.metrics.unwrap_or_default();
        let tags: Vec<ucall_bytes_view_t> = metrics.tags.iter().map(|tag| view(tag.as_bytes())).collect();
        let config = ucall_server_options_t {
            interfaces: raw_interfaces.as_ptr(),
            interfaces_count: raw_interfaces.len(),
            log: log_callback(options.log),
            metrics_address: view(metrics.address.as_bytes()),
            metrics_sample_rate: metrics.sample_rate,
            metrics_prefix: view(metrics.prefix.as_bytes()),
            metrics_tags: tags.as_ptr(),
            metrics_tags_count: tags.len(),
            metrics_interval_microseconds: microseconds(metrics.interval),
            backend: options.backend.to_raw(),
            cpu_class_ceiling: CPUClass::to_raw(options.cpu_class_ceiling),
            reply_timeout_microseconds: microseconds(options.reply_timeout),
        };
        let mut raw: ucall_server_t = ptr::null_mut();
        let mut outcome = ucall_outcome_t::default();
        let mut arguments = ucall_server_init_t {
            server: &mut raw,
            outcome: &mut outcome,
            options: &config,
            resolved: ptr::null_mut(),
        };
        unsafe { ucall_server_init(&mut arguments) };
        let server = Server { raw, handlers: PhantomData };
        check(outcome).map(|()| server)
    }

    /// Event loops this server runs, each to be polled by one thread at a time.
    pub fn event_loops(&self) -> usize {
        self.interfaces().iter().map(|interface| interface.event_loops).max().unwrap_or(0)
    }

    /// The I/O backend the server resolved to.
    pub fn backend(&self) -> Backend {
        Backend::from_raw(self.resolved().backend)
    }

    /// The CPU class the server resolved to under its ceiling.
    pub fn cpu_class_ceiling(&self) -> CPUClass {
        CPUClass::from_raw(self.resolved().cpu_class_ceiling).unwrap_or(CPUClass::Serial)
    }

    /// The numeric address interface `index` listens on, with the port it bound, or `None` past the
    /// last interface and for a socket path that is no UTF-8.
    pub fn address(&self, index: usize) -> Option<&str> {
        let address = self.interfaces().get(index)?.address;
        // The server owns the resolved options until it is freed.
        core::str::from_utf8(unsafe { viewed(address) }).ok()
    }

    /// The NUMA node the kernel ties interface `index`'s device to, or -1; init and poll from
    /// threads there.
    pub fn memory_domain(&self, index: usize) -> Option<i32> {
        Some(self.interfaces().get(index)?.memory_domain)
    }

    /// Requests shutdown and wakes every polling thread; callable from any thread,
    /// including from inside a handler.
    ///
    /// The first call drains: no new connections, idle ones close, and the requests already held
    /// are answered before their connections close, those nobody replies to with 504 at their reply
    /// deadline. A second call cuts the replies still in flight.
    pub fn stop(&self) {
        unsafe { ucall_server_stop(self.raw) }
    }

    /// A snapshot of one event loop's counters, readable from any thread while it is polled.
    ///
    /// Fails with [`Status::InvalidArgument`] for an index past the last loop.
    pub fn event_loop_statistics(&self, event_loop: usize) -> Result<EventLoopStatistics> {
        let mut statistics = EventLoopStatistics::default();
        let mut outcome = ucall_outcome_t::default();
        let mut arguments = ucall_server_event_loop_statistics_t {
            server: self.raw,
            outcome: &mut outcome,
            event_loop_index: event_loop,
            statistics: &mut statistics,
        };
        unsafe { ucall_server_event_loop_statistics(&mut arguments) };
        check(outcome).map(|()| statistics)
    }

    /// Refuses a request or endpoint of another server before its handle is read.
    fn refuse_foreign(&self, identity: u64) -> Result<()> {
        match identity == self.identity() {
            true => Ok(()),
            false => Err(fail(Status::InvalidArgument, "the handle belongs to another server")),
        }
    }

    /// Refuses a request of another server before its handle is read, handing it back.
    fn refuse_foreign_request(&self, request: Request) -> Result<Request, Refused> {
        match self.refuse_foreign(request.identity) {
            Ok(()) => Ok(request),
            Err(error) => Err(Refused { error, request: Some(request) }),
        }
    }

    /// Routes requests matching `path` and `verb` to `handler`, which runs on the thread polling
    /// the event loop that received each request, and which the caller keeps until the server is
    /// freed.
    ///
    /// Templates capture `{name}` segments and a greedy `{*name}` tail, read back through
    /// [`Server::request_path_parameter`]; literal segments match before captures, and captures
    /// before a tail. With [`BodyDelivery::Streamed`] the handler runs once the headers arrived,
    /// the body still to be pulled through [`Server::request_body_chunk`]. The handler receives
    /// this server beside each request, and a handler that panics aborts the process.
    ///
    /// Fails with [`Status::AlreadyExists`] for a template and verb registered before, and with
    /// [`Status::Contended`] once a loop was polled.
    pub fn add_http_endpoint<F: Fn(&Server<'_>, Request) + Sync>(
        &mut self,
        path: &str,
        verb: Verb,
        delivery: BodyDelivery,
        handler: &'handlers F,
    ) -> Result<()> {
        let mut outcome = ucall_outcome_t::default();
        let mut arguments = ucall_server_add_http_endpoint_t {
            server: self.raw,
            outcome: &mut outcome,
            uri_template: view(path.as_bytes()),
            verb: verb.to_raw(),
            callback: Some(endpoint_trampoline::<F>),
            context: ptr::from_ref(handler).cast_mut().cast(),
            body_delivery: delivery.to_raw(),
        };
        unsafe { ucall_server_add_http_endpoint(&mut arguments) };
        check(outcome)
    }

    /// Routes GET requests on `path` to `handler`, once their bodies are buffered.
    pub fn get<F: Fn(&Server<'_>, Request) + Sync>(&mut self, path: &str, handler: &'handlers F) -> Result<()> {
        self.add_http_endpoint(path, Verb::Get, BodyDelivery::Buffered, handler)
    }

    /// Routes POST requests on `path` to `handler`, once their bodies are buffered.
    pub fn post<F: Fn(&Server<'_>, Request) + Sync>(&mut self, path: &str, handler: &'handlers F) -> Result<()> {
        self.add_http_endpoint(path, Verb::Post, BodyDelivery::Buffered, handler)
    }

    /// Routes PUT requests on `path` to `handler`, once their bodies are buffered.
    pub fn put<F: Fn(&Server<'_>, Request) + Sync>(&mut self, path: &str, handler: &'handlers F) -> Result<()> {
        self.add_http_endpoint(path, Verb::Put, BodyDelivery::Buffered, handler)
    }

    /// Routes DELETE requests on `path` to `handler`, once their bodies are buffered.
    pub fn delete<F: Fn(&Server<'_>, Request) + Sync>(&mut self, path: &str, handler: &'handlers F) -> Result<()> {
        self.add_http_endpoint(path, Verb::Delete, BodyDelivery::Buffered, handler)
    }

    /// Routes PATCH requests on `path` to `handler`, once their bodies are buffered.
    pub fn patch<F: Fn(&Server<'_>, Request) + Sync>(&mut self, path: &str, handler: &'handlers F) -> Result<()> {
        self.add_http_endpoint(path, Verb::Patch, BodyDelivery::Buffered, handler)
    }

    /// Collects requests matching `path` and `verb` from every event loop into one queue, which
    /// [`Server::take_pooled_batch`] and [`Server::take_pooled_batches`] drain into `handler` on
    /// the thread polling the returned endpoint; the caller keeps the handler until the server is
    /// freed.
    ///
    /// A handler that panics aborts the process. Fails as [`Server::add_http_endpoint`] does.
    pub fn add_http_pooled_batch_endpoint<F: Fn(&Server<'_>, Batch<'_>) + Sync>(
        &mut self,
        path: &str,
        verb: Verb,
        batching: Batching,
        handler: &'handlers F,
    ) -> Result<PooledBatchEndpoint> {
        let raw =
            self.add_batch_endpoint(ucall_server_add_http_pooled_batch_endpoint, path, verb, batching, handler)?;
        Ok(PooledBatchEndpoint { raw, identity: self.identity() })
    }

    /// Collects requests matching `path` and `verb` on each event loop apart, handing each loop's
    /// batch to `handler` on that loop, inside [`Server::take_call`] or [`Server::take_calls`],
    /// with no thread draining a shared queue; the caller keeps the handler until the server is
    /// freed.
    ///
    /// The handler may reply on the loop as an endpoint's does, and must not poll the server
    /// itself. A handler that panics aborts the process. Fails as [`Server::add_http_endpoint`]
    /// does.
    pub fn add_http_local_batch_endpoint<F: Fn(&Server<'_>, Batch<'_>) + Sync>(
        &mut self,
        path: &str,
        verb: Verb,
        batching: Batching,
        handler: &'handlers F,
    ) -> Result<LocalBatchEndpoint> {
        let raw = self.add_batch_endpoint(ucall_server_add_http_local_batch_endpoint, path, verb, batching, handler)?;
        Ok(LocalBatchEndpoint { raw, identity: self.identity() })
    }

    /// Registers a batch endpoint of the kind `register` adds, answering its handle.
    fn add_batch_endpoint<F: Fn(&Server<'_>, Batch<'_>) + Sync>(
        &mut self,
        register: unsafe extern "C" fn(*mut ucall_server_add_http_pooled_batch_endpoint_t),
        path: &str,
        verb: Verb,
        batching: Batching,
        handler: &'handlers F,
    ) -> Result<ucall_http_batch_endpoint_t> {
        let mut raw: ucall_http_batch_endpoint_t = ptr::null_mut();
        let mut outcome = ucall_outcome_t::default();
        let mut arguments = ucall_server_add_http_pooled_batch_endpoint_t {
            server: self.raw,
            outcome: &mut outcome,
            uri_template: view(path.as_bytes()),
            verb: verb.to_raw(),
            callback: Some(batch_trampoline::<F>),
            context: ptr::from_ref(handler).cast_mut().cast(),
            min_batch_size: batching.min_size,
            max_batch_size: batching.max_size,
            max_latency_microseconds: microseconds(batching.max_latency),
            endpoint: &mut raw,
        };
        unsafe { register(&mut arguments) };
        check(outcome).map(|()| raw)
    }

    /// Advances one event loop, running the handlers of the requests it completes on this thread,
    /// and waits up to `timeout` for progress; zero performs one nonblocking round. Answers
    /// [`Polling::Retired`] once the loop has nothing left to take after [`Server::stop`].
    ///
    /// Fails with [`Status::Contended`] while another thread polls the same loop.
    pub fn take_call(&self, event_loop: usize, timeout: Duration) -> Result<Polling> {
        let mut outcome = ucall_outcome_t::default();
        let mut arguments = ucall_server_take_call_t {
            server: self.raw,
            outcome: &mut outcome,
            event_loop_index: event_loop,
            timeout_microseconds: microseconds(timeout),
        };
        unsafe { ucall_server_take_call(&mut arguments) };
        match check(outcome) {
            Err(error) if error.status == Status::ConnectionClosed => Ok(Polling::Retired),
            result => result.map(|()| Polling::Serving),
        }
    }

    /// Drives one event loop on this thread until [`Server::stop`] or an I/O failure.
    ///
    /// Fails with [`Status::Contended`] while another thread polls the same loop.
    pub fn take_calls(&self, event_loop: usize) -> Result<()> {
        let mut outcome = ucall_outcome_t::default();
        let mut arguments =
            ucall_server_take_calls_t { server: self.raw, outcome: &mut outcome, event_loop_index: event_loop };
        unsafe { ucall_server_take_calls(&mut arguments) };
        check(outcome)
    }

    /// Runs `endpoint`'s handler on this thread if a batch is due, waiting up to `timeout` for one;
    /// zero performs one nonblocking round.
    ///
    /// Fails with [`Status::Contended`] while another thread drains the same endpoint, and with
    /// [`Status::InvalidArgument`] for an endpoint of another server.
    pub fn take_pooled_batch(&self, endpoint: PooledBatchEndpoint, timeout: Duration) -> Result<()> {
        self.refuse_foreign(endpoint.identity)?;
        let mut outcome = ucall_outcome_t::default();
        let mut arguments = ucall_server_take_pooled_batch_t {
            server: self.raw,
            outcome: &mut outcome,
            endpoint: endpoint.raw,
            timeout_microseconds: microseconds(timeout),
        };
        unsafe { ucall_server_take_pooled_batch(&mut arguments) };
        check(outcome)
    }

    /// Runs `endpoint`'s handler on this thread for every due batch until [`Server::stop`], which
    /// answers the requests still queued.
    ///
    /// Fails with [`Status::Contended`] while another thread drains the same endpoint, and with
    /// [`Status::InvalidArgument`] for an endpoint of another server.
    pub fn take_pooled_batches(&self, endpoint: PooledBatchEndpoint) -> Result<()> {
        self.refuse_foreign(endpoint.identity)?;
        let mut outcome = ucall_outcome_t::default();
        let mut arguments =
            ucall_server_take_pooled_batches_t { server: self.raw, outcome: &mut outcome, endpoint: endpoint.raw };
        unsafe { ucall_server_take_pooled_batches(&mut arguments) };
        check(outcome)
    }

    /// A snapshot of `endpoint`'s counters, readable from any thread while it is polled.
    ///
    /// Fails with [`Status::InvalidArgument`] for an endpoint of another server.
    pub fn batch_endpoint_statistics(&self, endpoint: impl BatchEndpoint) -> Result<BatchEndpointStatistics> {
        let (raw, identity) = endpoint.handle();
        self.refuse_foreign(identity)?;
        let mut statistics = BatchEndpointStatistics::default();
        let mut outcome = ucall_outcome_t::default();
        let mut arguments = ucall_server_batch_endpoint_statistics_t {
            server: self.raw,
            outcome: &mut outcome,
            endpoint: raw,
            statistics: &mut statistics,
        };
        unsafe { ucall_server_batch_endpoint_statistics(&mut arguments) };
        check(outcome).map(|()| statistics)
    }

    /// The HTTP method of `request`, which tells apart the requests of a [`Verb::Any`] endpoint.
    pub fn request_verb(&self, request: &Request) -> Result<Verb> {
        self.refuse_foreign(request.identity)?;
        Ok(Verb::from_raw(unsafe { ucall_server_request_verb(self.raw, request.handle) }))
    }

    /// The path of `request` as sent, still percent-encoded, without the query.
    pub fn request_path<'r>(&'r self, request: &'r Request) -> Result<&'r [u8]> {
        self.refuse_foreign(request.identity)?;
        let mut path = view(&[]);
        let mut outcome = ucall_outcome_t::default();
        let mut arguments = ucall_server_request_path_t {
            server: self.raw,
            outcome: &mut outcome,
            request: request.handle,
            path: &mut path,
        };
        unsafe { ucall_server_request_path(&mut arguments) };
        check(outcome).map(|()| unsafe { viewed(path) })
    }

    /// The query of `request` after the first `?`, still percent-encoded, or empty without one.
    pub fn request_query<'r>(&'r self, request: &'r Request) -> Result<&'r [u8]> {
        self.refuse_foreign(request.identity)?;
        let mut query = view(&[]);
        let mut outcome = ucall_outcome_t::default();
        let mut arguments = ucall_server_request_query_t {
            server: self.raw,
            outcome: &mut outcome,
            request: request.handle,
            query: &mut query,
        };
        unsafe { ucall_server_request_query(&mut arguments) };
        check(outcome).map(|()| unsafe { viewed(query) })
    }

    /// Looks `name` up in `request` through one of the three lookups sharing an argument layout.
    fn request_named<'r>(
        &'r self,
        lookup: unsafe extern "C" fn(*mut ucall_server_request_path_parameter_t),
        request: &'r Request,
        name: &str,
    ) -> Result<&'r [u8]> {
        self.refuse_foreign(request.identity)?;
        let mut value = view(&[]);
        let mut outcome = ucall_outcome_t::default();
        let mut arguments = ucall_server_request_path_parameter_t {
            server: self.raw,
            outcome: &mut outcome,
            request: request.handle,
            name: view(name.as_bytes()),
            value: &mut value,
        };
        unsafe { lookup(&mut arguments) };
        check(outcome).map(|()| unsafe { viewed(value) })
    }

    /// The value the endpoint's template captured under `name`, case-sensitive.
    ///
    /// Fails with [`Status::NotFound`] when the template has no such capture.
    pub fn request_path_parameter<'r>(&'r self, request: &'r Request, name: &str) -> Result<&'r [u8]> {
        self.request_named(ucall_server_request_path_parameter, request, name)
    }

    /// The value of query parameter `name`, case-sensitive and still percent-encoded.
    ///
    /// Fails with [`Status::NotFound`] when the query has no such parameter.
    pub fn request_query_parameter<'r>(&'r self, request: &'r Request, name: &str) -> Result<&'r [u8]> {
        self.request_named(ucall_server_request_query_parameter, request, name)
    }

    /// The value of header `name`, matched case-insensitively.
    ///
    /// Fails with [`Status::NotFound`] when the request has no such header.
    pub fn request_header<'r>(&'r self, request: &'r Request, name: &str) -> Result<&'r [u8]> {
        self.request_named(ucall_server_request_header, request, name)
    }

    /// Header field lines of `request`, repeated names apart.
    pub fn request_fields_count(&self, request: &Request) -> Result<usize> {
        self.refuse_foreign(request.identity)?;
        Ok(unsafe { ucall_server_request_fields_count(self.raw, request.handle) })
    }

    /// Header field line `index` in arrival order, its name lowercased as the parser keeps it and
    /// its value trimmed.
    ///
    /// Fails with [`Status::NotFound`] past the last field.
    pub fn request_field<'r>(&'r self, request: &'r Request, index: usize) -> Result<(&'r [u8], &'r [u8])> {
        self.refuse_foreign(request.identity)?;
        let (mut name, mut value) = (view(&[]), view(&[]));
        let mut outcome = ucall_outcome_t::default();
        let mut arguments = ucall_server_request_field_t {
            server: self.raw,
            outcome: &mut outcome,
            request: request.handle,
            index,
            name: &mut name,
            value: &mut value,
        };
        unsafe { ucall_server_request_field(&mut arguments) };
        check(outcome).map(|()| unsafe { (viewed(name), viewed(value)) })
    }

    /// The body of `request`, decoded from chunked framing if it arrived that way.
    pub fn request_body<'r>(&'r self, request: &'r Request) -> Result<&'r [u8]> {
        self.refuse_foreign(request.identity)?;
        let mut body = view(&[]);
        let mut outcome = ucall_outcome_t::default();
        let mut arguments = ucall_server_request_body_t {
            server: self.raw,
            outcome: &mut outcome,
            request: request.handle,
            body: &mut body,
        };
        unsafe { ucall_server_request_body(&mut arguments) };
        check(outcome).map(|()| unsafe { viewed(body) })
    }

    /// The interface `request` arrived on and the sender's authenticated static key, readable
    /// after its connection closed.
    pub fn request_peer(&self, request: &Request) -> Result<Peer> {
        self.refuse_foreign(request.identity)?;
        let mut network_interface_index = 0;
        let mut static_key = [0; 32];
        let mut address = ucall_peer_address_t::default();
        let mut outcome = ucall_outcome_t::default();
        let mut arguments = ucall_server_request_peer_t {
            server: self.raw,
            outcome: &mut outcome,
            request: request.handle,
            network_interface_index: &mut network_interface_index,
            static_key: &mut static_key,
            address: &mut address,
        };
        unsafe { ucall_server_request_peer(&mut arguments) };
        check(outcome).map(|()| Peer { network_interface_index, static_key, address: PeerAddress::from_raw(&address) })
    }

    /// Path components of `request`, as sent and still percent-encoded.
    pub fn request_path_segments_count(&self, request: &Request) -> Result<usize> {
        self.refuse_foreign(request.identity)?;
        Ok(unsafe { ucall_server_request_path_segments_count(self.raw, request.handle) })
    }

    /// Path component `index` of `request`, counting from zero.
    ///
    /// Fails with [`Status::NotFound`] past the last one.
    pub fn request_path_segment<'r>(&'r self, request: &'r Request, index: usize) -> Result<&'r [u8]> {
        self.refuse_foreign(request.identity)?;
        let mut segment = view(&[]);
        let mut outcome = ucall_outcome_t::default();
        let mut arguments = ucall_server_request_path_segment_t {
            server: self.raw,
            outcome: &mut outcome,
            request: request.handle,
            index,
            segment: &mut segment,
        };
        unsafe { ucall_server_request_path_segment(&mut arguments) };
        check(outcome).map(|()| unsafe { viewed(segment) })
    }

    /// Parts in a `multipart/form-data` body of `request`, zero for any other body.
    pub fn request_parts_count(&self, request: &Request) -> Result<usize> {
        self.refuse_foreign(request.identity)?;
        Ok(unsafe { ucall_server_request_parts_count(self.raw, request.handle) })
    }

    /// Part `index` of a `multipart/form-data` body of `request`, its payload undecoded.
    ///
    /// Fails with [`Status::InvalidArgument`] past the last part, and with [`Status::Malformed`]
    /// when the body is no well-formed multipart body.
    pub fn request_part<'r>(&'r self, request: &'r Request, index: usize) -> Result<RequestPart<'r>> {
        self.refuse_foreign(request.identity)?;
        let (mut name, mut content_type, mut data) = (view(&[]), view(&[]), view(&[]));
        let mut outcome = ucall_outcome_t::default();
        let mut arguments = ucall_server_request_part_t {
            server: self.raw,
            outcome: &mut outcome,
            request: request.handle,
            index,
            name: &mut name,
            content_type: &mut content_type,
            data: &mut data,
        };
        unsafe { ucall_server_request_part(&mut arguments) };
        check(outcome).map(|()| unsafe {
            RequestPart { name: viewed(name), content_type: viewed(content_type), data: viewed(data) }
        })
    }

    /// Pulls the body bytes of `request` decoded since its last pull, empty once the body ended; on
    /// a [`BodyDelivery::Buffered`] endpoint the first pull is the whole body.
    ///
    /// The pull is a future, submitted by its first poll, or waited for on this thread through
    /// [`RequestBodyChunk::wait`]. Awaited between polling rounds, it finishes as the loop receives
    /// the bytes; inside a handler, where nothing can arrive while it runs, a pull finding nothing
    /// fails with [`Status::WouldBlock`] instead. A body cut short fails with
    /// [`Status::ConnectionClosed`], a malformed one with [`Status::Malformed`], and a request of
    /// another server with [`Status::InvalidArgument`].
    pub fn request_body_chunk<'r>(&'r self, request: &'r mut Request) -> RequestBodyChunk<'r> {
        let mut pull = RequestBodyChunk {
            server: self.raw,
            request: request.handle,
            pulling: PhantomData,
            data: UnsafeCell::new(view(&[])),
            outcome: UnsafeCell::new(ucall_outcome_t::default()),
            submitted: false,
            _pinned: PhantomPinned,
        };
        if request.identity != self.identity() {
            // Final from the start, so no poll submits a pull of a foreign handle.
            let message = c"the handle belongs to another server".as_ptr();
            pull.outcome =
                UnsafeCell::new(ucall_outcome_t { status: Status::InvalidArgument as ucall_status_t, message });
            pull.submitted = true;
        }
        pull
    }

    /// Replies to `request` with `status`, full header lines like "content-type: text/plain", and
    /// `body`, final on return.
    ///
    /// Content-Length, Date and Server are generated. A closed connection still takes the request
    /// and reports [`Status::ConnectionClosed`], and every other failure hands it back in
    /// [`Refused`].
    pub fn reply_content(
        &self,
        request: Request,
        status: HTTPStatus,
        headers: &[BytesView<'_>],
        body: &[u8],
    ) -> Result<(), Refused> {
        let mut request = self.refuse_foreign_request(request)?;
        let mut outcome = ucall_outcome_t::default();
        let mut arguments = ucall_server_reply_content_t {
            server: self.raw,
            outcome: &mut outcome,
            request: &mut request.handle,
            http_status: status.0,
            headers: BytesView::raw_array(headers),
            headers_count: headers.len(),
            body: view(body),
        };
        unsafe { ucall_server_reply_content(&mut arguments) };
        check(outcome).map_err(|error| Refused::new(error, request))
    }

    /// Replies to `request` with an error `status`, 400 or above, and a plain-text `message`, final
    /// on return, handing `request` back in [`Refused`] as [`Server::reply_content`] does.
    pub fn reply_error(&self, request: Request, status: HTTPStatus, message: &str) -> Result<(), Refused> {
        let mut request = self.refuse_foreign_request(request)?;
        let mut outcome = ucall_outcome_t::default();
        let mut arguments = ucall_server_reply_error_t {
            server: self.raw,
            outcome: &mut outcome,
            request: &mut request.handle,
            http_status: status.0,
            message: view(message.as_bytes()),
        };
        unsafe { ucall_server_reply_error(&mut arguments) };
        check(outcome).map_err(|error| Refused::new(error, request))
    }

    /// Replies to `request` with `status`, full header lines, and `parts` concatenated into the
    /// body, its Content-Length measured, into the slot `into`, which stays deferred while a
    /// memory, file or path part still sends; the slot first waits for its previous reply, if that
    /// still sends.
    ///
    /// A part failing before the head left replaces the reply with 404 for a missing, unreadable
    /// or irregular file, 416 for a range past its end, or 500, and the slot reports the cause. A
    /// refusal before the reply was queued hands `request` back in [`Refused`].
    pub fn reply_vectored<'f>(
        &self,
        request: Request,
        status: HTTPStatus,
        headers: &[BytesView<'_>],
        parts: &[ReplyPart<'_, 'f>],
        mut into: Pin<&mut Deferred<'f>>,
    ) -> Result<(), Refused> {
        let mut request = self.refuse_foreign_request(request)?;
        let mut arguments = ucall_server_reply_vectored_t {
            server: self.raw,
            outcome: into.as_mut().reuse(),
            request: &mut request.handle,
            http_status: status.0,
            headers: BytesView::raw_array(headers),
            headers_count: headers.len(),
            parts: parts.as_ptr().cast(),
            parts_count: parts.len(),
        };
        unsafe { ucall_server_reply_vectored(&mut arguments) };
        sending(into).map_err(|error| Refused::new(error, request))
    }

    /// Sends the status line and header lines of `request`'s reply, and opens a body appended
    /// through [`Server::reply_append`] until [`Server::reply_end`]: chunked, or of the length a
    /// Content-Length header declares.
    ///
    /// The slot `into` stays deferred for the stream's whole life, and first waits for its previous
    /// reply, if that still sends. It becomes final once the end and every part were sent, or with
    /// the failure that cut the stream: a lost connection, a second stop, or no part appended
    /// within [`ServerOptions::reply_timeout`], so a [`ReplyStream`] dropped unended still finishes
    /// it. A closed connection ends the reply here, taking the request, and reports
    /// [`Status::ConnectionClosed`], and every other failure hands it back in [`Refused`].
    pub fn reply_begin<'f>(
        &self,
        request: Request,
        status: HTTPStatus,
        headers: &[BytesView<'_>],
        mut into: Pin<&mut Deferred<'f>>,
    ) -> Result<ReplyStream<'f>, Refused> {
        let mut request = self.refuse_foreign_request(request)?;
        let mut arguments = ucall_server_reply_begin_t {
            server: self.raw,
            outcome: into.as_mut().reuse(),
            request: &mut request.handle,
            http_status: status.0,
            headers: BytesView::raw_array(headers),
            headers_count: headers.len(),
        };
        unsafe { ucall_server_reply_begin(&mut arguments) };
        match sending(into) {
            Ok(()) => Ok(ReplyStream { handle: request.handle, identity: request.identity, parts: PhantomData }),
            Err(error) => Err(Refused::new(error, request)),
        }
    }

    /// Queues `parts` on the body of `reply` together, or none of them; the memory and descriptors
    /// they name stay for `'f`, through the slot [`Server::reply_begin`] armed.
    ///
    /// Fails with [`Status::WouldBlock`], queueing nothing, while the peer lags behind the parts
    /// already queued; retry once it catches up.
    pub fn reply_append<'f>(&self, reply: &mut ReplyStream<'f>, parts: &[ReplyPart<'_, 'f>]) -> Result<()> {
        self.refuse_foreign(reply.identity)?;
        let mut outcome = ucall_outcome_t::default();
        let mut arguments = ucall_server_reply_append_t {
            server: self.raw,
            outcome: &mut outcome,
            request: reply.handle,
            parts: parts.as_ptr().cast(),
            parts_count: parts.len(),
        };
        unsafe { ucall_server_reply_append(&mut arguments) };
        check(outcome)
    }

    /// Ends the body of `reply`, answering at once; the slot [`Server::reply_begin`] armed becomes
    /// final once every part was sent.
    ///
    /// A body short of its declared Content-Length fails with [`Status::Malformed`] and closes
    /// the connection after the bytes already sent.
    pub fn reply_end(&self, mut reply: ReplyStream<'_>) -> Result<()> {
        self.refuse_foreign(reply.identity)?;
        let mut arguments = ucall_server_reply_end_t { server: self.raw, request: &mut reply.handle };
        let status = unsafe { ucall_server_reply_end(&mut arguments) };
        Status::from_raw(status).map_err(|status| fail(status, "the reply could not end"))
    }

    /// Answers `request` 500 at once, as no reply will; a refusal hands it back in [`Refused`].
    pub fn release(&self, request: Request) -> Result<(), Refused> {
        let request = self.refuse_foreign_request(request)?;
        let status = unsafe { ucall_server_release(self.raw, request.handle) };
        Status::from_raw(status).map_err(|status| {
            let error = fail(status, "the request could not be released");
            let refused = matches!(status, Status::Uninitialized | Status::AlreadyExists);
            Refused { error, request: refused.then_some(request) }
        })
    }
}

impl Drop for Server<'_> {
    fn drop(&mut self) {
        unsafe { ucall_server_free(self.raw) }
    }
}

/// Answers how a reply written into `into` went: success while it still sends, else how it ended.
fn sending(into: Pin<&mut Deferred<'_>>) -> Result<()> {
    match into.status() {
        Err(Status::Deferred) => Ok(()),
        _ => into.wait(),
    }
}

/// Counters of one event loop since the server started; divided by `requests`, they price one
/// call.
///
/// Each counter is read on its own, so a snapshot of a running loop is not one instant. Byte
/// counters cover the bytes UCall itself moves, never the kernel's own copies.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct EventLoopStatistics {
    /// Queue polls the loop issued, each taking zero or more completions.
    pub polls: u64,
    /// Queue polls that took no completion.
    pub empty_polls: u64,
    /// System calls: io_uring enters, or other backends' waits, registrations and socket calls.
    pub kernel_enters: u64,
    /// Operations the loop asked of its queue.
    pub submissions: u64,
    /// Results the loop took from its queue, each connection of an accept among them.
    pub completions: u64,
    /// Submission entries io_uring filled and completion entries it reaped; zero elsewhere.
    pub kernel_entries: u64,
    /// Pending operations, or io_uring multishot receives, the queue asked to cancel.
    pub cancellations: u64,
    /// Connections accepted and handed to this loop.
    pub accepts: u64,
    /// HTTP requests parsed and dispatched to an endpoint or an error reply.
    pub requests: u64,
    /// Multishot receives armed again on a socket that already streamed, only on io_uring 7.0.
    pub receive_rearms: u64,
    /// Bytes the kernel reported received on this loop's connections, ciphertext under Noise.
    pub bytes_received: u64,
    /// Bytes the kernel reported sent from this loop's connections, ciphertext under Noise.
    pub bytes_sent: u64,
    /// Bytes UCall copied: receive appends, reply bodies, Noise records and parked receives.
    pub bytes_copied: u64,
    /// Sends that left without copying: reply segments of a page or more, and file windows.
    pub zero_copy_sends: u64,
    /// Zero-copy sends the kernel copied anyway or refused to pin, as loopback always does; a
    /// count, which changes no later send.
    pub zero_copy_fallbacks: u64,
    /// Sends that copied instead of pinning: reply segments shorter than a page, one per send or
    /// several gathered into one, every reply segment to a peer on this host, and every send of a
    /// socket refusing zero-copy, or with no room to track one.
    pub copying_sends: u64,
    /// File reads handed to the kernel to finish later: io_uring, Linux, FreeBSD or macOS AIO, or
    /// overlapped reads.
    pub file_reads_asynchronous: u64,
    /// File reads the loop issued itself and blocked on, as the posix backend and macOS do.
    pub file_reads_blocking: u64,
    /// Bytes the kernel reported read from files into the loop's file windows.
    pub bytes_read: u64,
    /// File reads submitted while an earlier window of the same stream waited to send or sent.
    pub file_window_overlaps: u64,
    /// Lingering closes reset at their deadline because the kernel still held what they sent.
    pub linger_resets: u64,
    /// Requests the loop answered itself with 504 because their holder had not by the reply
    /// deadline.
    pub replies_timed_out: u64,
    /// Passes the loop made over a ready connection, each advancing it as far as it goes.
    pub ready_passes: u64,
    /// Replied exchanges the loop took from its queue to adopt their reply segments.
    pub replied_dequeues: u64,
    /// Requests the loop answered itself with 400, 404, 405, 413, 501, 503 or 505.
    pub refused_requests: u64,
    /// Connections whose Noise handshake failed.
    pub handshake_failures: u64,
    /// Connections whose authenticated peer key the interface's authorizer refused.
    pub authorizer_refusals: u64,
    /// Peers refused while the process was out of descriptors: a 503 in plaintext, a reset under
    /// Noise.
    pub shed_connections: u64,
    /// File windows the queue left unpinned, as it pins none, or the locked-memory cap or a full
    /// table refused; their sends pin or copy on their own.
    pub windows_unpinned: u64,
    /// Received slices of an io_uring pool a connection would have read in place, copied instead
    /// as the pool spared the kernel no buffer to receive into; zero elsewhere.
    pub receive_slices_refused: u64,
    /// Buffers the loop's io_uring receive pool is cut into, each as large as a socket's receive
    /// buffer and at least two; zero elsewhere.
    pub receive_pool_buffers: u64,
    /// Bytes of each buffer of the loop's io_uring receive pool; zero elsewhere.
    pub receive_pool_buffer_bytes: u64,
}

/// When a batch endpoint hands its queue to the handler; zero fields take the defaults of 1
/// request, 32 requests, and 10 milliseconds.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Batching {
    /// Dispatch as soon as this many requests wait.
    pub min_size: usize,
    /// Never hand the handler more than this many requests at once.
    pub max_size: usize,
    /// Dispatch a smaller batch once its oldest request waited this long.
    pub max_latency: Duration,
}

/// Counters of one batch endpoint since registration: how large its batches were, and why each
/// was dispatched.
///
/// Each counter is read on its own, so a snapshot of an endpoint being polled is not one
/// instant. Requests answered by [`Server::stop`] count nowhere.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct BatchEndpointStatistics {
    /// Batches handed to the handler.
    pub batches: u64,
    /// Requests across those batches.
    pub requests: u64,
    /// Batches dispatched on reaching [`Batching::max_size`].
    pub filled_batches: u64,
    /// Batches dispatched on reaching [`Batching::min_size`], below the maximum.
    pub ready_batches: u64,
    /// Batches dispatched below [`Batching::min_size`] once [`Batching::max_latency`] passed.
    pub expired_batches: u64,
}

/// A pooled batch endpoint of the server that registered it, drained by one thread at a time
/// through [`Server::take_pooled_batch`] or [`Server::take_pooled_batches`].
///
/// Requests from every event loop share its queue, so one thread drains what all of them
/// received. The queue, once full, refuses new requests with 503.
///
/// ```
/// use std::time::Duration;
/// use forkunion as fu;
/// use ucall::*;
///
/// let score = |server: &Server<'_>, batch: Batch<'_>| {
///     for request in batch {
///         let score = server.request_body(&request).unwrap_or_default().len().to_string();
///         let _ = server.reply_content(request, HTTPStatus::OK, &[], score.as_bytes());
///     }
/// };
/// let mut server = Server::new(&[Interface::new("127.0.0.1:0")])?;
/// let batching = Batching { min_size: 2, max_size: 2, max_latency: Duration::from_secs(1) };
/// let scores = server.add_http_pooled_batch_endpoint("/score", Verb::Post, batching, &score)?;
/// let address = server.address(0).unwrap().to_owned();
///
/// let mut client = Client::new(ClientOptions { connections: 2, ..Default::default() })?;
/// client.submit(ClientCall::post(format!("http://{address}/score"), b"four".as_slice()), 0)?;
/// client.submit(ClientCall::post(format!("http://{address}/score"), b"seven..".as_slice()), 1)?;
/// let topology = fu::Topology::new()?;
/// let exclusive = fu::CallerExclusivity::Exclusive;
/// let mut pool = fu::ThreadPool::spawn_with_exclusivity(&topology, server.event_loops() + 1, exclusive)?;
/// pool.for_threads(
///     |thread, _| {
///         let _ = match thread {
///             0 => server.take_pooled_batches(scores),
///             _ => server.take_calls(thread - 1),
///         };
///     },
///     |polling| {
///         let mut completed: [Completed; 2] = Default::default();
///         let mut answered = 0;
///         while answered < 2 {
///             match client.take_completed(&mut completed, Duration::from_secs(1)) {
///                 Ok(done) => answered += done.len(),
///                 Err(_) => break,
///             }
///         }
///         server.stop();
///         polling.join();
///     },
/// );
/// let statistics = server.batch_endpoint_statistics(scores)?;
/// assert_eq!((statistics.batches, statistics.requests, statistics.filled_batches), (1, 2, 1));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PooledBatchEndpoint {
    raw: ucall_http_batch_endpoint_t,
    identity: u64,
}

/// A local batch endpoint of the server that registered it, fired by each event loop on its own
/// requests, which only [`Server::batch_endpoint_statistics`] reads.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LocalBatchEndpoint {
    raw: ucall_http_batch_endpoint_t,
    identity: u64,
}

// An endpoint handle is only ever read, through the verbs of the server that checks its identity.
unsafe impl Send for PooledBatchEndpoint {}
unsafe impl Sync for PooledBatchEndpoint {}
unsafe impl Send for LocalBatchEndpoint {}
unsafe impl Sync for LocalBatchEndpoint {}

/// A batch endpoint of either kind, as [`Server::batch_endpoint_statistics`] counts.
#[allow(
    private_interfaces,
    reason = "its method names a handle only this crate spells, so no other type implements it"
)]
pub trait BatchEndpoint: Copy {
    /// The library's endpoint handle with the identity of the server that registered it.
    #[doc(hidden)]
    fn handle(self) -> (ucall_http_batch_endpoint_t, u64);
}

#[allow(private_interfaces, reason = "only this crate's endpoints implement it")]
impl BatchEndpoint for PooledBatchEndpoint {
    fn handle(self) -> (ucall_http_batch_endpoint_t, u64) {
        (self.raw, self.identity)
    }
}

#[allow(private_interfaces, reason = "only this crate's endpoints implement it")]
impl BatchEndpoint for LocalBatchEndpoint {
    fn handle(self) -> (ucall_http_batch_endpoint_t, u64) {
        (self.raw, self.identity)
    }
}

/// The requests of one due batch, from every event loop for a pooled endpoint or from one loop for
/// a local one, taken by value in arrival order by iterating it once.
///
/// It views the library's array for the handler's call alone, so the requests it hands out are
/// the only handles left; one the handler neither answers nor keeps is answered 504 once
/// [`ServerOptions::reply_timeout`] passed.
pub struct Batch<'s> {
    requests: core::slice::Iter<'s, ucall_received_http_request_t>,
    identity: u64,
}

impl Iterator for Batch<'_> {
    type Item = Request;

    fn next(&mut self) -> Option<Request> {
        let handle = *self.requests.next()?;
        Some(Request { handle, identity: self.identity })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.requests.size_hint()
    }
}

impl ExactSizeIterator for Batch<'_> {}

/// Which interface a request arrived on, and who sent it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Peer {
    /// The position of its interface in the slice the server was started with.
    pub network_interface_index: usize,
    /// The client's authenticated Noise static key, zeroed on plaintext interfaces.
    pub static_key: NoiseKey,
    /// The socket address the connection was accepted from.
    pub address: PeerAddress,
}

/// The socket address a peer connected from, as its connection was accepted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PeerAddress {
    /// The queue reported no address the library knows.
    Unknown,
    /// An IPv4 or IPv6 address and port, with the IPv6 scope.
    Ip(SocketAddr),
    /// An AF_UNIX peer, which binds no path.
    Unix,
}

impl PeerAddress {
    fn from_raw(raw: &ucall_peer_address_t) -> PeerAddress {
        match raw.family {
            1 => {
                let octets = [raw.bytes[0], raw.bytes[1], raw.bytes[2], raw.bytes[3]];
                PeerAddress::Ip(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(octets), raw.port)))
            }
            2 => PeerAddress::Ip(SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(raw.bytes), raw.port, 0, raw.scope))),
            3 => PeerAddress::Unix,
            _ => PeerAddress::Unknown,
        }
    }
}

/// A received request: a handle kept anywhere, moved to any thread and dropped freely, which the
/// verbs of its [`Server`] read and answer.
///
/// A reply or [`Server::release`] takes it; one nobody answers is answered 504 by its event loop
/// once [`ServerOptions::reply_timeout`] passed, and when the server stops. A dropped request then
/// holds its slot until the server is freed, and a loop holding too many answers new requests 503.
/// Its reads point into the received bytes, and every verb refuses a request of another server
/// with [`Status::InvalidArgument`] before reading it.
///
/// A read views bytes the server holds, so it outlives neither the request nor its server:
///
/// ```compile_fail,E0505
/// use ucall::*;
///
/// fn read(server: Server<'_>, request: &Request) {
///     let body = server.request_body(request).unwrap();
///     drop(server);
///     assert!(body.is_empty());
/// }
/// ```
#[derive(Debug)]
pub struct Request {
    handle: ucall_received_http_request_t,
    identity: u64,
}

// The library takes a request from any thread, one at a time, and its server checks the identity.
unsafe impl Send for Request {}

/// A failed reply or release, handing its request back unless the call took it, so a refused
/// request still takes another reply.
#[derive(Debug)]
pub struct Refused {
    /// Why the verb failed.
    pub error: Error,
    /// The request, left with the caller, or `None` once the call took it, as a closed connection
    /// does.
    pub request: Option<Request>,
}

impl Refused {
    /// Hands `request` back unless the call took it, which it marks by nulling the handle.
    fn new(error: Error, request: Request) -> Refused {
        Refused { error, request: (!request.handle.is_null()).then_some(request) }
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(formatter)
    }
}

impl std::error::Error for Refused {}

/// Lets `?` pass a refusal on as its error, dropping the request for its loop to answer.
impl From<Refused> for Error {
    fn from(refused: Refused) -> Error {
        refused.error
    }
}

/// A begun reply, from [`Server::reply_begin`], whose body [`Server::reply_append`] extends until
/// [`Server::reply_end`] ends it; the memory and descriptors its parts name stay for `'f`, as long
/// as the slot the begin armed, whose drop waits until the stream is final.
///
/// One dropped unended is cut once no part was appended within [`ServerOptions::reply_timeout`],
/// which finishes its slot with [`Status::Timeout`].
///
/// A file appended to a reply stays open while the slot lives:
///
/// ```compile_fail,E0597
/// use std::os::fd::AsFd;
/// use ucall::*;
///
/// fn send(server: &Server<'_>, request: Request) -> Result<()> {
///     let mut sent = std::pin::pin!(Deferred::new());
///     let mut reply = server.reply_begin(request, HTTPStatus::OK, &[], sent.as_mut())?;
///     {
///         let file = std::fs::File::open("clip.bin").unwrap();
///         let range = FileRange { file: file.as_fd(), offset: 0, length: 0 };
///         server.reply_append(&mut reply, &[ReplyPart::file(range)])?;
///     }
///     server.reply_end(reply)
/// }
/// ```
#[must_use = "a begun reply ends through `Server::reply_end`, or is cut at its deadline"]
pub struct ReplyStream<'f> {
    handle: ucall_received_http_request_t,
    identity: u64,
    // Invariant, so no reply shrinks `'f` below the slot its begin armed.
    parts: PhantomData<fn(&'f ()) -> &'f ()>,
}

// The library takes a reply from any thread, one at a time, and its server checks the identity.
unsafe impl Send for ReplyStream<'_> {}

/// One part of a `multipart/form-data` request body, pointing into the received bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RequestPart<'request> {
    /// The name its `Content-Disposition` gives.
    pub name: &'request [u8],
    /// Its `Content-Type`, empty when absent.
    pub content_type: &'request [u8],
    /// Its payload, undecoded.
    pub data: &'request [u8],
}

/// One part of a reply body: a `ucall_reply_part_t` and nothing else, so a slice of parts is the C
/// array the library reads. Bytes and paths borrow for `'b`, copied before the call returns, and
/// memory and descriptors for `'f`, read until the reply is final.
#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct ReplyPart<'b, 'f> {
    raw: ucall_reply_part_t,
    caller_bytes_and_files: PhantomData<(BytesView<'b>, Descriptor<'f>)>,
}

impl<'b, 'f> ReplyPart<'b, 'f> {
    /// Bytes in memory, copied before the call returns.
    pub fn bytes(bytes: impl Into<BytesView<'b>>) -> Self {
        Self::wrap(ucall_reply_part_bytes_k, ucall_reply_part_data_t { bytes: bytes.into().raw() })
    }

    /// Bytes the event loop sends in place after the call returns, without copying where the
    /// kernel allows, so they stay unchanged until the reply is final; under Noise they are sealed
    /// into the loop's own records before the call returns.
    ///
    /// # Safety
    ///
    /// The borrow ends with `'f`, while the kernel may still read `bytes` until the reply is final,
    /// which only the drop of the [`Deferred`] slot the reply writes its outcome into waits for.
    /// That drop must run: leaking the slot, as through `mem::forget`, lets `bytes` be freed or
    /// changed while the kernel still sends them.
    pub unsafe fn memory(bytes: &'f [u8]) -> Self {
        Self::wrap(ucall_reply_part_memory_k, ucall_reply_part_data_t { memory: view(bytes) })
    }

    /// A range of a regular file opened with `O_DIRECT`, which the event loop reads unbuffered
    /// after the call returns, so it stays open until the reply is final.
    pub fn file(range: FileRange<'f>) -> Self {
        let file = ucall_file_range_t {
            file_descriptor: raw_descriptor(range.file),
            offset: range.offset,
            length: range.length,
        };
        Self::wrap(ucall_reply_part_file_k, ucall_reply_part_data_t { file })
    }

    /// A range of a file the event loop opens beneath one of the interface's
    /// [`Interface::reply_directories`], and closes once it is sent.
    pub fn path(range: PathRange<'b>) -> Self {
        let path = ucall_path_range_t {
            directory_index: range.directory,
            relative_path: range.path.raw(),
            offset: range.offset,
            length: range.length,
        };
        Self::wrap(ucall_reply_part_path_k, ucall_reply_part_data_t { path })
    }

    /// The bytes of a bytes part.
    pub fn as_bytes(&self) -> Option<&'b [u8]> {
        // The kind names the union member the constructor wrote.
        (self.raw.kind == ucall_reply_part_bytes_k).then(|| unsafe { viewed(self.raw.data.bytes) })
    }

    /// The bytes of a memory part.
    pub fn as_memory(&self) -> Option<&'f [u8]> {
        (self.raw.kind == ucall_reply_part_memory_k).then(|| unsafe { viewed(self.raw.data.memory) })
    }

    /// The range of a file part.
    pub fn as_file(&self) -> Option<FileRange<'f>> {
        (self.raw.kind == ucall_reply_part_file_k).then(|| {
            let file = unsafe { self.raw.data.file };
            FileRange {
                file: unsafe { descriptor_from_raw(file.file_descriptor) },
                offset: file.offset,
                length: file.length,
            }
        })
    }

    /// The range of a path part.
    pub fn as_path(&self) -> Option<PathRange<'b>> {
        (self.raw.kind == ucall_reply_part_path_k).then(|| {
            let path = unsafe { self.raw.data.path };
            PathRange {
                directory: path.directory_index,
                path: unsafe { BytesView::from_raw(path.relative_path) },
                offset: path.offset,
                length: path.length,
            }
        })
    }

    fn wrap(kind: ucall_reply_part_kind_t, data: ucall_reply_part_data_t) -> Self {
        ReplyPart { raw: ucall_reply_part_t { kind, data }, caller_bytes_and_files: PhantomData }
    }
}

impl fmt::Debug for ReplyPart<'_, '_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(bytes) = self.as_bytes() {
            formatter.debug_tuple("Bytes").field(&bytes).finish()
        } else if let Some(memory) = self.as_memory() {
            formatter.debug_tuple("Memory").field(&memory).finish()
        } else if let Some(file) = self.as_file() {
            formatter.debug_tuple("File").field(&file).finish()
        } else {
            formatter.debug_tuple("Path").field(&self.as_path()).finish()
        }
    }
}

impl<'b> From<&'b std::io::IoSlice<'_>> for ReplyPart<'b, '_> {
    fn from(slice: &'b std::io::IoSlice<'_>) -> Self {
        ReplyPart::bytes(&**slice)
    }
}

/// A range of the caller's `O_DIRECT` descriptor, which stays the caller's and open until the
/// reply is final.
#[derive(Clone, Copy, Debug)]
pub struct FileRange<'f> {
    /// The open file, which stays the caller's and is never closed by UCall.
    pub file: Descriptor<'f>,
    /// The range's first byte.
    pub offset: u64,
    /// The range's byte count; zero sends through the end of the file.
    pub length: u64,
}

/// A range of a file beneath one of the interface's reply directories.
#[derive(Clone, Copy, Debug)]
pub struct PathRange<'b> {
    /// The position of the directory among the interface's reply directories.
    pub directory: usize,
    /// The file beneath it, relative, copied before the call returns.
    pub path: BytesView<'b>,
    /// The range's first byte.
    pub offset: u64,
    /// The range's byte count; zero sends through the end of the file.
    pub length: u64,
}

/// A pull of a request's next body bytes, from [`Server::request_body_chunk`], awaited or waited
/// for.
///
/// The library writes the bytes and the outcome into it after the pull returns, so it is pinned
/// from its first poll, and dropping a submitted pull that is not final waits for it.
#[must_use = "a body pull does nothing unless awaited or waited for"]
pub struct RequestBodyChunk<'r> {
    server: ucall_server_t,
    request: ucall_received_http_request_t,
    // Holds the request mutably, so no reply or other pull runs while this one is pending.
    pulling: PhantomData<&'r mut Request>,
    // The library writes the view and the outcome through raw pointers until the pull is final.
    data: UnsafeCell<ucall_bytes_view_t>,
    outcome: UnsafeCell<ucall_outcome_t>,
    submitted: bool,
    _pinned: PhantomPinned,
}

// The pull holds its request's only reference, and until it is final only the library writes it.
unsafe impl Send for RequestBodyChunk<'_> {}

impl<'r> RequestBodyChunk<'r> {
    /// Submits the pull once, in place.
    fn submit(&mut self) {
        if self.submitted {
            return;
        }
        self.submitted = true;
        let mut arguments = ucall_server_request_body_chunk_t {
            server: self.server,
            outcome: self.outcome.get(),
            request: self.request,
            data: self.data.get(),
        };
        unsafe { ucall_server_request_body_chunk(&mut arguments) };
    }

    /// Blocks this thread until the bytes arrived, answering what awaiting the pull answers; on
    /// the thread polling the request's loop it waits on itself, so it belongs off that thread.
    pub fn wait(mut self) -> Result<&'r [u8]> {
        // Taken by value, so it was never polled, and it stays in place from here on.
        self.submit();
        unsafe {
            ucall_outcome_wait(self.outcome.get());
            check(*self.outcome.get()).map(|()| viewed(*self.data.get()))
        }
    }
}

impl<'r> Future for RequestBodyChunk<'r> {
    type Output = Result<&'r [u8]>;

    /// Submits the pull on the first poll, then reads its status through `ucall_outcome_status`,
    /// yielding to the executor while the bytes have not arrived.
    fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        // Nothing moves out of the pinned pull, whose fields the library writes in place.
        let pull = unsafe { self.get_unchecked_mut() };
        pull.submit();
        let outcome = pull.outcome.get();
        if unsafe { ucall_outcome_status(outcome) } == ucall_status_deferred_k {
            context.waker().wake_by_ref();
            return Poll::Pending;
        }
        // A final outcome returns from the wait at once, ordering the bytes written before it.
        unsafe {
            ucall_outcome_wait(outcome);
            Poll::Ready(check(*outcome).map(|()| viewed(*pull.data.get())))
        }
    }
}

impl Drop for RequestBodyChunk<'_> {
    fn drop(&mut self) {
        // The library writes a submitted pull's bytes and outcome until it is final.
        if self.submitted {
            unsafe { ucall_outcome_wait(self.outcome.get()) };
        }
    }
}

// region: Tests

#[cfg(test)]
mod tests {
    use core::pin::pin;
    use std::borrow::Cow;
    use std::io::{IoSlice, Read, Write};
    use std::net::{TcpStream, UdpSocket};
    #[cfg(unix)]
    use std::os::fd::AsFd;
    use std::sync::mpsc;
    use std::time::Instant;

    use super::*;
    use crate::client::{Client, ClientCall, ClientCallOptions, ClientOptions, Completed};
    use crate::testing::{
        block_on, client, direct_directory, handing, loopback, next_request, open_direct, pattern, resuming, serving,
        serving_beside,
    };
    use crate::types::{derive_noise_public_key, generate_noise_keypair};

    #[test]
    fn cpu_class_ceiling_caps_rather_than_refuses() {
        let open = |ceiling| {
            let options = ServerOptions { cpu_class_ceiling: Some(ceiling), ..Default::default() };
            Server::with_options(&[loopback(1)], options).unwrap().cpu_class_ceiling()
        };
        let mut capped = false;
        for ceiling in [
            CPUClass::Serial,
            CPUClass::Monoversioned,
            CPUClass::IntelHaswell,
            CPUClass::IntelSkylake,
            CPUClass::IntelIcelake,
            CPUClass::IntelAlder,
            CPUClass::AWSG2,
            CPUClass::AppleM4,
            CPUClass::AWSG5,
            CPUClass::AlibabaC930,
            CPUClass::IBMPower10,
        ] {
            Client::new(ClientOptions { connections: 1, cpu_class_ceiling: Some(ceiling), ..Default::default() })
                .unwrap();
            let picked = open(ceiling);
            // The class a ceiling resolves to is one this machine runs, so it picks itself again.
            assert_eq!(open(picked), picked);
            // No CPU runs two architectures' classes, so another one's ceiling lands on serial.
            capped |= ceiling != CPUClass::Serial && picked == CPUClass::Serial;
        }
        assert!(capped);
    }

    #[test]
    fn get_reads_path_and_query_parameters() {
        let sum = |server: &Server<'_>, request: Request| {
            let number = |name| {
                let text = std::str::from_utf8(server.request_query_parameter(&request, name).ok()?).ok()?;
                text.parse::<u64>().ok()
            };
            let unit = server.request_path_parameter(&request, "unit").unwrap_or_default().to_vec();
            match (number("a"), number("b")) {
                (Some(a), Some(b)) => {
                    let mut body = (a + b).to_string().into_bytes();
                    body.push(b' ');
                    body.extend_from_slice(&unit);
                    body.push(b' ');
                    body.extend_from_slice(server.request_path(&request).unwrap());
                    body.push(b' ');
                    body.extend_from_slice(server.request_query(&request).unwrap());
                    let fields = server.request_fields_count(&request).unwrap();
                    let host = |index| server.request_field(&request, index).is_ok_and(|(name, _)| name == b"host");
                    let hosts = (0..fields).filter(|&index| host(index)).count();
                    body.extend_from_slice(format!(" {hosts}").as_bytes());
                    let _ = server.reply_content(request, HTTPStatus::OK, &["content-type: text/plain".into()], &body);
                }
                _ => {
                    let _ = server.reply_error(request, HTTPStatus::BAD_REQUEST, "a and b must be numbers");
                }
            }
        };
        let mut server = Server::new(&[loopback(1)]).unwrap();
        server.get("/sum/{unit}", &sum).unwrap();
        let address = server.address(0).unwrap().to_owned();
        assert_eq!(server.memory_domain(0), Some(-1));
        serving(&server, || {
            let mut client = client(1);
            let response = client.get(format!("http://{address}/sum/apples?a=2&b=40")).unwrap();
            assert_eq!(response.status_code(), HTTPStatus::OK);
            assert_eq!(response.header("Content-Type"), Some(&b"text/plain"[..]));
            assert_eq!(response.body().unwrap(), b"42 apples /sum/apples a=2&b=40 1");
            assert!(response.fields().any(|field| field == (&b"content-type"[..], &b"text/plain"[..])));
            let refused = client.get(format!("http://{address}/sum/apples?a=2")).unwrap();
            assert_eq!(refused.status_code(), HTTPStatus::BAD_REQUEST);
        });
        assert_eq!(server.event_loop_statistics(0).unwrap().requests, 2);
        let past = server.event_loop_statistics(1).unwrap_err();
        assert_eq!(past.status, Status::InvalidArgument);
    }

    #[test]
    fn verb_sugar_routes_each_verb() {
        let answering = |body: &'static [u8]| {
            move |server: &Server<'_>, request: Request| {
                let _ = server.reply_content(request, HTTPStatus::OK, &[], body);
            }
        };
        let handlers =
            [answering(b"get"), answering(b"post"), answering(b"put"), answering(b"delete"), answering(b"patch")];
        let mut server = Server::new(&[loopback(1)]).unwrap();
        server.get("/verb", &handlers[0]).unwrap();
        server.post("/verb", &handlers[1]).unwrap();
        server.put("/verb", &handlers[2]).unwrap();
        server.delete("/verb", &handlers[3]).unwrap();
        server.patch("/verb", &handlers[4]).unwrap();
        let address = server.address(0).unwrap().to_owned();
        serving(&server, || {
            let mut client = client(1);
            let url = format!("http://{address}/verb");
            for (response, body) in [
                (client.get(url.clone()), "get"),
                (client.post(url.clone(), b"".as_slice()), "post"),
                (client.put(url.clone(), b"".as_slice()), "put"),
                (client.delete(url.clone()), "delete"),
                (client.patch(url.clone(), b"".as_slice()), "patch"),
            ] {
                let response = response.unwrap();
                assert_eq!(response.status_code(), HTTPStatus::OK);
                assert_eq!(response.body().unwrap(), body.as_bytes());
            }
        });
    }

    #[test]
    fn pooled_batches_reply_in_reverse_while_responses_stay_ordered() {
        let (observed, sizes) = mpsc::channel();
        let score = move |server: &Server<'_>, batch: Batch<'_>| {
            observed.send(batch.len()).unwrap();
            let requests: Vec<Request> = batch.collect();
            for request in requests.into_iter().rev() {
                let body = server.request_body(&request).unwrap().to_vec();
                let _ = server.reply_content(request, HTTPStatus::OK, &[], &body);
            }
        };
        let mut server = Server::new(&[loopback(1).pipelined_requests(4)]).unwrap();
        let batching = Batching { min_size: 4, max_size: 4, max_latency: Duration::from_secs(5) };
        let endpoint = server.add_http_pooled_batch_endpoint("/score", Verb::Put, batching, &score).unwrap();
        let address = server.address(0).unwrap().to_owned();
        serving_beside(
            &server,
            |server| assert_eq!(server.take_pooled_batches(endpoint), Ok(())),
            || {
                let mut client =
                    Client::new(ClientOptions { connections: 1, pipelined_calls: 4, calls: 4, ..Default::default() })
                        .unwrap();
                for context in 0..4u64 {
                    // PUT, because a POST never pipelines behind another one.
                    let call = ClientCall {
                        verb: Verb::Put,
                        ..ClientCall::post(format!("http://{address}/score"), vec![b'0' + context as u8])
                    };
                    client.submit(call, context).unwrap();
                }
                let mut completed: [Completed; 4] = Default::default();
                let mut order = Vec::new();
                while order.len() != 4 {
                    for done in client.take_completed(&mut completed, Duration::from_secs(5)).unwrap() {
                        let response = done.response.as_ref().unwrap();
                        assert_eq!(response.body().unwrap(), [b'0' + done.context as u8]);
                        order.push(done.context);
                    }
                }
                assert_eq!(order, [0, 1, 2, 3]);
                // The batch was answered, so the pool thread holds the endpoint.
                let contended = server.take_pooled_batch(endpoint, Duration::ZERO).unwrap_err();
                assert_eq!(contended.status, Status::Contended);
            },
        );
        assert_eq!(sizes.try_iter().collect::<Vec<_>>(), [4]);
        let statistics = server.batch_endpoint_statistics(endpoint).unwrap();
        let expected = BatchEndpointStatistics {
            batches: 1,
            requests: 4,
            filled_batches: 1,
            ready_batches: 0,
            expired_batches: 0,
        };
        assert_eq!(statistics, expected);
    }

    #[test]
    fn local_batches_fire_inside_take_calls() {
        let (observed, sizes) = mpsc::channel();
        let echo = move |server: &Server<'_>, batch: Batch<'_>| {
            observed.send(batch.len()).unwrap();
            for request in batch {
                let body = server.request_body(&request).unwrap().to_vec();
                let _ = server.reply_content(request, HTTPStatus::OK, &[], &body);
            }
        };
        let mut server = Server::new(&[loopback(2)]).unwrap();
        let batching = Batching { min_size: 2, max_size: 2, max_latency: Duration::from_secs(5) };
        let endpoint = server.add_http_local_batch_endpoint("/echo", Verb::Post, batching, &echo).unwrap();
        let address = server.address(0).unwrap().to_owned();
        // Only the loop's own thread polls, so the loop itself fired the batch.
        serving(&server, || {
            let mut client = client(2);
            for context in 0..2u64 {
                let call = ClientCall::post(format!("http://{address}/echo"), vec![b'0' + context as u8]);
                client.submit(call, context).unwrap();
            }
            let mut completed: [Completed; 2] = Default::default();
            let mut answered = 0;
            while answered != 2 {
                for done in client.take_completed(&mut completed, Duration::from_secs(5)).unwrap() {
                    let response = done.response.as_ref().unwrap();
                    assert_eq!(response.body().unwrap(), [b'0' + done.context as u8]);
                    answered += 1;
                }
            }
        });
        assert_eq!(sizes.try_iter().collect::<Vec<_>>(), [2]);
        let expected = BatchEndpointStatistics {
            batches: 1,
            requests: 2,
            filled_batches: 1,
            ready_batches: 0,
            expired_batches: 0,
        };
        assert_eq!(server.batch_endpoint_statistics(endpoint).unwrap(), expected);
    }

    #[test]
    fn request_from_another_server_answers_invalid_argument() {
        let (handler, received) = handing();
        let ignore = |_: &Server<'_>, _: Batch<'_>| {};
        let mut server = Server::new(&[loopback(1)]).unwrap();
        server.get("/held", &handler).unwrap();
        let endpoint =
            server.add_http_pooled_batch_endpoint("/batch", Verb::Post, Batching::default(), &ignore).unwrap();
        let other = Server::new(&[loopback(1)]).unwrap();
        let address = server.address(0).unwrap().to_owned();
        let other = &other;
        serving_beside(
            &server,
            move |server| {
                let mut request = next_request(&received);
                let refused = Some(Status::InvalidArgument);
                let read = other.request_path(&request).err();
                assert_eq!(read.map(|error| error.status), refused);
                let pulled = other.request_body_chunk(&mut request).wait().err();
                assert_eq!(pulled.map(|error| error.status), refused);
                let polled = other.take_pooled_batch(endpoint, Duration::ZERO).err();
                assert_eq!(polled.map(|error| error.status), refused);
                let counted = other.batch_endpoint_statistics(endpoint).err();
                assert_eq!(counted.map(|error| error.status), refused);
                let replied = other.reply_content(request, HTTPStatus::OK, &[], b"foreign").unwrap_err();
                assert_eq!(Some(replied.error.status), refused);
                let request = replied.request.expect("a refused reply hands its request back");
                let mut sent = pin!(Deferred::new());
                let mut reply = server.reply_begin(request, HTTPStatus::OK, &[], sent.as_mut()).unwrap();
                let appended = other.reply_append(&mut reply, &[ReplyPart::bytes(b"foreign")]).err();
                assert_eq!(appended.map(|error| error.status), refused);
                server.reply_append(&mut reply, &[ReplyPart::bytes(b"held")]).unwrap();
                server.reply_end(reply).unwrap();
                sent.wait().unwrap();
            },
            || {
                let response = client(1).get(format!("http://{address}/held")).unwrap();
                assert_eq!(response.body().unwrap(), b"held");
            },
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_listener_echoes() {
        use std::os::unix::net::{UnixListener, UnixStream};

        let path = std::env::temp_dir().join(format!("ucall-echo-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let echo = |server: &Server<'_>, request: Request| {
            let body = match server.request_peer(&request).map(|peer| peer.address) {
                Ok(PeerAddress::Unix) => server.request_body(&request).unwrap().to_vec(),
                _ => b"not unix".to_vec(),
            };
            let _ = server.reply_content(request, HTTPStatus::OK, &[], &body);
        };
        let mut server = Server::new(&[Interface::listening(&listener).connections(4).event_loops(1)]).unwrap();
        server.post("/echo", &echo).unwrap();
        assert_eq!(server.address(0), path.to_str());
        let body = pattern(64 << 10);
        serving(&server, || {
            let mut connection = UnixStream::connect(&path).unwrap();
            let head = format!("POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n", body.len());
            connection.write_all(head.as_bytes()).unwrap();
            connection.write_all(&body).unwrap();
            connection.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut response = Vec::new();
            let mut buffer = [0; 65536];
            while !response.ends_with(&body) {
                let read = connection.read(&mut buffer).unwrap();
                assert_ne!(read, 0, "the server closed after {} bytes", response.len());
                response.extend_from_slice(&buffer[..read]);
            }
            assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
        });
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn peers_report_their_interface_and_noise_key() {
        let (noise_peer_key, _) = generate_noise_keypair().unwrap();
        let (noise_private_key, _) = generate_noise_keypair().unwrap();
        let client_public_key = derive_noise_public_key(&noise_private_key);
        let (recorded, authorized) = mpsc::channel();
        let record = move |key: &NoiseKey| recorded.send(*key).is_ok();
        let admit_all = |_: &NoiseKey| true;
        let report = |server: &Server<'_>, request: Request| {
            let peer = server.request_peer(&request).unwrap();
            let PeerAddress::Ip(address) = peer.address else {
                panic!("a loopback peer reported {:?}", peer.address);
            };
            assert!(address.ip().is_loopback() && address.port() != 0);
            // The server a callback names reads its interfaces from the library, as its owner does.
            assert_eq!((server.event_loops(), server.memory_domain(1)), (1, Some(-1)));
            assert!(server.address(peer.network_interface_index).is_some());
            let mut body = peer.static_key.to_vec();
            body.push(peer.network_interface_index as u8);
            let _ = server.reply_content(request, HTTPStatus::OK, &[], &body);
        };
        let noise =
            loopback(1).security(Security::NoiseXX, noise_peer_key).peer_authorizer(PeerAuthorizer::new(&record));
        let mut server = Server::new(&[loopback(1), noise]).unwrap();
        server.get("/peer", &report).unwrap();
        let plain = server.address(0).unwrap().to_owned();
        let sealed = server.address(1).unwrap().to_owned();
        serving(&server, || {
            let mut client = Client::new(ClientOptions {
                connections: 2,
                noise_private_key: Some(noise_private_key),
                peer_authorizer: Some(PeerAuthorizer::new(&admit_all)),
                ..Default::default()
            })
            .unwrap();
            let response = client.get(format!("http://{plain}/peer")).unwrap();
            assert_eq!(response.body().unwrap(), [[0; 32].as_slice(), &[0]].concat());
            let response = client.get(format!("http+noise://{sealed}/peer")).unwrap();
            let key = authorized.try_recv().expect("the authorizer saw the client's key");
            assert_eq!(key, client_public_key);
            assert_eq!(response.body().unwrap(), [key.as_slice(), &[1]].concat());
        });
    }

    #[test]
    fn unreplied_requests_answer_504_at_the_reply_deadline() {
        let forget = |_: &Server<'_>, _: Request| {};
        let options = ServerOptions { reply_timeout: Duration::from_millis(10), ..Default::default() };
        let mut server = Server::with_options(&[loopback(1)], options).unwrap();
        server.get("/forget", &forget).unwrap();
        let address = server.address(0).unwrap().to_owned();
        serving(&server, || {
            let forgotten = client(1).get(format!("http://{address}/forget")).unwrap();
            assert_eq!(forgotten.status_code(), HTTPStatus::GATEWAY_TIMEOUT);
        });
        assert_eq!(server.event_loop_statistics(0).unwrap().replies_timed_out, 1);
    }

    #[test]
    fn stop_ends_polling_from_another_thread() {
        let ping = |server: &Server<'_>, request: Request| {
            let _ = server.reply_content(request, HTTPStatus::NO_CONTENT, &[], &[]);
        };
        let mut server = Server::new(&[loopback(1)]).unwrap();
        server.get("/ping", &ping).unwrap();
        let address = server.address(0).unwrap().to_owned();
        serving(&server, || {
            // An answered call proves the loop is claimed by its pool thread.
            let pinged = client(1).get(format!("http://{address}/ping")).unwrap();
            assert_eq!(pinged.status_code(), HTTPStatus::NO_CONTENT);
            let contended = server.take_call(0, Duration::ZERO).unwrap_err();
            assert_eq!(contended.status, Status::Contended);
        });
        assert_eq!(server.take_call(0, Duration::ZERO), Ok(Polling::Retired));
        // Registration closed once a loop was polled.
        assert_eq!(server.get("/late", &ping).err().map(|error| error.status), Some(Status::Contended));
    }

    #[test]
    fn reply_vectored_concatenates_bytes_and_paths() {
        let directory = direct_directory("reply-parts");
        let clip = pattern(10_000);
        std::fs::write(directory.path().join("clip.bin"), &clip).unwrap();
        let (handler, received) = handing();
        let interface = loopback(1).reply_directories([directory.path().to_str().unwrap()]);
        let mut server = Server::new(&[interface]).unwrap();
        server.get("/clip", &handler).unwrap();
        let address = server.address(0).unwrap().to_owned();
        serving_beside(
            &server,
            move |server| {
                let parts = [
                    ReplyPart::bytes(b"<"),
                    ReplyPart::path(PathRange { directory: 0, path: b"clip.bin".into(), offset: 1000, length: 5000 }),
                    ReplyPart::bytes(b">"),
                ];
                let mut sent = pin!(Deferred::new());
                server.reply_vectored(next_request(&received), HTTPStatus::OK, &[], &parts, sent.as_mut()).unwrap();
                sent.wait().unwrap();
            },
            || {
                let response = client(1).get(format!("http://{address}/clip")).unwrap();
                let expected = [b"<".as_slice(), &clip[1000..6000], b">"].concat();
                assert_eq!(response.body().unwrap(), expected.as_slice());
            },
        );
    }

    #[test]
    fn path_part_defers_until_sent() {
        let directory = direct_directory("deferred-paths");
        let (handler, received) = handing();
        let interface = loopback(1).reply_directories([directory.path().to_str().unwrap()]);
        let mut server = Server::new(&[interface]).unwrap();
        server.get("/{name}", &handler).unwrap();
        let address = server.address(0).unwrap().to_owned();
        serving_beside(
            &server,
            move |server| {
                let missing =
                    ReplyPart::path(PathRange { directory: 0, path: b"missing.bin".into(), offset: 0, length: 0 });
                let mut sent = pin!(Deferred::new());
                server.reply_vectored(next_request(&received), HTTPStatus::OK, &[], &[missing], sent.as_mut()).unwrap();
                let ended = block_on(sent.as_mut());
                assert_eq!(ended.unwrap_err().status, Status::NotFound);
                // The same slot takes the next reply, which bytes alone make final on return.
                let parts = [ReplyPart::bytes(b"final")];
                server.reply_vectored(next_request(&received), HTTPStatus::OK, &[], &parts, sent.as_mut()).unwrap();
                assert_eq!(sent.status(), Ok(()));
            },
            || {
                let mut client = client(1);
                let missing = client.get(format!("http://{address}/missing")).unwrap();
                assert_eq!(missing.status_code(), HTTPStatus::NOT_FOUND);
                let bytes = client.get(format!("http://{address}/bytes")).unwrap();
                assert_eq!(bytes.body().unwrap(), b"final");
            },
        );
    }

    #[test]
    fn handed_request_replies_from_a_worker() {
        let (handler, received) = handing();
        let mut server = Server::new(&[loopback(1)]).unwrap();
        server.get("/users/{name}", &handler).unwrap();
        let address = server.address(0).unwrap().to_owned();
        serving_beside(
            &server,
            move |server| {
                let request = next_request(&received);
                let name = server.request_path_parameter(&request, "name").unwrap().to_vec();
                let slices = [IoSlice::new(b"Hello, "), IoSlice::new(&name)];
                let parts = slices.each_ref().map(ReplyPart::from);
                let mut sent = pin!(Deferred::new());
                server.reply_vectored(request, HTTPStatus::OK, &[], &parts, sent.as_mut()).unwrap();
                assert_eq!(sent.status(), Ok(()));
                server.release(next_request(&received)).unwrap();
            },
            || {
                let mut client = client(1);
                let replied = client.get(format!("http://{address}/users/ada")).unwrap();
                assert_eq!(replied.body().unwrap(), b"Hello, ada");
                let released = client.get(format!("http://{address}/users/bob")).unwrap();
                assert_eq!(released.status_code(), HTTPStatus::INTERNAL_ERROR);
            },
        );
    }

    #[test]
    #[cfg(unix)]
    fn reply_begin_appends_then_ends() {
        let directory = direct_directory("reply-stream");
        let clip = pattern(8192);
        let path = directory.path().join("clip.bin");
        std::fs::write(&path, &clip).unwrap();
        let file = open_direct(&path);
        let (handler, received) = handing();
        let mut server = Server::new(&[loopback(1)]).unwrap();
        server.get("/stream", &handler).unwrap();
        let address = server.address(0).unwrap().to_owned();
        let file = &file;
        serving_beside(
            &server,
            move |server| {
                let mut ended = pin!(Deferred::new());
                let mut reply =
                    server.reply_begin(next_request(&received), HTTPStatus::OK, &[], ended.as_mut()).unwrap();
                server.reply_append(&mut reply, &[ReplyPart::bytes(b"<")]).unwrap();
                let range = ReplyPart::file(FileRange { file: file.as_fd(), offset: 4096, length: 4096 });
                server.reply_append(&mut reply, &[range, ReplyPart::bytes(b">")]).unwrap();
                server.reply_end(reply).unwrap();
                ended.wait().unwrap();
            },
            || {
                let response = client(1).get(format!("http://{address}/stream")).unwrap();
                let expected = [b"<".as_slice(), &clip[4096..], b">"].concat();
                assert_eq!(response.body().unwrap(), expected.as_slice());
            },
        );
    }

    #[test]
    fn memory_parts_send_in_place_until_final() {
        let (handler, received) = handing();
        let mut server = Server::new(&[loopback(1)]).unwrap();
        server.get("/memory", &handler).unwrap();
        let address = server.address(0).unwrap().to_owned();
        let tensor = pattern(4 << 20);
        let tensor = tensor.as_slice();
        serving_beside(
            &server,
            move |server| {
                // The slot waits for both replies before the tensor is let go.
                let parts = [ReplyPart::bytes(b"<"), unsafe { ReplyPart::memory(tensor) }, ReplyPart::bytes(b">")];
                assert_eq!(parts[1].as_memory(), Some(tensor));
                let mut sent = pin!(Deferred::new());
                server.reply_vectored(next_request(&received), HTTPStatus::OK, &[], &parts, sent.as_mut()).unwrap();
                sent.wait().unwrap();
                let mut reply =
                    server.reply_begin(next_request(&received), HTTPStatus::OK, &[], sent.as_mut()).unwrap();
                let first = [unsafe { ReplyPart::memory(tensor) }, ReplyPart::bytes(b"|")];
                server.reply_append(&mut reply, &first).unwrap();
                // The tensor outweighs what a reading peer takes per round trip, so the next
                // append waits for the socket to take it.
                let tail = [unsafe { ReplyPart::memory(&tensor[..1000]) }];
                while let Err(error) = server.reply_append(&mut reply, &tail) {
                    assert_eq!(error.status, Status::WouldBlock);
                    std::thread::yield_now();
                }
                server.reply_end(reply).unwrap();
                sent.wait().unwrap();
            },
            || {
                let mut client = client(1);
                let whole = client.get(format!("http://{address}/memory")).unwrap();
                assert_eq!(whole.body().unwrap(), [b"<".as_slice(), tensor, b">"].concat().as_slice());
                let streamed = client.get(format!("http://{address}/memory")).unwrap();
                assert_eq!(streamed.body().unwrap(), [tensor, b"|", &tensor[..1000]].concat().as_slice());
            },
        );
    }

    #[test]
    fn reply_vectored_rejects_overflowing_range() {
        let directory = direct_directory("overflowing-range");
        let (handler, received) = handing();
        let interface = loopback(1).reply_directories([directory.path().to_str().unwrap()]);
        let options = ServerOptions { reply_timeout: Duration::from_millis(10), ..Default::default() };
        let mut server = Server::with_options(&[interface], options).unwrap();
        server.get("/clip", &handler).unwrap();
        let address = server.address(0).unwrap().to_owned();
        serving_beside(
            &server,
            move |server| {
                let range = PathRange { directory: 0, path: b"clip.bin".into(), offset: u64::MAX, length: 1 };
                let parts = [ReplyPart::path(range)];
                let refused =
                    server.reply_vectored(next_request(&received), HTTPStatus::OK, &[], &parts, pin!(Deferred::new()));
                assert_eq!(refused.unwrap_err().error.status, Status::InvalidArgument);
            },
            || {
                // The refusal left the request unanswered, so its loop answered it at the deadline.
                let response = client(1).get(format!("http://{address}/clip")).unwrap();
                assert_eq!(response.status_code(), HTTPStatus::GATEWAY_TIMEOUT);
            },
        );
    }

    #[test]
    fn reply_append_takes_per_iteration_strings() {
        let (handler, received) = handing();
        let mut server = Server::new(&[loopback(1)]).unwrap();
        server.get("/rows", &handler).unwrap();
        let address = server.address(0).unwrap().to_owned();
        serving_beside(
            &server,
            move |server| {
                let mut ended = pin!(Deferred::new());
                let mut reply =
                    server.reply_begin(next_request(&received), HTTPStatus::OK, &[], ended.as_mut()).unwrap();
                for row in 0..3 {
                    let text = format!("row {row}\n");
                    server.reply_append(&mut reply, &[ReplyPart::bytes(text.as_bytes())]).unwrap();
                }
                server.reply_end(reply).unwrap();
                ended.wait().unwrap();
            },
            || {
                let response = client(1).get(format!("http://{address}/rows")).unwrap();
                assert_eq!(response.body().unwrap(), b"row 0\nrow 1\nrow 2\n");
            },
        );
    }

    #[test]
    fn dropped_reply_finishes_its_slot_at_the_deadline() {
        let (handler, received) = handing();
        // Long enough for the handed request to begin its reply on a loaded machine.
        let options = ServerOptions { reply_timeout: Duration::from_millis(200), ..Default::default() };
        let mut server = Server::with_options(&[loopback(1)], options).unwrap();
        server.get("/abandoned", &handler).unwrap();
        let address = server.address(0).unwrap().to_owned();
        serving_beside(
            &server,
            move |server| {
                let mut sent = pin!(Deferred::new());
                let mut reply =
                    server.reply_begin(next_request(&received), HTTPStatus::OK, &[], sent.as_mut()).unwrap();
                server.reply_append(&mut reply, &[ReplyPart::bytes(b"partial")]).unwrap();
                drop(reply);
                // No end comes, so the deadline cuts the stream and makes the slot final.
                assert_eq!(sent.wait().unwrap_err().status, Status::Timeout);
            },
            || {
                // The cut stream never completes as the 200 it began.
                let cut = client(1).get(format!("http://{address}/abandoned"));
                assert_ne!(cut.map(|response| response.status_code()).ok(), Some(HTTPStatus::OK));
            },
        );
    }

    #[test]
    fn streamed_body_waits_for_chunks_on_a_worker() {
        let (handler, received) = handing();
        let mut server = Server::new(&[loopback(1)]).unwrap();
        server.add_http_endpoint("/upload", Verb::Post, BodyDelivery::Streamed, &handler).unwrap();
        let address = server.address(0).unwrap().to_owned();
        let body = pattern(4 << 20);
        serving_beside(
            &server,
            move |server| {
                let mut request = next_request(&received);
                let mut pulled = Vec::new();
                loop {
                    let chunk = server.request_body_chunk(&mut request).wait().unwrap();
                    if chunk.is_empty() {
                        break;
                    }
                    pulled.extend_from_slice(chunk);
                }
                let parts = [ReplyPart::bytes(pulled.as_slice())];
                server.reply_vectored(request, HTTPStatus::OK, &[], &parts, pin!(Deferred::new())).unwrap();
            },
            || {
                let response = client(1).post(format!("http://{address}/upload"), body.clone()).unwrap();
                assert_eq!(response.body().unwrap(), body.as_slice());
            },
        );
    }

    #[test]
    fn streamed_body_awaits_chunks_without_parking() {
        let (handler, received) = handing();
        let mut server = Server::new(&[loopback(1)]).unwrap();
        server.add_http_endpoint("/upload", Verb::Post, BodyDelivery::Streamed, &handler).unwrap();
        let address = server.address(0).unwrap().to_owned();
        let body = pattern(4 << 20);
        serving_beside(
            &server,
            move |server| {
                let mut request = next_request(&received);
                let mut pulled = Vec::new();
                loop {
                    let chunk = block_on(server.request_body_chunk(&mut request)).unwrap();
                    if chunk.is_empty() {
                        break;
                    }
                    pulled.extend_from_slice(chunk);
                }
                let parts = [ReplyPart::bytes(pulled.as_slice())];
                server.reply_vectored(request, HTTPStatus::OK, &[], &parts, pin!(Deferred::new())).unwrap();
            },
            || {
                let response = client(1).post(format!("http://{address}/upload"), body.clone()).unwrap();
                assert_eq!(response.body().unwrap(), body.as_slice());
            },
        );
    }

    /// Counts an upload's bytes as they arrive and streams the count back, as the README shows.
    async fn store(server: &Server<'_>, mut upload: Request) -> Result<()> {
        let mut received_bytes = 0;
        loop {
            let chunk = server.request_body_chunk(&mut upload).await?;
            if chunk.is_empty() {
                break;
            }
            received_bytes += chunk.len();
        }
        let total = received_bytes.to_string();
        let mut sent = pin!(Deferred::new());
        let headers = ["content-type: text/plain".into()];
        let mut reply = server.reply_begin(upload, HTTPStatus::OK, &headers, sent.as_mut())?;
        server.reply_append(&mut reply, &[ReplyPart::bytes(total.as_bytes())])?;
        server.reply_end(reply)?;
        sent.await
    }

    #[test]
    fn streamed_upload_awaits_between_polling_rounds() {
        let (handed, uploads) = mpsc::channel::<Request>();
        let hand = move |_: &Server<'_>, request: Request| handed.send(request).unwrap();
        let mut server = Server::new(&[loopback(1)]).unwrap();
        server.add_http_endpoint("/upload", Verb::Post, BodyDelivery::Streamed, &hand).unwrap();
        let address = server.address(0).unwrap().to_owned();
        let body = pattern(1 << 20);
        let response = resuming(&server, uploads, store, || client(1).post(format!("http://{address}/upload"), body));
        assert_eq!(response.unwrap().body().unwrap(), b"1048576");
    }

    #[test]
    fn body_chunk_would_block_inside_a_handler() {
        let upload = |server: &Server<'_>, mut request: Request| {
            let pulled = server.request_body_chunk(&mut request).wait().map(<[u8]>::len);
            let answer = format!("{:?}", pulled.map_err(|error| error.status));
            let parts = [ReplyPart::bytes(answer.as_bytes())];
            // Bytes alone are final on return, so nothing waits on this thread.
            let _ = server.reply_vectored(request, HTTPStatus::OK, &[], &parts, pin!(Deferred::new()));
        };
        let mut server = Server::new(&[loopback(1)]).unwrap();
        server.add_http_endpoint("/upload", Verb::Post, BodyDelivery::Streamed, &upload).unwrap();
        let address = server.address(0).unwrap().to_owned();
        serving(&server, || {
            // Only the head is sent, so the body has no byte decoded when the handler pulls.
            let mut connection = TcpStream::connect(&address).unwrap();
            let head = b"POST /upload HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\n";
            connection.write_all(head).unwrap();
            connection.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut response = Vec::new();
            let mut buffer = [0; 4096];
            while !response.ends_with(b"Err(WouldBlock)") {
                match connection.read(&mut buffer) {
                    Ok(read) if read != 0 => response.extend_from_slice(&buffer[..read]),
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    other => panic!("answered {:?} then {other:?}", String::from_utf8_lossy(&response)),
                }
            }
            assert!(response.starts_with(b"HTTP/1.1 200"));
        });
    }

    #[test]
    fn multipart_parts_read_by_index_and_refuse_one_past_the_last() {
        let form = |server: &Server<'_>, request: Request| {
            let count = server.request_parts_count(&request).unwrap();
            let mut summary = format!("{count};");
            for index in 0..count {
                let part = server.request_part(&request, index).unwrap();
                for field in [part.name, part.content_type, part.data] {
                    summary.push_str(&String::from_utf8_lossy(field));
                    summary.push('=');
                }
                summary.push(';');
            }
            let past = server.request_part(&request, count).map(|_| ()).map_err(|error| error.status);
            summary.push_str(&format!("{past:?}"));
            let _ = server.reply_content(request, HTTPStatus::OK, &[], summary.as_bytes());
        };
        let mut server = Server::new(&[loopback(1)]).unwrap();
        server.post("/form", &form).unwrap();
        let address = server.address(0).unwrap().to_owned();
        let body = concat!(
            "--zz\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Type: text/plain\r\n\r\n",
            "one\r\n--zz\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\ntwo\r\n--zz--\r\n",
        );
        serving(&server, || {
            let form: Cow<'static, [u8]> = b"content-type: multipart/form-data; boundary=zz"[..].into();
            let call = ClientCall {
                headers: vec![form],
                ..ClientCall::post(format!("http://{address}/form"), body.as_bytes())
            };
            let response = client(1).call(call).unwrap();
            let summary = String::from_utf8_lossy(response.body().unwrap()).into_owned();
            assert_eq!(summary, "2;a=text/plain=one=;b==two=;Err(InvalidArgument)");
        });
    }

    #[test]
    fn path_segments_read_by_index_still_escaped_and_without_the_query() {
        let segments = |server: &Server<'_>, request: Request| {
            let count = server.request_path_segments_count(&request).unwrap();
            let mut body = count.to_string().into_bytes();
            for index in 0..count {
                body.push(b'|');
                body.extend_from_slice(server.request_path_segment(&request, index).unwrap());
            }
            if server.request_path_segment(&request, count).is_err() {
                body.extend_from_slice(b"|end");
            }
            let _ = server.reply_content(request, HTTPStatus::OK, &[], &body);
        };
        let mut server = Server::new(&[loopback(1)]).unwrap();
        server.get("/files/{*path}", &segments).unwrap();
        let address = server.address(0).unwrap().to_owned();
        serving(&server, || {
            let url = format!("http://{address}/files/a%20b/c?d=e");
            let response = client(1).get(url).unwrap();
            assert_eq!(response.body().unwrap(), b"3|files|a%20b|c|end");
        });
    }

    #[test]
    fn kk_interface_admits_its_peer_key() {
        let (noise_peer_key, server_public_key) = generate_noise_keypair().unwrap();
        let (noise_private_key, client_public_key) = generate_noise_keypair().unwrap();
        let (stranger_key, _) = generate_noise_keypair().unwrap();
        let sealed = loopback(2).security(Security::NoiseKK, noise_peer_key).noise_peer_key(client_public_key);
        let report = |server: &Server<'_>, request: Request| {
            let key = server.request_peer(&request).unwrap().static_key;
            let _ = server.reply_content(request, HTTPStatus::OK, &[], &key);
        };
        let mut server = Server::new(&[sealed]).unwrap();
        server.get("/peer", &report).unwrap();
        let address = server.address(0).unwrap().to_owned();
        let call = |key| ClientCall {
            options: ClientCallOptions {
                security: Security::NoiseKK,
                noise_private_key: Some(key),
                noise_peer_key: Some(server_public_key),
                ..Default::default()
            },
            ..ClientCall::get(format!("http://{address}/peer"))
        };
        serving(&server, || {
            let admitted = client(1).call(call(noise_private_key)).unwrap();
            assert_eq!(admitted.body().unwrap(), client_public_key.as_slice());
            assert!(client(1).call(call(stranger_key)).is_err());
        });
    }

    #[test]
    fn pre_shared_key_admits_only_its_holders() {
        let (server_private_key, server_public_key) = generate_noise_keypair().unwrap();
        let (client_private_key, _) = generate_noise_keypair().unwrap();
        let (pre_shared_key, other_key) = ([0xA5; 32], [0x5A; 32]);
        let sealed = loopback(2).security(Security::NoiseIK, server_private_key).noise_pre_shared_key(pre_shared_key);
        let answered = core::sync::atomic::AtomicUsize::new(0);
        let pong = |server: &Server<'_>, request: Request| {
            answered.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            let _ = server.reply_content(request, HTTPStatus::OK, &[], b"pong");
        };
        let mut server = Server::new(&[sealed]).unwrap();
        server.get("/ping", &pong).unwrap();
        let address = server.address(0).unwrap().to_owned();
        let call = |key, key_exchange| ClientCall {
            options: ClientCallOptions {
                security: Security::NoiseIK,
                noise_private_key: Some(client_private_key),
                noise_peer_key: Some(server_public_key),
                noise_pre_shared_key: key,
                key_exchange,
                ..Default::default()
            },
            ..ClientCall::get(format!("http://{address}/ping"))
        };
        serving(&server, || {
            let admitted = client(1).call(call(Some(pre_shared_key), KeyExchange::X25519MLKEM768)).unwrap();
            assert_eq!(admitted.body().unwrap(), b"pong");
            for refused in
                [call(Some(other_key), KeyExchange::X25519MLKEM768), call(Some(pre_shared_key), KeyExchange::X25519)]
            {
                assert!(client(1).call(refused).is_err());
            }
            assert_eq!(answered.load(core::sync::atomic::Ordering::Relaxed), 1);
            let plain = ClientCall {
                options: ClientCallOptions { noise_pre_shared_key: Some(pre_shared_key), ..Default::default() },
                ..ClientCall::get(format!("http://{address}/ping"))
            };
            assert_eq!(client(1).call(plain).err().map(|error| error.status), Some(Status::InvalidArgument));
        });
        let plain = loopback(1).noise_pre_shared_key(pre_shared_key);
        assert_eq!(Server::new(&[plain]).err().map(|error| error.status), Some(Status::InvalidArgument));
    }

    #[test]
    fn max_request_bytes_answers_413() {
        let echo = |server: &Server<'_>, request: Request| {
            let body = server.request_body(&request).unwrap().to_vec();
            let _ = server.reply_content(request, HTTPStatus::OK, &[], &body);
        };
        let mut server = Server::new(&[loopback(2).max_request_bytes(1024)]).unwrap();
        server.post("/echo", &echo).unwrap();
        let address = server.address(0).unwrap().to_owned();
        serving(&server, || {
            let url = format!("http://{address}/echo");
            let fitting = client(1).post(url.clone(), vec![b'x'; 64]).unwrap();
            assert_eq!(fitting.status_code(), HTTPStatus::OK);
            let oversized = client(1).post(url, vec![b'x'; 4096]).unwrap();
            assert_eq!(oversized.status_code(), HTTPStatus::PAYLOAD_TOO_LARGE);
        });
    }

    #[test]
    fn metrics_datagram_reaches_a_socket() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        let metrics = Metrics {
            address: socket.local_addr().unwrap().to_string(),
            prefix: "rusty".into(),
            interval: Duration::from_millis(10),
            ..Default::default()
        };
        let options = ServerOptions { metrics: Some(metrics), ..Default::default() };
        let ping = |server: &Server<'_>, request: Request| {
            let _ = server.reply_content(request, HTTPStatus::NO_CONTENT, &[], &[]);
        };
        let mut server = Server::with_options(&[loopback(1)], options).unwrap();
        server.get("/ping", &ping).unwrap();
        let address = server.address(0).unwrap().to_owned();
        serving(&server, || {
            let mut client = client(1);
            let mut datagram = [0; 65536];
            // Each call polls the loop, which sends once the interval passed, and a datagram
            // includes only the counters that moved since the last one.
            let counted = (0..100).any(|_| {
                client.get(format!("http://{address}/ping")).unwrap();
                let length = socket.recv(&mut datagram).unwrap_or(0);
                let text = String::from_utf8_lossy(&datagram[..length]);
                text.contains("rusty.requests:")
            });
            assert!(counted, "no datagram counted the requests");
        });
    }

    #[test]
    fn request_options_timeout_overrides_client() {
        // Nobody answers the held requests, so the stop answers them.
        let (handler, held) = handing();
        let mut server = Server::new(&[loopback(1)]).unwrap();
        server.get("/slow", &handler).unwrap();
        let address = server.address(0).unwrap().to_owned();
        serving(&server, || {
            let mut client = Client::new(ClientOptions {
                connections: 1,
                call_timeout: Duration::from_secs(30),
                ..Default::default()
            })
            .unwrap();
            let call = ClientCall {
                options: ClientCallOptions { timeout: Duration::from_millis(200), ..Default::default() },
                ..ClientCall::get(format!("http://{address}/slow"))
            };
            let started = Instant::now();
            let Err(timed_out) = client.call(call) else {
                panic!("the call was answered past its own timeout");
            };
            assert_eq!(timed_out.status, Status::Timeout);
            assert!(started.elapsed() < Duration::from_secs(10));
            drop(held);
        });
    }
}

// endregion: Tests
