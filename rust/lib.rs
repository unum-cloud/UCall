//! UCall - HTTP and Noise clients and servers with capability-specialized I/O backends.
//!
//! The crate starts no threads: the application's own pool threads drive every event loop with
//! [`Server::take_calls`], every pooled batch endpoint with [`Server::take_pooled_batches`], and
//! each client on its own thread with [`Client::take_completed`].
//!
//! ```
//! use forkunion as fu;
//! use ucall::*;
//!
//! let greet = |server: &Server<'_>, request: Request| {
//!     let name = server.request_path_parameter(&request, "name").unwrap_or_default();
//!     let greeting = [b"Hello, ", name].concat();
//!     let _ = server.reply_content(request, HTTPStatus::OK, &["content-type: text/plain".into()], &greeting);
//! };
//! let mut server = Server::new(&[Interface::new("127.0.0.1:0")])?;
//! server.get("/hello/{name}", &greet)?;
//! let address = server.address(0).unwrap().to_owned();
//!
//! let mut client = Client::new(ClientOptions { connections: 1, ..Default::default() })?;
//! let topology = fu::Topology::new()?;
//! let exclusive = fu::CallerExclusivity::Exclusive;
//! let mut pool = fu::ThreadPool::spawn_with_exclusivity(&topology, server.event_loops(), exclusive)?;
//! let response = pool.for_threads(
//!     |event_loop, _| {
//!         let _ = server.take_calls(event_loop);
//!     },
//!     |polling| {
//!         let response = client.get(format!("http://{address}/hello/world"));
//!         server.stop();
//!         polling.join();
//!         response
//!     },
//! );
//! assert_eq!(response?.body()?, b"Hello, world");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! File: rust/lib.rs
//! Author: Ash Vardanian
//! Date: October 25, 2026

// Acronyms keep their capitals, as in `CPUClass` and `HTTPStatus`.
#![allow(clippy::upper_case_acronyms)]
#![warn(missing_docs)]

mod client;
mod server;
mod types;

#[cfg(test)]
mod testing;

pub use client::{Client, ClientCall, ClientCallOptions, ClientOptions, Completed, Response, ResponseBodyChunk};
pub use server::{
    Batch, BatchEndpoint, BatchEndpointStatistics, Batching, EventLoopStatistics, FileRange, Interface,
    LocalBatchEndpoint, Metrics, PathRange, Peer, PeerAddress, Polling, PooledBatchEndpoint, Refused, ReplyPart,
    ReplyStream, Request, RequestBodyChunk, RequestPart, SendPolicy, Server, ServerOptions,
};
#[cfg(windows)]
pub use types::CrtDescriptor;
pub use types::{
    Backend, BodyDelivery, BytesView, CPUClass, Deferred, Descriptor, Error, HTTPStatus, KeyExchange, Log, LogFormat,
    LogLevel, NoiseKey, PeerAuthorizer, PercentMode, Result, Security, Status, Verb, decode_percent,
    derive_noise_public_key, generate_noise_keypair, version,
};
