//! UCall's Rust bindings serving the echo and sum workloads, one pool thread per event loop.
//!
//! File: bench/ucall_server.rs
//! Author: Ash Vardanian
//! Date: October 25, 2026

mod arguments;

use forkunion as fu;

use ucall::{BytesView, HTTPStatus, Interface, Request, Server};

fn query_integer(server: &Server<'_>, request: &Request, name: &str) -> Option<i64> {
    std::str::from_utf8(server.request_query_parameter(request, name).ok()?).ok()?.parse().ok()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments = arguments::parse();
    let interface = Interface::new(format!("127.0.0.1:{}", arguments.port)).event_loops(arguments.threads);
    let echo = |server: &Server<'_>, request: Request| {
        // A reply consumes its request, so the body is copied out first.
        let body = server.request_body(&request).unwrap_or_default().to_vec();
        let headers = [BytesView::from("content-type: application/octet-stream")];
        let _ = server.reply_content(request, HTTPStatus::OK, &headers, &body);
    };
    let sum = |server: &Server<'_>, request: Request| {
        let a = query_integer(server, &request, "a");
        let b = query_integer(server, &request, "b");
        let _ = match a.zip(b).and_then(|(a, b)| a.checked_add(b)) {
            Some(sum) => {
                let headers = [BytesView::from("content-type: text/plain")];
                server.reply_content(request, HTTPStatus::OK, &headers, sum.to_string().as_bytes())
            }
            None => server.reply_error(request, HTTPStatus::BAD_REQUEST, "Expected integers a and b\n"),
        };
    };
    let health = |server: &Server<'_>, request: Request| {
        let headers = [BytesView::from("content-type: text/plain")];
        let _ = server.reply_content(request, HTTPStatus::OK, &headers, b"ready\n");
    };
    let mut server = Server::new(&[interface])?;
    server.post("/echo", &echo)?;
    server.get("/sum", &sum)?;
    server.get("/health", &health)?;
    println!("Listening on 127.0.0.1:{} with {} event loops", arguments.port, server.event_loops());
    let topology = fu::Topology::new()?;
    let exclusive = fu::CallerExclusivity::Exclusive;
    let mut pool = fu::ThreadPool::spawn_with_exclusivity(&topology, server.event_loops(), exclusive)?;
    pool.broadcast(|event_loop, _| {
        let _ = server.take_calls(event_loop);
    });
    Ok(())
}
