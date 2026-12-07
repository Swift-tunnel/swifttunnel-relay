//! Single-threaded non-blocking `mio` HTTP server for both the public
//! `/health` probe and the authenticated localhost `/v1/*` telemetry API.
//!
//! Replaces three duplicated HTTP parsers and unbounded thread-per-connection
//! spawning (which allowed slowloris / `LimitNPROC` exhaustion on port 8081).
//!
//! Hard limits:
//! - Zero threads spawned per HTTP request (single event-loop thread).
//! - Concurrent connection caps: 128 for public `/health`, 32 for localhost stats.
//! - 5-second per-connection deadline (408 timeout on stats, drop on health).
//! - Constant-time bearer token check via `ring::constant_time`.

use crate::account_budget;
use crate::dest_policy;
use crate::stats::{
    render_config_payload, render_connections_snapshot_payload, render_health_payload,
    render_stats_payload, StatsApiContext,
};
use anyhow::{Context, Result};
use mio::net::{TcpListener, TcpStream};
use mio::{Events, Interest, Poll, Token};
use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_STATS_REQUEST_SIZE: usize = 8192;
const MAX_HEALTH_REQUEST_SIZE: usize = 1024;
const MAX_HEALTH_CONNS: usize = 128;
const MAX_STATS_CONNS: usize = 32;
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(5);
const ACTIVE_POLL_INTERVAL: Duration = Duration::from_millis(250);

const TOKEN_HEALTH_LISTENER: Token = Token(0);
const TOKEN_STATS_LISTENER: Token = Token(1);

#[derive(Clone, Copy, PartialEq, Eq)]
enum ListenerKind {
    Health,
    Stats,
}

enum ConnPhase {
    Reading { buf: Vec<u8> },
    Writing { buf: Vec<u8>, offset: usize },
}

struct HttpConn {
    stream: TcpStream,
    kind: ListenerKind,
    deadline: Instant,
    phase: ConnPhase,
}

/// Bound listeners ready to hand off to the single `mio` HTTP thread.
pub(crate) struct HttpServerHandles {
    health: Option<(TcpListener, SocketAddr)>,
    stats: Option<(TcpListener, SocketAddr, String)>,
}

impl HttpServerHandles {
    pub(crate) fn bind(health_port: u16, stats_port: u16, stats_token: Option<String>) -> Self {
        let health = if health_port != 0 {
            let addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, health_port));
            match TcpListener::bind(addr) {
                Ok(listener) => {
                    let bound = listener.local_addr().unwrap_or(addr);
                    log::info!("Health API listening on {}", bound);
                    Some((listener, bound))
                }
                Err(e) => {
                    log::warn!("Health API unavailable on {}: {}", addr, e);
                    None
                }
            }
        } else {
            log::info!("Health API disabled (RELAY_HEALTH_PORT=0)");
            None
        };

        let stats = if let Some(token) = stats_token {
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, stats_port));
            match TcpListener::bind(addr) {
                Ok(listener) => {
                    let bound = listener.local_addr().unwrap_or(addr);
                    log::info!("Stats API listening on {}", bound);
                    Some((listener, bound, token))
                }
                Err(e) => {
                    log::error!("Failed to bind Stats API on {}: {}", addr, e);
                    None
                }
            }
        } else {
            log::warn!(
                "Local stats API disabled (set RELAY_STATS_TOKEN to enable localhost endpoints)"
            );
            None
        };

        Self { health, stats }
    }

    pub(crate) fn spawn(self, context: Arc<StatsApiContext>) -> Result<()> {
        if self.health.is_none() && self.stats.is_none() {
            return Ok(());
        }
        std::thread::Builder::new()
            .name("relay-http".into())
            .spawn(move || {
                if let Err(e) = run_http_event_loop(self.health, self.stats, context) {
                    log::error!("HTTP server event loop exited: {}", e);
                }
            })
            .context("Failed to spawn HTTP server thread")?;
        Ok(())
    }
}

fn run_http_event_loop(
    mut health: Option<(TcpListener, SocketAddr)>,
    mut stats: Option<(TcpListener, SocketAddr, String)>,
    context: Arc<StatsApiContext>,
) -> Result<()> {
    let mut poll = Poll::new().context("Failed to create HTTP mio Poll")?;
    let mut events = Events::with_capacity(256);

    if let Some((ref mut listener, _)) = health {
        poll.registry()
            .register(listener, TOKEN_HEALTH_LISTENER, Interest::READABLE)
            .context("Failed to register health listener")?;
    }

    let expected_auth = stats.as_ref().map(|(_, _, tok)| format!("Bearer {}", tok));
    if let Some((ref mut listener, _, _)) = stats {
        poll.registry()
            .register(listener, TOKEN_STATS_LISTENER, Interest::READABLE)
            .context("Failed to register stats listener")?;
    }

    let mut conns: HashMap<Token, HttpConn> = HashMap::new();
    let mut next_token_id: usize = 2;
    let mut health_count: usize = 0;
    let mut stats_count: usize = 0;

    loop {
        // Sleep indefinitely when no connections are open (0% idle CPU).
        let timeout = if conns.is_empty() {
            None
        } else {
            Some(ACTIVE_POLL_INTERVAL)
        };
        if let Err(e) = poll.poll(&mut events, timeout) {
            if e.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(e).context("HTTP mio poll failed");
        }

        let now = Instant::now();

        for event in events.iter() {
            let token = event.token();
            if token == TOKEN_HEALTH_LISTENER {
                if let Some((ref listener, _)) = health {
                    accept_batch(
                        listener,
                        ListenerKind::Health,
                        MAX_HEALTH_CONNS,
                        &mut health_count,
                        &mut next_token_id,
                        &mut conns,
                        &poll,
                        now,
                    );
                }
                continue;
            }
            if token == TOKEN_STATS_LISTENER {
                if let Some((ref listener, _, _)) = stats {
                    accept_batch(
                        listener,
                        ListenerKind::Stats,
                        MAX_STATS_CONNS,
                        &mut stats_count,
                        &mut next_token_id,
                        &mut conns,
                        &poll,
                        now,
                    );
                }
                continue;
            }

            let mut close = false;
            if let Some(conn) = conns.get_mut(&token) {
                if event.is_readable() && matches!(conn.phase, ConnPhase::Reading { .. }) {
                    close = drive_read(conn, token, &poll, &context, expected_auth.as_deref(), now);
                }
                if !close && matches!(conn.phase, ConnPhase::Writing { .. }) {
                    close = drive_write(conn);
                }
            }

            if close {
                remove_conn(
                    token,
                    &mut conns,
                    &poll,
                    &mut health_count,
                    &mut stats_count,
                );
            }
        }

        // Expire stalled connections.
        if !conns.is_empty() {
            let now = Instant::now();
            let mut expired = Vec::new();
            for (&token, conn) in conns.iter_mut() {
                if now < conn.deadline {
                    continue;
                }
                match conn.phase {
                    ConnPhase::Reading { .. } if conn.kind == ListenerKind::Stats => {
                        let resp = format_http_response(
                            408,
                            "Request Timeout",
                            "{\"error\":\"request_timeout\"}",
                            false,
                        );
                        conn.phase = ConnPhase::Writing {
                            buf: resp,
                            offset: 0,
                        };
                        conn.deadline = now + Duration::from_secs(1);
                        let _ =
                            poll.registry()
                                .reregister(&mut conn.stream, token, Interest::WRITABLE);
                        if drive_write(conn) {
                            expired.push(token);
                        }
                    }
                    _ => expired.push(token),
                }
            }
            for token in expired {
                remove_conn(
                    token,
                    &mut conns,
                    &poll,
                    &mut health_count,
                    &mut stats_count,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn accept_batch(
    listener: &TcpListener,
    kind: ListenerKind,
    max_conns: usize,
    active_count: &mut usize,
    next_token_id: &mut usize,
    conns: &mut HashMap<Token, HttpConn>,
    poll: &Poll,
    now: Instant,
) {
    loop {
        match listener.accept() {
            Ok((mut stream, _addr)) => {
                if *active_count >= max_conns {
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                }
                let token = allocate_conn_token(next_token_id, conns);
                if poll
                    .registry()
                    .register(&mut stream, token, Interest::READABLE)
                    .is_err()
                {
                    continue;
                }
                *active_count += 1;
                conns.insert(
                    token,
                    HttpConn {
                        stream,
                        kind,
                        deadline: now + HTTP_IO_TIMEOUT,
                        phase: ConnPhase::Reading {
                            buf: Vec::with_capacity(512),
                        },
                    },
                );
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(e) => {
                log::debug!("HTTP accept error: {}", e);
                break;
            }
        }
    }
}

fn allocate_conn_token(next_id: &mut usize, conns: &HashMap<Token, HttpConn>) -> Token {
    loop {
        if *next_id < 2 {
            *next_id = 2;
        }
        let tok = Token(*next_id);
        *next_id = next_id.wrapping_add(1);
        if !conns.contains_key(&tok) {
            return tok;
        }
    }
}

fn remove_conn(
    token: Token,
    conns: &mut HashMap<Token, HttpConn>,
    poll: &Poll,
    health_count: &mut usize,
    stats_count: &mut usize,
) {
    if let Some(mut conn) = conns.remove(&token) {
        let _ = poll.registry().deregister(&mut conn.stream);
        let _ = conn.stream.shutdown(Shutdown::Both);
        match conn.kind {
            ListenerKind::Health => *health_count = health_count.saturating_sub(1),
            ListenerKind::Stats => *stats_count = stats_count.saturating_sub(1),
        }
    }
}

/// Drain readable bytes from `conn`. Returns `true` if the connection should close.
fn drive_read(
    conn: &mut HttpConn,
    token: Token,
    poll: &Poll,
    context: &StatsApiContext,
    expected_auth: Option<&str>,
    now: Instant,
) -> bool {
    let max_size = match conn.kind {
        ListenerKind::Health => MAX_HEALTH_REQUEST_SIZE,
        ListenerKind::Stats => MAX_STATS_REQUEST_SIZE,
    };

    let mut tmp = [0u8; 1024];
    let mut eof = false;
    let mut oversized = false;
    let mut header_end = None;

    if let ConnPhase::Reading { ref mut buf } = conn.phase {
        loop {
            let remaining = max_size.saturating_sub(buf.len());
            if remaining == 0 {
                oversized = true;
                break;
            }
            let cap = remaining.min(tmp.len());
            match conn.stream.read(&mut tmp[..cap]) {
                Ok(0) => {
                    eof = true;
                    break;
                }
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = find_http_header_end(buf) {
                        header_end = Some(pos);
                        break;
                    }
                    if buf.len() >= max_size {
                        oversized = true;
                        break;
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return true,
            }
        }
    }

    let response = if oversized {
        format_http_response(
            431,
            "Request Header Fields Too Large",
            "{\"error\":\"request_too_large\"}",
            false,
        )
    } else if let Some(end) = header_end {
        let ConnPhase::Reading { ref buf } = conn.phase else {
            return true;
        };
        dispatch_http_request(conn.kind, &buf[..end], context, expected_auth)
    } else if eof {
        let ConnPhase::Reading { ref buf } = conn.phase else {
            return true;
        };
        if buf.is_empty() {
            return true;
        }
        format_http_response(
            400,
            "Bad Request",
            "{\"error\":\"incomplete_request_headers\"}",
            false,
        )
    } else {
        return false;
    };

    conn.phase = ConnPhase::Writing {
        buf: response,
        offset: 0,
    };
    conn.deadline = now + HTTP_IO_TIMEOUT;
    let _ = poll
        .registry()
        .reregister(&mut conn.stream, token, Interest::WRITABLE);
    false
}

/// Flush pending response bytes. Returns `true` when finished or on error.
fn drive_write(conn: &mut HttpConn) -> bool {
    let ConnPhase::Writing {
        ref buf,
        ref mut offset,
    } = conn.phase
    else {
        return false;
    };

    while *offset < buf.len() {
        match conn.stream.write(&buf[*offset..]) {
            Ok(0) => return true,
            Ok(n) => *offset += n,
            Err(e) if e.kind() == ErrorKind::WouldBlock => return false,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return true,
        }
    }
    true
}

fn dispatch_http_request(
    kind: ListenerKind,
    header_bytes: &[u8],
    context: &StatsApiContext,
    expected_auth: Option<&str>,
) -> Vec<u8> {
    let request = String::from_utf8_lossy(header_bytes);
    let mut lines = request.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    if method.is_empty() || path.is_empty() {
        return format_http_response(
            400,
            "Bad Request",
            "{\"error\":\"bad_request_line\"}",
            false,
        );
    }

    if kind == ListenerKind::Health {
        if method != "GET" {
            return format_http_response(
                405,
                "Method Not Allowed",
                "{\"error\":\"method_not_allowed\"}",
                true,
            );
        }
        let route = path.split('?').next().unwrap_or(path);
        return if route == "/health" || route == "/health/" {
            format_http_response(200, "OK", &render_health_payload(context), true)
        } else {
            format_http_response(404, "Not Found", "{\"error\":\"not found\"}", true)
        };
    }

    // Authenticated localhost stats API.
    let mut auth_header: Option<&str> = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("authorization") {
                auth_header = Some(value.trim());
            }
        }
    }

    if method != "GET" {
        return format_http_response(
            405,
            "Method Not Allowed",
            "{\"error\":\"method_not_allowed\"}",
            false,
        );
    }

    let authorized = match (auth_header, expected_auth) {
        (Some(provided), Some(expected)) => {
            constant_time_eq(provided.as_bytes(), expected.as_bytes())
        }
        _ => false,
    };
    if !authorized {
        return format_http_response(401, "Unauthorized", "{\"error\":\"unauthorized\"}", false);
    }

    match path {
        "/v1/account-budgets" => {
            format_http_response(200, "OK", &account_budget::snapshot(), false)
        }
        "/v1/dest-policy" => format_http_response(200, "OK", &dest_policy::snapshot(), false),
        "/v1/stats" => format_http_response(200, "OK", &render_stats_payload(context), false),
        "/v1/connections" => format_http_response(
            200,
            "OK",
            &render_connections_snapshot_payload(context),
            false,
        ),
        "/v1/config" => format_http_response(200, "OK", &render_config_payload(context), false),
        _ => format_http_response(404, "Not Found", "{\"error\":\"not_found\"}", false),
    }
}

fn format_http_response(
    status_code: u16,
    status_text: &str,
    body: &str,
    no_store: bool,
) -> Vec<u8> {
    if no_store {
        format!(
            "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
            status_code,
            status_text,
            body.len(),
            body
        )
        .into_bytes()
    } else {
        format!(
            "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            status_code,
            status_text,
            body.len(),
            body
        )
        .into_bytes()
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

pub(crate) fn find_http_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|i| i + 4)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::test_runtime_config;
    use crate::stats::Stats;
    use dashmap::DashMap;

    fn start_test_http(token: &str) -> (SocketAddr, SocketAddr, Arc<StatsApiContext>) {
        let ctx = StatsApiContext::new(
            Arc::new(DashMap::new()),
            Arc::new(Stats::new()),
            test_runtime_config(),
            Instant::now(),
        );
        let h_listener = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let h_addr = h_listener.local_addr().unwrap();
        let s_listener = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let s_addr = s_listener.local_addr().unwrap();
        let handles = HttpServerHandles {
            health: Some((h_listener, h_addr)),
            stats: Some((s_listener, s_addr, token.to_string())),
        };
        handles.spawn(Arc::clone(&ctx)).unwrap();
        (h_addr, s_addr, ctx)
    }

    fn raw_exchange(addr: SocketAddr, req: &[u8]) -> String {
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let _ = s.write_all(req);
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }

    #[test]
    fn real_mio_http_server_handles_health_and_stats_routes() {
        let (health_addr, stats_addr, _ctx) = start_test_http("secret-token");

        // Health endpoint: 200 on /health and /health?t=1, 404 on others, 405 on POST.
        let r = raw_exchange(
            health_addr,
            b"GET /health?t=123 HTTP/1.1\r\nHost: x\r\n\r\n",
        );
        assert!(r.contains("HTTP/1.1 200 OK"), "{r}");
        assert!(r.contains("\"status\":\"ok\""), "{r}");
        assert!(r.contains("Cache-Control: no-store"), "{r}");

        let r = raw_exchange(health_addr, b"GET /healthcheck HTTP/1.1\r\n\r\n");
        assert!(r.contains("HTTP/1.1 404 Not Found"), "{r}");

        let r = raw_exchange(health_addr, b"POST /health HTTP/1.1\r\n\r\n");
        assert!(r.contains("HTTP/1.1 405 Method Not Allowed"), "{r}");

        // Stats endpoints: auth required, constant-time token check.
        let r = raw_exchange(stats_addr, b"GET /v1/stats HTTP/1.1\r\n\r\n");
        assert!(r.contains("HTTP/1.1 401 Unauthorized"));

        let r = raw_exchange(
            stats_addr,
            b"GET /v1/stats HTTP/1.1\r\nAuthorization: Bearer wrong\r\n\r\n",
        );
        assert!(r.contains("HTTP/1.1 401 Unauthorized"));

        for path in [
            "/v1/stats",
            "/v1/config",
            "/v1/connections",
            "/v1/dest-policy",
            "/v1/account-budgets",
        ] {
            let req = format!("GET {path} HTTP/1.1\r\nAuthorization: Bearer secret-token\r\n\r\n");
            let r = raw_exchange(stats_addr, req.as_bytes());
            assert!(r.contains("HTTP/1.1 200 OK"), "{path}: {r}");
        }

        let r = raw_exchange(
            stats_addr,
            b"POST /v1/stats HTTP/1.1\r\nAuthorization: Bearer secret-token\r\n\r\n",
        );
        assert!(r.contains("HTTP/1.1 405 Method Not Allowed"));

        let r = raw_exchange(
            stats_addr,
            b"GET /v1/nope HTTP/1.1\r\nAuthorization: Bearer secret-token\r\n\r\n",
        );
        assert!(r.contains("HTTP/1.1 404 Not Found"));

        // Oversized header returns 431 cleanly on Windows and Linux.
        let head = "GET /v1/stats HTTP/1.1\r\nX-Pad: ";
        let pad = MAX_STATS_REQUEST_SIZE - head.len() - 2;
        let big = format!("{head}{}\r\n", "A".repeat(pad));
        assert_eq!(big.len(), MAX_STATS_REQUEST_SIZE);
        let r = raw_exchange(stats_addr, big.as_bytes());
        assert!(r.contains("431"), "{r}");

        // Empty close returns cleanly without response.
        let mut empty = std::net::TcpStream::connect(stats_addr).unwrap();
        empty.shutdown(Shutdown::Write).unwrap();
        let mut buf = String::new();
        let _ = empty.read_to_string(&mut buf);
        assert!(buf.is_empty());
    }

    #[test]
    fn find_header_end_edge_cases() {
        assert_eq!(find_http_header_end(b"GET / HTTP/1.1\r\n\r\n"), Some(18));
        assert_eq!(find_http_header_end(b"GET / HTTP/1.1\r\n"), None);
        assert_eq!(find_http_header_end(b""), None);
    }
}
