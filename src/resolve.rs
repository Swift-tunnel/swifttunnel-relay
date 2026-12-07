//! Bounded, cached, censorship-resistant Roblox DNS resolver (`0xA6`/`0xA7`).
//!
//! Improvements over the previous unbounded `tokio::spawn` implementation:
//! - In-memory 60-second TTL cache (capped at 512 hostnames) serves repeated
//!   `clientsettings.roblox.com` lookups in microseconds with zero DNS traffic.
//! - Fixed worker pool (2 OS threads) + bounded 256-entry request queue prevents
//!   authenticated clients from exhausting threads or flooding upstream DNS.
//! - Responses go back through the datapath's unified control TX channel so
//!   there is no blocking `send_to` from worker threads and stats stay accurate.

use crate::config::{RESOLVE_RESPONSE_FRAME_TYPE, SESSION_ID_LEN};
use crossbeam_channel::{Receiver, Sender};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const RESOLVE_MAX_HOSTS_PER_REQUEST: usize = 16;
const RESOLVE_MAX_HOSTNAME_LEN: usize = 64;
const RESOLVE_MAX_IPS_PER_HOST: usize = 4;

const RESOLVE_CACHE_TTL: Duration = Duration::from_secs(60);
const RESOLVE_CACHE_MAX_ENTRIES: usize = 512;
const RESOLVE_QUEUE_CAP: usize = 256;
const RESOLVE_WORKERS: usize = 2;

/// Roblox-owned hostname allowlist so the resolve frame never turns the relay
/// into an open resolver.
pub(crate) fn is_resolvable_roblox_host(host: &str) -> bool {
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > RESOLVE_MAX_HOSTNAME_LEN {
        return false;
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return false;
    }
    let h = trimmed.to_ascii_lowercase();
    h == "roblox.com"
        || h.ends_with(".roblox.com")
        || h.ends_with(".rbxcdn.com")
        || h.ends_with(".arkoselabs.com")
}

/// Parse a `0xA6` resolve request. Non-Roblox hostnames are silently ignored.
pub(crate) fn parse_resolve_request(frame: &[u8], len: usize) -> Option<(u16, Vec<String>)> {
    let header = SESSION_ID_LEN + 1;
    if len < header + 3 {
        return None;
    }
    let request_id = u16::from_be_bytes([frame[header], frame[header + 1]]);
    let host_count = frame[header + 2] as usize;
    if host_count > RESOLVE_MAX_HOSTS_PER_REQUEST {
        return None;
    }
    let mut hosts = Vec::with_capacity(host_count);
    let mut off = header + 3;
    for _ in 0..host_count {
        if off >= len {
            return None;
        }
        let hlen = frame[off] as usize;
        off += 1;
        if hlen == 0 || hlen > RESOLVE_MAX_HOSTNAME_LEN || off + hlen > len {
            return None;
        }
        let host = std::str::from_utf8(&frame[off..off + hlen])
            .ok()?
            .to_string();
        off += hlen;
        if is_resolvable_roblox_host(&host) {
            hosts.push(host);
        }
    }
    Some((request_id, hosts))
}

/// Build a `0xA7` resolve response frame.
pub(crate) fn build_resolve_response(
    session_id: &[u8; SESSION_ID_LEN],
    request_id: u16,
    answers: &[(String, Vec<Ipv4Addr>)],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(session_id);
    out.push(RESOLVE_RESPONSE_FRAME_TYPE);
    out.extend_from_slice(&request_id.to_be_bytes());
    let answer_count = answers.len().min(u8::MAX as usize);
    out.push(answer_count as u8);
    for (host, ips) in answers.iter().take(answer_count) {
        let hbytes = host.as_bytes();
        let hlen = hbytes.len().min(RESOLVE_MAX_HOSTNAME_LEN);
        out.push(hlen as u8);
        out.extend_from_slice(&hbytes[..hlen]);
        let ip_count = ips.len().min(RESOLVE_MAX_IPS_PER_HOST);
        out.push(ip_count as u8);
        for ip in ips.iter().take(ip_count) {
            out.extend_from_slice(&ip.octets());
        }
    }
    out
}

pub(crate) struct ResolveJob {
    pub(crate) session_id: [u8; SESSION_ID_LEN],
    pub(crate) client_addr: SocketAddr,
    pub(crate) request_id: u16,
    pub(crate) hosts: Vec<String>,
}

type CacheMap = HashMap<String, (Instant, Vec<Ipv4Addr>)>;

/// Bounded asynchronous DNS resolver with TTL caching.
#[derive(Clone)]
pub(crate) struct RobloxResolver {
    tx: Sender<ResolveJob>,
    cache: Arc<Mutex<CacheMap>>,
}

impl RobloxResolver {
    /// Start the bounded worker pool. `send_reply` receives completed `0xA7`
    /// frames to enqueue on the datapath's control TX channel.
    pub(crate) fn start<F>(send_reply: F) -> Self
    where
        F: Fn(SocketAddr, [u8; SESSION_ID_LEN], Vec<u8>) + Send + Sync + 'static,
    {
        let (tx, rx) = crossbeam_channel::bounded::<ResolveJob>(RESOLVE_QUEUE_CAP);
        let cache: Arc<Mutex<CacheMap>> = Arc::new(Mutex::new(HashMap::new()));
        let send_reply = Arc::new(send_reply);

        for worker_id in 0..RESOLVE_WORKERS {
            let rx: Receiver<ResolveJob> = rx.clone();
            let cache = Arc::clone(&cache);
            let send_reply = Arc::clone(&send_reply);
            std::thread::Builder::new()
                .name(format!("relay-dns-{}", worker_id))
                .spawn(move || {
                    while let Ok(job) = rx.recv() {
                        let mut answers = Vec::with_capacity(job.hosts.len());
                        for host in job.hosts {
                            let ips = resolve_with_cache(&cache, &host);
                            if !ips.is_empty() {
                                answers.push((host, ips));
                            }
                        }
                        let response =
                            build_resolve_response(&job.session_id, job.request_id, &answers);
                        send_reply(job.client_addr, job.session_id, response);
                    }
                })
                .expect("failed to spawn relay DNS worker");
        }

        Self { tx, cache }
    }

    /// Try to answer entirely from the in-memory TTL cache without queueing.
    pub(crate) fn try_cached_answers(
        &self,
        hosts: &[String],
    ) -> Option<Vec<(String, Vec<Ipv4Addr>)>> {
        let now = Instant::now();
        let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        let mut answers = Vec::with_capacity(hosts.len());
        for host in hosts {
            let key = host.trim_end_matches('.').to_ascii_lowercase();
            let (expires_at, ips) = cache.get(&key)?;
            if *expires_at <= now {
                return None;
            }
            if !ips.is_empty() {
                answers.push((host.clone(), ips.clone()));
            }
        }
        Some(answers)
    }

    /// Queue a resolve job (non-blocking). Returns `false` if the bounded queue is full.
    pub(crate) fn enqueue(&self, job: ResolveJob) -> bool {
        self.tx.try_send(job).is_ok()
    }
}

fn resolve_with_cache(cache: &Mutex<CacheMap>, host: &str) -> Vec<Ipv4Addr> {
    let key = host.trim_end_matches('.').to_ascii_lowercase();
    let now = Instant::now();
    {
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((expires_at, ips)) = guard.get(&key) {
            if *expires_at > now {
                return ips.clone();
            }
        }
    }

    let ips = resolve_host_blocking(&key);
    let expires_at = Instant::now() + RESOLVE_CACHE_TTL;
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= RESOLVE_CACHE_MAX_ENTRIES {
        let prune_now = Instant::now();
        guard.retain(|_, (exp, _)| *exp > prune_now);
        if guard.len() >= RESOLVE_CACHE_MAX_ENTRIES {
            // Drop one arbitrary stale/old entry so the cache never exceeds cap.
            if let Some(evict_key) = guard
                .iter()
                .min_by_key(|(_, (exp, _))| *exp)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&evict_key);
            }
        }
    }
    guard.insert(key, (expires_at, ips.clone()));
    ips
}

fn resolve_host_blocking(host: &str) -> Vec<Ipv4Addr> {
    match (host, 443u16).to_socket_addrs() {
        Ok(addrs) => {
            let mut ips: Vec<Ipv4Addr> = addrs
                .filter_map(|a| match a.ip() {
                    IpAddr::V4(v4) => Some(v4),
                    IpAddr::V6(_) => None,
                })
                .collect();
            ips.dedup();
            ips.truncate(RESOLVE_MAX_IPS_PER_HOST);
            ips
        }
        Err(_) => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RESOLVE_REQUEST_FRAME_TYPE;

    fn build_req(session_id: &[u8; SESSION_ID_LEN], request_id: u16, hosts: &[&str]) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(session_id);
        f.push(RESOLVE_REQUEST_FRAME_TYPE);
        f.extend_from_slice(&request_id.to_be_bytes());
        f.push(hosts.len() as u8);
        for h in hosts {
            f.push(h.len() as u8);
            f.extend_from_slice(h.as_bytes());
        }
        f
    }

    #[test]
    fn allowlist_only_accepts_roblox_hosts() {
        assert!(is_resolvable_roblox_host("roblox.com"));
        assert!(is_resolvable_roblox_host("clientsettings.roblox.com"));
        assert!(is_resolvable_roblox_host("c3.rbxcdn.com"));
        assert!(is_resolvable_roblox_host("roblox-api.arkoselabs.com"));
        assert!(is_resolvable_roblox_host("WWW.ROBLOX.COM"));
        assert!(!is_resolvable_roblox_host("evil.com"));
        assert!(!is_resolvable_roblox_host("roblox.com.evil.test"));
        assert!(!is_resolvable_roblox_host("notroblox.com"));
        assert!(!is_resolvable_roblox_host("bad host.roblox.com"));
    }

    #[test]
    fn parse_and_build_roundtrip() {
        let sid = [9u8; SESSION_ID_LEN];
        let frame = build_req(
            &sid,
            0x1234,
            &["clientsettings.roblox.com", "evil.com", "c0.rbxcdn.com"],
        );
        let (req_id, hosts) = parse_resolve_request(&frame, frame.len()).unwrap();
        assert_eq!(req_id, 0x1234);
        assert_eq!(hosts, vec!["clientsettings.roblox.com", "c0.rbxcdn.com"]);

        let truncated = &frame[..frame.len() - 5];
        assert!(parse_resolve_request(truncated, truncated.len()).is_none());

        let answers = vec![(
            "clientsettings.roblox.com".to_string(),
            vec![Ipv4Addr::new(1, 2, 3, 4), Ipv4Addr::new(5, 6, 7, 8)],
        )];
        let resp = build_resolve_response(&sid, 0xBEEF, &answers);
        assert_eq!(&resp[..SESSION_ID_LEN], &sid);
        assert_eq!(resp[SESSION_ID_LEN], RESOLVE_RESPONSE_FRAME_TYPE);
        assert_eq!(
            u16::from_be_bytes([resp[SESSION_ID_LEN + 1], resp[SESSION_ID_LEN + 2]]),
            0xBEEF
        );
        assert_eq!(resp[SESSION_ID_LEN + 3], 1);
    }
}
