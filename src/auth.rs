//! Signed relay ticket verification, replay protection, and lock-free pre-auth
//! rate limiting.

use crate::config::{
    decode_base64_flexible, RelayAuthConfig, AUTH_ACK_BAD_FORMAT, AUTH_ACK_BAD_SIGNATURE,
    AUTH_ACK_EXPIRED, AUTH_ACK_OWNER_MISMATCH, AUTH_ACK_REPLAY, AUTH_ACK_SERVER_MISMATCH,
    AUTH_ACK_SID_MISMATCH, AUTH_CLOCK_SKEW_SECS, MAX_AUTH_TOKEN_LEN, MAX_PENDING_AUTH_PER_BUCKET,
    MAX_REPLAY_CACHE_ENTRIES, REPLAY_CACHE_PRUNE_INTERVAL_SECS, SESSION_ID_LEN,
};
use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::Deserialize;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Deserialize)]
struct RelayTicketClaims {
    v: u8,
    iss: String,
    aud: String,
    sub: String,
    sid: String,
    srv: String,
    iat: u64,
    exp: u64,
    jti: String,
    lease: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct VerifiedRelayTicket {
    pub(crate) user_id: String,
    pub(crate) jti: String,
    pub(crate) exp: u64,
    pub(crate) lease: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelayAuthVerifyError {
    BadFormat,
    BadSignature,
    Expired,
    SidMismatch,
    ServerMismatch,
    Replay,
    /// Session already belongs to a different authenticated user_id.
    OwnerMismatch,
}

impl RelayAuthVerifyError {
    pub(crate) fn ack_status(self) -> u8 {
        match self {
            Self::BadFormat => AUTH_ACK_BAD_FORMAT,
            Self::BadSignature => AUTH_ACK_BAD_SIGNATURE,
            Self::Expired => AUTH_ACK_EXPIRED,
            Self::SidMismatch => AUTH_ACK_SID_MISMATCH,
            Self::ServerMismatch => AUTH_ACK_SERVER_MISMATCH,
            Self::Replay => AUTH_ACK_REPLAY,
            Self::OwnerMismatch => AUTH_ACK_OWNER_MISMATCH,
        }
    }
}

pub(crate) fn log_auth_verify_error(
    err: RelayAuthVerifyError,
    client_addr: SocketAddr,
    session_id: [u8; SESSION_ID_LEN],
) {
    match err {
        RelayAuthVerifyError::Replay => {
            log::warn!(
                "Rejected replayed relay ticket from {} for session {:016x}",
                client_addr,
                u64::from_be_bytes(session_id)
            );
        }
        RelayAuthVerifyError::OwnerMismatch => {
            log::warn!(
                "Rejected ticket owner mismatch from {} for session {:016x}",
                client_addr,
                u64::from_be_bytes(session_id)
            );
        }
        _ => {}
    }
}

#[inline]
fn session_id_hex(session_id: [u8; SESSION_ID_LEN]) -> [u8; 16] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 16];
    for (i, &b) in session_id.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0F) as usize];
    }
    out
}

pub(crate) fn verify_relay_ticket(
    token: &str,
    session_id: [u8; SESSION_ID_LEN],
    auth: &RelayAuthConfig,
    now_unix: u64,
) -> Result<VerifiedRelayTicket, RelayAuthVerifyError> {
    if token.is_empty() || token.len() > MAX_AUTH_TOKEN_LEN {
        return Err(RelayAuthVerifyError::BadFormat);
    }

    let (payload_b64, signature_b64) = token
        .split_once('.')
        .ok_or(RelayAuthVerifyError::BadFormat)?;
    let payload = decode_base64_flexible(payload_b64).ok_or(RelayAuthVerifyError::BadFormat)?;
    let signature = decode_base64_flexible(signature_b64).ok_or(RelayAuthVerifyError::BadFormat)?;

    if signature.len() != 64 {
        return Err(RelayAuthVerifyError::BadFormat);
    }

    let public_key = auth
        .public_key
        .as_ref()
        .ok_or(RelayAuthVerifyError::BadFormat)?;
    UnparsedPublicKey::new(&ED25519, public_key.as_slice())
        .verify(&payload, &signature)
        .map_err(|_| RelayAuthVerifyError::BadSignature)?;

    let claims: RelayTicketClaims =
        serde_json::from_slice(&payload).map_err(|_| RelayAuthVerifyError::BadFormat)?;

    if claims.v != 1
        || !claims.lease
        || claims.sub.is_empty()
        || claims.sub.len() > 64
        || claims.jti.is_empty()
        || claims.jti.len() > 128
        || !claims
            .sub
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        || !claims
            .jti
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        || claims.srv.is_empty()
        || claims.srv.len() > 64
        || claims.exp <= claims.iat
        || claims.exp - claims.iat > 900
        || claims.iss != "swifttunnel-web"
        || claims.aud != "swifttunnel-relay"
    {
        return Err(RelayAuthVerifyError::BadFormat);
    }

    let expected_sid = session_id_hex(session_id);
    if claims.sid.as_bytes() != expected_sid {
        return Err(RelayAuthVerifyError::SidMismatch);
    }

    let expected_server = auth
        .server_id
        .as_deref()
        .ok_or(RelayAuthVerifyError::BadFormat)?;
    if claims.srv != expected_server {
        return Err(RelayAuthVerifyError::ServerMismatch);
    }

    if claims.iat > now_unix.saturating_add(AUTH_CLOCK_SKEW_SECS) {
        return Err(RelayAuthVerifyError::BadFormat);
    }
    if now_unix >= claims.exp {
        return Err(RelayAuthVerifyError::Expired);
    }

    Ok(VerifiedRelayTicket {
        user_id: claims.sub,
        jti: claims.jti,
        exp: claims.exp,
        lease: claims.lease,
    })
}

pub(crate) fn verify_relay_ticket_once(
    token: &str,
    session_id: [u8; SESSION_ID_LEN],
    auth: &RelayAuthConfig,
    now_unix: u64,
    replay_cache: &RelayTicketReplayCache,
) -> Result<VerifiedRelayTicket, RelayAuthVerifyError> {
    let ticket = verify_relay_ticket(token, session_id, auth, now_unix)?;
    if !replay_cache.accept_once(&ticket.jti, ticket.exp, now_unix) {
        return Err(RelayAuthVerifyError::Replay);
    }
    Ok(ticket)
}

pub(crate) fn parse_auth_hello_token(
    frame: &[u8],
    len: usize,
) -> Result<&str, RelayAuthVerifyError> {
    if len < SESSION_ID_LEN + 3 {
        return Err(RelayAuthVerifyError::BadFormat);
    }

    let token_len =
        u16::from_be_bytes([frame[SESSION_ID_LEN + 1], frame[SESSION_ID_LEN + 2]]) as usize;
    let payload_start = SESSION_ID_LEN + 3;
    let payload_end = payload_start + token_len;

    if token_len == 0 || token_len > MAX_AUTH_TOKEN_LEN || payload_end != len {
        return Err(RelayAuthVerifyError::BadFormat);
    }

    std::str::from_utf8(&frame[payload_start..payload_end])
        .map_err(|_| RelayAuthVerifyError::BadFormat)
}

/// Bounded single-use `jti` replay cache.
pub(crate) struct RelayTicketReplayCache {
    seen_jti: DashMap<String, u64>,
    last_prune_unix: AtomicU64,
}

impl RelayTicketReplayCache {
    pub(crate) fn new() -> Self {
        Self {
            seen_jti: DashMap::new(),
            last_prune_unix: AtomicU64::new(0),
        }
    }

    pub(crate) fn accept_once(&self, jti: &str, exp: u64, now_unix: u64) -> bool {
        self.prune_if_due(now_unix);

        if self.seen_jti.contains_key(jti) {
            return false;
        }
        if self.seen_jti.len() >= MAX_REPLAY_CACHE_ENTRIES {
            // Force an immediate prune before refusing admission.
            self.prune_now(now_unix);
            if self.seen_jti.len() >= MAX_REPLAY_CACHE_ENTRIES {
                return false;
            }
        }

        match self.seen_jti.entry(jti.to_string()) {
            Entry::Occupied(_) => false,
            Entry::Vacant(entry) => {
                entry.insert(exp);
                true
            }
        }
    }

    pub(crate) fn prune_if_due(&self, now_unix: u64) {
        let last_prune = self.last_prune_unix.load(Ordering::Relaxed);
        if now_unix.saturating_sub(last_prune) < REPLAY_CACHE_PRUNE_INTERVAL_SECS {
            return;
        }
        if self
            .last_prune_unix
            .compare_exchange(last_prune, now_unix, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        self.prune_now(now_unix);
    }

    pub(crate) fn prune_now(&self, now_unix: u64) {
        self.seen_jti
            .retain(|_, seen_exp| now_unix <= seen_exp.saturating_add(AUTH_CLOCK_SKEW_SECS));
    }
}

/// Lock-free, fixed-memory pre-auth rate limiter (32 KiB total).
///
/// Each bucket packs `(window_sec: u32 << 32) | (count: u32)` in an `AtomicU64`.
/// Spoofed source IPs cannot grow memory or allocate mutexes.
pub(crate) struct PendingAuthLimiter {
    hash: RandomState,
    buckets: Box<[AtomicU64]>,
    limit_per_sec: u32,
}

impl PendingAuthLimiter {
    pub(crate) fn new() -> Self {
        Self::with_limit(MAX_PENDING_AUTH_PER_BUCKET)
    }

    fn with_limit(limit_per_sec: u32) -> Self {
        let mut buckets = Vec::with_capacity(4096);
        buckets.resize_with(4096, || AtomicU64::new(0));
        Self {
            hash: RandomState::new(),
            buckets: buckets.into_boxed_slice(),
            limit_per_sec,
        }
    }

    #[inline]
    pub(crate) fn allow(&self, ip: IpAddr, now_sec: u64) -> bool {
        let sec = now_sec as u32;
        let idx = (self.hash.hash_one(ip) as usize) & (self.buckets.len() - 1);
        let bucket = &self.buckets[idx];
        let mut cur = bucket.load(Ordering::Relaxed);
        loop {
            let cur_sec = (cur >> 32) as u32;
            let cur_count = cur as u32;
            let next = if cur_sec != sec {
                ((sec as u64) << 32) | 1
            } else if cur_count >= self.limit_per_sec {
                return false;
            } else {
                ((sec as u64) << 32) | ((cur_count + 1) as u64)
            };
            match bucket.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return true,
                Err(observed) => cur = observed,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{RelayAuthMode, AUTH_HELLO_FRAME_TYPE};
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::net::Ipv4Addr;

    fn test_auth_materials() -> (Ed25519KeyPair, RelayAuthConfig) {
        let seed = [7u8; 32];
        let key_pair = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let pub_key: [u8; 32] = key_pair.public_key().as_ref().try_into().unwrap();
        let auth_config = RelayAuthConfig {
            mode: RelayAuthMode::Required,
            public_key: Some(pub_key),
            server_id: Some("us-east-nj".to_string()),
        };
        (key_pair, auth_config)
    }

    fn make_custom_ticket(key_pair: &Ed25519KeyPair, payload_json: serde_json::Value) -> String {
        let payload_bytes = serde_json::to_vec(&payload_json).unwrap();
        let signature = key_pair.sign(&payload_bytes);
        format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(&payload_bytes),
            URL_SAFE_NO_PAD.encode(signature.as_ref())
        )
    }

    fn make_ticket(
        key_pair: &Ed25519KeyPair,
        sid: &str,
        server: &str,
        iat: u64,
        exp: u64,
    ) -> String {
        make_custom_ticket(
            key_pair,
            serde_json::json!({
                "v": 1,
                "iss": "swifttunnel-web",
                "aud": "swifttunnel-relay",
                "sub": "11111111-1111-1111-1111-111111111111",
                "sid": sid,
                "srv": server,
                "iat": iat,
                "exp": exp,
                "lease": true,
                "jti": "22222222-2222-2222-2222-222222222222",
            }),
        )
    }

    #[test]
    fn pending_limiter_fixed_memory_and_window_recovery() {
        let limiter = PendingAuthLimiter::new();
        for value in 0..100_000u32 {
            let _ = limiter.allow(IpAddr::V4(Ipv4Addr::from(value)), 10);
        }
        assert_eq!(limiter.buckets.len(), 4096);
        let ip: IpAddr = "198.51.100.1".parse().unwrap();
        for _ in 0..MAX_PENDING_AUTH_PER_BUCKET {
            let _ = limiter.allow(ip, 10);
        }
        assert!(!limiter.allow(ip, 10));
        assert!(limiter.allow(ip, 11));
    }

    #[test]
    fn ticket_verification_and_replay_rejection() {
        let (key, auth) = test_auth_materials();
        let sid_bytes = 0x0123_4567_89ab_cdef_u64.to_be_bytes();
        let sid = "0123456789abcdef";
        let now = 1_739_790_000;
        let token = make_ticket(&key, sid, "us-east-nj", now, now + 300);

        let cache = RelayTicketReplayCache::new();
        let ticket = verify_relay_ticket_once(&token, sid_bytes, &auth, now, &cache).unwrap();
        assert_eq!(ticket.user_id, "11111111-1111-1111-1111-111111111111");
        assert_eq!(
            verify_relay_ticket_once(&token, sid_bytes, &auth, now + 1, &cache).unwrap_err(),
            RelayAuthVerifyError::Replay
        );

        // Sid / server / expiry / future iat / tampered signature errors.
        assert_eq!(
            verify_relay_ticket(
                &make_ticket(&key, "ffffffffffffffff", "us-east-nj", now, now + 300),
                sid_bytes,
                &auth,
                now
            )
            .unwrap_err(),
            RelayAuthVerifyError::SidMismatch
        );
        assert_eq!(
            verify_relay_ticket(
                &make_ticket(&key, sid, "tokyo-02", now, now + 300),
                sid_bytes,
                &auth,
                now
            )
            .unwrap_err(),
            RelayAuthVerifyError::ServerMismatch
        );
        assert_eq!(
            verify_relay_ticket(
                &make_ticket(&key, sid, "us-east-nj", now - 600, now - 1),
                sid_bytes,
                &auth,
                now
            )
            .unwrap_err(),
            RelayAuthVerifyError::Expired
        );
        assert_eq!(
            verify_relay_ticket(
                &make_ticket(
                    &key,
                    sid,
                    "us-east-nj",
                    now + AUTH_CLOCK_SKEW_SECS + 1,
                    now + 400
                ),
                sid_bytes,
                &auth,
                now
            )
            .unwrap_err(),
            RelayAuthVerifyError::BadFormat
        );
        // Exact iat boundary passes, exact exp boundary expires.
        assert!(verify_relay_ticket(
            &make_ticket(
                &key,
                sid,
                "us-east-nj",
                now + AUTH_CLOCK_SKEW_SECS,
                now + 330
            ),
            sid_bytes,
            &auth,
            now
        )
        .is_ok());
        assert_eq!(
            verify_relay_ticket(
                &make_ticket(&key, sid, "us-east-nj", now - 300, now),
                sid_bytes,
                &auth,
                now
            )
            .unwrap_err(),
            RelayAuthVerifyError::Expired
        );

        let (payload, sig) = token.split_once('.').unwrap();
        let mut sig_bytes = URL_SAFE_NO_PAD.decode(sig).unwrap();
        sig_bytes[0] ^= 0xAA;
        let tampered = format!("{payload}.{}", URL_SAFE_NO_PAD.encode(sig_bytes));
        assert_eq!(
            verify_relay_ticket(&tampered, sid_bytes, &auth, now).unwrap_err(),
            RelayAuthVerifyError::BadSignature
        );
    }

    #[test]
    fn signed_tickets_require_finite_strict_claims() {
        let (key, auth) = test_auth_materials();
        let sid = 1u64.to_be_bytes();
        let valid = serde_json::json!({
            "v": 1, "iss": "swifttunnel-web", "aud": "swifttunnel-relay",
            "sub": "account", "sid": "0000000000000001", "srv": "us-east-nj",
            "iat": 1000, "exp": 1300, "jti": "request", "lease": true
        });
        for (field, value) in [
            ("v", serde_json::json!(2)),
            ("iss", serde_json::json!("other")),
            ("aud", serde_json::json!("other")),
            ("lease", serde_json::json!(false)),
            ("lease", serde_json::json!("true")),
            ("exp", serde_json::json!(1000)),
            ("exp", serde_json::json!(999)),
            ("exp", serde_json::json!(1901)),
            ("iat", serde_json::json!(1000.5)),
            ("exp", serde_json::json!("1300")),
            ("iat", serde_json::json!(-1)),
            ("sub", serde_json::json!("")),
            ("sub", serde_json::json!("a".repeat(65))),
            ("jti", serde_json::json!("")),
            ("jti", serde_json::json!("b".repeat(129))),
        ] {
            let mut invalid = valid.clone();
            invalid[field] = value;
            assert_eq!(
                verify_relay_ticket(&make_custom_ticket(&key, invalid), sid, &auth, 1000)
                    .unwrap_err(),
                RelayAuthVerifyError::BadFormat,
                "{field}"
            );
        }
        // Duplicate JSON keys fail typed deserialization.
        for field in [
            "v", "iss", "aud", "sub", "sid", "srv", "iat", "exp", "jti", "lease",
        ] {
            let mut raw = serde_json::to_string(&valid).unwrap();
            raw.pop();
            raw.push_str(&format!(",\"{field}\":{}}}", valid[field]));
            let token = format!(
                "{}.{}",
                URL_SAFE_NO_PAD.encode(raw.as_bytes()),
                URL_SAFE_NO_PAD.encode(key.sign(raw.as_bytes()).as_ref())
            );
            assert!(
                verify_relay_ticket(&token, sid, &auth, 1000).is_err(),
                "duplicate {field}"
            );
        }
    }

    #[test]
    fn replay_cache_prunes_after_expiry_and_skew() {
        let cache = RelayTicketReplayCache::new();
        assert!(cache.accept_once("jti-a", 100, 90));
        assert!(!cache.accept_once("jti-a", 100, 91));
        assert!(cache.accept_once("jti-a", 200, 131));
    }

    #[test]
    fn parse_auth_hello_token_validation() {
        let token = "abc.def";
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0u8; SESSION_ID_LEN]);
        frame.push(AUTH_HELLO_FRAME_TYPE);
        frame.extend_from_slice(&(token.len() as u16).to_be_bytes());
        frame.extend_from_slice(token.as_bytes());
        assert_eq!(parse_auth_hello_token(&frame, frame.len()), Ok(token));

        // Trailing bytes rejected.
        let mut extra = frame.clone();
        extra.push(0);
        assert_eq!(
            parse_auth_hello_token(&extra, extra.len()),
            Err(RelayAuthVerifyError::BadFormat)
        );
        // Short frame rejected.
        assert_eq!(
            parse_auth_hello_token(&[0u8; 10], 10),
            Err(RelayAuthVerifyError::BadFormat)
        );
    }
}
