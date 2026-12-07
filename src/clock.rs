//! Low-overhead monotonic and wall-clock timekeeping.
//!
//! On Linux, `CLOCK_REALTIME_COARSE` and `CLOCK_MONOTONIC_COARSE` resolve in
//! vDSO (~3 ns, zero syscalls, ~4 ms kernel tick). On other platforms, a
//! cached atomic clock is updated by the maintenance loop so hot-path packet
//! processing pays a single relaxed atomic load instead of OS clock syscalls.
//! Before the background ticker starts (for example in unit tests), reads fall
//! back directly to `SystemTime` / `Instant`.

#[cfg(not(target_os = "linux"))]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static MONO_START: OnceLock<Instant> = OnceLock::new();
#[cfg(not(target_os = "linux"))]
static COARSE_ACTIVE: AtomicBool = AtomicBool::new(false);
#[cfg(not(target_os = "linux"))]
static COARSE_UNIX_SECS: AtomicU64 = AtomicU64::new(0);
#[cfg(not(target_os = "linux"))]
static COARSE_MONO_MS: AtomicU64 = AtomicU64::new(0);

#[inline]
fn start_instant() -> Instant {
    *MONO_START.get_or_init(Instant::now)
}

#[inline]
fn exact_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

/// Exact monotonic milliseconds since process start.
/// Used for `0xA3`/`0xA4` RTT ping/pong frames where full ms precision matters.
#[inline]
pub(crate) fn exact_mono_ms() -> u64 {
    start_instant().elapsed().as_millis() as u64
}

/// Refresh cached coarse timestamps. Called by the maintenance loop on
/// non-Linux platforms (no-op on Linux, where `CLOCK_*_COARSE` runs in vDSO).
pub(crate) fn refresh_coarse() {
    #[cfg(not(target_os = "linux"))]
    {
        COARSE_UNIX_SECS.store(exact_unix_secs(), Ordering::Relaxed);
        COARSE_MONO_MS.store(exact_mono_ms(), Ordering::Relaxed);
        COARSE_ACTIVE.store(true, Ordering::Release);
    }
}

/// Fast coarse Unix timestamp in seconds.
#[inline]
pub(crate) fn unix_timestamp_secs() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
        // Safety: `ts` is a valid writable `libc::timespec`.
        if unsafe { libc::clock_gettime(libc::CLOCK_REALTIME_COARSE, &mut ts) } == 0
            && ts.tv_sec >= 0
        {
            return ts.tv_sec as u64;
        }
        exact_unix_secs()
    }

    #[cfg(not(target_os = "linux"))]
    {
        if COARSE_ACTIVE.load(Ordering::Acquire) {
            COARSE_UNIX_SECS.load(Ordering::Relaxed)
        } else {
            exact_unix_secs()
        }
    }
}

/// Fast coarse monotonic milliseconds since process start.
#[inline]
pub(crate) fn mono_timestamp_ms() -> u64 {
    #[cfg(target_os = "linux")]
    {
        static LINUX_BASE_MS: OnceLock<u64> = OnceLock::new();
        let raw_ms = || {
            let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
            // Safety: `ts` is a valid writable `libc::timespec`.
            if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC_COARSE, &mut ts) } == 0
                && ts.tv_sec >= 0
            {
                (ts.tv_sec as u64)
                    .saturating_mul(1000)
                    .saturating_add((ts.tv_nsec as u64) / 1_000_000)
            } else {
                exact_mono_ms()
            }
        };
        let now = raw_ms();
        let base = *LINUX_BASE_MS.get_or_init(|| now);
        now.saturating_sub(base)
    }

    #[cfg(not(target_os = "linux"))]
    {
        if COARSE_ACTIVE.load(Ordering::Acquire) {
            COARSE_MONO_MS.load(Ordering::Relaxed)
        } else {
            exact_mono_ms()
        }
    }
}
