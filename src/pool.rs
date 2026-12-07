//! Lock-free, cache-hot LIFO packet buffer pool with RAII ownership.
//!
//! Design goals:
//! - **Zero buffer leaks / zero double-free UB**: slots are owned exclusively by
//!   a non-`Copy`, non-`Clone` [`PoolBuf`] handle whose `Drop` returns the slot.
//! - **Low RSS at idle**: backing memory is allocated via `alloc_zeroed` and
//!   slots are handed out lazily via an atomic bump watermark, so untouched
//!   slots are never faulted into physical RAM.
//! - **L1/L2 cache locality**: released slots return to a lock-free tagged-index
//!   LIFO Treiber stack so the next acquire reuses the hottest cache lines.
//! - **Zero false sharing**: `MAX_PACKET_SIZE` (1600) is an exact multiple of
//!   64 bytes and the slab is 64-byte aligned, so adjacent slots never share a
//!   cache line.

use crate::config::MAX_PACKET_SIZE;
use std::alloc::{alloc_zeroed, dealloc, handle_alloc_error, Layout};
use std::ops::{Deref, DerefMut};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;

const INDEX_BITS: u32 = 24;
const INDEX_MASK: u64 = (1u64 << INDEX_BITS) - 1;
const EMPTY_INDEX: u32 = INDEX_MASK as u32; // 0x00FF_FFFF (16,777,215)

const _: () = assert!(MAX_PACKET_SIZE.is_multiple_of(64));
const _: () = assert!(crate::config::MAX_POOL_SLOTS < EMPTY_INDEX as usize);

#[inline]
fn pack_head(tag: u64, idx: u32) -> u64 {
    (tag << INDEX_BITS) | (idx as u64 & INDEX_MASK)
}

#[inline]
fn unpack_head(packed: u64) -> (u64, u32) {
    (packed >> INDEX_BITS, (packed & INDEX_MASK) as u32)
}

#[repr(align(64))]
struct CachePaddedU64(AtomicU64);

#[repr(align(64))]
struct CachePaddedU32(AtomicU32);

pub(crate) struct BufferPool {
    base: NonNull<u8>,
    layout: Layout,
    slots: u32,
    /// Tagged LIFO free-list head: upper 40 bits = ABA tag, lower 24 bits = index.
    free_head: CachePaddedU64,
    /// Lazy bump watermark: indices `< allocated` have been materialized.
    allocated: CachePaddedU32,
    /// Intrusive next-pointer array for free-list linkage (allocated zeroed).
    next: Box<[AtomicU32]>,
}

// Safety: `base` points to an exclusive allocation of `slots * MAX_PACKET_SIZE`
// bytes owned by `BufferPool`. Each slot index is owned by at most one live
// `PoolBuf` at any time, enforced by atomic free-list pop / bump allocation.
unsafe impl Send for BufferPool {}
unsafe impl Sync for BufferPool {}

impl BufferPool {
    pub(crate) fn new(slots: usize) -> Arc<Self> {
        assert!(
            slots > 0 && slots < EMPTY_INDEX as usize,
            "pool slot count {} out of range",
            slots
        );
        let total_bytes = slots
            .checked_mul(MAX_PACKET_SIZE)
            .expect("buffer pool byte size overflow");
        let layout = Layout::from_size_align(total_bytes, 64).expect("valid pool layout");
        // `alloc_zeroed` requests zeroed virtual pages from the OS without
        // touching them in a loop, keeping idle RSS minimal.
        let ptr = unsafe { alloc_zeroed(layout) };
        let Some(base) = NonNull::new(ptr) else {
            handle_alloc_error(layout);
        };

        let mut next = Vec::with_capacity(slots);
        next.resize_with(slots, || AtomicU32::new(EMPTY_INDEX));

        Arc::new(Self {
            base,
            layout,
            slots: slots as u32,
            free_head: CachePaddedU64(AtomicU64::new(pack_head(0, EMPTY_INDEX))),
            allocated: CachePaddedU32(AtomicU32::new(0)),
            next: next.into_boxed_slice(),
        })
    }

    /// Acquire a cache-hot buffer from the pool, or `None` if exhausted.
    #[inline]
    pub(crate) fn try_acquire(self: &Arc<Self>) -> Option<PoolBuf> {
        // 1. Fast path: pop the most recently released slot (L1/L2 cache hot).
        let mut head = self.free_head.0.load(Ordering::Acquire);
        loop {
            let (tag, idx) = unpack_head(head);
            if idx == EMPTY_INDEX {
                break;
            }
            let next_idx = self.next[idx as usize].load(Ordering::Relaxed);
            let new_head = pack_head(tag.wrapping_add(1), next_idx);
            match self.free_head.0.compare_exchange_weak(
                head,
                new_head,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(PoolBuf {
                        pool: Arc::clone(self),
                        idx,
                        len: 0,
                    });
                }
                Err(observed) => head = observed,
            }
        }

        // 2. Slow path: materialize a fresh slot from the lazy watermark.
        let mut cur = self.allocated.0.load(Ordering::Relaxed);
        loop {
            if cur >= self.slots {
                return None;
            }
            match self.allocated.0.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return Some(PoolBuf {
                        pool: Arc::clone(self),
                        idx: cur,
                        len: 0,
                    });
                }
                Err(observed) => cur = observed,
            }
        }
    }

    #[inline]
    fn release(&self, idx: u32) {
        debug_assert!(idx < self.slots);
        let mut head = self.free_head.0.load(Ordering::Relaxed);
        loop {
            let (tag, head_idx) = unpack_head(head);
            self.next[idx as usize].store(head_idx, Ordering::Relaxed);
            let new_head = pack_head(tag.wrapping_add(1), idx);
            match self.free_head.0.compare_exchange_weak(
                head,
                new_head,
                Ordering::Release,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(observed) => head = observed,
            }
        }
    }

    #[inline]
    unsafe fn slot_ptr(&self, idx: u32) -> *mut u8 {
        self.base.as_ptr().add((idx as usize) * MAX_PACKET_SIZE)
    }
}

impl Drop for BufferPool {
    fn drop(&mut self) {
        // Safety: all `PoolBuf` handles hold an `Arc<BufferPool>`, so `Drop`
        // only runs after every slot has been returned.
        unsafe {
            dealloc(self.base.as_ptr(), self.layout);
        }
    }
}

/// Exclusive RAII handle to a single `MAX_PACKET_SIZE`-byte slot in [`BufferPool`].
pub(crate) struct PoolBuf {
    pool: Arc<BufferPool>,
    idx: u32,
    len: usize,
}

// Safety: `PoolBuf` has unique ownership of its slot.
unsafe impl Send for PoolBuf {}
unsafe impl Sync for PoolBuf {}

impl PoolBuf {
    /// Full underlying capacity slice (`MAX_PACKET_SIZE` bytes) for writing.
    #[inline]
    pub(crate) fn spare_mut(&mut self) -> &mut [u8] {
        // Safety: unique `&mut self` guarantees exclusive access to this slot.
        unsafe { std::slice::from_raw_parts_mut(self.pool.slot_ptr(self.idx), MAX_PACKET_SIZE) }
    }

    /// Set the logical length of initialized packet bytes in this slot.
    #[inline]
    pub(crate) fn set_len(&mut self, len: usize) {
        debug_assert!(len <= MAX_PACKET_SIZE);
        self.len = len.min(MAX_PACKET_SIZE);
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub(crate) fn as_slice(&self) -> &[u8] {
        // Safety: exclusive ownership of slot; `len <= MAX_PACKET_SIZE`.
        unsafe { std::slice::from_raw_parts(self.pool.slot_ptr(self.idx), self.len) }
    }

    #[inline]
    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        // Safety: exclusive `&mut self` ownership of slot; `len <= MAX_PACKET_SIZE`.
        unsafe { std::slice::from_raw_parts_mut(self.pool.slot_ptr(self.idx), self.len) }
    }
}

impl Deref for PoolBuf {
    type Target = [u8];
    #[inline]
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl DerefMut for PoolBuf {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8] {
        self.as_mut_slice()
    }
}

impl Drop for PoolBuf {
    #[inline]
    fn drop(&mut self) {
        self.pool.release(self.idx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acquire_exhaust_and_raii_release() {
        let pool = BufferPool::new(16);
        let mut held = Vec::new();
        while let Some(buf) = pool.try_acquire() {
            held.push(buf);
        }
        assert_eq!(held.len(), 16);
        assert!(pool.try_acquire().is_none());

        drop(held);

        // LIFO reuse should return every slot again.
        let mut reacquired = Vec::new();
        while let Some(buf) = pool.try_acquire() {
            reacquired.push(buf);
        }
        assert_eq!(reacquired.len(), 16);
    }

    #[test]
    fn lifo_reuses_hottest_slot() {
        let pool = BufferPool::new(8);
        let a = pool.try_acquire().unwrap();
        let b = pool.try_acquire().unwrap();
        let idx_b = b.idx;
        drop(b);
        let c = pool.try_acquire().unwrap();
        assert_eq!(c.idx, idx_b);
        drop(a);
        drop(c);
    }

    #[test]
    fn read_write_and_alignment() {
        let pool = BufferPool::new(4);
        let mut buf = pool.try_acquire().unwrap();
        assert_eq!((buf.spare_mut().as_ptr() as usize) % 64, 0);
        buf.spare_mut()[..4].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        buf.set_len(4);
        assert_eq!(&*buf, &[0xDE, 0xAD, 0xBE, 0xEF]);
    }

    #[test]
    fn concurrent_stress_no_leaks_or_corruption() {
        let pool = BufferPool::new(64);
        std::thread::scope(|scope| {
            for worker in 0..8u8 {
                let pool = Arc::clone(&pool);
                scope.spawn(move || {
                    for iter in 0..20_000u32 {
                        if let Some(mut buf) = pool.try_acquire() {
                            let tag = worker.wrapping_add(iter as u8);
                            buf.spare_mut()[..16].fill(tag);
                            buf.set_len(16);
                            assert!(buf.iter().all(|&b| b == tag));
                        }
                    }
                });
            }
        });

        let mut drained = Vec::new();
        while let Some(buf) = pool.try_acquire() {
            drained.push(buf);
        }
        assert_eq!(drained.len(), 64);
    }
}
