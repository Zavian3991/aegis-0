use core::array::from_fn;
use core::cell::UnsafeCell;
use core::mem::{align_of, size_of, MaybeUninit};
use core::ops::{Deref, DerefMut};
use core::ptr;
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::firewall::{evaluate_tick, EventSlabHeader, SafetyPolicy, StepOutcome, Tag, Untrusted};
use crate::slab::{PushStatus, FLAG_OVERFLOW};

pub const ABI_MAGIC: u64 = 0x4145_4749_5330_5348; // "AEGIS0SH"
pub const ABI_VERSION: u32 = 1;
pub const KIND_RING: u32 = 1;
pub const KIND_MAILBOX: u32 = 2;

pub const DOMAIN_PD_CRIT: u16 = 1;
pub const DOMAIN_PD_REFLEX: u16 = 2;
pub const DOMAIN_PD_AI: u16 = 3;
pub const DOMAIN_PD_IO: u16 = 4;

const TB_IDX_MASK: usize = 0b11;
const TB_DIRTY_BIT: usize = 0b100;

/// Marker trait for plain-old-data payloads safe to cross process shared memory.
///
/// # Safety
/// Implementors must be `#[repr(C)]`, contain no pointers or references, and accept
/// every bit pattern as valid (avoid `bool`, `char`, `NonZero*`, or niche enums).
pub unsafe trait ShmPod: Copy + Send + 'static {}

unsafe impl ShmPod for u8 {}
unsafe impl ShmPod for u16 {}
unsafe impl ShmPod for u32 {}
unsafe impl ShmPod for u64 {}
unsafe impl ShmPod for usize {}
unsafe impl ShmPod for i8 {}
unsafe impl ShmPod for i16 {}
unsafe impl ShmPod for i32 {}
unsafe impl ShmPod for i64 {}
unsafe impl ShmPod for isize {}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ShmError {
    NullPointer,
    BadAlignment,
    NotReady,
    BadMagic,
    BadVersion,
    BadKind,
    LayoutMismatch,
    AlreadyClaimed,
    CorruptedIndex,
}

/// Cache-line-isolated wrapper (64 bytes on standard x86_64 / AArch64 Linux).
/// Prevents false sharing between indices owned by separate cores or processes.
#[repr(C, align(64))]
pub struct CachePadded<T> {
    value: T,
}

impl<T> CachePadded<T> {
    pub const fn new(value: T) -> Self {
        Self { value }
    }
}

impl<T> Deref for CachePadded<T> {
    type Target = T;
    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

impl<T> DerefMut for CachePadded<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.value
    }
}

const _: () = assert!(size_of::<CachePadded<AtomicUsize>>() == 64);
const _: () = assert!(align_of::<CachePadded<AtomicUsize>>() == 64);

/// 64-byte ABI descriptor placed at the start of every shared-memory object.
#[repr(C, align(64))]
pub struct ShmMeta {
    pub magic: u64,
    pub version: u32,
    pub kind: u32,
    pub capacity: u64,
    pub slot_size: u64,
    pub total_size: u64,
    pub domain_id: u16,
    pub _pad: [u8; 6],
    /// Stored last with `Release` once all fields and indices are initialized.
    pub ready: AtomicUsize,
    /// Cooperative shutdown flag (`0` = running, non-zero = stop).
    pub stop_flag: AtomicUsize,
}

const _: () = assert!(size_of::<ShmMeta>() == 64);

/// Cache-line-aligned slot pairing our 64-byte `EventSlabHeader` with a POD payload.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(C, align(64))]
pub struct ShmEnvelope<T: Copy> {
    pub header: EventSlabHeader,
    pub payload: T,
}

fn uninit_slot<T: Copy>() -> UnsafeCell<MaybeUninit<ShmEnvelope<T>>> {
    UnsafeCell::new(MaybeUninit::uninit())
}

// ---------------------------------------------------------------------------
// 1. Cross-process lock-free SPSC Ring (`DropNewest`)
// ---------------------------------------------------------------------------

/// Fixed-capacity, lock-free single-producer / single-consumer ring buffer laid
/// out for Linux shared memory (`mmap(MAP_SHARED)`). Only `DropNewest` is offered
/// because concurrent `OverwriteOldest` races with a consumer advancing `tail`.
#[repr(C, align(64))]
pub struct ShmRingLayout<T: ShmPod, const N: usize> {
    pub meta: ShmMeta,
    head: CachePadded<AtomicUsize>,
    tail: CachePadded<AtomicUsize>,
    dropped: CachePadded<AtomicUsize>,
    producer_claimed: CachePadded<AtomicUsize>,
    consumer_claimed: CachePadded<AtomicUsize>,
    slots: [UnsafeCell<MaybeUninit<ShmEnvelope<T>>>; N],
}

// SAFETY: `T: ShmPod` (`Send + 'static`), indices use `Acquire`/`Release`, and
// `producer_claimed` / `consumer_claimed` enforce single-owner slot access.
unsafe impl<T: ShmPod, const N: usize> Send for ShmRingLayout<T, N> {}
unsafe impl<T: ShmPod, const N: usize> Sync for ShmRingLayout<T, N> {}

impl<T: ShmPod, const N: usize> ShmRingLayout<T, N> {
    const VALID_CAP: () = {
        assert!(N > 0, "ShmRingLayout capacity N must be > 0");
        assert!(
            N.is_power_of_two(),
            "ShmRingLayout capacity N must be a power of two"
        );
        assert!(N <= (usize::MAX / 2), "ShmRingLayout capacity N too large");
    };

    /// Heap-free constructor for local / `#![no_std]` unit tests.
    pub fn new(domain_id: u16) -> Self {
        let _ = Self::VALID_CAP;
        Self {
            meta: ShmMeta {
                magic: ABI_MAGIC,
                version: ABI_VERSION,
                kind: KIND_RING,
                capacity: N as u64,
                slot_size: size_of::<ShmEnvelope<T>>() as u64,
                total_size: size_of::<Self>() as u64,
                domain_id,
                _pad: [0u8; 6],
                ready: AtomicUsize::new(1),
                stop_flag: AtomicUsize::new(0),
            },
            head: CachePadded::new(AtomicUsize::new(0)),
            tail: CachePadded::new(AtomicUsize::new(0)),
            dropped: CachePadded::new(AtomicUsize::new(0)),
            producer_claimed: CachePadded::new(AtomicUsize::new(0)),
            consumer_claimed: CachePadded::new(AtomicUsize::new(0)),
            slots: from_fn(|_| uninit_slot()),
        }
    }

    /// Initializes a freshly mapped, uninitialized shared-memory region in place.
    ///
    /// # Safety
    /// `ptr` must be uniquely owned during initialization, writable for at least
    /// `size_of::<Self>()` bytes, and aligned to `align_of::<Self>()`.
    pub unsafe fn init_raw(ptr: *mut Self, domain_id: u16) -> Result<(), ShmError> {
        let _ = Self::VALID_CAP;
        if ptr.is_null() {
            return Err(ShmError::NullPointer);
        }
        if (ptr as usize) % align_of::<Self>() != 0 {
            return Err(ShmError::BadAlignment);
        }
        let meta = ptr::addr_of_mut!((*ptr).meta);
        ptr::write(ptr::addr_of_mut!((*meta).magic), ABI_MAGIC);
        ptr::write(ptr::addr_of_mut!((*meta).version), ABI_VERSION);
        ptr::write(ptr::addr_of_mut!((*meta).kind), KIND_RING);
        ptr::write(ptr::addr_of_mut!((*meta).capacity), N as u64);
        ptr::write(
            ptr::addr_of_mut!((*meta).slot_size),
            size_of::<ShmEnvelope<T>>() as u64,
        );
        ptr::write(ptr::addr_of_mut!((*meta).total_size), size_of::<Self>() as u64);
        ptr::write(ptr::addr_of_mut!((*meta).domain_id), domain_id);
        ptr::write(ptr::addr_of_mut!((*meta)._pad), [0u8; 6]);
        ptr::write(ptr::addr_of_mut!((*meta).stop_flag), AtomicUsize::new(0));
        ptr::write(
            ptr::addr_of_mut!((*ptr).head),
            CachePadded::new(AtomicUsize::new(0)),
        );
        ptr::write(
            ptr::addr_of_mut!((*ptr).tail),
            CachePadded::new(AtomicUsize::new(0)),
        );
        ptr::write(
            ptr::addr_of_mut!((*ptr).dropped),
            CachePadded::new(AtomicUsize::new(0)),
        );
        ptr::write(
            ptr::addr_of_mut!((*ptr).producer_claimed),
            CachePadded::new(AtomicUsize::new(0)),
        );
        ptr::write(
            ptr::addr_of_mut!((*ptr).consumer_claimed),
            CachePadded::new(AtomicUsize::new(0)),
        );
        ptr::write(ptr::addr_of_mut!((*meta).ready), AtomicUsize::new(0));
        (*ptr::addr_of!((*meta).ready)).store(1, Ordering::Release);
        Ok(())
    }

    /// Validates an already-initialized shared-memory mapping and borrows it.
    ///
    /// # Safety
    /// `ptr` must remain mapped for `'a` and have been initialized via `init_raw`
    /// using the exact same Rust target ABI and `T`/`N` layout.
    pub unsafe fn validate_raw<'a>(ptr: *const Self) -> Result<&'a Self, ShmError> {
        let _ = Self::VALID_CAP;
        if ptr.is_null() {
            return Err(ShmError::NullPointer);
        }
        if (ptr as usize) % align_of::<Self>() != 0 {
            return Err(ShmError::BadAlignment);
        }
        let meta = ptr::addr_of!((*ptr).meta);
        if (*ptr::addr_of!((*meta).ready)).load(Ordering::Acquire) != 1 {
            return Err(ShmError::NotReady);
        }
        if ptr::read(ptr::addr_of!((*meta).magic)) != ABI_MAGIC {
            return Err(ShmError::BadMagic);
        }
        if ptr::read(ptr::addr_of!((*meta).version)) != ABI_VERSION {
            return Err(ShmError::BadVersion);
        }
        if ptr::read(ptr::addr_of!((*meta).kind)) != KIND_RING {
            return Err(ShmError::BadKind);
        }
        if ptr::read(ptr::addr_of!((*meta).capacity)) != N as u64 {
            return Err(ShmError::LayoutMismatch);
        }
        if ptr::read(ptr::addr_of!((*meta).slot_size)) != size_of::<ShmEnvelope<T>>() as u64 {
            return Err(ShmError::LayoutMismatch);
        }
        if ptr::read(ptr::addr_of!((*meta).total_size)) != size_of::<Self>() as u64 {
            return Err(ShmError::LayoutMismatch);
        }
        Ok(&*ptr)
    }

    pub fn attach_producer(&self) -> Result<ShmRingProducer<'_, T, N>, ShmError> {
        self.producer_claimed
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| ShmError::AlreadyClaimed)?;
        Ok(ShmRingProducer { ring: self })
    }

    pub fn attach_consumer(&self) -> Result<ShmRingConsumer<'_, T, N>, ShmError> {
        self.consumer_claimed
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| ShmError::AlreadyClaimed)?;
        Ok(ShmRingConsumer { ring: self })
    }

    pub fn dropped_count(&self) -> u32 {
        u32::try_from(self.dropped.load(Ordering::Acquire)).unwrap_or(u32::MAX)
    }

    pub fn request_stop(&self) {
        self.meta.stop_flag.store(1, Ordering::Release);
    }

    pub fn is_stop_requested(&self) -> bool {
        self.meta.stop_flag.load(Ordering::Acquire) != 0
    }

    /// Releases producer ownership after the supervisor confirms the dead producer
    /// process has been reaped (`SIGKILL` skips `Drop`).
    ///
    /// # Safety
    /// Calling this while a live `ShmRingProducer` still exists causes data races.
    pub unsafe fn recover_dead_producer(&self) {
        self.producer_claimed.store(0, Ordering::Release);
    }

    /// Snapshots approximate ring occupancy and overflow state into a 64-byte header.
    /// Reads `tail` before `head` and clamps to `N` to remain race-free without locks.
    pub fn snapshot_header(
        &self,
        tag: Tag,
        horizon_ns: u64,
        expected_epoch: u64,
    ) -> EventSlabHeader {
        let tail = self.tail.load(Ordering::Acquire);
        let head = self.head.load(Ordering::Acquire);
        let occ = head.wrapping_sub(tail).min(N);
        let dropped = self.dropped_count();
        EventSlabHeader {
            domain_id: self.meta.domain_id,
            flags: if dropped > 0 { FLAG_OVERFLOW } else { 0 },
            dropped_count: dropped,
            tag,
            horizon_ns,
            expected_epoch,
            row_count: u32::try_from(occ).unwrap_or(u32::MAX),
            _reserved: [0u8; 20],
        }
    }
}

pub struct ShmRingProducer<'a, T: ShmPod, const N: usize> {
    ring: &'a ShmRingLayout<T, N>,
}

impl<'a, T: ShmPod, const N: usize> ShmRingProducer<'a, T, N> {
    pub fn push(
        &mut self,
        tag: Tag,
        horizon_ns: u64,
        expected_epoch: u64,
        payload: T,
    ) -> PushStatus {
        let head = self.ring.head.load(Ordering::Relaxed);
        let tail = self.ring.tail.load(Ordering::Acquire);
        if head.wrapping_sub(tail) >= N {
            let prev = self.ring.dropped.load(Ordering::Relaxed);
            self.ring
                .dropped
                .store(prev.saturating_add(1), Ordering::Release);
            return PushStatus::DroppedNewest;
        }
        let dropped_u32 =
            u32::try_from(self.ring.dropped.load(Ordering::Relaxed)).unwrap_or(u32::MAX);
        let env = ShmEnvelope {
            header: EventSlabHeader {
                domain_id: self.ring.meta.domain_id,
                flags: if dropped_u32 > 0 { FLAG_OVERFLOW } else { 0 },
                dropped_count: dropped_u32,
                tag,
                horizon_ns,
                expected_epoch,
                row_count: 1,
                _reserved: [0u8; 20],
            },
            payload,
        };
        let idx = head & (N - 1);
        // SAFETY: `head - tail < N` and single-producer ownership guarantee the
        // consumer cannot access `slots[idx]` until `head` advances with `Release`.
        unsafe {
            (*self.ring.slots[idx].get()).write(env);
        }
        self.ring
            .head
            .store(head.wrapping_add(1), Ordering::Release);
        PushStatus::Ok
    }

    pub fn dropped_count(&self) -> u32 {
        self.ring.dropped_count()
    }
}

impl<T: ShmPod, const N: usize> Drop for ShmRingProducer<'_, T, N> {
    fn drop(&mut self) {
        self.ring.producer_claimed.store(0, Ordering::Release);
    }
}

pub struct ShmRingConsumer<'a, T: ShmPod, const N: usize> {
    ring: &'a ShmRingLayout<T, N>,
}

impl<'a, T: ShmPod, const N: usize> ShmRingConsumer<'a, T, N> {
    pub fn pop(&mut self) -> Option<ShmEnvelope<T>> {
        let tail = self.ring.tail.load(Ordering::Relaxed);
        let head = self.ring.head.load(Ordering::Acquire);
        if head == tail {
            return None;
        }
        let idx = tail & (N - 1);
        // SAFETY: `Acquire` on `head` synchronizes-with the producer's `Release`
        // after initializing `slots[idx]`, and single-consumer ownership prevents aliasing.
        let env = unsafe { (*self.ring.slots[idx].get()).assume_init_read() };
        self.ring
            .tail
            .store(tail.wrapping_add(1), Ordering::Release);
        Some(env)
    }

    pub fn dropped_count(&self) -> u32 {
        self.ring.dropped_count()
    }
}

impl<T: ShmPod, const N: usize> Drop for ShmRingConsumer<'_, T, N> {
    fn drop(&mut self) {
        self.ring.consumer_claimed.store(0, Ordering::Release);
    }
}

// ---------------------------------------------------------------------------
// 2. Cross-process wait-free Triple-Buffer Mailbox (`AnytimeMailbox` upgrade)
// ---------------------------------------------------------------------------

/// Wait-free, latest-wins triple-buffer mailbox for `PD-AI -> PD-Crit`.
///
/// Unlike a spinning seqlock, a producer frozen (`SIGSTOP`) mid-write only touches
/// its private `back` slot; `PD-Crit` reads its last complete slot in O(1) without
/// waiting and triggers `Fallback(ExpiredHorizon)` once `horizon_ns` elapses.
#[repr(C, align(64))]
pub struct ShmMailboxLayout<P: ShmPod> {
    pub meta: ShmMeta,
    /// Shared middle slot index (`0..=2`) OR `TB_DIRTY_BIT` (`0b100`).
    state: CachePadded<AtomicUsize>,
    writer_idx: CachePadded<AtomicUsize>,
    reader_idx: CachePadded<AtomicUsize>,
    overwritten: CachePadded<AtomicUsize>,
    published: CachePadded<AtomicUsize>,
    front_valid: CachePadded<AtomicUsize>,
    writer_claimed: CachePadded<AtomicUsize>,
    reader_claimed: CachePadded<AtomicUsize>,
    slots: [UnsafeCell<MaybeUninit<ShmEnvelope<P>>>; 3],
}

// SAFETY: `P: ShmPod` (`Send + 'static`). The `{back, middle, front}` indices stay
// a disjoint permutation of `{0, 1, 2}` exchanged via `AcqRel` `swap` on `state`.
unsafe impl<P: ShmPod> Send for ShmMailboxLayout<P> {}
unsafe impl<P: ShmPod> Sync for ShmMailboxLayout<P> {}

impl<P: ShmPod> ShmMailboxLayout<P> {
    pub fn new(domain_id: u16) -> Self {
        Self {
            meta: ShmMeta {
                magic: ABI_MAGIC,
                version: ABI_VERSION,
                kind: KIND_MAILBOX,
                capacity: 3,
                slot_size: size_of::<ShmEnvelope<P>>() as u64,
                total_size: size_of::<Self>() as u64,
                domain_id,
                _pad: [0u8; 6],
                ready: AtomicUsize::new(1),
                stop_flag: AtomicUsize::new(0),
            },
            state: CachePadded::new(AtomicUsize::new(1)), // mid = 1, dirty = 0
            writer_idx: CachePadded::new(AtomicUsize::new(0)),
            reader_idx: CachePadded::new(AtomicUsize::new(2)),
            overwritten: CachePadded::new(AtomicUsize::new(0)),
            published: CachePadded::new(AtomicUsize::new(0)),
            front_valid: CachePadded::new(AtomicUsize::new(0)),
            writer_claimed: CachePadded::new(AtomicUsize::new(0)),
            reader_claimed: CachePadded::new(AtomicUsize::new(0)),
            slots: from_fn(|_| uninit_slot()),
        }
    }

    /// Initializes a freshly mapped, uninitialized shared-memory mailbox in place.
    ///
    /// # Safety
    /// Same preconditions as `ShmRingLayout::init_raw`.
    pub unsafe fn init_raw(ptr: *mut Self, domain_id: u16) -> Result<(), ShmError> {
        if ptr.is_null() {
            return Err(ShmError::NullPointer);
        }
        if (ptr as usize) % align_of::<Self>() != 0 {
            return Err(ShmError::BadAlignment);
        }
        let meta = ptr::addr_of_mut!((*ptr).meta);
        ptr::write(ptr::addr_of_mut!((*meta).magic), ABI_MAGIC);
        ptr::write(ptr::addr_of_mut!((*meta).version), ABI_VERSION);
        ptr::write(ptr::addr_of_mut!((*meta).kind), KIND_MAILBOX);
        ptr::write(ptr::addr_of_mut!((*meta).capacity), 3);
        ptr::write(
            ptr::addr_of_mut!((*meta).slot_size),
            size_of::<ShmEnvelope<P>>() as u64,
        );
        ptr::write(ptr::addr_of_mut!((*meta).total_size), size_of::<Self>() as u64);
        ptr::write(ptr::addr_of_mut!((*meta).domain_id), domain_id);
        ptr::write(ptr::addr_of_mut!((*meta)._pad), [0u8; 6]);
        ptr::write(ptr::addr_of_mut!((*meta).stop_flag), AtomicUsize::new(0));
        ptr::write(
            ptr::addr_of_mut!((*ptr).state),
            CachePadded::new(AtomicUsize::new(1)),
        );
        ptr::write(
            ptr::addr_of_mut!((*ptr).writer_idx),
            CachePadded::new(AtomicUsize::new(0)),
        );
        ptr::write(
            ptr::addr_of_mut!((*ptr).reader_idx),
            CachePadded::new(AtomicUsize::new(2)),
        );
        ptr::write(
            ptr::addr_of_mut!((*ptr).overwritten),
            CachePadded::new(AtomicUsize::new(0)),
        );
        ptr::write(
            ptr::addr_of_mut!((*ptr).published),
            CachePadded::new(AtomicUsize::new(0)),
        );
        ptr::write(
            ptr::addr_of_mut!((*ptr).front_valid),
            CachePadded::new(AtomicUsize::new(0)),
        );
        ptr::write(
            ptr::addr_of_mut!((*ptr).writer_claimed),
            CachePadded::new(AtomicUsize::new(0)),
        );
        ptr::write(
            ptr::addr_of_mut!((*ptr).reader_claimed),
            CachePadded::new(AtomicUsize::new(0)),
        );
        ptr::write(ptr::addr_of_mut!((*meta).ready), AtomicUsize::new(0));
        (*ptr::addr_of!((*meta).ready)).store(1, Ordering::Release);
        Ok(())
    }

    /// Validates an already-initialized shared-memory mailbox mapping and borrows it.
    ///
    /// # Safety
    /// Same preconditions as `ShmRingLayout::validate_raw`.
    pub unsafe fn validate_raw<'a>(ptr: *const Self) -> Result<&'a Self, ShmError> {
        if ptr.is_null() {
            return Err(ShmError::NullPointer);
        }
        if (ptr as usize) % align_of::<Self>() != 0 {
            return Err(ShmError::BadAlignment);
        }
        let meta = ptr::addr_of!((*ptr).meta);
        if (*ptr::addr_of!((*meta).ready)).load(Ordering::Acquire) != 1 {
            return Err(ShmError::NotReady);
        }
        if ptr::read(ptr::addr_of!((*meta).magic)) != ABI_MAGIC {
            return Err(ShmError::BadMagic);
        }
        if ptr::read(ptr::addr_of!((*meta).version)) != ABI_VERSION {
            return Err(ShmError::BadVersion);
        }
        if ptr::read(ptr::addr_of!((*meta).kind)) != KIND_MAILBOX {
            return Err(ShmError::BadKind);
        }
        if ptr::read(ptr::addr_of!((*meta).capacity)) != 3 {
            return Err(ShmError::LayoutMismatch);
        }
        if ptr::read(ptr::addr_of!((*meta).slot_size)) != size_of::<ShmEnvelope<P>>() as u64 {
            return Err(ShmError::LayoutMismatch);
        }
        if ptr::read(ptr::addr_of!((*meta).total_size)) != size_of::<Self>() as u64 {
            return Err(ShmError::LayoutMismatch);
        }
        Ok(&*ptr)
    }

    pub fn attach_writer(&self) -> Result<ShmMailboxWriter<'_, P>, ShmError> {
        self.writer_claimed
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| ShmError::AlreadyClaimed)?;
        let back = self.writer_idx.load(Ordering::Acquire);
        if back >= 3 {
            self.writer_claimed.store(0, Ordering::Release);
            return Err(ShmError::CorruptedIndex);
        }
        Ok(ShmMailboxWriter { mb: self, back })
    }

    pub fn attach_reader(&self) -> Result<ShmMailboxReader<'_, P>, ShmError> {
        self.reader_claimed
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| ShmError::AlreadyClaimed)?;
        let front = self.reader_idx.load(Ordering::Acquire);
        if front >= 3 {
            self.reader_claimed.store(0, Ordering::Release);
            return Err(ShmError::CorruptedIndex);
        }
        let front_valid = self.front_valid.load(Ordering::Acquire) != 0;
        Ok(ShmMailboxReader {
            mb: self,
            front,
            front_valid,
        })
    }

    pub fn overwritten_count(&self) -> u32 {
        u32::try_from(self.overwritten.load(Ordering::Acquire)).unwrap_or(u32::MAX)
    }

    pub fn published_count(&self) -> u32 {
        u32::try_from(self.published.load(Ordering::Acquire)).unwrap_or(u32::MAX)
    }

    pub fn request_stop(&self) {
        self.meta.stop_flag.store(1, Ordering::Release);
    }

    pub fn is_stop_requested(&self) -> bool {
        self.meta.stop_flag.load(Ordering::Acquire) != 0
    }

    /// Recovers writer ownership after the supervisor confirms the dead writer
    /// process has been reaped. Computes `{0, 1, 2} \ {rx.front, mid}` to prevent
    /// slot aliasing and clears `TB_DIRTY_BIT` to drop unconsumed pre-crash frames.
    ///
    /// # Safety
    /// Calling this while a live `ShmMailboxWriter` still exists causes data races.
    pub unsafe fn recover_dead_writer(
        &self,
        rx: &ShmMailboxReader<'_, P>,
    ) -> Result<usize, ShmError> {
        let mid = self.state.load(Ordering::Acquire) & TB_IDX_MASK;
        if mid >= 3 || rx.front >= 3 || mid == rx.front {
            return Err(ShmError::CorruptedIndex);
        }
        let free_back = 3 - rx.front - mid;
        self.state.store(mid, Ordering::Release);
        self.writer_idx.store(free_back, Ordering::Release);
        self.writer_claimed.store(0, Ordering::Release);
        Ok(free_back)
    }

    /// Resets indices to the clean disjoint `{0, 1, 2}` state after `CorruptedIndex`
    /// once no live writer is accessing the mailbox.
    ///
    /// # Safety
    /// Calling this while a live `ShmMailboxWriter` exists causes slot aliasing.
    pub unsafe fn repair_corrupted_state(&self, rx: &mut ShmMailboxReader<'_, P>) {
        self.state.store(1, Ordering::Release);
        self.writer_idx.store(0, Ordering::Release);
        self.reader_idx.store(2, Ordering::Release);
        self.front_valid.store(0, Ordering::Release);
        self.writer_claimed.store(0, Ordering::Release);
        rx.front = 2;
        rx.front_valid = false;
    }

    /// Fault-injection hook for testing `CorruptedIndex` fail-closed handling.
    ///
    /// # Safety
    /// Strictly for fault-injection tests; violates triple-buffer invariants.
    #[doc(hidden)]
    pub unsafe fn force_state_raw(&self, raw: usize) {
        self.state.store(raw, Ordering::Release);
    }
}

pub struct ShmMailboxWriter<'a, P: ShmPod> {
    mb: &'a ShmMailboxLayout<P>,
    back: usize,
}

impl<'a, P: ShmPod> ShmMailboxWriter<'a, P> {
    /// Writes `payload` + its 64-byte `EventSlabHeader` into the private `back` slot,
    /// then swaps it atomically into the shared middle slot. Returns `Ok(true)` if an
    /// unread proposal was overwritten.
    pub fn publish(
        &mut self,
        tag: Tag,
        horizon_ns: u64,
        expected_epoch: u64,
        payload: P,
    ) -> Result<bool, ShmError> {
        if self.back >= 3 {
            return Err(ShmError::CorruptedIndex);
        }
        let ow_so_far = u32::try_from(self.mb.overwritten.load(Ordering::Relaxed)).unwrap_or(u32::MAX);
        let env = ShmEnvelope {
            header: EventSlabHeader {
                domain_id: self.mb.meta.domain_id,
                flags: if ow_so_far > 0 { FLAG_OVERFLOW } else { 0 },
                dropped_count: ow_so_far,
                tag,
                horizon_ns,
                expected_epoch,
                row_count: 1,
                _reserved: [0u8; 20],
            },
            payload,
        };
        // SAFETY: `self.back < 3` and is exclusively owned by this writer until `swap`.
        unsafe {
            (*self.mb.slots[self.back].get()).write(env);
        }
        let prev = self
            .mb
            .state
            .swap(self.back | TB_DIRTY_BIT, Ordering::AcqRel);
        let next_back = prev & TB_IDX_MASK;
        if next_back >= 3 {
            return Err(ShmError::CorruptedIndex);
        }
        let was_dirty = (prev & TB_DIRTY_BIT) != 0;
        if was_dirty {
            let prev_ow = self.mb.overwritten.load(Ordering::Relaxed);
            self.mb
                .overwritten
                .store(prev_ow.saturating_add(1), Ordering::Release);
        }
        let prev_pub = self.mb.published.load(Ordering::Relaxed);
        self.mb
            .published
            .store(prev_pub.saturating_add(1), Ordering::Release);
        self.back = next_back;
        Ok(was_dirty)
    }

    pub fn overwritten_count(&self) -> u32 {
        self.mb.overwritten_count()
    }
}

impl<P: ShmPod> Drop for ShmMailboxWriter<'_, P> {
    fn drop(&mut self) {
        self.mb.writer_idx.store(self.back, Ordering::Release);
        self.mb.writer_claimed.store(0, Ordering::Release);
    }
}

pub struct ShmMailboxReader<'a, P: ShmPod> {
    mb: &'a ShmMailboxLayout<P>,
    front: usize,
    front_valid: bool,
}

impl<'a, P: ShmPod> ShmMailboxReader<'a, P> {
    /// Wait-free O(1) swap if the writer published a newer complete frame.
    pub fn refresh(&mut self) -> Result<bool, ShmError> {
        let cur = self.mb.state.load(Ordering::Acquire);
        if (cur & TB_IDX_MASK) >= 3 {
            return Err(ShmError::CorruptedIndex);
        }
        if (cur & TB_DIRTY_BIT) == 0 {
            return Ok(false);
        }
        let prev = self.mb.state.swap(self.front, Ordering::AcqRel);
        let next_front = prev & TB_IDX_MASK;
        if next_front >= 3 {
            return Err(ShmError::CorruptedIndex);
        }
        self.front = next_front;
        if (prev & TB_DIRTY_BIT) != 0 {
            self.front_valid = true;
            return Ok(true);
        }
        Ok(false)
    }

    /// Refreshes if new data is ready and copies the latest complete `ShmEnvelope`.
    pub fn latest_envelope(&mut self) -> Result<Option<ShmEnvelope<P>>, ShmError> {
        let _ = self.refresh()?;
        if !self.front_valid {
            return Ok(None);
        }
        if self.front >= 3 {
            return Err(ShmError::CorruptedIndex);
        }
        // SAFETY: `self.front_valid` is only set after swapping out a dirty slot written
        // prior to the writer's `AcqRel` swap; `self.front` is exclusively owned by this reader.
        let env = unsafe { (*self.mb.slots[self.front].get()).assume_init_read() };
        Ok(Some(env))
    }

    /// Evaluates the latest complete envelope through `SafetyPolicy` without blocking.
    pub fn eval_latest<Pol>(
        &mut self,
        policy: &Pol,
        state: &Pol::State,
        now_ns: u64,
        current_epoch: u64,
    ) -> Result<Option<StepOutcome<Pol::Command>>, ShmError>
    where
        Pol: SafetyPolicy<Proposal = P>,
    {
        let Some(env) = self.latest_envelope()? else {
            return Ok(None);
        };
        let untrusted = Untrusted::new(
            env.payload,
            env.header.tag,
            env.header.horizon_ns,
            env.header.expected_epoch,
        );
        Ok(Some(evaluate_tick(
            policy,
            &untrusted,
            state,
            now_ns,
            current_epoch,
        )))
    }

    pub fn overwritten_count(&self) -> u32 {
        self.mb.overwritten_count()
    }
}

impl<P: ShmPod> Drop for ShmMailboxReader<'_, P> {
    fn drop(&mut self) {
        self.mb.reader_idx.store(self.front, Ordering::Release);
        self.mb
            .front_valid
            .store(usize::from(self.front_valid), Ordering::Release);
        self.mb.reader_claimed.store(0, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::firewall::RejectReason;

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    #[repr(C)]
    struct VelCmd {
        mm_per_s: i32,
        seq: u32,
    }
    unsafe impl ShmPod for VelCmd {}

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    #[repr(C)]
    struct Pair {
        a: u64,
        b: u64,
    }
    unsafe impl ShmPod for Pair {}

    struct ClampPolicy;

    impl SafetyPolicy for ClampPolicy {
        type Proposal = VelCmd;
        type Command = VelCmd;
        type State = i32;

        fn verify(&self, proposal: &VelCmd, max_speed: &i32) -> Result<VelCmd, &'static str> {
            let limit = (*max_speed).max(0) as u32;
            if proposal.mm_per_s.unsigned_abs() <= limit {
                Ok(*proposal)
            } else {
                Err("OUT_OF_ENVELOPE")
            }
        }

        fn fallback(&self, _state: &i32) -> VelCmd {
            VelCmd {
                mm_per_s: 0,
                seq: 0,
            }
        }
    }

    #[test]
    fn layout_sizes_and_cache_line_alignment() {
        assert_eq!(align_of::<CachePadded<AtomicUsize>>(), 64);
        assert_eq!(size_of::<CachePadded<AtomicUsize>>(), 64);
        assert_eq!(size_of::<ShmMeta>(), 64);
        assert_eq!(align_of::<ShmEnvelope<VelCmd>>(), 64);
        assert_eq!(size_of::<ShmEnvelope<VelCmd>>(), 128);

        let ring = ShmRingLayout::<VelCmd, 4>::new(DOMAIN_PD_AI);
        let head_addr = ptr::addr_of!(ring.head) as usize;
        let tail_addr = ptr::addr_of!(ring.tail) as usize;
        let drop_addr = ptr::addr_of!(ring.dropped) as usize;
        assert!(tail_addr - head_addr >= 64);
        assert!(drop_addr - tail_addr >= 64);
        assert_eq!(head_addr % 64, 0);
        assert_eq!(tail_addr % 64, 0);
        assert_eq!(drop_addr % 64, 0);

        let mb = ShmMailboxLayout::<VelCmd>::new(DOMAIN_PD_AI);
        let state_addr = ptr::addr_of!(mb.state) as usize;
        let ow_addr = ptr::addr_of!(mb.overwritten) as usize;
        assert!(ow_addr - state_addr >= 64);
        assert_eq!(state_addr % 64, 0);
    }

    #[test]
    fn shm_ring_drop_newest_and_header_flags() {
        let ring = ShmRingLayout::<VelCmd, 4>::new(DOMAIN_PD_AI);
        let mut tx = ring.attach_producer().expect("tx");
        let mut rx = ring.attach_consumer().expect("rx");

        for s in 1..=4u32 {
            assert_eq!(
                tx.push(
                    Tag::new(s as u64 * 100, 0),
                    500,
                    1,
                    VelCmd {
                        mm_per_s: s as i32 * 10,
                        seq: s,
                    }
                ),
                PushStatus::Ok
            );
        }
        assert_eq!(
            tx.push(
                Tag::new(500, 0),
                500,
                1,
                VelCmd {
                    mm_per_s: 50,
                    seq: 5,
                }
            ),
            PushStatus::DroppedNewest
        );
        assert_eq!(ring.dropped_count(), 1);

        let snap = ring.snapshot_header(Tag::new(500, 0), 500, 1);
        assert_eq!(snap.row_count, 4);
        assert_eq!(snap.dropped_count, 1);
        assert_eq!(snap.flags & FLAG_OVERFLOW, FLAG_OVERFLOW);

        assert_eq!(rx.pop().expect("1").payload.seq, 1);
        assert_eq!(
            tx.push(
                Tag::new(600, 0),
                500,
                1,
                VelCmd {
                    mm_per_s: 60,
                    seq: 6,
                }
            ),
            PushStatus::Ok
        );
        assert_eq!(rx.pop().expect("2").payload.seq, 2);
        assert_eq!(rx.pop().expect("3").payload.seq, 3);
        assert_eq!(rx.pop().expect("4").payload.seq, 4);
        let sixth = rx.pop().expect("6");
        assert_eq!(sixth.payload.seq, 6);
        assert_eq!(sixth.header.flags & FLAG_OVERFLOW, FLAG_OVERFLOW);
        assert_eq!(sixth.header.dropped_count, 1);
        assert!(rx.pop().is_none());
    }

    #[test]
    fn shm_mailbox_triple_buffer_stalled_writer_and_expiry() {
        let mb = ShmMailboxLayout::<VelCmd>::new(DOMAIN_PD_AI);
        let mut tx = mb.attach_writer().expect("tx");
        let mut rx = mb.attach_reader().expect("rx");

        assert!(rx.eval_latest(&ClampPolicy, &500, 100, 1).expect("ok").is_none());

        assert_eq!(
            tx.publish(
                Tag::new(100, 0),
                500,
                1,
                VelCmd {
                    mm_per_s: 200,
                    seq: 1,
                }
            )
            .expect("pub1"),
            false
        );
        assert_eq!(
            tx.publish(
                Tag::new(200, 0),
                500,
                1,
                VelCmd {
                    mm_per_s: 300,
                    seq: 2,
                }
            )
            .expect("pub2"),
            true
        );
        assert_eq!(mb.overwritten_count(), 1);

        let out = rx
            .eval_latest(&ClampPolicy, &500, 300, 1)
            .expect("ok")
            .expect("present");
        assert!(matches!(out, StepOutcome::Accepted(_)));
        assert_eq!(out.command().value().seq, 2);

        // Simulate writer frozen (SIGSTOP) mid-write into its private `back` slot.
        unsafe {
            (*tx.mb.slots[tx.back].get()).write(ShmEnvelope {
                header: EventSlabHeader {
                    domain_id: DOMAIN_PD_AI,
                    flags: 0,
                    dropped_count: 0,
                    tag: Tag::new(350, 0),
                    horizon_ns: 500,
                    expected_epoch: 1,
                    row_count: 1,
                    _reserved: [0u8; 20],
                },
                payload: VelCmd {
                    mm_per_s: 999,
                    seq: 999,
                },
            });
        }

        // Still inside horizon_ns=500 from tag 200 -> reader sees complete frame 2.
        let still_ok = rx
            .eval_latest(&ClampPolicy, &500, 450, 1)
            .expect("ok")
            .expect("present");
        assert!(matches!(still_ok, StepOutcome::Accepted(_)));
        assert_eq!(still_ok.command().value().seq, 2);

        // Past horizon_ns (800 - 200 = 600 > 500) -> non-blocking safe fallback fires.
        let expired = rx
            .eval_latest(&ClampPolicy, &500, 800, 1)
            .expect("ok")
            .expect("present");
        assert!(matches!(
            expired,
            StepOutcome::Fallback {
                reason: RejectReason::ExpiredHorizon,
                ..
            }
        ));
        assert_eq!(expired.command().value().mm_per_s, 0);
    }

    #[test]
    fn shm_mailbox_single_owner_claim_enforced() {
        let mb = ShmMailboxLayout::<VelCmd>::new(DOMAIN_PD_AI);
        {
            let mut tx = mb.attach_writer().expect("first writer");
            assert!(matches!(mb.attach_writer(), Err(ShmError::AlreadyClaimed)));
            tx.publish(
                Tag::new(10, 0),
                100,
                1,
                VelCmd {
                    mm_per_s: 120,
                    seq: 7,
                },
            )
            .expect("pub");
        }
        // Writer dropped -> claim released and re-attachable.
        let _tx2 = mb.attach_writer().expect("reattached writer");
        let mut rx = mb.attach_reader().expect("first reader");
        assert!(matches!(mb.attach_reader(), Err(ShmError::AlreadyClaimed)));
        let env = rx.latest_envelope().expect("ok").expect("frame");
        assert_eq!(env.payload.seq, 7);
        drop(rx);

        // Reader dropped and re-attached -> preserves `front_valid` and slot state.
        let mut rx2 = mb.attach_reader().expect("reattached reader");
        let env2 = rx2.latest_envelope().expect("ok").expect("frame");
        assert_eq!(env2.payload.seq, 7);
    }

    #[test]
    fn cross_thread_ring_and_mailbox_stress() {
        const TOTAL: u64 = 10_000;
        let ring = ShmRingLayout::<Pair, 64>::new(DOMAIN_PD_AI);
        let mb = ShmMailboxLayout::<Pair>::new(DOMAIN_PD_AI);
        let done = AtomicUsize::new(0);

        let mut rtx = ring.attach_producer().expect("rtx");
        let mut rrx = ring.attach_consumer().expect("rrx");
        let mut mtx = mb.attach_writer().expect("mtx");
        let mut mrx = mb.attach_reader().expect("mrx");

        std::thread::scope(|s| {
            let done_ref = &done;
            s.spawn(move || {
                for i in 1..=TOTAL {
                    let pair = Pair { a: i, b: !i };
                    let _ = rtx.push(Tag::new(i, 0), 1_000, 1, pair);
                    let _ = mtx.publish(Tag::new(i, 0), 1_000, 1, pair);
                }
                done_ref.store(1, Ordering::Release);
            });

            let mut last_ring_seq = 0u64;
            let mut last_mb_seq = 0u64;
            let mut ring_seen = 0u64;
            let mut mb_seen = 0u64;

            loop {
                while let Some(env) = rrx.pop() {
                    assert_eq!(env.payload.a, !env.payload.b);
                    assert!(env.payload.a > last_ring_seq);
                    last_ring_seq = env.payload.a;
                    ring_seen += 1;
                }
                if let Some(env) = mrx.latest_envelope().expect("mb ok") {
                    assert_eq!(env.payload.a, !env.payload.b);
                    assert!(env.payload.a >= last_mb_seq);
                    last_mb_seq = env.payload.a;
                    mb_seen += 1;
                }
                if done.load(Ordering::Acquire) == 1 {
                    while let Some(env) = rrx.pop() {
                        assert_eq!(env.payload.a, !env.payload.b);
                        assert!(env.payload.a > last_ring_seq);
                        last_ring_seq = env.payload.a;
                        ring_seen += 1;
                    }
                    let final_mb = mrx.latest_envelope().expect("final ok").expect("final");
                    assert_eq!(final_mb.payload.a, TOTAL);
                    assert_eq!(final_mb.payload.b, !TOTAL);
                    break;
                }
            }

            assert!(ring_seen > 0);
            assert!(mb_seen > 0);
            assert_eq!(ring_seen + (ring.dropped_count() as u64), TOTAL);
        });
    }

    #[test]
    fn shm_mailbox_corrupted_state_fails_closed_repeatedly() {
        let mb = ShmMailboxLayout::<VelCmd>::new(DOMAIN_PD_AI);
        let mut tx = mb.attach_writer().expect("tx");
        let mut rx = mb.attach_reader().expect("rx");

        tx.publish(
            Tag::new(100, 0),
            500,
            1,
            VelCmd {
                mm_per_s: 200,
                seq: 1,
            },
        )
        .expect("pub1");
        assert_eq!(rx.latest_envelope().expect("ok").expect("frame").payload.seq, 1);
        drop(tx);

        // Corrupt state with DIRTY_BIT set: must fail closed on every consecutive tick.
        unsafe { mb.force_state_raw(3 | TB_DIRTY_BIT) };
        for _ in 0..5 {
            assert_eq!(rx.latest_envelope(), Err(ShmError::CorruptedIndex));
        }

        // Corrupt state with DIRTY_BIT clear: must also fail closed.
        unsafe { mb.force_state_raw(3) };
        assert_eq!(rx.latest_envelope(), Err(ShmError::CorruptedIndex));

        // Supervisor repair restores clean disjoint `{0, 1, 2}` state.
        unsafe { mb.repair_corrupted_state(&mut rx) };
        assert_eq!(rx.latest_envelope().expect("ok"), None);

        let mut tx2 = mb.attach_writer().expect("tx2");
        tx2.publish(
            Tag::new(200, 0),
            500,
            2,
            VelCmd {
                mm_per_s: 250,
                seq: 2,
            },
        )
        .expect("pub2");
        assert_eq!(rx.latest_envelope().expect("ok").expect("frame").payload.seq, 2);
    }

    #[test]
    fn shm_mailbox_recover_dead_writer_avoids_slot_aliasing() {
        let mb = ShmMailboxLayout::<VelCmd>::new(DOMAIN_PD_AI);
        let mut rx = mb.attach_reader().expect("rx");

        let mut tx = mb.attach_writer().expect("tx");
        tx.publish(
            Tag::new(100, 0),
            500,
            1,
            VelCmd {
                mm_per_s: 150,
                seq: 1,
            },
        )
        .expect("pub1");
        assert_eq!(rx.latest_envelope().expect("ok").expect("frame").payload.seq, 1);

        // Publish an unread frame, then simulate SIGKILL by skipping Drop on `tx`.
        tx.publish(
            Tag::new(200, 0),
            500,
            1,
            VelCmd {
                mm_per_s: 180,
                seq: 2,
            },
        )
        .expect("pub2");
        core::mem::forget(tx);

        assert!(matches!(mb.attach_writer(), Err(ShmError::AlreadyClaimed)));

        let mid_before = mb.state.load(Ordering::Acquire) & TB_IDX_MASK;
        let front_before = rx.front;
        let free_back = unsafe { mb.recover_dead_writer(&rx) }.expect("recover");
        assert!(free_back < 3);
        assert_ne!(free_back, front_before);
        assert_ne!(free_back, mid_before);
        assert_eq!(mb.state.load(Ordering::Acquire) & TB_DIRTY_BIT, 0);

        // Unconsumed pre-crash frame was dropped; reader still sees complete frame 1.
        assert_eq!(rx.latest_envelope().expect("ok").expect("frame").payload.seq, 1);

        // Respawned writer gets `free_back` without aliasing `rx.front` or `mid`.
        let mut tx2 = mb.attach_writer().expect("tx2");
        assert_eq!(tx2.back, free_back);
        tx2.publish(
            Tag::new(300, 0),
            500,
            2,
            VelCmd {
                mm_per_s: 220,
                seq: 3,
            },
        )
        .expect("pub3");
        assert_eq!(rx.latest_envelope().expect("ok").expect("frame").payload.seq, 3);
    }
}
