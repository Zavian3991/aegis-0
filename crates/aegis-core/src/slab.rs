use core::array::from_fn;
use core::cell::Cell;

use crate::firewall::{
    evaluate_tick, EventSlabHeader, SafetyPolicy, StepOutcome, Tag, Untrusted,
};

/// Header flag bit set when at least one item was dropped or overwritten.
pub const FLAG_OVERFLOW: u16 = 1 << 0;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OverflowPolicy {
    /// Preserve earliest unread entries; reject incoming writes while full.
    DropNewest,
    /// Preserve freshest entries; advance the tail over the oldest entry when full.
    OverwriteOldest,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PushStatus {
    Ok,
    DroppedNewest,
    OverwroteOldest,
}

/// Fixed-capacity, heap-free SPSC ring buffer (single-core / simulation safe; `!Sync`).
pub struct RingSlab<T: Copy, const N: usize> {
    slots: [Cell<Option<T>>; N],
    head: Cell<usize>,
    tail: Cell<usize>,
    len: Cell<usize>,
    dropped: Cell<u32>,
    policy: OverflowPolicy,
}

impl<T: Copy, const N: usize> RingSlab<T, N> {
    const NON_ZERO: () = assert!(N > 0, "RingSlab capacity N must be greater than 0");

    /// Creates an empty ring. (On Rust 1.79+, `[const { Cell::new(None) }; N]` can make this `const fn`.)
    pub fn new(policy: OverflowPolicy) -> Self {
        let _ = Self::NON_ZERO;
        Self {
            slots: from_fn(|_| Cell::new(None)),
            head: Cell::new(0),
            tail: Cell::new(0),
            len: Cell::new(0),
            dropped: Cell::new(0),
            policy,
        }
    }

    /// Exclusively splits the ring into one writer and one reader until both drop.
    pub fn split(&mut self) -> (Producer<'_, T, N>, Consumer<'_, T, N>) {
        (Producer { slab: self }, Consumer { slab: self })
    }

    pub fn len(&self) -> usize {
        self.len.get()
    }

    pub fn is_empty(&self) -> bool {
        self.len.get() == 0
    }

    pub fn dropped_count(&self) -> u32 {
        self.dropped.get()
    }

    /// Captures ring occupancy and overflow state into a 64-byte ABI header.
    pub fn snapshot_header(
        &self,
        domain_id: u16,
        tag: Tag,
        horizon_ns: u64,
        expected_epoch: u64,
    ) -> EventSlabHeader {
        let dropped = self.dropped.get();
        EventSlabHeader {
            domain_id,
            flags: if dropped > 0 { FLAG_OVERFLOW } else { 0 },
            dropped_count: dropped,
            tag,
            horizon_ns,
            expected_epoch,
            row_count: u32::try_from(self.len.get()).unwrap_or(u32::MAX),
            _reserved: [0u8; 20],
        }
    }

    fn next_idx(idx: usize) -> usize {
        let next = idx.wrapping_add(1);
        if next >= N {
            0
        } else {
            next
        }
    }
}

/// Affine single-writer handle (intentionally neither `Copy` nor `Clone`).
pub struct Producer<'a, T: Copy, const N: usize> {
    slab: &'a RingSlab<T, N>,
}

impl<'a, T: Copy, const N: usize> Producer<'a, T, N> {
    pub fn push(&mut self, item: T) -> PushStatus {
        let len = self.slab.len.get();
        let head = self.slab.head.get();

        if len == N {
            let dropped = self.slab.dropped.get().saturating_add(1);
            match self.slab.policy {
                OverflowPolicy::DropNewest => {
                    self.slab.dropped.set(dropped);
                    return PushStatus::DroppedNewest;
                }
                OverflowPolicy::OverwriteOldest => {
                    self.slab.slots[head].set(Some(item));
                    let next = RingSlab::<T, N>::next_idx(head);
                    self.slab.head.set(next);
                    self.slab.tail.set(RingSlab::<T, N>::next_idx(self.slab.tail.get()));
                    self.slab.dropped.set(dropped);
                    return PushStatus::OverwroteOldest;
                }
            }
        }

        self.slab.slots[head].set(Some(item));
        self.slab.head.set(RingSlab::<T, N>::next_idx(head));
        self.slab.len.set(len + 1);
        PushStatus::Ok
    }

    pub fn dropped_count(&self) -> u32 {
        self.slab.dropped_count()
    }

    pub fn snapshot_header(
        &self,
        domain_id: u16,
        tag: Tag,
        horizon_ns: u64,
        expected_epoch: u64,
    ) -> EventSlabHeader {
        self.slab
            .snapshot_header(domain_id, tag, horizon_ns, expected_epoch)
    }
}

/// Affine single-reader handle (intentionally neither `Copy` nor `Clone`).
pub struct Consumer<'a, T: Copy, const N: usize> {
    slab: &'a RingSlab<T, N>,
}

impl<'a, T: Copy, const N: usize> Consumer<'a, T, N> {
    pub fn pop(&mut self) -> Option<T> {
        let len = self.slab.len.get();
        if len == 0 {
            return None;
        }
        let tail = self.slab.tail.get();
        let item = self.slab.slots[tail].take();
        self.slab.tail.set(RingSlab::<T, N>::next_idx(tail));
        self.slab.len.set(len - 1);
        item
    }

    pub fn len(&self) -> usize {
        self.slab.len()
    }

    pub fn is_empty(&self) -> bool {
        self.slab.is_empty()
    }

    pub fn dropped_count(&self) -> u32 {
        self.slab.dropped_count()
    }
}

/// Latest-wins mailbox decoupling an untrusted producer (`PD-AI`) from `PD-Crit`.
pub struct AnytimeMailbox<P: Copy> {
    slot: Cell<Option<Untrusted<P>>>,
    unread: Cell<bool>,
    overwritten: Cell<u32>,
}

impl<P: Copy> AnytimeMailbox<P> {
    pub const fn new() -> Self {
        Self {
            slot: Cell::new(None),
            unread: Cell::new(false),
            overwritten: Cell::new(0),
        }
    }

    pub fn split(&mut self) -> (MailboxWriter<'_, P>, MailboxReader<'_, P>) {
        (MailboxWriter { mb: self }, MailboxReader { mb: self })
    }
}

impl<P: Copy> Default for AnytimeMailbox<P> {
    fn default() -> Self {
        Self::new()
    }
}

/// Single-writer handle into `AnytimeMailbox`.
pub struct MailboxWriter<'a, P: Copy> {
    mb: &'a AnytimeMailbox<P>,
}

impl<'a, P: Copy> MailboxWriter<'a, P> {
    /// Replaces the proposal slot unconditionally (intentionally allows testing out-of-order tags).
    pub fn publish(&mut self, msg: Untrusted<P>) {
        if self.mb.unread.get() {
            let next = self.mb.overwritten.get().saturating_add(1);
            self.mb.overwritten.set(next);
        }
        self.mb.slot.set(Some(msg));
        self.mb.unread.set(true);
    }

    pub fn overwritten_count(&self) -> u32 {
        self.mb.overwritten.get()
    }
}

/// Single-reader handle for `PD-Crit`. Never blocks waiting on the writer.
pub struct MailboxReader<'a, P: Copy> {
    mb: &'a AnytimeMailbox<P>,
}

impl<'a, P: Copy> MailboxReader<'a, P> {
    pub fn peek_latest(&self) -> Option<Untrusted<P>> {
        self.mb.unread.set(false);
        self.mb.slot.get()
    }

    pub fn take_latest(&mut self) -> Option<Untrusted<P>> {
        self.mb.unread.set(false);
        self.mb.slot.take()
    }

    pub fn overwritten_count(&self) -> u32 {
        self.mb.overwritten.get()
    }

    /// Evaluates the latest proposal if present; caller handles `None` with `policy.fallback(state)`.
    pub fn eval_latest<Pol>(
        &self,
        policy: &Pol,
        state: &Pol::State,
        now_ns: u64,
        current_epoch: u64,
    ) -> Option<StepOutcome<Pol::Command>>
    where
        Pol: SafetyPolicy<Proposal = P>,
    {
        let msg = self.peek_latest()?;
        Some(evaluate_tick(policy, &msg, state, now_ns, current_epoch))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    struct VelCmd(i32);

    struct ClampPolicy;

    impl SafetyPolicy for ClampPolicy {
        type Proposal = VelCmd;
        type Command = VelCmd;
        type State = i32;

        fn verify(&self, proposal: &VelCmd, max_speed: &i32) -> Result<VelCmd, &'static str> {
            let limit = (*max_speed).max(0) as u32;
            if proposal.0.unsigned_abs() <= limit {
                Ok(*proposal)
            } else {
                Err("OUT_OF_ENVELOPE")
            }
        }

        fn fallback(&self, _state: &i32) -> VelCmd {
            VelCmd(0)
        }
    }

    #[test]
    fn ring_drop_newest_keeps_oldest_and_counts_overflow() {
        let mut slab = RingSlab::<u32, 2>::new(OverflowPolicy::DropNewest);
        let (mut tx, mut rx) = slab.split();

        assert_eq!(tx.push(10), PushStatus::Ok);
        assert_eq!(tx.push(20), PushStatus::Ok);
        assert_eq!(tx.push(30), PushStatus::DroppedNewest);
        assert_eq!(tx.dropped_count(), 1);
        assert_eq!(rx.pop(), Some(10));
        assert_eq!(rx.pop(), Some(20));
        assert_eq!(rx.pop(), None);
    }

    #[test]
    fn ring_overwrite_oldest_keeps_freshest_and_sets_header_flag() {
        let mut slab = RingSlab::<u32, 3>::new(OverflowPolicy::OverwriteOldest);
        let (mut tx, mut rx) = slab.split();

        assert_eq!(tx.push(1), PushStatus::Ok);
        assert_eq!(tx.push(2), PushStatus::Ok);
        assert_eq!(tx.push(3), PushStatus::Ok);
        assert_eq!(rx.pop(), Some(1));
        assert_eq!(tx.push(4), PushStatus::Ok);
        assert_eq!(tx.push(5), PushStatus::OverwroteOldest);

        let hdr = tx.snapshot_header(2, Tag::new(500, 1), 1_000, 3);
        assert_eq!(hdr.row_count, 3);
        assert_eq!(hdr.dropped_count, 1);
        assert_eq!(hdr.flags & FLAG_OVERFLOW, FLAG_OVERFLOW);

        assert_eq!(rx.pop(), Some(3));
        assert_eq!(rx.pop(), Some(4));
        assert_eq!(rx.pop(), Some(5));
        assert_eq!(rx.pop(), None);
    }

    #[test]
    fn mailbox_counts_unread_overwrites_and_evaluates_latest() {
        let mut mb = AnytimeMailbox::<VelCmd>::new();
        let (mut writer, reader) = mb.split();

        assert!(reader.eval_latest(&ClampPolicy, &500, 300, 1).is_none());

        writer.publish(Untrusted::new(VelCmd(900), Tag::new(100, 0), 500, 1));
        writer.publish(Untrusted::new(VelCmd(250), Tag::new(200, 0), 500, 1));
        assert_eq!(reader.overwritten_count(), 1);

        let out = reader
            .eval_latest(&ClampPolicy, &500, 300, 1)
            .expect("proposal present");
        assert!(matches!(out, StepOutcome::Accepted(_)));
        assert_eq!(out.command().value(), VelCmd(250));

        // Reading cleared `unread`, so the next publish should not increment overwrites.
        writer.publish(Untrusted::new(VelCmd(300), Tag::new(350, 0), 500, 1));
        assert_eq!(reader.overwritten_count(), 1);
    }
}
