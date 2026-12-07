use std::collections::VecDeque;

use silver_common::{LOCAL_GOSSIP_STREAM_ID, NewGossipMsg, TRead};

use crate::counters::BeaconStateCounters;

#[derive(Clone, Copy, Debug)]
pub(super) enum Lost {
    Refused,
    Evicted,
    Unreadable,
    Syncing,
}

/// The pin holds the reader's tail, so the bytes stay readable until the
/// tcache's lag eviction drops it.
pub(super) struct ParkedSlashing {
    pub(super) msg: NewGossipMsg,
    pub(super) pin: TRead,
}

/// Gossip PQ attester slashings checked up to the proof verify.
#[derive(Default)]
pub(super) struct ParkedSlashings {
    queue: VecDeque<ParkedSlashing>,
    lost_this_slot: u32,
}

impl ParkedSlashings {
    const CAPACITY: usize = 16;
    const LOGGED_LOSSES_PER_SLOT: u32 = 16;

    /// When full, the peer holding the most entries loses its newest one;
    /// the arrival is refused instead when its own peer holds the most.
    pub(super) fn park(&mut self, slashing: ParkedSlashing) -> Option<(ParkedSlashing, Lost)> {
        debug_assert_ne!(
            slashing.msg.stream_id, LOCAL_GOSSIP_STREAM_ID,
            "a local slashing gets no verdict here"
        );
        let mut dropped = None;
        if self.queue.len() == Self::CAPACITY {
            let held = |peer| self.queue.iter().filter(|s| s.msg.stream_id.peer() == peer).count();
            let (newest, most) = (self.queue.iter().enumerate())
                .map(|(i, s)| (i, held(s.msg.stream_id.peer())))
                .max_by_key(|&(_, held)| held)
                .expect("a full queue");
            if held(slashing.msg.stream_id.peer()) >= most {
                return Some((slashing, Lost::Refused));
            }
            dropped = self.queue.remove(newest).map(|evicted| (evicted, Lost::Evicted));
        }
        self.queue.push_back(slashing);
        BeaconStateCounters::PqSlashingParked.inc();
        dropped
    }

    pub(super) fn pop_front(&mut self) -> Option<ParkedSlashing> {
        self.queue.pop_front()
    }

    /// Whether the loss is among those logged this slot.
    pub(super) fn lose(&mut self, lost: Lost) -> bool {
        let counter = match lost {
            Lost::Refused => BeaconStateCounters::PqSlashingRefused,
            Lost::Evicted => BeaconStateCounters::PqSlashingEvicted,
            Lost::Unreadable => BeaconStateCounters::PqSlashingUnreadable,
            Lost::Syncing => BeaconStateCounters::PqSlashingDroppedSyncing,
        };
        counter.inc();
        self.lost_this_slot += 1;
        self.lost_this_slot <= Self::LOGGED_LOSSES_PER_SLOT
    }

    /// The slashings lost this slot.
    pub(super) fn end_slot(&mut self) -> u32 {
        BeaconStateCounters::ParkedSlashingsLen.set(self.queue.len() as u64);
        std::mem::take(&mut self.lost_this_slot)
    }
}
