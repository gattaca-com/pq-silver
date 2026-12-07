use rustc_hash::FxHashSet;
use silver_common::{LOCAL_GOSSIP_STREAM_ID, P2pStreamId};

use crate::counters::BeaconStateCounters;

/// Connections whose PQ proof failed this slot. Ignoring their later proofs
/// unverified bounds one peer's burst to one verify per slot.
#[derive(Debug, Default)]
pub(super) struct MutedPeers(FxHashSet<usize>);

impl MutedPeers {
    pub(super) fn mute(&mut self, stream_id: P2pStreamId) {
        if stream_id != LOCAL_GOSSIP_STREAM_ID {
            self.0.insert(stream_id.peer());
            BeaconStateCounters::MutedPeersLen.set(self.0.len() as u64);
        }
    }

    pub(super) fn ignores(&self, stream_id: P2pStreamId) -> bool {
        let muted = self.0.contains(&stream_id.peer());
        if muted {
            BeaconStateCounters::PqGossipMutedIgnored.inc();
        }
        muted
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) fn clear(&mut self) {
        self.0.clear();
        BeaconStateCounters::MutedPeersLen.set(0);
    }
}
