use rustc_hash::FxHashSet;
use silver_common::{LOCAL_GOSSIP_STREAM_ID, P2pStreamId, PeerConnectionId};

/// Connections whose PQ proof failed this slot. Ignoring their later proofs
/// unverified bounds one peer's burst to one verify per slot.
#[derive(Default)]
pub(in crate::tile) struct MutedPeers(FxHashSet<PeerConnectionId>);

impl MutedPeers {
    pub(in crate::tile) fn mute(&mut self, stream_id: P2pStreamId) {
        if stream_id != LOCAL_GOSSIP_STREAM_ID {
            self.0.insert(stream_id.peer());
        }
    }

    pub(in crate::tile) fn ignores(&self, stream_id: P2pStreamId) -> bool {
        self.0.contains(&stream_id.peer())
    }

    pub(in crate::tile) fn clear(&mut self) {
        self.0.clear();
    }
}
