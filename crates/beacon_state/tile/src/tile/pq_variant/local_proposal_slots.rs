use std::collections::BTreeSet;

use silver_beacon_state_data::Slot;
use silver_common::pool;

/// The block slots a local validator proposes, until they pass the floor.
#[derive(Default)]
pub(in crate::tile) struct LocalProposalSlots(BTreeSet<Slot>);

impl LocalProposalSlots {
    pub(in crate::tile) fn set(&mut self, slots: &[Slot]) {
        self.0.extend(slots);
    }

    pub(in crate::tile) fn prune_before(&mut self, floor: Slot) {
        self.0.retain(|&slot| slot > floor);
    }

    /// Whether a local block may include the votes of attestation slot `slot`.
    pub(in crate::tile) fn block_wants_votes(&self, slot: Slot) -> bool {
        self.0.iter().any(|&block| pool(block).contains(&slot))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_proposal_slots_want_the_votes_of_their_pools_until_pruned() {
        let mut slots = LocalProposalSlots::default();
        let block = 50;
        assert!(!slots.block_wants_votes(block - 2));
        slots.set(&[block]);
        for slot in 0..block + 2 {
            assert_eq!(slots.block_wants_votes(slot), pool(block).contains(&slot), "slot {slot}");
        }
        slots.prune_before(block - 1);
        assert!(slots.block_wants_votes(block - 2), "the block is still ahead");
        slots.prune_before(block);
        assert!(!slots.block_wants_votes(block - 2));
    }
}
