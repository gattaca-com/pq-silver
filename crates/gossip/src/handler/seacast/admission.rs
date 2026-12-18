use fxhash::FxHashMap;
use seacast_core::Bytes32;
use silver_common::SlotAggregators;

use super::woof::{AggregateId, TRACKED_SLOTS};

/// Beacon State's word is kept on the slots of a tracking window and the
/// next, a slot a place.
const SLOTS: usize = 8;
/// Bounds what is kept of the ids senders named while Beacon State has no
/// word on their slots, which leaves their aggregators unchecked.
const MAX_NAMED: usize = 1 << 16;

/// The checks of EIP-8529 an `AggregateID` passes before its header is
/// read: the topic's digest is that of the slot's epoch, the aggregator is
/// one of the slot's, and a sender names one aggregate a slot and
/// aggregator. A slot Beacon State has given no word on is not checked for
/// the first two.
pub(super) struct IdAdmission {
    slots: [Option<SlotAggregators>; SLOTS],
    /// By sender, slot and aggregator: the root of the aggregate it named.
    named: FxHashMap<(usize, u64, u64), Bytes32>,
    /// The slots before this one are forgotten.
    floor: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum IdVerdict {
    Take,
    Ignore(&'static str),
    Reject(&'static str),
}

impl Default for IdAdmission {
    fn default() -> Self {
        Self {
            slots: [None; SLOTS],
            named: FxHashMap::with_capacity_and_hasher(1024, Default::default()),
            floor: 0,
        }
    }
}

impl IdAdmission {
    pub(super) fn note(&mut self, aggregators: SlotAggregators) {
        if aggregators.slot >= self.floor {
            self.slots[aggregators.slot as usize % SLOTS] = Some(aggregators);
        }
    }

    /// `id` as `peer` named it on the topic of `fork_digest`. Taken, it is
    /// the one `peer` names of its slot and aggregator.
    pub(super) fn check(
        &mut self,
        peer: usize,
        id: &AggregateId,
        fork_digest: [u8; 4],
    ) -> IdVerdict {
        let word = self.slots[id.slot as usize % SLOTS].filter(|word| word.slot == id.slot);
        if let Some(word) = word {
            if word.fork_digest != fork_digest {
                return IdVerdict::Ignore("fork digest");
            }
            if !word.contains(id.aggregator_index) {
                return IdVerdict::Reject("not an aggregator");
            }
        }
        let key = (peer, id.slot, id.aggregator_index);
        match self.named.get(&key) {
            Some(root) if *root == id.header_root => IdVerdict::Take,
            Some(_) => IdVerdict::Reject("another id of the slot and aggregator"),
            None if self.named.len() >= MAX_NAMED => IdVerdict::Ignore("too many ids"),
            None => {
                self.named.insert(key, id.header_root);
                IdVerdict::Take
            }
        }
    }

    /// The ids of the slots whose tracking window ended at `wall_slot` are
    /// forgotten: no message about them is read.
    pub(super) fn clock(&mut self, wall_slot: u64) {
        let floor = wall_slot.saturating_sub(TRACKED_SLOTS + 1);
        if floor > self.floor {
            self.floor = floor;
            self.named.retain(|&(_, slot, _), _| slot >= floor);
        }
    }

    pub(super) fn peer_gone(&mut self, peer: usize) {
        self.named.retain(|&(named_by, ..), _| named_by != peer);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: [u8; 4] = [7; 4];

    fn id(slot: u64, aggregator_index: u64, root: u8) -> AggregateId {
        AggregateId { slot, aggregator_index, header_root: [root; 32] }
    }

    fn word(slot: u64, digest: [u8; 4], aggregators: &[u64]) -> SlotAggregators {
        let mut word = SlotAggregators::new(slot, digest);
        for &aggregator in aggregators {
            assert!(word.push(aggregator));
        }
        word
    }

    #[test]
    fn an_aggregator_of_the_slot_is_taken_and_another_validator_rejected() {
        let mut admission = IdAdmission::default();
        admission.note(word(9, DIGEST, &[3, 5]));
        assert_eq!(admission.check(1, &id(9, 5, 1), DIGEST), IdVerdict::Take);
        let verdict = admission.check(1, &id(9, 4, 1), DIGEST);
        assert_eq!(verdict, IdVerdict::Reject("not an aggregator"));
    }

    /// A slot without Beacon State's word, or with that of another slot in
    /// its place, is not checked for its aggregators.
    #[test]
    fn without_the_word_on_its_slot_an_aggregator_is_not_checked() {
        let mut admission = IdAdmission::default();
        assert_eq!(admission.check(1, &id(9, 4, 1), DIGEST), IdVerdict::Take);
        admission.note(word(9 + SLOTS as u64, DIGEST, &[3]));
        assert_eq!(admission.check(1, &id(9, 6, 1), DIGEST), IdVerdict::Take);
    }

    #[test]
    fn an_id_on_the_topic_of_another_digest_than_its_slot_is_ignored() {
        let mut admission = IdAdmission::default();
        admission.note(word(9, [6; 4], &[]));
        assert_eq!(admission.check(1, &id(9, 5, 1), DIGEST), IdVerdict::Ignore("fork digest"));
        admission.note(word(10, DIGEST, &[5]));
        assert_eq!(admission.check(1, &id(10, 5, 1), DIGEST), IdVerdict::Take);
    }

    /// A sender names one aggregate a slot and aggregator, again as often
    /// as it likes. Another sender may name another.
    #[test]
    fn a_sender_names_one_aggregate_of_a_slot_and_aggregator() {
        let mut admission = IdAdmission::default();
        assert_eq!(admission.check(1, &id(9, 5, 1), DIGEST), IdVerdict::Take);
        assert_eq!(admission.check(1, &id(9, 5, 1), DIGEST), IdVerdict::Take);
        let other = IdVerdict::Reject("another id of the slot and aggregator");
        assert_eq!(admission.check(1, &id(9, 5, 2), DIGEST), other);
        assert_eq!(admission.check(2, &id(9, 5, 2), DIGEST), IdVerdict::Take);
        assert_eq!(admission.check(1, &id(9, 6, 2), DIGEST), IdVerdict::Take);
        assert_eq!(admission.check(1, &id(10, 5, 2), DIGEST), IdVerdict::Take);
    }

    /// What a sender named is forgotten with its connection, and with the
    /// tracking window of its slot.
    #[test]
    fn named_ids_go_with_their_sender_and_their_window() {
        let mut admission = IdAdmission::default();
        admission.check(1, &id(9, 5, 1), DIGEST);
        admission.peer_gone(1);
        assert_eq!(admission.check(1, &id(9, 5, 2), DIGEST), IdVerdict::Take);
        admission.clock(9 + TRACKED_SLOTS + 1);
        assert_ne!(admission.check(1, &id(9, 5, 3), DIGEST), IdVerdict::Take);
        admission.clock(9 + TRACKED_SLOTS + 2);
        assert!(admission.named.is_empty());
    }
}
