use silver_beacon_state_data::Slot;
use silver_common::{
    Nanos,
    ssz_view::{ATTESTATION_DATA_SIZE, AttestationDataView},
};

use super::{
    super::{
        proof_sources::ProofSources, proof_targets::BlockTarget, slot_aggregates::StoredAggregate,
        slot_votes::VoteGroup,
    },
    pick::NamedData,
};
use crate::stf::ChainCheckpoints;

/// The stored votes and aggregates one local block proof may merge.
#[derive(Clone, Copy)]
pub(super) struct BlockProofFilter<'a> {
    pub slot: Slot,
    pub block: &'a BlockTarget,
    pub sources: &'a ProofSources,
    pub head: Option<ChainCheckpoints>,
    pub now: Nanos,
    pub imported: Slot,
}

impl<'a> BlockProofFilter<'a> {
    pub(super) fn aggregates(self) -> impl Iterator<Item = (usize, &'a StoredAggregate)> {
        self.block
            .input_slots(self.slot, self.now, self.imported)
            .filter_map(move |input| self.sources.slot(input))
            .flat_map(|entry| entry.aggregates.indexed())
            .filter(move |(_, stored)| self.packs(&stored.group.committee.data))
    }

    pub(super) fn vote_groups(self) -> impl Iterator<Item = VoteGroup<'a>> {
        let slots = move || self.block.vote_slots(self.slot, self.now, self.imported);
        self.heads()
            .into_heads()
            .filter(move |(slot, _)| slots().any(|open| open == *slot))
            .flat_map(move |(slot, data)| {
                self.sources
                    .slot(slot)
                    .into_iter()
                    .flat_map(move |entry| entry.votes.head_groups(&data))
            })
    }

    /// The heads the proof names, then the leading heads of each open vote
    /// slot, the oldest slot first, while the data cap admits them. A proof
    /// never drops a head.
    ///
    /// A leading head whose votes are all on chain keeps its place. A head
    /// outside the lead then waits, though the proof has room for it.
    fn heads(self) -> NamedData {
        let mut named = NamedData::of(&self.block.proof);
        for slot in self.block.vote_slots(self.slot, self.now, self.imported) {
            let Some(entry) = self.sources.slot(slot) else { continue };
            for data in entry.votes.leading() {
                if named.admits(data) && self.packs(data) {
                    named.add(data);
                }
            }
        }
        named
    }

    /// One proof covers a block's attestations, so a data the block may not
    /// include would cost it all of them. A proof never drops a data, so
    /// this holds back those without the target flag too.
    fn packs(self, data: &[u8; ATTESTATION_DATA_SIZE]) -> bool {
        let data = AttestationDataView::new(data);
        self.head.is_none_or(|head| head.packs_with_target(data))
    }
}
