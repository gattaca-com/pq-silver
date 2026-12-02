use silver_beacon_state_data::{B256, Slot};
use silver_common::{
    ssz_hash::hash_attestation_data,
    ssz_view::{ATTESTATION_DATA_SIZE, SINGLE_ATT_PQ_SIZE},
};

use super::fixture::SlotVotes;

/// Builds a replayed slot's votes from the fixture's committee and
/// signatures. Committee 0 is the slot's only committee.
pub struct VoteBuilder {
    slots: Vec<SlotVotes>,
}

impl VoteBuilder {
    pub fn new(slots: Vec<SlotVotes>) -> Self {
        Self { slots }
    }

    pub fn committee_len(&self, slot: Slot) -> Option<usize> {
        self.votes(slot).map(|votes| votes.votes.len())
    }

    pub fn validator(&self, slot: Slot, position: usize) -> u32 {
        self.votes(slot).expect("a fixture slot").votes[position].validator
    }

    pub fn data_root(&self, slot: Slot) -> B256 {
        hash_attestation_data(&self.votes(slot).expect("a fixture slot").data)
    }

    /// The `SingleAttestation` of the member at `position`.
    pub fn write(&self, slot: Slot, position: usize, out: &mut [u8]) {
        let slot_votes = self.votes(slot).expect("a fixture slot");
        let vote = &slot_votes.votes[position];
        let out: &mut [u8; SINGLE_ATT_PQ_SIZE] = out.try_into().expect("a single attestation");
        out[..8].fill(0);
        out[8..16].copy_from_slice(&u64::from(vote.validator).to_le_bytes());
        out[16..16 + ATTESTATION_DATA_SIZE].copy_from_slice(&slot_votes.data);
        out[16 + ATTESTATION_DATA_SIZE..].copy_from_slice(&vote.signature);
    }

    fn votes(&self, slot: Slot) -> Option<&SlotVotes> {
        self.slots.iter().find(|votes| votes.slot == slot)
    }
}
