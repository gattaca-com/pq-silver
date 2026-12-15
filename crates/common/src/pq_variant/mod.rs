pub mod leanvm;
pub(crate) mod pq_aggregation;
pub(crate) mod pq_events;
pub(crate) mod pq_measurement;

use crate::{
    ForkName, GossipTopic, compute_subnet_for_attestation,
    ssz_view::{
        AttesterSlashingPqView, SignedAggregateAndProofPqView, SignedAggregateHeaderPqView,
    },
};

impl GossipTopic {
    pub(crate) const fn removed_by_variant(self) -> bool {
        false
    }

    pub(crate) fn check_variant_message(self, bytes: &[u8]) -> bool {
        match self {
            Self::BeaconAggregateAndProof => SignedAggregateAndProofPqView::check_size(bytes),
            Self::BeaconAggregateAndProofSegment => SignedAggregateHeaderPqView::check_size(bytes),
            Self::AttesterSlashing => AttesterSlashingPqView::check_size(bytes),
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlotSubnets {
    pub slot: u64,
    pub attesting: u64,
    pub aggregating: u64,
    pub aggregator_positions: u64,
}

impl SlotSubnets {
    pub const SIZE: usize = 4 * size_of::<u64>();
    pub const POSITIONS_PER_SUBNET: u64 = 4;

    pub fn pq_aggregator(
        slot: u64,
        committees_at_slot: u64,
        committee_index: u64,
        position: u64,
    ) -> Self {
        let subnet =
            compute_subnet_for_attestation(ForkName::Pq, committees_at_slot, slot, committee_index);
        Self {
            slot,
            attesting: 1 << subnet,
            aggregating: 1 << subnet,
            aggregator_positions: Self::position_bit(subnet, position),
        }
    }

    /// The `aggregator_positions` bit of `position` on `subnet`. Zero when
    /// either is out of range.
    pub fn position_bit(subnet: u64, position: u64) -> u64 {
        if position >= Self::POSITIONS_PER_SUBNET {
            return 0;
        }
        1u64.checked_shl((subnet * Self::POSITIONS_PER_SUBNET + position) as u32).unwrap_or(0)
    }

    pub fn last_aggregator_position(positions: u64, subnet: u64) -> Option<u64> {
        let places = (1 << Self::POSITIONS_PER_SUBNET) - 1;
        let held = positions.checked_shr((subnet * Self::POSITIONS_PER_SUBNET) as u32)? & places;
        (held != 0).then(|| u64::from(held.ilog2()))
    }

    pub fn encode(&self, out: &mut [u8]) {
        out[..8].copy_from_slice(&self.slot.to_le_bytes());
        out[8..16].copy_from_slice(&self.attesting.to_le_bytes());
        out[16..24].copy_from_slice(&self.aggregating.to_le_bytes());
        out[24..Self::SIZE].copy_from_slice(&self.aggregator_positions.to_le_bytes());
    }

    pub fn decode_all(bytes: &[u8]) -> impl Iterator<Item = Self> {
        let word = |record: &[u8], at: usize| {
            u64::from_le_bytes(record[at..at + 8].try_into().expect("8 bytes"))
        };
        bytes.as_chunks::<{ Self::SIZE }>().0.iter().map(move |record| Self {
            slot: word(record, 0),
            attesting: word(record, 8),
            aggregating: word(record, 16),
            aggregator_positions: word(record, 24),
        })
    }
}
