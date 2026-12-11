use std::ops::RangeInclusive;

use flux::{
    timing::{IngestionTime, Nanos},
    type_hash_derive::TypeHash,
};
use silver_beacon_state_data::{B256, Slot, pq::MIN_ATTESTATION_INCLUSION_DELAY_PQ};

use super::{
    PqAggregateSample, PqEvent, PqTarget, TCacheRead, WoofAggregateInput, leanvm::MAX_GROUPS,
};
use crate::{ChainCheckpoints, declare_counters, ssz_view::MAX_COMMITTEES_PER_SLOT_PQ};

/// Attestation slots a block proof may cover. A merge tells `MAX_GROUPS`
/// committees apart. Votes 2 to 5 slots old still earn the timely-source flag.
pub const POOL_SLOTS: Slot = (MAX_GROUPS / MAX_COMMITTEES_PER_SLOT_PQ) as Slot;

const PROPOSAL_WINDOW: usize = (MIN_ATTESTATION_INCLUSION_DELAY_PQ - 1 + POOL_SLOTS) as usize;

/// The attestation slots a block at `block_slot` may include.
pub fn pool(block_slot: Slot) -> RangeInclusive<Slot> {
    let newest = block_slot.saturating_sub(MIN_ATTESTATION_INCLUSION_DELAY_PQ);
    (newest + 1).saturating_sub(POOL_SLOTS)..=newest
}

/// The block slots at `wall_slot` whose proofs may take aggregates now.
/// The last is the last block whose pool holds `wall_slot`.
pub fn proposal_window(wall_slot: Slot) -> RangeInclusive<Slot> {
    wall_slot + 1..=wall_slot + PROPOSAL_WINDOW as Slot
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord, TypeHash)]
#[repr(C)]
pub struct LeafKey {
    pub slot: Slot,
    pub committee_index: u64,
    pub data_root: B256,
}

impl LeafKey {
    pub fn pq_target(&self) -> PqTarget {
        PqTarget::Aggregate {
            slot: self.slot,
            committee: self.committee_index as u16,
            data: PqEvent::data_id(&self.data_root),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, TypeHash)]
#[repr(C)]
pub enum TargetKey {
    AggregateProof(LeafKey),
    /// By block slot.
    BlockProof(Slot),
}

impl TargetKey {
    /// The attestation slot of an aggregate proof or the block slot of a block
    /// proof.
    pub fn slot(&self) -> Slot {
        match self {
            Self::AggregateProof(target) => target.slot,
            Self::BlockProof(slot) => *slot,
        }
    }

    pub fn pq_target(&self) -> PqTarget {
        match self {
            Self::AggregateProof(target) => target.pq_target(),
            Self::BlockProof(slot) => PqTarget::Block { slot: *slot },
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::AggregateProof(_) => "aggregate_proof",
            Self::BlockProof(_) => "block_proof",
        }
    }
}

/// The block slots of one `proposal_window` a local validator proposes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, TypeHash)]
#[repr(C)]
pub struct ProposalSlots {
    slots: [Slot; PROPOSAL_WINDOW],
    len: u8,
}

impl ProposalSlots {
    pub fn as_slice(&self) -> &[Slot] {
        &self.slots[..usize::from(self.len)]
    }
}

impl FromIterator<Slot> for ProposalSlots {
    /// Takes the first `PROPOSAL_WINDOW` slots, all one window holds.
    fn from_iter<I: IntoIterator<Item = Slot>>(slots: I) -> Self {
        let mut taken = Self::default();
        for (out, slot) in taken.slots.iter_mut().zip(slots) {
            *out = slot;
            taken.len += 1;
        }
        taken
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, TypeHash)]
#[repr(C)]
pub struct PqMember {
    pub validator: u32,
    pub pubkey: B256,
}

pub const PQ_MEMBERS_PER_CHUNK: usize = 4;
pub const PQ_VALIDATORS_PER_CHUNK: usize = 39;

// A chunk takes a queue slot no larger than a vote's.
const VOTE_SIZE: usize = size_of::<TCacheRead>() +
    size_of::<Nanos>() +
    4 * size_of::<u32>() +
    size_of::<Option<u64>>() +
    3 * size_of::<B256>();
const _: () = assert!(size_of::<[PqMember; PQ_MEMBERS_PER_CHUNK]>() < VOTE_SIZE);
const _: () = assert!(size_of::<[u32; PQ_VALIDATORS_PER_CHUNK]>() < VOTE_SIZE);

/// What the beacon state tile tells the PQ aggregator. Times since genesis
/// are stamped where the input happened, as an input may wait out a proof.
#[expect(clippy::large_enum_variant, reason = "carried by value in a spine queue slot")]
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C, u8)]
pub enum PqInput {
    /// A verified vote a local aggregator or a local block wants. `read` is
    /// its single attestation in `PqInput`.
    Vote {
        read: TCacheRead,
        at: Nanos,
        validator: u32,
        committee_position: u32,
        committee_len: u32,
        committees_per_slot: u32,
        /// The last place a local aggregator holds in the vote's committee.
        last_position: Option<u64>,
        data_root: B256,
        message: B256,
        pubkey: B256,
    },
    /// A verified aggregate a local block wants. `read` is its signed
    /// aggregate in `PqInput`, framed as `woof` says. Its `count` members
    /// follow in `AggregateMembers` chunks, in attestation order.
    Aggregate {
        read: TCacheRead,
        count: u32,
        woof: WoofAggregateInput,
        message: B256,
        sample: PqAggregateSample,
    },
    AggregateMembers {
        members: [PqMember; PQ_MEMBERS_PER_CHUNK],
        len: u8,
    },
    DataServed {
        slot: Slot,
        data_root: B256,
    },
    AggregatorDuty {
        slot: Slot,
        committee: u16,
        due: Nanos,
        last_position: u64,
        known: IngestionTime,
        committee_len: u16,
        committees_per_slot: u8,
    },
    LocalProposals {
        slots: ProposalSlots,
        is_gloas: bool,
    },
    HeadCheckpoints(ChainCheckpoints),
    BlockImported {
        slot: Slot,
    },
    /// The `count` validators whose votes of `slot` a block included follow
    /// in `OnChainValidators` chunks.
    OnChain {
        slot: Slot,
        count: u32,
    },
    OnChainValidators {
        validators: [u32; PQ_VALIDATORS_PER_CHUNK],
        len: u8,
    },
    PruneBefore {
        floor: Slot,
    },
    ProofRead {
        target: TargetKey,
        at: Nanos,
    },
}

impl PqInput {
    /// The chunks that follow the `Aggregate` of `members`.
    pub fn member_chunks(members: &[PqMember]) -> impl Iterator<Item = Self> + '_ {
        members.chunks(PQ_MEMBERS_PER_CHUNK).map(|chunk| {
            let mut members = [PqMember::default(); PQ_MEMBERS_PER_CHUNK];
            members[..chunk.len()].copy_from_slice(chunk);
            Self::AggregateMembers { members, len: chunk.len() as u8 }
        })
    }

    /// The chunks that follow the `OnChain` of `validators`.
    pub fn validator_chunks(validators: &[u32]) -> impl Iterator<Item = Self> + '_ {
        validators.chunks(PQ_VALIDATORS_PER_CHUNK).map(|chunk| {
            let mut validators = [0; PQ_VALIDATORS_PER_CHUNK];
            validators[..chunk.len()].copy_from_slice(chunk);
            Self::OnChainValidators { validators, len: chunk.len() as u8 }
        })
    }

    pub fn is_chunk(&self) -> bool {
        matches!(self, Self::AggregateMembers { .. } | Self::OnChainValidators { .. })
    }
}

/// A new proof of `target` holding `claims` claims. `read` is its served
/// record in `PqOutput`.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct PqProof {
    pub target: TargetKey,
    pub claims: u32,
    pub read: TCacheRead,
}

declare_counters! {
    pub PqAggregationCounters => "pq_aggregation" {
        // PQ block proof. Offered: claims of every verified aggregate handed
        // to a merge, late and refused ones included; aggregates of one
        // committee repeat claims. Merged: distinct claims in the block proof
        // last updated.
        PqMergeClaimsOffered,
        PqMergedClaims: gauge,
        // Source slots cleared because their `PqInput` pins spanned more
        // than half the ring.
        PqInputSlotsCleared,
    }
}
