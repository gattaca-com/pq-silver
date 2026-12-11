use std::ops::RangeInclusive;

use flux::{
    timing::{IngestionTime, Nanos},
    type_hash_derive::TypeHash,
};
use silver_beacon_state_data::{B256, Slot, pq::MIN_ATTESTATION_INCLUSION_DELAY_PQ};

use super::{
    PqAggregateSample, PqEvent, PqTarget, TCacheRead, WoofAggregateInput, leanvm::MAX_GROUPS,
};
use crate::{
    ChainCheckpoints, declare_counters,
    ssz_view::{MAX_COMMITTEES_PER_SLOT_PQ, MAX_VALIDATORS_PER_COMMITTEE},
};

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

pub const PQ_COMMITTEE_RANGE: usize = 118;
pub const PQ_KEYS_PER_MESSAGE: usize = 13;
const ON_CHAIN_BYTES: usize = MAX_VALIDATORS_PER_COMMITTEE / 8;

/// Every `pq_inputs` slot is as large as the largest variant, so a larger
/// one would widen all 2^16 of them.
const _: () = assert!(size_of::<PqInput>() <= 504);

/// What the beacon state tile tells the PQ aggregator. Times since genesis
/// are stamped where the input happened, as an input may wait out a proof.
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
    /// aggregate in `PqInput`, naming its slot, one committee and the bits of
    /// its members. `shuffling` is the tag of the shuffling that verified it.
    /// The aggregate is framed as `woof` says.
    Aggregate {
        read: TCacheRead,
        shuffling: u64,
        message: B256,
        woof: WoofAggregateInput,
        sample: PqAggregateSample,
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
    /// One included attestation's bits for one committee of `slot`: the
    /// members whose votes a block included.
    OnChain {
        slot: Slot,
        shuffling: u64,
        committee: u16,
        bits: [u8; ON_CHAIN_BYTES],
    },
    /// Members `offset..offset + len` of a committee of `slot`, as the
    /// shuffling tagged `shuffling` has it.
    Committee {
        slot: Slot,
        shuffling: u64,
        committee: u16,
        offset: u16,
        len: u8,
        validators: [u32; PQ_COMMITTEE_RANGE],
    },
    /// The public keys of validators `first..first + len`.
    ValidatorKeys {
        first: u32,
        len: u8,
        keys: [B256; PQ_KEYS_PER_MESSAGE],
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
    /// `attested` holds one flag per committee member, in committee order.
    pub fn on_chain(
        slot: Slot,
        shuffling: u64,
        committee: u16,
        attested: impl Iterator<Item = bool>,
    ) -> Self {
        let mut bits = [0; ON_CHAIN_BYTES];
        for (position, _) in attested.enumerate().filter(|(_, attested)| *attested) {
            bits[position / 8] |= 1 << (position % 8);
        }
        Self::OnChain { slot, shuffling, committee, bits }
    }

    /// One message per `PQ_COMMITTEE_RANGE` members of a committee.
    pub fn committee_ranges(
        slot: Slot,
        shuffling: u64,
        committee: u16,
        members: &[u32],
    ) -> impl Iterator<Item = Self> + '_ {
        members.chunks(PQ_COMMITTEE_RANGE).enumerate().map(move |(index, range)| {
            let mut validators = [0; PQ_COMMITTEE_RANGE];
            validators[..range.len()].copy_from_slice(range);
            let (offset, len) = ((index * PQ_COMMITTEE_RANGE) as u16, range.len() as u8);
            Self::Committee { slot, shuffling, committee, offset, len, validators }
        })
    }

    pub fn validator_keys(first: u32, keys: impl IntoIterator<Item = B256>) -> Self {
        let mut keys = keys.into_iter();
        let mut taken = [[0; 32]; PQ_KEYS_PER_MESSAGE];
        let len = taken.iter_mut().zip(keys.by_ref()).map(|(out, key)| *out = key).count();
        debug_assert!(keys.next().is_none(), "more than {PQ_KEYS_PER_MESSAGE} keys");
        Self::ValidatorKeys { first, len: len as u8, keys: taken }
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
        // Aggregates and on-chain marks dropped for a committee member or a
        // key the validator tables lack, or hold only under another shuffling.
        PqTableHoles,
    }
}
