use rustc_hash::FxHashMap;
use silver_beacon_state_data::Slot;
use silver_common::{
    PqAggregationCounters,
    ssz_view::{MAX_VALIDATORS_PER_COMMITTEE, SigningRoot, XMSSPubkey},
};

use super::{
    claims::{Claim, claim},
    proof_sources::VALIDATOR_INDEX_CAP,
};

const HOLE: u32 = u32::MAX;

/// A committee of `slot` as the shuffling tagged `shuffling` has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct CommitteeKey {
    pub slot: Slot,
    pub shuffling: u64,
    pub committee: u16,
}

/// Committees and a public key per validator index, as the beacon state tile
/// sends them. A member or key not yet sent is a hole; a resend fills it.
/// Each shuffling of a committee is its own entry, so a reorg never mixes two.
#[derive(Default)]
pub(super) struct ValidatorTables {
    committees: FxHashMap<CommitteeKey, Vec<u32>>,
    keys: Vec<Option<XMSSPubkey>>,
    floor: Slot,
}

impl ValidatorTables {
    pub(super) fn add_committee(&mut self, key: CommitteeKey, offset: usize, validators: &[u32]) {
        if self.is_below_floor(key.slot) {
            return;
        }
        let end = offset + validators.len();
        if end > MAX_VALIDATORS_PER_COMMITTEE {
            silver_log::error!(?key, end, "PQ committee range past the committee cap");
            return;
        }
        let members = self.committees.entry(key).or_default();
        if members.len() < end {
            members.resize(end, HOLE);
        }
        members[offset..end].copy_from_slice(validators);
    }

    pub(super) fn add_keys(&mut self, first: u32, keys: &[XMSSPubkey]) {
        let (first, end) = (first as usize, first as usize + keys.len());
        if end > VALIDATOR_INDEX_CAP {
            silver_log::error!(first, end, "PQ validator keys above the index cap");
            return;
        }
        if self.keys.len() < end {
            self.keys.resize(end, None);
        }
        self.keys[first..end].iter_mut().zip(keys).for_each(|(out, key)| *out = Some(*key));
    }

    pub(super) fn prune_before(&mut self, floor: Slot) {
        self.floor = self.floor.max(floor);
        let floor = self.floor;
        self.committees.retain(|key, _| key.slot >= floor);
    }

    pub(super) fn is_below_floor(&self, slot: Slot) -> bool {
        slot < self.floor
    }

    /// The validators at `positions` of a committee. `None`, and counted, at
    /// a hole.
    pub(super) fn validators(
        &self,
        key: CommitteeKey,
        positions: impl Iterator<Item = usize>,
    ) -> Option<Vec<u32>> {
        let members = self.committees.get(&key);
        let member = |position: usize| members?.get(position).copied().filter(|&v| v != HOLE);
        let validators: Option<Vec<_>> = positions.map(member).collect();
        if validators.is_none() {
            silver_log::debug!(?key, "PQ committee hole");
            PqAggregationCounters::PqTableHoles.inc();
        }
        validators
    }

    /// The claims of `validators` on `message`. `None`, and counted, at a
    /// key hole.
    pub(super) fn claims(&self, validators: &[u32], message: &SigningRoot) -> Option<Vec<Claim>> {
        let keyed = |&validator: &u32| {
            let key = self.keys.get(validator as usize).copied()??;
            Some(claim(&key, message))
        };
        let claims: Option<Vec<_>> = validators.iter().map(keyed).collect();
        if claims.is_none() {
            silver_log::debug!("PQ validator key hole");
            PqAggregationCounters::PqTableHoles.inc();
        }
        claims
    }
}

/// The set positions of `bits`, least significant bit first.
pub(super) fn set_positions(bits: &[u8]) -> impl Iterator<Item = usize> + '_ {
    (0..8 * bits.len()).filter(|position| bits[position / 8] >> (position % 8) & 1 == 1)
}

#[cfg(test)]
mod tests;
