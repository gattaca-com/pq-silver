use rustc_hash::FxHashMap;
use silver_beacon_state_data::{B256, Slot};
use silver_common::{PqAggregationCounters, ssz_view::MAX_VALIDATORS_PER_COMMITTEE};

use super::proof_sources::VALIDATOR_INDEX_CAP;

const HOLE: u32 = u32::MAX;

/// Committees by slot and index, and a public key per validator index, as
/// the beacon state tile sends them. A member or key not yet sent is a
/// hole; a resend fills it.
#[derive(Default)]
pub(super) struct ValidatorTables {
    committees: FxHashMap<(Slot, u16), Vec<u32>>,
    keys: Vec<Option<B256>>,
    floor: Slot,
}

impl ValidatorTables {
    pub(super) fn add_committee(
        &mut self,
        slot: Slot,
        committee: u16,
        offset: usize,
        validators: &[u32],
    ) {
        if slot < self.floor {
            return;
        }
        let end = offset + validators.len();
        if end > MAX_VALIDATORS_PER_COMMITTEE {
            silver_log::error!(slot, committee, end, "PQ committee range past the committee cap");
            return;
        }
        let members = self.committees.entry((slot, committee)).or_default();
        if members.len() < end {
            members.resize(end, HOLE);
        }
        members[offset..end].copy_from_slice(validators);
    }

    pub(super) fn add_keys(&mut self, first: u32, keys: &[B256]) {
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
        self.committees.retain(|&(slot, _), _| slot >= floor);
    }

    pub(super) fn is_below_floor(&self, slot: Slot) -> bool {
        slot < self.floor
    }

    /// The validators at `positions` of a committee of `slot`. `None`, and
    /// counted, at a hole.
    pub(super) fn validators(
        &self,
        slot: Slot,
        committee: u16,
        positions: impl Iterator<Item = usize>,
    ) -> Option<Vec<u32>> {
        let members = self.committees.get(&(slot, committee));
        let member = |position: usize| members?.get(position).copied().filter(|&v| v != HOLE);
        let validators: Option<Vec<_>> = positions.map(member).collect();
        if validators.is_none() {
            silver_log::debug!(slot, committee, "PQ committee hole");
            PqAggregationCounters::PqTableHoles.inc();
        }
        validators
    }

    /// `validators` with their keys. `None`, and counted, at a hole.
    pub(super) fn with_keys(&self, validators: Vec<u32>) -> Option<Vec<(u32, B256)>> {
        let keyed =
            |validator: u32| Some((validator, self.keys.get(validator as usize).copied()??));
        let members: Option<Vec<_>> = validators.into_iter().map(keyed).collect();
        if members.is_none() {
            silver_log::debug!("PQ validator key hole");
            PqAggregationCounters::PqTableHoles.inc();
        }
        members
    }
}

/// The set positions among the first `len` bits of `bits`.
pub(super) fn set_positions(bits: &[u8], len: usize) -> impl Iterator<Item = usize> + '_ {
    (0..len.min(8 * bits.len())).filter(|position| bits[position / 8] >> (position % 8) & 1 == 1)
}

#[cfg(test)]
mod tests;
