use serde::{Deserialize, Serialize};
use silver_preset::pq_variant::{
    ATTESTATION_SUBNETS_PQ, MAX_COMMITTEES_PER_SLOT_PQ, PQ_FORK_VERSION,
};

pub(crate) const fn fork_version() -> [u8; 4] {
    PQ_FORK_VERSION
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(default, rename_all = "SCREAMING_SNAKE_CASE")]
pub struct PqConfig {
    pub x_committee_counts: Vec<u64>,
    pub x_max_committee_count_per_slot: u64,
    pub attestation_subnet_count_pq: u64,
}

impl Default for PqConfig {
    fn default() -> Self {
        Self {
            x_committee_counts: Vec::new(),
            x_max_committee_count_per_slot: MAX_COMMITTEES_PER_SLOT_PQ as u64,
            attestation_subnet_count_pq: ATTESTATION_SUBNETS_PQ as u64,
        }
    }
}

use silver_preset::{SLOTS_PER_EPOCH, TARGET_COMMITTEE_SIZE};
use silver_ssz::ssz_view::MAX_VALIDATORS_PER_COMMITTEE;

use crate::SpecConfig;
pub const X_COMMITTEE_COUNT_STAGE_EPOCHS: u64 = 8;
impl SpecConfig {
    /// The first `X_COMMITTEE_COUNTS` entry that is not a power of two, is
    /// above the cap, or repeats an earlier one.
    pub fn invalid_committee_count(&self) -> Option<u64> {
        let counts = &self.pq.x_committee_counts;
        let valid = |at: usize, count: u64| {
            count.is_power_of_two() &&
                count <= self.pq.x_max_committee_count_per_slot &&
                !counts[..at].contains(&count)
        };
        counts.iter().enumerate().find(|&(at, &count)| !valid(at, count)).map(|(_, &count)| count)
    }

    /// The first `X_COMMITTEE_COUNTS` entry a genesis of `active_validators`
    /// cannot run: its committees would be empty, under
    /// `TARGET_COMMITTEE_SIZE`, or over `MAX_VALIDATORS_PER_COMMITTEE`.
    pub fn unfit_committee_count(&self, active_validators: u64) -> Option<u64> {
        let per_slot = active_validators / SLOTS_PER_EPOCH;
        let fits = |count: u64| {
            (1..=per_slot).contains(&count) &&
                count <= (per_slot / TARGET_COMMITTEE_SIZE as u64).max(1) &&
                active_validators.div_ceil(SLOTS_PER_EPOCH * count) <=
                    MAX_VALIDATORS_PER_COMMITTEE as u64
        };
        self.pq.x_committee_counts.iter().copied().find(|&count| !fits(count))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn committee_counts_must_fit_the_genesis_active_set() {
        let filling = |committees: u64| committees * SLOTS_PER_EPOCH * TARGET_COMMITTEE_SIZE as u64;
        let largest = SLOTS_PER_EPOCH * MAX_VALIDATORS_PER_COMMITTEE as u64;
        for (counts, active_validators, unfit) in [
            (&[16, 8, 4, 2, 1][..], filling(16), None),
            (&[2, 1], filling(3), None),
            (&[2, 4, 1], filling(3), Some(4)),
            (&[1], SLOTS_PER_EPOCH, None),
            (&[1], SLOTS_PER_EPOCH - 1, Some(1)),
            (&[1], largest, None),
            (&[1], largest + 1, Some(1)),
            (&[0], filling(1), Some(0)),
        ] {
            let mut spec = SpecConfig::mainnet();
            spec.pq.x_committee_counts = counts.to_vec();
            assert_eq!(spec.unfit_committee_count(active_validators), unfit, "{counts:?}");
        }
    }
}

impl PqConfig {
    /// An empty schedule leaves the number of committees capped by the preset.
    pub fn committee_limit(&self, epoch: u64) -> u64 {
        let stages = &self.x_committee_counts;
        if stages.is_empty() {
            return self.x_max_committee_count_per_slot;
        }
        let stage = epoch / X_COMMITTEE_COUNT_STAGE_EPOCHS % stages.len() as u64;
        stages[stage as usize]
    }
}
