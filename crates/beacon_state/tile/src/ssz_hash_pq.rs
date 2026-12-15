use silver_beacon_state_data::StateView;
use silver_common::progressive::{ProgressiveContainer, active_fields};

use crate::{merkle::B256, ssz_hash::hash_common_fields, ssz_hash_gloas::gloas_fields};

/// The PQ `BeaconState`: Gloas less its sync committees and the EIP-8483
/// registrations, plus the two preregistration lists and the aggregation
/// committee window.
pub(crate) enum BeaconStatePq {}

impl ProgressiveContainer for BeaconStatePq {
    const ACTIVE_FIELDS: B256 = active_fields(51, &[8, 9, 10, 22, 23, 28, 46, 47]);
}

impl BeaconStatePq {
    pub(crate) fn hash_tree_root(rv: &StateView) -> B256 {
        let slot = rv.slot.state();
        let common = hash_common_fields(rv, slot.latest_block_hash);

        let mut roots = [B256::default(); 43];
        roots[..8].copy_from_slice(&common[..8]);
        roots[8..19].copy_from_slice(&common[11..22]);
        roots[19..23].copy_from_slice(&common[24..28]);
        roots[23..32].copy_from_slice(&common[29..]);
        roots[32..40].copy_from_slice(&gloas_fields(rv));
        roots[40] = rv.preregistrations.validators.hash_root();
        roots[41] = rv.preregistrations.builders.hash_root();
        roots[42] = rv.epoch.aggregation_committee_window().hash_root();
        Self::root_of_active_fields(&roots)
    }
}
