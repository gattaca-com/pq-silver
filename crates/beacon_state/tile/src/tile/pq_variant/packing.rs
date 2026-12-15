use silver_beacon_state_data::Slot;
use silver_common::{
    hex32,
    ssz_view::{AttestationPqView, MAX_ATTESTATIONS_PQ, ProvedAttestationView},
};

use super::served_proofs::ServedProofs;
use crate::{
    stf::for_each_ssz_list_item,
    tile::block_production::{AttestationRewards, PackedOperations},
};

impl PackedOperations {
    /// One proof covers the whole merge, so it is packed only if every
    /// attestation in it is includable.
    pub(in crate::tile) fn pack_pq(
        &mut self,
        served: &ServedProofs,
        rewards: &AttestationRewards<'_>,
        block_slot: Slot,
    ) {
        let Some(served) = served.block_proof(block_slot) else {
            silver_log::warn!(slot = block_slot, "no merged proof; packed no attestations");
            return;
        };
        let Some(record) = served.record() else {
            silver_log::warn!(slot = block_slot, "merged proof lost to PqOutput; packed nothing");
            return;
        };
        let list = ProvedAttestationView::attestation(record);
        let mut attestations = Vec::new();
        let listed = for_each_ssz_list_item(
            list,
            |_, _| (),
            |attestation| {
                attestations.push(attestation);
                Ok(())
            },
        );
        if listed.is_err() {
            silver_log::error!(slot = block_slot, "malformed merged proof; packed no attestations");
            return;
        }
        if attestations.len() > MAX_ATTESTATIONS_PQ {
            silver_log::warn!(
                slot = block_slot,
                attestations = attestations.len(),
                "merge covers too many attestation data; packed no attestations"
            );
            return;
        }
        let mut value = 0;
        for attestation in &attestations {
            match rewards.attestation_value(attestation) {
                Ok(paid) => value += paid,
                Err(error) => {
                    let data = AttestationPqView::data(attestation);
                    silver_log::warn!(
                        slot = block_slot,
                        attestations = attestations.len(),
                        vote_slot = data.slot(),
                        target_epoch = data.target_epoch(),
                        target_root = hex32(data.target_root()),
                        source_epoch = data.source_epoch(),
                        error = %error,
                        "merge holds an attestation the block may not include; packed no attestations"
                    );
                    return;
                }
            }
        }
        if value == 0 {
            return;
        }
        self.attestations.extend_from_slice(list);
        self.body_tail.extend_from_slice(ProvedAttestationView::proof(record));
        if !served.is_live() {
            silver_log::warn!(slot = block_slot, "merged proof lost to PqOutput; packed nothing");
            self.attestations.clear();
            self.body_tail.clear();
        }
    }
}
