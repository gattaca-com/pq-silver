use flux_profiler::timed;

use super::ExecutionRequestsPqView;
use crate::{
    merkle::{B256, FixedContainer, ZERO_HASH, hash_fixed_bytes},
    progressive::{ProgressiveContainer, ProgressiveHasher, active_fields},
    ssz_view::{
        AttestationPqView, AttesterSlashingPqView, BODY_WIDTH, BeaconBlockBodyPqView,
        ProposerSlashingPqView, SignedExecutionPayloadBidPqView,
    },
};

impl ProgressiveContainer for BeaconBlockBodyPqView {
    const ACTIVE_FIELDS: B256 = active_fields(BODY_WIDTH, &[1, 6, 7, 8, 9, 11]);
}

impl BeaconBlockBodyPqView {
    #[timed]
    pub fn hash_tree_root(body: &[u8]) -> B256 {
        if !Self::check_canonical(body) {
            return ZERO_HASH;
        }
        Self::hash_with_tail(body, [
            hash_fixed_bytes(Self::randao_reveal(body)),
            *Self::graffiti(body),
            ProposerSlashingPqView::hash_list(
                ProgressiveHasher::new(),
                Self::proposer_slashings(body),
            ),
            AttesterSlashingPqView::hash_list(Self::attester_slashings(body)),
            AttestationPqView::hash_list(Self::attestations(body)),
            SignedExecutionPayloadBidPqView::hash_tree_root(Self::signed_execution_payload_bid(
                body,
            )),
            ExecutionRequestsPqView::hash_tree_root(Self::parent_execution_requests(body)),
        ])
    }
}
