use flux_profiler::timed;

use super::ExecutionRequestsPqView;
use crate::{
    merkle::{B256, FixedContainer, MerkleStack, ZERO_HASH, hash_fixed_bytes},
    progressive::{ProgressiveContainer, ProgressiveHasher, active_fields},
    ssz_view::{
        AttestationPqView, AttesterSlashingPqView, BODY_WIDTH, BeaconBlockBodyPqView,
        ProposerSlashingPqView, SignedExecutionPayloadBidPqView, VRF_NODE_SIZE, VRF_TREE_DEPTH,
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
        // Each Bytes40 is a separate SSZ element. Its last chunk needs its own padding.
        let mut reveal = MerkleStack::new(VRF_TREE_DEPTH + 1);
        for node in Self::randao_reveal(body).as_chunks::<VRF_NODE_SIZE>().0 {
            reveal.push(hash_fixed_bytes(node));
        }
        Self::hash_with_tail(body, [
            reveal.finalize(),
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
