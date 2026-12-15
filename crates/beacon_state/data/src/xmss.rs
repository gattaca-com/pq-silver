pub use silver_crypto_simd::xmss::LANES;
use silver_crypto_simd::xmss::{Item, keccak::keccak256, leaf_index, verify, verify_batch};
use silver_ssz::{
    ssz_hash::{compute_signing_root, hash_beacon_block_header_bytes},
    ssz_view::{
        ExecutionPayloadBidView, ExecutionPayloadEnvelopeView, PAYLOAD_ATTESTATION_MESSAGE_PQ_SIZE,
        PROPOSER_SLASHING_PQ_SIZE, PayloadAttestationDataView, PayloadAttestationMessagePqView,
        ProposerPreferencesView, ProposerSlashingPqView, SIGNED_PROPOSER_PREFERENCES_PQ_SIZE,
        SINGLE_ATT_PQ_SIZE, SignedAggregateAndProofPqView, SignedBeaconBlockPqView,
        SignedExecutionPayloadBidPqView, SignedExecutionPayloadEnvelopePqView,
        SignedProposerPreferencesPqView, SingleAttestationPqView, VRF_NODE_SIZE, VRFNode, VRFProof,
        XMSS_PUBKEY_SIZE, XMSS_SIGNATURE_SIZE, XMSSPubkey, XMSSSignature, padded_signing_root,
    },
};

use crate::{
    hash_tree_root_block_header,
    pq::vrf_secret,
    types::{B256, BeaconBlockHeader, Slot},
};

#[cfg(test)]
mod tests;

#[derive(Clone, Copy)]
pub struct SignatureCheck<'a> {
    pub public_key: &'a XMSSPubkey,
    pub signing_root: B256,
    pub signature: &'a XMSSSignature,
}

impl<'a> SignatureCheck<'a> {
    pub fn single_attestation(
        attestation: &'a [u8; SINGLE_ATT_PQ_SIZE],
        attester_pubkey: &'a XMSSPubkey,
        signing_root: B256,
    ) -> Self {
        Self {
            public_key: attester_pubkey,
            signing_root,
            signature: SingleAttestationPqView::signature(attestation),
        }
    }

    pub fn aggregate_and_proof(
        signed: &'a [u8],
        aggregator_pubkey: &'a XMSSPubkey,
        domain: &B256,
    ) -> Self {
        Self {
            public_key: aggregator_pubkey,
            signing_root: compute_signing_root(
                &SignedAggregateAndProofPqView::message_root(signed),
                domain,
            ),
            signature: SignedAggregateAndProofPqView::signature(signed),
        }
    }

    pub fn block(
        block_ssz: &'a [u8],
        proposer_pubkey: &'a XMSSPubkey,
        body_root: &B256,
        domain: &B256,
    ) -> Option<Self> {
        if !SignedBeaconBlockPqView::check_size(block_ssz) {
            return None;
        }
        let slot = SignedBeaconBlockPqView::slot(block_ssz);
        let header = BeaconBlockHeader {
            slot,
            proposer_index: SignedBeaconBlockPqView::proposer_index(block_ssz),
            parent_root: *SignedBeaconBlockPqView::parent_root(block_ssz),
            state_root: *SignedBeaconBlockPqView::state_root(block_ssz),
            body_root: *body_root,
        };
        Some(Self {
            public_key: proposer_pubkey,
            signing_root: compute_signing_root(&hash_tree_root_block_header(&header), domain),
            signature: SignedBeaconBlockPqView::signature(block_ssz),
        })
    }

    pub fn execution_payload_bid(
        signed_bid: &'a [u8],
        builder_pubkey: &'a XMSSPubkey,
        domain: &B256,
    ) -> Option<Self> {
        if !SignedExecutionPayloadBidPqView::check_canonical(signed_bid) {
            return None;
        }
        let signature = SignedExecutionPayloadBidPqView::signature(signed_bid);
        let bid = SignedExecutionPayloadBidPqView::message(signed_bid);
        Some(Self {
            public_key: builder_pubkey,
            signing_root: compute_signing_root(
                &ExecutionPayloadBidView::hash_tree_root(bid),
                domain,
            ),
            signature,
        })
    }

    pub fn execution_payload_envelope(
        signed_envelope: &'a [u8],
        pubkey: &'a XMSSPubkey,
        domain: &B256,
    ) -> Option<Self> {
        if !SignedExecutionPayloadEnvelopePqView::check_canonical(signed_envelope) {
            return None;
        }
        let envelope = SignedExecutionPayloadEnvelopePqView::message(signed_envelope);
        Some(Self {
            public_key: pubkey,
            signing_root: compute_signing_root(
                &ExecutionPayloadEnvelopeView::hash_tree_root_pq(envelope),
                domain,
            ),
            signature: SignedExecutionPayloadEnvelopePqView::signature(signed_envelope),
        })
    }

    pub fn proposer_slashing(
        slashing: &'a [u8; PROPOSER_SLASHING_PQ_SIZE],
        proposer_pubkey: &'a XMSSPubkey,
        domain: &B256,
    ) -> [Self; 2] {
        [
            (
                ProposerSlashingPqView::header_1(slashing),
                ProposerSlashingPqView::signature_1(slashing),
            ),
            (
                ProposerSlashingPqView::header_2(slashing),
                ProposerSlashingPqView::signature_2(slashing),
            ),
        ]
        .map(|(header, signature)| Self {
            public_key: proposer_pubkey,
            signing_root: compute_signing_root(&hash_beacon_block_header_bytes(header), domain),
            signature,
        })
    }

    pub fn payload_attestation_message(
        message: &'a [u8; PAYLOAD_ATTESTATION_MESSAGE_PQ_SIZE],
        pubkey: &'a XMSSPubkey,
        domain: &B256,
    ) -> Self {
        let data = PayloadAttestationMessagePqView::data(message);
        Self {
            public_key: pubkey,
            signing_root: compute_signing_root(
                &PayloadAttestationDataView::hash_tree_root(data),
                domain,
            ),
            signature: PayloadAttestationMessagePqView::signature(message),
        }
    }

    pub fn proposer_preferences(
        signed_preferences: &'a [u8; SIGNED_PROPOSER_PREFERENCES_PQ_SIZE],
        proposer_pubkey: &'a XMSSPubkey,
        domain: &B256,
    ) -> Self {
        let preferences = SignedProposerPreferencesPqView::message(signed_preferences);
        Self {
            public_key: proposer_pubkey,
            signing_root: compute_signing_root(
                &ProposerPreferencesView::hash_tree_root(preferences),
                domain,
            ),
            signature: SignedProposerPreferencesPqView::signature(signed_preferences),
        }
    }
}

impl SignatureCheck<'_> {
    const NEVER_VALID: Self = Self {
        public_key: &[0; XMSS_PUBKEY_SIZE],
        signing_root: [0; 32],
        signature: &[0; XMSS_SIGNATURE_SIZE],
    };
    pub fn verify(&self) -> bool {
        verify(
            self.public_key,
            leaf_index(self.signature).into(),
            &padded_signing_root(&self.signing_root),
            self.signature,
        )
    }

    pub fn verify_batch(checks: impl IntoIterator<Item = Self>, valid: &mut [bool]) {
        let mut checks = checks.into_iter();
        for valid in valid.chunks_mut(LANES) {
            let group: [Self; LANES] = std::array::from_fn(|lane| {
                checks.next().filter(|_| lane < valid.len()).unwrap_or(Self::NEVER_VALID)
            });
            let roots = group.map(|check| padded_signing_root(&check.signing_root));
            let items: [Item; LANES] = std::array::from_fn(|lane| Item {
                public_key: group[lane].public_key,
                leaf_index: leaf_index(group[lane].signature).into(),
                message: &roots[lane],
                signature: group[lane].signature,
            });
            verify_batch(&items[..valid.len()], valid);
        }
        debug_assert!(checks.next().is_none());
    }
}
const VRF_LEAF_DOMAIN: &[u8; 8] = b"VRF_LEAF";

/// Spec `compute_vrf_leaf`.
fn vrf_leaf(secret: &VRFNode, index: Slot) -> VRFNode {
    const SECRET_AT: usize = VRF_LEAF_DOMAIN.len();
    const INDEX_AT: usize = SECRET_AT + VRF_NODE_SIZE;
    let mut preimage = [0; INDEX_AT + 8];
    preimage[..SECRET_AT].copy_from_slice(VRF_LEAF_DOMAIN);
    preimage[SECRET_AT..INDEX_AT].copy_from_slice(secret);
    preimage[INDEX_AT..].copy_from_slice(&index.to_le_bytes());
    keccak256(&preimage)
}

impl SignatureCheck<'_> {
    /// Spec `is_valid_vrf_proof`: `proof` reveals the secret that leaf `slot`
    /// of the tree under `vrf_root` commits to. The leaf commits to the
    /// whole slot; only its low `VRF_TREE_DEPTH` bits choose the path.
    pub fn is_valid_vrf_proof(proof: &VRFProof, slot: Slot, vrf_root: &VRFNode) -> bool {
        let mut node = vrf_leaf(vrf_secret(proof), slot);
        let mut pair = [0; 2 * VRF_NODE_SIZE];
        for (height, sibling) in proof[VRF_NODE_SIZE..].as_chunks().0.iter().enumerate() {
            let (left, right) =
                if (slot >> height) & 1 == 1 { (sibling, &node) } else { (&node, sibling) };
            pair[..VRF_NODE_SIZE].copy_from_slice(left);
            pair[VRF_NODE_SIZE..].copy_from_slice(right);
            node = keccak256(&pair);
        }
        node == *vrf_root
    }
}

#[cfg(any(test, feature = "test-util"))]
pub mod test_signing {
    pub use silver_crypto_simd::xmss::{BottomTree, SecretKey, keccak::keccak256};
}
