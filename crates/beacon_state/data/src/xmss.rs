use lean_vrf::verify_vrf_proof;
use lean_xmss::{LeanXmssPublicKey, LeanXmssSignature, verify};
pub const LANES: usize = 8;
use silver_ssz::{
    ssz_hash::{compute_signing_root, hash_beacon_block_header_bytes},
    ssz_view::{
        ExecutionPayloadBidView, ExecutionPayloadEnvelopeView, PAYLOAD_ATTESTATION_MESSAGE_PQ_SIZE,
        PROPOSER_SLASHING_PQ_SIZE, PayloadAttestationDataView, PayloadAttestationMessagePqView,
        ProposerPreferencesView, ProposerSlashingPqView, SIGNED_PROPOSER_PREFERENCES_PQ_SIZE,
        SINGLE_ATT_PQ_SIZE, SignedBeaconBlockPqView, SignedExecutionPayloadBidPqView,
        SignedExecutionPayloadEnvelopePqView, SignedProposerPreferencesPqView,
        SingleAttestationPqView, VRF_NODE_SIZE, VRFNode, VRFProof, XMSSPubkey, XMSSSignature,
        padded_signing_root,
    },
};

use crate::{
    hash_tree_root_block_header,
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
    pub fn verify(&self) -> bool {
        verify(
            &LeanXmssPublicKey::from_bytes(self.public_key),
            &padded_signing_root(&self.signing_root),
            &LeanXmssSignature::from_bytes(self.signature),
        )
    }

    pub fn verify_batch(checks: impl IntoIterator<Item = Self>, valid: &mut [bool]) {
        let mut checks = checks.into_iter();
        for result in valid {
            *result = checks.next().is_some_and(|check| check.verify());
        }
        debug_assert!(checks.next().is_none());
    }

    pub fn is_valid_vrf_proof(proof: &VRFProof, slot: Slot, vrf_root: &VRFNode) -> bool {
        let (nodes, []) = proof.as_chunks::<VRF_NODE_SIZE>() else { unreachable!() };
        verify_vrf_proof(vrf_root, slot, nodes.try_into().expect("one secret and a Merkle branch"))
    }
}

#[cfg(any(test, feature = "test-util"))]
pub mod test_signing {
    use lean_xmss::{LeanXmssExpandedSecretKey, sign};

    use super::{B256, XMSSPubkey, XMSSSignature, padded_signing_root};

    pub struct SecretKey(LeanXmssExpandedSecretKey);
    impl SecretKey {
        pub fn new(seed: &[u8; 32]) -> Self {
            Self(LeanXmssExpandedSecretKey::pruned(seed, 0..=1023).unwrap())
        }
        pub fn public_key(&self) -> XMSSPubkey {
            self.0.public_key().to_bytes()
        }
        pub fn sign(&self, root: &B256, leaf: u32) -> XMSSSignature {
            sign(&self.0, &padded_signing_root(root), leaf).to_bytes()
        }
    }
}
