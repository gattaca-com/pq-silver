pub use silver_crypto_simd::xmss::LANES;
use silver_crypto_simd::xmss::{Item, keccak::keccak256, leaf_index, verify, verify_batch};
use silver_ssz::ssz_view::{
    VRF_NODE_SIZE, VRFNode, VRFProof, XMSS_PUBKEY_SIZE, XMSS_SIGNATURE_SIZE, XMSSPubkey,
    padded_signing_root,
};

use crate::{
    pq::vrf_secret,
    types::{BLSPubkey, Slot},
    xmss::SignatureCheck,
};

pub(crate) fn legacy_hash(pubkey: &BLSPubkey, domain: u8) -> XMSSPubkey {
    let mut preimage = [0; 48 + 1];
    preimage[..48].copy_from_slice(pubkey);
    preimage[48] = domain;
    keccak256(&preimage)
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
