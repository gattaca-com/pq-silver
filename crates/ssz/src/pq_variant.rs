use crate::merkle::B256;

pub const XMSS_SIGNATURE_SIZE: usize = 2404;
pub const XMSS_PUBKEY_SIZE: usize = 32;
pub const VRF_TREE_DEPTH: usize = 31;
pub const VRF_NODE_SIZE: usize = XMSS_PUBKEY_SIZE;
pub const VRF_PROOF_SIZE: usize = (VRF_TREE_DEPTH + 1) * VRF_NODE_SIZE;
pub const SIGNING_ROOT_PADDING: usize = XMSS_PUBKEY_SIZE - size_of::<B256>();
pub const XMSS_DEPOSIT_PREFIX_LEN: usize = 48 - XMSS_PUBKEY_SIZE;
pub const XMSS_DEPOSIT_PREFIX: [u8; XMSS_DEPOSIT_PREFIX_LEN] = [0; XMSS_DEPOSIT_PREFIX_LEN];

const _: () = assert!(XMSS_DEPOSIT_PREFIX.len() + XMSS_PUBKEY_SIZE == 48);

// Heze vectors use wider keys than the current SIMD signer.
pub const HEZE_XMSS_PUBKEY_SIZE: usize = 36;
pub const VALIDATOR_PQ_DATA_SIZE: usize = 2 * HEZE_XMSS_PUBKEY_SIZE;
pub const BUILDER_PQ_DATA_SIZE: usize = HEZE_XMSS_PUBKEY_SIZE;

pub type XMSSSignature = [u8; XMSS_SIGNATURE_SIZE];
pub type XMSSPubkey = [u8; XMSS_PUBKEY_SIZE];
pub type VRFNode = [u8; VRF_NODE_SIZE];
pub type VRFProof = [u8; VRF_PROOF_SIZE];
pub type SigningRoot = [u8; size_of::<B256>() + SIGNING_ROOT_PADDING];

pub fn padded_signing_root(root: &B256) -> SigningRoot {
    let mut padded = [0; size_of::<SigningRoot>()];
    padded[..root.len()].copy_from_slice(root);
    padded
}
