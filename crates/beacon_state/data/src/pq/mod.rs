use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update},
};
use silver_ssz::ssz_view::{
    VRF_NODE_SIZE, VRFNode, VRFProof, XMSS_DEPOSIT_PREFIX, XMSS_DEPOSIT_PREFIX_LEN, XMSSPubkey,
};

pub use crate::pq_variant::{MIN_ATTESTATION_INCLUSION_DELAY_PQ, PQ_FORK_VERSION};
use crate::{
    merkle::hash_fixed_bytes,
    types::{B256, BLSPubkey},
};

/// How a registry's pubkeys are interpreted. Every record keeps the 48-byte
/// form; an XMSS key is `XMSS_DEPOSIT_PREFIX ++ pubkey`, the form EL requests
/// carry, so lookups by request pubkey need no conversion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyScheme {
    Bls,
    Xmss,
}

impl KeyScheme {
    #[inline]
    pub fn pubkey_root(self, pubkey: &BLSPubkey) -> B256 {
        match self {
            Self::Bls => hash_fixed_bytes(pubkey),
            Self::Xmss => hash_fixed_bytes(xmss_pubkey(pubkey)),
        }
    }

    /// Whether a request names a BLS key under a registry of XMSS keys: one
    /// made before the PQ fork.
    #[inline]
    pub fn is_legacy(self, pubkey: &BLSPubkey) -> bool {
        self == Self::Xmss && pubkey[..XMSS_DEPOSIT_PREFIX_LEN] != XMSS_DEPOSIT_PREFIX
    }

    /// Spec `compute_deposit_pubkey`, in the registry's 48-byte form. A
    /// legacy key is replaced by the XMSS key derived from it.
    pub fn deposit_pubkey(self, pubkey: &BLSPubkey) -> BLSPubkey {
        if self.is_legacy(pubkey) {
            xmss_pubkey_padded(&legacy_hash(pubkey, LEGACY_XMSS_PUBKEY_DOMAIN))
        } else {
            *pubkey
        }
    }

    pub fn request_pubkey(self, pubkey: &BLSPubkey) -> BLSPubkey {
        match self {
            Self::Bls => *pubkey,
            Self::Xmss => xmss_pubkey_padded(pubkey[XMSS_DEPOSIT_PREFIX_LEN..].try_into().unwrap()),
        }
    }

    #[inline]
    pub fn public_key(self, pubkey: &BLSPubkey) -> &[u8] {
        match self {
            Self::Bls => pubkey,
            Self::Xmss => &pubkey[XMSS_DEPOSIT_PREFIX_LEN..],
        }
    }
}

const LEGACY_XMSS_PUBKEY_DOMAIN: u8 = 0x00;
const LEGACY_VRF_ROOT_DOMAIN: u8 = 0x01;

fn legacy_hash(pubkey: &BLSPubkey, domain: u8) -> XMSSPubkey {
    let mut key = [0; size_of::<XMSSPubkey>()];
    Shake256::default().chain(pubkey).chain([domain]).finalize_xof_into(&mut key);
    key
}

pub fn deposit_vrf_root(pubkey: &BLSPubkey, signature: &[u8; 96]) -> VRFNode {
    if KeyScheme::Xmss.is_legacy(pubkey) {
        legacy_hash(pubkey, LEGACY_VRF_ROOT_DOMAIN)
    } else {
        signature[..VRF_NODE_SIZE].try_into().unwrap()
    }
}

/// The 48-byte form of an XMSS key.
pub fn xmss_pubkey_padded(pubkey: &XMSSPubkey) -> BLSPubkey {
    let mut padded = [0; 48];
    padded[..XMSS_DEPOSIT_PREFIX_LEN].copy_from_slice(&XMSS_DEPOSIT_PREFIX);
    padded[XMSS_DEPOSIT_PREFIX_LEN..].copy_from_slice(pubkey);
    padded
}

/// The XMSS key inside its 48-byte form.
pub fn xmss_pubkey(padded: &BLSPubkey) -> &XMSSPubkey {
    debug_assert!(padded[..XMSS_DEPOSIT_PREFIX_LEN].iter().all(|&b| b == 0));
    padded[XMSS_DEPOSIT_PREFIX_LEN..].try_into().unwrap()
}

/// The secret `proof` reveals, which the RANDAO mix takes in.
pub fn vrf_secret(proof: &VRFProof) -> &VRFNode {
    proof[..VRF_NODE_SIZE].try_into().unwrap()
}

#[cfg(test)]
mod tests;
