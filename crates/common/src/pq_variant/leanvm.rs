use flux::type_hash_derive::TypeHash;

use crate::ssz_view::{
    MAX_COMMITTEES_PER_SLOT_PQ, MAX_VALIDATORS_PER_COMMITTEE, SigningRoot, XMSS_PUBKEY_SIZE,
    XMSSPubkey,
};
pub use crate::ssz_view::{MAX_STARK_PROOF_SIZE, XMSS_SIGNATURE_SIZE};

/// `pubkey | message`, in leanVM's claim order.
pub type Claim = [u8; XMSS_PUBKEY_SIZE + size_of::<SigningRoot>()];
pub type SignedClaim = [u8; SIGNED_CLAIM_SIZE];

pub fn claim(pubkey: &XMSSPubkey, message: &SigningRoot) -> Claim {
    let mut claim = [0; size_of::<Claim>()];
    claim[..XMSS_PUBKEY_SIZE].copy_from_slice(pubkey);
    claim[XMSS_PUBKEY_SIZE..].copy_from_slice(message);
    claim
}

pub const SIGNED_CLAIM_SIZE: usize = size_of::<Claim>() + XMSS_SIGNATURE_SIZE;
pub const MAX_PROOFS: usize = 16;
pub const MAX_SIGNATURES: usize = 2048;
/// Most committees one merge tells apart. Honest aggregates of a slot name
/// few attestation data.
pub const MAX_GROUPS: usize = 4 * MAX_COMMITTEES_PER_SLOT_PQ;
pub const MAX_PROOF_CLAIMS: usize = MAX_GROUPS * MAX_VALIDATORS_PER_COMMITTEE;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, TypeHash)]
#[repr(C)]
pub struct ProofLen {
    pub claims: u32,
    pub proof: u32,
}

impl ProofLen {
    pub const fn bytes(self) -> usize {
        self.claims as usize * size_of::<Claim>() + self.proof as usize
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
#[repr(u8)]
pub enum RefusalCode {
    InvalidInput,
    InvalidSignature,
    InvalidChild,
    ProvingFailed,
    Malformed,
}
