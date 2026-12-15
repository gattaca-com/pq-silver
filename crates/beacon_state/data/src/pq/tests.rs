use lean_vrf::VrfKey;
use silver_ssz::ssz_view::{VRF_TREE_DEPTH, XMSS_PUBKEY_SIZE};

use super::*;
use crate::xmss::SignatureCheck;

/// A BLS key's first byte has its compression flag set.
fn legacy_key() -> BLSPubkey {
    let mut key = [0x11; 48];
    key[0] = 0xa5;
    key
}

fn node(hex: &str) -> VRFNode {
    hex::decode(hex).unwrap().try_into().unwrap()
}

#[test]
fn requests_name_xmss_keys_by_their_key_suffix() {
    let xmss = xmss_pubkey_padded(&[0x22; XMSS_PUBKEY_SIZE]);
    assert!(!KeyScheme::Xmss.is_legacy(&xmss));
    assert!(KeyScheme::Xmss.is_legacy(&legacy_key()));
    assert!(!KeyScheme::Bls.is_legacy(&legacy_key()), "a BLS registry has no legacy keys");

    assert_eq!(
        KeyScheme::Xmss.request_pubkey(&legacy_key()),
        xmss_pubkey_padded(&[0x11; XMSS_PUBKEY_SIZE])
    );
    assert_eq!(KeyScheme::Bls.request_pubkey(&legacy_key()), legacy_key());
}

#[test]
fn legacy_deposits_derive_their_keys_from_the_bls_key() {
    let xmss =
        node("65f9e654f6b6e3b1a1967257162bf95c019c2a82cdecda948280f60050905f6a37d81ef8d2f31191");
    let vrf_root =
        node("e202890c2cdbb75df495d40801814eeb32cfaea44f0116d86c6d814a5e6676705dfd1b01c9619617");

    assert_eq!(KeyScheme::Xmss.deposit_pubkey(&legacy_key()), xmss_pubkey_padded(&xmss));
    assert_eq!(deposit_vrf_root(&legacy_key(), &[0x33; 96]), vrf_root);

    let fresh = xmss_pubkey_padded(&[0x22; XMSS_PUBKEY_SIZE]);
    assert_eq!(KeyScheme::Xmss.deposit_pubkey(&fresh), fresh);
    assert_eq!(deposit_vrf_root(&fresh, &[0x33; 96]), [0x33; VRF_NODE_SIZE]);
}

#[test]
fn vrf_proofs_reveal_the_secret_their_slot_commits_to() {
    let tree = VrfKey::pruned([2; 32], 5..=5).unwrap();
    let root_5 = tree.root();
    let root_0 = VrfKey::pruned([2; 32], 0..=0).unwrap().root();
    let proof: VRFProof = tree.proof(5).unwrap().as_flattened().try_into().unwrap();
    assert!(SignatureCheck::is_valid_vrf_proof(&proof, 5, &root_5));
    assert!(!SignatureCheck::is_valid_vrf_proof(&proof, 4, &root_5), "wrong slot");
    assert!(
        !SignatureCheck::is_valid_vrf_proof(&proof, 5 + (1 << VRF_TREE_DEPTH), &root_5),
        "high slot bits"
    );
    assert!(!SignatureCheck::is_valid_vrf_proof(&proof, 5, &root_0), "other validator");

    let mut wrong_secret = proof;
    wrong_secret[0] ^= 1;
    assert!(!SignatureCheck::is_valid_vrf_proof(&wrong_secret, 5, &root_5), "wrong secret");
}
