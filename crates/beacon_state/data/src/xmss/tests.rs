use silver_ssz::{
    ssz_hash::compute_signing_root,
    ssz_view::{
        EXECUTION_PAYLOAD_BID_MIN, ExecutionPayloadBidView, PROPOSER_PREFERENCES_SIZE,
        SIGNED_PQ_FIXED, SIGNED_PROPOSER_PREFERENCES_PQ_SIZE, XMSSSignature,
    },
};

use super::SignatureCheck;
use crate::{
    types::B256,
    xmss::test_signing::{BottomTree, SecretKey},
};

const DOMAIN: B256 = [3; 32];

struct Signer {
    key: SecretKey,
    bottom: BottomTree,
}

impl Signer {
    fn new() -> Self {
        let key = SecretKey::new(&[7; 32]);
        let bottom = key.bottom_tree(0);
        Self { key, bottom }
    }

    fn sign(&self, signing_root: &B256, leaf_index: u64) -> XMSSSignature {
        self.key.sign(&self.bottom, signing_root, leaf_index as u32)
    }
}

#[test]
fn single_and_batch_accept_any_signed_leaf() {
    let signer = Signer::new();
    let pubkey = signer.key.public_key();
    let unsigned = [0u8; SIGNED_PROPOSER_PREFERENCES_PQ_SIZE];
    let signing_root =
        SignatureCheck::proposer_preferences(&unsigned, &pubkey, &DOMAIN).signing_root;

    let signed_at = |leaf_offset| {
        let mut signed = unsigned;
        signed[PROPOSER_PREFERENCES_SIZE..]
            .copy_from_slice(&signer.sign(&signing_root, leaf_offset));
        signed
    };
    let first = signed_at(33);
    let second = signed_at(189);

    let checks = [&first, &second]
        .map(|signed| SignatureCheck::proposer_preferences(signed, &pubkey, &DOMAIN));
    let mut valid = [false; 2];
    SignatureCheck::verify_batch(checks, &mut valid);
    assert_eq!(valid, [true, true]);
    assert_eq!(checks.map(|check| check.verify()), valid);
}

#[test]
fn bid_verifies_at_any_leaf() {
    let signer = Signer::new();
    let pubkey = signer.key.public_key();
    let mut signed_bid = vec![0u8; SIGNED_PQ_FIXED + EXECUTION_PAYLOAD_BID_MIN];
    signed_bid[..4].copy_from_slice(&(SIGNED_PQ_FIXED as u32).to_le_bytes());
    signed_bid[SIGNED_PQ_FIXED + 188..][..4]
        .copy_from_slice(&(EXECUTION_PAYLOAD_BID_MIN as u32).to_le_bytes());
    let signing_root = compute_signing_root(
        &ExecutionPayloadBidView::hash_tree_root(&signed_bid[SIGNED_PQ_FIXED..]),
        &DOMAIN,
    );

    for leaf in [0, 77] {
        signed_bid[4..SIGNED_PQ_FIXED].copy_from_slice(&signer.sign(&signing_root, leaf));
        let check = SignatureCheck::execution_payload_bid(&signed_bid, &pubkey, &DOMAIN).unwrap();
        assert!(check.verify());
        signed_bid[4] ^= 1;
        assert!(
            !SignatureCheck::execution_payload_bid(&signed_bid, &pubkey, &DOMAIN).unwrap().verify()
        );
    }
}
