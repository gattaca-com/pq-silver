use silver_ssz::{
    ssz_hash::compute_signing_root,
    ssz_view::{
        EXECUTION_PAYLOAD_BID_MIN, ExecutionPayloadBidView, PROPOSER_PREFERENCES_SIZE,
        SIGNED_PQ_FIXED, SIGNED_PROPOSER_PREFERENCES_PQ_SIZE,
    },
};

use super::SignatureCheck;
use crate::{types::B256, xmss::test_signing::SecretKey};

const DOMAIN: B256 = [3; 32];

#[test]
fn single_and_batch_accept_any_signed_leaf() {
    let signer = SecretKey::new(&[7; 32]);
    let pubkey = signer.public_key();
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
    let signer = SecretKey::new(&[7; 32]);
    let pubkey = signer.public_key();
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

#[test]
#[ignore = "one-core throughput measurement"]
fn verification_throughput() {
    use std::{hint::black_box, time::Instant};

    use super::LANES;
    let key = SecretKey::new(&[42; 32]);
    let pubkey = key.public_key();
    let signatures: [_; LANES] = std::array::from_fn(|i| key.sign(&[i as u8; 32], i as u32));
    let group: [_; LANES] = std::array::from_fn(|i| SignatureCheck {
        public_key: &pubkey,
        signing_root: [i as u8; 32],
        signature: &signatures[i],
    });
    let mut valid = [false; LANES];
    for batch in [false, true] {
        let start = Instant::now();
        let rounds = 1024;
        for _ in 0..rounds {
            if batch {
                SignatureCheck::verify_batch(black_box(group), black_box(&mut valid));
            } else {
                for (result, check) in valid.iter_mut().zip(&group) {
                    *result = black_box(check).verify();
                }
            }
            assert!(valid.iter().all(|&ok| ok));
        }
        let seconds = start.elapsed().as_secs_f64();
        let count = (rounds * LANES) as f64;
        eprintln!(
            "batch={batch} {:.2} us/vote {:.0} votes/s",
            seconds * 1e6 / count,
            count / seconds
        );
    }
}
