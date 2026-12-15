use silver_common::leanvm::ProofLen;

use super::{
    super::{
        cost_model::ChildProof,
        test_util::{FakeProof, Lane, SLOT, aggregate_of},
    },
    ProofStore,
};

#[test]
fn stored_proof_bytes_match_the_response_body() {
    let mut lane = Lane::new(1);
    let mut fixture = aggregate_of(SLOT, 0, 1, 1..4);
    fixture.claims.reverse();
    lane.add_aggregate(fixture);
    let entry = lane.sources.slot(SLOT).unwrap().aggregates.indexed().next().unwrap().1;
    let id = entry.proof;
    let response = FakeProof::new(lane.proofs.claims(id), b"proof");
    assert_eq!(lane.proofs.bytes(id), response.bytes);
}

/// 230 KiB reads as a rate-1 proof of `2^20` words.
#[test]
fn a_made_proof_is_priced_by_its_plan_until_a_new_proof_replaces_it() {
    let mut proofs = ProofStore::default();
    let len = ProofLen { claims: 5, proof: 230 * 1024 };
    let (id, _) = proofs.take(len, 0);
    assert_eq!(proofs.child(id), ChildProof::of(len));
    let made = ChildProof { mu: 23, log_inv_rate: 1, claims: 5 };
    proofs.record_made(id, made);
    assert_eq!(proofs.child(id), made);

    let response = FakeProof::new(&[[1; 64]], b"next");
    let next = proofs.replace_response(Some(id), None, response.parse().unwrap());
    assert_eq!(next, id, "the buffer is reused");
    assert_eq!(proofs.child(next), ChildProof::of(proofs.len(next)));
}
