use silver_common::{
    TCache, TCacheId, TCacheProducer, TProducer, TReadMode,
    leanvm::{Claim, ProofLen},
    test_util::TestReader,
};

use super::{
    super::{
        cost_model::ChildProof,
        test_util::{Lane, SLOT, aggregate_of, pinned_proof},
    },
    ProofStore,
};

#[test]
fn a_stored_aggregate_reads_its_proof_through_its_pin() {
    let mut lane = Lane::new(1);
    let mut fixture = aggregate_of(SLOT, 0, 1, 1..4);
    fixture.claims.reverse();
    lane.add_aggregate(fixture);
    let entry = lane.sources.slot(SLOT).unwrap().aggregates.indexed().next().unwrap().1;
    assert_eq!(lane.proofs.proof(entry.proof), Some(&b"proof"[..]));
}

#[test]
fn a_stored_proof_holds_no_copy_and_its_release_frees_the_ring() {
    const PROOF: usize = 24 * 1024;
    let mut producer = TCache::producer(TCacheId::PqInput, 1 << 16);
    let mut reader = Box::new(
        TestReader::single(producer.cache_ref(), "proof_store", TReadMode::Strict).unwrap(),
    );
    let mut proofs = ProofStore::default();
    let read = producer.write_with(PROOF, |out| out.fill(7)).unwrap();
    let pin = reader.acquire(read);
    let ring = pin.buffer().unwrap().0.as_ptr();
    let len = ProofLen { claims: 1, proof: PROOF as u32 };
    let (id, claims) = proofs.take(len, 0, pin.with_range(0, PROOF).unwrap());
    claims.fill(1);
    drop(pin);
    assert_eq!(proofs.proof(id).unwrap().as_ptr(), ring, "read in place");

    // One pass: the KiB the producer can write after the reader frees.
    let room = |producer: &mut TProducer, reader: &mut TestReader| {
        producer.loop_start();
        reader.free();
        std::iter::from_fn(|| producer.write_with(1024, |_| {})).count()
    };
    room(&mut producer, &mut reader);
    let held: usize = (0..3).map(|_| room(&mut producer, &mut reader)).sum();
    assert_eq!(held, 0, "the stored proof holds its bytes");
    proofs.release(id);
    let freed: usize = (0..2).map(|_| room(&mut producer, &mut reader)).sum();
    assert!(freed > 0, "a released proof returns its space");
}

/// 230 KiB reads as a rate-1 proof of `2^20` words.
#[test]
fn a_made_proof_is_priced_by_its_plan_until_a_new_proof_replaces_it() {
    let mut proofs = ProofStore::default();
    let len = ProofLen { claims: 5, proof: 230 * 1024 };
    let (id, _) = proofs.take(len, 0, pinned_proof(&vec![0; 230 * 1024]).1);
    assert_eq!(proofs.child(id), ChildProof::of(len));
    let made = ChildProof { mu: 23, log_inv_rate: 1, claims: 5, kib: 300 };
    proofs.record_made(id, made);
    assert_eq!(proofs.child(id), made);

    let next =
        proofs.replace_response(Some(id), &[[1; size_of::<Claim>()]], pinned_proof(b"next").1);
    assert_eq!(next, id, "the buffer is reused");
    assert_eq!(proofs.child(next), ChildProof::of(proofs.len(next)));
}
