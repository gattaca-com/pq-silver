use flux::{spine::SpineAdapter, tile::Tile};
use silver_common::{
    SilverSpine, TCache, TCacheId, TCacheProducer, TProducer, TReadMode, test_util::ShmemDir,
};

use super::*;

/// Over one 32 KiB pin bucket, so each record pins its own bucket.
const RECORD: usize = 40 * 1024;
const KEY: LeafKey = LeafKey { slot: 10, committee_index: 0, data_root: [1; 32] };
const TARGET: TargetKey = TargetKey::AggregateProof(KEY);

struct Ring {
    producer: TProducer,
    /// Boxed: the served pins point into it.
    reader: Box<TCacheReader>,
}

impl Ring {
    fn new() -> Self {
        let producer = TCache::producer(TCacheId::PqOutput, 1 << 18);
        let reader = TCacheReader::single(producer.cache_ref(), "served", TReadMode::Sliding);
        Self { producer, reader: Box::new(reader.unwrap()) }
    }

    fn proof(&mut self, target: TargetKey, fill: u8) -> PqProof {
        let read = self.producer.write_with(RECORD, |out| out.fill(fill)).unwrap();
        PqProof { target, claims: 1, read }
    }

    /// One pass: the KiB the producer can write once the reader frees.
    fn room(&mut self) -> usize {
        self.producer.loop_start();
        self.reader.free();
        std::iter::from_fn(|| self.producer.write_with(1024, |_| {})).count()
    }

    /// The KiB written over `passes` passes.
    fn room_over(&mut self, passes: usize) -> usize {
        (0..passes).map(|_| self.room()).sum()
    }
}

#[test]
fn a_newer_proof_releases_the_older_pin() {
    let mut ring = Ring::new();
    let mut served = ServedProofs::default();
    let first = ring.proof(TARGET, 1);
    served.take(first, &mut ring.reader);
    let second = ring.proof(TARGET, 2);
    ring.room();
    assert_eq!(ring.room_over(3), 0, "the served proof holds its bytes");

    served.take(second, &mut ring.reader);
    assert!(ring.room_over(2) > 0, "the replaced proof returns its space");
}

#[test]
fn prune_before_releases_the_pins_of_expired_targets() {
    let mut ring = Ring::new();
    let mut served = ServedProofs::default();
    let proof = ring.proof(TARGET, 1);
    served.take(proof, &mut ring.reader);
    ring.room();
    served.prune_before(KEY.slot);
    assert_eq!(ring.room_over(3), 0, "a live target holds its bytes");

    served.prune_before(KEY.slot + 1);
    assert!(ring.room_over(2) > 0, "an expired target returns its space");
}

#[test]
fn a_lapped_proof_leaves_the_older_proof_served() {
    let mut ring = Ring::new();
    let mut served = ServedProofs::default();
    let lapped = ring.proof(TARGET, 1);
    let current = ring.proof(TARGET, 2);
    served.take(current, &mut ring.reader);
    assert!(ring.room_over(3) >= RECORD / 1024, "the ring wrote over the lapped proof");

    served.take(lapped, &mut ring.reader);
    let record = served.aggregates[&KEY].record().unwrap();
    assert!(record.iter().all(|&byte| byte == 2), "the newer read stays served");
}

struct Sink;
impl Tile<SilverSpine> for Sink {
    fn loop_body(&mut self, _: &mut SpineAdapter<SilverSpine>) {}
}

#[test]
fn every_read_trains_the_aggregator_and_a_served_one_returns_its_record() {
    let base = ShmemDir::new().unwrap();
    let mut spine = Box::new(SilverSpine::new_with_base_dir(base.path(), None));
    let mut adapter = SpineAdapter::connect_tile(&Sink, &mut *spine);
    adapter.consume(|_: PqInput, _| {});
    let mut ring = Ring::new();
    let mut served = ServedProofs::default();
    let at = Nanos::from_secs(1);
    assert!(served.read(TARGET, at, &mut adapter.producers).is_none());

    let proof = ring.proof(TARGET, 3);
    served.take(proof, &mut ring.reader);
    let read = served.read(TARGET, at, &mut adapter.producers).unwrap();
    assert_eq!(read.seq(), proof.read.seq());

    let mut reads = 0;
    adapter.consume(|input: PqInput, _| {
        if let PqInput::ProofRead { target, at: read_at } = input {
            assert_eq!((target, read_at), (TARGET, at));
            reads += 1;
        }
    });
    assert_eq!(reads, 2);
}

#[test]
fn local_proposal_slots_want_the_votes_of_their_pools_until_pruned() {
    let mut slots = LocalProposalSlots::default();
    let block = 50;
    assert!(!slots.block_wants_votes(block - 2));
    slots.set(&[block]);
    for slot in 0..block + 2 {
        assert_eq!(slots.block_wants_votes(slot), pool(block).contains(&slot), "slot {slot}");
    }
    slots.prune_before(block - 1);
    assert!(slots.block_wants_votes(block - 2), "the block is still ahead");
    slots.prune_before(block);
    assert!(!slots.block_wants_votes(block - 2));
}
