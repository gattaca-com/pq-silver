use std::{collections::BTreeMap, time::Duration};

use flux::{spine::SpineAdapter, tile::Tile};
use silver_beacon_state_data::{AGGREGATORS_PER_COMMITTEE, B256, Slot, SpecConfig};
use silver_common::{
    IngestionTime, LeafKey, Nanos, PqAggregationCounters, PqEvent, PqInput, PqMeasurement,
    PqPooled, PqProof, PqVote, RefusalCode, SilverSpine, TCache, TCacheId, TCacheProducer,
    TCacheTable, TProducer, TReadMode, TargetKey,
    ssz_view::{
        AttestationPqView, MAX_COMMITTEES_PER_SLOT_PQ, ProvedAttestationView, SINGLE_ATT_PQ_SIZE,
        XMSS_PUBKEY_SIZE, bitvector_word, padded_signing_root,
    },
    test_util::{ShmemDir, TestReader},
    ticker::{MAXIMUM_GOSSIP_CLOCK_DISPARITY, SlotTicker},
};

use super::{
    MergeInputs, MergePolicy, MergeProof, PqAggregator, ProofOutput,
    aggregator::OUTPUT_RETRY,
    claims::{Claim, claim},
    test_util::{TEST_SHUFFLING, aggregate_inputs, attestation_in, signature_batch},
};

const SLOT: Slot = 40;
const DATA_ROOT: B256 = [0xDD; 32];
const COMMITTEE_LEN: usize = 8;
/// Apart from the committees the test aggregates name.
const ON_CHAIN_COMMITTEE: u16 = MAX_COMMITTEES_PER_SLOT_PQ as u16 - 1;
/// Every voter signs it, so a claim is told apart by its key alone.
const SIGNING_ROOT: B256 = [0xEE; 32];
const RING: usize = 1 << 22;

/// The claim of the voter whose key repeats `tag`.
fn tagged(tag: u8) -> Claim {
    claim(&[tag; XMSS_PUBKEY_SIZE], &padded_signing_root(&SIGNING_ROOT))
}

fn key() -> LeafKey {
    LeafKey { slot: SLOT, committee_index: 0, data_root: DATA_ROOT }
}

struct Sink;
impl Tile<SilverSpine> for Sink {
    fn loop_body(&mut self, _: &mut SpineAdapter<SilverSpine>) {}
}

/// What the fake prover answers.
enum Reply {
    /// Every claim of the merge, sorted.
    Merged,
    Claims(Vec<Claim>),
    Refused,
}

/// A merge the fake prover was given: the tags of its claims, sorted, and
/// each child's tags and proof.
#[derive(Debug, PartialEq, Eq)]
struct Merge {
    tags: Vec<u8>,
    signatures: usize,
    children: Vec<(Vec<u8>, Vec<u8>)>,
    log_inv_rate: u8,
}

impl Merge {
    fn of(inputs: &MergeInputs<'_>) -> Self {
        let tags_of = |claims: &mut dyn Iterator<Item = &Claim>| -> Vec<u8> {
            claims.map(|claim| claim[0]).collect()
        };
        let mut tags = tags_of(&mut inputs.signatures.iter().map(|(claim, _)| *claim));
        tags.extend(inputs.children.iter().flat_map(|(claims, _)| claims.iter().map(|c| c[0])));
        tags.sort_unstable();
        tags.dedup();
        let children = (inputs.children.iter())
            .map(|(claims, proof)| (tags_of(&mut claims.iter()), proof.to_vec()))
            .collect();
        Self {
            tags,
            signatures: inputs.signatures.len(),
            children,
            log_inv_rate: inputs.log_inv_rate,
        }
    }

    fn claims(inputs: &MergeInputs<'_>) -> Vec<Claim> {
        let signed = inputs.signatures.iter().map(|(claim, _)| **claim);
        let children = inputs.children.iter().flat_map(|(claims, _)| claims.iter().copied());
        let mut claims: Vec<_> = signed.chain(children).collect();
        claims.sort_unstable();
        claims.dedup();
        claims
    }
}

/// A `PqAggregator` as the leanVM tile drives it, with a fake prover and
/// a frozen clock 1 s into `SLOT`.
struct Rig {
    aggregator: PqAggregator,
    ticker: SlotTicker,
    prover_ready: bool,
    reply: Reply,
    merges: Vec<Merge>,
    /// The latest `PqProof` of each target the beacon state tile holds.
    proofs: BTreeMap<TargetKey, PqProof>,
    inputs: TProducer,
    output: ProofOutput,
    adapter: SpineAdapter<SilverSpine>,
    sink: SpineAdapter<SilverSpine>,
    served: TestReader,
    _spine: Box<SilverSpine>,
    _base: ShmemDir,
    /// Last: the aggregator's pins point into it.
    reader: Box<silver_common::typed::Reader<silver_common::routes::LeanVm>>,
}

impl Rig {
    fn new() -> Self {
        Self::with_policy(MergePolicy::default())
    }

    fn with_policy(policy: MergePolicy) -> Self {
        let base = ShmemDir::new().unwrap();
        let mut spine = Box::new(SilverSpine::new_with_base_dir(base.path(), None));
        let inputs = TCache::producer(TCacheId::PqInput, RING);
        let output = TCache::producer(TCacheId::PqOutput, RING);
        let refs = [inputs.cache_ref(), output.cache_ref()];
        let mut reader =
            Box::new(silver_common::typed::Reader::<silver_common::routes::LeanVm>::new(
                TCacheTable::from_iter(refs),
            ));
        reader.open().unwrap();
        let served =
            TestReader::single(output.cache_ref(), "test_served", TReadMode::Sliding).unwrap();
        let adapter = SpineAdapter::connect_tile(&Sink, &mut *spine);
        let mut sink = SpineAdapter::connect_tile(&Sink, &mut *spine);
        sink.consume(|_: PqProof, _| {});
        sink.consume(|_: PqEvent, _| {});
        sink.consume(|_: PqMeasurement, _| {});

        let spec = SpecConfig { pq_fork_epoch: 1, ..SpecConfig::mainnet() };
        let mut ticker = SlotTicker::new(0, &spec, Duration::from_secs(4));
        ticker.set_since_genesis_ms(SLOT * 12_000 + 1_000);
        let mut aggregator = PqAggregator::default().with_merge_policy(policy);
        aggregator.bound_pins_to(RING);
        let mut rig = Self {
            aggregator,
            ticker,
            prover_ready: false,
            reply: Reply::Merged,
            merges: Vec::new(),
            proofs: BTreeMap::new(),
            inputs,
            output: ProofOutput::new(output),
            adapter,
            sink,
            served,
            _spine: spine,
            _base: base,
            reader,
        };
        // The block of `SLOT` imported 1 s into the slot.
        rig.input(PqInput::BlockImported { slot: SLOT });
        rig
    }

    fn input(&mut self, input: PqInput) {
        let Self { aggregator, reader, ticker, adapter, .. } = self;
        aggregator.on_input(input, reader, ticker, &mut adapter.producers);
    }

    /// The end of a tile loop.
    fn pass(&mut self) {
        for producer in [&mut self.inputs, &mut self.output.producer] {
            producer.loop_start();
        }
        self.reader.free();
        self.served.free();
        let Self {
            aggregator, reader, ticker, adapter, output, prover_ready, reply, merges, ..
        } = self;
        let prove = |_, inputs: MergeInputs<'_>| {
            merges.push(Merge::of(&inputs));
            let claims = match reply {
                Reply::Merged => Merge::claims(&inputs),
                Reply::Claims(claims) => claims.clone(),
                Reply::Refused => return Err(RefusalCode::ProvingFailed),
            };
            Ok(MergeProof { claims, proof: b"proof".to_vec() })
        };
        let prove = prover_ready.then_some(prove);
        aggregator.merge_next(ticker, output, reader, &mut adapter.producers, prove);
        let proofs = &mut self.proofs;
        self.sink.consume(|proof: PqProof, _| {
            proofs.insert(proof.target, proof);
        });
    }

    /// Writes into `PqOutput` until it has no room.
    fn fill_output(&mut self) {
        for chunk in [4096, 16] {
            while self.output.producer.write_with(chunk, |_| {}).is_some() {}
        }
    }

    /// A pass once the wait for room in `PqOutput` ran out.
    fn retry_output(&mut self) {
        self.at(self.ticker.since_genesis() + OUTPUT_RETRY);
        self.pass();
    }

    /// The one-vote merge just proved took `millis`, which the frozen clock
    /// cannot measure.
    fn took(&mut self, millis: u64) {
        self.aggregator.record_round_trip(&signature_batch(1), Nanos::from_millis(millis));
    }

    fn merges(&mut self) -> Vec<Merge> {
        std::mem::take(&mut self.merges)
    }

    fn merge(&mut self) -> Merge {
        let mut merges = self.merges();
        assert_eq!(merges.len(), 1, "one merge ran");
        merges.pop().unwrap()
    }

    fn tags(&mut self) -> Vec<u8> {
        self.merge().tags
    }

    fn at(&mut self, time: Nanos) {
        self.ticker.set_since_genesis_ms(time.as_millis_u64());
    }

    fn at_slot_ms(&mut self, slot: Slot, millis: u64) {
        self.at(self.ticker.slot_start(slot) + Nanos::from_millis(millis));
    }

    fn propose(&mut self, slots: &[Slot]) {
        for &slot in slots {
            self.input(PqInput::LocalProposal { slot, is_gloas: false });
        }
    }

    fn open_vote_gate(&mut self) {
        let last_position = AGGREGATORS_PER_COMMITTEE as u64 - 1;
        self.at(self.ticker.pq_aggregate_due(SLOT, last_position));
        self.pass();
    }

    fn ready(&mut self) {
        self.warm(true);
        self.pass();
    }

    fn warm(&mut self, allows_rate_1: bool) {
        self.aggregator.on_prover_ready(allows_rate_1);
        self.prover_ready = true;
    }

    fn vote(&mut self, tag: u8) {
        self.vote_in(SLOT, DATA_ROOT, tag);
    }

    fn vote_in(&mut self, slot: Slot, data_root: B256, tag: u8) {
        self.store_vote(slot, data_root, tag, Some(0));
        self.pass();
    }

    fn store_vote(&mut self, slot: Slot, data_root: B256, tag: u8, last_position: Option<u64>) {
        self.serve_data(slot, data_root);
        self.store_vote_for(slot, data_root, tag, last_position, 0);
    }

    fn store_vote_for(
        &mut self,
        slot: Slot,
        data_root: B256,
        tag: u8,
        last_position: Option<u64>,
        committee: u64,
    ) {
        self.store_vote_as(slot, data_root, tag, last_position, committee, tag.into());
    }

    fn serve_data(&mut self, slot: Slot, data_root: B256) {
        self.input(PqInput::DataServed { slot, data_root });
    }

    fn store_vote_as(
        &mut self,
        slot: Slot,
        data_root: B256,
        tag: u8,
        last_position: Option<u64>,
        committee: u64,
        validator: u32,
    ) {
        let mut single = [0u8; SINGLE_ATT_PQ_SIZE];
        single[..8].copy_from_slice(&committee.to_le_bytes());
        single[16..24].copy_from_slice(&slot.to_le_bytes());
        if data_root != DATA_ROOT {
            single[32..64].copy_from_slice(&data_root);
        }
        let read = self.inputs.write_with(single.len(), |out| out.copy_from_slice(&single));
        self.input(PqInput::Vote(PqVote {
            read: read.unwrap(),
            at: self.ticker.since_genesis(),
            validator,
            committee_position: tag.into(),
            committee_len: COMMITTEE_LEN as u32,
            committees_per_slot: 1,
            last_position,
            data_root,
            message: padded_signing_root(&SIGNING_ROOT),
            pubkey: [tag; XMSS_PUBKEY_SIZE],
        }));
    }

    /// An aggregate of attestation slot `slot`, member `i` at position `i`.
    fn aggregate(&mut self, slot: Slot, tags: &[u8]) {
        self.aggregate_with_proof(slot, tags, b"child");
    }

    fn aggregate_with_proof(&mut self, slot: Slot, tags: &[u8], proof: &[u8]) {
        let attestation = attestation_in(slot, 0, 0..tags.len());
        let attesters: Vec<u32> = (0..tags.len() as u32).collect();
        self.add_aggregate(&attestation, &attesters, tags, proof);
        self.pass();
    }

    fn add_aggregate(&mut self, attestation: &[u8], attesters: &[u32], tags: &[u8], proof: &[u8]) {
        let inputs = &mut self.inputs;
        let inputs = aggregate_inputs(inputs, attestation, attesters, tags, SIGNING_ROOT, proof);
        inputs.into_iter().for_each(|input| self.input(input));
    }

    /// Marks `validators` on chain through a committee of their own.
    fn on_chain(&mut self, slot: Slot, validators: &[u32]) {
        let ranges =
            PqInput::committee_ranges(slot, TEST_SHUFFLING, ON_CHAIN_COMMITTEE, validators);
        ranges.for_each(|range| self.input(range));
        let attested = validators.iter().map(|_| true);
        self.input(PqInput::on_chain(slot, TEST_SHUFFLING, ON_CHAIN_COMMITTEE, attested));
    }

    /// Also drops the proofs the beacon state tile prunes.
    fn prune_before(&mut self, floor: Slot) {
        self.input(PqInput::PruneBefore { floor });
        self.proofs.retain(|target, _| match target {
            TargetKey::AggregateProof(key) => key.slot >= floor,
            TargetKey::BlockProof(slot) => *slot > floor,
        });
    }

    fn start_slot_without_a_block(&mut self, slot: Slot) {
        self.at_slot_ms(slot, 0);
        self.prune_before(slot - 1);
        self.pass();
    }

    /// A read of the aggregate proof of `key()`, as the beacon API asks.
    fn served(&mut self) -> Option<Vec<u8>> {
        let target = TargetKey::AggregateProof(key());
        let at = self.ticker.since_genesis();
        self.input(PqInput::ProofRead { target, at });
        self.record(target)
    }

    /// The attestations and proof of the block proof the beacon state tile
    /// would pack.
    fn block_proof(&mut self, slot: Slot) -> Option<(Vec<Vec<u8>>, Vec<u8>)> {
        let record = self.record(TargetKey::BlockProof(slot))?;
        let list = ProvedAttestationView::attestation(&record);
        let first = u32::from_le_bytes(*list.first_chunk().unwrap()) as usize;
        let mut ends: Vec<_> = list[..first]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|offset| u32::from_le_bytes(*offset) as usize)
            .collect();
        ends.push(list.len());
        let attestations = ends.windows(2).map(|bounds| list[bounds[0]..bounds[1]].to_vec());
        Some((attestations.collect(), ProvedAttestationView::proof(&record).to_vec()))
    }

    fn record(&mut self, target: TargetKey) -> Option<Vec<u8>> {
        let proof = self.proofs.get(&target)?;
        let pin = self.served.acquire(proof.read);
        Some(pin.buffer().unwrap().0.to_vec())
    }

    /// Writes `len` bytes of nothing into `PqInput`, read as gossip is.
    fn gossip(&mut self, len: usize) {
        const CHUNK: usize = RING / 64;
        for _ in 0..len.div_ceil(CHUNK) {
            let read = self.inputs.write_with(CHUNK, |out| out.fill(0)).unwrap();
            drop(self.reader.acquire_in::<silver_common::routes::PqInput>(read));
            self.inputs.loop_start();
            self.reader.free();
        }
    }

    /// Writes twice the ring into `PqOutput`, read as the tile reads it.
    fn lap_output(&mut self) {
        const CHUNK: usize = RING / 64;
        for _ in 0..2 * RING / CHUNK {
            let read = self.output.producer.write_with(CHUNK, |out| out.fill(0)).unwrap();
            drop(self.reader.acquire_in::<silver_common::routes::PqOutput>(read));
            drop(self.served.acquire(read));
            self.output.producer.loop_start();
            self.reader.free();
            self.served.free();
        }
    }
}

#[test]
fn data_served_is_emitted_once_per_slot_and_root() {
    let mut rig = Rig::new();
    let mut other = DATA_ROOT;
    other[..4].copy_from_slice(&[1, 2, 3, 4]);
    for _ in 0..2 {
        rig.serve_data(SLOT, DATA_ROOT);
        rig.serve_data(SLOT, other);
        rig.serve_data(SLOT + 1, other);
    }

    let mut served = Vec::new();
    rig.sink.consume(|event: PqEvent, _| {
        if let PqEvent::DataServed { slot, data } = event {
            served.push((slot, data));
        }
    });
    assert_eq!(served, [(SLOT, 0xdddddddd), (SLOT, 0x04030201), (SLOT + 1, 0x04030201)]);
}

#[test]
fn the_prover_rate_range_controls_intermediate_merges() {
    for (allows_rate_1, expected_rate) in [(false, 2), (true, 1)] {
        let policy = MergePolicy { rate_1_from_mu: Some(0), ..MergePolicy::default() };
        let mut rig = Rig::with_policy(policy);
        rig.warm(allows_rate_1);
        rig.vote(1);
        assert_eq!(rig.merge().log_inv_rate, expected_rate);
    }
}

#[test]
fn only_served_roots_get_aggregate_proofs() {
    let mut rig = Rig::new();
    let minority = [42; 32];
    rig.ready();
    rig.serve_data(SLOT, minority);
    rig.store_vote_for(SLOT, DATA_ROOT, 1, Some(0), 0);
    rig.store_vote_for(SLOT, DATA_ROOT, 2, Some(0), 0);
    rig.store_vote_for(SLOT, minority, 3, Some(0), 0);
    rig.pass();
    assert_eq!(rig.tags(), [3]);
    rig.pass();
    assert!(rig.merges().is_empty());

    rig.serve_data(SLOT, DATA_ROOT);
    rig.pass();
    let mut tags = rig.tags();
    if tags.len() == 1 {
        rig.pass();
        tags = rig.tags();
    }
    assert_eq!(tags, [1, 2]);
}

#[test]
fn serving_a_root_promotes_each_waiting_committee_once() {
    let mut rig = Rig::new();
    rig.sink.consume(|_: PqEvent, _| {});
    rig.store_vote_for(SLOT, DATA_ROOT, 1, Some(0), 0);
    rig.store_vote_for(SLOT, DATA_ROOT, 2, Some(0), 1);
    rig.serve_data(SLOT, DATA_ROOT);
    rig.serve_data(SLOT, DATA_ROOT);

    let mut duties = Vec::new();
    rig.sink.consume(|event: PqEvent, _| {
        if let PqEvent::AggregateDuty { committee, .. } = event {
            duties.push(committee);
        }
    });
    duties.sort_unstable();
    assert_eq!(duties, [0, 1]);
}

/// A duty expires once, as the slot after it starts.
#[test]
fn a_duty_expires_once_its_slot_is_pruned() {
    let mut rig = Rig::new();
    let due = rig.ticker.pq_aggregate_due(SLOT, 1);
    rig.input(PqInput::AggregatorDuty {
        slot: SLOT,
        committee: 0,
        due,
        last_position: 1,
        known: IngestionTime::now(),
        committee_len: COMMITTEE_LEN as u16,
        committees_per_slot: 1,
    });

    let mut measurements = Vec::new();
    for floor in [SLOT, SLOT + 1, SLOT + 2] {
        rig.prune_before(floor);
    }
    rig.sink.consume(|measurement: PqMeasurement, _| measurements.push(measurement));
    let expired: Vec<_> = measurements
        .iter()
        .filter_map(|measurement| match *measurement {
            PqMeasurement::AggregateDutyExpired { slot, committee, cutoff, .. } => {
                Some((slot, committee, cutoff))
            }
            _ => None,
        })
        .collect();
    assert_eq!(expired, [(SLOT, 0, rig.ticker.slot_start(SLOT + 2))]);
}

#[test]
fn the_third_refused_merge_stops_the_aggregate_proof() {
    let mut rig = Rig::new();
    rig.ready();
    rig.reply = Reply::Refused;
    rig.vote(1);
    assert_eq!(rig.tags(), [1]);
    rig.pass();
    assert_eq!(rig.tags(), [1], "the vote waits again");
    rig.pass();
    assert_eq!(rig.tags(), [1]);
    rig.pass();
    assert!(rig.merges().is_empty(), "the third failure stops the aggregate proof");
}

#[test]
fn a_read_serves_the_aggregate_proof() {
    let mut rig = Rig::new();
    rig.ready();
    let bits = |ssz: &[u8]| {
        AttestationPqView::aggregation_bits(ProvedAttestationView::attestation(ssz)).to_vec()
    };
    rig.vote(1);
    assert_eq!(rig.tags(), [1]);
    rig.vote(2);
    assert_eq!(rig.tags(), [1, 2], "the running proof and the new vote");

    let ssz = rig.served().expect("the aggregate proof");
    let attestation = ProvedAttestationView::attestation(&ssz);
    assert!(AttestationPqView::check_canonical(attestation));
    assert_eq!(bitvector_word(AttestationPqView::committee_bits(attestation)), 1);
    assert_eq!(bits(&ssz), [0b110, 1], "positions 1 and 2");
    assert_eq!(ProvedAttestationView::proof(&ssz), b"proof");
}

#[test]
fn an_early_read_ends_the_aggregate_proof_at_once() {
    let mut rig = Rig::new();
    rig.ready();
    rig.vote(1);
    assert_eq!(rig.tags(), [1]);
    let bits = AttestationPqView::aggregation_bits(ProvedAttestationView::attestation(
        &rig.served().expect("the aggregate proof"),
    ))
    .to_vec();
    assert_eq!(bits, [0b10, 1], "only position 1 is set");
    rig.vote(2);
    assert!(rig.merges().is_empty(), "a reader this early is due now");
}

#[test]
fn an_empty_first_read_leaves_time_for_later_aggregators() {
    let mut rig = Rig::new();
    rig.ready();
    rig.store_vote(SLOT, DATA_ROOT, 1, Some(3));
    rig.at(rig.ticker.pq_aggregate_due(SLOT, 0));
    assert!(rig.served().is_none());
    rig.pass();
    assert_eq!(rig.tags(), [1]);
    rig.at(rig.ticker.pq_aggregate_due(SLOT, 3));
    assert!(rig.served().is_some());
}

#[test]
fn a_read_of_a_key_with_no_aggregate_proof_teaches_nothing() {
    let mut rig = Rig::new();
    rig.ready();
    assert!(rig.served().is_none());
    rig.at_slot_ms(SLOT, 6_000);
    rig.vote(1);
    assert_eq!(rig.tags(), [1]);
}

#[test]
fn a_vote_after_the_deadline_is_refused() {
    let mut rig = Rig::new();
    rig.ready();
    let due = rig.ticker.pq_aggregate_due(SLOT, 0);
    let disparity: Nanos = u64::try_from(MAXIMUM_GOSSIP_CLOCK_DISPARITY.as_nanos()).unwrap().into();
    rig.store_vote_for(SLOT, DATA_ROOT, 3, Some(0), 0);
    rig.at(due - disparity);
    rig.vote(1);
    assert!(rig.merges().is_empty());
    rig.at(due - disparity - Nanos::from_millis(1));
    rig.vote(2);
    assert_eq!(rig.tags(), [2], "only the vote before the deadline was stored");
}

#[test]
fn after_an_early_pull_votes_close_at_the_earlier_deadline() {
    for (until_read_ms, position, sends) in [(2_001, 0, true), (2_000, 0, false), (2_000, 2, true)]
    {
        let mut rig = Rig::new();
        rig.ready();
        rig.vote(1);
        assert_eq!(rig.tags(), [1]);
        let due = rig.ticker.pq_aggregate_due(SLOT, 0);
        rig.at(due - Nanos::from_secs(2));
        assert!(rig.served().is_some());

        rig.at(due - Nanos::from_millis(until_read_ms));
        rig.store_vote_for(SLOT, DATA_ROOT, 2, Some(position), 1);
        rig.pass();
        if sends {
            assert_eq!(rig.tags(), [2]);
        } else {
            assert!(rig.merges().is_empty());
        }
    }
}

#[test]
fn a_vote_without_a_duty_is_only_merged_for_a_block_that_wants_its_slot() {
    for (position, served_root) in [(None, DATA_ROOT), (Some(0), [42; 32])] {
        let mut rig = Rig::new();
        let block = SLOT + 2;
        rig.ready();
        rig.serve_data(SLOT, served_root);
        rig.store_vote_for(SLOT, DATA_ROOT, 1, position, 0);
        rig.propose(&[block + 4]);
        rig.store_vote_for(SLOT, DATA_ROOT, 2, position, 0);
        rig.propose(&[block]);
        rig.store_vote_for(SLOT, DATA_ROOT, 3, position, 0);
        rig.pass();
        assert!(rig.merges().is_empty());
        assert!(rig.served().is_none());

        rig.open_vote_gate();
        assert_eq!(rig.tags(), [3]);
        assert!(rig.served().is_none());
        assert_eq!(rig.block_proof(block).unwrap().1, b"proof");
    }
}

#[test]
fn a_gap_vote_lives_until_its_block_proof_is_pruned() {
    let mut rig = Rig::new();
    let block = SLOT + 2;
    rig.propose(&[block]);
    rig.store_vote(SLOT - 3, DATA_ROOT, 1, None);
    rig.prune_before(block - 1);
    rig.store_vote(SLOT - 4, DATA_ROOT, 2, None);
    rig.store_vote(SLOT, DATA_ROOT, 3, None);
    rig.input(PqInput::BlockImported { slot: block - 1 });
    rig.open_vote_gate();
    rig.ready();
    assert_eq!(rig.tags(), [1]);
    rig.pass();
    assert_eq!(rig.tags(), [1, 3], "both live votes are proved");
}

/// Trains the model on one vote of a slot outside every block pool, proved
/// in `round_trip`. Then, 11 s into `SLOT`, block `SLOT + 2` holds
/// aggregate `[2]` and has `[2, 3]` waiting.
fn block_merge_after_training(round_trip: Nanos) -> Rig {
    let mut rig = Rig::new();
    rig.ready();
    rig.at_slot_ms(SLOT - 5, 1_000);
    rig.vote_in(SLOT - 5, DATA_ROOT, 1);
    assert_eq!(rig.tags(), [1]);
    rig.aggregator.record_round_trip(&signature_batch(1), round_trip);
    rig.at_slot_ms(SLOT, 11_000);
    rig.propose(&[SLOT + 1, SLOT + 2]);
    rig.aggregate(SLOT, &[2]);
    let attestation = attestation_in(SLOT, 0, 0..2);
    rig.add_aggregate(&attestation, &[0, 1], &[2, 3], b"child");
    rig
}

/// A plan of three quarters of a slot makes the block merge the last
/// before its deadline, both before the read and after it. The plan
/// scales with the training round trip.
#[test]
fn a_block_proof_read_rearms_a_held_merge_in_the_same_loop() {
    let probe_round_trip = Nanos::from_millis(100);
    let probe = block_merge_after_training(probe_round_trip);
    let probe_planned = probe.aggregator.next_merge(&probe.ticker).unwrap().planned;
    let ticker = &probe.ticker;
    let slot = ticker.slot_start(SLOT + 1) - ticker.slot_start(SLOT);
    let scale = 0.75 * slot.as_secs() / probe_planned.as_secs();
    let mut rig =
        block_merge_after_training(Nanos::from_secs_f64(probe_round_trip.as_secs() * scale));
    rig.pass();
    assert!(rig.merges().is_empty(), "the block merge is held");
    let held_until = rig.aggregator.next_merge(&rig.ticker).unwrap().held_until.unwrap();

    let at = rig.ticker.since_genesis();
    rig.input(PqInput::ProofRead { target: TargetKey::BlockProof(SLOT + 1), at });
    rig.pass();
    assert!(rig.merges().is_empty(), "the shorter hold is still ahead");
    let released = rig.aggregator.next_merge(&rig.ticker).unwrap().held_until.unwrap();
    assert!(released < held_until, "the read brings the hold forward");

    rig.at(released);
    rig.pass();
    assert_eq!(rig.tags(), [2, 3]);
}

#[test]
fn a_vote_waits_for_the_prover_to_come_up() {
    let mut rig = Rig::new();
    rig.vote(1);
    assert!(rig.merges().is_empty());
    rig.ready();
    assert_eq!(rig.tags(), [1]);
}

#[test]
fn marks_of_a_replay_reach_the_first_merge_after_it() {
    let wall = SLOT + 10;
    for mark in [false, true] {
        let mut rig = Rig::new();
        rig.ready();
        rig.vote(7);
        assert_eq!(rig.tags(), [7]);
        rig.took(130);

        rig.input(PqInput::BlockImported { slot: wall - 8 });
        rig.on_chain(wall - 10, &[1]);
        rig.input(PqInput::BlockImported { slot: wall });
        if mark {
            rig.on_chain(wall - 2, &[2]);
        }
        rig.start_slot_without_a_block(wall);
        rig.propose(&[wall + 1]);
        rig.store_vote(wall - 2, DATA_ROOT, 2, None);
        rig.store_vote(wall - 2, DATA_ROOT, 3, None);
        rig.store_vote(wall - 1, DATA_ROOT, 4, None);
        rig.pass();
        assert_eq!(rig.tags(), if mark { &[3, 4][..] } else { &[2, 3, 4][..] });
    }
}

#[test]
fn a_block_import_after_a_pause_preserves_live_inputs_and_proofs() {
    let block = SLOT + 5;
    let run = |mark_on_import| {
        let mut rig = Rig::new();
        rig.propose(&[block]);
        rig.ready();
        rig.on_chain(SLOT - 7, &[6]);
        rig.aggregate(SLOT, &[1]);
        assert!(rig.block_proof(block).is_none());

        rig.at_slot_ms(block - 1, 1);
        rig.input(PqInput::BlockImported { slot: block - 1 });
        if mark_on_import {
            rig.on_chain(block - 3, &[6]);
        }
        rig.store_vote(block - 2, DATA_ROOT, 3, None);
        rig.pass();
        let merge = rig.merge();
        let expected = Merge {
            tags: vec![1, 3],
            signatures: 1,
            children: vec![(vec![1], b"child".to_vec())],
            log_inv_rate: merge.log_inv_rate,
        };
        assert_eq!(merge, expected);
        let (attestations, proof) = rig.block_proof(block).unwrap();
        assert_eq!(proof, b"proof");
        (merge, attestations)
    };
    assert_eq!(run(true), run(false));
}

#[test]
fn future_inputs_do_not_evict_the_available_votes() {
    let block = SLOT + 2;
    for future_vote in [false, true] {
        let mut rig = Rig::new();
        rig.propose(&[block]);
        rig.store_vote(SLOT, DATA_ROOT, 2, None);
        if future_vote {
            rig.store_vote(SLOT + 8, DATA_ROOT, 4, Some(0));
        } else {
            rig.aggregate(SLOT + 8, &[5]);
        }
        rig.on_chain(SLOT, &[2]);
        rig.ready();
        rig.open_vote_gate();
        assert_eq!(rig.tags(), [2]);
    }

    let mut rig = Rig::new();
    rig.propose(&[block]);
    rig.store_vote(SLOT, DATA_ROOT, 2, None);
    rig.store_vote(SLOT + 2, DATA_ROOT, 4, Some(0));
    rig.ready();
    rig.open_vote_gate();
    assert_eq!(rig.tags(), [2]);
    rig.pass();
    assert!(rig.merges().is_empty());
}

#[test]
fn an_out_of_range_validator_does_not_block_other_on_chain_marks() {
    let block = SLOT + 2;
    let cap = 1 << 22;
    let mut rig = Rig::new();
    rig.propose(&[block]);
    rig.store_vote_as(SLOT, DATA_ROOT, 1, None, 0, cap - 1);
    rig.store_vote_as(SLOT, DATA_ROOT, 2, None, 0, cap);
    rig.input(PqInput::BlockImported { slot: SLOT + 1 });
    rig.on_chain(SLOT, &[cap, cap - 1]);
    rig.ready();
    rig.open_vote_gate();
    assert_eq!(rig.tags(), [2]);
}

#[test]
fn a_block_keeps_its_proof_after_the_source_ring_recycles_the_slot() {
    let block = SLOT + 2;
    let mut rig = Rig::new();
    rig.propose(&[block]);
    rig.aggregate_with_proof(SLOT, &[1], b"held");
    let before = rig.block_proof(block).unwrap().0;

    let wall = SLOT + 10;
    rig.at_slot_ms(wall, 0);
    rig.input(PqInput::BlockImported { slot: wall });
    rig.on_chain(wall - 2, &[7]);
    rig.aggregate_with_proof(wall - 2, &[2], b"replacement");
    let (attestations, proof) = rig.block_proof(block).unwrap();
    assert_eq!(attestations, before);
    assert_eq!(proof, b"held");
}

#[test]
fn reusing_a_source_slot_leaves_only_the_newer_inputs_available() {
    let block = SLOT + 5;
    for prune in [false, true] {
        let mut rig = Rig::new();
        rig.propose(&[block]);
        rig.store_vote(SLOT, DATA_ROOT, 1, None);
        rig.aggregate(SLOT, &[7]);
        rig.at_slot_ms(SLOT + 1, 0);
        rig.store_vote(SLOT + 1, DATA_ROOT, 2, None);
        rig.at_slot_ms(SLOT + 3, 0);
        rig.store_vote(SLOT + 3, DATA_ROOT, 3, None);
        rig.at_slot_ms(SLOT + 7, 11_999);
        if prune {
            rig.prune_before(block);
        }
        rig.store_vote(SLOT + 8, DATA_ROOT, 6, Some(0));

        // Reopen the old deadline on the frozen clock to inspect the remaining inputs.
        rig.at_slot_ms(block - 1, 4_000);
        rig.propose(&[block]);
        rig.store_vote(SLOT, DATA_ROOT, 4, None);
        rig.aggregate(SLOT, &[5]);
        assert!(rig.block_proof(block).is_none());
        rig.ready();
        assert_eq!(rig.tags(), [2]);
    }
}

#[test]
fn a_block_proof_takes_the_best_aggregate_when_the_older_gate_opens() {
    let mut rig = Rig::new();
    let block = SLOT + 2;
    rig.propose(&[block]);
    rig.store_vote(SLOT, DATA_ROOT, 2, None);
    rig.aggregate(SLOT - 1, &[3]);
    assert!(rig.block_proof(block).is_none());

    let older_gate = rig.ticker.slot_start(block - 1).as_millis_u64() + 3_999;
    rig.ticker.set_since_genesis_ms(older_gate - 1);
    rig.pass();
    assert!(rig.block_proof(block).is_none());

    rig.ticker.set_since_genesis_ms(older_gate);
    rig.pass();
    let (attestations, proof) = rig.block_proof(block).unwrap();
    assert_eq!(attestations.len(), 1);
    assert_eq!(proof, b"child");
}

#[test]
fn overlapping_aggregates_settle_to_the_union_of_their_members() {
    let mut rig = Rig::new();
    let block = SLOT + 2;
    rig.propose(&[block]);
    rig.aggregate(SLOT, &[1, 2]);
    let tags: Vec<u8> = (2..=40).collect();
    let attesters: Vec<u32> = (1..40).collect();
    let attestation = attestation_in(SLOT, 0, 1..40);
    rig.add_aggregate(&attestation, &attesters, &tags, b"overlapping");
    rig.ready();
    assert_eq!(rig.tags(), (1..=40).collect::<Vec<u8>>());
    let (attestations, proof) = rig.block_proof(block).unwrap();
    assert_eq!(proof, b"proof");
    assert_eq!(attestations, [attestation_in(SLOT, 0, 0..40)]);
}

#[test]
fn a_merge_with_another_claim_at_a_held_position_fails() {
    let mut rig = Rig::new();
    let block = SLOT + 2;
    rig.propose(&[block]);
    rig.aggregate(SLOT, &[1]);
    let tags: Vec<u8> = (2..=32).collect();
    rig.aggregate(SLOT, &tags);
    rig.ready();
    assert_eq!(rig.tags(), (1..=32).collect::<Vec<u8>>());
    let (attestations, proof) = rig.block_proof(block).unwrap();
    assert_eq!(proof, b"child");
    assert_eq!(attestations, [attestation_in(SLOT, 0, [0])]);
}

#[test]
fn a_block_keeps_the_proof_of_a_replaced_aggregate() {
    let mut rig = Rig::new();
    let block = SLOT + 2;
    rig.propose(&[block]);
    rig.aggregate(SLOT, &[1]);
    let first = rig.block_proof(block).unwrap().0;

    let tags = [2, 3, 4, 5, 6];
    for count in 2..=5 {
        rig.aggregate(SLOT, &tags[..count]);
    }
    let (attestations, proof) = rig.block_proof(block).unwrap();
    assert_eq!(attestations, first);
    assert_eq!(proof, b"child");

    rig.ready();
    assert_eq!(rig.tags(), [1, 2, 3, 4, 5, 6]);
}

#[test]
fn only_a_new_proof_lets_the_next_target_batch_votes() {
    let replies = [
        (Reply::Refused, &[2][..], "a refusal"),
        (Reply::Claims(vec![tagged(9)]), &[2][..], "other claims"),
        (Reply::Claims(vec![tagged(2), tagged(1)]), &[2][..], "unsorted claims"),
        (Reply::Merged, &[2, 3, 4][..], "the expected claims"),
    ];
    for (reply, tags, answer) in replies {
        let mut rig = Rig::new();
        rig.at_slot_ms(SLOT - 1, 1_000);
        rig.ready();
        let proved = matches!(reply, Reply::Merged);
        rig.reply = reply;
        rig.vote_in(SLOT - 1, DATA_ROOT, 1);
        assert_eq!(rig.tags(), [1]);
        if proved {
            rig.took(49);
        }
        rig.reply = Reply::Merged;
        rig.at_slot_ms(SLOT, 1_000);
        for tag in 2..=4 {
            rig.store_vote(SLOT, DATA_ROOT, tag, Some(0));
        }
        rig.pass();
        assert_eq!(rig.tags(), tags, "{answer}");
    }
}

#[test]
fn a_vote_outside_the_committee_is_dropped() {
    let mut rig = Rig::new();
    rig.ready();
    rig.vote(COMMITTEE_LEN as u8);
    assert!(rig.merges().is_empty());
}

#[test]
fn a_held_close_proves_nothing_until_its_hold() {
    let mut rig = Rig::with_policy(MergePolicy::reserve_top_up());
    rig.ready();
    rig.vote(1);
    assert!(rig.merges().is_empty(), "the first merge is held");
    let hold = rig.aggregator.next_pass().expect("a held merge wakes the tile");
    assert!(hold > rig.ticker.since_genesis());

    rig.at(hold - Nanos::from_millis(1));
    rig.pass();
    assert!(rig.merges().is_empty());
    rig.at(hold);
    rig.pass();
    assert_eq!(rig.tags(), [1]);
}

#[test]
fn a_merge_due_during_a_proof_takes_the_inputs_that_arrived_meanwhile() {
    let mut rig = Rig::new();
    rig.ready();
    rig.vote(1);
    assert_eq!(rig.tags(), [1]);
    rig.took(120);
    assert_eq!(rig.aggregator.next_pass(), Some(Nanos::ZERO), "a proof marks the next pass");
    rig.store_vote(SLOT, DATA_ROOT, 2, Some(0));
    rig.pass();
    assert_eq!(rig.tags(), [1, 2]);
}

/// A proof `PqOutput` cannot hold is dropped without a failure. No merge
/// is proved again until a probe finds room.
#[test]
fn a_full_pq_output_holds_the_next_proof_until_room_returns() {
    let mut rig = Rig::new();
    rig.ready();
    let held = rig.output.producer.reserve(1, false).unwrap();
    rig.fill_output();
    rig.vote(1);
    assert_eq!(rig.tags(), [1]);
    for _ in 0..5 {
        rig.retry_output();
        assert!(rig.merges().is_empty(), "no proof while PqOutput is full");
    }
    assert!(rig.proofs.is_empty());

    drop(held);
    // The freed space reaches the producer a few passes later.
    for _ in 0..6 {
        rig.retry_output();
        if !rig.proofs.is_empty() {
            break;
        }
    }
    assert_eq!(rig.tags(), [1], "the dropped proof did not stop the target");
    assert!(rig.served().is_some());
}

/// A seed `PqOutput` cannot serve leaves its block proof bare, to be seeded
/// once room returns.
#[test]
fn a_seed_pq_output_cannot_serve_is_taken_once_room_returns() {
    let block = SLOT + 2;
    let mut rig = Rig::new();
    rig.propose(&[block]);
    rig.fill_output();
    rig.aggregate(SLOT, &[1]);
    assert!(rig.block_proof(block).is_none(), "no room to serve the seed");

    for _ in 0..6 {
        rig.retry_output();
        if rig.block_proof(block).is_some() {
            break;
        }
    }
    let (attestations, proof) = rig.block_proof(block).expect("the seed is served");
    assert_eq!((attestations, &proof[..]), (vec![attestation_in(SLOT, 0, 0..1)], &b"child"[..]));
}

/// A target whose running proof left its ring is bare again, with no
/// failure, and is rebuilt from its sources.
#[test]
fn a_lost_running_proof_leaves_its_target_bare() {
    let mut rig = Rig::new();
    rig.ready();
    rig.vote(1);
    assert_eq!(rig.tags(), [1]);
    rig.took(100);

    rig.lap_output();
    rig.vote(2);
    assert!(rig.merges().is_empty(), "the merge into the lost proof is abandoned");
    rig.pass();
    assert_eq!(rig.tags(), [1, 2], "the merge starts again from the stored votes");
}

#[test]
fn pins_over_half_the_ring_clear_the_oldest_source_slot() {
    let block = SLOT + 2;
    let mut rig = Rig::new();
    rig.propose(&[block]);
    rig.store_vote(SLOT - 1, DATA_ROOT, 1, None);
    rig.gossip(RING / 2);
    let cleared = PqAggregationCounters::PqInputSlotsCleared.get();
    rig.store_vote(SLOT, DATA_ROOT, 2, None);
    assert!(PqAggregationCounters::PqInputSlotsCleared.get() > cleared);

    rig.open_vote_gate();
    rig.ready();
    assert_eq!(rig.tags(), [2], "the vote of the cleared slot is gone");
}

/// Aggregates replaced by larger ones release their pins, so their slot
/// is measured by the pins it still holds.
#[test]
fn released_pins_do_not_clear_their_slot() {
    let block = SLOT + 2;
    let mut rig = Rig::new();
    rig.propose(&[block]);
    let aggregate = |rig: &mut Rig, voters: usize| {
        let attesters: Vec<u32> = (0..voters as u32).collect();
        let tags: Vec<u8> = (1..=voters as u8).collect();
        rig.add_aggregate(&attestation_in(SLOT, 0, 0..voters), &attesters, &tags, b"child");
        rig.pass();
    };
    (1..=4).for_each(|voters| aggregate(&mut rig, voters));
    rig.gossip(RING / 4);
    (5..=8).for_each(|voters| aggregate(&mut rig, voters));
    rig.gossip(RING / 3);
    rig.store_vote(SLOT - 1, DATA_ROOT, 9, None);

    rig.open_vote_gate();
    rig.ready();
    assert!(rig.tags().contains(&8), "the slot keeps its aggregates");
}

#[test]
fn a_stored_vote_the_ring_reused_abandons_its_merge() {
    let block = SLOT + 2;
    let mut rig = Rig::new();
    rig.aggregator.bound_pins_to(usize::MAX);
    rig.propose(&[block]);
    rig.store_vote(SLOT, DATA_ROOT, 1, None);
    rig.gossip(2 * RING);
    rig.open_vote_gate();
    rig.ready();
    assert!(rig.merges().is_empty(), "the merge is abandoned before it is proved");

    rig.store_vote(SLOT, DATA_ROOT, 2, None);
    rig.pass();
    assert_eq!(rig.tags(), [2], "the reused slot was cleared");
}

#[test]
fn a_forwarded_aggregate_is_sampled_once_with_its_pool_store() {
    let mut rig = Rig::new();
    rig.propose(&[SLOT + 2]);
    rig.aggregate(SLOT, &[1]);
    rig.aggregate(SLOT + 5, &[2]);

    let mut pooled = Vec::new();
    rig.sink.consume(|measurement: PqMeasurement, _| {
        if let PqMeasurement::Aggregate(sample) = measurement {
            pooled.push(sample.pooled);
        }
    });
    assert!(matches!(pooled[..], [PqPooled::Stored, PqPooled::Refused]), "{pooled:?}");
}

#[test]
fn an_aggregate_resolves_its_members_from_the_tables() {
    let mut rig = Rig::new();
    let block = SLOT + 2;
    rig.propose(&[block]);
    let tags: Vec<u8> = (1..=9).collect();
    rig.aggregate(SLOT, &tags);
    let (attestations, proof) = rig.block_proof(block).unwrap();
    assert_eq!(attestations, [attestation_in(SLOT, 0, 0..9)]);
    assert_eq!(proof, b"child");

    let attesters: Vec<u32> = (9..14).collect();
    rig.add_aggregate(&attestation_in(SLOT, 0, 9..14), &attesters, &[10, 11, 12, 13, 14], b"more");
    rig.ready();
    assert_eq!(rig.tags(), (1..=14).collect::<Vec<u8>>(), "the members' claims");
}

/// A table message lost to a lapped queue leaves a hole. The aggregate that
/// needs it is dropped and counted; a resend of the message fills it.
#[test]
fn a_table_hole_drops_the_aggregate_until_a_resend_fills_it() {
    let lost_committee: fn(&PqInput) -> bool =
        |input| matches!(input, PqInput::Committee { offset: 4, .. });
    let lost_key: fn(&PqInput) -> bool =
        |input| matches!(input, PqInput::ValidatorKeys { first: 4, .. });
    for lost in [lost_committee, lost_key] {
        let mut rig = Rig::new();
        let block = SLOT + 2;
        rig.propose(&[block]);
        rig.sink.consume(|_: PqMeasurement, _| {});
        let tags: Vec<u8> = (1..=9).collect();
        let attestation = attestation_in(SLOT, 0, 0..9);
        let attesters: Vec<u32> = (0..9).collect();
        let mut aggregate = || {
            aggregate_inputs(&mut rig.inputs, &attestation, &attesters, &tags, SIGNING_ROOT, b"a")
        };
        let (first, second) = (aggregate(), aggregate());
        let holes = PqAggregationCounters::PqTableHoles.get();
        first.iter().filter(|input| !lost(input)).for_each(|&input| rig.input(input));
        rig.pass();
        assert!(rig.block_proof(block).is_none());
        assert!(PqAggregationCounters::PqTableHoles.get() > holes, "the hole is counted");
        let mut pooled = Vec::new();
        rig.sink.consume(|measurement: PqMeasurement, _| {
            if let PqMeasurement::Aggregate(sample) = measurement {
                pooled.push(sample.pooled);
            }
        });
        assert!(matches!(pooled[..], [PqPooled::Refused]), "{pooled:?}");

        first.iter().filter(|input| lost(input)).for_each(|&input| rig.input(input));
        rig.input(*second.last().unwrap());
        rig.pass();
        assert!(rig.block_proof(block).is_some(), "the resend filled the hole");
    }
}

#[test]
fn an_on_chain_mark_resolves_through_the_tables() {
    let block = SLOT + 2;
    for hole in [false, true] {
        let mut rig = Rig::new();
        rig.propose(&[block]);
        rig.store_vote(SLOT, DATA_ROOT, 2, None);
        rig.input(PqInput::BlockImported { slot: SLOT + 1 });
        let validators: Vec<u32> = (100..300).chain([2]).collect();
        let mut ranges: Vec<_> =
            PqInput::committee_ranges(SLOT, TEST_SHUFFLING, ON_CHAIN_COMMITTEE, &validators)
                .collect();
        assert_eq!(ranges.len(), 2);
        if hole {
            ranges.pop();
        }
        ranges.into_iter().for_each(|range| rig.input(range));
        let attested = validators.iter().map(|_| true);
        rig.input(PqInput::on_chain(SLOT, TEST_SHUFFLING, ON_CHAIN_COMMITTEE, attested));
        rig.ready();
        rig.open_vote_gate();
        let merged = rig.merges().into_iter().map(|merge| merge.tags).collect::<Vec<_>>();
        let expected: &[Vec<u8>] = if hole { &[vec![2]] } else { &[] };
        assert_eq!(merged, expected, "a hole: {hole}");
    }
}

/// The slot hook of block `B` prunes before `B - 1`, yet block `B` still
/// includes votes of the `POOL_SLOTS` slots below that.
#[test]
fn an_on_chain_mark_after_the_block_slot_prune_still_resolves() {
    let block = SLOT + 2;
    let mut rig = Rig::new();
    rig.propose(&[block]);
    rig.store_vote(SLOT, DATA_ROOT, 2, None);
    let validators = [2];
    let ranges = PqInput::committee_ranges(SLOT, TEST_SHUFFLING, ON_CHAIN_COMMITTEE, &validators);
    ranges.for_each(|range| rig.input(range));
    rig.input(PqInput::PruneBefore { floor: block - 1 });
    rig.input(PqInput::BlockImported { slot: SLOT + 1 });
    let attested = validators.iter().map(|_| true);
    rig.input(PqInput::on_chain(SLOT, TEST_SHUFFLING, ON_CHAIN_COMMITTEE, attested));
    rig.ready();
    rig.open_vote_gate();

    let merged = rig.merges().into_iter().map(|merge| merge.tags).collect::<Vec<_>>();
    assert_eq!(merged, Vec::<Vec<u8>>::new(), "the included vote is not merged again");
}

/// An aggregate arriving after a later slot's prune still reaches a block
/// that may include it.
#[test]
fn a_late_aggregate_after_a_prune_still_resolves() {
    let mut rig = Rig::new();
    let block = SLOT + 2;
    rig.propose(&[block]);
    let tags: Vec<u8> = (1..=9).collect();
    let attestation = attestation_in(SLOT, 0, 0..9);
    let attesters: Vec<u32> = (0..9).collect();
    let inputs =
        aggregate_inputs(&mut rig.inputs, &attestation, &attesters, &tags, SIGNING_ROOT, b"a");
    let (aggregate, tables) = inputs.split_last().unwrap();
    tables.iter().for_each(|&input| rig.input(input));
    rig.input(PqInput::PruneBefore { floor: SLOT + 1 });
    let holes = PqAggregationCounters::PqTableHoles.get();
    rig.input(*aggregate);
    rig.pass();

    assert_eq!(PqAggregationCounters::PqTableHoles.get(), holes, "no hole");
    assert!(rig.block_proof(block).is_some(), "block SLOT + 2 may include slot SLOT");
}

/// A reorg changes the epoch's shuffling, and the feed sends the committee
/// again under the new tag. An aggregate resolves through the shuffling that
/// verified it, and through no other.
#[test]
fn an_aggregate_resolves_through_the_shuffling_that_verified_it() {
    let reorged = TEST_SHUFFLING + 1;
    for verified_under in [reorged, reorged + 1] {
        let mut rig = Rig::new();
        let block = SLOT + 2;
        rig.propose(&[block]);
        let tags: Vec<u8> = (1..=9).collect();
        let attestation = attestation_in(SLOT, 0, 0..9);
        let attesters: Vec<u32> = (0..9).collect();
        let mut inputs =
            aggregate_inputs(&mut rig.inputs, &attestation, &attesters, &tags, SIGNING_ROOT, b"a");
        let Some(PqInput::Aggregate { shuffling, .. }) = inputs.last_mut() else {
            unreachable!("the aggregate comes last")
        };
        *shuffling = verified_under;
        let (aggregate, tables) = inputs.split_last().unwrap();
        tables.iter().for_each(|&input| rig.input(input));
        let members: Vec<u32> = (20..29).collect();
        PqInput::committee_ranges(SLOT, reorged, 0, &members).for_each(|range| rig.input(range));
        rig.input(PqInput::validator_keys(20, (21..=29).map(|tag| [tag; XMSS_PUBKEY_SIZE])));
        let holes = PqAggregationCounters::PqTableHoles.get();
        rig.input(*aggregate);
        rig.pass();

        if verified_under == reorged {
            let more = attestation_in(SLOT, 0, 9..14);
            rig.add_aggregate(&more, &[9, 10, 11, 12, 13], &[10, 11, 12, 13, 14], b"more");
            rig.ready();
            let mut merged = rig.tags();
            merged.sort_unstable();
            let expected: Vec<u8> = (10..=14).chain(21..=29).collect();
            assert_eq!(merged, expected, "the reorged members, then the old shuffling's");
        } else {
            assert!(rig.block_proof(block).is_none(), "no shuffling it names was sent");
            assert!(PqAggregationCounters::PqTableHoles.get() > holes, "the hole is counted");
        }
    }
}
