use std::{cell::RefCell, ops::Range, time::Duration};

use silver_beacon_state_data::{B256, Slot, SpecConfig};
use silver_common::{
    AcquiredRange, ChainCheckpoints, IngestionTime, LeafKey, MessageId, Nanos, PQ_COMMITTEE_RANGE,
    PqAggregateSample, PqAggregateVerdict, PqInput, PqMergeFailure, PqPooled, RefusalCode, TCache,
    TCacheId, TCacheProducer, TCacheReader, TProducer, TRead, TReadMode, TargetKey,
    WoofAggregateInput,
    leanvm::MAX_SIGNATURES,
    merkle::bitlist_len,
    ssz_view::{
        ATTESTATION_DATA_SIZE, ATTESTATION_PQ_FIXED, AttestationPqView,
        MAX_VALIDATORS_PER_COMMITTEE, SIGNED_PQ_FIXED, SINGLE_ATT_PQ_SIZE, bitvector_word,
    },
    ticker::SlotTicker,
};

use super::{
    claims::{Claim, ClaimCheck, Committee, VerifiedVote},
    cost_model::{CostModel, MergeShape},
    merge_planner::{Merge, MergePlanner, MergePolicy, Scratch, Sent as Plan},
    proof_sources::ProofSources,
    proof_store::{ProofId, ProofStore},
    proof_targets::ProofTargets,
    proved::on_chain_attestations,
    prover_client::MergeProof,
    running_proof::{Proved, RunningProof, VisitMember},
    slot_aggregates::{AggregateInput, AggregateRefused},
    stats::Stats,
    validator_tables::set_positions,
};

/// The ring test votes and proofs are pinned in, one per test thread. It is
/// leaked, so its reader never moves while a pin is held.
struct TestRing {
    producer: TProducer,
    reader: TCacheReader,
}

thread_local! {
    static RING: &'static RefCell<TestRing> = {
        let producer = TCache::producer(TCacheId::PqInput, 1 << 26);
        let reader = TCacheReader::single(producer.cache_ref(), "test_pins", TReadMode::Strict)
            .unwrap();
        Box::leak(Box::new(RefCell::new(TestRing { producer, reader })))
    };
}

/// A pin of a copy of `bytes`, as a stored input holds one.
pub(crate) fn pinned(bytes: &[u8]) -> TRead {
    RING.with(|ring| {
        let mut ring = ring.borrow_mut();
        ring.reader.free();
        let write = |out: &mut [u8]| out.copy_from_slice(bytes);
        let read =
            ring.producer.write_with(bytes.len().max(1), |out| write(&mut out[..bytes.len()]));
        ring.reader.acquire(read.expect("test pin ring full"))
    })
}

/// A pinned copy of `proof`, and its sequence number.
pub(crate) fn pinned_proof(proof: &[u8]) -> (u64, AcquiredRange) {
    let pin = pinned(proof);
    (pin.seq(), pin.with_range(0, proof.len()).unwrap())
}

pub(super) const SLOT: Slot = 40;
pub(super) const SLOT_MS: u64 = SLOT * 12_000;

pub(super) const DATA_MARKER_AT: usize = 100;

pub(crate) fn attestation_in(
    slot: u64,
    index: usize,
    positions: impl IntoIterator<Item = usize>,
) -> Vec<u8> {
    let mut data = [3; ATTESTATION_DATA_SIZE];
    data[..8].copy_from_slice(&slot.to_le_bytes());
    AttestationPqView::encode_one_committee(&data, index, MAX_VALIDATORS_PER_COMMITTEE, positions)
        .unwrap()
}

/// One voter of a committee: its place in the committee and its claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Member {
    pub(super) position: usize,
    pub(super) claim: Claim,
}

/// One committee's votes for one attestation data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    pub(super) committee: Committee,
    pub(super) slot: Slot,
    pub(super) committee_len: usize,
    /// Ascending by position, without repeats.
    pub(super) members: Vec<Member>,
}

pub(super) const COMMITTEE_LEN: usize = 9;

/// Committee `index` voting `data` in `slot`. Position `p` is validator
/// `100 * index + p`.
pub(super) fn group_of(data: u8, slot: Slot, index: usize, positions: &[usize]) -> Group {
    let mut bytes = [data; ATTESTATION_DATA_SIZE];
    bytes[..8].copy_from_slice(&slot.to_le_bytes());
    let member = |&position: &usize| {
        let validator = (100 * index + position) as u32;
        let mut claim = [slot as u8; 64];
        claim[0] = validator as u8;
        Member { position, claim }
    };
    Group {
        committee: Committee { data: bytes, index },
        slot,
        committee_len: COMMITTEE_LEN,
        members: positions.iter().map(member).collect(),
    }
}

pub(super) fn group(slot: Slot, index: usize, positions: &[usize]) -> Group {
    group_of(1, slot, index, positions)
}

pub(super) fn claims_of(groups: &[Group]) -> Vec<Claim> {
    let mut claims: Vec<Claim> =
        groups.iter().flat_map(|group| &group.members).map(|member| member.claim).collect();
    claims.sort_unstable();
    claims.dedup();
    claims
}

pub(super) fn answer(groups: &[Group], proof: &[u8]) -> MergeProof {
    MergeProof { claims: claims_of(groups), proof: proof.to_vec() }
}

/// Checks `proved` against the merge of `visit`'s members, then makes it
/// the running proof. Its claims, or why it was refused.
pub(super) fn settle_running(
    running: &mut RunningProof,
    proved: Result<&MergeProof, PqMergeFailure>,
    merged: Option<ProofId>,
    proofs: &mut ProofStore,
    allow_new: bool,
    visit: impl Fn(&ProofStore, &mut VisitMember<'_>) -> bool,
) -> Result<usize, PqMergeFailure> {
    let proved = proved.map(MergeProof::proved);
    let check = &mut ClaimCheck::default();
    let groups = running.check(proved, merged, proofs, allow_new, check, visit)?;
    let proved = proved.unwrap();
    running.apply(groups, proved.claims, pinned_proof(proved.proof).1, proofs);
    Ok(proved.claims.len())
}

/// `settle_running` for a target.
pub(super) fn settle_target(
    targets: &mut ProofTargets,
    key: &TargetKey,
    proved: Result<&MergeProof, PqMergeFailure>,
    merged: Option<ProofId>,
    proofs: &mut ProofStore,
    visit: impl Fn(&ProofStore, &mut VisitMember<'_>) -> bool,
) -> Result<usize, PqMergeFailure> {
    let proved = proved.map(MergeProof::proved);
    let check = &mut ClaimCheck::default();
    let groups = targets.check(key, proved, merged, proofs, check, visit)?;
    let Proved { claims, proof } = proved.unwrap();
    Ok(targets.apply(key, groups, claims, pinned_proof(proof).1, proofs))
}

pub(super) fn running_of(groups: &[Group], proof: &[u8]) -> (RunningProof, ProofStore) {
    let mut proofs = ProofStore::default();
    let mut running = RunningProof::default();
    let body = answer(groups, proof);
    settle_running(&mut running, Ok(&body), None, &mut proofs, true, |_, visit| {
        visit_groups(groups, visit)
    })
    .unwrap();
    (running, proofs)
}

pub(super) fn visit_groups(groups: &[Group], visit: &mut VisitMember<'_>) -> bool {
    groups.iter().all(|group| {
        group.members.iter().all(|member| {
            visit(&group.committee, group.committee_len, member.position, &member.claim)
        })
    })
}

pub(super) fn signature_batch(signatures: usize) -> MergeShape {
    MergeShape { signatures, ..MergeShape::default() }
}

/// The claim of position `position` of committee `index` voting `data`, the
/// same for a vote and for an aggregate.
pub(super) fn claim_of(index: usize, data: u8, position: usize) -> Claim {
    let mut claim = [data; 64];
    claim[..8].copy_from_slice(&(position as u64).to_le_bytes());
    claim[8] = index as u8;
    claim
}

/// Stores a verified aggregate whose proof is pinned in the test ring.
pub(super) fn store_aggregate(
    sources: &mut ProofSources,
    proofs: &mut ProofStore,
    attestation: &[u8],
    attesters: &[u32],
    claims: &[Claim],
    proof: &[u8],
) -> Result<(), AggregateRefused> {
    let (arrival, proof) = pinned_proof(proof);
    sources.add_aggregate(AggregateInput { attestation, attesters, claims, proof, arrival }, proofs)
}

pub(super) struct AggregateFixture {
    pub attestation: Vec<u8>,
    pub attesters: Vec<u32>,
    pub claims: Vec<Claim>,
    pub proof: Vec<u8>,
}

impl AggregateFixture {
    pub(super) fn store(
        &self,
        sources: &mut ProofSources,
        proofs: &mut ProofStore,
    ) -> Result<(), AggregateRefused> {
        store_aggregate(
            sources,
            proofs,
            &self.attestation,
            &self.attesters,
            &self.claims,
            &self.proof,
        )
    }

    pub(super) fn group(&self) -> Group {
        let (index, positions) =
            AttestationPqView::one_committee_positions(&self.attestation).unwrap();
        let data = AttestationPqView::data(&self.attestation);
        let members = positions
            .zip(&self.claims)
            .map(|(position, &claim)| Member { position, claim })
            .collect();
        Group {
            committee: Committee { data: *data.as_bytes(), index },
            slot: data.slot(),
            committee_len: MAX_VALIDATORS_PER_COMMITTEE,
            members,
        }
    }
}

/// Position `p` is validator `p`.
pub(super) fn aggregate_of(
    slot: Slot,
    index: usize,
    data: u8,
    voters: Range<usize>,
) -> AggregateFixture {
    let mut attestation = attestation_in(slot, index, voters.clone());
    attestation[4 + DATA_MARKER_AT] = data;
    let attesters = voters.clone().map(|position| position as u32).collect();
    let claims = voters.map(|position| claim_of(index, data, position)).collect();
    AggregateFixture { attestation, attesters, claims, proof: b"proof".to_vec() }
}

/// A single vote at `position` of committee `index` voting `data` in `slot`.
/// Position `p` is validator `p`. Data below 256 are those of `aggregate_of`.
pub(super) struct Single {
    pub slot: Slot,
    pub index: u64,
    pub data: u16,
    pub position: usize,
    pub committee_len: usize,
}

impl Single {
    /// Hands the vote to `use_vote`, pinned in the test ring. Its signature
    /// repeats `tag`, so a test can tell two votes apart.
    pub(super) fn with<R>(&self, tag: u64, use_vote: impl FnOnce(&VerifiedVote) -> R) -> R {
        let mut single = [tag as u8; SINGLE_ATT_PQ_SIZE];
        single[..8].copy_from_slice(&self.index.to_le_bytes());
        single[16..16 + ATTESTATION_DATA_SIZE].fill(3);
        single[16..24].copy_from_slice(&self.slot.to_le_bytes());
        let [low, high] = self.data.to_le_bytes();
        single[16 + DATA_MARKER_AT] = low;
        single[16 + DATA_MARKER_AT + 1] = 3 + high;
        let claim = claim_of(self.index as usize, low, self.position);
        let pin = pinned(&single);
        let vote = VerifiedVote {
            pin: &pin,
            single: &single,
            data_root: [low; 32],
            message: claim[32..].try_into().unwrap(),
            pubkey: claim[..32].try_into().unwrap(),
            validator: self.position as u32,
            committee_position: self.position,
            committee_len: self.committee_len,
            committees_per_slot: 1,
        };
        use_vote(&vote)
    }
}

pub(super) enum Answer {
    Proof,
    Refusal,
    OtherClaims,
    Lost,
}

pub(super) struct Sent {
    pub(super) merge: Plan,
    pub(super) shape: MergeShape,
    pub(super) expected: Vec<Group>,
    picked: Merge,
    /// Every claim the merge's inputs carry, sorted, without repeats.
    pub(super) claims: Vec<Claim>,
    /// The claims of the signatures, in input order.
    pub(super) signed: Vec<Claim>,
    pub(super) log_inv_rate: u8,
}

impl Sent {
    pub(super) fn aggregate_key(&self) -> LeafKey {
        let TargetKey::AggregateProof(target) = self.merge.key else {
            panic!("a block proof merge")
        };
        target
    }
}

/// Runs a planner pass and scripts the prover's response on a frozen clock.
pub(super) struct Lane {
    pub(super) sources: ProofSources,
    pub(super) proofs: ProofStore,
    pub(super) targets: ProofTargets,
    pub(super) stats: Stats,
    scratch: Box<Scratch>,
    imported: Slot,
    pub(super) ticker: SlotTicker,
    speed: u64,
    pub(super) slowdown: u64,
    pub(super) wake: Option<Nanos>,
    pub(super) policy: MergePolicy,
    pub(super) head: Option<ChainCheckpoints>,
}

impl Lane {
    pub(super) fn new(speed: u64) -> Self {
        let mut stats = Stats::default();
        let sample = signature_batch(MAX_SIGNATURES);
        let predicted = stats.cost().predict(&sample);
        stats.record_answer(&sample, predicted / speed, true);
        Self::with_stats(stats, speed)
    }

    pub(super) fn with_stats(stats: Stats, speed: u64) -> Self {
        let mut ticker = SlotTicker::new(0, &SpecConfig::mainnet(), Duration::from_secs(4));
        ticker.set_since_genesis_ms(SLOT_MS + 1_000);
        Self {
            sources: ProofSources::default(),
            proofs: ProofStore::default(),
            targets: ProofTargets::default(),
            stats,
            scratch: Box::default(),
            imported: 0,
            ticker,
            speed,
            slowdown: 1,
            wake: None,
            policy: MergePolicy::default(),
            head: None,
        }
    }

    pub(super) fn now(&self) -> Nanos {
        self.ticker.since_genesis()
    }

    pub(super) fn planner(&self) -> MergePlanner<'_> {
        MergePlanner {
            sources: &self.sources,
            proofs: &self.proofs,
            targets: &self.targets,
            stats: &self.stats,
            imported: self.imported,
            now: self.now(),
            head: self.head,
        }
    }

    pub(super) fn import(&mut self, slot: Slot) {
        self.imported = slot;
    }

    /// The first millisecond of the slot clock at or after `time`.
    pub(super) fn at(&mut self, time: Nanos) {
        self.ticker.set_since_genesis_ms(time.0.div_ceil(1_000_000));
    }

    /// A vote of committee `index` whose last local aggregator holds
    /// `last_position`.
    pub(super) fn vote_of(&mut self, index: u64, last_position: u64, position: usize) {
        let committee_len = MAX_VALIDATORS_PER_COMMITTEE;
        let single = Single { slot: SLOT, index, data: 1, position, committee_len };
        self.add_vote(single, Some(last_position));
    }

    pub(super) fn add_vote(&mut self, single: Single, last_position: Option<u64>) {
        single.with(0, |vote| {
            self.sources.add_vote(vote, &mut self.proofs).unwrap();
            if let Some(position) = last_position {
                let due = self.ticker.pq_aggregate_due(single.slot, position);
                self.targets.open_aggregate_proof(vote.leaf_key(), vote.committee(), due, position);
            }
        });
    }

    pub(super) fn votes(&mut self, positions: std::ops::Range<usize>) {
        positions.for_each(|position| self.vote_of(0, 0, position));
    }

    pub(super) fn send(&mut self) -> Option<Sent> {
        let planner = MergePlanner {
            sources: &self.sources,
            proofs: &self.proofs,
            targets: &self.targets,
            stats: &self.stats,
            imported: self.imported,
            now: self.now(),
            head: self.head,
        };
        let mut merge = Merge::default();
        let pass = planner.plan_next_merge(self.policy, &mut self.scratch, &mut merge);
        self.wake = pass.wake;
        let plan = pass.sent?;
        let inputs = merge.inputs(planner.proofs, planner.sources).ok().expect("inputs held");
        let signed: Vec<_> = inputs.signatures.iter().map(|(claim, _)| **claim).collect();
        let children = inputs.children.iter().flat_map(|(claims, _)| claims.iter().copied());
        let mut claims: Vec<_> = signed.iter().copied().chain(children).collect();
        claims.sort_unstable();
        claims.dedup();
        let log_inv_rate = inputs.log_inv_rate;

        let running = match plan.key {
            TargetKey::BlockProof(slot) => &self.targets.block_proofs()[&slot].proof,
            TargetKey::AggregateProof(key) => &self.targets.aggregate_proofs()[&key].proof,
        };
        let mut expected: Vec<_> = running
            .groups()
            .map(|held| Group {
                committee: held.committee,
                slot: held.committee.slot(),
                committee_len: held.committee_len,
                members: held
                    .positions
                    .iter()
                    .map(|position| Member { position, claim: [0; 64] })
                    .collect(),
            })
            .collect();
        assert!(merge.visit_members(
            &self.proofs,
            &self.sources,
            &mut |committee, len, position, claim| {
                let group = expected
                    .iter()
                    .position(|group| group.committee == *committee)
                    .unwrap_or_else(|| {
                        expected.push(Group {
                            committee: *committee,
                            slot: committee.slot(),
                            committee_len: len,
                            members: Vec::new(),
                        });
                        expected.len() - 1
                    });
                expected[group].members.push(Member { position, claim: *claim });
                true
            }
        ));
        for id in merge.proof_ids() {
            self.proofs.share(id);
        }
        let shape = *merge.shape();
        Some(Sent { merge: plan, shape, expected, picked: merge, claims, signed, log_inv_rate })
    }

    pub(super) fn send_when_due(&mut self) -> Sent {
        loop {
            if let Some(sent) = self.send() {
                return sent;
            }
            let wake_at = self.wake.expect("a merge is held back");
            assert!(wake_at > self.now(), "a hold ends later");
            self.at(wake_at);
        }
    }

    pub(super) fn answer(&mut self, sent: Sent, answer: Answer) -> Result<usize, PqMergeFailure> {
        let shape = sent.shape;
        let round_trip = CostModel::default().predict(&shape) * self.slowdown / self.speed;
        self.at(self.now() + round_trip);
        let claims = &sent.claims;
        let proof =
            |claims: &[Claim]| MergeProof { claims: claims.to_vec(), proof: b"proof".into() };
        let body = match answer {
            Answer::Proof => Ok(proof(claims)),
            Answer::Refusal => {
                Err(PqMergeFailure::ProverRefused { code: RefusalCode::ProvingFailed })
            }
            Answer::OtherClaims => Ok(proof(&claims[1..])),
            Answer::Lost => Err(PqMergeFailure::NoAnswer),
        };
        let settled = settle_target(
            &mut self.targets,
            &sent.merge.key,
            body.as_ref().map_err(|&reason| reason),
            sent.picked.running_id(),
            &mut self.proofs,
            |proofs, visit| sent.picked.visit_members(proofs, &self.sources, visit),
        );
        if let Ok(claims) = settled &&
            let Some(id) = self.targets.proof_id(&sent.merge.key)
        {
            self.proofs.record_made(id, shape.output(claims));
        }
        for id in sent.picked.proof_ids() {
            self.proofs.release(id);
        }
        self.stats.record_answer(&shape, round_trip, settled.is_ok());
        settled
    }

    /// The votes in the proof a read of committee `index` gets.
    pub(super) fn propose(&mut self, slots: &[Slot]) {
        self.targets.set_local_proposals(slots, false, &self.ticker);
    }

    pub(super) fn aggregate(&mut self, slot: Slot, index: usize, positions: Range<usize>) {
        self.add_aggregate(aggregate_of(slot, index, slot as u8, positions));
    }

    pub(super) fn add_aggregate(&mut self, aggregate: AggregateFixture) {
        let _ = aggregate.store(&mut self.sources, &mut self.proofs);
    }

    pub(super) fn take_best_aggregates(&mut self) {
        let mut after = None;
        while let Some(slot) = self.targets.next_bare_block_proof(after) {
            after = Some(slot);
            let planner = self.planner();
            let Some(best) = planner.best_aggregate(slot) else { continue };
            let id = best.proof;
            let group = best.group;
            self.targets.take_best_aggregate(slot, id, group, &mut self.proofs);
        }
    }
}

impl ProofTargets {
    /// The attestations and proof a block at `slot` would carry.
    pub(super) fn block_proof<'a>(
        &self,
        slot: Slot,
        proofs: &'a ProofStore,
    ) -> Option<(Vec<Vec<u8>>, &'a [u8])> {
        let running = &self.block_proofs().get(&slot)?.proof;
        let proof = proofs.proof(running.id?)?;
        Some((on_chain_attestations(running.groups()), proof))
    }
}

/// A verified aggregate as the beacon state tile forwards it, after the
/// table messages its members need: each member's committee place and key.
/// Member `i` is validator `attesters[i]` with key `[tags[i]; 32]`, at the
/// `i`th set bit of `attestation`.
pub(crate) fn aggregate_inputs(
    inputs: &mut TProducer,
    attestation: &[u8],
    attesters: &[u32],
    tags: &[u8],
    message: B256,
    proof: &[u8],
) -> Vec<PqInput> {
    // The aggregator index, then the offsets of the aggregate and the proof.
    let and_proof = size_of::<u64>() + 2 * size_of::<u32>();
    let mut signed = vec![0; SIGNED_PQ_FIXED + and_proof];
    signed[..4].copy_from_slice(&(SIGNED_PQ_FIXED as u32).to_le_bytes());
    let offsets = &mut signed[SIGNED_PQ_FIXED + 8..];
    offsets[..4].copy_from_slice(&(and_proof as u32).to_le_bytes());
    offsets[4..8].copy_from_slice(&((and_proof + attestation.len()) as u32).to_le_bytes());
    signed.extend_from_slice(attestation);
    signed.extend_from_slice(proof);
    let read = inputs.write_with(signed.len(), |out| out.copy_from_slice(&signed)).unwrap();
    let sample = PqAggregateSample {
        message: MessageId::default(),
        fork_digest: [0; 4],
        local: false,
        verdict: PqAggregateVerdict::Accepted,
        pooled: PqPooled::NotReached,
        ssz_len: signed.len() as u32,
        started: None,
        finished: IngestionTime::now(),
        closed: IngestionTime::now(),
        proof_verify: None,
        vote: None,
    };
    let (slot, committee) = if attestation.len() >= ATTESTATION_PQ_FIXED {
        let committee_bits = bitvector_word(AttestationPqView::committee_bits(attestation));
        (AttestationPqView::data(attestation).slot(), committee_bits.trailing_zeros() as u16)
    } else {
        (0, 0)
    };
    let bits = AttestationPqView::aggregation_bits(attestation);
    let positions = set_positions(bits, bitlist_len(bits));
    let mut table = Vec::new();
    for ((position, &validator), &tag) in positions.zip(attesters).zip(tags) {
        let mut validators = [0; PQ_COMMITTEE_RANGE];
        validators[0] = validator;
        let offset = position as u16;
        table.push(PqInput::Committee { slot, committee, offset, len: 1, validators });
        table.push(PqInput::validator_keys(validator, std::iter::once([tag; 32])));
    }
    let woof = WoofAggregateInput::None;
    let aggregate = PqInput::Aggregate {
        read,
        slot,
        message,
        aggregator: 0,
        committee,
        position: 0,
        woof,
        sample,
    };
    table.into_iter().chain([aggregate]).collect()
}
