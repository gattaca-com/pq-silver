use std::{mem, ops::RangeInclusive};

use flux::{Timer, spine::SpineProducers};
use rustc_hash::FxHashMap;
use silver_beacon_state_data::{B256, Slot, pq::MIN_ATTESTATION_INCLUSION_DELAY_PQ};
use silver_common::{
    IngestionTime, LeanVmResp, Nanos, PqEvent, PqMeasurement, PqMergeFailure, PqTarget,
    RefusalCode, TCacheProducer, TCacheReader, TProducer,
    leanvm::{ProofBody, ProofLen},
    merkle::bitlist_len,
    ssz_view::{ATTESTATION_PQ_FIXED, AttestationPqView, MAX_VALIDATORS_PER_COMMITTEE},
    ticker::SlotTicker,
};

use super::{
    Claim, VerifiedVote,
    attestation_root::{AttestationRoot, Candidate},
    claims::{ClaimCheck, Committee},
    cost_model::MergeShape,
    merge_planner::{Merge, MergePlanner, MergeStart, Scratch, Sent},
    proof_sources::ProofSources,
    proof_store::ProofStore,
    proof_targets::{LeafKey, ProofTargets},
    proved::POOL_SLOTS,
    running_proof::ProvedAggregate,
    slot_aggregates::AggregateRefused,
    stats::Stats,
};
use crate::{counters::BeaconStateCounters, tile::Producers};

struct InFlight {
    merge: Sent,
    predicted: Nanos,
    /// Since genesis, read once the request is written. A slow planner pass is
    /// not prover time.
    sent: Nanos,
    /// On the wall clock the round trip `Timer` uses.
    timer_start: Nanos,
}

/// The prover as the aggregator sees it: one request at a time, and none
/// before it is ready. There is one per aggregator, so its size does not
/// matter.
#[derive(Default)]
#[allow(clippy::large_enum_variant)]
enum LeanVm {
    #[default]
    NotReady,
    Idle,
    Busy {
        request_id: u64,
        in_flight: InFlight,
    },
}

impl LeanVm {
    fn is_idle(&self) -> bool {
        matches!(self, Self::Idle)
    }

    fn ready(&mut self) {
        if let Self::NotReady = self {
            *self = Self::Idle;
        }
    }

    /// Becomes idle if `request_id` is in flight, handing it back.
    fn take_answered(&mut self, request_id: u64) -> Option<InFlight> {
        match mem::take(self) {
            Self::Busy { request_id: id, in_flight } if id == request_id => {
                *self = Self::Idle;
                Some(in_flight)
            }
            other => {
                *self = other;
                None
            }
        }
    }
}

/// Why the planner runs at the end of this loop. The strongest wins.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Trigger {
    /// A stored vote or aggregate, a state change, or the armed time.
    Event,
    /// A response freed the prover. A request sent now is not an idle start.
    Answer,
}

/// Events change state. Only `send_next` sends requests to leanVM.
pub struct PqAggregator {
    /// The newest slot whose block imported.
    block_imported: Slot,
    roots: FxHashMap<(Slot, B256), AttestationRoot>,
    /// Every attestation root counts as served, for a node with no validator
    /// client to serve one.
    serve_all: bool,
    /// Each local aggregate proof joins the block proofs' sources when its
    /// duty is due, for a node with no validator client to publish it.
    offer_own: bool,
    sources: ProofSources,
    proofs: ProofStore,
    targets: ProofTargets,
    /// The local aggregator duties not yet pruned, by slot and committee.
    aggregator_duties: Vec<(Slot, u16)>,
    /// The strongest trigger since the planner last ran.
    pending: Option<Trigger>,
    /// When the planner runs again if no event runs it first.
    timer: Option<Nanos>,
    leanvm: LeanVm,
    stats: Stats,
    scratch: Box<Scratch>,
    merge: Merge,
    claim_check: ClaimCheck,
    next_request_id: u64,
    round_trip: Timer,
    merge_start: MergeStart,
}

impl Default for PqAggregator {
    fn default() -> Self {
        Self {
            block_imported: 0,
            roots: Default::default(),
            serve_all: false,
            offer_own: false,
            sources: ProofSources::default(),
            proofs: ProofStore::default(),
            targets: ProofTargets::default(),
            aggregator_duties: Vec::new(),
            pending: None,
            timer: None,
            leanvm: LeanVm::default(),
            stats: Stats::default(),
            scratch: Box::default(),
            merge: Merge::default(),
            claim_check: ClaimCheck::default(),
            next_request_id: 0,
            round_trip: Timer::new("silver", "leanvm_merge"),
            merge_start: MergeStart::default(),
        }
    }
}

impl PqAggregator {
    pub fn with_merge_start(mut self, start: MergeStart) -> Self {
        self.merge_start = start;
        self
    }

    /// `last_position` is the last place a local aggregator holds in the
    /// vote's aggregation committee. It determines the aggregate proof
    /// deadline. Votes without a duty can still serve a local block proof.
    /// A served root and its first eligible vote open the target in either
    /// arrival order.
    pub fn add_vote(
        &mut self,
        vote: &VerifiedVote,
        last_position: Option<u64>,
        ticker: &SlotTicker,
        producers: &mut Producers,
    ) {
        let slot = vote.slot();
        if vote.committee_position >= vote.committee_len.min(MAX_VALIDATORS_PER_COMMITTEE) {
            let (committee_position, committee_len) = (vote.committee_position, vote.committee_len);
            silver_log::error!(slot, committee_position, committee_len, "vote outside committee");
            return;
        }
        if slot > ticker.current_slot().saturating_add(1) {
            silver_log::debug!(slot, "vote ahead of the PQ source window");
            return;
        }
        let block = self.targets.block_wants_votes(slot);
        if block && !self.store_vote(vote) {
            return;
        }
        let Some(candidate) = Candidate::for_vote(vote, last_position, ticker, &self.stats) else {
            return
        };
        let serve_all = self.serve_all;
        let root = self.roots.entry((slot, vote.data_root)).or_insert_with(|| {
            if serve_all { AttestationRoot::Served } else { AttestationRoot::default() }
        });
        if let Some(duty) = root.on_vote(vote, candidate, block) &&
            (block || self.store_vote(vote))
        {
            self.open_duty(vote.data_root, duty, ticker, producers);
        }
    }

    fn store_vote(&mut self, vote: &VerifiedVote) -> bool {
        if let Err(refused) = self.sources.add_vote(vote, &mut self.proofs) {
            silver_log::debug!(slot = vote.slot(), ?refused, "vote not stored");
            return false;
        }
        self.notify(Trigger::Event);
        true
    }

    /// Takes every attestation root as served from now on, so that each
    /// committee's votes open their aggregate proof without a validator
    /// client asking for the attestation data. Every root a committee votes
    /// for gets a proof, minority roots included.
    pub fn serve_all_roots(&mut self) {
        self.serve_all = true;
    }

    /// From now on, each local aggregate proof joins the sources of the block
    /// proofs when its duty is due, as it would once its aggregator published
    /// it and the node received it back. With no validator client nothing
    /// publishes it, so the block proofs would merge only aggregates from
    /// other nodes.
    pub fn offer_own_aggregates(&mut self) {
        self.offer_own = true;
    }

    /// Stores each due local aggregate proof as a received aggregate. Returns
    /// the next due.
    fn offer_due_aggregates(&mut self, now: Nanos) -> Option<Nanos> {
        let (due, next) = self.targets.take_due_aggregates(now);
        for key in due {
            let Some((attestation, attesters, claims, proof)) = self.own_aggregate(&key) else {
                silver_log::debug!(slot = key.slot, "local aggregate not offered: votes pruned");
                continue;
            };
            match self.sources.add_aggregate(
                &attestation,
                &attesters,
                &claims,
                &proof,
                &mut self.proofs,
            ) {
                Ok(_) => self.notify(Trigger::Event),
                Err(refused) => {
                    silver_log::debug!(slot = key.slot, ?refused, "local aggregate not offered")
                }
            }
        }
        next
    }

    /// The local aggregate proof of `key` as a received one: its attestation,
    /// its voters and their claims by position, and the proof. `None` if a
    /// proved position's vote is no longer stored.
    #[allow(clippy::type_complexity)]
    fn own_aggregate(&self, key: &LeafKey) -> Option<(Vec<u8>, Vec<u32>, Vec<Claim>, Vec<u8>)> {
        let target = self.targets.aggregate_proofs().get(key)?;
        let id = target.proof.id?;
        let mut groups = target.proof.groups();
        let group = groups.next().filter(|_| groups.len() == 0)?;
        let votes = self.sources.slot(key.slot)?.votes.group(&group.committee)?;
        let proved = self.proofs.claims(id);
        let (mut attesters, mut claims) = (Vec::new(), Vec::new());
        for position in group.positions.iter() {
            let vote = votes.votes().find(|vote| {
                vote.position() == position && proved.binary_search(vote.claim()).is_ok()
            })?;
            attesters.push(vote.validator);
            claims.push(*vote.claim());
        }
        let Committee { data, index } = &group.committee;
        let mut attestation =
            vec![0; AttestationPqView::one_committee_len(*index, group.committee_len)?];
        let written = AttestationPqView::write_one_committee(
            &mut attestation,
            data,
            *index,
            group.committee_len,
            group.positions.iter(),
        );
        written.then(|| (attestation, attesters, claims, self.proofs.proof(id).to_vec()))
    }

    pub fn data_served(
        &mut self,
        slot: Slot,
        root: B256,
        ticker: &SlotTicker,
        producers: &mut Producers,
    ) {
        if slot.saturating_add(1) < ticker.current_slot() {
            return;
        }
        let Some(committees) = self.roots.entry((slot, root)).or_default().serve() else {
            return;
        };
        producers.produce(PqEvent::DataServed { slot, data: PqEvent::data_id(&root) });
        for waiting in committees.into_values() {
            if let Some(candidate) =
                waiting.promote(root, ticker.since_genesis(), &self.stats, |vote| {
                    self.sources.add_vote(vote, &mut self.proofs).is_ok()
                })
            {
                self.open_duty(root, candidate, ticker, producers);
                self.notify(Trigger::Event);
            }
        }
    }

    fn open_duty(
        &mut self,
        data_root: B256,
        candidate: Candidate,
        ticker: &SlotTicker,
        producers: &mut Producers,
    ) {
        let Candidate {
            committee,
            committee_len,
            committees_per_slot,
            position: last_position,
            due,
        } = candidate;
        let key =
            LeafKey { slot: committee.slot(), committee_index: committee.index as u64, data_root };
        if self.targets.open_aggregate_proof(key, committee, due, last_position) {
            let data = PqEvent::data_id(&data_root);
            producers.produce(PqEvent::AggregateDuty {
                slot: key.slot,
                committee: key.committee_index as u16,
                data,
                position: last_position as u8,
                due: due.saturating_sub(ticker.slot_start(key.slot)),
            });
            producers.produce(PqMeasurement::AggregateTarget {
                slot: key.slot,
                committee: key.committee_index as u16,
                data,
                committee_len: committee_len as u16,
                committees_per_slot: committees_per_slot as u8,
            });
        }
    }

    /// A local aggregator of `committee` at `slot`, whose aggregate is `due`
    /// since genesis. Returns when its proofs stop taking votes, since genesis.
    pub fn open_aggregator_duty(
        &mut self,
        slot: Slot,
        committee: u16,
        due: Nanos,
        last_position: u64,
    ) -> Nanos {
        self.aggregator_duties.push((slot, committee));
        self.stats.aggregate_proof_deadline(due, last_position)
    }

    /// Only a newly stored aggregate triggers a pass. Returns the stored
    /// proof's id, which names it in merges.
    pub fn add_aggregate(
        &mut self,
        attestation: &[u8],
        attesters: &[u32],
        claims: &[Claim],
        proof: &[u8],
        ticker: &SlotTicker,
    ) -> Option<u64> {
        let ceiling = ticker.current_slot().saturating_add(1);
        let slot = (attestation.len() >= ATTESTATION_PQ_FIXED)
            .then(|| AttestationPqView::data(attestation).slot());
        if let Some(slot) = slot &&
            slot > ceiling
        {
            BeaconStateCounters::PqMergeClaimsOffered.add(claims.len() as u64);
            silver_log::debug!(slot, "aggregate ahead of the PQ source window");
            return None;
        }
        match self.sources.add_aggregate(attestation, attesters, claims, proof, &mut self.proofs) {
            Ok(arrival) => {
                self.notify(Trigger::Event);
                return Some(arrival);
            }
            Err(AggregateRefused::Malformed) => {
                silver_log::error!(?slot, "verified aggregate does not fit a merge");
            }
            Err(refused) => {
                let slot = slot.unwrap();
                silver_log::debug!(slot, ?refused, "aggregate not stored");
            }
        }
        None
    }

    pub fn note_vote(&mut self, vote: &VerifiedVote, producers: &mut Producers) {
        let key = LeafKey::new(vote);
        producers.produce(PqEvent::Vote {
            slot: key.slot,
            committee: key.committee_index as u16,
            data: PqEvent::data_id(&key.data_root),
            position: vote.committee_position as u16,
            committee_len: vote.committee_len as u16,
            validator: vote.validator,
        });
    }

    /// A verified aggregate, stored at `arrival` when a local block wants it.
    pub fn note_aggregate(
        &mut self,
        attestation: &[u8],
        aggregator: u32,
        position: u8,
        attesters: usize,
        arrival: Option<u64>,
        producers: &mut Producers,
    ) {
        if attestation.len() < ATTESTATION_PQ_FIXED {
            return;
        }
        let Some((committee, _)) = AttestationPqView::one_committee_positions(attestation) else {
            return
        };
        producers.produce(PqEvent::Aggregate {
            slot: AttestationPqView::data(attestation).slot(),
            committee: committee as u16,
            aggregator,
            position,
            attesters: attesters as u16,
            committee_len: bitlist_len(AttestationPqView::aggregation_bits(attestation)) as u16,
            arrival,
        });
    }

    /// A response to a request that is not in flight is logged and dropped.
    /// A body that cannot be read counts as no answer.
    pub fn on_response(
        &mut self,
        resp: LeanVmResp,
        now: Nanos,
        reader: &mut TCacheReader,
        producers: &mut Producers,
    ) {
        let request_id = resp.request_id();
        let Some(in_flight) = self.leanvm.take_answered(request_id) else {
            silver_log::error!(request_id, "leanvm response to no request in flight");
            return;
        };
        if !matches!(resp, LeanVmResp::NoAnswer { .. }) {
            self.round_trip.emit_latency_from_nanos(in_flight.timer_start, Nanos::now());
        }
        let refusal = match resp {
            LeanVmResp::Refused { reason, .. } => Some(reason),
            _ => None,
        };
        let acquired;
        let response = match resp {
            LeanVmResp::Proven { claims, proof, body, .. } => {
                // Hold the pin through settle so the checked bytes can replace the old proof.
                acquired = reader.is_open(body.id()).then(|| reader.acquire_strict(body)).flatten();
                let checked = acquired.as_ref().and_then(|read| {
                    let (body, _) = read.buffer().ok()?;
                    let proof = ProofLen { claims, proof }.split(body);
                    read.revalidate().ok()?;
                    Some(proof)
                });
                match checked {
                    Some(Ok(proof)) => Ok(proof),
                    Some(Err(reason)) => {
                        silver_log::warn!(request_id, ?reason, "leanvm response refused");
                        Err("malformed response")
                    }
                    None => {
                        silver_log::error!(request_id, "leanvm response unreadable");
                        Err("no answer")
                    }
                }
            }
            LeanVmResp::Refused { reason, .. } => {
                silver_log::warn!(request_id, ?reason, "leanvm prover rejected the batch");
                Err("rejected by the leanvm prover")
            }
            LeanVmResp::NoAnswer { .. } => Err("no answer"),
        };
        self.settle(request_id, in_flight, response, refusal, now, producers);
        self.notify(Trigger::Answer);
    }

    pub fn on_prover_ready(&mut self) {
        self.leanvm.ready();
        self.notify(Trigger::Event);
    }

    /// Called as slot `floor + 1` starts. Its block may still take the votes
    /// and aggregates of `POOL_SLOTS` slots before `floor`.
    /// The in-flight request keeps the prover busy if its target is pruned.
    pub fn prune_before(&mut self, floor: Slot, ticker: &SlotTicker, producers: &mut Producers) {
        let at = IngestionTime::now();
        let cutoff = ticker.slot_start(floor + 1);
        self.aggregator_duties.retain(|&(slot, committee)| {
            if slot >= floor {
                return true;
            }
            producers.produce(PqMeasurement::AggregateDutyExpired { slot, committee, at, cutoff });
            false
        });
        for &block_slot in self.targets.block_proofs().range(..=floor).map(|(slot, _)| slot) {
            producers.produce(PqMeasurement::BlockDutyExpired { block_slot, at, cutoff });
        }
        self.roots.retain(|(slot, _), _| *slot >= floor);
        self.targets.prune_before(floor, &mut self.proofs);
        self.sources.prune_before(floor.saturating_sub(POOL_SLOTS), &mut self.proofs);
        self.notify(Trigger::Event);
    }

    /// An import can open older votes and aggregates for the next block proof.
    pub fn on_block_imported(&mut self, slot: Slot) {
        self.block_imported = self.block_imported.max(slot);
        self.notify(Trigger::Event);
    }

    /// Marks the votes of `validators` for attestation slot `slot` as included.
    pub fn on_chain(&mut self, slot: Slot, validators: &[u32]) {
        if slot >= self.block_imported {
            let imported = self.block_imported;
            silver_log::error!(slot, imported, "on-chain PQ attestation did not precede its block");
            return;
        }
        self.sources.include_on_chain(slot, validators, &mut self.proofs);
        self.notify(Trigger::Event);
    }

    /// `slots` are the block slots of `proposal_window` a local validator
    /// proposes.
    pub fn set_local_proposals(
        &mut self,
        slots: &[Slot],
        is_gloas: bool,
        ticker: &SlotTicker,
        producers: &mut Producers,
    ) {
        for &block_slot in slots {
            if !self.targets.has_block_proof(block_slot) {
                producers.produce(PqEvent::BlockDuty { block_slot });
                producers
                    .produce(PqMeasurement::BlockDuty { block_slot, known: IngestionTime::now() });
            }
        }
        self.targets.set_local_proposals(slots, is_gloas, ticker);
        self.notify(Trigger::Event);
    }

    /// Whether a local block may include the votes of attestation slot `slot`.
    pub fn block_wants_votes(&self, slot: Slot) -> bool {
        self.targets.block_wants_votes(slot)
    }

    /// The block slots at `wall_slot` whose proofs may take aggregates now.
    /// The last is the last block whose pool holds `wall_slot`.
    pub fn proposal_window(wall_slot: Slot) -> RangeInclusive<Slot> {
        wall_slot + 1..=wall_slot + MIN_ATTESTATION_INCLUSION_DELAY_PQ - 1 + POOL_SLOTS
    }

    /// Keeps the stronger of `trigger` and the pending one.
    fn notify(&mut self, trigger: Trigger) {
        self.pending = Some(self.pending.map_or(trigger, |pending| pending.max(trigger)));
    }

    /// Brings the timer forward to `at`. `None` leaves it.
    fn arm(&mut self, at: Option<Nanos>) {
        if let Some(at) = at {
            self.timer = Some(self.timer.map_or(at, |held| held.min(at)));
        }
    }

    /// The tile calls this after processing the loop's events. A full tcache
    /// preserves the planner's trigger for the next loop.
    pub fn send_next(
        &mut self,
        ticker: &SlotTicker,
        tcache: &mut TProducer,
        producers: &mut Producers,
    ) {
        let now = ticker.since_genesis();
        if let LeanVm::Busy { in_flight, .. } = &self.leanvm {
            self.stats.overdue(in_flight.predicted, now.saturating_sub(in_flight.sent));
        }
        self.run_planner(now, ticker, tcache, producers);
    }

    fn planner(&self, now: Nanos) -> MergePlanner<'_> {
        MergePlanner {
            sources: &self.sources,
            proofs: &self.proofs,
            targets: &self.targets,
            stats: &self.stats,
            imported: self.block_imported,
            now,
            start: self.merge_start,
        }
    }

    /// Returns the next gate of a target that still has no proof.
    fn take_best_aggregates(&mut self, now: Nanos, producers: &mut Producers) -> Option<Nanos> {
        let mut after = None;
        while let Some(slot) = self.targets.next_bare_block_proof(after) {
            after = Some(slot);
            let planner = self.planner(now);
            let Some(best) = planner.best_aggregate(slot) else { continue };
            let (id, group, arrival) = (best.proof, best.group, best.arrival);
            self.targets.take_best_aggregate(slot, id, group, &mut self.proofs);
            producers.produce(PqEvent::AggregateTaken { block_slot: slot, arrival });
        }
        self.planner(now).best_aggregate_gate()
    }

    /// Runs the planner if a trigger is pending or the timer is due.
    /// Block targets take their best aggregates even while the prover is busy.
    /// With a busy prover the trigger is dropped until the answer arrives.
    fn run_planner(
        &mut self,
        now: Nanos,
        ticker: &SlotTicker,
        tcache: &mut TProducer,
        producers: &mut Producers,
    ) {
        if self.timer.is_some_and(|at| now >= at) {
            self.timer = None;
            self.notify(Trigger::Event);
        }
        let Some(trigger) = self.pending.take() else { return };
        if self.offer_own {
            let next = self.offer_due_aggregates(now);
            self.arm(next);
        }
        let gate = self.take_best_aggregates(now, producers);
        if !self.leanvm.is_idle() {
            self.arm(gate);
            return;
        }
        let planner = MergePlanner {
            sources: &self.sources,
            proofs: &self.proofs,
            targets: &self.targets,
            stats: &self.stats,
            imported: self.block_imported,
            now,
            start: self.merge_start,
        };
        let pass =
            planner.plan_next_merge(trigger != Trigger::Answer, &mut self.scratch, &mut self.merge);
        self.timer = pass.wake;
        let Some(merge) = pass.sent else { return };
        let Some(body) = tcache.write_with(self.merge.shape().request_bytes, |out| {
            self.merge.write(out, planner.proofs, planner.sources)
        }) else {
            self.pending = Some(trigger);
            return;
        };
        for id in self.merge.proof_ids() {
            self.proofs.share(id);
        }
        let request_id = self.next_request_id;
        self.next_request_id += 1;
        let shape = self.merge.shape();
        let predicted = self.stats.cost().predict(shape);
        let sent = ticker.since_genesis();
        let timer_start = Nanos::now();
        producers.produce(PqEvent::MergeSent {
            request_id,
            target: merge.key.pq_target(),
            proofs: shape.proofs as u16,
            signatures: shape.signatures as u16,
            claims_in: shape.claims_in as u32,
            predicted,
            idle: shape.idle,
        });
        self.merge.report(request_id, &self.sources, producers);
        producers.produce(PqMeasurement::MergeSent {
            request_id,
            target: merge.key.pq_target(),
            queued: IngestionTime::now(),
            proofs: shape.proofs as u16,
            signatures: shape.signatures as u16,
            data: self.merge.named_data() as u16,
            vote_slots: self.merge.vote_slots(),
            extends: self.merge.running_id().is_some(),
        });
        let in_flight = InFlight { merge, predicted, sent, timer_start };
        self.leanvm = LeanVm::Busy { request_id, in_flight };
        producers.produce(self.merge.request(request_id, body, &self.proofs));
    }

    /// A read without a target does not train the deadline estimate.
    pub fn aggregate(
        &mut self,
        slot: Slot,
        committee_index: u64,
        data_root: B256,
        ticker: &SlotTicker,
        producers: &mut Producers,
    ) -> Option<ProvedAggregate<'_>> {
        let key = LeafKey { slot, committee_index, data_root };
        self.notify(Trigger::Event);
        let target = self.targets.aggregate_proofs().get(&key)?;
        self.stats.aggregate_proof_read(key.slot, target.due, target.last_position, ticker);
        let claims = target.proof.id.map_or(0, |id| self.proofs.claims(id).len()) as u32;
        producers.produce(PqEvent::ProofRead { target: key.pq_target(), claims });
        producers.produce(PqMeasurement::ProofRead {
            target: key.pq_target(),
            at: IngestionTime::now(),
        });
        target.proof.aggregate(&self.proofs)
    }

    pub fn on_block_proof_read(
        &mut self,
        block_slot: Slot,
        ticker: &SlotTicker,
        producers: &mut Producers,
    ) {
        self.stats.block_proof_read(block_slot, ticker);
        let claims = self.targets.block_claims(block_slot, &self.proofs) as u32;
        let target = PqTarget::Block { slot: block_slot };
        producers.produce(PqEvent::ProofRead { target, claims });
        producers.produce(PqMeasurement::ProofRead { target, at: IngestionTime::now() });
        self.notify(Trigger::Event);
    }

    /// The attestations and proof for the body of the block at `slot`.
    pub fn block_proof(&self, slot: Slot) -> Option<(Vec<Vec<u8>>, &[u8])> {
        self.targets.block_proof(slot, &self.proofs)
    }

    /// The log line allows reconstructing each request's cost.
    /// Only requests that produce a proof train the model, since refusals may
    /// skip proving.
    fn settle(
        &mut self,
        request_id: u64,
        in_flight: InFlight,
        response: Result<ProofBody<'_>, &'static str>,
        refusal: Option<RefusalCode>,
        now: Nanos,
        producers: &mut Producers,
    ) {
        let InFlight { merge, predicted, sent, .. } = in_flight;
        let shape = *self.merge.shape();
        let slot = Some(merge.key.slot());
        let proof_len = response.as_ref().map_or(0, |proof| proof.proof().len());
        let finished = self.targets.settle(
            &merge.key,
            response,
            self.merge.running_id(),
            &mut self.proofs,
            &mut self.claim_check,
            |proofs, visit| self.merge.visit_members(proofs, &self.sources, visit),
        );
        for id in self.merge.proof_ids() {
            self.proofs.release(id);
        }
        let failure = finished.err().map(|reason| merge_failure(reason, refusal));
        let claims = *finished.as_ref().unwrap_or(&0) as u32;
        producers.produce(PqEvent::MergeSettled { request_id, claims, failure });
        producers.produce(PqMeasurement::MergeSettled {
            request_id,
            settled: IngestionTime::now(),
            claims,
            proof_len: proof_len as u32,
            failure,
        });
        let late = finished.is_ok() && now > merge.deadline;
        let round_trip = now.saturating_sub(sent);
        let q = self.stats.cost().margin();
        let ratio = self.stats.record_answer(&shape, predicted, round_trip, finished.is_ok());
        let MergeShape { idle, proofs, signatures, claims_in, request_bytes } = shape;
        let claims_out = *finished.as_ref().unwrap_or(&0);
        let (round_trip_ms, predicted_ms) = (round_trip.as_millis(), predicted.as_millis());
        let outcome = if late { "late" } else { finished.err().unwrap_or("ok") };
        let target = merge.key.name();
        let (groups, new_votes) = (merge.groups, merge.new_votes);
        let slack_ms = merge.horizon.as_millis() - now.as_millis();
        silver_log::debug!(
            target,
            slot,
            groups,
            new_votes,
            slack_ms,
            idle,
            proofs,
            signatures,
            claims_in,
            claims_out,
            request_bytes,
            round_trip_ms,
            predicted_ms,
            q,
            ratio,
            outcome,
            "leanvm merge"
        );
    }
}

/// Why a merge failed, from the settle reason and the answer's status byte.
/// Why a merge failed: leanVM's refusal, else the settle reason.
fn merge_failure(reason: &str, refusal: Option<RefusalCode>) -> PqMergeFailure {
    if let Some(code) = refusal {
        return PqMergeFailure::ProverRefused { code };
    }
    match reason {
        "no answer" => PqMergeFailure::NoAnswer,
        "the proof covers other claims" => PqMergeFailure::OtherClaims,
        "too many aggregate proofs" => PqMergeFailure::TooManyAggregateProofs,
        "the target was pruned" => PqMergeFailure::TargetPruned,
        _ => PqMergeFailure::MalformedAnswer,
    }
}
