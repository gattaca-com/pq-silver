use std::ops::RangeInclusive;

use flux::spine::SpineProducers;
use silver_beacon_state_data::{B256, Slot, pq::MIN_ATTESTATION_INCLUSION_DELAY_PQ};
use silver_common::{
    IngestionTime, LeanVmResp, Nanos, PqEvent, PqMeasurement, PqTarget, TCacheReader, TProducer,
    merkle::bitlist_len,
    ssz_view::{ATTESTATION_PQ_FIXED, AttestationPqView, MAX_VALIDATORS_PER_COMMITTEE},
    ticker::SlotTicker,
};

#[cfg(test)]
use super::merge_planner::NextMerge;
use super::{
    Claim, VerifiedVote,
    attestation_root::Candidate,
    merge_planner::{MergePolicy, Planner},
    pq_storage::PqStorage,
    proof_targets::LeafKey,
    proved::POOL_SLOTS,
    prover_client::ProverClient,
    running_proof::ProvedAggregate,
    slot_aggregates::AggregateRefused,
    stats::Stats,
};
use crate::{counters::BeaconStateCounters, tile::Producers};

/// Events change state. Only `send_next` sends requests to leanVM.
#[derive(Default)]
pub struct PqAggregator {
    /// The local aggregator duties not yet pruned, by slot and committee.
    aggregator_duties: Vec<(Slot, u16)>,
    storage: PqStorage,
    planner: Planner,
    prover: ProverClient,
    stats: Stats,
}

impl PqAggregator {
    pub fn with_merge_policy(mut self, policy: MergePolicy) -> Self {
        self.stats.rule = policy.rule.then(Box::default);
        self.planner = Planner::new(policy);
        self
    }

    #[cfg(test)]
    pub(crate) fn next_merge(&self, ticker: &SlotTicker) -> Option<NextMerge> {
        self.planner.next_merge(&self.storage, &self.stats, ticker.since_genesis())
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
        if let (Some(history), Some(position)) = (&mut self.stats.rule, last_position) {
            history.vote(vote, position, ticker);
        }
        let block = self.storage.block_wants_votes(slot);
        if block && !self.store_vote(vote) {
            return;
        }
        let Some(candidate) = Candidate::for_vote(vote, last_position, ticker, &self.stats) else {
            return
        };
        if let Some(duty) = self.storage.vote_for_root(vote, candidate, block) &&
            (block || self.store_vote(vote))
        {
            self.open_duty(vote.data_root, duty, ticker, producers);
        }
    }

    fn store_vote(&mut self, vote: &VerifiedVote) -> bool {
        if let Err(refused) = self.storage.store_vote(vote) {
            silver_log::debug!(slot = vote.slot(), ?refused, "vote not stored");
            return false;
        }
        self.planner.mark();
        true
    }

    /// Takes every attestation root as served from now on, so that each
    /// committee's votes open their aggregate proof without a validator
    /// client asking for the attestation data. Every root a committee votes
    /// for gets a proof, minority roots included.
    pub fn serve_all_roots(&mut self) {
        self.storage.serve_all_roots();
    }

    /// From now on, each local aggregate proof joins the sources of the block
    /// proofs when its duty is due, as it would once its aggregator published
    /// it and the node received it back. With no validator client nothing
    /// publishes it, so the block proofs would merge only aggregates from
    /// other nodes.
    pub fn offer_own_aggregates(&mut self) {
        self.storage.offer_own_aggregates();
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
        let Some(committees) = self.storage.serve_root(slot, root) else {
            return;
        };
        producers.produce(PqEvent::DataServed { slot, data: PqEvent::data_id(&root) });
        for waiting in committees.into_values() {
            if let Some(candidate) =
                waiting.promote(root, ticker.since_genesis(), &self.stats, |vote| {
                    self.storage.store_vote(vote).is_ok()
                })
            {
                self.open_duty(root, candidate, ticker, producers);
                self.planner.mark();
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
        if self.storage.open_aggregate_proof(key, committee, due, last_position) {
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
        match self.storage.store_aggregate(attestation, attesters, claims, proof) {
            Ok(arrival) => {
                self.planner.mark();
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

    pub fn on_response(
        &mut self,
        resp: LeanVmResp,
        now: Nanos,
        reader: &mut TCacheReader,
        producers: &mut Producers,
    ) {
        let Some(settled) = self.prover.receive(resp, now, reader, &mut self.storage) else {
            return;
        };
        producers.produce(settled.event());
        producers.produce(settled.measurement());
        let q = self.stats.cost().margin();
        let proved = settled.finished.is_ok();
        if proved &&
            settled.round_trip.0 > 0 &&
            self.stats.rule.is_some() &&
            self.stats.cost().longest_round_trip().is_some() &&
            let Some(rule) = &mut self.stats.rule
        {
            rule.spread.record(settled.round_trip.as_secs() / settled.sent.predicted.as_secs());
        }
        self.stats.record_answer(&settled.shape, settled.round_trip, proved);
        settled.log(now, q);
        self.planner.mark();
    }

    pub fn on_prover_ready(&mut self, allows_rate_1: bool) {
        if !allows_rate_1 {
            self.planner.use_rate_2_only();
        }
        self.prover.ready();
        self.planner.mark();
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
        for block_slot in self.storage.expiring_blocks(floor) {
            producers.produce(PqMeasurement::BlockDutyExpired { block_slot, at, cutoff });
        }
        self.storage.prune_before(floor);
        self.planner.mark();
    }

    /// An import can open older votes and aggregates for the next block proof.
    pub fn on_block_imported(&mut self, slot: Slot) {
        self.storage.on_block_imported(slot);
        self.planner.mark();
    }

    /// Marks the votes of `validators` for attestation slot `slot` as included.
    pub fn on_chain(&mut self, slot: Slot, validators: &[u32]) {
        if self.storage.include_on_chain(slot, validators) {
            self.planner.mark();
        }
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
            if !self.storage.has_block_proof(block_slot) {
                producers.produce(PqEvent::BlockDuty { block_slot });
                producers
                    .produce(PqMeasurement::BlockDuty { block_slot, known: IngestionTime::now() });
            }
        }
        self.storage.set_local_proposals(slots, is_gloas, ticker);
        self.planner.mark();
    }

    /// Whether a local block may include the votes of attestation slot `slot`.
    pub fn block_wants_votes(&self, slot: Slot) -> bool {
        self.storage.block_wants_votes(slot)
    }

    /// The block slots at `wall_slot` whose proofs may take aggregates now.
    /// The last is the last block whose pool holds `wall_slot`.
    pub fn proposal_window(wall_slot: Slot) -> RangeInclusive<Slot> {
        wall_slot + 1..=wall_slot + MIN_ATTESTATION_INCLUSION_DELAY_PQ - 1 + POOL_SLOTS
    }

    /// The tile calls this after processing the loop's events. A full tcache
    /// keeps the pass due for the next loop.
    pub fn send_next(
        &mut self,
        ticker: &SlotTicker,
        tcache: &mut TProducer,
        producers: &mut Producers,
    ) {
        let now = ticker.since_genesis();
        if let Some((predicted, age)) = self.prover.in_flight(now) {
            self.stats.overdue(predicted, age);
        }
        if !self.planner.take_due(now) {
            return;
        }
        self.planner.seed(&mut self.storage, &self.stats, now, producers);
        let Some(draft) = self.prover.draft() else { return };
        let Some(sent) = self.planner.plan(&self.storage, &self.stats, now, draft) else {
            return self.prover.rest();
        };
        if self.prover.send(sent, &mut self.storage, ticker, tcache, producers).is_err() {
            self.planner.mark();
        }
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
        self.planner.mark();
        let (target, claims) = self.storage.aggregate_proof(&key)?;
        self.stats.aggregate_proof_read(key.slot, target.due, target.last_position, ticker);
        let claims = claims as u32;
        producers.produce(PqEvent::ProofRead { target: key.pq_target(), claims });
        producers.produce(PqMeasurement::ProofRead {
            target: key.pq_target(),
            at: IngestionTime::now(),
        });
        self.storage.served_aggregate(target)
    }

    pub fn on_block_proof_read(
        &mut self,
        block_slot: Slot,
        ticker: &SlotTicker,
        producers: &mut Producers,
    ) {
        self.stats.block_proof_read(block_slot, ticker);
        let claims = self.storage.block_claims(block_slot) as u32;
        let target = PqTarget::Block { slot: block_slot };
        producers.produce(PqEvent::ProofRead { target, claims });
        producers.produce(PqMeasurement::ProofRead { target, at: IngestionTime::now() });
        self.planner.mark();
    }

    /// The attestations and proof for the body of the block at `slot`.
    pub fn block_proof(&self, slot: Slot) -> Option<(Vec<Vec<u8>>, &[u8])> {
        self.storage.block_proof(slot)
    }
}
