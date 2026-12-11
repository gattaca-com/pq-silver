use flux::spine::SpineProducers;
use silver_beacon_state_data::{B256, Slot};
use silver_common::{
    AcquiredRead, IngestionTime, LeafKey, Nanos, PqAggregateSample, PqAggregationCounters, PqEvent,
    PqInput, PqMeasurement, PqMember, PqMergeFailure, PqPooled, PqProof, ProposalSlots,
    RefusalCode, TCacheRead, TCacheReader, TargetKey, WoofAggregateInput,
    ssz_view::{
        ATTESTATION_PQ_FIXED, AttestationPqView, MAX_VALIDATORS_PER_COMMITTEE,
        SignedAggregateAndProofPqView, SignedAggregateHeaderPqView, WoofAggregatePqView,
    },
    ticker::SlotTicker,
};

use super::{
    VerifiedVote,
    attestation_root::Candidate,
    claim,
    merge_planner::{LostInput, MergeInputs, MergePolicy, Planner},
    pending_input::{Chunked, PendingInput},
    pq_storage::PqStorage,
    proof_record::ProofOutput,
    prover_client::{MergeProof, ProverClient, Ran},
    slot_aggregates::{AggregateInput, AggregateRefused},
    stats::Stats,
};
#[cfg(test)]
use super::{cost_model::MergeShape, merge_planner::NextMerge};
use crate::Producers;

/// How long a pass waits for room in `PqOutput` before it probes again. The
/// beacon state tile frees `PqOutput` every loop, unless it stalls.
pub(super) const OUTPUT_RETRY: Nanos = Nanos::from_millis(10);

/// Inputs change state. Only `merge_next` proves.
#[derive(Default)]
pub struct PqAggregator {
    /// The local aggregator duties not yet pruned, by slot and committee.
    aggregator_duties: Vec<(Slot, u16)>,
    storage: PqStorage,
    planner: Planner,
    prover: ProverClient,
    stats: Stats,
    pending: Option<PendingInput>,
    /// The length of a record `PqOutput` refused, until it has room.
    unserved: Option<usize>,
}

impl PqAggregator {
    pub fn with_merge_policy(mut self, policy: MergePolicy) -> Self {
        self.stats.rule = policy.rule.then(Box::default);
        self.planner = Planner::new(policy);
        self
    }

    pub fn bound_pins_to(&mut self, input_capacity: usize) {
        self.storage.bound_pins_to(input_capacity);
    }

    #[cfg(test)]
    pub(crate) fn next_merge(&self, ticker: &SlotTicker) -> Option<NextMerge> {
        self.planner.next_merge(&self.storage, &self.stats, ticker.since_genesis())
    }

    /// A proved merge of `shape` that took `round_trip`, which a test's
    /// frozen clock cannot measure.
    #[cfg(test)]
    pub(super) fn record_round_trip(&mut self, shape: &MergeShape, round_trip: Nanos) {
        self.stats.record_answer(shape, round_trip, true);
    }

    /// When `merge_next` has work, since genesis.
    pub fn next_pass(&self) -> Option<Nanos> {
        self.planner.next_pass()
    }

    pub fn on_prover_ready(&mut self, allows_rate_1: bool) {
        if !allows_rate_1 {
            self.planner.use_rate_2_only();
        }
        self.prover.ready();
        self.planner.mark();
    }

    /// `reader` holds `PqInput` open.
    pub fn on_input(
        &mut self,
        input: PqInput,
        reader: &mut TCacheReader,
        ticker: &SlotTicker,
        producers: &mut Producers,
    ) {
        if !input.is_chunk() &&
            let Some(lost) = self.pending.take()
        {
            self.drop_pending(lost, "a chunk after it was lost", producers);
        }
        match input {
            PqInput::Vote {
                read,
                at,
                validator,
                committee_position,
                committee_len,
                committees_per_slot,
                last_position,
                data_root,
                message,
                pubkey,
            } => {
                let Some(pin) = acquire(reader, read) else { return };
                let Some(single) = pin.buffer().ok().and_then(|(single, _)| single.try_into().ok())
                else {
                    silver_log::warn!(seq = read.seq(), "PQ vote lost to the PqInput ring");
                    return;
                };
                let vote = VerifiedVote {
                    pin: &pin,
                    single,
                    data_root,
                    message,
                    pubkey,
                    validator,
                    committee_position: committee_position as usize,
                    committee_len: committee_len as usize,
                    committees_per_slot: committees_per_slot as usize,
                };
                self.add_vote(&vote, last_position, at, ticker, producers);
                self.bound_pin_span(read.seq());
            }
            PqInput::Aggregate { read, count, woof, message, sample } => {
                // A reassembled WOOF delivery's sample belongs to no origin
                // publication.
                let sample = (woof != WoofAggregateInput::Reassembled).then_some(sample);
                let Some(pin) = acquire(reader, read) else {
                    resolve_sample(sample, false, producers);
                    return;
                };
                let members = Chunked::new(count);
                let pending = PendingInput::Aggregate { pin, woof, message, sample, members };
                self.continue_with(pending, ticker, producers);
            }
            PqInput::AggregateMembers { .. } | PqInput::OnChainValidators { .. } => {
                let Some(mut pending) = self.pending.take() else {
                    silver_log::warn!("PQ input chunk without its input");
                    return;
                };
                if pending.extend(&input) {
                    self.continue_with(pending, ticker, producers);
                } else {
                    self.drop_pending(pending, "a chunk out of order", producers);
                }
            }
            PqInput::DataServed { slot, data_root } => {
                self.data_served(slot, data_root, ticker, producers)
            }
            PqInput::AggregatorDuty {
                slot,
                committee,
                due,
                last_position,
                known,
                committee_len,
                committees_per_slot,
            } => {
                self.aggregator_duties.push((slot, committee));
                producers.produce(PqMeasurement::AggregateDuty {
                    slot,
                    committee,
                    known,
                    due,
                    collect_until: self.stats.aggregate_proof_deadline(due, last_position),
                    committee_len,
                    committees_per_slot,
                });
            }
            PqInput::LocalProposals { slots, is_gloas } => {
                self.set_local_proposals(slots, is_gloas, ticker, producers)
            }
            PqInput::HeadCheckpoints(head) => self.planner.set_head_checkpoints(Some(head)),
            PqInput::BlockImported { slot } => {
                self.storage.on_block_imported(slot);
                self.planner.mark();
            }
            PqInput::OnChain { slot, count } => {
                let validators = Chunked::new(count);
                self.continue_with(PendingInput::OnChain { slot, validators }, ticker, producers);
            }
            PqInput::PruneBefore { floor } => self.prune_before(floor, ticker, producers),
            PqInput::ProofRead { target, at } => self.proof_read(target, at, ticker),
        }
    }

    /// `last_position` is the last place a local aggregator holds in the
    /// vote's aggregation committee. It determines the aggregate proof
    /// deadline. Votes without a duty can still serve a local block proof.
    /// A served root and its first eligible vote open the target in either
    /// arrival order.
    fn add_vote(
        &mut self,
        vote: &VerifiedVote,
        last_position: Option<u64>,
        at: Nanos,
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
            history.vote(vote, position, at, ticker);
        }
        let block = self.storage.block_wants_votes(slot);
        if block && !self.store_vote(vote) {
            return;
        }
        let Some(candidate) = Candidate::for_vote(vote, last_position, at, ticker, &self.stats)
        else {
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

    fn data_served(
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

    /// Holds `pending` until its last chunk arrives.
    fn continue_with(
        &mut self,
        pending: PendingInput,
        ticker: &SlotTicker,
        producers: &mut Producers,
    ) {
        if !pending.is_complete() {
            self.pending = Some(pending);
            return;
        }
        match pending {
            PendingInput::Aggregate { pin, woof, message, sample, members } => {
                let members = members.into_items();
                let stored = self.store_aggregate(&pin, woof, &members, &message, ticker);
                resolve_sample(sample, stored, producers);
                self.bound_pin_span(pin.seq());
            }
            PendingInput::OnChain { slot, validators } => {
                if self.storage.include_on_chain(slot, &validators.into_items()) {
                    self.planner.mark();
                }
            }
        }
    }

    fn drop_pending(&mut self, lost: PendingInput, reason: &str, producers: &mut Producers) {
        match lost {
            PendingInput::Aggregate { pin, sample, .. } => {
                silver_log::warn!(seq = pin.seq(), reason, "PQ aggregate dropped");
                resolve_sample(sample, false, producers);
            }
            PendingInput::OnChain { slot, .. } => {
                silver_log::warn!(slot, reason, "on-chain PQ votes dropped");
            }
        }
    }

    /// Only a newly stored aggregate triggers a pass.
    fn store_aggregate(
        &mut self,
        pin: &AcquiredRead,
        woof: WoofAggregateInput,
        members: &[PqMember],
        message: &B256,
        ticker: &SlotTicker,
    ) -> bool {
        let Ok((signed, _)) = pin.buffer() else {
            silver_log::warn!(seq = pin.seq(), "PQ aggregate lost to the PqInput ring");
            return false;
        };
        let Some((attestation, proof_bytes)) = aggregate_parts(signed, woof) else {
            silver_log::error!(seq = pin.seq(), ?woof, "verified aggregate misframed");
            return false;
        };
        let offset = proof_bytes.as_ptr() as usize - signed.as_ptr() as usize;
        let Some(proof) = pin.with_range(offset, proof_bytes.len()) else {
            silver_log::warn!(seq = pin.seq(), "PQ aggregate lost to the PqInput ring");
            return false;
        };
        let attesters: Vec<_> = members.iter().map(|member| member.validator).collect();
        let claims: Vec<_> = members.iter().map(|member| claim(&member.pubkey, message)).collect();
        let slot = (attestation.len() >= ATTESTATION_PQ_FIXED)
            .then(|| AttestationPqView::data(attestation).slot());
        if let Some(slot) = slot &&
            slot > ticker.current_slot().saturating_add(1)
        {
            PqAggregationCounters::PqMergeClaimsOffered.add(claims.len() as u64);
            silver_log::debug!(slot, "aggregate ahead of the PQ source window");
            return false;
        }
        let input = AggregateInput {
            attestation,
            attesters: &attesters,
            claims: &claims,
            proof,
            arrival: pin.seq(),
        };
        match self.storage.store_aggregate(input) {
            Ok(()) => {
                self.planner.mark();
                return true;
            }
            Err(AggregateRefused::Malformed) => {
                silver_log::error!(?slot, "verified aggregate does not fit a merge");
            }
            Err(refused) => {
                silver_log::debug!(?slot, ?refused, "aggregate not stored");
            }
        }
        false
    }

    fn bound_pin_span(&mut self, newest: u64) {
        if self.storage.bound_pin_span(newest) > 0 {
            self.planner.mark();
        }
    }

    /// Called as slot `floor + 1` starts. Its block may still take the votes
    /// and aggregates of `POOL_SLOTS` slots before `floor`.
    fn prune_before(&mut self, floor: Slot, ticker: &SlotTicker, producers: &mut Producers) {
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

    /// `slots` are the block slots of `proposal_window` a local validator
    /// proposes.
    fn set_local_proposals(
        &mut self,
        slots: ProposalSlots,
        is_gloas: bool,
        ticker: &SlotTicker,
        producers: &mut Producers,
    ) {
        let slots = slots.as_slice();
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

    /// A read without a target does not train the deadline estimate.
    fn proof_read(&mut self, target: TargetKey, at: Nanos, ticker: &SlotTicker) {
        match target {
            TargetKey::AggregateProof(key) => {
                if let Some(target) = self.storage.aggregate_proof(&key) {
                    let (due, last_position) = (target.due, target.last_position);
                    self.stats.aggregate_proof_read(key.slot, due, last_position, at, ticker);
                }
            }
            TargetKey::BlockProof(slot) => self.stats.block_proof_read(slot, at, ticker),
        }
        self.planner.mark();
    }

    /// One pass when one is due: seeds bare block proofs, then proves the
    /// planned merge with `prove` and publishes its proof to `output`.
    /// Returns whether a pass ran.
    pub fn merge_next(
        &mut self,
        ticker: &SlotTicker,
        output: &mut ProofOutput<'_>,
        producers: &mut Producers,
        prove: impl FnOnce(u64, MergeInputs<'_>) -> Result<MergeProof, RefusalCode>,
    ) -> bool {
        let now = ticker.since_genesis();
        if !self.planner.take_due(now) {
            return false;
        }
        if self.waits_for_room(output, now) {
            return true;
        }
        self.planner.seed(&mut self.storage, &self.stats, now, output, producers);
        if self.waits_for_room(output, now) {
            return true;
        }
        let Some(draft) = self.prover.draft() else { return true };
        let Some(sent) = self.planner.plan(&self.storage, &self.stats, now, draft) else {
            self.prover.rest();
            return true;
        };
        let key = sent.key;
        match self.prover.run(sent, &self.storage, ticker, producers, prove) {
            Ok(ran) => self.settle(ran, ticker, output, producers),
            Err(LostInput(Some(slot))) => {
                silver_log::warn!(
                    slot,
                    target = key.name(),
                    "merge input lost to the PqInput ring"
                );
                self.storage.drop_lost(slot);
            }
            Err(LostInput(None)) => {
                silver_log::warn!(target = key.name(), "running proof lost to its ring");
                self.storage.reset_lost(&key);
            }
        }
        if !self.waits_for_room(output, now) {
            self.planner.mark();
        }
        true
    }

    /// While `PqOutput` lacks room for the last record it refused, a proof
    /// would only be dropped. The planner retries after `OUTPUT_RETRY`.
    fn waits_for_room(&mut self, output: &mut ProofOutput<'_>, now: Nanos) -> bool {
        if let Some(len) = output.take_refused() {
            self.unserved = Some(len);
        }
        let Some(len) = self.unserved else { return false };
        if output.has_room(len) {
            self.unserved = None;
            return false;
        }
        self.planner.wake_by(now + OUTPUT_RETRY);
        true
    }

    fn settle(
        &mut self,
        ran: Ran,
        ticker: &SlotTicker,
        output: &mut ProofOutput<'_>,
        producers: &mut Producers,
    ) {
        let Ran { started, proved } = ran;
        let key = started.sent.key;
        let (finished, proof_len) = match &proved {
            Ok(proof) => {
                let settled =
                    self.storage.settle(&key, proof.proved(), self.prover.merge(), output);
                let claims = settled.map(|(claims, read)| {
                    producers.produce(PqProof { target: key, claims: claims as u32, read });
                    claims
                });
                (claims, proof.proof.len())
            }
            Err(code) => {
                silver_log::warn!(target = key.name(), ?code, "leanvm prover rejected the merge");
                let failure = PqMergeFailure::ProverRefused { code: *code };
                self.storage.fail(&key, failure);
                (Err(failure), 0)
            }
        };
        let now = ticker.since_genesis();
        let settled = self.prover.finish(started, now, finished, proof_len);
        producers.produce(settled.event());
        producers.produce(settled.measurement());
        let q = self.stats.cost().margin();
        let proved = settled.finished.is_ok();
        if proved &&
            settled.round_trip.0 > 0 &&
            self.stats.cost().longest_round_trip().is_some() &&
            let Some(rule) = &mut self.stats.rule
        {
            rule.spread.record(settled.round_trip.as_secs() / settled.sent.predicted.as_secs());
        }
        self.stats.record_answer(&settled.shape, settled.round_trip, proved);
        settled.log(now, q);
    }
}

/// A read of a ring `reader` has not opened is a wiring error, not a lapped
/// input.
fn acquire(reader: &mut TCacheReader, read: TCacheRead) -> Option<AcquiredRead> {
    if !reader.is_open(read.id()) {
        silver_log::error!(id = ?read.id(), "PQ input outside the opened tcaches");
        return None;
    }
    Some(reader.acquire(read))
}

/// The sample of a forwarded aggregate, once its pool store resolved.
/// The attestation and the proof of a signed aggregate framed as `woof` says.
fn aggregate_parts(signed: &[u8], woof: WoofAggregateInput) -> Option<(&[u8], &[u8])> {
    if woof == WoofAggregateInput::None {
        use SignedAggregateAndProofPqView as View;
        return Some((View::aggregate(signed), View::proof(signed)));
    }
    let (header, proof) = WoofAggregatePqView::split(signed)?;
    Some((SignedAggregateHeaderPqView::aggregate(header), proof))
}

fn resolve_sample(sample: Option<PqAggregateSample>, stored: bool, producers: &mut Producers) {
    let Some(mut sample) = sample else { return };
    sample.pooled = if stored { PqPooled::Stored } else { PqPooled::Refused };
    sample.closed = IngestionTime::now();
    producers.produce(PqMeasurement::Aggregate(sample));
}
