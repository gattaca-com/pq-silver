use flux::{Timer, spine::SpineProducers};
use silver_common::{
    IngestionTime, Nanos, PqEvent, PqMeasurement, PqMergeFailure, RefusalCode, ticker::SlotTicker,
};

use super::{
    Claim,
    cost_model::MergeShape,
    merge_planner::{LostInput, Merge, MergeInputs, Sent},
    pq_storage::PqStorage,
    running_proof::Proved,
};
use crate::Producers;

/// The merge a pass drafts, and whether the prover may take it.
pub(super) struct ProverClient {
    ready: bool,
    /// The last pass proved a merge. The next one does not start idle.
    warm: bool,
    merge: Merge,
    next_merge_id: u64,
    round_trip: Timer,
}

impl Default for ProverClient {
    fn default() -> Self {
        Self {
            ready: false,
            warm: false,
            merge: Merge::default(),
            next_merge_id: 0,
            round_trip: Timer::new("silver", "leanvm_merge"),
        }
    }
}

impl ProverClient {
    pub(super) fn ready(&mut self) {
        self.ready = true;
    }

    /// The buffer a pass fills. `None` before the prover is ready.
    pub(super) fn draft(&mut self) -> Option<&mut Merge> {
        self.ready.then_some(&mut self.merge)
    }

    pub(super) fn merge(&self) -> &Merge {
        &self.merge
    }

    /// The pass sent nothing, so the next merge starts idle.
    pub(super) fn rest(&mut self) {
        self.warm = false;
    }

    /// Reports the drafted merge, then proves it with `prove`. A merge whose
    /// inputs the rings reused is neither reported nor proved.
    pub(super) fn run(
        &mut self,
        sent: Sent,
        storage: &PqStorage,
        ticker: &SlotTicker,
        producers: &mut Producers,
        prove: impl FnOnce(u64, MergeInputs<'_>) -> Result<MergeProof, RefusalCode>,
    ) -> Result<Ran, LostInput> {
        let Self { merge, warm, next_merge_id, .. } = self;
        let inputs = storage.inputs(merge)?;
        let idle = !*warm;
        let merge_id = *next_merge_id;
        *next_merge_id += 1;
        let shape = *merge.shape();
        producers.produce(PqEvent::MergeSent {
            request_id: merge_id,
            target: sent.key.pq_target(),
            proofs: shape.proofs as u16,
            signatures: shape.signatures as u16,
            claims_in: shape.claims_in as u32,
            predicted: sent.predicted,
            idle,
        });
        storage.report(merge, merge_id, producers);
        producers.produce(PqMeasurement::MergeSent {
            request_id: merge_id,
            target: sent.key.pq_target(),
            queued: IngestionTime::now(),
            proofs: shape.proofs as u16,
            signatures: shape.signatures as u16,
            data: merge.named_data() as u16,
            vote_slots: merge.vote_slots(),
            extends: merge.running_id().is_some(),
        });
        let (sent_at, timer_start) = (ticker.since_genesis(), Nanos::now());
        let started = IngestionTime::now();
        let proved = prove(merge_id, inputs);
        let finished = IngestionTime::now();
        producers.produce(PqMeasurement::Proved { request_id: merge_id, started, finished });
        let started = Started { merge_id, sent, idle, shape, sent_at, timer_start };
        Ok(Ran { started, proved })
    }

    pub(super) fn finish(
        &mut self,
        started: Started,
        now: Nanos,
        finished: Result<usize, &'static str>,
        refusal: Option<RefusalCode>,
        proof_len: usize,
    ) -> Settled {
        self.warm = true;
        if refusal.is_none() {
            self.round_trip.emit_latency_from_nanos(started.timer_start, Nanos::now());
        }
        let Started { merge_id, sent, idle, shape, sent_at, .. } = started;
        let round_trip = now.saturating_sub(sent_at);
        Settled { merge_id, sent, idle, shape, round_trip, finished, refusal, proof_len }
    }
}

/// A proof of every claim of a merge.
pub struct MergeProof {
    pub claims: Vec<Claim>,
    pub proof: Vec<u8>,
}

impl MergeProof {
    pub(super) fn proved(&self) -> Proved<'_> {
        Proved { claims: &self.claims, proof: &self.proof }
    }
}

pub(super) struct Ran {
    pub started: Started,
    pub proved: Result<MergeProof, RefusalCode>,
}

pub(super) struct Started {
    merge_id: u64,
    pub sent: Sent,
    idle: bool,
    shape: MergeShape,
    /// Since genesis. A slow planner pass is not prover time.
    sent_at: Nanos,
    /// On the wall clock the round trip `Timer` uses.
    timer_start: Nanos,
}

pub(super) struct Settled {
    merge_id: u64,
    pub sent: Sent,
    idle: bool,
    pub shape: MergeShape,
    pub round_trip: Nanos,
    /// The claims of the target's proof, or why the merge failed.
    pub finished: Result<usize, &'static str>,
    refusal: Option<RefusalCode>,
    proof_len: usize,
}

impl Settled {
    pub(super) fn event(&self) -> PqEvent {
        let claims = *self.finished.as_ref().unwrap_or(&0) as u32;
        PqEvent::MergeSettled { request_id: self.merge_id, claims, failure: self.failure() }
    }

    pub(super) fn measurement(&self) -> PqMeasurement {
        PqMeasurement::MergeSettled {
            request_id: self.merge_id,
            settled: IngestionTime::now(),
            claims: *self.finished.as_ref().unwrap_or(&0) as u32,
            proof_len: self.proof_len as u32,
            failure: self.failure(),
        }
    }

    /// Why the merge failed: leanVM's refusal, else the settle reason.
    fn failure(&self) -> Option<PqMergeFailure> {
        let reason = self.finished.err()?;
        if let Some(code) = self.refusal {
            return Some(PqMergeFailure::ProverRefused { code });
        }
        Some(match reason {
            "no answer" => PqMergeFailure::NoAnswer,
            "the proof covers other claims" => PqMergeFailure::OtherClaims,
            "too many aggregate proofs" => PqMergeFailure::TooManyAggregateProofs,
            "the target was pruned" => PqMergeFailure::TargetPruned,
            _ => PqMergeFailure::MalformedAnswer,
        })
    }

    /// The line allows reconstructing each merge's cost.
    pub(super) fn log(&self, now: Nanos, q: f64) {
        let Self { sent, shape, round_trip, finished, .. } = self;
        let late = finished.is_ok() && now > sent.deadline;
        let MergeShape { proofs, signatures, claims_in, log_inv_rate, .. } = *shape;
        let mu = shape.mu();
        let claims_out = *finished.as_ref().unwrap_or(&0);
        let (round_trip_ms, predicted_ms) = (round_trip.as_millis(), sent.predicted.as_millis());
        let predicted_secs = sent.predicted.as_secs();
        let ratio = if predicted_secs > 0.0 { round_trip.as_secs() / predicted_secs } else { 0.0 };
        let outcome = if late { "late" } else { finished.err().unwrap_or("ok") };
        let target = sent.key.name();
        let slot = Some(sent.key.slot());
        let covered = sent.stretch.map(|s| s.covered);
        let q = sent.stretch.map_or(q, |s| s.factor);
        let (groups, new_votes, idle) = (sent.groups, sent.new_votes, self.idle);
        let slack_ms = sent.horizon.as_millis() - now.as_millis();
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
            mu,
            log_inv_rate,
            round_trip_ms,
            predicted_ms,
            q,
            covered,
            ratio,
            outcome,
            "leanvm merge"
        );
    }
}
