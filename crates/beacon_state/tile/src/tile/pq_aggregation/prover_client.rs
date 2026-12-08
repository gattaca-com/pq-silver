use std::mem;

use flux::{Timer, spine::SpineProducers};
use silver_common::{
    IngestionTime, LeanVmResp, Nanos, PqEvent, PqMeasurement, PqMergeFailure, RefusalCode,
    TCacheId, TProducer, leanvm::ProofLen, routes, ticker::SlotTicker, typed::Reader,
};

use super::{
    cost_model::MergeShape,
    merge_planner::{Merge, Sent},
    pq_storage::PqStorage,
};
use crate::tile::Producers;

struct InFlight {
    sent: Sent,
    /// The request did not go out straight after an answer.
    idle: bool,
    /// Since genesis, read once the request is written. A slow planner pass is
    /// not prover time.
    sent_at: Nanos,
    /// On the wall clock the round trip `Timer` uses.
    timer_start: Nanos,
}

/// One request at a time, and none before the prover is ready. There is one
/// per aggregator, so its size does not matter.
#[derive(Default)]
#[allow(clippy::large_enum_variant)]
enum ProverState {
    #[default]
    NotReady,
    Idle,
    /// Answered in this loop. A request sent now is not an idle start.
    Warm,
    Busy {
        request_id: u64,
        in_flight: InFlight,
    },
}

pub(super) struct TcacheFull;

pub(super) struct ProverClient {
    state: ProverState,
    /// The draft while free, the request in flight while busy.
    merge: Merge,
    next_request_id: u64,
    round_trip: Timer,
}

impl Default for ProverClient {
    fn default() -> Self {
        Self {
            state: ProverState::default(),
            merge: Merge::default(),
            next_request_id: 0,
            round_trip: Timer::new("silver", "leanvm_merge"),
        }
    }
}

impl ProverClient {
    pub(super) fn ready(&mut self) {
        if let ProverState::NotReady = self.state {
            self.state = ProverState::Idle;
        }
    }

    /// The buffer a pass fills. `None` while a request is in flight or the
    /// prover is not ready.
    pub(super) fn draft(&mut self) -> Option<&mut Merge> {
        match self.state {
            ProverState::Idle | ProverState::Warm => Some(&mut self.merge),
            ProverState::NotReady | ProverState::Busy { .. } => None,
        }
    }

    /// The pass sent nothing, so the next request starts idle.
    pub(super) fn rest(&mut self) {
        if let ProverState::Warm = self.state {
            self.state = ProverState::Idle;
        }
    }

    /// Writes the draft and holds its proofs until the answer.
    pub(super) fn send(
        &mut self,
        sent: Sent,
        storage: &mut PqStorage,
        ticker: &SlotTicker,
        tcache: &mut TProducer,
        producers: &mut Producers,
    ) -> Result<(), TcacheFull> {
        debug_assert!(matches!(self.state, ProverState::Idle | ProverState::Warm));
        let idle = matches!(self.state, ProverState::Idle);
        let request_id = self.next_request_id;
        let request = storage.write_request(&self.merge, request_id, tcache).ok_or(TcacheFull)?;
        storage.pin(&self.merge);
        self.next_request_id += 1;
        let shape = self.merge.shape();
        let sent_at = ticker.since_genesis();
        let timer_start = Nanos::now();
        producers.produce(PqEvent::MergeSent {
            request_id,
            target: sent.key.pq_target(),
            proofs: shape.proofs as u16,
            signatures: shape.signatures as u16,
            claims_in: shape.claims_in as u32,
            predicted: sent.predicted,
            idle,
        });
        storage.report(&self.merge, request_id, producers);
        producers.produce(PqMeasurement::MergeSent {
            request_id,
            target: sent.key.pq_target(),
            queued: IngestionTime::now(),
            proofs: shape.proofs as u16,
            signatures: shape.signatures as u16,
            data: self.merge.named_data() as u16,
            vote_slots: self.merge.vote_slots(),
            extends: self.merge.running_id().is_some(),
        });
        let in_flight = InFlight { sent, idle, sent_at, timer_start };
        self.state = ProverState::Busy { request_id, in_flight };
        producers.produce(request);
        Ok(())
    }

    /// Settles the answer to the request in flight into `storage`. A response
    /// to no request in flight is logged and dropped. A body that cannot be
    /// read counts as no answer.
    pub(super) fn receive(
        &mut self,
        resp: LeanVmResp,
        now: Nanos,
        reader: &mut Reader<routes::BeaconState>,
        storage: &mut PqStorage,
    ) -> Option<Settled> {
        let request_id = resp.request_id();
        let Some(in_flight) = self.take_answered(request_id) else {
            silver_log::error!(request_id, "leanvm response to no request in flight");
            return None;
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
                acquired = (body.id() == TCacheId::LeanVmProcessing && reader.is_open(body.id()))
                    .then(|| reader.acquire_strict_in::<routes::LeanVmProcessing>(body))
                    .flatten();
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
        let shape = *self.merge.shape();
        let proof_len = response.as_ref().map_or(0, |proof| proof.proof().len());
        let finished = storage.settle(&in_flight.sent.key, response, &self.merge);
        let round_trip = now.saturating_sub(in_flight.sent_at);
        let (sent, idle) = (in_flight.sent, in_flight.idle);
        Some(Settled { request_id, sent, idle, shape, round_trip, finished, refusal, proof_len })
    }

    /// The prediction and the age of the request in flight.
    pub(super) fn in_flight(&self, now: Nanos) -> Option<(Nanos, Nanos)> {
        let ProverState::Busy { in_flight, .. } = &self.state else { return None };
        Some((in_flight.sent.predicted, now.saturating_sub(in_flight.sent_at)))
    }

    /// Becomes warm if `request_id` is in flight, handing it back.
    fn take_answered(&mut self, request_id: u64) -> Option<InFlight> {
        match mem::take(&mut self.state) {
            ProverState::Busy { request_id: id, in_flight } if id == request_id => {
                self.state = ProverState::Warm;
                Some(in_flight)
            }
            other => {
                self.state = other;
                None
            }
        }
    }
}

pub(super) struct Settled {
    request_id: u64,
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
        PqEvent::MergeSettled { request_id: self.request_id, claims, failure: self.failure() }
    }

    pub(super) fn measurement(&self) -> PqMeasurement {
        PqMeasurement::MergeSettled {
            request_id: self.request_id,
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

    /// The line allows reconstructing each request's cost.
    pub(super) fn log(&self, now: Nanos, q: f64) {
        let Self { sent, shape, round_trip, finished, .. } = self;
        let late = finished.is_ok() && now > sent.deadline;
        let MergeShape { proofs, signatures, claims_in, request_bytes, log_inv_rate, .. } = *shape;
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
            request_bytes,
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
