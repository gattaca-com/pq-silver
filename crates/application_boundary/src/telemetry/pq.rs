//! The `pq.*` events of `eth.telemetry/0.4`, built from the tiles'
//! measurements: aggregate validation and prover operations. Events that
//! span tiles are joined here, so no tile holds measurement state.

use std::collections::BTreeMap;

use silver_beacon_state_data::BeaconStateReader;
use silver_common::{
    GossipTopic, IngestionTime, Nanos, PqAggregateSample, PqAggregateVerdict, PqMeasurement,
    PqMeasurementCounters, PqMergeFailure, PqPooled, PqTarget, PqVoteSlots,
};

use super::{Event, Outbox, otlp::KeyValues};

/// Proof targets older than this many slots behind the newest are forgotten.
const TARGET_SLOTS: u64 = 64;
/// The aggregator has one merge in flight.
const MERGES_MAX: usize = 4;

pub(super) const NOT_REACHED: &str = "not_reached";
pub(super) const NOT_EXPOSED: &str = "not_exposed";

/// The per-start UUID that names this process in references and times.
#[derive(Clone)]
pub(super) struct ProcessId(pub(super) String);

impl ProcessId {
    pub(super) fn time(&self, to: &mut KeyValues, key: &str, at: IngestionTime) {
        to.map(key, |time| {
            time.str("process_id", &self.0);
            time.decimal("unix_ns", at.real().0);
            time.decimal("mono_ns", at.internal().as_delta_nanos().0);
        });
    }

    pub(super) fn point(
        &self,
        to: &mut KeyValues,
        key: &str,
        at: Option<IngestionTime>,
        gap: &str,
    ) {
        match at {
            Some(at) => self.time(to, key, at),
            None => missing(to, key, gap),
        }
    }

    pub(super) fn reference(&self, to: &mut KeyValues, key: &str, id: &str) {
        to.map(key, |reference| {
            reference.str("process_id", &self.0);
            reference.str("id", id);
        });
    }
}

pub(super) fn missing(to: &mut KeyValues, key: &str, gap: &str) {
    to.map(key, |missing| missing.str("missing", gap));
}

/// A committee duty has one proof target for each vote data.
fn duty_id(target: PqTarget) -> String {
    match target {
        PqTarget::Aggregate { slot, committee, .. } => format!("committee-{slot}-{committee}"),
        PqTarget::Block { slot } => format!("proposal-{slot}"),
    }
}

/// The merges that extend one proof.
fn sequence_id(target: PqTarget) -> String {
    match target {
        PqTarget::Aggregate { slot, committee, data } => {
            format!("sequence-committee-{slot}-{committee}-{data:08x}")
        }
        PqTarget::Block { slot } => format!("sequence-proposal-{slot}"),
    }
}

fn operation_id(request_id: u64) -> String {
    format!("operation-{request_id}")
}

#[derive(Default)]
struct ProofTarget {
    /// Zero for a block proof.
    committee_len: u16,
    committees_per_slot: u8,
    /// Merges admitted for the target, the last one's `attempt_index`.
    merges: u32,
    /// The request whose proof the target holds.
    proved_by: Option<u64>,
}

/// An admitted prover call. Its completion repeats what its admission said.
struct Merge {
    request_id: u64,
    target: PqTarget,
    queued: IngestionTime,
    proofs: u16,
    signatures: u16,
    data: u16,
    vote_slots: PqVoteSlots,
    committee_len: u16,
    committees_per_slot: u8,
    /// Zero for a committee proof from signatures alone.
    attempt_index: u32,
    baseline: Option<u64>,
}

struct Proved {
    request_id: u64,
    started: IngestionTime,
    finished: IngestionTime,
}

/// The contract's terms for one gossip validation.
struct Processed {
    outcome: &'static str,
    reason: &'static str,
    stage: &'static str,
    pool: &'static str,
}

impl Processed {
    fn of(sample: &PqAggregateSample) -> Self {
        if sample.vote.is_none() {
            return Self {
                outcome: "rejected",
                reason: "decode_error",
                stage: "decode",
                pool: "not_applicable",
            };
        }
        let (outcome, reason) = match sample.verdict {
            PqAggregateVerdict::Accepted => ("accepted", "none"),
            PqAggregateVerdict::Rejected => ("rejected", "invalid"),
            PqAggregateVerdict::Future => ("ignored", "early_gate"),
            // One verdict covers a repeated aggregate and one a known superset
            // covers. The slot window is no deadline of the contract.
            PqAggregateVerdict::AlreadySeen |
            PqAggregateVerdict::TooOld |
            PqAggregateVerdict::Ignored => ("ignored", "other"),
        };
        let (stage, pool) = match sample.pooled {
            PqPooled::NotReached if sample.started.is_none() => ("precheck", "not_applicable"),
            PqPooled::NotReached | PqPooled::Unwanted => ("validation", "not_applicable"),
            PqPooled::Refused => ("pool", "not_inserted"),
            PqPooled::Stored { .. } => ("pool", "inserted"),
        };
        Self { outcome, reason, stage, pool }
    }

    fn error(&self) -> Option<&'static str> {
        (self.outcome == "rejected").then_some(self.reason)
    }
}

pub(super) struct PqEvents {
    process: ProcessId,
    state: BeaconStateReader,
    /// On the UTC clock.
    genesis: Nanos,
    slot_duration: Nanos,
    targets: BTreeMap<PqTarget, ProofTarget>,
    merges: Vec<Merge>,
    /// Prover calls whose merge has not settled.
    proved: Vec<Proved>,
    attempts: u64,
}

impl PqEvents {
    pub(super) fn new(
        process: ProcessId,
        state: BeaconStateReader,
        genesis: Nanos,
        slot_duration: Nanos,
    ) -> Self {
        Self {
            process,
            state,
            genesis,
            slot_duration,
            targets: BTreeMap::new(),
            merges: Vec::new(),
            proved: Vec::new(),
            attempts: 0,
        }
    }

    pub(super) fn on_measurement(&mut self, measurement: PqMeasurement, out: &mut Outbox) {
        match measurement {
            PqMeasurement::Aggregate(sample) if !sample.local => self.on_processed(&sample, out),
            PqMeasurement::AggregateTarget {
                slot,
                committee,
                data,
                committee_len,
                committees_per_slot,
            } => {
                let target = PqTarget::Aggregate { slot, committee, data };
                self.open_target(target, committee_len, committees_per_slot);
            }
            PqMeasurement::BlockDuty { block_slot, .. } => {
                self.open_target(PqTarget::Block { slot: block_slot }, 0, 0)
            }
            // Publications and duties are declared unavailable in the context.
            PqMeasurement::Aggregate(_) |
            PqMeasurement::LocalSent { .. } |
            PqMeasurement::LocalSubmitted { .. } |
            PqMeasurement::LocalRefused { .. } |
            PqMeasurement::Object(_) |
            PqMeasurement::AggregateDuty { .. } |
            PqMeasurement::AggregateDutyExpired { .. } |
            PqMeasurement::BlockDutyExpired { .. } |
            PqMeasurement::ProofRead { .. } => {}
            PqMeasurement::MergeSent {
                request_id,
                target,
                queued,
                proofs,
                signatures,
                data,
                vote_slots,
                extends,
            } => {
                let Some(proof) = self.targets.get_mut(&target) else {
                    PqMeasurementCounters::SummaryEvictions.inc();
                    return;
                };
                let from_signatures = matches!(target, PqTarget::Aggregate { .. }) && proofs == 0;
                if !from_signatures {
                    proof.merges += 1;
                }
                let merge = Merge {
                    request_id,
                    target,
                    queued,
                    proofs,
                    signatures,
                    data,
                    vote_slots,
                    committee_len: proof.committee_len,
                    committees_per_slot: proof.committees_per_slot,
                    attempt_index: if from_signatures { 0 } else { proof.merges },
                    baseline: proof.proved_by.filter(|_| extends),
                };
                out.record(Event::OperationAdmitted, queued.real(), None, |data| {
                    self.admission(data, &merge)
                });
                if self.merges.len() == MERGES_MAX {
                    self.merges.remove(0);
                    PqMeasurementCounters::SummaryEvictions.inc();
                }
                self.merges.push(merge);
            }
            PqMeasurement::Proved { request_id, started, finished } => {
                if self.proved.len() == MERGES_MAX {
                    self.proved.remove(0);
                }
                self.proved.push(Proved { request_id, started, finished });
            }
            PqMeasurement::MergeSettled { request_id, settled, claims, proof_len, failure } => {
                self.on_settled(request_id, settled, claims, proof_len, failure, out)
            }
        }
    }

    /// `prover_threads` is zero without a prover.
    pub(super) fn context(
        &self,
        network: &str,
        client_commit: &str,
        prover_threads: usize,
        out: &mut Outbox,
    ) {
        let genesis_root = self.state.read(|view| view.imm.genesis_validators_root);
        let genesis_root = genesis_root.expect("the anchor state is published");
        let now = IngestionTime::now();
        out.record(Event::Context, now.real(), None, |data| {
            data.str("pq.network", network);
            data.hex("pq.genesis_root", &genesis_root);
            data.decimal("pq.genesis_unix_ns", self.genesis.0);
            data.decimal("pq.slot_ns", self.slot_duration.0);
            data.str("pq.client_commit", client_commit);
            data.str("pq.hardware_ref", "unknown");
            data.str("pq.metrics_node_ref", "unknown");
            data.str("pq.schedule_ref", "unknown");
            data.str(
                "pq.gossip_id_algorithm",
                "sha256(MESSAGE_DOMAIN_VALID_SNAPPY ++ uint64_le(len(topic)) ++ topic ++ \
                 snappy_decompress(data))[:20]",
            );
            data.str("pq.instrumentation_revision", "silver-pq-2");
            data.map("pq.hooks", hooks);
            if prover_threads > 0 {
                data.int("pq.effective_prover_threads", prover_threads as u64);
            }
            data.list("pq.unavailable", |unavailable| {
                if prover_threads == 0 {
                    unavailable.str("effective_prover_threads");
                }
                unavailable.str("prover_revision");
                unavailable.str("proof_parameters");
            });
        });
    }

    fn open_target(&mut self, target: PqTarget, committee_len: u16, committees_per_slot: u8) {
        let slot = slot_of(target);
        self.targets.retain(|&known, _| slot_of(known) + TARGET_SLOTS > slot);
        let proof = ProofTarget { committee_len, committees_per_slot, ..ProofTarget::default() };
        self.targets.insert(target, proof);
    }

    fn on_processed(&mut self, sample: &PqAggregateSample, out: &mut Outbox) {
        let attempt = format!("attempt-{}", self.attempts);
        self.attempts += 1;
        let process = &self.process;
        let processed = Processed::of(sample);
        // A malformed aggregate reached no boundary, whatever check found it.
        let validated = sample.started.is_some() && sample.vote.is_some();
        let ended = match sample.pooled {
            PqPooled::Stored { usable: stored } => stored,
            _ => sample.finished,
        };
        out.record(Event::AggregateProcessed, ended.real(), processed.error(), |data| {
            message(data, sample);
            process.reference(data, "pq.attempt", &attempt);
            // One per delivery: only a delivery's first validation is measured.
            // The schema requires the reference; no receipt is exported.
            process.reference(data, "pq.receipt_attempt", &attempt);
            metadata(data, sample);
            missing(data, "pq.queued", NOT_EXPOSED);
            missing(data, "pq.started", if validated { NOT_EXPOSED } else { NOT_REACHED });
            process.point(data, "pq.finished", validated.then_some(sample.finished), NOT_REACHED);
            let usable = match sample.pooled {
                PqPooled::Stored { .. } => NOT_EXPOSED,
                PqPooled::Unwanted => "not_applicable",
                PqPooled::NotReached | PqPooled::Refused => NOT_REACHED,
            };
            missing(data, "pq.usable", usable);
            data.str("pq.validation_outcome", processed.outcome);
            data.str("pq.pool_outcome", processed.pool);
            data.str("pq.reason", processed.reason);
            data.str("pq.terminal_stage", processed.stage);
            if let Some(elapsed) = sample.proof_verify.filter(|_| validated) {
                data.decimal("pq.proof_verify_ns", elapsed.0);
                data.str("pq.proof_verify_scope", "caller");
            }
        });
    }

    fn on_settled(
        &mut self,
        request_id: u64,
        settled: IngestionTime,
        claims: u32,
        proof_len: u32,
        failure: Option<PqMergeFailure>,
        out: &mut Outbox,
    ) {
        let proved = self.proved.iter().position(|proved| proved.request_id == request_id);
        // A refused call may have ended before the backend ran.
        let refused = matches!(failure, Some(PqMergeFailure::ProverRefused { .. }));
        let proved = proved.map(|at| self.proved.swap_remove(at)).filter(|_| !refused);
        // No admission was exported for a merge whose target is unknown.
        let Some(at) = self.merges.iter().position(|merge| merge.request_id == request_id) else {
            return;
        };
        let merge = self.merges.swap_remove(at);
        let (outcome, reason) = match failure {
            None => ("success", "none"),
            Some(PqMergeFailure::TargetPruned) => ("discarded_late", "deadline"),
            // A failure may precede the prover call, so none is laid on the backend.
            Some(_) => ("failed", "other"),
        };
        if failure.is_none() &&
            let Some(proof) = self.targets.get_mut(&merge.target)
        {
            proof.proved_by = Some(request_id);
        }
        let process = &self.process;
        let error = failure.map(|_| reason);
        out.record(Event::OperationCompleted, settled.real(), error, |data| {
            self.admission(data, &merge);
            let gap = match failure {
                Some(PqMergeFailure::NoAnswer) => NOT_REACHED,
                _ => NOT_EXPOSED,
            };
            process.point(data, "pq.started", proved.as_ref().map(|proved| proved.started), gap);
            let finished = proved.as_ref().map(|proved| proved.finished);
            process.point(data, "pq.backend_finished", finished, gap);
            process.point(data, "pq.ready", failure.is_none().then_some(settled), NOT_REACHED);
            process.time(data, "pq.terminal", settled);
            data.str("pq.timing_scope", "backend");
            data.str("pq.outcome", outcome);
            data.str("pq.reason", reason);
            if failure.is_none() {
                data.int("pq.output_proof_bytes", proof_len.into());
                let block = matches!(merge.target, PqTarget::Block { .. });
                data.str("pq.ready_kind", if block { "proposal" } else { "committee" });
                data.map("pq.claims", |unique| unique.int("output_unique", claims.into()));
            }
        });
    }

    /// The fields a completion repeats from its admission.
    fn admission(&self, data: &mut KeyValues, merge: &Merge) {
        let process = &self.process;
        process.reference(data, "pq.operation", &operation_id(merge.request_id));
        process.reference(data, "pq.duty", &duty_id(merge.target));
        data.int("pq.duty_revision", 0);
        data.map("pq.workload", |workload| match merge.target {
            PqTarget::Aggregate { slot, committee, .. } if merge.attempt_index == 0 => {
                workload.str("kind", "committee");
                workload.str("purpose", "committee_duty");
                workload.int("vote_slot", slot);
                workload.int("committee_index", committee.into());
                workload.int("committees_per_slot", merge.committees_per_slot.into());
                workload.int("committee_members", merge.committee_len.into());
                workload.int("signatures", merge.signatures.into());
            }
            target => {
                workload.str("kind", "merge");
                match target {
                    PqTarget::Aggregate { .. } => workload.str("purpose", "committee_duty"),
                    PqTarget::Block { slot } => {
                        workload.str("purpose", "proposal_preparation");
                        workload.int("proposal_slot", slot);
                    }
                }
                workload
                    .list("vote_slots", |slots| merge.vote_slots.iter().for_each(|s| slots.int(s)));
                workload.int("input_proofs", merge.proofs.into());
                workload.int("raw_signatures", merge.signatures.into());
                workload.int("input_messages", merge.data.into());
                process.reference(workload, "sequence", &sequence_id(target));
                workload.int("attempt_index", merge.attempt_index.into());
                if let Some(baseline) = merge.baseline {
                    process.reference(workload, "baseline", &operation_id(baseline));
                }
                // The planner decides one call at a time.
                process.reference(workload, "plan", &format!("plan-{}", merge.request_id));
                workload.int("plan_call_index", 1);
            }
        });
        process.time(data, "pq.queued", merge.queued);
    }
}

/// Every hook of the contract: its code location, or why it is unavailable.
fn hooks(hooks: &mut KeyValues) {
    hooks.map("receipt", |receipt| {
        receipt.str(
            "code_location",
            "unavailable: no clock is read at delivery, and the first read is the validation \
             start in BeaconStateTile::handle_pq_aggregate_gossip \
             (crates/beacon_state/tile/src/tile/gossip.rs). pq.aggregate_received is not emitted. \
             The exporter allocates receipt_attempt, one per delivery, and it names no record. \
             sizes.compressed_payload_bytes is not_exposed: the handler is passed the SSZ object \
             only.",
        );
        receipt.str("decompression", "unknown");
        receipt.str("deduplication", "unknown");
    });
    hooks.str(
        "validation_start",
        "unavailable: the one clock read is at BeaconStateTile::handle_pq_aggregate entry \
         (crates/beacon_state/tile/src/tile/gossip.rs), before the fork, slot-window and \
         duplicate gates. pq.started is not_exposed. pq.queued is not_exposed: no clock is read \
         where the message enters the tile's queue. terminal_stage is precheck for an aggregate \
         refused before this entry and validation for one refused after it, gates included. Only \
         the first validation of a delivery is measured.",
    );
    hooks.str(
        "validation_finish",
        "BeaconStateTile::handle_pq_aggregate (crates/beacon_state/tile/src/tile/gossip.rs): \
         LeanVmVerifier::verify returned, for an accepted aggregate. For any other verdict the \
         clock is read after the handler returns, in handle_pq_aggregate_gossip. \
         vote.committee.members is the committee length the bitlist was matched to; its \
         state_root is not_exposed: the handler does not hold the root of the state it read. \
         vote.signers is not_exposed above 2048 data bits. Reason other covers a repeated \
         aggregate, one a known superset covers, and one behind the slot window: the verdict \
         does not separate them.",
    );
    hooks.str(
        "usable",
        "unavailable: the one clock read follows PqAggregator::add_aggregate \
         (crates/beacon_state/tile/src/tile/pq_aggregation/aggregator.rs), which stores a merge \
         input. A block packs the proof only after a later merge, so pq.usable is not_exposed. \
         pool_outcome inserted and not_inserted report that store. not_applicable covers a node \
         without a local proposer and a vote the next block cannot pack: the hook does not \
         separate them.",
    );
    hooks.str(
        "publish",
        "unavailable: the PeerManager fan-out of PeerEvent::SendGossip \
         (crates/control/src/tile.rs) returns no result, so no publication is known accepted. \
         pq.aggregate_published is not emitted. pq.duty_scheduled and pq.duty_completed are not \
         emitted either: a published duty needs that result, and no hook reads the proposal \
         schedule, the collection close or the selection. pq.duty on an operation names the \
         duty its proof target serves, and no duty record resolves it.",
    );
    hooks.str(
        "backend_start",
        "LeanVmTile::loop_body (crates/leanvm/src/lib.rs) before Aggregation::prove",
    );
    hooks.str(
        "backend_finish",
        "LeanVmTile::loop_body (crates/leanvm/src/lib.rs) after Aggregation::prove returned",
    );
    hooks.str(
        "backend_scope",
        "one Aggregation::prove call (crates/leanvm/src/lib.rs) on decoded inputs: \
         lean_vm::aggregate, then proof serialization and one log call. Excludes request \
         decoding, response framing and the spine queues. A refused call may end before \
         lean_vm::aggregate, so its started and backend_finished are not_exposed. Reason other \
         covers every failure but a pruned target. Each call is its own plan: the planner \
         decides one call at a time.",
    );
    hooks.str(
        "caller_scope",
        "unavailable: the aggregator reads no clock around the prover request. Every operation \
         has timing_scope backend.",
    );
    hooks.str(
        "proof_verify_scope",
        "caller: LeanVmVerifier::verify, one call per aggregate, on the tile thread",
    );
    hooks.str("validation_batching", "individual");
    hooks.str("validation_batch", "not applicable: each aggregate verifies alone");
}

fn slot_of(target: PqTarget) -> u64 {
    match target {
        PqTarget::Aggregate { slot, .. } | PqTarget::Block { slot } => slot,
    }
}

fn message(data: &mut KeyValues, sample: &PqAggregateSample) {
    data.map("pq.message", |message| {
        let digest = format!("{:08x}", u32::from_be_bytes(sample.fork_digest));
        message.str("topic", &GossipTopic::BeaconAggregateAndProof.to_wire(&digest));
        message.hex("gossip_id", &sample.message.id);
    });
}

/// `metadata_status`, and `vote` and `sizes` when the aggregate decoded.
fn metadata(data: &mut KeyValues, sample: &PqAggregateSample) {
    let Some(vote) = &sample.vote else {
        return data.str("pq.metadata_status", "malformed");
    };
    data.str("pq.metadata_status", "decoded");
    data.map("pq.vote", |out| {
        out.int("slot", vote.slot);
        match vote.committee {
            Some(index) => out.int("committee_index", index.into()),
            None => missing(out, "committee_index", "invalid_committee_bits"),
        }
        out.hex("attestation_data_root", &vote.data_root);
        match vote.signers() {
            Some(signers) => out.int("signers", signers.into()),
            None => missing(out, "signers", NOT_EXPOSED),
        }
        out.map("aggregation_bits", |bits| {
            bits.int("bit_length", vote.bit_len.into());
            match vote.bitlist() {
                Some(ssz) => bits.hex("ssz", ssz),
                None => bits.str("missing", "limit_exceeded"),
            }
        });
        out.map("committee", |committee| match vote.committee_len {
            Some(members) => {
                committee.int("members", members.into());
                missing(committee, "state_root", NOT_EXPOSED);
            }
            None if sample.started.is_some() => committee.str("missing", NOT_EXPOSED),
            None => committee.str("missing", "not_checked"),
        });
    });
    data.map("pq.sizes", |sizes| {
        sizes.int("ssz_bytes", sample.ssz_len.into());
        missing(sizes, "compressed_payload_bytes", NOT_EXPOSED);
        sizes.int("proof_bytes", vote.proof_len.into());
    });
}
