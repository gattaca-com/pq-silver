//! The `pq.*` events of `eth.telemetry/0.4`, built from the tiles'
//! measurements. Events that span tiles are joined here, so no tile holds
//! measurement state.

use std::collections::{BTreeMap, VecDeque};

use silver_beacon_state_data::{BeaconStateReader, CommitteeCount};
use silver_common::{
    GossipTopic, IngestionTime, Nanos, PqAggregateSample, PqAggregateVerdict, PqMeasurement,
    PqMeasurementCounters, PqMergeFailure, PqPooled, PqTarget, PqVoteSlots, SLOTS_PER_EPOCH,
};

use super::{Event, Outbox, otlp::KeyValues};

/// Duties older than this many slots behind the newest are forgotten.
const DUTY_SLOTS: u64 = 64;
/// The aggregator has one merge in flight.
const MERGES_MAX: usize = 4;
const UNSENT_MAX: usize = 16;

const NOT_REACHED: &str = "not_reached";
const NOT_EXPOSED: &str = "not_exposed";

/// The per-start UUID that names this process in references and times.
pub(super) struct ProcessId(pub(super) String);

impl ProcessId {
    fn time(&self, to: &mut KeyValues, key: &str, at: IngestionTime) {
        to.map(key, |time| {
            time.str("process_id", &self.0);
            time.decimal("unix_ns", at.real().0);
            time.decimal("mono_ns", at.internal().as_delta_nanos().0);
        });
    }

    fn point(&self, to: &mut KeyValues, key: &str, at: Option<IngestionTime>, gap: &str) {
        match at {
            Some(at) => self.time(to, key, at),
            None => missing(to, key, gap),
        }
    }

    fn reference(&self, to: &mut KeyValues, key: &str, id: &str) {
        to.map(key, |reference| {
            reference.str("process_id", &self.0);
            reference.str("id", id);
        });
    }
}

fn missing(to: &mut KeyValues, key: &str, gap: &str) {
    to.map(key, |missing| missing.str("missing", gap));
}

fn duty_id(target: PqTarget) -> String {
    match target {
        PqTarget::Aggregate { slot, committee, data } => {
            format!("committee-{slot}-{committee}-{data:08x}")
        }
        PqTarget::Block { slot } => format!("proposal-{slot}"),
    }
}

fn operation_id(request_id: u64) -> String {
    format!("operation-{request_id}")
}

#[derive(Default)]
struct Duty {
    /// Zero for a block proof.
    committee_len: u16,
    /// Merges admitted for the target, the last one's `attempt_index`.
    merges: u32,
    /// The request whose proof the target holds.
    proved_by: Option<u64>,
    read: Option<ProofRead>,
    published: bool,
}

#[derive(Clone, Copy)]
struct ProofRead {
    at: IngestionTime,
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
    /// Zero for a committee proof from signatures alone.
    attempt_index: u32,
    baseline: Option<u64>,
}

struct Proved {
    request_id: u64,
    started: IngestionTime,
    finished: IngestionTime,
}

#[derive(Clone, Copy)]
struct Sent {
    requested: IngestionTime,
    returned: IngestionTime,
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
            PqAggregateVerdict::AlreadySeen => ("ignored", "duplicate"),
            PqAggregateVerdict::Future => ("ignored", "early_gate"),
            PqAggregateVerdict::TooOld => ("ignored", "deadline"),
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
    duties: BTreeMap<PqTarget, Duty>,
    merges: Vec<Merge>,
    /// Prover calls whose merge has not settled.
    proved: Vec<Proved>,
    /// Accepted local aggregates the peer manager has not fanned out.
    unsent: VecDeque<PqAggregateSample>,
    attempts: u64,
    publications: u64,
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
            duties: BTreeMap::new(),
            merges: Vec::new(),
            proved: Vec::new(),
            unsent: VecDeque::new(),
            attempts: 0,
            publications: 0,
        }
    }

    pub(super) fn on_measurement(&mut self, measurement: PqMeasurement, out: &mut Outbox) {
        match measurement {
            PqMeasurement::Aggregate(sample) if !sample.local => self.on_received(&sample, out),
            PqMeasurement::Aggregate(sample) if sample.verdict == PqAggregateVerdict::Accepted => {
                if self.unsent.len() == UNSENT_MAX {
                    self.unsent.pop_front();
                    PqMeasurementCounters::SummaryEvictions.inc();
                }
                self.unsent.push_back(sample);
            }
            PqMeasurement::Aggregate(sample) => self.on_published(&sample, None, out),
            PqMeasurement::AggregateSent { message, requested, returned } => {
                let Some(at) = self.unsent.iter().position(|sample| sample.message == message)
                else {
                    return;
                };
                let sample = self.unsent.remove(at).expect("position is in range");
                self.on_published(&sample, Some(Sent { requested, returned }), out);
            }
            PqMeasurement::AggregateDuty {
                slot,
                committee,
                data,
                known,
                due,
                collect_until,
                committee_len,
            } => {
                let target = PqTarget::Aggregate { slot, committee, data };
                self.open_duty(target, committee_len);
                let committees_per_slot = self.committees_per_slot(slot);
                let Self { process, genesis, .. } = self;
                out.record(Event::DutyScheduled, known.real(), None, |data| {
                    process.reference(data, "pq.duty", &duty_id(target));
                    data.int("pq.revision", 0);
                    data.str("pq.kind", "committee");
                    data.int("pq.slot", slot);
                    process.time(data, "pq.known", known);
                    data.decimal("pq.collection_unix_ns", genesis.0 + collect_until.0);
                    data.int("pq.committee_index", committee.into());
                    data.int("pq.committee_members", committee_len.into());
                    data.int("pq.committees_per_slot", committees_per_slot);
                    data.decimal("pq.scheduled_publish_unix_ns", genesis.0 + due.0);
                });
            }
            PqMeasurement::BlockDuty { block_slot, known } => {
                let target = PqTarget::Block { slot: block_slot };
                self.open_duty(target, 0);
                let Self { process, genesis, slot_duration, .. } = self;
                out.record(Event::DutyScheduled, known.real(), None, |data| {
                    process.reference(data, "pq.duty", &duty_id(target));
                    data.int("pq.revision", 0);
                    data.str("pq.kind", "proposal");
                    data.int("pq.slot", block_slot);
                    process.time(data, "pq.known", known);
                    let slot_start = genesis.0 + block_slot * slot_duration.0;
                    data.decimal("pq.scheduled_publish_unix_ns", slot_start);
                });
            }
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
                let Some(duty) = self.duties.get_mut(&target) else {
                    PqMeasurementCounters::SummaryEvictions.inc();
                    return;
                };
                let from_signatures = matches!(target, PqTarget::Aggregate { .. }) && proofs == 0;
                if !from_signatures {
                    duty.merges += 1;
                }
                let merge = Merge {
                    request_id,
                    target,
                    queued,
                    proofs,
                    signatures,
                    data,
                    vote_slots,
                    committee_len: duty.committee_len,
                    attempt_index: if from_signatures { 0 } else { duty.merges },
                    baseline: duty.proved_by.filter(|_| extends),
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
            PqMeasurement::ProofRead { target, at } => {
                if let Some(duty) = self.duties.get_mut(&target) {
                    duty.read = Some(ProofRead { at, proved_by: duty.proved_by });
                }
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
            data.str("pq.hardware_ref", "unassigned");
            data.str("pq.metrics_node_ref", "unassigned");
            data.str("pq.schedule_ref", "silver/pq_aggregate_due");
            data.str(
                "pq.gossip_id_algorithm",
                "sha256(MESSAGE_DOMAIN_VALID_SNAPPY ++ uint64_le(len(topic)) ++ topic ++ \
                 snappy_decompress(data))[:20]",
            );
            data.str("pq.instrumentation_revision", "silver-pq-1");
            data.map("pq.hooks", |hooks| {
                hooks.map("receipt", |receipt| {
                    receipt.str("code_location", "silver_gossip: NewGossipMsg.recv_ts");
                    receipt.str("decompression", "after");
                    receipt.str("deduplication", "after");
                });
                hooks.str("validation_start", "BeaconStateTile::handle_pq_aggregate entry");
                hooks.str(
                    "validation_finish",
                    "BeaconStateTile::handle_pq_aggregate: verdict known, before the pool",
                );
                hooks.str("usable", "PqAggregator::add_aggregate stored the proof");
                hooks.str(
                    "publish",
                    "ControlTile: PeerManager fan-out of PeerEvent::SendGossip, call to return",
                );
                hooks.str("backend_start", "LeanVmTile::loop_body before Aggregation::prove");
                hooks.str("backend_finish", "LeanVmTile::loop_body after Aggregation::prove");
                hooks.str(
                    "backend_scope",
                    "one leanVM prover call on decoded inputs; excludes request decoding, \
                     response encoding and the spine queues",
                );
                hooks.str("caller_scope", "unavailable");
                hooks.str(
                    "proof_verify_scope",
                    "caller: LeanVmVerifier::verify, one call per aggregate, on the tile thread",
                );
                hooks.str("validation_batching", "individual");
                hooks.str("validation_batch", "not applicable: each aggregate verifies alone");
            });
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

    fn open_duty(&mut self, target: PqTarget, committee_len: u16) {
        let slot = slot_of(target);
        self.duties.retain(|&known, _| slot_of(known) + DUTY_SLOTS > slot);
        self.duties.insert(target, Duty { committee_len, ..Duty::default() });
    }

    /// A capped count reports its cap: the exporter does not read the active
    /// set.
    fn committees_per_slot(&self, slot: u64) -> u64 {
        let epoch = slot / SLOTS_PER_EPOCH;
        let count = self.state.read(|view| view.imm.committee_count(epoch));
        match count.expect("the anchor state is published") {
            CommitteeCount::Capped(count) | CommitteeCount::Exact(count) => count,
        }
    }

    fn on_received(&mut self, sample: &PqAggregateSample, out: &mut Outbox) {
        let attempt = format!("attempt-{}", self.attempts);
        self.attempts += 1;
        let process = &self.process;
        out.record(Event::AggregateReceived, sample.received.real(), None, |data| {
            message(data, sample);
            process.reference(data, "pq.attempt", &attempt);
            process.time(data, "pq.received", sample.received);
        });

        let processed = Processed::of(sample);
        // A malformed aggregate reached no boundary, whatever check found it.
        let started = sample.started.filter(|_| sample.vote.is_some());
        let usable = match sample.pooled {
            PqPooled::Stored { usable } => Some(usable),
            _ => None,
        };
        let ended = usable.unwrap_or(sample.finished);
        out.record(Event::AggregateProcessed, ended.real(), processed.error(), |data| {
            message(data, sample);
            process.reference(data, "pq.attempt", &attempt);
            process.reference(data, "pq.receipt_attempt", &attempt);
            metadata(data, sample);
            missing(data, "pq.queued", NOT_EXPOSED);
            process.point(data, "pq.started", started, NOT_REACHED);
            process.point(data, "pq.finished", started.map(|_| sample.finished), NOT_REACHED);
            let no_pool = matches!(sample.pooled, PqPooled::Unwanted);
            let gap = if no_pool { "not_applicable" } else { NOT_REACHED };
            process.point(data, "pq.usable", usable, gap);
            data.str("pq.validation_outcome", processed.outcome);
            data.str("pq.pool_outcome", processed.pool);
            data.str("pq.reason", processed.reason);
            data.str("pq.terminal_stage", processed.stage);
            if let Some(elapsed) = sample.proof_verify.filter(|_| started.is_some()) {
                data.decimal("pq.proof_verify_ns", elapsed.0);
                data.str("pq.proof_verify_scope", "caller");
            }
        });
    }

    /// `sent` is `None` for an aggregate validation refused.
    fn on_published(&mut self, sample: &PqAggregateSample, sent: Option<Sent>, out: &mut Outbox) {
        let publication = format!("publication-{}", self.publications);
        self.publications += 1;
        let target = sample.vote.as_ref().and_then(|vote| {
            let data = u32::from_le_bytes(*vote.data_root.first_chunk().expect("32 bytes"));
            Some(PqTarget::Aggregate { slot: vote.slot, committee: vote.committee?, data })
        });
        let duty = target.and_then(|target| Some((target, self.duties.get_mut(&target)?)));
        let read = duty.as_ref().and_then(|(_, duty)| duty.read);
        let reason = match (sent, sample.verdict) {
            (Some(_), _) => "none",
            (None, _) if sample.vote.is_none() => "decode_error",
            (None, PqAggregateVerdict::Rejected) => "invalid",
            (None, PqAggregateVerdict::AlreadySeen) => "duplicate_suppressed",
            (None, _) => "other",
        };
        let ended = sent.map_or(sample.finished, |sent| sent.returned);
        let process = &self.process;
        out.record(
            Event::AggregatePublished,
            ended.real(),
            sent.is_none().then_some(reason),
            |data| {
                message(data, sample);
                process.reference(data, "pq.publication", &publication);
                process.time(
                    data,
                    "pq.requested",
                    sent.map_or(sample.finished, |sent| sent.requested),
                );
                process.point(data, "pq.returned", sent.map(|sent| sent.returned), NOT_REACHED);
                data.str("pq.outcome", if sent.is_some() { "accepted" } else { "failed" });
                data.str("pq.reason", reason);
                if let Some(request_id) = read.and_then(|read| read.proved_by) {
                    process.reference(data, "pq.operation", &operation_id(request_id));
                }
                if let Some((target, _)) = &duty {
                    process.reference(data, "pq.duty", &duty_id(*target));
                    data.int("pq.duty_revision", 0);
                }
                metadata(data, sample);
                if sent.is_some() {
                    process.time(data, "pq.handoff", sample.finished);
                }
            },
        );

        let (Some(sent), Some((target, duty))) = (sent, duty) else { return };
        if std::mem::replace(&mut duty.published, true) {
            return;
        }
        let signers = sample.vote.as_ref().and_then(|vote| vote.signers());
        out.record(Event::DutyCompleted, sent.returned.real(), None, |data| {
            process.reference(data, "pq.duty", &duty_id(target));
            data.int("pq.revision", 0);
            data.str("pq.kind", "committee");
            data.int("pq.slot", slot_of(target));
            process.time(data, "pq.terminal", sent.returned);
            data.str("pq.outcome", "published");
            data.str("pq.reason", "none");
            process.point(data, "pq.collection_closed", read.map(|read| read.at), NOT_EXPOSED);
            if let Some(signers) = signers {
                data.int("pq.selected_signers", signers.into());
            }
            process.reference(data, "pq.publication", &publication);
            process.time(data, "pq.published_at", sent.requested);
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
        let proved = proved.map(|at| self.proved.swap_remove(at));
        // No admission was exported for a merge whose duty is unknown.
        let Some(at) = self.merges.iter().position(|merge| merge.request_id == request_id) else {
            return;
        };
        let merge = self.merges.swap_remove(at);
        let (outcome, reason) = match failure {
            None => ("success", "none"),
            Some(PqMergeFailure::TargetPruned) => ("discarded_late", "deadline"),
            Some(PqMergeFailure::TooManyAggregateProofs) => ("failed", "other"),
            Some(_) => ("failed", "backend_error"),
        };
        if failure.is_none() &&
            let Some(duty) = self.duties.get_mut(&merge.target)
        {
            duty.proved_by = Some(request_id);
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
                workload.int("committees_per_slot", self.committees_per_slot(slot));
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
                workload.int("input_messages", merge.data.max(1).into());
                process.reference(workload, "sequence", &format!("sequence-{}", duty_id(target)));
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
