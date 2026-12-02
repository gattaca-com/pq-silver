//! The `cl` family of `eth.telemetry/0.4`: signed blocks and envelopes from
//! publication and receipt through validation to their readiness stages.

use std::collections::VecDeque;

use silver_beacon_state_data::BUILDER_INDEX_SELF_BUILD;
use silver_common::{
    ClAttempt, ClObject, ClObjectKind, ClOutcome, ClStage, ClStageResult, GossipTopic,
    IngestionTime, MessageId, Nanos, PayloadValidationStatus, PqMeasurement,
};

use super::{
    Event, Outbox,
    otlp::KeyValues,
    pq::{NOT_EXPOSED, NOT_REACHED, ProcessId, missing},
};

const NOT_APPLICABLE: &str = "not_applicable";

/// The limits the profile fixes.
const DEDUP_SLOTS: u64 = 64;
const TRACKED_MAX: usize = 4096;
const SUMMARY_TIMEOUT_SLOTS: u64 = 2;

/// A stage reached within a validation precedes that validation's
/// measurement. It is held this long to name the attempt.
const STAGE_HOLD: Nanos = Nanos::from_secs(1);
pub(super) const HELD_STAGES_MAX: usize = 16;
pub(super) const PUBLICATIONS_MAX: usize = 16;
const LOCAL_PROPOSALS_MAX: usize = 64;

struct Hook {
    status: &'static str,
    description: &'static str,
}

const fn available(description: &'static str) -> Hook {
    Hook { status: "available", description }
}

const HANDOFF: Hook =
    available("silver_control LocalGossipHandler::submit, before the message is framed");
const NETWORK_RESULT: Hook =
    available("ControlTile: PeerManager fan-out of PeerEvent::SendGossip, call to return");
const RECEIPT: Hook = available(
    "silver_gossip: NewGossipMsg.recv_ts on the wall clock; the monotonic value is derived at \
     validation start",
);
const DECODE: Hook = available(
    "no decode step: validation reads the SSZ in place, so both points are the validation start; \
     a message that fails its layout check ends its decode with the attempt",
);
const VALIDATION: Hook = available(
    "BeaconStateTile::handle_gossip, around the topic's handler; a parked object's later \
     validation is not exported",
);
const BLOCK_IMPORT: Hook =
    available("BeaconStateTile::announce_imported entry: the block is in fork choice");
const ENVELOPE_EXECUTION: Hook = available(
    "BeaconStateTile::handle_engine_response: the engine_newPayload status of a pending envelope",
);
const ENVELOPE_IMPORT: Hook = available(
    "BeaconStateTile::release_el_verified_envelope: fork choice holds the payload as verified; \
     follows the EL answer, SYNCING and ACCEPTED included",
);
const ENVELOPE_AVAILABLE: Hook = available(
    "BeaconStateTile::submit_verified_envelope: the block's data columns gate passes, before \
     engine_newPayload; at once for a bid without blobs or during finalized sync",
);
const NO_SUCH_STAGE: Hook =
    Hook { status: NOT_APPLICABLE, description: "a block has no such stage" };

struct Coverage {
    kind: ClObjectKind,
    import: Hook,
    payload_available: Hook,
    execution_validation: Hook,
}

const COVERAGE: [Coverage; 2] = [
    Coverage {
        kind: ClObjectKind::BeaconBlock,
        import: BLOCK_IMPORT,
        payload_available: NO_SUCH_STAGE,
        execution_validation: NO_SUCH_STAGE,
    },
    Coverage {
        kind: ClObjectKind::ExecutionPayloadEnvelope,
        import: ENVELOPE_IMPORT,
        payload_available: ENVELOPE_AVAILABLE,
        execution_validation: ENVELOPE_EXECUTION,
    },
];

impl Coverage {
    fn write(&self, to: &mut KeyValues) {
        to.str("object_kind", kind_name(self.kind));
        to.map("hooks", |hooks| {
            for (name, hook) in [
                ("handoff", &HANDOFF),
                ("network_result", &NETWORK_RESULT),
                ("receipt", &RECEIPT),
                ("decode", &DECODE),
                ("validation", &VALIDATION),
                ("import", &self.import),
                ("payload_available", &self.payload_available),
                ("execution_validation", &self.execution_validation),
            ] {
                hooks.map(name, |out| {
                    out.str("status", hook.status);
                    out.str("description", hook.description);
                });
            }
        });
        to.str("receipt_after_decompression", "yes");
        to.str("receipt_after_deduplication", "yes");
        to.str("receipt_after_validation_queue", "no");
        to.list("receive_sources", |sources| {
            sources.str("gossip");
            sources.str("api");
        });
        to.list("publication_roles", |roles| {
            roles.str("originator");
            roles.str("api_submission");
        });
    }
}

fn kind_name(kind: ClObjectKind) -> &'static str {
    match kind {
        ClObjectKind::BeaconBlock => "beacon_block",
        ClObjectKind::ExecutionPayloadEnvelope => "execution_payload_envelope",
    }
}

fn topic(kind: ClObjectKind) -> GossipTopic {
    match kind {
        ClObjectKind::BeaconBlock => GossipTopic::BeaconBlock,
        ClObjectKind::ExecutionPayloadEnvelope => GossipTopic::ExecutionPayload,
    }
}

/// `gap` is why an undecoded object has no identity.
fn write_object(to: &mut KeyValues, object: Option<&ClObject>, gap: &str) {
    let Some(object) = object else { return missing(to, "eth.cl.object", gap) };
    let root = |to: &mut KeyValues, key: &str, root: Option<&[u8; 32]>| match root {
        Some(root) => to.hex(key, root),
        None => missing(to, key, NOT_EXPOSED),
    };
    to.map("eth.cl.object", |out| {
        out.str("kind", kind_name(object.kind));
        out.int("slot", object.slot);
        root(out, "beacon_block_root", object.beacon_block_root.as_ref());
        match object.kind {
            ClObjectKind::BeaconBlock => out.int("proposer_index", object.index),
            ClObjectKind::ExecutionPayloadEnvelope => {
                out.decimal("builder_index", object.index);
                root(out, "execution_block_hash", object.execution_block_hash.as_ref());
                // Hashing an envelope only for the export is not allowed.
                missing(out, "signed_envelope_root", NOT_EXPOSED);
            }
        }
    });
}

#[derive(Clone, Copy)]
struct Message {
    kind: ClObjectKind,
    id: MessageId,
    fork_digest: [u8; 4],
}

impl Message {
    fn write(&self, to: &mut KeyValues) {
        to.map("eth.cl.message", |message| {
            let digest = format!("{:08x}", u32::from_be_bytes(self.fork_digest));
            message.str("topic", &topic(self.kind).to_wire(&digest));
            message.hex("gossip_id", &self.id.id);
        });
    }
}

/// A validated object, kept to join its later stages.
struct Tracked {
    message: Message,
    slot: u64,
    beacon_block_root: Option<[u8; 32]>,
    receipt: u64,
    attempt: u64,
}

#[derive(Clone, Copy)]
struct Sent {
    requested: IngestionTime,
    returned: IngestionTime,
}

/// A local object between its handoff and its fan-out. Its identity comes
/// with its validation.
struct Publication {
    kind: ClObjectKind,
    message: MessageId,
    handoff: IngestionTime,
    sent: Option<Sent>,
    validated: Option<ClAttempt>,
}

struct Published {
    outcome: &'static str,
    reason: &'static str,
    terminal: IngestionTime,
    /// Why the fan-out has no times.
    gap: &'static str,
}

pub(super) struct ClContext {
    pub(super) genesis_validators_root: [u8; 32],
    pub(super) genesis: Nanos,
    pub(super) slot_duration: Nanos,
    pub(super) client_commit: String,
}

pub(super) struct ClEvents {
    process: ProcessId,
    slot_duration: Nanos,
    tracked: VecDeque<Tracked>,
    publications: VecDeque<Publication>,
    held_stages: VecDeque<ClStage>,
    /// Block slots a local validator proposes.
    local_proposals: VecDeque<u64>,
    receipts: u64,
    attempts: u64,
    stages: u64,
    published: u64,
}

impl ClEvents {
    pub(super) fn new(process: ProcessId, context: &ClContext, out: &mut Outbox) -> Self {
        ClObjectKind::start_measuring();
        let events = Self {
            process,
            slot_duration: context.slot_duration,
            tracked: VecDeque::new(),
            publications: VecDeque::new(),
            held_stages: VecDeque::new(),
            local_proposals: VecDeque::new(),
            receipts: 0,
            attempts: 0,
            stages: 0,
            published: 0,
        };
        events.context(context, out);
        events
    }

    fn context(&self, context: &ClContext, out: &mut Outbox) {
        out.record(Event::ClContext, IngestionTime::now().real(), None, |data| {
            data.map("eth.cl.chain", |chain| {
                chain.hex("genesis_validators_root", &context.genesis_validators_root);
                chain.int("genesis_time_unix_seconds", context.genesis.0 / Nanos::from_secs(1).0);
                chain.decimal("slot_duration_ns", context.slot_duration.0);
            });
            data.str("eth.cl.client_revision", &format!("silver/{}", context.client_commit));
            data.str("eth.cl.instrumentation_revision", "silver-cl-1");
            data.str("eth.cl.protocol", "gossipsub");
            data.str("eth.cl.protocol_variant", "baseline");
            data.str(
                "eth.cl.gossip_id_rule",
                "sha256(MESSAGE_DOMAIN_VALID_SNAPPY ++ uint64_le(len(topic)) ++ topic ++ \
                 snappy_decompress(data))[:20]",
            );
            data.str("eth.cl.deployment_ref", "unknown");
            data.map("eth.cl.clock", |clock| {
                clock.str("source_process_id", &self.process.0);
                clock.decimal("wall_resolution_ns", 1);
                clock.decimal("monotonic_resolution_ns", 1);
                clock.str("monotonic_origin", "the TSC origin the process's tiles share");
            });
            data.list("eth.cl.coverage", |coverage| {
                for entry in &COVERAGE {
                    coverage.map(|out| entry.write(out));
                }
            });
            data.map("eth.cl.limits", |limits| {
                limits.int("dedup_slots", DEDUP_SLOTS);
                limits.int("max_tracked_receipts", TRACKED_MAX as u64);
                limits.int("summary_timeout_slots", SUMMARY_TIMEOUT_SLOTS);
            });
        });
    }

    pub(super) fn spin(&mut self, out: &mut Outbox) {
        if self.held_stages.is_empty() && self.publications.is_empty() {
            return;
        }
        let now = IngestionTime::now();
        self.release_held_stages(now, out);
        self.expire_publications(now, out);
    }

    pub(super) fn on_measurement(&mut self, measurement: PqMeasurement, out: &mut Outbox) {
        match measurement {
            PqMeasurement::BlockDuty { block_slot, .. } => {
                if self.local_proposals.len() == LOCAL_PROPOSALS_MAX {
                    self.local_proposals.pop_front();
                }
                self.local_proposals.push_back(block_slot);
            }
            PqMeasurement::LocalSubmitted { kind, message, handoff, .. } => {
                if self.publications.len() == PUBLICATIONS_MAX {
                    self.close_oldest_publication(IngestionTime::now(), out);
                }
                let publication =
                    Publication { kind, message, handoff, sent: None, validated: None };
                self.publications.push_back(publication);
            }
            PqMeasurement::LocalSent { message, requested, returned } => {
                let Some(at) = self.publication_of(message) else { return };
                self.publications[at].sent = Some(Sent { requested, returned });
                if self.publications[at].validated.is_some() {
                    self.close_publication(at, None, out);
                }
            }
            PqMeasurement::LocalRefused { message, at: terminal } => {
                let Some(at) = self.publication_of(message) else { return };
                let refused =
                    Published { outcome: "failed", reason: "other", terminal, gap: NOT_REACHED };
                self.close_publication(at, Some(refused), out);
            }
            PqMeasurement::Object(attempt) => self.on_attempt(attempt, out),
            PqMeasurement::ObjectStage(stage) => {
                if self.tracked_at(&stage.object).is_some() {
                    return self.on_stage(&stage, out);
                }
                if self.held_stages.len() == HELD_STAGES_MAX {
                    let oldest = self.held_stages.pop_front().expect("the queue is full");
                    self.on_stage(&oldest, out);
                }
                self.held_stages.push_back(stage);
            }
            _ => {}
        }
    }

    fn publication_of(&self, message: MessageId) -> Option<usize> {
        self.publications.iter().position(|publication| publication.message == message)
    }

    fn tracked_at(&self, object: &ClObject) -> Option<usize> {
        let root = object.beacon_block_root?;
        self.tracked.iter().rposition(|tracked| {
            tracked.message.kind == object.kind && tracked.beacon_block_root == Some(root)
        })
    }

    fn on_attempt(&mut self, attempt: ClAttempt, out: &mut Outbox) {
        let ClAttempt { kind, message, fork_digest, started, finished, .. } = attempt;
        let message = Message { kind, id: message, fork_digest };
        let (receipt, attempt_id) = (self.receipts, self.attempts);
        self.receipts += 1;
        self.attempts += 1;
        let receipt_ref = format!("receipt-{receipt}");
        let process = &self.process;
        out.record(Event::ObjectReceived, attempt.received.real(), None, |data| {
            process.reference(data, "eth.cl.receipt", &receipt_ref);
            data.str("eth.cl.object_kind", kind_name(kind));
            message.write(data);
            data.str("eth.cl.source", if attempt.local { "api" } else { "gossip" });
            process.time(data, "eth.cl.received", attempt.received);
        });

        let root = attempt.object.and_then(|object| object.beacon_block_root);
        let held = |stage: &ClStage| {
            stage.object.kind == kind && root.is_some() && stage.object.beacon_block_root == root
        };
        let reached = |result| {
            let reached = |stage: &&ClStage| held(stage) && stage.result == result;
            self.held_stages.iter().find(reached).map(|stage| stage.observed)
        };
        let imported = reached(ClStageResult::Imported);
        let payload_available = reached(ClStageResult::DataAvailable);
        let (outcome, reason) = match (attempt.outcome, attempt.object) {
            (_, None) => ("decode_error", "decode_error"),
            (ClOutcome::Accepted, _) => ("accepted", "none"),
            (ClOutcome::Rejected, _) => ("rejected", "invalid"),
            (ClOutcome::Duplicate, _) => ("ignored", "duplicate"),
            (ClOutcome::Ignored, _) => ("ignored", "other"),
            (ClOutcome::UnknownParent, _) => ("deferred", "unknown_parent"),
            (ClOutcome::Deferred, _) => ("deferred", "other"),
        };
        let error = matches!(outcome, "rejected" | "decode_error").then_some(reason);
        let decoded = attempt.object.is_some();
        out.record(Event::ObjectProcessed, finished.real(), error, |data| {
            process.reference(data, "eth.cl.attempt", &format!("attempt-{attempt_id}"));
            process.reference(data, "eth.cl.receipt", &receipt_ref);
            data.str("eth.cl.object_kind", kind_name(kind));
            write_object(data, attempt.object.as_ref(), "not_decoded");
            message.write(data);
            process.time(data, "eth.cl.admitted", started);
            process.time(data, "eth.cl.decode_started", started);
            let decode_finished = if decoded { started } else { finished };
            process.time(data, "eth.cl.decode_finished", decode_finished);
            process.point(
                data,
                "eth.cl.validation_started",
                decoded.then_some(started),
                NOT_REACHED,
            );
            let validated = decoded.then_some(finished);
            process.point(data, "eth.cl.validation_finished", validated, NOT_REACHED);
            process.time(data, "eth.cl.terminal", finished);
            data.str("eth.cl.outcome", outcome);
            data.str("eth.cl.reason", reason);
            data.map("eth.cl.readiness", |readiness| match kind {
                ClObjectKind::BeaconBlock => {
                    process.point(readiness, "imported", imported, NOT_REACHED);
                    missing(readiness, "payload_available", NOT_APPLICABLE);
                    missing(readiness, "execution_validated", NOT_APPLICABLE);
                    readiness.str("execution_status", NOT_APPLICABLE);
                }
                ClObjectKind::ExecutionPayloadEnvelope => {
                    missing(readiness, "imported", NOT_REACHED);
                    process.point(readiness, "payload_available", payload_available, NOT_REACHED);
                    missing(readiness, "execution_validated", NOT_REACHED);
                    readiness.str("execution_status", "not_observed");
                }
            });
        });

        if let Some(object) = attempt.object {
            let slot = object.slot;
            while self.tracked.len() == TRACKED_MAX ||
                self.tracked.front().is_some_and(|oldest| oldest.slot + DEDUP_SLOTS <= slot)
            {
                self.tracked.pop_front();
            }
            self.tracked.push_back(Tracked {
                message,
                slot,
                beacon_block_root: object.beacon_block_root,
                receipt,
                attempt: attempt_id,
            });
            while let Some(at) = self.held_stages.iter().position(held) {
                let stage = self.held_stages.remove(at).expect("position is in range");
                self.on_stage(&stage, out);
            }
        }

        if !attempt.local {
            return;
        }
        let Some(at) = self.publication_of(attempt.message) else { return };
        self.publications[at].validated = Some(attempt);
        let unsent = |outcome, reason| {
            Some(Published { outcome, reason, terminal: finished, gap: NOT_REACHED })
        };
        let closed = match attempt.outcome {
            ClOutcome::Duplicate => unsent("duplicate_suppressed", "duplicate"),
            ClOutcome::Rejected => unsent("failed", "invalid"),
            ClOutcome::Ignored => unsent("failed", "other"),
            // A parked object may still be fanned out.
            _ if self.publications[at].sent.is_none() => return,
            _ => None,
        };
        self.close_publication(at, closed, out);
    }

    fn on_stage(&mut self, stage: &ClStage, out: &mut Outbox) {
        let tracked = self.tracked_at(&stage.object).map(|at| &self.tracked[at]);
        let stage_id = format!("stage-{}", self.stages);
        self.stages += 1;
        let (name, outcome, reason) = match stage.result {
            ClStageResult::Imported => ("import", "success", "none"),
            ClStageResult::DataAvailable => ("data_availability", "success", "none"),
            ClStageResult::Execution(status) => match status {
                PayloadValidationStatus::Valid => ("execution", "valid", "none"),
                PayloadValidationStatus::Invalid => ("execution", "invalid", "invalid_object"),
                PayloadValidationStatus::Syncing => ("execution", "syncing", "none"),
                PayloadValidationStatus::Accepted => ("execution", "accepted", "none"),
            },
        };
        let error = (outcome == "invalid").then_some(reason);
        let process = &self.process;
        out.record(Event::ObjectStage, stage.observed.real(), error, |data| {
            process.reference(data, "eth.cl.stage_id", &stage_id);
            data.str("eth.cl.object_kind", kind_name(stage.object.kind));
            write_object(data, Some(&stage.object), NOT_EXPOSED);
            match tracked {
                Some(tracked) => {
                    tracked.message.write(data);
                    let receipt = format!("receipt-{}", tracked.receipt);
                    process.reference(data, "eth.cl.related_receipt", &receipt);
                    let attempt = format!("attempt-{}", tracked.attempt);
                    process.reference(data, "eth.cl.related_attempt", &attempt);
                }
                None => {
                    for key in
                        ["eth.cl.message", "eth.cl.related_receipt", "eth.cl.related_attempt"]
                    {
                        missing(data, key, NOT_EXPOSED);
                    }
                }
            }
            data.str("eth.cl.stage", name);
            process.time(data, "eth.cl.observed", stage.observed);
            data.str("eth.cl.outcome", outcome);
            data.str("eth.cl.reason", reason);
        });
    }

    /// A stage whose validation was not measured is exported without it.
    fn release_held_stages(&mut self, now: IngestionTime, out: &mut Outbox) {
        while let Some(oldest) = self.held_stages.front() {
            if oldest.observed.real() + STAGE_HOLD > now.real() {
                return;
            }
            let stage = self.held_stages.pop_front().expect("the front exists");
            self.on_stage(&stage, out);
        }
    }

    fn expire_publications(&mut self, now: IngestionTime, out: &mut Outbox) {
        let timeout = Nanos(SUMMARY_TIMEOUT_SLOTS * self.slot_duration.0);
        while let Some(oldest) = self.publications.front() {
            if oldest.handoff.real() + timeout > now.real() {
                return;
            }
            self.close_oldest_publication(now, out);
        }
    }

    /// Without a result in time the fan-out is not observed.
    fn close_oldest_publication(&mut self, now: IngestionTime, out: &mut Outbox) {
        let sent = self.publications.front().is_some_and(|oldest| oldest.sent.is_some());
        let unobserved = Published {
            outcome: "not_observed",
            reason: "timeout",
            terminal: now,
            gap: NOT_EXPOSED,
        };
        self.close_publication(0, (!sent).then_some(unobserved), out);
    }

    /// `closed` is `None` for a fan-out that returned.
    fn close_publication(&mut self, at: usize, closed: Option<Published>, out: &mut Outbox) {
        let Some(publication) = self.publications.remove(at) else { return };
        let Publication { kind, message, handoff, sent, validated } = publication;
        let published = closed.unwrap_or_else(|| {
            let returned = sent.map_or(handoff, |sent| sent.returned);
            let validated = validated.map_or(returned, |attempt| attempt.finished);
            let terminal = if validated.real() > returned.real() { validated } else { returned };
            Published { outcome: "accepted", reason: "none", terminal, gap: NOT_EXPOSED }
        });
        let sent = sent.filter(|_| published.outcome == "accepted");
        let identity = validated.and_then(|attempt| attempt.object);
        let slot = identity.map(|object| object.slot);
        let proposed_here = slot.is_some_and(|slot| self.local_proposals.contains(&slot));
        let self_built = identity.is_some_and(|object| {
            kind == ClObjectKind::BeaconBlock || object.index == BUILDER_INDEX_SELF_BUILD
        });
        let originator = proposed_here && self_built;
        let id = format!("publication-{}", self.published);
        self.published += 1;

        let error = (published.outcome != "accepted" &&
            published.outcome != "duplicate_suppressed")
            .then_some(published.reason);
        let process = &self.process;
        out.record(Event::ObjectPublished, published.terminal.real(), error, |data| {
            process.reference(data, "eth.cl.publication", &id);
            data.str("eth.cl.object_kind", kind_name(kind));
            write_object(data, identity.as_ref(), NOT_EXPOSED);
            match validated {
                Some(attempt) => {
                    Message { kind, id: message, fork_digest: attempt.fork_digest }.write(data)
                }
                None => missing(data, "eth.cl.message", NOT_EXPOSED),
            }
            data.str("eth.cl.role", if originator { "originator" } else { "api_submission" });
            data.map("eth.cl.origin", |origin| match slot.filter(|_| originator) {
                Some(slot) => {
                    origin.str("basis", "local_duty");
                    origin.str("reference", &format!("proposal-{slot}"));
                }
                None => origin.str("basis", "unknown"),
            });
            process.time(data, "eth.cl.handoff", handoff);
            let requested = sent.map(|sent| sent.requested);
            process.point(data, "eth.cl.invoked", requested, published.gap);
            let returned = sent.map(|sent| sent.returned);
            process.point(data, "eth.cl.returned", returned, published.gap);
            process.time(data, "eth.cl.terminal", published.terminal);
            data.str("eth.cl.outcome", published.outcome);
            data.str("eth.cl.reason", published.reason);
        });
    }
}
