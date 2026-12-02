//! The `cl` family of `eth.telemetry/0.4`: the publication and the first
//! validation of signed blocks. Every other hook is declared unsupported.

use std::collections::VecDeque;

use silver_common::{
    ClAttempt, ClObject, ClObjectKind, ClOutcome, GossipTopic, IngestionTime, MessageId, Nanos,
    PqMeasurement,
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

pub(super) const PUBLICATIONS_MAX: usize = 16;

struct Hook {
    status: &'static str,
    description: &'static str,
}

const fn available(description: &'static str) -> Hook {
    Hook { status: "available", description }
}

const fn not_exposed(description: &'static str) -> Hook {
    Hook { status: NOT_EXPOSED, description }
}

const HANDOFF: Hook = available(
    "LocalGossipHandler::inject (crates/control/src/tile/local_gossip.rs), before the message is \
     framed. A block refused before this point, or one the gossip handler does not take, has no \
     record. Every publication is role api_submission with origin unknown: no local duty record \
     is exported for an originator to reference.",
);
const NETWORK_RESULT: Hook = not_exposed(
    "The PeerManager fan-out of PeerEvent::SendGossip (crates/control/src/tile.rs) returns no \
     result, so no publication is reported accepted. One that validation neither rejects nor \
     finds known ends not_observed two slots after its handoff.",
);
const RECEIPT: Hook = not_exposed(
    "No hook at delivery: the first clock read is the validation start in \
     BeaconStateTile::handle_gossip (crates/beacon_state/tile/src/tile/gossip.rs). \
     eth.cl.object_received is not emitted. The exporter allocates the receipt reference of an \
     attempt, one per delivery, and it names no record.",
);
const DECODE: Hook = Hook {
    status: NOT_APPLICABLE,
    description: "No decode step: validation reads the SSZ in place.",
};
const VALIDATION: Hook = available(
    "Initial validation in BeaconStateTile::handle_gossip \
     (crates/beacon_state/tile/src/tile/gossip.rs) only, for gossip and beacon API blocks. \
     Deferred retries, RPC and replay processing are not instrumented, nor are blocks received \
     while syncing. admitted is the validation start: the tile validates a message as it takes \
     it, and the wait before that is not measured. The interval spans the gossip checks, the \
     state transition and the fork choice insert, so an accepted block is imported or awaits its \
     data columns.",
);
const ENVELOPE_ATTEMPT: Hook = not_exposed(
    "An envelope's validation and publication are not instrumented: \
     BeaconStateTile::park_signed_envelope (crates/beacon_state/tile/src/tile/gossip.rs) parks \
     one for its unseen block under the verdict of an ignore. No eth.cl.object_processed or \
     eth.cl.object_published is emitted for an envelope.",
);
const BLOCK_IMPORT: Hook = not_exposed(
    "Not instrumented. BeaconStateTile::announce_imported \
     (crates/beacon_state/tile/src/tile/block.rs) runs once fork choice holds the block, within \
     the validation interval of a gossiped block.",
);
const ENVELOPE_EXECUTION: Hook = not_exposed(
    "Not instrumented. The engine tile answers BeaconStateTile::handle_engine_response \
     (crates/beacon_state/tile/src/tile.rs) with SYNCING for an engine error or timeout, and \
     with VALID when no EL is configured.",
);
const ENVELOPE_IMPORT: Hook = not_exposed(
    "Not instrumented. Fork choice takes the payload in \
     BeaconStateTile::release_el_verified_envelope \
     (crates/beacon_state/tile/src/tile/gossip.rs), after the EL answer.",
);
const ENVELOPE_AVAILABLE: Hook = not_exposed(
    "Not instrumented. BeaconStateTile::submit_verified_envelope \
     (crates/beacon_state/tile/src/tile/gossip.rs) checks the data columns of the envelope's \
     block before engine_newPayload. Finalized sync skips the check.",
);
const NO_SUCH_STAGE: Hook =
    Hook { status: NOT_APPLICABLE, description: "a block has no such stage" };

struct Coverage {
    kind: ClObjectKind,
    handoff: Hook,
    network_result: Hook,
    validation: Hook,
    import: Hook,
    payload_available: Hook,
    execution_validation: Hook,
    publication_roles: &'static [&'static str],
}

const COVERAGE: [Coverage; 2] = [
    Coverage {
        kind: ClObjectKind::BeaconBlock,
        handoff: HANDOFF,
        network_result: NETWORK_RESULT,
        validation: VALIDATION,
        import: BLOCK_IMPORT,
        payload_available: NO_SUCH_STAGE,
        execution_validation: NO_SUCH_STAGE,
        publication_roles: &["api_submission"],
    },
    Coverage {
        kind: ClObjectKind::ExecutionPayloadEnvelope,
        handoff: ENVELOPE_ATTEMPT,
        network_result: ENVELOPE_ATTEMPT,
        validation: ENVELOPE_ATTEMPT,
        import: ENVELOPE_IMPORT,
        payload_available: ENVELOPE_AVAILABLE,
        execution_validation: ENVELOPE_EXECUTION,
        publication_roles: &[],
    },
];

impl Coverage {
    fn write(&self, to: &mut KeyValues) {
        to.str("object_kind", kind_name(self.kind));
        to.map("hooks", |hooks| {
            for (name, hook) in [
                ("handoff", &self.handoff),
                ("network_result", &self.network_result),
                ("receipt", &RECEIPT),
                ("decode", &DECODE),
                ("validation", &self.validation),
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
        // No receipt is stamped, so its position has no value.
        to.str("receipt_after_decompression", "unknown");
        to.str("receipt_after_deduplication", "unknown");
        to.str("receipt_after_validation_queue", "unknown");
        to.list("receive_sources", |sources| {
            sources.str("gossip");
            sources.str("api");
        });
        to.list("publication_roles", |roles| {
            for role in self.publication_roles {
                roles.str(role);
            }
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

/// A local object from its handoff to its refusal or timeout. Its identity
/// comes with its validation.
struct Publication {
    kind: ClObjectKind,
    message: MessageId,
    handoff: IngestionTime,
    validated: Option<ClAttempt>,
}

struct Published {
    outcome: &'static str,
    reason: &'static str,
    terminal: IngestionTime,
    /// Why the fan-out has no times: not reached, or not exposed.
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
    publications: VecDeque<Publication>,
    attempts: u64,
    published: u64,
}

impl ClEvents {
    pub(super) fn new(process: ProcessId, context: &ClContext, out: &mut Outbox) -> Self {
        ClObjectKind::start_measuring();
        let events = Self {
            process,
            slot_duration: context.slot_duration,
            publications: VecDeque::new(),
            attempts: 0,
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
            data.str("eth.cl.instrumentation_revision", "silver-cl-2");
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
        if self.publications.is_empty() {
            return;
        }
        self.expire_publications(IngestionTime::now(), out);
    }

    pub(super) fn on_measurement(&mut self, measurement: PqMeasurement, out: &mut Outbox) {
        match measurement {
            PqMeasurement::LocalSubmitted { kind, message, handoff, .. } => {
                if self.publications.len() == PUBLICATIONS_MAX {
                    self.close_oldest_publication(IngestionTime::now(), out);
                }
                let publication = Publication { kind, message, handoff, validated: None };
                self.publications.push_back(publication);
            }
            PqMeasurement::LocalRefused { message, at: terminal } => {
                let Some(at) = self.publication_of(message) else { return };
                let refused =
                    Published { outcome: "failed", reason: "other", terminal, gap: NOT_REACHED };
                self.close_publication(at, refused, out);
            }
            PqMeasurement::Object(attempt) => self.on_attempt(attempt, out),
            _ => {}
        }
    }

    fn publication_of(&self, message: MessageId) -> Option<usize> {
        self.publications.iter().position(|publication| publication.message == message)
    }

    fn on_attempt(&mut self, attempt: ClAttempt, out: &mut Outbox) {
        let ClAttempt { kind, message, fork_digest, started, finished, .. } = attempt;
        let message = Message { kind, id: message, fork_digest };
        let attempt_id = self.attempts;
        self.attempts += 1;
        let process = &self.process;
        let (outcome, reason) = match attempt.outcome {
            ClOutcome::Accepted => ("accepted", "none"),
            ClOutcome::Rejected => ("rejected", "invalid"),
            ClOutcome::Duplicate => ("ignored", "duplicate"),
            ClOutcome::Ignored => ("ignored", "other"),
            ClOutcome::UnknownParent => ("deferred", "unknown_parent"),
            ClOutcome::Deferred => ("deferred", "other"),
        };
        let error = (outcome == "rejected").then_some(reason);
        out.record(Event::ObjectProcessed, finished.real(), error, |data| {
            process.reference(data, "eth.cl.attempt", &format!("attempt-{attempt_id}"));
            // One per delivery: only a delivery's first validation is measured.
            // The schema requires the reference; no receipt is exported.
            process.reference(data, "eth.cl.receipt", &format!("receipt-{attempt_id}"));
            data.str("eth.cl.object_kind", kind_name(kind));
            write_object(data, attempt.object.as_ref(), "not_decoded");
            message.write(data);
            process.time(data, "eth.cl.admitted", started);
            missing(data, "eth.cl.decode_started", NOT_APPLICABLE);
            missing(data, "eth.cl.decode_finished", NOT_APPLICABLE);
            process.time(data, "eth.cl.validation_started", started);
            process.time(data, "eth.cl.validation_finished", finished);
            process.time(data, "eth.cl.terminal", finished);
            data.str("eth.cl.outcome", outcome);
            data.str("eth.cl.reason", reason);
            data.map("eth.cl.readiness", |readiness| {
                let (gap, status) = match kind {
                    ClObjectKind::BeaconBlock => (NOT_APPLICABLE, NOT_APPLICABLE),
                    ClObjectKind::ExecutionPayloadEnvelope => (NOT_EXPOSED, "not_observed"),
                };
                missing(readiness, "imported", NOT_EXPOSED);
                missing(readiness, "payload_available", gap);
                missing(readiness, "execution_validated", gap);
                readiness.str("execution_status", status);
            });
        });

        if !attempt.local {
            return;
        }
        let Some(at) = self.publication_of(attempt.message) else { return };
        self.publications[at].validated = Some(attempt);
        let unsent =
            |outcome, reason| Published { outcome, reason, terminal: finished, gap: NOT_REACHED };
        let closed = match attempt.outcome {
            ClOutcome::Duplicate => unsent("duplicate_suppressed", "duplicate"),
            ClOutcome::Rejected => unsent("failed", "invalid"),
            // The fan-out returns no result: a refusal or the timeout closes it.
            _ => return,
        };
        self.close_publication(at, closed, out);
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
        let unobserved = Published {
            outcome: "not_observed",
            reason: "timeout",
            terminal: now,
            gap: NOT_EXPOSED,
        };
        self.close_publication(0, unobserved, out);
    }

    fn close_publication(&mut self, at: usize, published: Published, out: &mut Outbox) {
        let Some(publication) = self.publications.remove(at) else { return };
        let Publication { kind, message, handoff, validated } = publication;
        let identity = validated.and_then(|attempt| attempt.object);
        let id = format!("publication-{}", self.published);
        self.published += 1;

        let error = (published.outcome != "duplicate_suppressed").then_some(published.reason);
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
            // An originator names a duty record, and none is exported.
            data.str("eth.cl.role", "api_submission");
            data.map("eth.cl.origin", |origin| origin.str("basis", "unknown"));
            process.time(data, "eth.cl.handoff", handoff);
            missing(data, "eth.cl.invoked", published.gap);
            missing(data, "eth.cl.returned", published.gap);
            process.time(data, "eth.cl.terminal", published.terminal);
            data.str("eth.cl.outcome", published.outcome);
            data.str("eth.cl.reason", published.reason);
        });
    }
}
