use std::{
    collections::BTreeMap,
    sync::{Once, mpsc},
    time::{Duration, Instant},
};

use silver_beacon_state_data::{BeaconStateOwner, SpecConfig};
use silver_common::{
    AggregatePublicationOutcome, ClAttempt, ClObject, ClObjectKind, ClOutcome, GossipCategory,
    GossipTopic, IngestionTime, MessageId, Nanos, PqAggregateSample, PqAggregateVerdict,
    PqAggregateVote, PqMeasurement, PqMeasurementCounters, PqMergeFailure, PqPooled, PqTarget,
    PqVoteSlots, RefusalCode, WoofAggregateId, WoofMeasurement,
};
use silver_config::{Config, Overrides};
use silver_httpcore::{Readiness, TokenRange};

use super::{
    Batch, Event, FLUSH_RECORDS, MAX_ATTEMPTS, OtelEnvironment, Sent, Telemetry,
    cl::PUBLICATIONS_MAX,
    otlp::{
        Malformed,
        decoded::{Any, fields, key_values},
    },
    receipts::{KEYS_MAX, Observed, Receipts, WINDOW_SLOTS},
    resource_attribute, uuid_v4,
};
use crate::grpc::{
    CallError,
    tests::{Peer, serve},
};

const SLOT: u64 = 40;
const COMMITTEE: u16 = 3;
const DATA_ROOT: [u8; 32] = [0xaa; 32];
const AGGREGATE: PqTarget =
    PqTarget::Aggregate { slot: SLOT, committee: COMMITTEE, data: 0xaaaa_aaaa };
const BLOCK: PqTarget = PqTarget::Block { slot: SLOT + 1 };

fn telemetry() -> Telemetry {
    // Nothing listens: the test sends nothing.
    telemetry_to("http://127.0.0.1:9")
}

fn telemetry_to(endpoint: &str) -> Telemetry {
    exporting(&format!("[telemetry]\nevents = [\"pq\"]\nendpoint = \"{endpoint}\""))
}

/// Counters default to the node's own files.
fn exporting(config: &str) -> Telemetry {
    static COUNTERS: Once = Once::new();
    COUNTERS.call_once(|| {
        let base = std::env::temp_dir().join(format!("silver-telemetry-{}", std::process::id()));
        PqMeasurementCounters::init_with_base(base, "silver").unwrap();
    });
    let environment = OtelEnvironment {
        resource_attributes: "eth.node.id=node-1,service.name=silver-bn".to_owned(),
    };
    Telemetry::new(
        &Config::from_toml(config, Overrides::default()).unwrap(),
        &environment,
        "0123abc",
        4,
        &SpecConfig::mainnet(),
        BeaconStateOwner::published_empty_test(0).reader(),
        TokenRange::new(0, Telemetry::SOCKETS),
    )
    .unwrap()
}

struct Record {
    name: String,
    attributes: BTreeMap<String, Any>,
}

impl Record {
    fn cl(&self, field: &str) -> &Any {
        let key = format!("eth.cl.{field}");
        self.attributes.get(&key).unwrap_or_else(|| panic!("{} has no {key}", self.name))
    }

    fn data(&self, field: &str) -> &Any {
        let key = format!("pq.{field}");
        self.attributes.get(&key).unwrap_or_else(|| panic!("{} has no {key}", self.name))
    }

    fn has(&self, field: &str) -> bool {
        self.attributes.contains_key(&format!("pq.{field}"))
    }
}

fn records(telemetry: &Telemetry) -> Vec<Record> {
    fields(&telemetry.outbox.queue.records)
        .into_iter()
        .map(|(_, record)| {
            let name = fields(record).into_iter().find(|(field, _)| *field == 12).unwrap().1;
            Record {
                name: String::from_utf8(name.to_vec()).unwrap(),
                attributes: key_values(record, 6),
            }
        })
        .collect()
}

fn sample(local: bool, now: IngestionTime) -> PqAggregateSample {
    // Eight members, all signing.
    let mut vote = PqAggregateVote::new(SLOT, DATA_ROOT, 1000, &[0xff, 0x01]).unwrap();
    vote.committee = Some(COMMITTEE);
    vote.committee_len = Some(8);
    PqAggregateSample {
        message: MessageId { id: [7; 20] },
        fork_digest: [0x01, 0x02, 0x03, 0x04],
        local,
        verdict: PqAggregateVerdict::Accepted,
        ssz_len: 1500,
        started: Some(now),
        finished: now,
        closed: now,
        proof_verify: Some(Nanos::from_millis(5)),
        pooled: PqPooled::Stored,
        vote: Some(vote),
    }
}

fn merge_sent(request_id: u64, target: PqTarget, proofs: u16, now: IngestionTime) -> PqMeasurement {
    PqMeasurement::MergeSent {
        request_id,
        target,
        queued: now,
        proofs,
        signatures: 8,
        data: 1,
        vote_slots: PqVoteSlots::of([SLOT - 1, SLOT].into_iter()),
        extends: proofs > 0,
    }
}

fn settled(request_id: u64, failure: Option<PqMergeFailure>, now: IngestionTime) -> PqMeasurement {
    PqMeasurement::MergeSettled { request_id, settled: now, claims: 8, proof_len: 900, failure }
}

const AGGREGATE_TARGET: PqMeasurement = PqMeasurement::AggregateTarget {
    slot: SLOT,
    committee: COMMITTEE,
    data: 0xaaaa_aaaa,
    committee_len: 8,
    committees_per_slot: 2,
};

#[test]
fn a_committee_proof_runs_from_admission_to_completion() {
    let mut telemetry = telemetry();
    let now = IngestionTime::now();
    let proved = |request_id| PqMeasurement::Proved { request_id, started: now, finished: now };
    let refused = PqMergeFailure::ProverRefused { code: RefusalCode::InvalidInput };
    let measurements = [
        AGGREGATE_TARGET,
        merge_sent(1, AGGREGATE, 0, now),
        proved(1),
        settled(1, None, now),
        merge_sent(2, AGGREGATE, 1, now),
        settled(2, Some(PqMergeFailure::NoAnswer), now),
        merge_sent(3, AGGREGATE, 1, now),
        proved(3),
        settled(3, Some(refused), now),
    ];
    measurements.into_iter().for_each(|measurement| telemetry.on_measurement(measurement));

    let records = records(&telemetry);
    let names: Vec<_> = records.iter().map(|record| record.name.as_str()).collect();
    assert_eq!(names, [
        "pq.context",
        "pq.operation_admitted",
        "pq.operation_completed",
        "pq.operation_admitted",
        "pq.operation_completed",
        "pq.operation_admitted",
        "pq.operation_completed",
    ]);
    for (seq, record) in records.iter().enumerate() {
        assert_eq!(record.attributes["eth.telemetry.event_seq"], Any::Int(seq as u64));
        assert_eq!(record.attributes["eth.telemetry.schema_version"].str(), "eth.telemetry/0.6");
    }

    let from_signatures = records[1].data("workload");
    assert_eq!(from_signatures.get("kind").str(), "committee");
    assert_eq!(*from_signatures.get("signatures"), Any::Int(8));
    assert_eq!(*from_signatures.get("committees_per_slot"), Any::Int(2));
    assert_eq!(*from_signatures.get("committee_members"), Any::Int(8));
    let duty = records[1].data("duty");
    assert_eq!(duty.get("id").str(), "committee-40-3");
    assert_eq!(records[2].data("workload"), from_signatures);
    assert_eq!(records[2].data("outcome").str(), "success");
    assert_eq!(records[2].data("started").get("process_id"), duty.get("process_id"));
    assert_eq!(records[2].data("ready_kind").str(), "committee");

    let merge = records[3].data("workload");
    assert_eq!(merge.get("kind").str(), "merge");
    assert_eq!(*merge.get("attempt_index"), Any::Int(1));
    assert_eq!(*merge.get("input_messages"), Any::Int(1));
    assert_eq!(*merge.get("vote_slots"), Any::List(vec![Any::Int(SLOT - 1), Any::Int(SLOT)]));
    assert_eq!(merge.get("baseline").get("id").str(), "operation-1");
    assert_eq!(records[4].data("outcome").str(), "failed");
    assert_eq!(records[4].data("started").get("missing").str(), "not_reached");
    assert_eq!(records[4].attributes["error.type"].str(), "other");
    assert!(!records[4].has("ready_kind"));

    // The refused call may have ended before the backend ran.
    let refused = &records[6];
    assert_eq!(refused.data("outcome").str(), "failed");
    for backend in ["started", "backend_finished"] {
        assert_eq!(refused.data(backend).get("missing").str(), "not_exposed");
    }
}

#[test]
fn a_sent_local_aggregate_is_published_and_duties_are_not_exported() {
    let mut telemetry = telemetry();
    let now = IngestionTime::now();
    let message = MessageId { id: [7; 20] };
    let refused = PqAggregateSample {
        verdict: PqAggregateVerdict::Rejected,
        pooled: PqPooled::NotReached,
        ..sample(true, now)
    };
    let measurements = [
        PqMeasurement::AggregateDuty {
            slot: SLOT,
            committee: COMMITTEE,
            known: now,
            due: Nanos::from_secs(500),
            collect_until: Nanos::from_secs(499),
            committee_len: 8,
            committees_per_slot: 2,
        },
        AGGREGATE_TARGET,
        PqMeasurement::ProofRead { target: AGGREGATE, at: now },
        PqMeasurement::Aggregate(sample(true, now)),
        PqMeasurement::LocalSent {
            topic: GossipTopic::BeaconAggregateAndProof,
            message,
            fork_digest: [0x01, 0x02, 0x03, 0x04],
            requested: now,
            returned: now,
        },
        PqMeasurement::Aggregate(refused),
        PqMeasurement::AggregateDutyExpired {
            slot: SLOT,
            committee: COMMITTEE,
            at: now,
            cutoff: Nanos::from_secs(500),
        },
        PqMeasurement::BlockDuty { block_slot: SLOT + 1, known: now },
        PqMeasurement::LocalSubmitted {
            kind: ClObjectKind::BeaconBlock,
            message,
            slot: SLOT + 1,
            handoff: now,
        },
        PqMeasurement::LocalRefused { message, at: now },
        PqMeasurement::BlockDutyExpired {
            block_slot: SLOT + 1,
            at: now,
            cutoff: Nanos::from_secs(500),
        },
    ];
    measurements.into_iter().for_each(|measurement| telemetry.on_measurement(measurement));

    let [context, published] = &records(&telemetry)[..] else { panic!("one publication") };
    let transport = context.data("aggregate_transports").get("gossipsub");
    assert_eq!(transport.get("identity_rule").str(), "gossipsub");
    assert_eq!(transport.get("incomplete_receive").get("coverage").str(), "not_applicable");
    let publish = transport.get("publish");
    assert!(publish.get("code_location").str().starts_with("Invocation-only coverage"));
    assert_eq!(publish.get("acceptance").str(), "origin_admission");
    assert!(publish.get("origin_dispatch").str().starts_with("not exposed"));

    assert_eq!(published.name, "pq.aggregate_publication");
    assert_eq!(published.data("publication").get("id").str(), "publication-0");
    assert_eq!(published.data("metadata_status").str(), "decoded");
    assert_eq!(*published.data("sizes").get("ssz_bytes"), Any::Int(1500));
    assert!(!published.has("handoff") && !published.has("recipient_count"));
    let result = published.data("result");
    let fields = ["stage", "outcome", "reason"].map(|field| result.get(field).str());
    assert_eq!(fields, ["network", "accepted", "none"]);
    assert_eq!(result.get("at"), published.data("closed").get("at"));
    assert_eq!(published.data("invoked").get("unix_ns").str(), now.real().0.to_string());
    assert_eq!(published.data("origin_dispatch").get("missing").str(), "not_exposed");
    assert_eq!(published.data("closed").get("cause").str(), "resolved");
    assert!(!published.attributes.contains_key("error.type"));
}

#[test]
fn woof_events_share_the_native_aggregate_identity() {
    let mut telemetry = exporting(
        "[seacast]\nwoof = true\n[telemetry]\nevents = [\"pq\"]\nendpoint = \"http://127.0.0.1:9\"",
    );
    let now = IngestionTime::now();
    let sample = sample(true, now);
    let id = WoofAggregateId { slot: SLOT, aggregator_index: 7, header_root: DATA_ROOT };
    let received = PqMeasurement::Woof(WoofMeasurement::Received {
        id,
        fork_digest: sample.fork_digest,
        at: now,
    });
    telemetry.on_measurement(received);
    telemetry.on_measurement(received);
    telemetry.on_measurement(PqMeasurement::Aggregate(sample));
    for outcome in [AggregatePublicationOutcome::Failed, AggregatePublicationOutcome::Accepted] {
        telemetry.on_measurement(PqMeasurement::Woof(WoofMeasurement::Published {
            id,
            message: sample.message,
            fork_digest: sample.fork_digest,
            invoked: now,
            returned: now,
            outcome,
        }));
    }

    let [context, received, failed, accepted] = &records(&telemetry)[..] else {
        panic!("one receipt and two publication attempts");
    };
    let transport = context.data("aggregate_transports").get("waggle");
    assert_eq!(transport.get("identity_rule").str(), "woof-aggregate-id-v1");
    assert_eq!(transport.get("publish").get("acceptance").str(), "origin_admission");
    assert_eq!(received.name, "pq.aggregate_received");
    assert_eq!(received.data("tracking").get("id").str(), "tracking-0");
    assert_eq!(received.data("reconstruction_ready").get("missing").str(), "not_exposed");
    assert_eq!(received.data("received").get("unix_ns").str(), now.real().0.to_string());
    let message = received.data("message");
    assert_eq!(message.get("transport").str(), "waggle");
    assert_eq!(message.get("slot"), &Any::Int(SLOT));
    assert_eq!(message.get("aggregator_index"), &Any::Int(7));
    assert_eq!(message.get("woof_header_root").str(), format!("0x{}", hex::encode(DATA_ROOT)));
    for (publication, outcome) in [(failed, "failed"), (accepted, "accepted")] {
        assert_eq!(publication.name, "pq.aggregate_publication");
        assert_eq!(publication.data("message"), message);
        assert_eq!(publication.data("result").get("outcome").str(), outcome);
        assert_eq!(publication.data("metadata_status").str(), "decoded");
        assert_eq!(publication.data("sizes").get("ssz_bytes").get("missing").str(), "not_exposed");
        assert_eq!(publication.data("origin_dispatch").get("missing").str(), "not_exposed");
    }
}

#[test]
fn a_block_proof_merge_names_its_proposal() {
    let mut telemetry = telemetry();
    let now = IngestionTime::now();
    // No target is open yet: nothing to attribute the merge to.
    telemetry.on_measurement(merge_sent(1, BLOCK, 2, now));
    telemetry.on_measurement(settled(1, None, now));
    telemetry.on_measurement(PqMeasurement::BlockDuty { block_slot: SLOT + 1, known: now });
    telemetry.on_measurement(merge_sent(2, BLOCK, 2, now));
    telemetry.on_measurement(settled(2, Some(PqMergeFailure::TargetPruned), now));

    let records = records(&telemetry);
    let names: Vec<_> = records.iter().map(|record| record.name.as_str()).collect();
    assert_eq!(names[1..], ["pq.operation_admitted", "pq.operation_completed"]);
    let workload = records[1].data("workload");
    assert_eq!(workload.get("purpose").str(), "proposal_preparation");
    assert_eq!(*workload.get("proposal_slot"), Any::Int(SLOT + 1));
    assert_eq!(*workload.get("input_proofs"), Any::Int(2));
    assert_eq!(records[1].data("duty").get("id").str(), "proposal-41");
    assert_eq!(records[2].data("outcome").str(), "discarded_late");
    assert!(!records[2].attributes.contains_key("error.type"));
    // The prover ran, but its call was not seen.
    assert_eq!(records[2].data("started").get("missing").str(), "not_exposed");
}

#[test]
fn gossiped_aggregates_report_where_validation_ended() {
    let mut telemetry = telemetry();
    let now = IngestionTime::now();
    let stored = sample(false, now);
    let unwanted = PqAggregateSample { pooled: PqPooled::Unwanted, ..stored };
    let seen = PqAggregateSample {
        verdict: PqAggregateVerdict::AlreadySeen,
        pooled: PqPooled::NotReached,
        proof_verify: None,
        ..stored
    };
    let mut two_committees = stored.vote.unwrap();
    two_committees.committee = None;
    two_committees.committee_len = None;
    let prechecked = PqAggregateSample {
        verdict: PqAggregateVerdict::Rejected,
        started: None,
        proof_verify: None,
        pooled: PqPooled::NotReached,
        vote: Some(two_committees),
        ..stored
    };
    // A bitlist without its delimiter can pass the layout check and start
    // validation.
    let malformed = PqAggregateSample {
        verdict: PqAggregateVerdict::Rejected,
        pooled: PqPooled::NotReached,
        vote: None,
        ..stored
    };
    let received = PqMeasurement::Received {
        topic: GossipTopic::BeaconAggregateAndProof,
        message: stored.message,
        fork_digest: stored.fork_digest,
        at: now,
    };
    // A second delivery of the same ID in the window has no receipt.
    telemetry.on_measurement(received);
    telemetry.on_measurement(received);
    for sample in [stored, unwanted, seen, prechecked, malformed] {
        telemetry.on_measurement(PqMeasurement::Aggregate(sample));
    }

    let records = records(&telemetry);
    assert_eq!(records.len(), 1 + 1 + 5);
    let hooks = records[0].data("hooks");
    let receipt = records[0].data("aggregate_transports").get("gossipsub").get("receipt");
    assert!(receipt.get("code_location").str().starts_with("Controller::loop_body"));
    assert_eq!(receipt.get("decompression").str(), "before");
    assert_eq!(receipt.get("deduplication").str(), "before");
    for hook in ["validation_start", "usable"] {
        assert!(hooks.get(hook).str().starts_with("unavailable"), "{hook}");
    }

    let receipt = &records[1];
    assert_eq!(receipt.name, "pq.aggregate_received");
    assert_eq!(receipt.data("attempt").get("id").str(), "attempt-0");
    assert_eq!(receipt.data("received").get("unix_ns").str(), now.real().0.to_string());
    let message = receipt.data("message");
    assert_eq!(message.get("transport").str(), "gossipsub");
    assert_eq!(message.get("gossip_message_id").str(), format!("0x{}", "07".repeat(20)));
    // The first attempt is the receipt's; the later ones carry it.
    let processed = |at: usize| {
        let processed = &records[at + 2];
        assert_eq!(processed.name, "pq.aggregate_processed");
        assert_eq!(processed.data("receipt_attempt").get("id").str(), "attempt-0");
        assert_eq!(processed.data("admission").get("outcome").str(), "unknown");
        assert_eq!(processed.data("closed").get("cause").str(), "resolved");
        assert_eq!(processed.data("attempt").get("id").str(), format!("attempt-{at}"));
        processed
    };
    let outcome = |record: &Record| {
        ["outcome", "pool_outcome", "reason", "decision_stage", "metadata_status"]
            .map(|field| record.data(field).str().to_owned())
    };

    let stored = processed(0);
    assert_eq!(outcome(stored), ["accepted", "inserted", "none", "validation", "decoded"]);
    // The start precedes the gates, and the store is of a merge input.
    for unavailable in ["submitted", "started", "usable"] {
        assert_eq!(stored.data(unavailable).get("missing").str(), "not_exposed");
    }
    assert!(stored.data("finished").get("unix_ns").str().len() == 19);
    assert_eq!(stored.data("proof_verify_ns").str(), "5000000");
    assert_eq!(*stored.data("vote").get("committee").get("members"), Any::Int(8));
    assert_eq!(*stored.data("sizes").get("proof_bytes"), Any::Int(1000));
    assert!(!stored.attributes.contains_key("error.type"));

    let unwanted = processed(1);
    assert_eq!(outcome(unwanted), ["accepted", "not_applicable", "none", "validation", "decoded"]);
    assert_eq!(unwanted.data("usable").get("missing").str(), "not_applicable");

    let seen = processed(2);
    assert_eq!(outcome(seen), ["ignored", "not_applicable", "other", "validation", "decoded"]);
    assert_eq!(seen.data("usable").get("missing").str(), "not_reached");
    assert!(!seen.attributes.contains_key("error.type"));

    let prechecked = processed(3);
    assert_eq!(outcome(prechecked), [
        "rejected",
        "not_applicable",
        "invalid",
        "precheck",
        "decoded"
    ]);
    let vote = prechecked.data("vote");
    assert_eq!(vote.get("committee_index").get("missing").str(), "invalid_committee_bits");
    assert_eq!(vote.get("committee").get("missing").str(), "not_checked");
    assert_eq!(prechecked.data("finished").get("missing").str(), "not_reached");
    assert_eq!(prechecked.attributes["error.type"].str(), "invalid");

    let malformed = processed(4);
    assert_eq!(outcome(malformed), [
        "rejected",
        "not_applicable",
        "decode_error",
        "decode",
        "malformed"
    ]);
    assert_eq!(malformed.data("started").get("missing").str(), "not_reached");
    assert!(!malformed.has("vote") && !malformed.has("sizes") && !malformed.has("proof_verify_ns"));
}

fn cl_telemetry() -> Telemetry {
    exporting("[telemetry]\nevents = [\"cl\"]\nendpoint = \"http://127.0.0.1:9\"")
}

fn cl_object(kind: ClObjectKind, slot: u64) -> ClObject {
    let envelope = kind == ClObjectKind::ExecutionPayloadEnvelope;
    ClObject {
        kind,
        slot,
        beacon_block_root: Some([slot as u8; 32]),
        index: if envelope { u64::MAX } else { 7 },
        execution_block_hash: envelope.then_some([0xee; 32]),
    }
}

/// The message id is the slot's, doubled for an envelope.
fn cl_attempt(object: ClObject, local: bool, outcome: ClOutcome, now: IngestionTime) -> ClAttempt {
    let envelope = object.kind == ClObjectKind::ExecutionPayloadEnvelope;
    ClAttempt {
        kind: object.kind,
        message: MessageId { id: [object.slot as u8 * if envelope { 2 } else { 1 }; 20] },
        fork_digest: [0x01, 0x02, 0x03, 0x04],
        local,
        started: now,
        finished: now,
        relayed: None,
        outcome,
        object: Some(object),
    }
}

#[test]
fn a_relayed_block_failing_its_transition_is_an_import_stage() {
    let mut telemetry = cl_telemetry();
    let now = IngestionTime::now();
    let block = cl_object(ClObjectKind::BeaconBlock, SLOT);
    let accepted = cl_attempt(block, false, ClOutcome::Accepted, now);
    let received = PqMeasurement::Received {
        topic: GossipTopic::BeaconBlock,
        message: accepted.message,
        fork_digest: accepted.fork_digest,
        at: now,
    };
    telemetry.on_measurement(received);
    telemetry.on_measurement(received);
    let malformed = ClAttempt {
        object: None,
        ..cl_attempt(
            cl_object(ClObjectKind::BeaconBlock, SLOT + 1),
            false,
            ClOutcome::Rejected,
            now,
        )
    };
    telemetry.on_measurement(PqMeasurement::Object(accepted));
    telemetry.on_measurement(PqMeasurement::Object(malformed));
    let relay = IngestionTime::from_real_at(Nanos(now.real().0 - 1_000), now);
    let failed_import = ClAttempt {
        started: IngestionTime::from_real_at(Nanos(now.real().0 - 2_000), now),
        relayed: Some(relay),
        ..cl_attempt(
            cl_object(ClObjectKind::BeaconBlock, SLOT + 2),
            false,
            ClOutcome::Rejected,
            now,
        )
    };
    telemetry.on_measurement(PqMeasurement::Object(failed_import));
    telemetry.on_measurement(PqMeasurement::BlockImported { object: block, at: now });

    let records = records(&telemetry);
    let names: Vec<_> = records.iter().map(|record| &record.name[b"eth.cl.".len()..]).collect();
    assert_eq!(names, [
        "context",
        "object_received",
        "object_processed",
        "object_processed",
        "object_processed",
        "object_stage",
        "object_stage",
    ]);
    for record in &records {
        assert_eq!(record.attributes["eth.telemetry.context_id"].str(), "cl-0");
    }
    let Any::List(coverage) = records[0].cl("coverage") else { panic!("no list") };
    let statuses = |kind: usize| {
        let hooks = coverage[kind].get("hooks");
        [
            "handoff",
            "network_result",
            "receipt",
            "decode",
            "validation",
            "import",
            "payload_available",
            "execution_validation",
        ]
        .map(|hook| hooks.get(hook).get("status").str())
    };
    assert_eq!(statuses(0), [
        "available",
        "available",
        "available",
        "not_applicable",
        "available",
        "available",
        "not_applicable",
        "not_applicable",
    ]);
    assert_eq!(statuses(1), [
        "available",
        "available",
        "available",
        "not_applicable",
        "not_exposed",
        "not_exposed",
        "not_exposed",
        "not_exposed",
    ]);
    assert_eq!(coverage[1].get("publication_roles"), coverage[0].get("publication_roles"));
    let Any::List(sources) = coverage[1].get("receive_sources") else { panic!("no list") };
    assert_eq!(sources.iter().map(Any::str).collect::<Vec<_>>(), ["gossip"]);
    let positions = ["decompression", "deduplication", "validation_queue"];
    let after =
        |kind: usize| positions.map(|at| coverage[kind].get(&format!("receipt_after_{at}")).str());
    assert_eq!(after(0), ["yes", "yes", "no"]);
    assert_eq!(after(1), ["yes", "yes", "no"]);
    let validation = coverage[0].get("hooks").get("validation").get("description").str();
    assert!(
        validation.contains("Deferred retries, RPC and replay processing are not instrumented")
    );

    let receipt = &records[1];
    let topic = "/eth2/01020304/beacon_block/ssz_snappy";
    assert_eq!(receipt.cl("receipt").get("id").str(), "receipt-0");
    assert_eq!(receipt.cl("source").str(), "gossip");
    assert_eq!(receipt.cl("message").get("topic").str(), topic);
    assert_eq!(receipt.cl("received").get("unix_ns").str(), now.real().0.to_string());

    let processed = &records[2];
    assert_eq!(processed.cl("message").get("topic").str(), topic);
    assert_eq!(processed.cl("outcome").str(), "accepted");
    assert_eq!(*processed.cl("object").get("proposer_index"), Any::Int(7));
    assert_eq!(processed.cl("receipt"), receipt.cl("receipt"));
    assert_eq!(processed.cl("submitted").get("missing").str(), "not_exposed");
    assert_eq!(processed.cl("admission").get("outcome").str(), "unknown");
    for decode in ["decode_started", "decode_finished"] {
        assert_eq!(processed.cl(decode).get("missing").str(), "not_applicable");
    }
    // Unrelayed, the acceptance is read after the import.
    assert_eq!(processed.cl("validation_finished").get("missing").str(), "not_exposed");
    assert_eq!(processed.cl("closed").get("cause").str(), "resolved");
    let gaps = processed.cl("readiness_gaps");
    assert!(!gaps.has("import"));
    assert_eq!(gaps.get("execution").str(), "not_applicable");

    let undecoded = &records[3];
    assert_eq!(undecoded.cl("receipt").get("missing").str(), "not_exposed");
    assert_eq!(undecoded.cl("outcome").str(), "rejected");
    assert_eq!(undecoded.cl("object").get("missing").str(), "not_decoded");
    assert_eq!(undecoded.cl("validation_finished"), undecoded.cl("closed").get("at"));
    assert!(!undecoded.cl("readiness_gaps").has("import"));
    assert_eq!(undecoded.attributes["error.type"].str(), "invalid");

    // The relay accepted it, so the transition's reject is its import failing.
    let relayed = &records[4];
    assert_eq!((relayed.cl("outcome").str(), relayed.cl("reason").str()), ("accepted", "none"));
    let finished = relayed.cl("validation_finished").get("unix_ns").str();
    assert_eq!(finished, relay.real().0.to_string());
    assert_ne!(relayed.cl("validation_finished"), relayed.cl("closed").get("at"));
    assert!(!relayed.cl("readiness_gaps").has("import"));
    assert!(!relayed.attributes.contains_key("error.type"));

    let failed = &records[5];
    assert_eq!(failed.cl("related_attempt"), relayed.cl("attempt"));
    assert_eq!(failed.cl("related_receipt").get("missing").str(), "not_exposed");
    let result = ["stage", "outcome", "reason"].map(|field| failed.cl(field).str());
    assert_eq!(result, ["import", "error", "other"]);
    assert_eq!(failed.cl("observed"), relayed.cl("closed").get("at"));
    assert_eq!(failed.attributes["error.type"].str(), "other");

    let imported = &records[6];
    let result = ["stage", "outcome", "reason"].map(|field| imported.cl(field).str());
    assert_eq!(result, ["import", "success", "none"]);
    assert_eq!(imported.cl("object"), processed.cl("object"));
    for unowned in ["message", "related_receipt", "related_attempt"] {
        assert_eq!(imported.cl(unowned).get("missing").str(), "not_exposed");
    }
    assert!(!imported.attributes.contains_key("error.type"));
}

#[test]
fn a_local_block_publication_ends_by_its_fan_out_refusal_or_timeout() {
    let mut telemetry = cl_telemetry();
    let now = IngestionTime::now();
    let two_slots = Nanos::from_secs(2 * 12);
    let two_slots_ago = IngestionTime::from_real_at(Nanos(now.real().0 - two_slots.0), now);
    let block =
        |slot, outcome| cl_attempt(cl_object(ClObjectKind::BeaconBlock, slot), true, outcome, now);
    let submitted = |attempt: &ClAttempt, handoff| PqMeasurement::LocalSubmitted {
        kind: attempt.kind,
        message: attempt.message,
        slot: attempt.object.unwrap().slot,
        handoff,
    };
    let sent = |attempt: &ClAttempt| PqMeasurement::LocalSent {
        topic: GossipTopic::BeaconBlock,
        message: attempt.message,
        fork_digest: attempt.fork_digest,
        requested: now,
        returned: now,
    };
    let unanswered = block(SLOT, ClOutcome::Ignored);
    let accepted = block(SLOT + 1, ClOutcome::Accepted);
    let rejected = block(SLOT + 2, ClOutcome::Rejected);
    let known = block(SLOT + 3, ClOutcome::Duplicate);
    let ignored = block(SLOT + 4, ClOutcome::Ignored);
    // Sent on its gossip checks: its reject is its import failing.
    let failed_import = ClAttempt { relayed: Some(now), ..block(SLOT + 5, ClOutcome::Rejected) };
    let sent_first = block(SLOT + 6, ClOutcome::Accepted);

    // A proposer duty of the slot does not make the node the originator.
    telemetry.on_measurement(PqMeasurement::BlockDuty { block_slot: SLOT, known: now });
    telemetry.on_measurement(submitted(&unanswered, two_slots_ago));
    telemetry.on_measurement(PqMeasurement::Object(unanswered));
    for attempt in [&accepted, &rejected, &known, &ignored, &failed_import] {
        telemetry.on_measurement(submitted(attempt, now));
        telemetry.on_measurement(PqMeasurement::Object(*attempt));
    }
    telemetry.on_measurement(sent(&accepted));
    telemetry.on_measurement(sent(&failed_import));
    // The fan-out may return before the validation is measured.
    telemetry.on_measurement(submitted(&sent_first, now));
    telemetry.on_measurement(sent(&sent_first));
    telemetry.on_measurement(PqMeasurement::Object(sent_first));
    telemetry.on_measurement(PqMeasurement::LocalRefused { message: ignored.message, at: now });
    telemetry.cl.as_mut().expect("cl is selected").spin(&mut telemetry.outbox);

    let records = records(&telemetry);
    let published: Vec<_> =
        records.iter().filter(|record| record.name == "eth.cl.object_publication").collect();
    let outcomes: Vec<_> = published
        .iter()
        .map(|record| {
            let result = record.cl("result");
            let stage = if result.has("stage") { result.get("stage").str() } else { "" };
            let cause = record.cl("closed").get("cause").str();
            (record.cl("role").str(), result.get("outcome").str(), stage, cause)
        })
        .collect();
    assert_eq!(outcomes, [
        ("api_submission", "failed", "local", "resolved"),
        ("api_submission", "duplicate_suppressed", "local", "resolved"),
        ("api_submission", "accepted", "network", "resolved"),
        ("api_submission", "accepted", "network", "resolved"),
        ("api_submission", "accepted", "network", "resolved"),
        ("api_submission", "failed", "local", "resolved"),
        ("api_submission", "unknown", "", "expired"),
    ]);

    let rejected = published[0];
    assert_eq!(rejected.cl("result").get("reason").str(), "invalid");
    assert_eq!(rejected.cl("invoked").get("missing").str(), "not_reached");
    assert_eq!(rejected.attributes["error.type"].str(), "invalid");
    assert!(!published[1].attributes.contains_key("error.type"));

    for accepted in &published[2..5] {
        assert_eq!(accepted.cl("result").get("reason").str(), "none");
        assert_eq!(accepted.cl("result").get("at"), accepted.cl("closed").get("at"));
        assert_eq!(accepted.cl("invoked").get("unix_ns").str(), now.real().0.to_string());
        assert!(!accepted.attributes.contains_key("error.type"));
    }
    let sent_first = published[4];
    let root = format!("0x{}", "2e".repeat(32));
    assert_eq!(sent_first.cl("object").get("beacon_block_root").str(), root);
    let topic = "/eth2/01020304/beacon_block/ssz_snappy";
    assert_eq!(sent_first.cl("message").get("topic").str(), topic);

    let block = published[6];
    assert_eq!(block.cl("origin").get("basis").str(), "unknown");
    assert_eq!(block.cl("object").get("beacon_block_root").str(), format!("0x{}", "28".repeat(32)));
    assert_eq!(block.cl("invoked").get("missing").str(), "not_exposed");
    assert!(!block.attributes.contains_key("error.type"));
    assert!(records.iter().all(|record| record.name != "eth.cl.object_received"));
}

#[test]
fn an_envelope_has_a_receipt_and_a_publication_but_no_validation() {
    let mut telemetry = cl_telemetry();
    let now = IngestionTime::now();
    let envelope = |slot, local, outcome| {
        cl_attempt(cl_object(ClObjectKind::ExecutionPayloadEnvelope, slot), local, outcome, now)
    };
    let gossiped = envelope(SLOT, false, ClOutcome::Ignored);
    telemetry.on_measurement(PqMeasurement::Received {
        topic: GossipTopic::ExecutionPayload,
        message: gossiped.message,
        fork_digest: gossiped.fork_digest,
        at: now,
    });
    telemetry.on_measurement(PqMeasurement::Object(gossiped));

    let sent = envelope(SLOT + 1, true, ClOutcome::Accepted);
    let parked = envelope(SLOT + 2, true, ClOutcome::Ignored);
    for attempt in [&sent, &parked] {
        telemetry.on_measurement(PqMeasurement::LocalSubmitted {
            kind: attempt.kind,
            message: attempt.message,
            slot: attempt.object.unwrap().slot,
            handoff: now,
        });
        telemetry.on_measurement(PqMeasurement::Object(*attempt));
    }
    telemetry.on_measurement(PqMeasurement::LocalSent {
        topic: GossipTopic::ExecutionPayload,
        message: sent.message,
        fork_digest: sent.fork_digest,
        requested: now,
        returned: now,
    });
    telemetry.on_measurement(PqMeasurement::LocalRefused { message: parked.message, at: now });

    let records = records(&telemetry);
    let names: Vec<_> = records.iter().map(|record| &record.name[b"eth.cl.".len()..]).collect();
    assert_eq!(names, ["context", "object_received", "object_publication", "object_publication"]);

    let topic = "/eth2/01020304/execution_payload/ssz_snappy";
    let receipt = &records[1];
    assert_eq!(receipt.cl("object_kind").str(), "execution_payload_envelope");
    assert_eq!(receipt.cl("message").get("topic").str(), topic);
    assert_eq!(receipt.cl("received").get("unix_ns").str(), now.real().0.to_string());

    let sent = &records[2];
    let result = ["outcome", "stage", "reason"].map(|field| sent.cl("result").get(field).str());
    assert_eq!(result, ["accepted", "network", "none"]);
    assert_eq!(sent.cl("message").get("topic").str(), topic);
    assert_eq!(sent.cl("handoff").get("unix_ns").str(), now.real().0.to_string());
    let hash = format!("0x{}", "ee".repeat(32));
    assert_eq!(sent.cl("object").get("execution_block_hash").str(), hash);

    let parked = &records[3];
    let result = ["outcome", "stage", "reason"].map(|field| parked.cl("result").get(field).str());
    assert_eq!(result, ["failed", "local", "other"]);
    assert_eq!(parked.cl("invoked").get("missing").str(), "not_reached");
}

/// One more than the exporter holds evicts the oldest.
#[test]
fn a_publication_without_its_validation_is_still_exported() {
    let mut telemetry = cl_telemetry();
    let now = IngestionTime::now();
    for slot in 0..=PUBLICATIONS_MAX as u64 {
        telemetry.on_measurement(PqMeasurement::LocalSubmitted {
            kind: ClObjectKind::BeaconBlock,
            message: MessageId { id: [slot as u8; 20] },
            slot,
            handoff: now,
        });
    }

    let records = records(&telemetry);
    let names: Vec<_> = records.iter().map(|record| record.name.as_str()).collect();
    assert_eq!(names, ["eth.cl.context", "eth.cl.object_publication"]);

    let published = &records[1];
    assert_eq!(published.cl("result").get("outcome").str(), "unknown");
    assert_eq!(published.cl("closed").get("cause").str(), "expired");
    assert!(!published.attributes.contains_key("error.type"));
    for unobserved in ["object", "message", "invoked"] {
        assert_eq!(published.cl(unobserved).get("missing").str(), "not_exposed");
    }
}

#[test]
fn spin_exports_an_unanswered_publication_after_two_slots() {
    let now = IngestionTime::now();
    let mainnet_slots = |slots: u64| {
        let elapsed = Nanos::from_secs(12 * slots);
        IngestionTime::from_real_at(Nanos(now.real().0 - elapsed.0), now)
    };
    for (handoff, exported) in [
        (now, vec!["eth.cl.context"]),
        (mainnet_slots(2), vec!["eth.cl.context", "eth.cl.object_publication"]),
    ] {
        let mut telemetry = cl_telemetry();
        telemetry.on_measurement(PqMeasurement::LocalSubmitted {
            kind: ClObjectKind::BeaconBlock,
            message: MessageId { id: [1; 20] },
            slot: SLOT,
            handoff,
        });
        telemetry.cl.as_mut().expect("cl is selected").spin(&mut telemetry.outbox);

        let records = records(&telemetry);
        let names: Vec<_> = records.iter().map(|record| record.name.as_str()).collect();
        assert_eq!(names, exported);
        if let Some(published) = records.get(1) {
            assert_eq!(published.cl("result").get("outcome").str(), "unknown");
        }
    }
}

#[test]
fn a_full_receipt_window_loses_then_withholds_until_it_ends() {
    let now = IngestionTime::now();
    let slot_duration = Nanos::from_secs(12);
    let at = |slot: u64| IngestionTime::from_real_at(Nanos(slot * slot_duration.0), now);
    let id = |key: usize| {
        let mut id = [0; 20];
        id[..8].copy_from_slice(&key.to_le_bytes());
        MessageId { id }
    };
    let mut receipts = Receipts::new(Nanos(0), slot_duration);
    for key in 0..KEYS_MAX {
        assert!(matches!(receipts.observe(id(key), at(0), key as u64), Observed::New));
    }
    assert!(matches!(receipts.observe(id(0), at(1), 0), Observed::Known));
    assert!(matches!(receipts.observe(id(KEYS_MAX), at(10), 0), Observed::Lost));
    // The first window retires, but the lost key's has not ended.
    let lost_until = 10 + WINDOW_SLOTS;
    assert!(matches!(receipts.observe(id(KEYS_MAX), at(WINDOW_SLOTS), 0), Observed::Withheld));
    assert!(matches!(receipts.observe(id(KEYS_MAX + 1), at(lost_until), 1), Observed::New));
    // A suppressed key stays withheld for its own window.
    assert!(matches!(receipts.observe(id(KEYS_MAX), at(lost_until), 2), Observed::Withheld));

    assert_eq!(receipts.bind(id(KEYS_MAX + 1)), Some((1, true)));
    assert_eq!(receipts.bind(id(KEYS_MAX + 1)), Some((1, false)));
    assert_eq!(receipts.bind(id(KEYS_MAX)), None);
}

#[test]
fn the_request_frames_one_resource_and_scope() {
    let telemetry = telemetry();
    let mut request = Vec::new();
    telemetry.outbox.queue.write_request(&mut request, &telemetry.resource, &telemetry.scope);

    let [(1, resource_logs)] = fields(&request)[..] else { panic!("one ResourceLogs") };
    let [(1, resource), (2, scope_logs)] = fields(resource_logs)[..] else {
        panic!("a resource, then one ScopeLogs")
    };
    let resource = key_values(resource, 1);
    assert_eq!(resource["eth.node.id"].str(), "node-1");
    assert_eq!(resource["service.name"].str(), "silver-bn");
    assert_eq!(resource["service.instance.id"].str().len(), 36);
    let [(1, scope), (2, context)] = fields(scope_logs)[..] else {
        panic!("a scope, then the context record")
    };
    assert_eq!(fields(scope)[0].1, b"silver.telemetry");
    let context = key_values(context, 6);
    assert_eq!(context["pq.client_commit"].str(), "0123abc");
    assert_eq!(context["pq.effective_prover_threads"], Any::Int(4));
    assert_eq!(context["pq.hooks"].get("validation_batching").str(), "individual");
}

/// One test owns these counters, so the deltas are its own.
#[test]
fn outcomes_account_for_calls_and_records() {
    let mut telemetry = telemetry();
    let errors = || PqMeasurementCounters::ExportErrors.get();
    let dropped = || PqMeasurementCounters::DroppedContext.get();
    let rejected = || PqMeasurementCounters::DroppedUnknown.get();
    let (errors_before, dropped_before, rejected_before) = (errors(), dropped(), rejected());
    let send = |telemetry: &mut Telemetry| {
        let batch = telemetry.outbox.take_due(Instant::now() + super::FLUSH_INTERVAL);
        let batch = batch.unwrap_or_else(|| {
            let mut batch = Batch::default();
            batch.per_event[0] = 1;
            batch
        });
        telemetry.sent = Some(Sent { batch, failures: 0, retry_at: None });
    };

    send(&mut telemetry);
    telemetry.on_outcome(Ok(Ok(0)));
    assert!(telemetry.sent.is_none());
    assert_eq!((errors(), dropped(), rejected()), (errors_before, dropped_before, rejected_before));

    // A partial success ends the batch, whatever it rejected. A batch of one
    // event names the event of its rejected record.
    send(&mut telemetry);
    telemetry.on_outcome(Ok(Ok(1)));
    assert!(telemetry.sent.is_none());
    assert_eq!((errors(), rejected()), (errors_before, rejected_before));
    assert_eq!(dropped(), dropped_before + 1);
    let dropped_before = dropped();

    // No other test drops duty schedules.
    let scheduled = || PqMeasurementCounters::DroppedDutyScheduled.get();
    let mixed = |telemetry: &mut Telemetry| {
        let mut batch = Batch::default();
        batch.per_event[Event::Context as usize] = 1;
        batch.per_event[Event::DutyScheduled as usize] = 2;
        telemetry.sent = Some(Sent { batch, failures: 0, retry_at: None });
    };
    mixed(&mut telemetry);
    telemetry.on_outcome(Ok(Ok(2)));
    assert_eq!((rejected(), dropped(), scheduled()), (rejected_before + 2, dropped_before, 0));
    mixed(&mut telemetry);
    telemetry.on_outcome(Ok(Ok(3)));
    assert_eq!((rejected(), dropped(), scheduled()), (rejected_before + 2, dropped_before + 1, 2));
    let dropped_before = dropped();

    // More rejected than sent is no acknowledgement.
    send(&mut telemetry);
    telemetry.on_outcome(Ok(Ok(2)));
    assert!(telemetry.sent.as_ref().is_some_and(|sent| sent.retry_at.is_some()));
    telemetry.on_outcome(Ok(Err(Malformed)));
    assert!(telemetry.sent.is_some());
    assert_eq!((errors(), dropped()), (errors_before + 2, dropped_before));
    telemetry.on_outcome(Err(CallError::Timeout));
    assert!(telemetry.sent.is_none(), "dropped after {MAX_ATTEMPTS} failed calls");
    assert_eq!((errors(), dropped()), (errors_before + 3, dropped_before + 1));

    // INVALID_ARGUMENT is final.
    send(&mut telemetry);
    telemetry.on_outcome(Err(CallError::Status(3)));
    assert!(telemetry.sent.is_none());
    assert_eq!((errors(), dropped()), (errors_before + 4, dropped_before + 2));

    send(&mut telemetry);
    telemetry.on_outcome(Err(CallError::Status(14)));
    assert!(telemetry.sent.is_some(), "UNAVAILABLE is retried");
}

#[test]
fn a_full_batch_is_exported_at_once_and_acknowledged() {
    let (received, request) = mpsc::channel();
    let (endpoint, server) = serve(move |listener| {
        let mut peer = Peer::accept(listener, &[]);
        let request = peer.request();
        peer.respond(request.stream, &[]);
        received.send(request).unwrap();
    });
    let mut telemetry = telemetry_to(&endpoint);
    let now = IngestionTime::now();
    for _ in 1..FLUSH_RECORDS {
        telemetry.on_measurement(PqMeasurement::Aggregate(sample(false, now)));
    }

    let mut readiness = Readiness::new(8);
    let give_up = Instant::now() + Duration::from_secs(10);
    let mut called = false;
    while !called || telemetry.sent.is_some() {
        readiness.wait(Duration::from_millis(5));
        telemetry.spin(readiness.events(), readiness.registry());
        called |= telemetry.sent.is_some();
        assert!(Instant::now() < give_up, "the batch was not acknowledged");
    }
    assert!(telemetry.outbox.queue.records.is_empty());

    let request = request.recv().unwrap();
    let path = "/opentelemetry.proto.collector.logs.v1.LogsService/Export";
    assert!(request.headers.contains(&(":path".to_owned(), path.to_owned())));
    let [(1, resource_logs)] = fields(&request.body[5..])[..] else { panic!("one ResourceLogs") };
    let scope_logs = fields(resource_logs)[1].1;
    let records = fields(scope_logs).into_iter().filter(|(field, _)| *field == 2).count();
    assert_eq!(records, FLUSH_RECORDS as usize);

    drop(telemetry);
    server.join().unwrap();
}

#[test]
fn the_traffic_context_declares_every_descriptor() {
    let config = "partial_columns = \"send_only\"\n[telemetry]\nevents = [\"bandwidth\"]\nendpoint \
                  = \"http://127.0.0.1:9\"";
    let mut telemetry = exporting(config);
    let readiness = Readiness::new(8);
    telemetry.spin(readiness.events(), readiness.registry());
    telemetry.spin(readiness.events(), readiness.registry());

    let [context] = &records(&telemetry)[..] else { panic!("one context, and no pq.context") };
    assert_eq!(context.name, "eth.cl.traffic_context");
    assert_eq!(context.attributes["eth.telemetry.context_id"].str(), "traffic-0");
    assert_eq!(context.attributes["eth.cl.traffic.slot_duration_ns"].str(), "12000000000");
    let Any::List(descriptors) = &context.attributes["eth.cl.traffic.descriptors"] else {
        panic!("a list of descriptors")
    };
    let declared: Vec<_> = descriptors
        .iter()
        .map(|descriptor| {
            (
                descriptor.get("id"),
                descriptor.get("category").str(),
                descriptor.get("representation").str(),
                descriptor.get("rx").get("status").str(),
                descriptor.get("tx").get("status").str(),
            )
        })
        .collect();
    assert_eq!(declared.len(), GossipCategory::ALL.len() + 2);
    // No direction is counted at the boundary the profile fixes.
    assert_eq!(
        declared[1],
        (&Any::Int(1), "aggregate", "complete_payload", "not_exposed", "not_exposed")
    );
    // The mainnet schedule of the test has no Gloas fork.
    assert_eq!(
        declared[3],
        (
            &Any::Int(3),
            "execution_payload_envelope",
            "complete_payload",
            "not_applicable",
            "not_applicable"
        )
    );
    assert_eq!(
        declared[7],
        (&Any::Int(7), "data_availability", "partial_metadata", "not_exposed", "not_exposed")
    );
    for direction in ["rx", "tx"] {
        for descriptor in [1, 7] {
            let hook = descriptors[descriptor].get(direction).get("hook").str();
            assert!(hook.starts_with("not exposed: "), "{hook}");
        }
    }
    let hook = descriptors[1].get("tx").get("hook").str();
    assert!(hook.contains("crates/network/src/p2p/quic/peer.rs"));
}

#[test]
fn resource_attributes_are_read_by_key() {
    let attributes = "service.name=bn, eth.node.id = host-7 ,k8s.pod=a=b";
    assert_eq!(resource_attribute(attributes, "eth.node.id"), Some("host-7"));
    assert_eq!(resource_attribute(attributes, "k8s.pod"), Some("a=b"));
    assert_eq!(resource_attribute(attributes, "node.id"), None);
    assert_eq!(resource_attribute("eth.node.id=", "eth.node.id"), None);
    assert_eq!(resource_attribute("", "eth.node.id"), None);
}

#[test]
fn process_ids_are_version_4_uuids() {
    let id = uuid_v4().unwrap();
    let groups: Vec<_> = id.split('-').map(str::len).collect();
    assert_eq!(groups, [8, 4, 4, 4, 12]);
    assert_eq!(&id[14..15], "4");
    assert!(matches!(&id[19..20], "8" | "9" | "a" | "b"));
    assert_ne!(id, uuid_v4().unwrap());
}
