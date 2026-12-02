use std::{
    collections::BTreeMap,
    sync::{Once, mpsc},
    time::{Duration, Instant},
};

use silver_beacon_state_data::{BeaconStateOwner, SpecConfig};
use silver_common::{
    ClAttempt, ClObject, ClObjectKind, ClOutcome, ClStage, ClStageResult, GossipCategory,
    GossipPayloadCopies, IngestionTime, MessageId, Nanos, PayloadValidationStatus,
    PqAggregateSample, PqAggregateVerdict, PqAggregateVote, PqMeasurement, PqMeasurementCounters,
    PqMergeFailure, PqPooled, PqTarget, PqVoteSlots,
};
use silver_config::{Config, Overrides};
use silver_httpcore::{Readiness, TokenRange};

use super::{
    Batch, Event, FLUSH_RECORDS, MAX_ATTEMPTS, OtelEnvironment, Sent, Telemetry,
    cl::{HELD_STAGES_MAX, PUBLICATIONS_MAX},
    otlp::{
        Malformed,
        decoded::{Any, fields, key_values},
    },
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
const HOUR: Duration = Duration::from_secs(3600);

fn telemetry() -> Telemetry {
    // Nothing listens: the test sends nothing.
    telemetry_to("http://127.0.0.1:9")
}

fn telemetry_to(endpoint: &str) -> Telemetry {
    exporting(&format!("[telemetry]\nevents = [\"pq\"]\nendpoint = \"{endpoint}\""), HOUR)
}

/// Counters default to the node's own files.
fn exporting(config: &str, metric_export_interval: Duration) -> Telemetry {
    static COUNTERS: Once = Once::new();
    COUNTERS.call_once(|| {
        let base = std::env::temp_dir().join(format!("silver-telemetry-{}", std::process::id()));
        PqMeasurementCounters::init_with_base(base, "silver").unwrap();
    });
    let environment = OtelEnvironment {
        resource_attributes: "eth.node.id=node-1,service.name=silver-bn".to_owned(),
        metric_export_interval,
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
        received: now,
        started: Some(now),
        finished: now,
        proof_verify: Some(Nanos::from_millis(5)),
        pooled: PqPooled::Stored { usable: now },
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
const DUE: Nanos = Nanos::from_secs(500);

fn committee_duty(committee: u16, now: IngestionTime) -> PqMeasurement {
    PqMeasurement::AggregateDuty {
        slot: SLOT,
        committee,
        known: now,
        due: DUE,
        collect_until: Nanos::from_secs(499),
        committee_len: 8,
        committees_per_slot: 2,
    }
}

/// The fan-out of the message `sample` names.
fn sent(now: IngestionTime) -> PqMeasurement {
    PqMeasurement::LocalSent { message: MessageId { id: [7; 20] }, requested: now, returned: now }
}

fn refused_aggregate(now: IngestionTime) -> PqMeasurement {
    PqMeasurement::Aggregate(PqAggregateSample {
        verdict: PqAggregateVerdict::Rejected,
        pooled: PqPooled::NotReached,
        ..sample(true, now)
    })
}

fn expired(committee: u16, now: IngestionTime) -> PqMeasurement {
    PqMeasurement::AggregateDutyExpired { slot: SLOT, committee, at: now, cutoff: DUE }
}

#[test]
fn a_committee_duty_runs_from_schedule_to_publication() {
    let mut telemetry = telemetry();
    let now = IngestionTime::now();
    let measurements = [
        committee_duty(COMMITTEE, now),
        AGGREGATE_TARGET,
        merge_sent(1, AGGREGATE, 0, now),
        PqMeasurement::Proved { request_id: 1, started: now, finished: now },
        settled(1, None, now),
        merge_sent(2, AGGREGATE, 1, now),
        settled(2, Some(PqMergeFailure::NoAnswer), now),
        PqMeasurement::ProofRead { target: AGGREGATE, at: now },
        PqMeasurement::Aggregate(sample(true, now)),
        sent(now),
    ];
    measurements.into_iter().for_each(|measurement| telemetry.on_measurement(measurement));

    let records = records(&telemetry);
    let names: Vec<_> = records.iter().map(|record| record.name.as_str()).collect();
    assert_eq!(names, [
        "pq.context",
        "pq.duty_scheduled",
        "pq.operation_admitted",
        "pq.operation_completed",
        "pq.operation_admitted",
        "pq.operation_completed",
        "pq.aggregate_published",
        "pq.duty_completed",
    ]);
    for (seq, record) in records.iter().enumerate() {
        assert_eq!(record.attributes["eth.telemetry.event_seq"], Any::Int(seq as u64));
        assert_eq!(record.attributes["eth.telemetry.schema_version"].str(), "eth.telemetry/0.4");
    }

    let duty = records[1].data("duty");
    assert_eq!(duty.get("id").str(), "committee-40-3");
    assert_eq!(*records[1].data("committee_members"), Any::Int(8));
    assert_eq!(*records[1].data("committees_per_slot"), Any::Int(2));

    let from_signatures = records[2].data("workload");
    assert_eq!(from_signatures.get("kind").str(), "committee");
    assert_eq!(*from_signatures.get("signatures"), Any::Int(8));
    assert_eq!(*from_signatures.get("committees_per_slot"), Any::Int(2));
    assert_eq!(records[3].data("workload"), from_signatures);
    assert_eq!(records[3].data("outcome").str(), "success");
    assert_eq!(records[3].data("started").get("process_id"), duty.get("process_id"));
    assert_eq!(records[3].data("ready_kind").str(), "committee");

    let merge = records[4].data("workload");
    assert_eq!(merge.get("kind").str(), "merge");
    assert_eq!(*merge.get("attempt_index"), Any::Int(1));
    assert_eq!(*merge.get("vote_slots"), Any::List(vec![Any::Int(SLOT - 1), Any::Int(SLOT)]));
    assert_eq!(merge.get("baseline").get("id").str(), "operation-1");
    assert_eq!(records[5].data("outcome").str(), "failed");
    assert_eq!(records[5].data("started").get("missing").str(), "not_reached");
    assert_eq!(records[5].attributes["error.type"].str(), "backend_error");
    assert!(!records[5].has("ready_kind"));

    let published = &records[6];
    let topic = "/eth2/01020304/beacon_aggregate_and_proof/ssz_snappy";
    assert_eq!(published.data("message").get("topic").str(), topic);
    assert_eq!(published.data("message").get("gossip_id").str(), format!("0x{}", "07".repeat(20)));
    assert_eq!(published.data("outcome").str(), "accepted");
    assert_eq!(published.data("duty"), duty);
    // The failed merge left the proof of the first request in place.
    assert_eq!(published.data("operation").get("id").str(), "operation-1");
    let bits = published.data("vote").get("aggregation_bits");
    assert_eq!(*bits.get("bit_length"), Any::Int(8));
    assert_eq!(bits.get("ssz").str(), "0xff01");
    assert_eq!(*published.data("vote").get("signers"), Any::Int(8));

    assert_eq!(records[7].data("outcome").str(), "published");
    assert_eq!(records[7].data("publication"), published.data("publication"));
    assert_eq!(*records[7].data("selected_signers"), Any::Int(8));
}

#[test]
fn a_second_publication_does_not_complete_the_duty_again() {
    let mut telemetry = telemetry();
    let now = IngestionTime::now();
    telemetry.on_measurement(committee_duty(COMMITTEE, now));
    telemetry.on_measurement(AGGREGATE_TARGET);
    for _ in 0..2 {
        telemetry.on_measurement(PqMeasurement::Aggregate(sample(true, now)));
        telemetry.on_measurement(sent(now));
    }
    let records = records(&telemetry);
    let names: Vec<_> = records.iter().map(|record| record.name.as_str()).collect();
    assert_eq!(names[2..], [
        "pq.aggregate_published",
        "pq.duty_completed",
        "pq.aggregate_published"
    ]);
    assert_ne!(records[2].data("publication"), records[4].data("publication"));
}

#[test]
fn a_block_proof_merge_names_its_proposal() {
    let mut telemetry = telemetry();
    let now = IngestionTime::now();
    // No duty is known yet: nothing to attribute the merge to.
    telemetry.on_measurement(merge_sent(1, BLOCK, 2, now));
    telemetry.on_measurement(settled(1, None, now));
    telemetry.on_measurement(PqMeasurement::BlockDuty { block_slot: SLOT + 1, known: now });
    telemetry.on_measurement(merge_sent(2, BLOCK, 2, now));
    telemetry.on_measurement(settled(2, Some(PqMergeFailure::TargetPruned), now));

    let records = records(&telemetry);
    let names: Vec<_> = records.iter().map(|record| record.name.as_str()).collect();
    assert_eq!(names[1..], [
        "pq.duty_scheduled",
        "pq.operation_admitted",
        "pq.operation_completed"
    ]);
    assert_eq!(records[1].data("kind").str(), "proposal");
    assert!(!records[1].has("committee_index"));
    let workload = records[2].data("workload");
    assert_eq!(workload.get("purpose").str(), "proposal_preparation");
    assert_eq!(*workload.get("proposal_slot"), Any::Int(SLOT + 1));
    assert_eq!(*workload.get("input_proofs"), Any::Int(2));
    assert_eq!(records[2].data("duty").get("id").str(), "proposal-41");
    assert_eq!(records[3].data("outcome").str(), "discarded_late");
    // The prover ran, but its call was not seen.
    assert_eq!(records[3].data("started").get("missing").str(), "not_exposed");
}

#[test]
fn received_aggregates_report_where_validation_ended() {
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
    for sample in [stored, unwanted, seen, prechecked, malformed] {
        telemetry.on_measurement(PqMeasurement::Aggregate(sample));
    }

    let records = records(&telemetry);
    assert_eq!(records.len(), 1 + 2 * 5);
    let processed = |at: usize| {
        let (received, processed) = (&records[2 * at + 1], &records[2 * at + 2]);
        assert_eq!(received.name, "pq.aggregate_received");
        assert_eq!(processed.name, "pq.aggregate_processed");
        assert_eq!(received.data("attempt"), processed.data("receipt_attempt"));
        assert_eq!(processed.data("attempt").get("id").str(), format!("attempt-{at}"));
        processed
    };
    let outcome = |record: &Record| {
        ["validation_outcome", "pool_outcome", "reason", "terminal_stage", "metadata_status"]
            .map(|field| record.data(field).str().to_owned())
    };

    let stored = processed(0);
    assert_eq!(outcome(stored), ["accepted", "inserted", "none", "pool", "decoded"]);
    assert!(stored.data("usable").get("unix_ns").str().len() == 19);
    assert_eq!(stored.data("proof_verify_ns").str(), "5000000");
    assert_eq!(*stored.data("vote").get("committee").get("members"), Any::Int(8));
    assert_eq!(*stored.data("sizes").get("proof_bytes"), Any::Int(1000));
    assert!(!stored.attributes.contains_key("error.type"));

    let unwanted = processed(1);
    assert_eq!(outcome(unwanted), ["accepted", "not_applicable", "none", "validation", "decoded"]);
    assert_eq!(unwanted.data("usable").get("missing").str(), "not_applicable");

    let seen = processed(2);
    assert_eq!(outcome(seen), ["ignored", "not_applicable", "duplicate", "validation", "decoded"]);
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

#[test]
fn a_refused_local_aggregate_is_a_failed_publication() {
    let mut telemetry = telemetry();
    let now = IngestionTime::now();
    telemetry.on_measurement(refused_aggregate(now));
    let records = records(&telemetry);
    assert_eq!(records[1].name, "pq.aggregate_published");
    assert_eq!(records[1].data("outcome").str(), "failed");
    assert_eq!(records[1].data("returned").get("missing").str(), "not_reached");
    assert_eq!(records[1].attributes["error.type"].str(), "invalid");
    assert!(!records[1].has("handoff"));
}

#[test]
fn an_expired_committee_duty_ends_by_what_it_reached() {
    let mut telemetry = telemetry();
    let now = IngestionTime::now();
    let (no_votes, no_proof, refused, served) = (0, 1, COMMITTEE, 4);
    for committee in [no_votes, no_proof, refused, served] {
        telemetry.on_measurement(committee_duty(committee, now));
    }
    let target = |committee| PqTarget::Aggregate { slot: SLOT, committee, data: 0xaaaa_aaaa };
    for committee in [no_proof, served] {
        telemetry.on_measurement(PqMeasurement::AggregateTarget {
            slot: SLOT,
            committee,
            data: 0xaaaa_aaaa,
            committee_len: 8,
            committees_per_slot: 2,
        });
    }
    // The VC read before a proof existed: it had nothing to publish.
    telemetry.on_measurement(PqMeasurement::ProofRead { target: target(no_proof), at: now });
    telemetry.on_measurement(AGGREGATE_TARGET);
    telemetry.on_measurement(refused_aggregate(now));
    telemetry.on_measurement(merge_sent(1, target(served), 0, now));
    telemetry.on_measurement(settled(1, None, now));
    telemetry.on_measurement(PqMeasurement::ProofRead { target: target(served), at: now });
    let before = records(&telemetry).len();

    for committee in [no_votes, no_proof, refused, served] {
        telemetry.on_measurement(expired(committee, now));
        telemetry.on_measurement(expired(committee, now));
    }
    let records = records(&telemetry);
    let completed = &records[before..];
    // The served proof may be published through another node.
    let ended: Vec<_> = completed
        .iter()
        .map(|record| (record.data("duty").get("id").str(), record.data("outcome").str()))
        .collect();
    assert_eq!(ended, [
        ("committee-40-0", "no_inputs"),
        ("committee-40-1", "missed_deadline"),
        ("committee-40-3", "failed"),
    ]);

    assert_eq!(completed[0].data("reason").str(), "no_inputs");
    assert!(!completed[0].attributes.contains_key("error.type"));
    assert_eq!(completed[0].data("collection_closed").get("missing").str(), "not_reached");

    let scheduled = &records[1];
    assert_eq!(scheduled.name, "pq.duty_scheduled");
    assert_eq!(completed[1].data("deadline_unix_ns"), scheduled.data("scheduled_publish_unix_ns"));
    assert_eq!(completed[1].data("reason").str(), "deadline");
    assert_eq!(completed[1].attributes["error.type"].str(), "deadline");
    assert!(completed[1].data("collection_closed").get("unix_ns").str().len() > 1);
    assert!(!completed[1].has("published_at") && !completed[1].has("publication"));

    assert_eq!(completed[2].data("reason").str(), "invalid");
    assert_eq!(completed[2].attributes["error.type"].str(), "invalid");
    assert!(!completed[2].has("deadline_unix_ns"));
}

#[test]
fn a_proposal_duty_ends_at_publication_or_expiry() {
    let mut telemetry = telemetry();
    let now = IngestionTime::now();
    let (published, unread, refused, produced) = (SLOT + 1, SLOT + 2, SLOT + 3, SLOT + 4);
    for block_slot in [published, unread, refused, produced] {
        telemetry.on_measurement(PqMeasurement::BlockDuty { block_slot, known: now });
    }
    let message = |slot: u64| MessageId { id: [slot as u8; 20] };
    let submitted = |slot| PqMeasurement::LocalSubmitted {
        kind: ClObjectKind::BeaconBlock,
        message: message(slot),
        slot,
        handoff: now,
    };
    let fanned_out =
        |slot| PqMeasurement::LocalSent { message: message(slot), requested: now, returned: now };
    let read = |slot| PqMeasurement::ProofRead { target: PqTarget::Block { slot }, at: now };
    let before = records(&telemetry).len();

    telemetry.on_measurement(merge_sent(1, BLOCK, 2, now));
    telemetry.on_measurement(settled(1, None, now));
    telemetry.on_measurement(read(published));
    telemetry.on_measurement(submitted(published));
    telemetry.on_measurement(fanned_out(published));
    telemetry.on_measurement(fanned_out(published));
    telemetry.on_measurement(submitted(refused));
    telemetry.on_measurement(PqMeasurement::LocalRefused { message: message(refused), at: now });
    // The block was produced: another node may publish it.
    telemetry.on_measurement(read(produced));
    for block_slot in [published, unread, refused, produced] {
        telemetry.on_measurement(PqMeasurement::BlockDutyExpired {
            block_slot,
            at: now,
            cutoff: DUE,
        });
    }

    let records = records(&telemetry);
    let completed: Vec<_> =
        records[before..].iter().filter(|record| record.name == "pq.duty_completed").collect();
    let ended: Vec<_> = completed
        .iter()
        .map(|record| (record.data("duty").get("id").str(), record.data("outcome").str()))
        .collect();
    assert_eq!(ended, [
        ("proposal-41", "published"),
        ("proposal-42", "missed_deadline"),
        ("proposal-43", "failed"),
    ]);

    let published = completed[0];
    assert_eq!(published.data("kind").str(), "proposal");
    assert_eq!(published.data("reason").str(), "none");
    assert_eq!(
        published.data("selection_time").get("process_id"),
        published.data("duty").get("process_id")
    );
    let Any::List(selected) = published.data("selected_operations") else { panic!("no list") };
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].get("id").str(), "operation-1");
    assert_eq!(*published.data("reused_messages"), Any::List(vec![]));
    assert!(published.has("published_at") && !published.has("collection_closed"));

    let missed = completed[1];
    assert_eq!(missed.data("selection_time").get("missing").str(), "not_reached");
    assert_eq!(*missed.data("selected_operations"), Any::List(vec![]));
    assert!(missed.data("deadline_unix_ns").str().len() > 1);
    assert_eq!(missed.attributes["error.type"].str(), "deadline");

    assert_eq!(completed[2].data("reason").str(), "other");
    assert_eq!(completed[2].attributes["error.type"].str(), "other");
}

fn cl_telemetry() -> Telemetry {
    exporting("[telemetry]\nevents = [\"cl\"]\nendpoint = \"http://127.0.0.1:9\"", HOUR)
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
        received: now,
        started: now,
        finished: now,
        outcome,
        object: Some(object),
    }
}

#[test]
fn a_gossiped_object_is_received_processed_and_staged() {
    let mut telemetry = cl_telemetry();
    let now = IngestionTime::now();
    let block = cl_object(ClObjectKind::BeaconBlock, SLOT);
    let envelope = cl_object(ClObjectKind::ExecutionPayloadEnvelope, SLOT);
    let refused = cl_object(ClObjectKind::ExecutionPayloadEnvelope, SLOT + 2);
    let stage =
        |object, result| PqMeasurement::ObjectStage(ClStage { object, observed: now, result });
    let gossiped = |object, outcome| PqMeasurement::Object(cl_attempt(object, false, outcome, now));
    let malformed = ClAttempt {
        object: None,
        ..cl_attempt(
            cl_object(ClObjectKind::BeaconBlock, SLOT + 1),
            false,
            ClOutcome::Rejected,
            now,
        )
    };
    // A stage reached within a validation is measured before that validation.
    for measurement in [
        stage(block, ClStageResult::Imported),
        gossiped(block, ClOutcome::Accepted),
        stage(envelope, ClStageResult::DataAvailable),
        gossiped(envelope, ClOutcome::Accepted),
        stage(envelope, ClStageResult::Execution(PayloadValidationStatus::Valid)),
        stage(envelope, ClStageResult::Imported),
        gossiped(refused, ClOutcome::Accepted),
        stage(refused, ClStageResult::Execution(PayloadValidationStatus::Invalid)),
        PqMeasurement::Object(malformed),
    ] {
        telemetry.on_measurement(measurement);
    }

    let records = records(&telemetry);
    let names: Vec<_> = records.iter().map(|record| &record.name[b"eth.cl.".len()..]).collect();
    assert_eq!(names, [
        "context",
        "object_received",
        "object_processed",
        "object_stage",
        "object_received",
        "object_processed",
        "object_stage",
        "object_stage",
        "object_stage",
        "object_received",
        "object_processed",
        "object_stage",
        "object_received",
        "object_processed",
    ]);
    for record in &records {
        assert_eq!(record.attributes["eth.telemetry.context_id"].str(), "cl-0");
    }
    let Any::List(coverage) = records[0].cl("coverage") else { panic!("no list") };
    assert_eq!(
        coverage[0].get("hooks").get("payload_available").get("status").str(),
        "not_applicable"
    );
    assert_eq!(coverage[1].get("hooks").get("payload_available").get("status").str(), "available");

    let (received, processed, stage) = (&records[1], &records[2], &records[3]);
    assert_eq!(received.cl("source").str(), "gossip");
    let topic = "/eth2/01020304/beacon_block/ssz_snappy";
    assert_eq!(received.cl("message").get("topic").str(), topic);
    assert_eq!(processed.cl("receipt"), received.cl("receipt"));
    assert_eq!(processed.cl("outcome").str(), "accepted");
    assert_eq!(*processed.cl("object").get("proposer_index"), Any::Int(7));
    // Silver has no decode step.
    assert_eq!(processed.cl("decode_started"), processed.cl("validation_started"));
    assert_eq!(processed.cl("decode_finished"), processed.cl("validation_started"));
    let readiness = processed.cl("readiness");
    assert_eq!(readiness.get("imported"), stage.cl("observed"));
    assert_eq!(readiness.get("execution_status").str(), "not_applicable");
    assert_eq!(stage.cl("stage").str(), "import");
    assert_eq!(stage.cl("outcome").str(), "success");
    assert_eq!(stage.cl("related_attempt"), processed.cl("attempt"));

    let processed = &records[5];
    let object = processed.cl("object");
    assert_eq!(object.get("builder_index").str(), u64::MAX.to_string());
    assert_eq!(object.get("signed_envelope_root").get("missing").str(), "not_exposed");
    let readiness = processed.cl("readiness");
    assert_eq!(readiness.get("payload_available"), records[6].cl("observed"));
    assert_eq!(readiness.get("imported").get("missing").str(), "not_reached");
    assert_eq!(readiness.get("execution_status").str(), "not_observed");
    let stages: Vec<_> = records[6..9]
        .iter()
        .map(|stage| {
            assert_eq!(stage.cl("related_receipt"), processed.cl("receipt"));
            (stage.cl("stage").str(), stage.cl("outcome").str())
        })
        .collect();
    assert_eq!(stages, [
        ("data_availability", "success"),
        ("execution", "valid"),
        ("import", "success")
    ]);

    let refused = &records[11];
    assert_eq!(refused.cl("outcome").str(), "invalid");
    assert_eq!(refused.attributes["error.type"].str(), "invalid_object");
    assert_eq!(refused.cl("related_attempt"), records[10].cl("attempt"));

    let undecoded = &records[13];
    assert_eq!(undecoded.cl("outcome").str(), "decode_error");
    assert_eq!(undecoded.cl("object").get("missing").str(), "not_decoded");
    assert_eq!(undecoded.cl("decode_finished"), undecoded.cl("terminal"));
    assert_eq!(undecoded.cl("validation_started").get("missing").str(), "not_reached");
    assert_eq!(undecoded.attributes["error.type"].str(), "decode_error");
}

#[test]
fn a_local_object_is_published_once_validated_and_fanned_out() {
    let mut telemetry = cl_telemetry();
    let now = IngestionTime::now();
    let block = |slot| cl_object(ClObjectKind::BeaconBlock, slot);
    let submitted = |attempt: &ClAttempt| PqMeasurement::LocalSubmitted {
        kind: attempt.kind,
        message: attempt.message,
        slot: attempt.object.unwrap().slot,
        handoff: now,
    };
    let fanned_out = |attempt: &ClAttempt| PqMeasurement::LocalSent {
        message: attempt.message,
        requested: now,
        returned: now,
    };
    let proposed = cl_attempt(block(SLOT), true, ClOutcome::Accepted, now);
    let relayed = cl_attempt(block(SLOT + 1), true, ClOutcome::Accepted, now);
    let refused = cl_attempt(block(SLOT + 2), true, ClOutcome::Rejected, now);
    let known = cl_attempt(block(SLOT + 3), true, ClOutcome::Duplicate, now);
    let self_built = cl_object(ClObjectKind::ExecutionPayloadEnvelope, SLOT);
    let self_built = cl_attempt(self_built, true, ClOutcome::Accepted, now);

    telemetry.on_measurement(PqMeasurement::BlockDuty { block_slot: SLOT, known: now });
    for attempt in [&proposed, &self_built] {
        telemetry.on_measurement(submitted(attempt));
        telemetry.on_measurement(PqMeasurement::Object(*attempt));
        telemetry.on_measurement(fanned_out(attempt));
    }
    // The fan-out may be measured before the validation that caused it.
    telemetry.on_measurement(submitted(&relayed));
    telemetry.on_measurement(fanned_out(&relayed));
    telemetry.on_measurement(PqMeasurement::Object(relayed));
    for attempt in [&refused, &known] {
        telemetry.on_measurement(submitted(attempt));
        telemetry.on_measurement(PqMeasurement::Object(*attempt));
    }

    let records = records(&telemetry);
    let published: Vec<_> =
        records.iter().filter(|record| record.name == "eth.cl.object_published").collect();
    let outcomes: Vec<_> = published
        .iter()
        .map(|record| {
            (record.cl("role").str(), record.cl("outcome").str(), record.cl("reason").str())
        })
        .collect();
    assert_eq!(outcomes, [
        ("originator", "accepted", "none"),
        ("originator", "accepted", "none"),
        ("api_submission", "accepted", "none"),
        ("api_submission", "failed", "invalid"),
        ("api_submission", "duplicate_suppressed", "duplicate"),
    ]);

    let block = published[0];
    assert_eq!(block.cl("origin").get("basis").str(), "local_duty");
    assert_eq!(block.cl("origin").get("reference").str(), "proposal-40");
    assert_eq!(block.cl("invoked").get("process_id"), block.cl("publication").get("process_id"));
    assert_eq!(block.cl("object").get("beacon_block_root").str(), format!("0x{}", "28".repeat(32)));
    assert_eq!(published[1].cl("object_kind").str(), "execution_payload_envelope");
    assert_eq!(published[2].cl("origin").get("basis").str(), "unknown");

    let refused = published[3];
    assert_eq!(refused.cl("invoked").get("missing").str(), "not_reached");
    assert_eq!(refused.attributes["error.type"].str(), "invalid");
    assert!(!published[4].attributes.contains_key("error.type"));
    let received: Vec<_> =
        records.iter().filter(|record| record.name == "eth.cl.object_received").collect();
    assert!(received.iter().all(|record| record.cl("source").str() == "api"));
}

/// The exporter holds a bounded number of each: one more evicts the oldest.
#[test]
fn a_publication_or_stage_without_its_validation_is_still_exported() {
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
    for slot in 0..=HELD_STAGES_MAX as u64 {
        let object = cl_object(ClObjectKind::BeaconBlock, slot);
        let imported = ClStage { object, observed: now, result: ClStageResult::Imported };
        telemetry.on_measurement(PqMeasurement::ObjectStage(imported));
    }

    let records = records(&telemetry);
    let names: Vec<_> = records.iter().map(|record| record.name.as_str()).collect();
    assert_eq!(names, ["eth.cl.context", "eth.cl.object_published", "eth.cl.object_stage"]);

    let (published, stage) = (&records[1], &records[2]);
    assert_eq!(published.cl("outcome").str(), "not_observed");
    assert_eq!(published.cl("reason").str(), "timeout");
    assert_eq!(published.attributes["error.type"].str(), "timeout");
    for unobserved in ["object", "message", "invoked", "returned"] {
        assert_eq!(published.cl(unobserved).get("missing").str(), "not_exposed");
    }
    assert_eq!(*stage.cl("object").get("slot"), Any::Int(0));
    for unobserved in ["message", "related_receipt", "related_attempt"] {
        assert_eq!(stage.cl(unobserved).get("missing").str(), "not_exposed");
    }
}

/// Neither waits for a later measurement.
#[test]
fn spin_exports_an_old_stage_and_an_unanswered_publication() {
    let now = IngestionTime::now();
    let ago = |elapsed: Nanos| IngestionTime::from_real_at(Nanos(now.real().0 - elapsed.0), now);
    // Two mainnet slots, and the hold of a stage.
    for (handoff, observed, exported) in [
        (now, now, vec!["eth.cl.context"]),
        (ago(Nanos::from_secs(25)), ago(Nanos::from_secs(2)), vec![
            "eth.cl.context",
            "eth.cl.object_stage",
            "eth.cl.object_published",
        ]),
    ] {
        let mut telemetry = cl_telemetry();
        telemetry.on_measurement(PqMeasurement::LocalSubmitted {
            kind: ClObjectKind::BeaconBlock,
            message: MessageId { id: [1; 20] },
            slot: SLOT,
            handoff,
        });
        let object = cl_object(ClObjectKind::BeaconBlock, SLOT);
        let imported = ClStage { object, observed, result: ClStageResult::Imported };
        telemetry.on_measurement(PqMeasurement::ObjectStage(imported));
        telemetry.cl.as_mut().expect("cl is selected").spin(&mut telemetry.outbox);

        let records = records(&telemetry);
        let names: Vec<_> = records.iter().map(|record| record.name.as_str()).collect();
        assert_eq!(names, exported);
        if let Some(published) = records.get(2) {
            assert_eq!(published.cl("outcome").str(), "not_observed");
        }
    }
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
    for block_slot in 1..FLUSH_RECORDS as u64 {
        telemetry.on_measurement(PqMeasurement::BlockDuty { block_slot, known: now });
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
    let mut telemetry = exporting(config, HOUR);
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
    assert_eq!(
        declared[1],
        (&Any::Int(1), "aggregate", "complete_payload", "observed", "observed")
    );
    assert_eq!(
        declared[7],
        (&Any::Int(7), "data_availability", "partial_metadata", "not_exposed", "not_exposed")
    );
}

#[test]
fn gossip_totals_are_exported_as_cumulative_sums() {
    let (received, request) = mpsc::channel();
    let (endpoint, server) = serve(move |listener| {
        let mut peer = Peer::accept(listener, &[]);
        let request = peer.request();
        peer.respond(request.stream, &[]);
        received.send(request).unwrap();
    });
    let config = format!("[telemetry]\nevents = [\"bandwidth\"]\nendpoint = \"{endpoint}\"");
    let mut telemetry = exporting(&config, Duration::from_millis(10));
    // No other test counts this category.
    GossipPayloadCopies::Queued.add(GossipCategory::BeaconBlock, 1000);
    GossipPayloadCopies::Queued.add(GossipCategory::BeaconBlock, 500);

    let mut readiness = Readiness::new(8);
    let give_up = Instant::now() + Duration::from_secs(10);
    let request = loop {
        readiness.wait(Duration::from_millis(5));
        telemetry.spin(readiness.events(), readiness.registry());
        if let Ok(request) = request.try_recv() {
            break request;
        }
        assert!(Instant::now() < give_up, "no metrics were exported");
    };

    let path = "/opentelemetry.proto.collector.metrics.v1.MetricsService/Export";
    assert!(request.headers.contains(&(":path".to_owned(), path.to_owned())));
    let [(1, resource_metrics)] = fields(&request.body[5..])[..] else {
        panic!("one ResourceMetrics")
    };
    let [(1, resource), (2, scope_metrics)] = fields(resource_metrics)[..] else {
        panic!("a resource, then one ScopeMetrics")
    };
    assert_eq!(key_values(resource, 1)["eth.node.id"].str(), "node-1");
    let [(1, _), (2, io), (2, messages)] = fields(scope_metrics)[..] else {
        panic!("a scope, then two metrics")
    };

    for (metric, name, unit, queued_blocks) in
        [(io, "eth.cl.gossip.io", "By", 1500), (messages, "eth.cl.gossip.messages", "{message}", 2)]
    {
        let [(1, metric_name), (3, metric_unit), (7, sum)] = fields(metric)[..] else {
            panic!("a name, a unit and a sum")
        };
        assert_eq!((metric_name, metric_unit), (name.as_bytes(), unit.as_bytes()));
        // aggregation_temporality: CUMULATIVE, is_monotonic: true
        assert!(sum.ends_with(&[0x10, 0x02, 0x18, 0x01]));
        let points = fields(sum);
        assert_eq!(points.len(), 2 * GossipCategory::ALL.len());
        let (_, point) = points
            .into_iter()
            .find(|(_, point)| {
                let attributes = key_values(point, 7);
                attributes["eth.cl.gossip.category"].str() == "beacon_block" &&
                    attributes["network.io.direction"].str() == "transmit"
            })
            .expect("a point per series");
        assert_eq!(key_values(point, 7)["eth.cl.gossip.representation"].str(), "complete_payload");
        // start_time_unix_nano, time_unix_nano and as_int lead the point.
        let [since, at, value] = [(0, 0x11), (9, 0x19), (18, 0x31)].map(|(start, tag)| {
            assert_eq!(point[start], tag);
            u64::from_le_bytes(point[start + 1..start + 9].try_into().unwrap())
        });
        assert!(since > 0 && since <= at);
        assert_eq!(value, queued_blocks, "{name}");
    }

    drop(telemetry);
    server.join().unwrap();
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
