//! Exports the measurement events of `eth.telemetry/0.4` as OTLP logs over
//! gRPC, and the gossip payload totals as OTLP metrics. Records queue in
//! memory; a full queue or a dead receiver drops them and never blocks the
//! tile.

mod bandwidth;
mod cl;
mod otlp;
mod pq;

use std::{
    env,
    fs::File,
    io::{self, Read},
    mem,
    time::{Duration, Instant},
};

use mio::{Events, Registry};
use silver_beacon_state_data::{BeaconStateReader, SpecConfig};
use silver_common::{Nanos, PqMeasurement, PqMeasurementCounters};
use silver_config::{Config, TelemetryEvents};
use silver_httpcore::TokenRange;

use self::{
    bandwidth::{Bandwidth, TrafficContext},
    cl::{ClContext, ClEvents},
    otlp::{KeyValues, Malformed},
    pq::{PqEvents, ProcessId},
};
use crate::grpc::{CallError, GrpcClient};

const LOGS_EXPORT_PATH: &str = "/opentelemetry.proto.collector.logs.v1.LogsService/Export";
const SCHEMA_VERSION: &str = "eth.telemetry/0.4";
const SCOPE_NAME: &str = "silver.telemetry";
const SEVERITY_INFO: u64 = 9;

const CALL_TIMEOUT: Duration = Duration::from_secs(10);
const FLUSH_INTERVAL: Duration = Duration::from_secs(1);
const FLUSH_RECORDS: u32 = 256;
/// One batch stays under the 4 MiB a gRPC server takes by default.
const QUEUE_MAX_BYTES: usize = 2 << 20;
const RETRY_DELAY: Duration = Duration::from_secs(5);
const MAX_ATTEMPTS: u32 = 3;
/// The gRPC statuses OTLP lets a client retry without a server hint:
/// CANCELLED, DEADLINE_EXCEEDED, ABORTED, OUT_OF_RANGE, UNAVAILABLE,
/// DATA_LOSS.
const RETRYABLE_STATUSES: [u32; 6] = [1, 4, 10, 11, 14, 15];

#[derive(Clone, Copy)]
enum Event {
    Context,
    AggregateReceived,
    AggregateProcessed,
    AggregatePublished,
    OperationAdmitted,
    OperationCompleted,
    DutyScheduled,
    DutyCompleted,
    TrafficContext,
    ClContext,
    ObjectPublished,
    ObjectReceived,
    ObjectProcessed,
    ObjectStage,
}

impl Event {
    const ALL: [Self; 14] = [
        Self::Context,
        Self::AggregateReceived,
        Self::AggregateProcessed,
        Self::AggregatePublished,
        Self::OperationAdmitted,
        Self::OperationCompleted,
        Self::DutyScheduled,
        Self::DutyCompleted,
        Self::TrafficContext,
        Self::ClContext,
        Self::ObjectPublished,
        Self::ObjectReceived,
        Self::ObjectProcessed,
        Self::ObjectStage,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Context => "pq.context",
            Self::AggregateReceived => "pq.aggregate_received",
            Self::AggregateProcessed => "pq.aggregate_processed",
            Self::AggregatePublished => "pq.aggregate_published",
            Self::OperationAdmitted => "pq.operation_admitted",
            Self::OperationCompleted => "pq.operation_completed",
            Self::DutyScheduled => "pq.duty_scheduled",
            Self::DutyCompleted => "pq.duty_completed",
            Self::TrafficContext => "eth.cl.traffic_context",
            Self::ClContext => "eth.cl.context",
            Self::ObjectPublished => "eth.cl.object_published",
            Self::ObjectReceived => "eth.cl.object_received",
            Self::ObjectProcessed => "eth.cl.object_processed",
            Self::ObjectStage => "eth.cl.object_stage",
        }
    }

    /// One context per family for the process: nothing a context describes
    /// changes after start.
    fn context_id(self) -> &'static str {
        match self {
            Self::TrafficContext => "traffic-0",
            Self::ClContext |
            Self::ObjectPublished |
            Self::ObjectReceived |
            Self::ObjectProcessed |
            Self::ObjectStage => "cl-0",
            _ => "pq-0",
        }
    }

    fn generated(self) -> PqMeasurementCounters {
        match self {
            Self::Context => PqMeasurementCounters::GeneratedContext,
            Self::AggregateReceived => PqMeasurementCounters::GeneratedAggregateReceived,
            Self::AggregateProcessed => PqMeasurementCounters::GeneratedAggregateProcessed,
            Self::AggregatePublished => PqMeasurementCounters::GeneratedAggregatePublished,
            Self::OperationAdmitted => PqMeasurementCounters::GeneratedOperationAdmitted,
            Self::OperationCompleted => PqMeasurementCounters::GeneratedOperationCompleted,
            Self::DutyScheduled => PqMeasurementCounters::GeneratedDutyScheduled,
            Self::DutyCompleted => PqMeasurementCounters::GeneratedDutyCompleted,
            Self::TrafficContext => PqMeasurementCounters::GeneratedTrafficContext,
            Self::ClContext => PqMeasurementCounters::GeneratedClContext,
            Self::ObjectPublished => PqMeasurementCounters::GeneratedObjectPublished,
            Self::ObjectReceived => PqMeasurementCounters::GeneratedObjectReceived,
            Self::ObjectProcessed => PqMeasurementCounters::GeneratedObjectProcessed,
            Self::ObjectStage => PqMeasurementCounters::GeneratedObjectStage,
        }
    }

    fn dropped(self) -> PqMeasurementCounters {
        match self {
            Self::Context => PqMeasurementCounters::DroppedContext,
            Self::AggregateReceived => PqMeasurementCounters::DroppedAggregateReceived,
            Self::AggregateProcessed => PqMeasurementCounters::DroppedAggregateProcessed,
            Self::AggregatePublished => PqMeasurementCounters::DroppedAggregatePublished,
            Self::OperationAdmitted => PqMeasurementCounters::DroppedOperationAdmitted,
            Self::OperationCompleted => PqMeasurementCounters::DroppedOperationCompleted,
            Self::DutyScheduled => PqMeasurementCounters::DroppedDutyScheduled,
            Self::DutyCompleted => PqMeasurementCounters::DroppedDutyCompleted,
            Self::TrafficContext => PqMeasurementCounters::DroppedTrafficContext,
            Self::ClContext => PqMeasurementCounters::DroppedClContext,
            Self::ObjectPublished => PqMeasurementCounters::DroppedObjectPublished,
            Self::ObjectReceived => PqMeasurementCounters::DroppedObjectReceived,
            Self::ObjectProcessed => PqMeasurementCounters::DroppedObjectProcessed,
            Self::ObjectStage => PqMeasurementCounters::DroppedObjectStage,
        }
    }
}

/// Encoded `LogRecord`s of one export call, each framed as an entry of
/// `ScopeLogs.log_records`.
#[derive(Default)]
struct Batch {
    records: Vec<u8>,
    per_event: [u32; Event::ALL.len()],
}

impl Batch {
    fn len(&self) -> u32 {
        self.per_event.iter().sum()
    }

    fn count_dropped(&self) {
        for (event, &records) in Event::ALL.iter().zip(&self.per_event) {
            event.dropped().add(records.into());
        }
    }

    /// An acknowledgement counts the rejected records without naming them.
    /// Their events are still known when the batch holds one event, or when
    /// all of it was rejected.
    fn count_rejected(&self, rejected: u32) {
        let mut held = Event::ALL.iter().zip(&self.per_event).filter(|(_, records)| **records > 0);
        match (held.next(), held.next()) {
            (Some((event, _)), None) => event.dropped().add(rejected.into()),
            _ if rejected == self.len() => self.count_dropped(),
            _ => PqMeasurementCounters::DroppedUnknown.add(rejected.into()),
        }
    }

    /// Appends the `ExportLogsServiceRequest` of this batch. `resource` and
    /// `scope` are those fields, framed.
    fn write_request(&self, out: &mut Vec<u8>, resource: &[u8], scope: &[u8]) {
        let scope_logs = scope.len() + self.records.len();
        let scope_logs_head = 1 + otlp::varint_len(scope_logs as u64);
        otlp::delimiter(out, 1, resource.len() + scope_logs_head + scope_logs);
        out.extend_from_slice(resource);
        otlp::delimiter(out, 2, scope_logs);
        out.extend_from_slice(scope);
        out.extend_from_slice(&self.records);
    }
}

/// The records no export call has taken yet.
#[derive(Default)]
struct Outbox {
    next_seq: u64,
    queue: Batch,
    /// When the oldest queued record was written.
    oldest: Option<Instant>,
}

impl Outbox {
    /// `time` is the event's own time. `error` is the `error.type` of a
    /// failure outcome. `data` writes the payload under the family's keys.
    fn record(
        &mut self,
        event: Event,
        time: Nanos,
        error: Option<&str>,
        data: impl FnOnce(&mut KeyValues),
    ) {
        event.generated().inc();
        let seq = self.next_seq;
        self.next_seq += 1;
        if self.queue.records.len() >= QUEUE_MAX_BYTES {
            event.dropped().inc();
            return;
        }
        otlp::message(&mut self.queue.records, 2, |record| {
            otlp::fixed64(record, 1, time.0);
            otlp::uint(record, 2, SEVERITY_INFO);
            otlp::bytes(record, 12, event.name().as_bytes());
            let mut attributes = KeyValues::new(record, 6);
            attributes.str("eth.telemetry.schema_version", SCHEMA_VERSION);
            attributes.int("eth.telemetry.event_seq", seq);
            attributes.str("eth.telemetry.context_id", event.context_id());
            attributes.str("eth.telemetry.mode", "production");
            data(&mut attributes);
            if let Some(error) = error {
                attributes.str("error.type", error);
            }
        });
        self.queue.per_event[event as usize] += 1;
        self.oldest.get_or_insert_with(Instant::now);
    }

    fn take_due(&mut self, now: Instant) -> Option<Batch> {
        let waited = now.duration_since(self.oldest?);
        if self.queue.len() < FLUSH_RECORDS && waited < FLUSH_INTERVAL {
            return None;
        }
        self.oldest = None;
        Some(mem::take(&mut self.queue))
    }
}

struct Sent {
    batch: Batch,
    /// Failed calls so far.
    failures: u32,
    /// `None` while a call is in flight.
    retry_at: Option<Instant>,
}

/// The OpenTelemetry SDK environment variables the exporter honours.
pub struct OtelEnvironment {
    /// `OTEL_RESOURCE_ATTRIBUTES`.
    pub resource_attributes: String,
    /// `OTEL_METRIC_EXPORT_INTERVAL`.
    pub metric_export_interval: Duration,
}

impl OtelEnvironment {
    /// The SDK default.
    const METRIC_EXPORT_INTERVAL: Duration = Duration::from_secs(60);

    pub fn read() -> Result<Self, String> {
        let metric_export_interval = match env::var("OTEL_METRIC_EXPORT_INTERVAL") {
            Ok(millis) => match millis.parse() {
                Ok(millis @ 1..) => Duration::from_millis(millis),
                _ => return Err(format!("OTEL_METRIC_EXPORT_INTERVAL={millis}: not milliseconds")),
            },
            Err(_) => Self::METRIC_EXPORT_INTERVAL,
        };
        Ok(Self {
            resource_attributes: env::var("OTEL_RESOURCE_ATTRIBUTES").unwrap_or_default(),
            metric_export_interval,
        })
    }
}

pub(crate) struct Telemetry {
    client: GrpcClient,
    /// The `resource` and `scope` fields of an export request, framed. Logs
    /// and metrics number both fields alike.
    resource: Vec<u8>,
    scope: Vec<u8>,
    outbox: Outbox,
    sent: Option<Sent>,
    pq: Option<PqEvents>,
    cl: Option<ClEvents>,
    bandwidth: Option<Bandwidth>,
}

impl Telemetry {
    pub(crate) const SOCKETS: usize = 2;

    pub(crate) fn new(
        config: &Config,
        environment: &OtelEnvironment,
        client_commit: &str,
        prover_threads: usize,
        spec: &SpecConfig,
        state: BeaconStateReader,
        tokens: TokenRange,
    ) -> Result<Self, String> {
        let endpoint = &config.telemetry.endpoint;
        let selected = |events| config.telemetry.events.contains(&events);
        let resource_attributes = &environment.resource_attributes;
        let client = GrpcClient::new(endpoint, LOGS_EXPORT_PATH, &[], CALL_TIMEOUT, tokens.at(0))?;
        let node_id = resource_attribute(resource_attributes, "eth.node.id")
            .ok_or("OTEL_RESOURCE_ATTRIBUTES sets no eth.node.id")?;
        let service_name =
            resource_attribute(resource_attributes, "service.name").unwrap_or("silver");
        if resource_attribute(resource_attributes, "service.instance.id").is_some() {
            silver_log::warn!(
                "service.instance.id is generated per start; the configured one is ignored"
            );
        }
        let process = ProcessId(uuid_v4().map_err(|error| format!("process id: {error}"))?);
        PqMeasurementCounters::init().map_err(|error| format!("telemetry counters: {error}"))?;

        let mut resource = Vec::new();
        otlp::message(&mut resource, 1, |resource| {
            let mut attributes = KeyValues::new(resource, 1);
            attributes.str("eth.node.id", node_id);
            attributes.str("service.name", service_name);
            attributes.str("service.instance.id", &process.0);
        });
        let mut scope = Vec::new();
        otlp::message(&mut scope, 1, |scope| {
            otlp::bytes(scope, 1, SCOPE_NAME.as_bytes());
            otlp::bytes(scope, 2, env!("CARGO_PKG_VERSION").as_bytes());
        });

        let (genesis_time, genesis_validators_root) = state
            .read(|view| (view.imm.genesis_time, view.imm.genesis_validators_root))
            .ok_or("telemetry needs the anchor state published")?;
        let genesis = Nanos::from_secs(genesis_time);
        let slot_duration = Nanos::from_millis(spec.slot_duration_ms());
        let network = spec.network_name();
        silver_log::info!(endpoint, node_id, process_id = %process.0, "telemetry export on");

        let bandwidth = selected(TelemetryEvents::Bandwidth)
            .then(|| {
                let context = TrafficContext {
                    network: network.to_string(),
                    genesis_validators_root,
                    genesis,
                    slot_duration,
                    client_commit: client_commit.to_owned(),
                    partial_columns: config.partial_columns().supports_sending(),
                };
                Bandwidth::new(endpoint, tokens.at(1), environment.metric_export_interval, context)
            })
            .transpose()?;
        let mut outbox = Outbox::default();
        let cl = selected(TelemetryEvents::Cl).then(|| {
            let context = ClContext {
                genesis_validators_root,
                genesis,
                slot_duration,
                client_commit: client_commit.to_owned(),
            };
            ClEvents::new(process.clone(), &context, &mut outbox)
        });
        let pq = selected(TelemetryEvents::Pq).then(|| {
            let pq = PqEvents::new(process, state, genesis, slot_duration);
            pq.context(&network, client_commit, prover_threads, &mut outbox);
            pq
        });
        Ok(Self { client, resource, scope, outbox, sent: None, pq, cl, bandwidth })
    }

    pub(crate) fn on_measurement(&mut self, measurement: PqMeasurement) {
        if let Some(pq) = &mut self.pq {
            pq.on_measurement(measurement, &mut self.outbox);
        }
        if let Some(cl) = &mut self.cl {
            cl.on_measurement(measurement, &mut self.outbox);
        }
    }

    pub(crate) fn spin(&mut self, events: &Events, registry: &Registry) {
        if let Some(cl) = &mut self.cl {
            cl.spin(&mut self.outbox);
        }
        if let Some(bandwidth) = &mut self.bandwidth {
            bandwidth.spin(events, registry, &self.resource, &self.scope, &mut self.outbox);
        }
        if let Some(outcome) = self.client.spin(events, registry) {
            let acknowledged = outcome.map(otlp::rejected_count);
            self.on_outcome(acknowledged);
        }
        if !self.client.is_idle() {
            return;
        }
        let now = Instant::now();
        match &mut self.sent {
            Some(sent) if sent.retry_at.is_some_and(|at| now < at) => return,
            Some(sent) => sent.retry_at = None,
            None => {
                let Some(batch) = self.outbox.take_due(now) else { return };
                self.sent = Some(Sent { batch, failures: 0, retry_at: None });
            }
        }
        let Self { client, resource, scope, sent, .. } = self;
        let batch = &sent.as_ref().expect("set above").batch;
        client.call(registry, |out| batch.write_request(out, resource, scope));
    }

    /// `outcome` holds the receiver's count of rejected records when the call
    /// returned OK. A valid count ends the batch: OTLP forbids a retry after
    /// a partial success.
    fn on_outcome(&mut self, outcome: Result<Result<i64, Malformed>, CallError>) {
        let Some(mut sent) = self.sent.take() else { return };
        let records = sent.batch.len();
        let retryable = match outcome {
            Ok(Ok(rejected)) if (0..=i64::from(records)).contains(&rejected) => {
                if rejected > 0 {
                    sent.batch.count_rejected(rejected as u32);
                    silver_log::warn!(rejected, records, "telemetry receiver rejected records");
                }
                return;
            }
            Ok(_) => {
                silver_log::warn!(records, "telemetry acknowledgement malformed");
                true
            }
            Err(CallError::Status(status)) => {
                silver_log::warn!(status, records, "telemetry export refused");
                RETRYABLE_STATUSES.contains(&status)
            }
            Err(CallError::Transport(reason)) => {
                silver_log::warn!(reason, records, "telemetry export failed");
                true
            }
            Err(CallError::Timeout) => {
                silver_log::warn!(records, "telemetry export timed out");
                true
            }
        };
        PqMeasurementCounters::ExportErrors.inc();
        sent.failures += 1;
        if retryable && sent.failures < MAX_ATTEMPTS {
            sent.retry_at = Some(Instant::now() + RETRY_DELAY);
            self.sent = Some(sent);
        } else {
            sent.batch.count_dropped();
        }
    }
}

/// The value of `name` in a `key=value,...` list. Values are taken verbatim,
/// with no percent-decoding.
fn resource_attribute<'a>(attributes: &'a str, name: &str) -> Option<&'a str> {
    attributes
        .split(',')
        .filter_map(|pair| pair.split_once('='))
        .find(|(key, _)| key.trim() == name)
        .map(|(_, value)| value.trim())
        .filter(|value| !value.is_empty())
}

fn uuid_v4() -> io::Result<String> {
    let mut random = [0; 16];
    File::open("/dev/urandom")?.read_exact(&mut random)?;
    random[6] = random[6] & 0x0f | 0x40;
    random[8] = random[8] & 0x3f | 0x80;
    let bits = u128::from_be_bytes(random);
    Ok(format!(
        "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
        bits >> 96,
        bits >> 80 & 0xffff,
        bits >> 64 & 0xffff,
        bits >> 48 & 0xffff,
        bits & 0xffff_ffff_ffff
    ))
}

#[cfg(test)]
mod tests;
