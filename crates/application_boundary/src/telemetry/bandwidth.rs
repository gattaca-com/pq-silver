//! The bandwidth profile of `eth.telemetry/0.4`: `eth.cl.traffic_context` as
//! a log record, and the gossip payload totals as cumulative OTLP metrics on
//! a call path of their own.

use std::{
    array,
    time::{Duration, Instant},
};

use mio::{Events, Registry, Token};
use silver_common::{
    GossipCategory, GossipPayloadCopies, GossipPayloadTotal, IngestionTime, Nanos,
    PqMeasurementCounters,
};

use super::{
    CALL_TIMEOUT, Event, Outbox, RETRY_DELAY,
    otlp::{self, KeyValues, Malformed, Values},
};
use crate::grpc::{CallError, GrpcClient};

const EXPORT_PATH: &str = "/opentelemetry.proto.collector.metrics.v1.MetricsService/Export";
/// The profile allows one context a minute. A reconnected receiver gets the
/// context again within this time.
const CONTEXT_INTERVAL: Duration = Duration::from_secs(60);
const AGGREGATION_TEMPORALITY_CUMULATIVE: u64 = 2;

const DIRECTIONS: [(GossipPayloadCopies, &str); 2] =
    [(GossipPayloadCopies::Received, "receive"), (GossipPayloadCopies::Queued, "transmit")];
const SERIES: usize = DIRECTIONS.len() * GossipCategory::ALL.len();
/// `start_time_unix_nano`, `time_unix_nano` and `as_int`: a tag and 8 bytes
/// each.
const POINT_FIXED_BYTES: usize = 3 * (1 + 8);

struct Capability {
    status: &'static str,
    hook: &'static str,
    dispatch_before_hook: &'static str,
}

const RECEIVE: Capability = Capability {
    status: "observed",
    hook: "silver_gossip GossipHandler::spin_inner: each RPC.publish entry with data on a known \
           topic, before the StrictNoSign check, deduplication and validation",
    dispatch_before_hook: "the network tile queues whole frames for the gossip tile, which \
                           decodes them",
};
const TRANSMIT: Capability = Capability {
    status: "observed",
    hook: "silver_network Peer::queue_gossip: publish frame placed in the peer's outbound ring; \
           a full ring evicts its oldest frame",
    dispatch_before_hook: "spine queue from the control tile to the network tile",
};
const UNCOUNTED: Capability = Capability {
    status: "not_exposed",
    hook: "partial messages are not counted",
    dispatch_before_hook: "unknown",
};

impl Capability {
    fn write(&self, to: &mut KeyValues, direction: &str) {
        to.map(direction, |capability| {
            capability.str("status", self.status);
            capability.str("hook", self.hook);
            capability.str("dispatch_before_hook", self.dispatch_before_hook);
        });
    }
}

pub(super) struct TrafficContext {
    pub(super) network: String,
    pub(super) genesis_validators_root: [u8; 32],
    pub(super) genesis: Nanos,
    pub(super) slot_duration: Nanos,
    pub(super) client_commit: String,
    /// The node serves partial data-column messages.
    pub(super) partial_columns: bool,
}

impl TrafficContext {
    pub(super) fn record(&self, out: &mut Outbox) {
        out.record(Event::TrafficContext, IngestionTime::now().real(), None, |data| {
            data.str("eth.cl.traffic.network", &self.network);
            data.hex("eth.cl.traffic.genesis_validators_root", &self.genesis_validators_root);
            data.decimal("eth.cl.traffic.genesis_time_unix_ns", self.genesis.0);
            data.decimal("eth.cl.traffic.slot_duration_ns", self.slot_duration.0);
            let revision = format!("silver/{}", self.client_commit);
            data.str("eth.cl.traffic.client_version", &revision);
            // The gossip stack is in-tree.
            data.str("eth.cl.traffic.network_library_revision", &revision);
            data.str("eth.cl.traffic.instrumentation_revision", "silver-bandwidth-1");
            data.str("eth.cl.traffic.deployment_ref", "unknown");
            data.str("eth.cl.traffic.subscription_config_ref", "unknown");
            data.list("eth.cl.traffic.descriptors", |descriptors| self.descriptors(descriptors));
        });
    }

    fn descriptors(&self, to: &mut Values) {
        let complete = GossipCategory::ALL
            .map(|category| (category, "complete_payload", "snappy", &RECEIVE, &TRANSMIT));
        let partial = ["partial_body", "partial_metadata"].map(|representation| {
            (GossipCategory::DataAvailability, representation, "opaque", &UNCOUNTED, &UNCOUNTED)
        });
        let partial = partial.iter().filter(|_| self.partial_columns);

        for (id, (category, representation, encoding, rx, tx)) in
            complete.iter().chain(partial).enumerate()
        {
            to.map(|descriptor| {
                descriptor.int("id", id as u64);
                descriptor.str("category", category.name());
                descriptor.str("protocol", "gossipsub");
                descriptor.str("representation", representation);
                descriptor.str("encoding", encoding);
                rx.write(descriptor, "rx");
                tx.write(descriptor, "tx");
            });
        }
    }
}

struct Series {
    copies: GossipPayloadCopies,
    category: GossipCategory,
    /// `NumberDataPoint.attributes`, framed.
    attributes: Vec<u8>,
}

/// One reading of every series.
struct Reading<'a> {
    series: &'a [Series; SERIES],
    totals: [GossipPayloadTotal; SERIES],
    since: Nanos,
    at: Nanos,
}

impl<'a> Reading<'a> {
    fn take(series: &'a [Series; SERIES], since: Nanos) -> Self {
        Self {
            series,
            totals: array::from_fn(|at| series[at].copies.total(series[at].category)),
            since,
            at: IngestionTime::now().real(),
        }
    }

    /// Appends the `ExportMetricsServiceRequest`. `resource` and `scope` are
    /// those fields, framed.
    fn write_request(&self, out: &mut Vec<u8>, resource: &[u8], scope: &[u8]) {
        otlp::message(out, 1, |resource_metrics| {
            resource_metrics.extend_from_slice(resource);
            otlp::message(resource_metrics, 2, |scope_metrics| {
                scope_metrics.extend_from_slice(scope);
                self.write_sum(scope_metrics, "eth.cl.gossip.io", "By", |total| total.bytes);
                self.write_sum(scope_metrics, "eth.cl.gossip.messages", "{message}", |total| {
                    total.copies
                });
            });
        });
    }

    fn write_sum(
        &self,
        out: &mut Vec<u8>,
        name: &str,
        unit: &str,
        value: impl Fn(&GossipPayloadTotal) -> u64,
    ) {
        otlp::message(out, 2, |metric| {
            otlp::bytes(metric, 1, name.as_bytes());
            otlp::bytes(metric, 3, unit.as_bytes());
            otlp::message(metric, 7, |sum| {
                for (series, total) in self.series.iter().zip(&self.totals) {
                    otlp::delimiter(sum, 1, POINT_FIXED_BYTES + series.attributes.len());
                    otlp::fixed64(sum, 2, self.since.0);
                    otlp::fixed64(sum, 3, self.at.0);
                    otlp::fixed64(sum, 6, value(total));
                    sum.extend_from_slice(&series.attributes);
                }
                otlp::uint(sum, 2, AGGREGATION_TEMPORALITY_CUMULATIVE);
                otlp::uint(sum, 3, true.into());
            });
        });
    }
}

pub(super) struct Bandwidth {
    client: GrpcClient,
    context: TrafficContext,
    context_due: Instant,
    series: [Series; SERIES],
    counting_since: Nanos,
    interval: Duration,
    export_due: Instant,
}

impl Bandwidth {
    pub(super) fn new(
        endpoint: &str,
        token: Token,
        interval: Duration,
        context: TrafficContext,
    ) -> Result<Self, String> {
        let client = GrpcClient::new(endpoint, EXPORT_PATH, &[], CALL_TIMEOUT, token)?;
        let series = array::from_fn(|at| {
            let (copies, direction) = DIRECTIONS[at / GossipCategory::ALL.len()];
            let category = GossipCategory::ALL[at % GossipCategory::ALL.len()];
            let mut attributes = Vec::new();
            let mut to = KeyValues::new(&mut attributes, 7);
            to.str("eth.cl.gossip.category", category.name());
            to.str("eth.cl.gossip.representation", "complete_payload");
            to.str("network.io.direction", direction);
            Series { copies, category, attributes }
        });
        GossipPayloadCopies::enable();
        let now = Instant::now();
        Ok(Self {
            client,
            context,
            context_due: now,
            series,
            counting_since: IngestionTime::now().real(),
            interval,
            export_due: now + interval,
        })
    }

    /// A point is not retried: the next one carries the same totals.
    pub(super) fn spin(
        &mut self,
        events: &Events,
        registry: &Registry,
        resource: &[u8],
        scope: &[u8],
        outbox: &mut Outbox,
    ) {
        if let Some(outcome) = self.client.spin(events, registry) {
            let acknowledged = outcome.map(otlp::rejected_count);
            self.on_outcome(acknowledged);
        }
        let now = Instant::now();
        if now >= self.context_due {
            self.context.record(outbox);
            self.context_due = now + CONTEXT_INTERVAL;
        }
        if now < self.export_due || !self.client.is_idle() {
            return;
        }
        self.export_due = now + self.interval;
        let reading = Reading::take(&self.series, self.counting_since);
        self.client.call(registry, |out| reading.write_request(out, resource, scope));
    }

    fn on_outcome(&mut self, outcome: Result<Result<i64, Malformed>, CallError>) {
        match outcome {
            Ok(Ok(0)) => return,
            Ok(Ok(rejected)) if rejected > 0 => {
                PqMeasurementCounters::MetricPointsRejected.add(rejected as u64);
                silver_log::warn!(rejected, "telemetry receiver rejected metric points");
            }
            failure => {
                PqMeasurementCounters::MetricExportErrors.inc();
                silver_log::warn!(?failure, "gossip metrics export failed");
            }
        }
        self.export_due = self.export_due.max(Instant::now() + RETRY_DELAY);
    }
}
