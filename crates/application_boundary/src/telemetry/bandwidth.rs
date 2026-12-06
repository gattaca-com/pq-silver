//! The bandwidth profile of `eth.telemetry/0.6`: `eth.cl.traffic_context` as
//! a log record. No direction is observed at the boundary the profile fixes,
//! so no `eth.cl.gossip.*` series is exported.

use std::time::{Duration, Instant};

use silver_common::{GossipCategory, IngestionTime, Nanos};

use super::{
    Event, Outbox,
    otlp::{KeyValues, Values},
};

/// The profile allows one context a minute. A reconnected receiver gets the
/// context again within this time.
const CONTEXT_INTERVAL: Duration = Duration::from_secs(60);

/// The profile's limit on a capability string.
const TEXT_MAX: usize = 256;

struct Capability {
    status: &'static str,
    hook: &'static str,
    dispatch_before_hook: &'static str,
}

const RECEIVE: Capability = Capability {
    status: "not_exposed",
    hook: "not exposed: the count in GossipHandler::spin_inner (crates/gossip/src/handler.rs) \
           skips a publish entry without a data field, which the profile counts. A frame over the \
           peer's byte rate is dropped before the count.",
    dispatch_before_hook: "the network tile queues whole frames for the control tile, which \
                           decodes them",
};
const TRANSMIT: Capability = Capability {
    status: "not_exposed",
    hook: "not exposed: the count in Peer::queue_gossip (crates/network/src/p2p/quic/peer.rs) \
           parses each queued frame again for its length, which the profile forbids. A frame whose \
           slot is reused under that read is queued uncounted, with no capture.dropped.",
    dispatch_before_hook: "spine queue from the control tile to the network tile",
};
const NO_ENVELOPE_TOPIC: Capability = Capability {
    status: "not_applicable",
    hook: "the fork schedule has no Gloas fork, so no execution payload envelope topic exists",
    dispatch_before_hook: "none",
};
const PARTIAL: Capability = Capability {
    status: "not_exposed",
    hook: "not exposed: no hook counts partial messages",
    dispatch_before_hook: "unknown",
};

impl Capability {
    fn write(&self, to: &mut KeyValues, direction: &str) {
        debug_assert!(self.hook.len() <= TEXT_MAX && self.dispatch_before_hook.len() <= TEXT_MAX);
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
    pub(super) gloas_scheduled: bool,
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
            data.str("eth.cl.traffic.instrumentation_revision", "silver-bandwidth-4");
            data.str("eth.cl.traffic.deployment_ref", "unknown");
            data.str("eth.cl.traffic.subscription_config_ref", "unknown");
            data.list("eth.cl.traffic.descriptors", |descriptors| self.descriptors(descriptors));
        });
    }

    fn descriptors(&self, to: &mut Values) {
        let complete = GossipCategory::ALL.map(|category| {
            let no_topic =
                category == GossipCategory::ExecutionPayloadEnvelope && !self.gloas_scheduled;
            let (rx, tx) = if no_topic {
                (&NO_ENVELOPE_TOPIC, &NO_ENVELOPE_TOPIC)
            } else {
                (&RECEIVE, &TRANSMIT)
            };
            (category, "complete_payload", "snappy", rx, tx)
        });
        let partial = ["partial_body", "partial_metadata"].map(|representation| {
            (GossipCategory::DataAvailability, representation, "opaque", &PARTIAL, &PARTIAL)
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

pub(super) struct Bandwidth {
    context: TrafficContext,
    context_due: Instant,
}

impl Bandwidth {
    pub(super) fn new(context: TrafficContext) -> Self {
        Self { context, context_due: Instant::now() }
    }

    pub(super) fn spin(&mut self, outbox: &mut Outbox) {
        let now = Instant::now();
        if now >= self.context_due {
            self.context.record(outbox);
            self.context_due = now + CONTEXT_INTERVAL;
        }
    }
}
