mod control;
mod counters;
mod dedup;
mod field_budget;
#[path = "generated/protobuf.gossipsub.rs"]
#[allow(dead_code)]
#[rustfmt::skip]
#[allow(clippy::all)]
mod generated;
mod handler;
mod mcache;
mod message;
mod partial;
mod publish_budget;

pub use control::{
    copy_grafts_to_protobuf_output, copy_prunes_to_protobuf_output,
    copy_subscribes_to_protobuf_output, copy_unsubscribes_to_protobuf_output,
};
pub use counters::SeacastCounters;
pub use handler::GossipHandler;
#[cfg(feature = "seacast")]
pub use handler::SeacastTuning;
pub use partial::{
    ColumnGroupKey, ColumnIngress, PartialFrame, PartialInbound, PartialMetadataReceived,
    PartsMetadata,
    aggregate::{
        AGGREGATE_PIECE_BYTES, AGGREGATE_TOPIC, AggregateGroup, AggregateHeader, AggregateParts,
        AggregatePartsSource, AggregatePiece, PartialAggregateReceived, write_aggregate_partial,
    },
};
use silver_common::{
    GossipMsgOut, GossipTraffic, NewGossipMsg, PeerEvent, TCacheRead, WoofMeasurement,
};

/// Events emitted by the GossipHandler.
/// Beacon State's word on what the SEACAST handler handed it: a body decoded,
/// or the header of an aggregate in EIP-8529's messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeacastVerdict {
    /// Verified and accepted.
    Passed,
    /// Valid, and nothing new: already seen, or covered by what was.
    Seen,
    /// Not tellable now, and no fault of a sender.
    Unverifiable,
    Rejected,
}

#[allow(clippy::large_enum_variant)]
pub enum GossipHandlerEvent {
    PartialMetadata(PartialMetadataReceived),
    PartialAggregate(PartialAggregateReceived),
    PeerEvent(PeerEvent),
    NewGossip(NewGossipMsg),
    WoofMeasurement(WoofMeasurement),
    SendGossip(GossipMsgOut),
    /// A framed Waggle message to a peer, on the stream it opened for
    /// `topic` (`WAGGLE_TOPICS`).
    SendWaggle {
        peer_id: usize,
        topic: u8,
        tcache: TCacheRead,
        traffic: GossipTraffic,
    },
    /// Our Waggle stream for `topic` to a peer is opened if there is none:
    /// its subscription is written, and the peer's messages are read on it.
    OpenWaggle {
        peer_id: usize,
        topic: u8,
    },
}
