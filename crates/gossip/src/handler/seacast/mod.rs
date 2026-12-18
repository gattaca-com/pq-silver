//! SEACAST on gossipsub (`seacast-bindings.md` §4) for the execution payload
//! envelope and the signed aggregate: a body is cut into Reed-Solomon coded
//! chunks, each a message on its chunk topic, and offers, holdings and asks
//! travel as strings among the ids of IHAVE, IDONTWANT and IWANT. The
//! payload's topic is Prysm's (`seacast-devnet`); the chunk's frame and the
//! group's key are `seacast-lite.md`'s `Chunk` and `group_key`. The
//! aggregates' topic has the same frame.
//!
//! One `seacast_core::SeacastNode` runs every chunk topic, each a type of its
//! own, on the control tile's thread with level 1 and the decode inline. A
//! chunk, an IHAVE and a subscription name their topic, which gives the type;
//! an IWANT and an IDONTWANT entry name none and are of the type whose store
//! has the group. The mesh is the peer manager's: a peer is pushed to while it
//! is in the mesh of the chunk topic and subscribed to it. A decoded body is
//! handed on as a message received on the topic it is whole on. A group's
//! level 2 ends with Beacon State's verdict on that message.

mod admission;
mod host;
mod publication;
mod store;
mod wire;
mod woof;

use std::time::{Duration, Instant};

use fxhash::FxHashMap;
use seacast_codec::{
    ChunkBytes, SnappyBlockCompressor, VecBufferPool, build_group, group_id, leaf_hash,
};
use seacast_core::{
    Ask, BoundedDeferredStore, ChunkMsg, DispatchOutcome, GroupId, NodeConfig, NodeId, PeerId,
    PenaltyReason, PreallocVec, QueueEntry, Rpc, RuntimeEnv, SeacastNode, Shape, SourceOffers,
    SplitMix64, TimerEvent, Timestamp, TypeCodec, TypeId, TypeParams, ValidationResult, Want,
};
use seacast_gossipsub::{
    CONTEXT_BYTES, Layout, MAX_CHUNK_BYTES, PayloadCatalog, PayloadCodec, TopicCatalogs,
    topic_group,
};
use seacast_waggle::{
    ControlMessage, Inbound, Message, ObjectPieces, WireTypes, decode as decode_message,
    decode_object_pieces,
};
use silver_common::{
    BroadcastValidation, ForkName, GossipDomain, GossipTopic, IngestionTime,
    LOCAL_GOSSIP_STREAM_ID, LocalGossipFailure, MessageId, Nanos, NewGossipMsg, PeerConnectionId,
    PeerEvent, SeacastPolicy, SlotAggregators, SszCache, TCacheId, TCacheProducer,
    WAGGLE_AGGREGATE_TOPIC, WoofAggregateId, WoofMeasurement, msg_id_valid_snappy,
    ssz_view::{
        ATTESTATION_DATA_SIZE, AttestationPqView, COMMITTEE_BITS_SIZE_PQ,
        EXECUTION_PAYLOAD_FIXED_GLOAS, ExecutionPayloadEnvelopeView, ExecutionPayloadView,
        MAX_VALIDATORS_PER_COMMITTEE, SignedAggregateAndProofPqView,
        SignedExecutionPayloadEnvelopePqView, XMSS_SIGNATURE_SIZE,
    },
    waggle_type,
};

use self::{
    admission::{IdAdmission, IdVerdict},
    host::{Env, Host, Level1, NO_SEAT},
    store::{Buf, NoPool, Origin, Store, StoreCodec},
    wire::{Out, PeerStreams, Scratch},
    woof::{AggregateId, ChunkTree, Chunking, Header},
};
use super::GossipHandler;
use crate::{
    GossipHandlerEvent, SeacastCounters, SeacastVerdict,
    message::{copy_compressed_to_protobuf_output, ssz_ring},
};

/// A kind of body that travels as chunks.
struct Kind {
    /// The chunks' topic, and the topic the body is a message of.
    segments: GossipTopic,
    whole: GossipTopic,
    cache: TCacheId,
    store_bytes: usize,
    /// Groups admitted in a slot. The store has room for one more, ours.
    groups_per_slot: usize,
    layout: Layout,
    /// The head of the frame of a local body's chunks, where the layout has
    /// one.
    context: fn(&[u8]) -> Option<Context>,
    /// What a local body's chunks carry beside the frame.
    meta: Option<ReadMeta>,
    /// The groups are ranked by their claims: of those of a slot and
    /// committee one is forwarded.
    covers: bool,
}

/// The head of a payload chunk's frame: `slot | beacon_block_root`.
pub(super) type Context = [u8; CONTEXT_BYTES];

type ReadMeta = fn(&[u8]) -> Option<Meta>;

/// What an aggregate's chunks carry beside the frame, to a peer that is not
/// known to have it: the aggregator's claim, as
///
/// ```text
///   version            uint8, = 1
///   aggregator_index   uint64
///   data               AttestationData
///   committee_bits     Bitvector[MAX_COMMITTEES_PER_SLOT_PQ]
///   aggregation_bits   the bitlist of one committee, zero padded
///   signature          the aggregate's own
/// ```
///
/// It is not part of a chunk. Nothing in it is verified here yet: it is its
/// sender's word until level 2, as the group's rank is. To hold it to the
/// aggregator the signature is to be checked over the message these fields
/// and the root of the proof give, by the tile that has the keys.
pub(super) const META_BYTES: usize =
    1 + 8 + ATTESTATION_DATA_SIZE + COMMITTEE_BITS_SIZE_PQ + META_BITS + XMSS_SIGNATURE_SIZE;
pub(super) type Meta = [u8; META_BYTES];
const META_VERSION: u8 = 1;
const META_BITS: usize = MAX_VALIDATORS_PER_COMMITTEE / 8 + 1;
const META_DATA_AT: usize = 1 + 8;
const META_COMMITTEE_AT: usize = META_DATA_AT + ATTESTATION_DATA_SIZE;
const META_SIGNATURE_AT: usize = META_COMMITTEE_AT + COMMITTEE_BITS_SIZE_PQ + META_BITS;

/// What ranks an aggregate: `slot | committee_bits | aggregation_bits`.
pub(super) const CLAIM_BYTES: usize = 8 + COMMITTEE_BITS_SIZE_PQ + META_BITS;
pub(super) type Claim = [u8; CLAIM_BYTES];
/// A message of the chunk topics at its longest.
const MAX_MESSAGE: usize = {
    let (own, woof) = (MAX_CHUNK_BYTES + 2 + META_BYTES, Chunking::Coded.max_piece());
    if own > woof { own } else { woof }
};

fn context(slot: u64, block_root: &[u8; 32]) -> Context {
    let mut context = [0; CONTEXT_BYTES];
    context[..8].copy_from_slice(&slot.to_le_bytes());
    context[8..].copy_from_slice(block_root);
    context
}

/// An envelope's slot is its payload's `slot_number`, which the state
/// transition holds to the block's slot.
fn envelope_context(ssz: &[u8]) -> Option<Context> {
    if !SignedExecutionPayloadEnvelopePqView::check_size(ssz) {
        return None;
    }
    let message = SignedExecutionPayloadEnvelopePqView::message(ssz);
    if !ExecutionPayloadEnvelopeView::check_size(message) {
        return None;
    }
    let payload = ExecutionPayloadEnvelopeView::payload(message);
    (payload.len() >= EXECUTION_PAYLOAD_FIXED_GLOAS).then(|| {
        let block_root = ExecutionPayloadEnvelopeView::beacon_block_root(message);
        context(ExecutionPayloadView::slot_number(payload), block_root)
    })
}

/// An aggregate's frames have no context.
fn no_context(ssz: &[u8]) -> Option<Context> {
    SignedAggregateAndProofPqView::check_size(ssz).then_some([0; CONTEXT_BYTES])
}

/// The claim of a local aggregate. `None`: its votes are of more than one
/// committee, which a claim has no room for.
fn aggregate_meta(ssz: &[u8]) -> Option<Meta> {
    if !SignedAggregateAndProofPqView::check_size(ssz) {
        return None;
    }
    let bits = SignedAggregateAndProofPqView::agg_aggregation_bits(ssz);
    let mut meta = [0; META_BYTES];
    meta[0] = META_VERSION;
    meta[1..META_DATA_AT]
        .copy_from_slice(&SignedAggregateAndProofPqView::aggregator_index(ssz).to_le_bytes());
    // `Attestation`: the offset of its bits, then its data.
    let data = SignedAggregateAndProofPqView::aggregate(ssz).get(4..4 + ATTESTATION_DATA_SIZE)?;
    meta[META_DATA_AT..META_COMMITTEE_AT].copy_from_slice(data);
    let committee_end = META_COMMITTEE_AT + COMMITTEE_BITS_SIZE_PQ;
    meta[META_COMMITTEE_AT..committee_end]
        .copy_from_slice(SignedAggregateAndProofPqView::agg_committee_bits(ssz));
    meta[committee_end..META_SIGNATURE_AT].get_mut(..bits.len())?.copy_from_slice(bits);
    meta[META_SIGNATURE_AT..].copy_from_slice(SignedAggregateAndProofPqView::signature(ssz));
    Some(meta)
}

/// A received claim. `None`: not one of this version.
fn read_meta(attachment: &[u8]) -> Option<&Meta> {
    <&Meta>::try_from(attachment).ok().filter(|meta| meta[0] == META_VERSION)
}

/// The slot is the first field of `AttestationData`.
fn claim_of(meta: &Meta) -> Claim {
    let mut claim = [0; CLAIM_BYTES];
    claim[..8].copy_from_slice(&meta[META_DATA_AT..META_DATA_AT + 8]);
    claim[8..].copy_from_slice(&meta[META_COMMITTEE_AT..META_SIGNATURE_AT]);
    claim
}

/// Where the `aggregation_bits` start in a claim.
const VOTES_AT: usize = 8 + COMMITTEE_BITS_SIZE_PQ;

/// The claim of the `Attestation` of a header. `None`: its votes are of more
/// than one committee.
fn claim_of_aggregate(aggregate: &[u8]) -> Option<Claim> {
    let bits = AttestationPqView::aggregation_bits(aggregate);
    let mut claim = [0; CLAIM_BYTES];
    claim[..8].copy_from_slice(&AttestationPqView::data(aggregate).slot().to_le_bytes());
    claim[8..VOTES_AT].copy_from_slice(AttestationPqView::committee_bits(aggregate));
    claim[VOTES_AT..].get_mut(..bits.len())?.copy_from_slice(bits);
    Some(claim)
}

/// Whether the aggregate of `held` has every vote of the aggregate of `new`,
/// on the same slot and committee.
pub(super) fn covers(held: &Claim, new: &Claim) -> bool {
    held[..VOTES_AT] == new[..VOTES_AT] &&
        new[VOTES_AT..].iter().any(|&bits| bits != 0) &&
        held[VOTES_AT..].iter().zip(&new[VOTES_AT..]).all(|(held, new)| new & !held == 0)
}

const PAYLOADS: usize = 0;
const AGGREGATES: usize = WAGGLE_AGGREGATE_TOPIC;
const KINDS: [Kind; 2] = [
    Kind {
        segments: GossipTopic::ExecutionPayloadSegment,
        whole: GossipTopic::ExecutionPayload,
        cache: TCacheId::ControlSeacast,
        store_bytes: 128 << 20,
        groups_per_slot: 2,
        layout: Layout::Payload,
        context: envelope_context,
        meta: None,
        covers: false,
    },
    // An aggregate of every aggregator of every subnet.
    Kind {
        segments: GossipTopic::BeaconAggregateAndProofSegment,
        whole: GossipTopic::BeaconAggregateAndProof,
        cache: TCacheId::ControlSeacastAggregates,
        store_bytes: 512 << 20,
        groups_per_slot: 16 * 4,
        layout: Layout::Attached,
        context: no_context,
        meta: Some(aggregate_meta),
        covers: true,
    },
];
const _: () = assert!(
    silver_common::PAYLOAD_SEGMENT_MIN == seacast_gossipsub::CHUNK_FIXED &&
        silver_common::PAYLOAD_SEGMENT_MAX == MAX_CHUNK_BYTES
);
/// Connection indices the node has a slot for.
const MAX_PEERS: usize = 1280;
/// Queue entries written in one pass, over all peers.
const WRITE_BUDGET: usize = 4096;
const MAX_N: usize = seacast_codec::MAX_PLAIN_CHUNKS;

type Catalog = TopicCatalogs<Host, StoreCodec>;

/// The handler's SEACAST state. The node is made on the first PQ digest,
/// since a chunk topic and its chunk ids bind it.
pub(super) struct Seacast {
    /// The connections, for the node made after them.
    peers: FxHashMap<usize, SeacastPeer>,
    core: Option<Box<Core>>,
    /// A body sent as chunks is not sent whole, and one decoded from chunks
    /// is not forwarded whole: an envelope and an aggregate alike.
    payload_only: bool,
    /// The whole topic of each kind is not subscribed.
    segments_only: bool,
    /// Off: aggregates travel whole only, and their segment topic is unused.
    aggregates: bool,
    /// Off: envelopes travel whole only, and their segment topic is unused.
    payloads: bool,
    tuning: SeacastTuning,
    prepared: Vec<publication::PreparedWoof>,
    /// Kept outside the node: Beacon State's word on a slot can come before
    /// the node is made at the fork.
    admission: IdAdmission,
}

/// The node's push degrees and its bounds on slow links, from the host's
/// config. Read when the node is made.
#[derive(Clone, Copy, Debug)]
pub struct SeacastTuning {
    pub measure_woof: bool,
    pub policy: SeacastPolicy,
    pub r: usize,
    pub r_fast: usize,
    pub slow_push_pct: u8,
    pub fast_push_pct: u8,
    pub slow_offer_pct: u8,
    pub slow_ask_pct: u8,
    pub offer_peers: usize,
    /// A link is slow from its gossip falling behind until it has caught up
    /// and this long has passed since it last fell behind.
    pub link_slow_for: Duration,
    /// The node's uplink, in bits per second (`NodeConfig::uplink_bps`).
    pub uplink_bps: f64,
    /// `NodeConfig::fast_uplink_bps`.
    pub fast_uplink_bps: f64,
    /// `NodeConfig::stripe_uplink_bps`.
    pub stripe_uplink_bps: f64,
    /// Legacy SEACAST messages without pieces use the type's control topic.
    /// The default sends them on its chunk topic.
    pub waggle_control_stream: bool,
    /// An aggregate travels in the messages of EIP-8529: its id, its header
    /// with the first chunk to a peer, its proof in 64 chunks. Off, the
    /// default: in SEACAST's own frames. Every node of a network runs the
    /// same.
    pub woof: bool,
    /// With `woof`: the 64 chunks are 32 of the proof and 32 of parity, in
    /// place of the EIP's 64 slices.
    pub woof_coded: bool,
    /// Whole slots a group is kept after its own, and where any, the
    /// disparity of the clocks past the last. `None`, the default: none, and
    /// for an aggregate under a WOOF policy the EIP's tracking window.
    pub retention_slots: Option<u64>,
    /// Off, an aggregate whose votes another of its slot and committee has
    /// is forwarded all the same: the store ranks none and holds none back.
    /// A source skips its own so covered either way.
    pub aggregate_coverage_check: bool,
}

impl Default for SeacastTuning {
    fn default() -> Self {
        Self {
            measure_woof: false,
            policy: SeacastPolicy::Woof,
            r: 2,
            r_fast: 6,
            slow_push_pct: 100,
            fast_push_pct: 100,
            slow_offer_pct: 50,
            slow_ask_pct: 50,
            offer_peers: usize::MAX,
            link_slow_for: Duration::from_secs(24),
            uplink_bps: 50e6,
            fast_uplink_bps: 500e6,
            stripe_uplink_bps: 1000e6,
            waggle_control_stream: false,
            woof: false,
            woof_coded: false,
            retention_slots: None,
            aggregate_coverage_check: true,
        }
    }
}

/// A connection as the node is told it, kept for the node made after it.
#[derive(Clone, Copy)]
struct SeacastPeer {
    connection: PeerConnectionId,
    node_id: NodeId,
    /// The topics (`WAGGLE_TOPICS`) of the peer's open Waggle streams, a bit
    /// a topic.
    open_topics: u8,
}

impl SeacastPeer {
    fn new(connection: PeerConnectionId, node_id: NodeId) -> Self {
        Self { connection, node_id, open_topics: 0 }
    }

    fn set_open(&mut self, topic: u8, open: bool) {
        let Some(bit) = 1u8.checked_shl(topic.into()) else { return };
        match open {
            true => self.open_topics |= bit,
            false => self.open_topics &= !bit,
        }
    }

    fn open_topics(self) -> impl Iterator<Item = u8> {
        (0..u8::BITS as u8).filter(move |topic| self.open_topics & (1 << topic) != 0)
    }
}

impl Seacast {
    fn connected(&self, peer: PeerConnectionId) -> bool {
        self.peers.get(&peer.index()).is_some_and(|known| known.connection == peer)
    }

    fn enabled(&self, kind: usize) -> bool {
        match kind {
            PAYLOADS => self.payloads,
            _ => self.aggregates,
        }
    }
}

impl Default for Seacast {
    fn default() -> Self {
        Self {
            peers: FxHashMap::default(),
            core: None,
            payload_only: true,
            segments_only: true,
            aggregates: true,
            payloads: true,
            tuning: SeacastTuning::default(),
            prepared: Vec::new(),
            admission: IdAdmission::default(),
        }
    }
}

/// A chunk topic of the node. Its type's id is its place in `Core::topics`,
/// which is its kind's in `KINDS`.
struct Topic {
    kind: &'static Kind,
    /// The topic's wire name, which the chunk ids bind.
    name: String,
}

/// A body decoded and handed on as `hash`, awaiting Beacon State's verdict.
struct Awaiting {
    hash: MessageId,
    group: GroupId,
    body: Buf,
    /// Handed on a second time: Beacon State gave no word on the first.
    again: bool,
}

struct Core {
    topics: Vec<Topic>,
    node: SeacastNode<Buf>,
    catalog: Catalog,
    env: Env,
    rng: SplitMix64,
    deferred: BoundedDeferredStore,
    domain: GossipDomain,
    /// The object types on the wire: the aggregates are 3 there
    /// (`seacast-bindings.md` §1.2 numbers 1 and 2 for cells).
    wire: WireTypes,
    /// `SeacastTuning::waggle_control_stream`.
    control_stream: bool,
    /// The headers handed to Beacon State for the level 1 of their groups,
    /// each as the message it went as.
    checking: Vec<(MessageId, GroupId)>,
    /// The groups whose header Beacon State could not tell of: handed again
    /// at the next block it announces.
    unverified: Vec<GroupId>,
    start: Instant,
    /// A received chunk, decompressed.
    frame: Vec<u8>,
    decoder: snap::raw::Decoder,
    out: Scratch,
    rebuilt: PreallocVec<ChunkMsg<Buf>>,
    awaiting: Vec<Awaiting>,
    /// The asks written, by peer, group key and index, with the slot they
    /// were written in: a chunk from that peer answers one, for the counters.
    asked: FxHashMap<(usize, [u8; 32], u32), u64>,
    /// The peers whose links are slow: when the network tile last told that
    /// the gossip to it fell behind, and until when once it caught up (`None`
    /// while behind).
    slow: Vec<(usize, Instant, Option<Instant>)>,
    link_slow_for: Duration,
    /// By peer: its Waggle streams, and the JOINs that wait for them.
    streams: Vec<PeerStreams>,
    /// When the first of our streams that peers closed is to be opened
    /// again.
    next_reopen: Option<Timestamp>,
}

/// Counts what leaves in `entry`: its chunk, pushed or asked for, and the
/// indices its offers and asks name.
fn count_sent(entry: &QueueEntry<Buf>) {
    if entry.chunk.is_some() {
        match entry.solicited {
            true => SeacastCounters::ChunksAnswered.inc(),
            false => SeacastCounters::ChunksPushed.inc(),
        }
    }
    let offered: u32 = entry.haves.iter().filter(|h| h.offer).map(|h| h.bits.popcount()).sum();
    if offered > 0 {
        SeacastCounters::OfferIndicesSent.add(offered as u64);
    }
    let asked: u32 = entry.wants.iter().map(|w| w.bits.popcount()).sum();
    if asked > 0 {
        SeacastCounters::AskIndicesSent.add(asked as u64);
    }
}

fn wire_topic(domain: GossipDomain, topic: GossipTopic) -> String {
    topic.to_wire(&hex::encode(domain.digest()))
}

fn node_id(peer: &silver_common::PeerId) -> NodeId {
    seacast_codec::sha256(peer.as_bytes())
}

impl Core {
    fn new(
        kinds: &'static [Kind],
        payloads: bool,
        domain: GossipDomain,
        tuning: SeacastTuning,
        now: Instant,
    ) -> Self {
        let mut config = NodeConfig {
            uplink_bps: tuning.uplink_bps,
            fast_uplink_bps: tuning.fast_uplink_bps,
            stripe_uplink_bps: tuning.stripe_uplink_bps,
            ..NodeConfig::default()
        };
        config.capacities.max_peers = MAX_PEERS;
        let node = SeacastNode::new(config);
        let mut env = Env::new();
        env.schedule_after(node.heartbeat_delay(), TimerEvent::Heartbeat);
        let woof = tuning.woof.then_some(match tuning.woof_coded {
            true => Chunking::Coded,
            false => Chunking::Plain,
        });
        let topics: Vec<Topic> = kinds
            .iter()
            .enumerate()
            .map(|(t, kind)| {
                let topic =
                    if t == AGGREGATES && woof.is_some() { kind.whole } else { kind.segments };
                Topic { kind, name: wire_topic(domain, topic) }
            })
            .collect();
        let of = |(t, topic): (usize, &Topic)| {
            let (object_type, kind) = (TypeId(t as u8), topic.kind);
            let is_woof_wire = woof.is_some() && t == AGGREGATES;
            let kept =
                tuning.retention_slots.unwrap_or(if is_woof_wire && tuning.policy.is_woof() {
                    woof::TRACKED_SLOTS
                } else {
                    0
                });
            let codec = StoreCodec {
                inner: PayloadCodec::with_layout(
                    object_type,
                    kind.layout,
                    NoPool,
                    topic.name.as_bytes(),
                ),
                store: Store::new(
                    kind.cache,
                    kind.store_bytes,
                    kind.groups_per_slot + 1,
                    2 + kept as usize,
                    kind.covers && tuning.aggregate_coverage_check,
                ),
                object_type,
                woof: woof.filter(|_| t == AGGREGATES),
            };
            let mut host = Host::new(MAX_PEERS, kind.groups_per_slot);
            host.kept = kept;
            // The header of an aggregate in EIP-8529's messages is Beacon
            // State's to check before a chunk of it is forwarded.
            host.by_header = is_woof_wire;
            host.any_group = tuning.policy == SeacastPolicy::PullOnly || !host.by_header;
            let mut catalog = PayloadCatalog::of(object_type, host, codec, domain.digest());
            let params = &mut catalog.params;
            let (m, symmetric) = (params.relations.m, params.relations.symmetric);
            let max_chunk =
                woof.filter(|_| is_woof_wire).map_or(MAX_CHUNK_BYTES, Chunking::max_chunk);
            *params = match tuning.policy {
                SeacastPolicy::Woof => TypeParams::woof(max_chunk),
                SeacastPolicy::WoofPullOnly => {
                    let mut params = TypeParams::woof_pull_only(max_chunk);
                    // Publish pushes, while the zero phase disables relay pushes.
                    params.push.eager = true;
                    params
                }
                SeacastPolicy::Seacast | SeacastPolicy::PullOnly => {
                    let mut p = match tuning.policy {
                        SeacastPolicy::PullOnly => TypeParams::pull_only(),
                        _ => TypeParams::seacast(),
                    };
                    p.push.r = tuning.r;
                    p.push.r_fast = tuning.r_fast;
                    p.push.slow_push_pct = tuning.slow_push_pct;
                    p.push.fast_push_pct = tuning.fast_push_pct;
                    p.availability.slow_offer_pct = tuning.slow_offer_pct;
                    p.availability.offer_peers = tuning.offer_peers;
                    p.pull.slow_ask_pct = tuning.slow_ask_pct;
                    p.set_link_adaptive(true);
                    p
                }
            };
            params.relations.m = m;
            params.relations.symmetric = symmetric;
            // On Waggle there is no mesh: the node keeps its relations with
            // GRAFT/PRUNE. On WOOF wire, a peer's stream is the relation.
            params.relations.host_relations = is_woof_wire;
            // No write is acknowledged to this tile.
            params.availability.source_offers = SourceOffers::Publish;
            // Off, the payloads' type keeps its id and is not run: no JOIN
            // of it is written, and nothing of it is taken.
            catalog.joined = payloads || t != PAYLOADS;
            catalog
        };
        let catalog = TopicCatalogs::new(topics.iter().enumerate().map(of).collect());
        Self {
            topics,
            node,
            catalog,
            env,
            rng: SplitMix64::new(Nanos::now().0),
            deferred: BoundedDeferredStore::with_capacity(MAX_PEERS, 256, 4096),
            domain,
            wire: WireTypes::identity().with(TypeId(AGGREGATES as u8), 3),
            control_stream: tuning.waggle_control_stream,
            checking: Vec::with_capacity(
                kinds.iter().map(|kind| 2 * (kind.groups_per_slot + 1)).sum(),
            ),
            unverified: Vec::with_capacity(
                kinds.iter().map(|kind| 2 * (kind.groups_per_slot + 1)).sum(),
            ),
            start: now,
            frame: vec![0; MAX_MESSAGE],
            decoder: snap::raw::Decoder::new(),
            out: Scratch::default(),
            rebuilt: PreallocVec::with_capacity(MAX_N),
            awaiting: Vec::with_capacity(
                kinds.iter().map(|kind| 2 * (kind.groups_per_slot + 1)).sum(),
            ),
            asked: FxHashMap::with_capacity_and_hasher(4096, Default::default()),
            slow: Vec::with_capacity(MAX_PEERS),
            link_slow_for: tuning.link_slow_for,
            streams: vec![PeerStreams::default(); MAX_PEERS],
            next_reopen: None,
        }
    }

    /// The gossip to `peer` fell behind (`high`) or caught up. Slow from
    /// falling behind until caught up and `link_slow_for` past the last fall:
    /// a slot's bursts that keep falling behind keep the link slow.
    fn backlog(&mut self, peer: usize, high: bool, now: Instant) {
        if peer >= MAX_PEERS {
            return;
        }
        let entry = self.slow.iter_mut().find(|(slow, ..)| *slow == peer);
        match (entry, high) {
            (Some(entry), true) => (entry.1, entry.2) = (now, None),
            (Some(entry), false) => entry.2 = Some(now.max(entry.1 + self.link_slow_for)),
            (None, true) => {
                self.slow.push((peer, now, None));
                self.node.set_link_slow(peer as PeerId, true);
            }
            // Caught up from a fall before the peer's link was known.
            (None, false) => {}
        }
    }

    fn connect(&mut self, peer: usize, id: NodeId) {
        if peer < MAX_PEERS {
            for of in &mut self.catalog.types {
                of.host.set_node_id(peer as PeerId, id);
            }
            self.streams[peer] = PeerStreams::default();
            self.node.connect_peer(peer as PeerId, true, &mut self.env, &self.catalog);
        }
    }

    fn disconnect(&mut self, peer: usize) {
        if peer < MAX_PEERS {
            self.node.disconnect_peer(peer as PeerId, &mut self.env, &mut self.deferred);
            self.slow.retain(|&(slow, ..)| slow != peer);
            self.asked.retain(|&(asked, ..), _| asked != peer);
            self.streams[peer] = PeerStreams::default();
            for of in &mut self.catalog.types {
                of.codec.store.peer_gone(peer);
            }
        }
    }

    /// `peer` has opened its stream of `topic`, its subscription: this node
    /// writes the topic's messages to it there, and nowhere else. In
    /// EIP-8529's messages the chunk topic's stream is its JOIN and its GRAFT
    /// too: it is linked for the type and in its one relation, both ways. Our
    /// own are the stream we open to it (`FrameOut::control`). Of another
    /// type, our JOIN and the peer's waited for its streams of the type.
    fn subscribed(&mut self, peer: usize, topic: u8) {
        let Some((t, control)) = waggle_type(topic).filter(|&(t, _)| t < self.topics.len()) else {
            return;
        };
        if peer >= MAX_PEERS {
            return;
        }
        self.streams[peer].open |= 1 << topic;
        let (id, object_type) = (peer as PeerId, TypeId(t as u8));
        if self.catalog.types[t].codec.woof.is_none() {
            let streams = self.streams[peer];
            if !streams.ready(t, self.control_stream) {
                return;
            }
            // Written ahead of what the peer's JOIN queues (`seacast_flush`).
            if streams.owed & (1 << t) != 0 {
                self.env.wake_writer(id);
            }
            if let Some(join) = streams.join[t] {
                self.node.on_join(id, join, &mut self.env, &self.catalog);
            }
            return;
        }
        // The control topic's stream says nothing of the type.
        if control {
            return;
        }
        // The topic's id has the fork's digest: the peer's JOIN is as ours.
        let join = self.catalog.types[t].join;
        self.node.on_join(id, join, &mut self.env, &self.catalog);
        if !self.node.relation_added(id, object_type, 0, 0, &mut self.env, &self.catalog) {
            silver_log::warn!(peer, t, "seacast: no room for the relation of a topic's peer");
        }
    }

    /// `peer` has closed its stream of `topic`, of either lane: it has left
    /// the stream's type, whose JOIN and relations with it go.
    fn leave(&mut self, peer: usize, topic: u8) {
        let Some((t, _)) = waggle_type(topic).filter(|&(t, _)| t < self.topics.len()) else {
            return;
        };
        if peer < MAX_PEERS {
            let streams = &mut self.streams[peer];
            streams.open &= !(1 << topic);
            // Our JOIN is the first message on the peer's next streams too.
            if self.catalog.types[t].codec.woof.is_none() {
                streams.owed |= streams.joined & (1 << t);
            }
            self.node.on_leave(peer as PeerId, TypeId(t as u8));
        }
    }

    /// `peer` closed or refused our stream of `topic` while connected: it
    /// is opened again later, if the node opened it.
    fn closed_ours(&mut self, peer: usize, topic: u8) {
        let Some((t, control)) = waggle_type(topic).filter(|&(t, _)| t < self.topics.len()) else {
            return;
        };
        let lanes = self.control_stream && self.catalog.types[t].codec.woof.is_none();
        let opened =
            |streams: &&mut PeerStreams| streams.joined & (1 << t) != 0 && (!control || lanes);
        let Some(streams) = self.streams.get_mut(peer).filter(opened) else {
            return;
        };
        let at = streams.reopen[topic as usize].schedule(self.env.now);
        self.next_reopen = Some(self.next_reopen.map_or(at, |next| next.min(at)));
        silver_log::debug!(target: "woof", peer, topic, in_secs = at - self.env.now, "tx closed");
    }

    /// A part of a received frame, to the node.
    fn part(&mut self, peer: PeerId) -> impl FnMut(Rpc<Buf>, bool) -> bool + '_ {
        let Self { node, env, catalog, rng, deferred, .. } = self;
        move |rpc, offered| {
            let (offered, result) =
                node.on_frame_part(peer, rpc, offered, env, catalog, rng, deferred);
            if let Err(error) = result {
                silver_log::debug!(?error, "seacast: incoming chunk refused");
            }
            offered
        }
    }

    /// A chunk of type `t`, its frame compressed, and what its sender attached
    /// (an aggregate's claim, or nothing): level 1 in full, then the chunk in
    /// its place in its group's assembly. `None`: not to be given to the node.
    fn read_chunk(
        &mut self,
        peer: usize,
        t: usize,
        attachment: &[u8],
        snappy: &[u8],
    ) -> Option<ChunkMsg<Buf>> {
        let bad = |env: &mut Env| {
            env.penalties.push((peer as PeerId, PenaltyReason::InvalidChunkLevel1));
            None
        };
        let len = snap::raw::decompress_len(snappy).ok().filter(|&len| len <= MAX_MESSAGE);
        let Some(len) = len.filter(|_| self.decoder.decompress(snappy, &mut self.frame).is_ok())
        else {
            return bad(&mut self.env);
        };
        let frame = &self.frame[..len];
        let layout = self.topics[t].kind.layout;
        let PayloadCatalog { host, codec, .. } = &mut self.catalog.types[t];
        let read = codec.inner.read_frame(Buf::scratch(frame), snappy.len() as u32);
        let Some(chunk) = read.filter(|chunk| {
            codec.inner.check(chunk) && codec.inner.check_proof(chunk) == ValidationResult::Accept
        }) else {
            return bad(&mut self.env);
        };
        let f = layout.split(frame, &[])?;
        let context: Context = match layout {
            Layout::Payload => frame[..CONTEXT_BYTES].try_into().ok()?,
            Layout::Attached => [0; CONTEXT_BYTES],
        };
        // A block's root fixes its slot. An aggregate's frame names no block.
        if t == PAYLOADS && host.block_slot(f.beacon_block_root).is_some_and(|slot| slot != f.slot)
        {
            return bad(&mut self.env);
        }
        // A group's slot is the wall slot at its first chunk.
        let (key, slot) = (f.group, host.wall_slot);
        let store = &mut codec.store;
        let meta = read_meta(attachment);
        let at = match store.find(&key) {
            Some(at) => at,
            None => {
                // An aggregate's group opens with its claim. A chunk without
                // one is of a sender that took this node to have it: not
                // taken, and no fault of the sender.
                if layout == Layout::Attached && meta.is_none() {
                    return None;
                }
                let at = store.open(&key, slot, layout, &context, meta, &f.descriptor)?;
                // The claim is the sender's word until level 2.
                store.rank(at);
                at
            }
        };
        // A peer that has a chunk of the group has its claim.
        store.note_told(at, peer);
        store.note_copy(at, snappy.len());
        // The key binds the descriptor, and the payload's the chunk's slot,
        // which level 1 checked.
        debug_assert_eq!(store.descriptor(at), Some(&f.descriptor));
        // It does not bind the block root: the first chunk's stands.
        if store.context(at) != Some(&context) {
            return None;
        }
        let len = frame.len();
        let (index, head) = (f.index as usize, &frame[..len - f.data.len()]);
        match store.head(at, index) {
            // Another copy of the chunk held.
            Some(held) if held == head => {}
            Some(_) => return None,
            None => {
                store.put(at, index, head, f.data, &chunk.memo, &chunk.cached_id)?;
                store.note_sender(at, peer);
            }
        }
        Some(ChunkMsg { frame: store.chunk(at, index)?, ..chunk })
    }

    /// One message from `peer`, read on our stream of a Waggle topic of type
    /// `t`, its chunk or its control topic, read alike. `false`: a violation
    /// (`seacast-bindings.md` §1.1), for the peer to be penalised.
    fn on_waggle(
        &mut self,
        peer: usize,
        t: usize,
        msg: &[u8],
        admission: &mut IdAdmission,
    ) -> bool {
        if peer >= MAX_PEERS || t >= self.topics.len() {
            return true;
        }
        let id = peer as PeerId;
        let pieces = decode_object_pieces(msg);
        // Every message of a type in EIP-8529's messages names an aggregate.
        if let (Some(chunking), Ok(p)) = (self.catalog.types[t].codec.woof, &pieces) {
            return self.on_woof(peer, t, chunking, *p, admission);
        }
        let message = pieces.and_then(|p| decode_message(p, &self.wire));
        let Ok(message) = message else {
            return false;
        };
        let mut frame = Inbound::new();
        match message {
            // A type's messages are on its own stream.
            Message::Chunk { group, .. } if group.type_id.0 as usize != t => return false,
            Message::Control(c) if c.object_type().0 as usize != t => return false,
            // The peer's JOIN is the node's while this node can write to the
            // peer: it is kept for the peer's streams of the type.
            Message::Control(ControlMessage::Join(join)) => {
                self.streams[peer].join[t] = Some(join);
                if self.streams[peer].ready(t, self.control_stream) {
                    frame.control(ControlMessage::Join(join), &mut self.part(id));
                }
            }
            Message::Chunk { attachment, body, .. } => {
                if let Some(chunk) = self.read_chunk(peer, t, attachment, body) {
                    SeacastCounters::ChunksReceived.inc();
                    if self.asked.remove(&(peer, chunk.group.key, chunk.index)).is_some() {
                        SeacastCounters::ChunksReceivedAsked.inc();
                    }
                    frame.chunk(chunk, &mut self.part(id));
                }
            }
            Message::Control(control) => {
                match &control {
                    ControlMessage::Have(have) if have.offer => {
                        SeacastCounters::OfferIndicesReceived.add(have.bits.popcount() as u64);
                    }
                    // A peer that holds a chunk of the group has its claim.
                    ControlMessage::Have(have) => {
                        let store = &mut self.catalog.types[t].codec.store;
                        if let Some(at) = store.find(&have.group.key) {
                            store.note_told(at, peer);
                        }
                    }
                    ControlMessage::Want(want) => {
                        SeacastCounters::AskIndicesReceived.add(want.bits.popcount() as u64);
                        if !want.probe {
                            self.log_claimed_asks(peer, id, want, |_, _| false);
                        }
                    }
                    _ => {}
                }
                frame.control(control, &mut self.part(id));
            }
            Message::Skipped => {}
        }
        frame.finish(&mut self.part(id));
        self.decode();
        true
    }

    /// One message about an aggregate, in EIP-8529's messages: its
    /// `ProofChunkMetadata` is its sender's HAVE and WANT, its pieces a
    /// chunk. `false`: the EIP rejects it.
    fn on_woof(
        &mut self,
        peer: usize,
        t: usize,
        chunking: Chunking,
        p: ObjectPieces<'_>,
        admission: &mut IdAdmission,
    ) -> bool {
        let Ok(p) = seacast_woof::decode(p) else {
            return false;
        };
        let Some(id) = AggregateId::from_bytes(p.object_id) else {
            return false;
        };
        let metadata = p.metadata;
        silver_log::debug!(
            target: "woof",
            peer,
            id = %id,
            have = %format_args!("{:016x}", metadata.map_or(0, |m| m.have)),
            request = %format_args!("{:016x}", metadata.map_or(0, |m| m.request)),
            metadata = metadata.is_some(),
            piece = p.pieces.len(),
            "rx"
        );
        let PayloadCatalog { host, codec, .. } = &mut self.catalog.types[t];
        if let Some(why) = host.untracked(id.slot, self.env.now) {
            silver_log::debug!(target: "woof", peer, id = %id, why, "rx drop");
            return true;
        }
        match admission.check(peer, &id, self.domain.digest()) {
            IdVerdict::Take => {}
            IdVerdict::Ignore(why) => {
                silver_log::debug!(target: "woof", peer, id = %id, why, "rx drop");
                return true;
            }
            IdVerdict::Reject(why) => {
                silver_log::info!(
                    peer,
                    slot = id.slot,
                    aggregator = id.aggregator_index,
                    why,
                    "woof id rejected"
                );
                return false;
            }
        }
        let group = topic_group(TypeId(t as u8), id.header_root);
        let store = &mut codec.store;
        // The root commits the slot and the aggregator: an id with the root
        // of a group held and another of either is not that group's.
        match store.find(&id.header_root).map(|at| store.woof_id(at)) {
            Some(held) if held != Some(id) => {
                silver_log::debug!(target: "woof", peer, id = %id, why = "id", "rx drop");
                return false;
            }
            Some(_) => {}
            // Its tracking window has ended (EIP-8529): ignored.
            None if store.ended(&id.header_root) => {
                silver_log::debug!(target: "woof", peer, id = %id, why = "ended", "rx drop");
                return true;
            }
            // The header of another aggregate of the slot and aggregator is
            // held: not taken, and no fault of the sender.
            None if host.seated((id.slot, id.aggregator_index), &group) => {
                silver_log::debug!(target: "woof", peer, id = %id, why = "seated", "rx drop");
                return true;
            }
            None => store.note_id(id),
        }
        let mut frame = Inbound::new();
        if !p.pieces.is_empty() &&
            let Some(chunk) = self.read_piece(peer, t, chunking, &id, p.pieces)
        {
            SeacastCounters::ChunksReceived.inc();
            if self.asked.remove(&(peer, chunk.group.key, chunk.index)).is_some() {
                SeacastCounters::ChunksReceivedAsked.inc();
            }
            frame.chunk(chunk, &mut self.part(peer as PeerId));
        }
        // The chunk of a message stands whatever its metadata is.
        let store = &mut self.catalog.types[t].codec.store;
        let penalties = &mut self.env.penalties;
        let metadata = metadata.filter(|m| {
            let at = store.find(&id.header_root);
            let holds = at.is_none_or(|at| store.note_metadata(at, peer, m.have, m.request));
            if !holds {
                penalties.push((peer as PeerId, PenaltyReason::InvalidHaveBitmap));
                SeacastCounters::WoofMetadataRefused.inc();
                let (slot, have, request) = (id.slot, m.have, m.request);
                silver_log::info!(peer, slot, have, request, "woof metadata refused");
                silver_log::debug!(target: "woof", peer, id = %id, why = "metadata", "rx drop");
            }
            holds
        });
        if let Some(metadata) = metadata {
            if metadata.have != 0 {
                SeacastCounters::OfferIndicesReceived.add(metadata.have.count_ones() as u64);
                // A peer that holds a chunk of the group has its header.
                let store = &mut self.catalog.types[t].codec.store;
                if let Some(at) = store.find(&id.header_root) {
                    store.note_told(at, peer);
                }
            }
            if metadata.request != 0 {
                SeacastCounters::AskIndicesReceived.add(metadata.request.count_ones() as u64);
            }
            for message in metadata.messages(group).into_iter().flatten() {
                frame.control(message, &mut self.part(peer as PeerId));
            }
        }
        frame.finish(&mut self.part(peer as PeerId));
        self.decode();
        true
    }

    /// A chunk of the aggregate `id`, as the Snappy block of its
    /// `AggregatePiece`: read, proved to the root of the group's header,
    /// which is the piece's where the group has none, then put in its place
    /// in the group's assembly. `None`: not to be given to the node.
    fn read_piece(
        &mut self,
        peer: usize,
        t: usize,
        chunking: Chunking,
        id: &AggregateId,
        snappy: &[u8],
    ) -> Option<ChunkMsg<Buf>> {
        let bad = |env: &mut Env| {
            env.penalties.push((peer as PeerId, PenaltyReason::InvalidChunkLevel1));
            None
        };
        // The length is checked before a byte is decompressed.
        let len = snap::raw::decompress_len(snappy).ok().filter(|&len| {
            len <= chunking.max_piece() && snappy.len() <= snap::raw::max_compress_len(len)
        });
        let Some(len) = len.filter(|_| self.decoder.decompress(snappy, &mut self.frame).is_ok())
        else {
            return bad(&mut self.env);
        };
        let Some((header, chunk)) = woof::read_piece(&self.frame[..len], chunking.max_chunk())
        else {
            return bad(&mut self.env);
        };
        let (index, with_header, len) = (chunk.index, !header.is_empty(), chunk.chunk.len());
        silver_log::debug!(target: "woof", peer, id = %id, index, header = with_header, len, "rx chunk");
        // A chunk read and not given to the node, and why.
        let dropped = |why: &str| {
            silver_log::debug!(target: "woof", peer, id = %id, index, why, "rx chunk drop");
        };
        let PayloadCatalog { host, codec, .. } = &mut self.catalog.types[t];
        let (key, slot) = (id.header_root, host.wall_slot);
        let store = &mut codec.store;
        let held = store.find(&key);
        // A header is read where the group has none, and kept if the chunk
        // it came with holds to it.
        let opening = match held {
            Some(_) => None,
            // A chunk without one is of a sender that took this node to have
            // it: not taken, and no fault of the sender.
            None if header.is_empty() => {
                dropped("no header");
                return None;
            }
            None => match Header::read(header).filter(|read| read.id() == *id) {
                Some(read) => Some(read),
                None => {
                    dropped("header");
                    return bad(&mut self.env);
                }
            },
        };
        let (root, size) = match (&opening, held.and_then(|at| store.woof_root(at))) {
            (Some(read), _) => (read.proof_chunks_root, match chunking {
                Chunking::Plain => chunking.max_chunk(),
                Chunking::Coded => chunk.chunk.len(),
            }),
            (None, Some(of)) => of,
            (None, None) => return None,
        };
        // Coded, every chunk is as long as the group's first.
        let sized = chunking == Chunking::Plain || chunk.chunk.len() == size && size > 0;
        let Some(leaf) = chunk.leaf(&root).filter(|_| sized) else {
            dropped("proof");
            return bad(&mut self.env);
        };
        let at = match (held, opening) {
            (Some(at), _) => at,
            (None, Some(read)) => {
                let Some(claim) = claim_of_aggregate(read.aggregate) else {
                    return bad(&mut self.env);
                };
                let at = store.open_woof(slot, chunking, header, &read, claim, size)?;
                store.note_supplier(at, peer);
                at
            }
            (None, None) => return None,
        };
        // Another header of a group whose own waits for its word is kept, one
        // at most: checked in its place if that one is rejected.
        let group = topic_group(TypeId(t as u8), key);
        if held.is_some() && with_header && host.level1(&group) == Some(Level1::Pending) {
            let valid = || Header::read(header).is_some_and(|read| read.id() == *id);
            store.note_alternate(at, peer, header, valid);
        }
        // A peer that has a chunk of the group has its header.
        store.note_told(at, peer);
        if !store.note_sent(at, peer, chunk.index) {
            self.env.penalties.push((peer as PeerId, PenaltyReason::InvalidChunkLevel1));
            SeacastCounters::WoofChunksRefused.inc();
            silver_log::info!(peer, slot = id.slot, index = chunk.index, "woof chunk sent twice");
            dropped("twice");
            return None;
        }
        store.note_copy(at, snappy.len());
        let index = chunk.index;
        match store.head(at, index) {
            // Another copy of the chunk held.
            Some(held) if held == chunk.head => {}
            Some(_) => {
                dropped("differs");
                return None;
            }
            None => {
                let cached_id = codec.inner.chunk_id(&group, index as u32, chunk.head, chunk.chunk);
                store.put(at, index, chunk.head, chunk.chunk, &leaf, &cached_id)?;
                store.note_sender(at, peer);
            }
        }
        Some(ChunkMsg {
            group,
            index: index as u32,
            cached_id: *store.id(at, index),
            frame: store.chunk(at, index)?,
            memo: leaf,
            wire_len: snappy.len() as u32,
        })
    }

    /// Logs each index of `want` that the asker's own holding names: on record
    /// from an earlier RPC (`before`), or in this RPC (`same`), whose holdings
    /// the core applies before its asks. Either is penalised by the core.
    fn log_claimed_asks(
        &self,
        peer: usize,
        id: PeerId,
        want: &Want,
        in_rpc: impl Fn(&GroupId, u32) -> bool,
    ) {
        let record = self.node.pairs.peer_has(&(id, want.group));
        for i in want.bits.iter() {
            let before = record.is_some_and(|e| e.has(i));
            let same = in_rpc(&want.group, i);
            if !before && !same {
                continue;
            }
            let key = u64::from_be_bytes(want.group.key[..8].try_into().unwrap_or_default());
            silver_log::info!(
                peer,
                t = want.group.type_id.0,
                group = %format_args!("{key:016x}"),
                index = i,
                before,
                same,
                held = self.node.held(Ask::new(want.group, i)),
                claim_all = record.is_some_and(|e| e.claim_all),
                complete = record.is_some_and(|e| e.complete),
                ttl = record.map_or(0, |e| e.ttl),
                standing = want.standing,
                hops = want.hops,
                "seacast ask for claimed chunk"
            );
        }
    }

    /// Decodes the groups the node asked for, in place. A decoded body is
    /// handed on: its group's level 2 ends at the verdict on it.
    fn decode(&mut self) {
        while let Some((group, shape)) = self.env.to_decode.pop() {
            let Some(of) = self.catalog.types.get(group.type_id.0 as usize) else {
                continue;
            };
            let codec = &of.codec;
            // An assembly freed since: the group ends at its deadline.
            let Some(first) = codec
                .store
                .find(&group.key)
                .and_then(|at| codec.chunk_msg(at, codec.store.first(at)?, [0; 32]))
            else {
                continue;
            };
            self.rebuilt.clear();
            let object = self.catalog.decode(&group, &[first], &shape, &mut self.rebuilt);
            match object {
                Some(body) => self.env.delivered.push((group, body)),
                None => self.conclude(group, None, false),
            }
        }
    }

    /// Level 2 of `group` ran. Where it failed and so leaves its slot and
    /// committee with no group forwarded, the next best held is. Passed, the
    /// group stands for its slot and committee and none takes its place.
    /// `seen`: it did not pass as its votes are Beacon State's already.
    fn settle(&mut self, group: &GroupId, passed: bool, seen: bool) {
        let t = group.type_id.0 as usize;
        let store = &mut self.catalog.types[t].codec.store;
        let Some(at) = store.find(&group.key) else {
            return;
        };
        let was_held = store.held(&group.key) == Some(true);
        store.settle(at, passed, seen);
        let released = match passed {
            true => (was_held && store.held(&group.key) == Some(false)).then_some(group.key),
            false => store.promote(at),
        };
        if let Some(key) = released.filter(|_| self.catalog.types[t].codec.woof.is_some()) {
            self.tell_released(topic_group(group.type_id, key));
        }
    }

    /// `group` is held no longer. In EIP-8529's messages a peer told nothing
    /// of it while it was held is told what the node has of it: its `have`
    /// may not change again, and the EIP has every peer told.
    fn tell_released(&mut self, group: GroupId) {
        let Self { node, env, catalog, .. } = self;
        if node.dropped(&group) || node.expired(&group) || node.have_bits(&group).is_empty() {
            return;
        }
        let store = &catalog.types[group.type_id.0 as usize].codec.store;
        node.for_each(node.suppression_scope(&group, catalog), |node, peer| {
            if !store.announced(&group.key, peer as usize) {
                node.send_have(peer, group, env, catalog);
            }
        });
    }

    fn verdict(&mut self, hash: MessageId, verdict: SeacastVerdict) {
        if let Some(at) = self.checking.iter().position(|c| c.0 == hash) {
            let (_, group) = self.checking.swap_remove(at);
            return self.level1(group, verdict);
        }
        let Some(at) = self.awaiting.iter().position(|a| a.hash == hash) else {
            return;
        };
        let codec = &self.catalog.types[self.awaiting[at].group.type_id.0 as usize].codec;
        // No word on a body whose header passed (Beacon State's read of it
        // lapsed, say) is no failure of its proof: the body is handed on once
        // more, then its group is left undecided to the end of its slot.
        if verdict == SeacastVerdict::Unverifiable && codec.woof.is_some() {
            let a = &mut self.awaiting[at];
            if a.again || !codec.store.live(&a.body) {
                self.awaiting.swap_remove(at);
            } else {
                a.again = true;
                self.env.delivered.push((a.group, a.body));
            }
            return;
        }
        let Awaiting { group, body, .. } = self.awaiting.swap_remove(at);
        if codec.store.live(&body) {
            let passed = verdict == SeacastVerdict::Passed;
            // Seen, the votes of the body are Beacon State's already. An
            // aggregate in EIP-8529's messages is kept, held as one that
            // failed: its chunks are owed to a peer that asks for them.
            let kept = verdict == SeacastVerdict::Seen && codec.woof.is_some();
            self.conclude(group, (passed || kept).then_some(body), passed);
        }
    }

    /// Beacon State's word on the header of `group`, which is the group's
    /// level 1 (`seacast.md` §4.2 `on_header_validated`). Passed, its chunks
    /// that waited are taken. Seen, its votes are in what Beacon State has:
    /// the group is not taken. Rejected, the peer the header came from is at
    /// fault and the header is dropped. Not tellable, it waits for the next
    /// block.
    fn level1(&mut self, group: GroupId, verdict: SeacastVerdict) {
        let word = match verdict {
            SeacastVerdict::Passed => Level1::Passed,
            SeacastVerdict::Seen => Level1::Ignored,
            SeacastVerdict::Rejected => Level1::Rejected,
            SeacastVerdict::Unverifiable => {
                if self.unverified.len() < self.unverified.capacity() {
                    self.unverified.push(group);
                }
                return;
            }
        };
        let PayloadCatalog { host, codec, .. } = &mut self.catalog.types[group.type_id.0 as usize];
        let seat =
            codec.store.id_of(&group.key).map_or(NO_SEAT, |id| (id.slot, id.aggregator_index));
        // Of two headers of a slot and aggregator the first to pass is held.
        let word = match word {
            Level1::Passed if host.seated(seat, &group) => Level1::Ignored,
            word => word,
        };
        if word == Level1::Passed &&
            let Some(at) = codec.store.find(&group.key)
        {
            codec.store.rank(at);
        }
        // A rejected header is its supplier's alone (EIP-8529, Validation): the
        // key commits the chunks, not the signature, so the chunks that waited
        // are let go with no fault of their senders and are not marked seen.
        let rejected = word == Level1::Rejected;
        let supplier = codec.store.supplier(&group.key).filter(|_| rejected);
        // The group's alternate header is checked in its place, as its own
        // supplier's: the group and its chunks wait on.
        if rejected &&
            host.to_check.len() < host.to_check.capacity() &&
            codec.store.promote_alternate(&group.key)
        {
            host.to_check.push(group);
            if let Some(peer) = supplier {
                self.env.penalties.push((peer as PeerId, PenaltyReason::InvalidChunkLevel1));
            }
            return;
        }
        host.set_level1(group, if rejected { Level1::Ignored } else { word }, seat);
        if let Err(error) = self.node.on_groups_authenticated(
            &[group],
            &mut self.env,
            &mut self.catalog,
            &mut self.rng,
            &mut self.deferred,
        ) {
            silver_log::debug!(?error, "seacast: deferred chunk refused");
        }
        if rejected {
            if let Some(peer) = supplier {
                self.env.penalties.push((peer as PeerId, PenaltyReason::InvalidChunkLevel1));
            }
            // The next header of the object is checked on its own.
            let PayloadCatalog { host, codec, .. } =
                &mut self.catalog.types[group.type_id.0 as usize];
            codec.store.discard_woof_header(&group.key);
            host.forget_rejected_header(group);
        }
        self.decode();
    }

    /// Beacon State announced a block: the headers it could not tell of go
    /// to it again.
    fn recheck(&mut self) {
        for group in self.unverified.drain(..) {
            let host = &mut self.catalog.types[group.type_id.0 as usize].host;
            if host.to_check.len() < host.to_check.capacity() {
                host.to_check.push(group);
            }
        }
    }

    /// Ends level 2 of `group`. `verified`: its body, handed on at its decode
    /// and not refused by Beacon State; `None`: it failed, and the node drops
    /// the group. `passed`: Beacon State accepted the body. A body that is
    /// kept and did not pass is held as one that failed.
    fn conclude(&mut self, group: GroupId, verified: Option<Buf>, passed: bool) {
        let codec = &self.catalog.types[group.type_id.0 as usize].codec;
        self.rebuilt.clear();
        let object = verified.filter(|_| codec.chunks(&group.key, &mut self.rebuilt).is_some());
        if let Err(error) = self.node.on_decoded(
            group,
            object,
            self.rebuilt.as_slice(),
            &mut self.env,
            &mut self.catalog,
            &mut self.rng,
        ) {
            silver_log::debug!(?error, "seacast: rebuilt chunk refused");
        }
        // `on_decoded` delivers the body a second time.
        if let Some(body) = object &&
            self.env.delivered.last() == Some(&(group, body))
        {
            self.env.delivered.pop();
        }
        let passed = passed && object.is_some();
        self.settle(&group, passed, object.is_some() && !passed);
    }

    fn timers(&mut self, now: Instant) {
        self.env.now = now.duration_since(self.start).as_secs_f64();
        let node = &mut self.node;
        self.slow.retain(|&(peer, _, until)| {
            let slow = until.is_none_or(|until| now < until);
            if !slow {
                node.set_link_slow(peer as PeerId, false);
            }
            slow
        });
        for PayloadCatalog { host, codec, .. } in &mut self.catalog.types {
            codec.store.loop_start();
            // An assembly is freed with its group, at the group's deadline.
            let first = host.first_kept(self.env.now);
            if first != host.expired {
                codec.store.expire(first);
                host.expired = first;
            }
        }
        while let Some(event) = self.env.pop_due() {
            self.node.on_timer(
                event,
                &mut self.env,
                &mut self.catalog,
                &mut self.rng,
                &mut self.deferred,
            );
            // The next beat: the earliest heartbeat of a type.
            if event == TimerEvent::Heartbeat {
                self.env.schedule_after(self.node.heartbeat_delay(), TimerEvent::Heartbeat);
            }
        }
        self.decode();
    }

    fn clock(&mut self, wall_slot: u64, slot_start: Instant, slot: Duration) {
        self.asked.retain(|_, at| *at + 2 >= wall_slot);
        let slot_start = match slot_start.checked_duration_since(self.start) {
            Some(since) => since.as_secs_f64(),
            None => -self.start.duration_since(slot_start).as_secs_f64(),
        };
        for PayloadCatalog { host, .. } in &mut self.catalog.types {
            host.wall_slot = wall_slot;
            host.slot_secs = slot.as_secs_f64();
            host.slot_start = slot_start;
        }
        let types = &self.catalog.types;
        self.awaiting.retain(|a| types[a.group.type_id.0 as usize].codec.store.live(&a.body));
    }

    /// Publishes a local body as its source. `false`: its chunks do not go
    /// out.
    fn publish(&mut self, t: usize, ssz: &[u8]) -> bool {
        let kind = self.topics[t].kind;
        let (format, whole) = (self.domain.format(), kind.whole);
        if format != ForkName::Pq ||
            ssz.len() < whole.min_uncompressed_size(format) ||
            ssz.len() > whole.max_uncompressed_size(format).min(seacast_codec::MAX_PLAIN_BODY)
        {
            return false;
        }
        let Some(context) = (kind.context)(ssz) else {
            return false;
        };
        if self.catalog.types[t].codec.woof.is_some() {
            return false;
        }
        let (layout, meta) = (kind.layout, kind.meta.map(|meta| meta(ssz)));
        if meta == Some(None) {
            return false;
        }
        let meta = meta.flatten();
        let context_bytes = &context[..layout.context_len()];
        let PayloadCatalog { host, codec, .. } = &mut self.catalog.types[t];
        // An aggregate of ours adds nothing to one held whole that has its
        // votes: it is not sent as chunks.
        if meta.as_ref().is_some_and(|meta| codec.store.covered(&claim_of(meta), None)) {
            return false;
        }
        let slot = host.wall_slot;
        let (d, shards) =
            build_group::<Vec<u8>, _, _>(ssz, &mut VecBufferPool, &SnappyBlockCompressor);
        let key = layout.group_key(&group_id(&d), context_bytes);
        let group = topic_group(TypeId(t as u8), key);
        if codec.store.find(&key).is_some() {
            return true;
        }
        if let Err(error) = self.node.check_chunk_capacity(group, 0..d.n()) {
            silver_log::warn!(?error, slot, topic = %kind.whole, "seacast: publication refused");
            return false;
        }
        let opened = codec.store.open(&key, slot, layout, &context, meta.as_ref(), &d);
        let Some(at) = opened else {
            silver_log::warn!(slot, topic = %kind.whole, "seacast: no room to publish");
            return false;
        };
        self.rebuilt.clear();
        for shard in &shards {
            let head = layout.build(context_bytes, &key, &d, shard.index, &shard.proof, &[]);
            let id = codec.inner.chunk_id(&group, shard.index, &head, &shard.data);
            let leaf = leaf_hash(&shard.data);
            let index = shard.index as usize;
            if codec.store.put(at, index, &head, &shard.data, &leaf, &id).is_none() {
                return false;
            }
            self.rebuilt.push(codec.chunk_msg(at, index, leaf).expect("stored"));
        }
        self.source(t, at, group, Shape { n: d.n(), k: d.k() }).is_ok()
    }

    /// Publishes a local aggregate in EIP-8529's messages: its header, which
    /// goes with the first chunk to a peer, and the 64 chunks of its proof.
    /// `Ok(false)`: not sent, as a group that passed level 2 has its votes.
    fn publish_woof_chunks<'a>(
        &mut self,
        t: usize,
        header: &[u8],
        tree: &ChunkTree,
        chunking: Chunking,
        size: usize,
        chunk: impl Fn(usize) -> &'a [u8],
    ) -> Result<bool, LocalGossipFailure> {
        use LocalGossipFailure::{ChunkTableFull, Internal};
        let read = Header::read(header).ok_or(Internal)?;
        let claim = claim_of_aggregate(read.aggregate).ok_or(Internal)?;
        let PayloadCatalog { host, codec, .. } = &mut self.catalog.types[t];
        let key = read.id().header_root;
        let group = topic_group(TypeId(t as u8), key);
        if host.seated((read.id().slot, read.aggregator_index), &group) ||
            self.node.expired(&group) ||
            self.node.dropped(&group)
        {
            return Err(Internal);
        }
        let slot = host.wall_slot;
        let held = codec.store.find(&key);
        if held.is_none() &&
            codec.store.covered(&claim, Some(AttestationPqView::data(read.aggregate)))
        {
            return Ok(false);
        }
        self.node
            .check_chunk_capacity(group, 0..woof::CHUNKS as u32)
            .map_err(|_| ChunkTableFull)?;
        let at = match held {
            Some(at) => {
                codec.store.replace_woof_header(at, header).ok_or(Internal)?;
                at
            }
            None => {
                let Some(at) = codec.store.open_woof(slot, chunking, header, &read, claim, size)
                else {
                    silver_log::warn!(slot, topic = %self.topics[t].kind.whole, "seacast: no room to publish");
                    return Err(Internal);
                };
                at
            }
        };
        self.rebuilt.clear();
        for index in 0..woof::CHUNKS {
            let (head, data, leaf) = (tree.head(index), chunk(index), tree.leaf(index));
            let id = codec.inner.chunk_id(&group, index as u32, &head, data);
            codec.store.put(at, index, &head, data, &leaf, &id).ok_or(Internal)?;
            self.rebuilt.push(codec.chunk_msg(at, index, leaf).expect("stored"));
        }
        self.checking.retain(|(_, checking)| *checking != group);
        self.unverified.retain(|checking| *checking != group);
        self.awaiting.retain(|awaiting| awaiting.group != group);
        host.to_check.retain(|checking| *checking != group);
        self.source(t, at, group, Shape { n: woof::CHUNKS as u32, k: chunking.k() as u32 })
            .map_err(|_| ChunkTableFull)?;
        if let Err(error) = self.node.on_groups_authenticated(
            &[group],
            &mut self.env,
            &mut self.catalog,
            &mut self.rng,
            &mut self.deferred,
        ) {
            silver_log::debug!(?error, "seacast: deferred chunk refused");
        }
        Ok(true)
    }

    /// The group of the assembly `at` is a body of ours, its chunks in
    /// `rebuilt`: authentic without the domain's word, and level 2 holds by
    /// construction.
    fn source(
        &mut self,
        t: usize,
        at: usize,
        group: GroupId,
        shape: Shape,
    ) -> Result<(), seacast_core::ChunkTableFull> {
        let kind = self.topics[t].kind;
        let PayloadCatalog { host, codec, .. } = &mut self.catalog.types[t];
        let (slot, key) = (host.wall_slot, group.key);
        codec.store.settle_ours(at);
        host.admit(group);
        if host.by_header {
            let id = codec.store.woof_id(at);
            let seat = id.map_or(NO_SEAT, |id| (id.slot, id.aggregator_index));
            host.set_level1(group, Level1::Passed, seat);
        }
        self.node.publish(
            group,
            shape,
            self.rebuilt.as_slice(),
            &mut self.env,
            &self.catalog,
            &mut self.rng,
        )?;
        // What the publish chose: the links it had, those marked slow, the
        // peers pushed to and the copies, in all and to slow links.
        let (mut links, mut targets, mut copies, mut to_slow) = (0, 0, 0, 0);
        for peer in self.node.peers_of(self.node.links(group.type_id)) {
            links += 1;
            let pushed = self.node.pairs.pushed(&(peer, group)).map_or(0, |e| e.bits.popcount());
            targets += (pushed > 0) as u32;
            copies += pushed;
            if self.slow.iter().any(|&(slow, ..)| slow == peer as usize) {
                to_slow += pushed;
            }
        }
        let key8 = u64::from_be_bytes(key[..8].try_into().unwrap_or_default());
        silver_log::info!(
            group = %format_args!("{key8:016x}"),
            slot,
            topic = %kind.whole,
            n = shape.n,
            k = shape.k,
            links,
            slow = self.slow.len(),
            targets,
            copies,
            to_slow,
            "seacast published"
        );
        Ok(())
    }
}

impl GossipHandler {
    pub fn set_seacast_payload_only(&mut self, payload_only: bool) {
        self.seacast.payload_only = payload_only;
    }

    pub fn set_seacast_segments_only(&mut self, segments_only: bool) {
        self.seacast.segments_only = segments_only;
    }

    pub fn set_seacast_aggregates(&mut self, aggregates: bool) {
        self.seacast.aggregates = aggregates;
    }

    /// Read when the node is made: a later call changes nothing.
    pub fn set_seacast_payloads(&mut self, payloads: bool) {
        self.seacast.payloads = payloads;
    }

    /// Read when the node is made: a later call changes nothing.
    pub fn set_seacast_tuning(&mut self, tuning: SeacastTuning) {
        self.seacast.tuning = tuning;
    }

    /// Whether `topic` is left unsubscribed on gossipsub. WOOF aggregates
    /// use Waggle at PQ and travel whole before it. Legacy topics depend on
    /// which segmented kinds are on.
    pub fn seacast_skips(&self, topic: GossipTopic) -> bool {
        let Some(format) = self.current_domain().map(|domain| domain.format()) else {
            return false;
        };
        if self.woof_aggregates_enabled() &&
            matches!(
                topic,
                GossipTopic::BeaconAggregateAndProof | GossipTopic::BeaconAggregateAndProofSegment
            )
        {
            return topic == GossipTopic::BeaconAggregateAndProofSegment ||
                topic.moved_to_woof(format);
        }
        KINDS.iter().enumerate().any(|(index, kind)| match self.seacast.enabled(index) {
            false => kind.segments == topic,
            true => {
                self.seacast.segments_only &&
                    kind.whole == topic &&
                    kind.segments.supports_format(format)
            }
        })
    }

    /// The node is made on the first PQ domain, the only format it publishes
    /// in. A later change of digest is not followed: the node keeps the
    /// topics it was made with.
    fn seacast_core(&mut self, now: Instant) -> Option<&mut Core> {
        if self.seacast.core.is_none() &&
            let Some(domain) = self.domains.current_domain() &&
            domain.format() == ForkName::Pq
        {
            // The aggregates' kind is the last: off, it has no topic.
            let kinds = match self.seacast.aggregates {
                true => &KINDS[..],
                false => &KINDS[..AGGREGATES],
            };
            let payloads = self.seacast.payloads;
            let mut core = Box::new(Core::new(kinds, payloads, domain, self.seacast.tuning, now));
            for (&peer, &known) in &self.seacast.peers {
                core.connect(peer, known.node_id);
                for topic in known.open_topics() {
                    core.subscribed(peer, topic);
                }
            }
            self.seacast.core = Some(core);
        }
        self.seacast.core.as_deref_mut()
    }

    /// A frame from `peer` on our Waggle stream of `topic`.
    pub(super) fn seacast_waggle(
        &mut self,
        peer: PeerConnectionId,
        topic: u8,
        msg: &[u8],
        now: Instant,
        emit: &mut impl FnMut(GossipHandlerEvent),
    ) {
        if !self.seacast.connected(peer) {
            return;
        }
        let Some((t, _)) = waggle_type(topic) else {
            return;
        };
        self.seacast_core(now);
        let Seacast { core, admission, .. } = &mut self.seacast;
        if let Some(core) = core.as_deref_mut() &&
            !core.on_waggle(peer.index(), t, msg, admission)
        {
            emit(GossipHandlerEvent::PeerEvent(PeerEvent::P2pGossipInvalidFrame {
                p2p_peer: peer,
            }));
        }
        self.seacast_flush(emit);
    }

    pub(super) fn seacast_tick(&mut self, now: Instant, emit: &mut impl FnMut(GossipHandlerEvent)) {
        if let Some(core) = self.seacast_core(now) {
            core.timers(now);
        }
        self.seacast_flush(emit);
    }

    /// Publishes a local body as chunks. `true`: they go out and the body
    /// is not to be sent whole.
    pub(super) fn seacast_publish(&mut self, topic: GossipTopic, ssz: &[u8]) -> bool {
        let only = self.seacast.payload_only && KINDS.iter().any(|kind| kind.whole == topic);
        let published = self.seacast_core(Instant::now()).is_some_and(|core| {
            let t = core.topics.iter().position(|of| of.kind.whole == topic);
            t.is_some_and(|t| core.catalog.types[t].joined && core.publish(t, ssz))
        });
        published && only
    }

    /// Connections open and close.
    pub fn seacast_peer_event(&mut self, event: &PeerEvent) {
        match *event {
            PeerEvent::P2pNewConnection { p2p_peer_id, ref peer_id_full, ip, port, .. } => {
                // Names the peer of the other lines of the target.
                silver_log::debug!(target: "woof", peer = ?p2p_peer_id, ?ip, port, "peer");
                let id = node_id(peer_id_full);
                self.seacast.peers.insert(p2p_peer_id.index(), SeacastPeer::new(p2p_peer_id, id));
                if let Some(core) = self.seacast.core.as_deref_mut() {
                    core.connect(p2p_peer_id.index(), id);
                }
            }
            PeerEvent::P2pGossipBacklog { p2p_peer, high, .. }
                if self.seacast.connected(p2p_peer) =>
            {
                if let Some(core) = self.seacast.core.as_deref_mut() {
                    core.backlog(p2p_peer.index(), high, Instant::now());
                }
            }
            PeerEvent::P2pStreamSubscribed { stream_id }
                if stream_id.protocol().is_waggle() &&
                    stream_id.is_incoming() &&
                    self.seacast.connected(stream_id.peer()) =>
            {
                let (peer, topic) = (stream_id.peer().index(), stream_id.topic());
                // Made here if it is not yet: the stream is not told again.
                if let Some(core) = self.seacast_core(Instant::now()) {
                    silver_log::debug!(target: "woof", peer, topic, "rx open");
                    core.subscribed(peer, topic);
                }
                if let Some(known) = self.seacast.peers.get_mut(&peer) {
                    known.set_open(topic, true);
                }
            }
            // Our Waggle stream that the peer closed or refused.
            PeerEvent::P2pStreamClosed { stream_id, .. }
                if stream_id.protocol().is_waggle() &&
                    !stream_id.is_incoming() &&
                    self.seacast.connected(stream_id.peer()) =>
            {
                if let Some(core) = self.seacast.core.as_deref_mut() {
                    core.closed_ours(stream_id.peer().index(), stream_id.topic());
                }
            }
            // A peer's Waggle stream ended, of either lane: it has left the
            // stream's type.
            PeerEvent::P2pStreamClosed { stream_id, .. }
                if stream_id.protocol().is_waggle() &&
                    stream_id.is_incoming() &&
                    self.seacast.connected(stream_id.peer()) =>
            {
                let (peer, topic) = (stream_id.peer().index(), stream_id.topic());
                if let Some(known) = self.seacast.peers.get_mut(&peer) {
                    known.set_open(topic, false);
                }
                if let Some(core) = self.seacast.core.as_deref_mut() {
                    silver_log::debug!(target: "woof", peer, topic, "rx close");
                    core.leave(peer, topic);
                }
            }
            PeerEvent::P2pDisconnect { p2p_peer, .. } if self.seacast.connected(p2p_peer) => {
                silver_log::debug!(target: "woof", peer = ?p2p_peer, "peer gone");
                self.seacast.peers.remove(&p2p_peer.index());
                self.seacast.admission.peer_gone(p2p_peer.index());
                if let Some(core) = self.seacast.core.as_deref_mut() {
                    core.disconnect(p2p_peer.index());
                }
            }
            _ => {}
        }
    }

    /// A block Beacon State announced.
    pub fn seacast_block(&mut self, block_root: [u8; 32], slot: u64) {
        if let Some(core) = self.seacast.core.as_deref_mut() {
            core.catalog.types[PAYLOADS].host.note_block(block_root, slot);
            core.recheck();
        }
    }

    /// Beacon State's verdict on the message `hash`: a body handed on, or
    /// the header of an aggregate in EIP-8529's messages.
    pub fn seacast_verdict(&mut self, hash: MessageId, verdict: SeacastVerdict) {
        if let Some(core) = self.seacast.core.as_deref_mut() {
            core.verdict(hash, verdict);
        }
    }

    /// Hands the header of `group` to Beacon State, as a message on the
    /// type's chunk topic: its verdict is the group's level 1.
    fn seacast_header(
        &mut self,
        group: GroupId,
        emit: &mut impl FnMut(GossipHandlerEvent),
    ) -> Option<()> {
        let core = self.seacast.core.as_deref_mut()?;
        let (t, domain) = (group.type_id.0 as usize, core.domain);
        let header = core.catalog.types[t].codec.store.header_of(&group.key)?;
        let topic = KINDS[t].segments;
        let msg_hash: MessageId = msg_id_valid_snappy(&core.topics[t].name, header);
        let mut reservation = self.incoming_gossip_publish.reserve(header.len(), false)?;
        let ssz = self.incoming_gossip_publish.reservation_buffer(&mut reservation).ok()?;
        ssz[..header.len()].copy_from_slice(header);
        reservation.increment_offset(header.len());
        std::io::Write::flush(&mut reservation).ok()?;
        let ssz = reservation.read();
        core.checking.push((msg_hash, group));
        emit(GossipHandlerEvent::NewGossip(NewGossipMsg {
            stream_id: LOCAL_GOSSIP_STREAM_ID,
            topic,
            domain,
            ssz_cache: SszCache::Gossip,
            woof_aggregate: silver_common::WoofAggregateInput::None,
            msg_hash,
            recv_ts: Nanos::now(),
            ssz,
            protobuf: None,
            validation: BroadcastValidation::Gossip,
        }));
        Some(())
    }

    /// The slot clock: the wall slot, its start and a slot's length.
    pub fn seacast_clock(&mut self, wall_slot: u64, slot_start: Instant, slot: Duration) {
        self.seacast.admission.clock(wall_slot);
        if let Some(core) = self.seacast.core.as_deref_mut() {
            core.clock(wall_slot, slot_start, slot);
        }
    }

    /// Beacon State's word on the aggregators of a slot.
    pub fn seacast_aggregators(&mut self, aggregators: SlotAggregators) {
        self.seacast.admission.note(aggregators);
    }

    /// Writes what the node has queued, reports its penalties and hands on the
    /// bodies it decoded.
    fn seacast_flush(&mut self, emit: &mut impl FnMut(GossipHandlerEvent)) {
        let Some(core) = self.seacast.core.as_deref_mut() else {
            return;
        };
        let mut budget = WRITE_BUDGET;
        let mut peers = std::mem::take(&mut core.env.to_write);
        macro_rules! out {
            ($peer:expr, $connection:expr) => {
                Out {
                    peer: $peer as usize,
                    connection: $connection,
                    fork_digest: core.domain.digest(),
                    topics: &core.topics,
                    types: &mut core.catalog.types,
                    wire: core.wire,
                    control_stream: core.control_stream,
                    streams: &mut core.streams[$peer as usize],
                    producer: &mut self.mcache_publish,
                    reader: &mut self.reader,
                    scratch: &mut core.out,
                    emit: &mut *emit,
                }
            };
        }
        if core.next_reopen.is_some_and(|at| at <= core.env.now) {
            core.next_reopen = None;
            for (&peer, &SeacastPeer { connection, .. }) in &self.seacast.peers {
                let Some(streams) = core.streams.get_mut(peer) else { continue };
                let (due, next) = streams.take_reopens(core.env.now);
                if let Some(at) = next {
                    core.next_reopen = Some(core.next_reopen.map_or(at, |next| next.min(at)));
                }
                for topic in (0..u8::BITS as u8).filter(|topic| due & (1 << topic) != 0) {
                    out!(peer, connection).open(topic);
                }
            }
        }
        peers.retain(|&peer| {
            let Some(&SeacastPeer { connection, .. }) = self.seacast.peers.get(&(peer as usize))
            else {
                return false
            };
            // A JOIN that waited for the peer's streams goes ahead of the rest.
            let streams = core.streams[peer as usize];
            for t in (0..core.topics.len()).filter(|&t| streams.owed & (1 << t) != 0) {
                let sent = core.node.join_sent(peer, TypeId(t as u8));
                if let Some(&join) = sent.filter(|_| streams.ready(t, core.control_stream)) {
                    let mut entry = QueueEntry::default();
                    entry.joins.push(join);
                    out!(peer, connection).write(&entry);
                }
            }
            let mut done = false;
            while budget > 0 && !done {
                match core.node.next_to_send(peer, &mut core.env, &core.catalog) {
                    DispatchOutcome::Send(entry) => {
                        budget -= 1;
                        count_sent(&entry);
                        let slot = core.catalog.types[0].host.wall_slot;
                        for want in entry.wants.iter() {
                            for index in want.bits.iter() {
                                core.asked.insert((peer as usize, want.group.key, index), slot);
                            }
                        }
                        out!(peer, connection).write(&entry);
                    }
                    DispatchOutcome::Wait | DispatchOutcome::Empty => done = true,
                }
            }
            out!(peer, connection).flush_have();
            !done
        });
        // The chunks of the groups let go since they were held back.
        for t in 0..core.catalog.types.len() {
            while let Some((peer, chunk)) = core.catalog.types[t].codec.store.pop_deferred() {
                let Some(&SeacastPeer { connection, .. }) = self.seacast.peers.get(&peer) else {
                    continue
                };
                out!(peer, connection).chunk(t, &chunk);
                SeacastCounters::ChunksDeferredSent.inc();
            }
        }
        // Peers woken by the writes above come after those left over.
        peers.append(&mut core.env.to_write);
        core.env.to_write = peers;

        for (peer, reason) in core.env.penalties.drain(..) {
            silver_log::info!(peer, ?reason, "seacast penalty");
            // An ask overtaken by the asker's own holding: logged at receipt,
            // not scored, as Prysm's binding does.
            if reason == PenaltyReason::AskedForClaimedChunk {
                continue;
            }
            let Some(&SeacastPeer { connection, .. }) = self.seacast.peers.get(&(peer as usize))
            else {
                continue
            };
            emit(GossipHandlerEvent::PeerEvent(PeerEvent::P2pGossipInvalidControl {
                p2p_peer: connection,
            }));
        }
        // The headers whose groups wait for Beacon State's word.
        for catalog in &mut core.catalog.types {
            catalog.host.to_check.reverse();
        }
        for t in 0..core.catalog.types.len() {
            while let Some(group) = self
                .seacast
                .core
                .as_deref_mut()
                .and_then(|core| core.catalog.types[t].host.to_check.pop())
            {
                let _ = self.seacast_header(group, emit);
            }
        }
        let Some(core) = self.seacast.core.as_deref_mut() else {
            return;
        };
        let domain = core.domain;
        let mut delivered = std::mem::take(&mut core.env.delivered);
        delivered.retain(|(group, body)| {
            core.catalog.types[group.type_id.0 as usize].codec.store.live(body)
        });
        for (group, body) in delivered.drain(..) {
            let kind = group.type_id.0 as usize;
            let handed = self.seacast_deliver(kind, domain, &body, emit);
            if let Some(core) = self.seacast.core.as_deref_mut() {
                match handed {
                    Ok(Some(hash)) => match core.awaiting.iter_mut().find(|a| a.group == group) {
                        Some(a) => a.hash = hash,
                        None => core.awaiting.push(Awaiting { hash, group, body, again: false }),
                    },
                    // A copy that came whole has its verdict elsewhere: the
                    // group is left undecided to the end of its slot.
                    Ok(None) => {}
                    // Handed on before: not writing it again is no failure.
                    Err(_) if core.awaiting.iter().any(|a| a.group == group) => {
                        core.awaiting.retain(|a| a.group != group)
                    }
                    Err(_) => core.conclude(group, None, false),
                }
            }
            match handed {
                Ok(hash) => {
                    let new = hash.is_some();
                    let core = self.seacast.core.as_ref();
                    let store = core.map(|core| &core.catalog.types[kind].codec.store);
                    let Some(Origin { slot, block, descriptor: d, received, peers }) =
                        store.and_then(|store| store.origin(&body))
                    else {
                        continue;
                    };
                    let (root, block) = (hex::encode(d.root), hex::encode(block));
                    let (k, n) = (d.k(), d.n());
                    match kind {
                        PAYLOADS => silver_log::info!(
                            slot,
                            root,
                            block,
                            k,
                            n,
                            received,
                            peers = ?peers,
                            new,
                            "seacast: envelope from segments"
                        ),
                        _ => silver_log::debug!(
                            slot,
                            root,
                            block,
                            k,
                            n,
                            received,
                            peers = ?peers,
                            new,
                            "seacast: aggregate from segments"
                        ),
                    }
                }
                Err(e) => silver_log::warn!(?e, "seacast: decoded body not delivered"),
            }
        }
        if let Some(core) = &mut self.seacast.core {
            core.env.delivered = delivered;
        }
    }

    /// A decoded body, as a message received on the topic it is whole on: the
    /// SSZ to the incoming tcache, the message for forwarding to the outgoing
    /// one. `body` is the segmented body; where it was compressed before it
    /// was segmented it is the message's data as it stands. The message's id,
    /// or `None`: a copy that came whole was handed on before.
    fn seacast_deliver(
        &mut self,
        kind: usize,
        domain: GossipDomain,
        body: &Buf,
        emit: &mut impl FnMut(GossipHandlerEvent),
    ) -> Result<Option<MessageId>, silver_common::Error> {
        use silver_common::Error;
        let topic = KINDS[kind].whole;
        let wire = wire_topic(domain, topic);
        let segmented = body.as_bytes();
        if let Some(store) =
            self.seacast.core.as_ref().map(|core| &core.catalog.types[kind].codec.store) &&
            let Some((id, len)) = store.woof_body(body)
        {
            let ring = ssz_ring(
                topic,
                domain.format(),
                &mut self.incoming_gossip_publish,
                &mut self.pq_input_publish,
            );
            let mut reservation = ring.reserve(len, false).ok_or(Error::BufferTooSmall)?;
            let ssz = &mut ring.reservation_buffer(&mut reservation)?[..len];
            store.write_woof_body(body, ssz).ok_or(Error::BufferTooSmall)?;
            let msg_hash = msg_id_valid_snappy("woof peer aggregate", ssz);
            reservation.increment_offset(len);
            std::io::Write::flush(&mut reservation)?;
            let ssz = reservation.read();
            let recv_ts = if self.seacast.tuning.measure_woof {
                let at = IngestionTime::now();
                emit(GossipHandlerEvent::WoofMeasurement(WoofMeasurement::Received {
                    id: WoofAggregateId {
                        slot: id.slot,
                        aggregator_index: id.aggregator_index,
                        header_root: id.header_root,
                    },
                    fork_digest: domain.digest(),
                    at,
                }));
                at.real()
            } else {
                Nanos::now()
            };
            emit(GossipHandlerEvent::NewGossip(NewGossipMsg {
                stream_id: LOCAL_GOSSIP_STREAM_ID,
                topic,
                domain,
                ssz_cache: SszCache::Gossip,
                woof_aggregate: silver_common::WoofAggregateInput::Reassembled,
                msg_hash,
                recv_ts,
                ssz,
                protobuf: None,
                validation: BroadcastValidation::Gossip,
            }));
            return Ok(Some(msg_hash));
        }
        let coded = body.index() == 1;
        let len = if coded {
            snap::raw::decompress_len(segmented).map_err(|_| Error::InvalidSnappy)?
        } else {
            segmented.len()
        };
        if len > topic.max_uncompressed_size(domain.format()) {
            return Err(Error::GossipPayloadTooLarge);
        }
        let ring = ssz_ring(
            topic,
            domain.format(),
            &mut self.incoming_gossip_publish,
            &mut self.pq_input_publish,
        );
        let mut reservation = ring.reserve(len, false).ok_or(Error::BufferTooSmall)?;
        let ssz = &mut ring.reservation_buffer(&mut reservation)?[..len];
        let compressed = if coded {
            snap::raw::Decoder::new().decompress(segmented, ssz)?;
            segmented
        } else {
            ssz.copy_from_slice(segmented);
            let n = self.compress(segmented)?;
            &self.snap_scratch[..n]
        };
        // The group's key binds the slot its chunks name, not the body's.
        let core = self.seacast.core.as_ref();
        let named = core.and_then(|core| core.catalog.types[kind].codec.store.named_slot(body));
        if (KINDS[kind].context)(ssz).is_none_or(|of_body| Some(&of_body[..8]) != named) {
            return Err(Error::SeacastSlotMismatch);
        }
        let msg_hash: MessageId = msg_id_valid_snappy(&wire, ssz);
        reservation.increment_offset(len);
        // A copy that came as a full message has been handed on already.
        let Ok(fast) = self.dedup_cache.contains_fast(&wire, compressed) else {
            return Ok(None);
        };
        if !self.dedup_cache.insert(fast, msg_hash) {
            return Ok(None);
        }
        let protobuf = match self.seacast.payload_only {
            true => None,
            false => {
                copy_compressed_to_protobuf_output(&mut self.mcache_publish, compressed, &wire).ok()
            }
        };
        std::io::Write::flush(&mut reservation)?;
        let ssz = reservation.read();
        emit(GossipHandlerEvent::NewGossip(NewGossipMsg {
            stream_id: LOCAL_GOSSIP_STREAM_ID,
            topic,
            domain,
            ssz_cache: SszCache::Gossip,
            woof_aggregate: silver_common::WoofAggregateInput::None,
            msg_hash,
            recv_ts: Nanos::now(),
            ssz,
            protobuf,
            validation: BroadcastValidation::Gossip,
        }));
        Ok(Some(msg_hash))
    }
}

#[cfg(test)]
mod tests;
