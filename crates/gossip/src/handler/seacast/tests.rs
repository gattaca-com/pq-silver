//! Two handlers, each the other's peer 1, exchanging the Waggle messages they
//! emit. A frame here is its topic's index, then its `ObjectPieces`.

use std::time::{Duration, Instant};

use seacast_codec::build_merkle_layers;
use seacast_core::GroupState;
use seacast_gossipsub::{build_chunk, group_key};
use seacast_woof::Metadata;
use silver_common::{
    AggregatePublicationOutcome, ForkName, GossipDomain, GossipTopic, P2pStreamId, SlotAggregators,
    StreamProtocol, TCache, TCacheId, TCacheProducer, TCacheRead, TCacheTable, TProducer,
    ssz_view::{
        ATTESTATION_PQ_FIXED, EXECUTION_PAYLOAD_ENVELOPE_MIN, SIGNED_PQ_FIXED,
        SignedAggregateAndProofPqView, SignedExecutionPayloadEnvelopePqView,
    },
    typed, waggle_control_topic,
};

use super::*;
use crate::mcache::MessageCache;

const DOMAIN: GossipDomain = GossipDomain::new([7; 4], ForkName::Pq);
const PEER: usize = 1;
const CONNECTION: silver_common::PeerConnectionId = silver_common::PeerConnectionId::new(PEER, 0);
const SLOT: u64 = 9;
const BLOCK_ROOT: [u8; 32] = [0xb1; 32];

struct Node {
    handler: GossipHandler,
    /// What the handler emitted and has not been taken.
    events: Vec<GossipHandlerEvent>,
    /// The ids of the bodies taken by `delivered`, for `verdict`.
    handed: Vec<MessageId>,
    _incoming: TProducer,
}

impl Drop for Node {
    fn drop(&mut self) {
        self.events.clear();
        self.handler.seacast.core = None;
        self.handler.mcache = MessageCache::new();
        self.handler.reader = typed::Reader::new(TCacheTable::default());
        unsafe {
            self.handler.incoming_gossip_publish.reclaim();
            self.handler.pq_input_publish.reclaim();
            self.handler.mcache_publish.reclaim();
            self._incoming.reclaim();
        }
    }
}

impl GossipHandler {
    fn written(&self, read: TCacheRead) -> &[u8] {
        let ring = match read.id() {
            TCacheId::PqInput => &self.pq_input_publish,
            _ => &self.incoming_gossip_publish,
        };
        ring.read_buffer(read).unwrap()
    }
}

impl Node {
    fn new(now: Instant) -> Self {
        Self::with(now, |_| {})
    }

    /// `set` runs before the node is made.
    fn with(now: Instant, set: impl FnOnce(&mut GossipHandler)) -> Self {
        let incoming = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
        let protobuf = TCache::producer(TCacheId::ControlGossip, 1 << 26);
        let mut handler = GossipHandler::new(
            TCacheTable::from_iter([incoming.cache_ref(), protobuf.cache_ref()]),
            TCache::producer(TCacheId::ControlProcessing, 1 << 26),
            TCache::producer(TCacheId::PqInput, 1 << 26),
            protobuf,
            Some(DOMAIN),
            Duration::from_secs(12),
        )
        .unwrap();
        handler.open_tcaches().unwrap();
        set(&mut handler);
        // The node sends its JOINs to the peer, and keeps its relations.
        handler.seacast.peers.insert(PEER, SeacastPeer::new(CONNECTION, [PEER as u8; 32]));
        let mut node =
            Self { handler, events: Vec::new(), handed: Vec::new(), _incoming: incoming };
        node.tick(now);
        node.handler.seacast_clock(SLOT, now, Duration::from_secs(12));
        node
    }

    fn tick(&mut self, now: Instant) {
        let events = &mut self.events;
        self.handler.seacast_tick(now, &mut |e| events.push(e));
    }

    /// The messages emitted since the last call: each its topic, then its
    /// `ObjectPieces` without its length.
    fn frames(&mut self) -> Vec<Vec<u8>> {
        while let Some(event) = self.handler.pop_event() {
            self.events.push(event);
        }
        let mut frames = Vec::new();
        let core = self.handler.seacast.core.as_ref();
        self.events.retain(|event| {
            let GossipHandlerEvent::SendWaggle { peer_id, topic, tcache, .. } = *event else {
                return true;
            };
            assert_eq!(peer_id, CONNECTION);
            let bytes = self.handler.mcache_publish.read_buffer(tcache).unwrap();
            let (msg, used) = seacast_waggle::split_frame(bytes, usize::MAX).unwrap().unwrap();
            assert_eq!(used, bytes.len());
            // The optional control topic is only for legacy frames without pieces.
            let pieces = seacast_waggle::decode_object_pieces(msg).unwrap();
            let (t, control) = silver_common::waggle_type(topic).unwrap();
            let lanes = core.is_some_and(|core| {
                core.control_stream && core.catalog.types[t].codec.woof.is_none()
            });
            assert_eq!(control, lanes && pieces.pieces.is_empty());
            let mut frame = vec![topic];
            frame.extend_from_slice(msg);
            frames.push(frame);
            false
        });
        frames
    }

    /// The topics whose stream to the peer the node opened since the last
    /// call.
    fn opened(&mut self) -> Vec<u8> {
        while let Some(event) = self.handler.pop_event() {
            self.events.push(event);
        }
        let mut topics = Vec::new();
        self.events.retain(|event| {
            let GossipHandlerEvent::OpenWaggle { peer_id, topic, fork_digest } = *event else {
                return true;
            };
            assert_eq!(peer_id, CONNECTION);
            let core = self.handler.seacast.core.as_ref().unwrap();
            assert_eq!(fork_digest, core.domain.digest());
            topics.push(topic);
            false
        });
        topics
    }

    /// The subscription of the peer's stream of `topic` was read.
    fn subscribed(&mut self, topic: u8) {
        let mut stream_id = silver_common::P2pStreamId::new(
            CONNECTION,
            3,
            silver_common::StreamProtocol::Waggle,
            true,
        );
        stream_id.set_topic(topic);
        self.handler.seacast_peer_event(&PeerEvent::P2pStreamSubscribed { stream_id });
    }

    fn receive(&mut self, frame: &[u8], now: Instant) {
        self.receive_from(PEER, frame, now);
    }

    fn receive_from(&mut self, peer: usize, frame: &[u8], now: Instant) {
        let events = &mut self.events;
        self.handler.seacast_waggle(
            silver_common::PeerConnectionId::new(peer, 0),
            frame[0],
            &frame[1..],
            now,
            &mut |e| events.push(e),
        );
    }

    /// The bodies handed on as received on `topic`, and whether each is to
    /// be forwarded whole.
    fn delivered(&mut self, topic: GossipTopic) -> Vec<(Vec<u8>, bool)> {
        let mut bodies = Vec::new();
        self.events.retain(|event| {
            let GossipHandlerEvent::NewGossip(msg) = event else {
                return true;
            };
            // A header handed on for its group's level 1 is `headers`'.
            if msg.topic == GossipTopic::BeaconAggregateAndProofSegment {
                return true;
            }
            assert_eq!(msg.topic, topic);
            if topic == GossipTopic::BeaconAggregateAndProof {
                assert_eq!(msg.ssz.id(), TCacheId::PqInput, "the aggregator reads only PqInput");
            }
            let bytes = self.handler.written(msg.ssz);
            let ssz = if msg.woof_aggregate != silver_common::WoofAggregateInput::None {
                assert!(msg.protobuf.is_none());
                let len = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
                let (signed, proof) = bytes[4..].split_at(len);
                let header = Header::read(signed).unwrap();
                let mut legacy_fixture = vec![0; header.whole_len(proof.len())];
                let at = header.write_whole(&mut legacy_fixture);
                legacy_fixture[at..].copy_from_slice(proof);
                legacy_fixture
            } else {
                bytes.to_vec()
            };
            bodies.push((ssz, msg.protobuf.is_some()));
            self.handed.push(msg.msg_hash);
            false
        });
        bodies
    }

    /// The headers handed on for the level 1 of their groups since the last
    /// call, each with the message it went as.
    fn headers(&mut self) -> Vec<(Vec<u8>, MessageId)> {
        while let Some(event) = self.handler.pop_event() {
            self.events.push(event);
        }
        let mut headers = Vec::new();
        self.events.retain(|event| match event {
            GossipHandlerEvent::NewGossip(msg)
                if msg.topic == GossipTopic::BeaconAggregateAndProofSegment =>
            {
                assert!(msg.protobuf.is_none());
                let ssz = self.handler.written(msg.ssz);
                headers.push((ssz.to_vec(), msg.msg_hash));
                false
            }
            _ => true,
        });
        headers
    }

    /// Beacon State's word on every header handed on since the last call.
    /// Returns how many.
    fn level1(&mut self, verdict: SeacastVerdict) -> usize {
        let headers = self.headers();
        for (_, hash) in &headers {
            self.handler.seacast_verdict(*hash, verdict);
        }
        headers.len()
    }

    /// Beacon State's verdict on every body taken by `delivered`.
    fn verdict(&mut self, passed: bool) {
        let verdict = if passed { SeacastVerdict::Passed } else { SeacastVerdict::Rejected };
        for hash in std::mem::take(&mut self.handed) {
            self.handler.seacast_verdict(hash, verdict);
        }
    }

    fn penalties(&self) -> usize {
        self.events.iter().filter(|e| matches!(e, GossipHandlerEvent::PeerEvent(_))).count()
    }
}

/// A peer whose Waggle stream of a type's chunk or control topic ends has
/// left the type: its JOIN for the type goes, and the other type's stays. A
/// stream that ends before its subscription is read names no topic. The JOIN
/// is the node's again with the peer's next stream of the topic.
#[test]
fn a_closed_waggle_stream_leaves_its_topic() {
    let start = Instant::now();
    let (mut a, mut b) = (Node::new(start), Node::new(start));
    run(&mut a, &mut b, start, |_| true);
    let joined = |node: &Node, t: usize| {
        let core = node.handler.seacast.core.as_ref().unwrap();
        core.node.join_recv(PEER as PeerId, TypeId(t as u8)).is_some()
    };
    assert!(joined(&a, PAYLOADS) && joined(&a, AGGREGATES));
    let closed = |topic: u8| {
        let mut stream_id = silver_common::P2pStreamId::new(
            CONNECTION,
            3,
            silver_common::StreamProtocol::Waggle,
            true,
        );
        stream_id.set_topic(topic);
        PeerEvent::P2pStreamClosed { stream_id, application_id: None }
    };
    a.handler.seacast_peer_event(&closed(silver_common::WAGGLE_NO_TOPIC));
    assert!(joined(&a, PAYLOADS) && joined(&a, AGGREGATES));
    a.handler.seacast_peer_event(&closed(PAYLOADS as u8));
    assert!(!joined(&a, PAYLOADS) && joined(&a, AGGREGATES));
    a.frames();
    a.subscribed(PAYLOADS as u8);
    assert!(joined(&a, PAYLOADS) && joined(&a, AGGREGATES));
    // Our JOIN is the first message on the peer's new stream.
    a.tick(start + Duration::from_secs(4));
    let frames = a.frames();
    assert!(is_join(&frames[0]) && frames[0][0] as usize == PAYLOADS);
    assert!(a.opened().is_empty());
    a.handler.seacast_peer_event(&closed(silver_common::waggle_control_topic(AGGREGATES)));
    assert!(!joined(&a, AGGREGATES));
}

/// Bytes that do not compress.
fn noise(len: usize) -> Vec<u8> {
    (0..len as u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect()
}

/// A PQ envelope of `len` bytes for the block at `SLOT`: the rest of its
/// message is the payload, and the execution requests are empty.
fn envelope(len: usize) -> Vec<u8> {
    let mut ssz = noise(len);
    ssz[..4].copy_from_slice(&(SIGNED_PQ_FIXED as u32).to_le_bytes());
    let message = &mut ssz[SIGNED_PQ_FIXED..];
    let requests_at = message.len() as u32;
    message[..4].copy_from_slice(&(EXECUTION_PAYLOAD_ENVELOPE_MIN as u32).to_le_bytes());
    message[4..8].copy_from_slice(&requests_at.to_le_bytes());
    message[16..48].copy_from_slice(&BLOCK_ROOT);
    let slot_at = EXECUTION_PAYLOAD_ENVELOPE_MIN + EXECUTION_PAYLOAD_FIXED_GLOAS - 8;
    message[slot_at..slot_at + 8].copy_from_slice(&SLOT.to_le_bytes());
    assert!(SignedExecutionPayloadEnvelopePqView::check_size(&ssz));
    assert_eq!(envelope_context(&ssz), Some(context(SLOT, &BLOCK_ROOT)));
    ssz
}

/// A PQ signed aggregate of `len` bytes for the block at `SLOT`: its
/// attestation sets no bit, and its proof is the rest.
fn aggregate(len: usize) -> Vec<u8> {
    aggregate_of(len, 1)
}

/// The same with `bits` as its `aggregation_bits`, delimiter included.
fn aggregate_of(len: usize, bits: u8) -> Vec<u8> {
    let mut attestation = vec![0; ATTESTATION_PQ_FIXED + 1];
    attestation[..4].copy_from_slice(&(ATTESTATION_PQ_FIXED as u32).to_le_bytes());
    attestation[4..12].copy_from_slice(&SLOT.to_le_bytes());
    attestation[20..52].copy_from_slice(&BLOCK_ROOT);
    attestation[ATTESTATION_PQ_FIXED] = bits;
    let (fixed, proof_at) = (8 + 4 + 4, 8 + 4 + 4 + attestation.len());
    let mut ssz = noise(len);
    ssz[..4].copy_from_slice(&(SIGNED_PQ_FIXED as u32).to_le_bytes());
    let message = &mut ssz[SIGNED_PQ_FIXED..];
    message[8..12].copy_from_slice(&(fixed as u32).to_le_bytes());
    message[12..16].copy_from_slice(&(proof_at as u32).to_le_bytes());
    message[fixed..proof_at].copy_from_slice(&attestation);
    assert!(SignedAggregateAndProofPqView::check_size(&ssz));
    let claim = claim_of(&aggregate_meta(&ssz).unwrap());
    assert_eq!((&claim[..8], claim[VOTES_AT]), (&SLOT.to_le_bytes()[..], bits));
    assert!(claim[VOTES_AT + 1..].iter().all(|&bits| bits == 0));
    ssz
}

/// The same of the aggregator `aggregator`.
fn aggregate_by(len: usize, bits: u8, aggregator: u64) -> Vec<u8> {
    let mut ssz = aggregate_of(len, bits);
    ssz[SIGNED_PQ_FIXED..][..8].copy_from_slice(&aggregator.to_le_bytes());
    ssz
}

/// Whether a frame from `Node::frames` is a JOIN.
fn is_join(frame: &[u8]) -> bool {
    let pieces = seacast_waggle::decode_object_pieces(&frame[1..]).unwrap();
    let wire = WireTypes::identity().with(TypeId(AGGREGATES as u8), 3);
    matches!(seacast_waggle::decode(pieces, &wire), Ok(Message::Control(ControlMessage::Join(_))))
}

/// A Waggle stream is its opener's subscription: a node writes to a peer on
/// the peer's streams alone. Its JOIN of a type waits for them, and so does
/// the peer's read before them. With a control stream a type, both wait for
/// the two streams of the type.
#[test]
fn a_join_waits_for_the_streams_of_its_peer() {
    for lanes in [false, true] {
        let start = Instant::now();
        let set = |handler: &mut GossipHandler| {
            handler.set_seacast_tuning(SeacastTuning {
                waggle_control_stream: lanes,
                ..SeacastTuning::default()
            })
        };
        let (mut a, mut b) = (Node::with(start, set), Node::with(start, set));
        let t = TypeId(PAYLOADS as u8);
        let joined = |node: &Node| {
            node.handler.seacast.core.as_ref().unwrap().node.join_recv(PEER as PeerId, t).is_some()
        };
        // Our streams are opened, and nothing is written before the peer's.
        let control = silver_common::waggle_control_topic;
        let ours: &[u8] = match lanes {
            false => &[0, 1],
            true => &[0, control(0), 1, control(1)],
        };
        assert_eq!(a.opened(), ours);
        assert!(a.frames().is_empty());
        // The peer has read ours and writes its JOINs: its own are not read.
        for &topic in ours {
            b.subscribed(topic);
        }
        let now = start + Duration::from_millis(50);
        b.tick(now);
        let joins = b.frames();
        assert_eq!(joins.len(), 2);
        for frame in &joins {
            assert!(is_join(frame));
            a.receive(frame, now);
        }
        assert!(!joined(&a) && a.frames().is_empty());
        if lanes {
            a.subscribed(PAYLOADS as u8);
            a.tick(now);
            assert!(!joined(&a) && a.frames().is_empty());
        }
        // The stream of the topic the JOIN goes on is the last read.
        a.subscribed(if lanes { control(PAYLOADS) } else { PAYLOADS as u8 });
        assert!(joined(&a));
        a.tick(now);
        let frames = a.frames();
        assert!(is_join(&frames[0]));
        let lane = if lanes { control(PAYLOADS) } else { PAYLOADS as u8 };
        assert!(frames.iter().all(|frame| frame[0] == lane || frame[0] == PAYLOADS as u8));
        assert_eq!(frames.iter().filter(|frame| is_join(frame)).count(), 1);
        // No stream is opened again for a JOIN that waited.
        assert!(a.opened().is_empty());
    }
}

/// Runs both nodes for a part of the slot. `keep` says
/// whether a frame from the source arrives.
fn run(a: &mut Node, b: &mut Node, start: Instant, mut keep: impl FnMut(&[u8]) -> bool) -> Instant {
    let mut now = start;
    for _ in 0..60 {
        now += Duration::from_millis(50);
        a.tick(now);
        b.tick(now);
        subscribe(a, b);
        let (to_b, to_a) = (a.frames(), b.frames());
        for frame in &to_b {
            if keep(frame) {
                b.receive(frame, now);
            }
        }
        for frame in &to_a {
            a.receive(frame, now);
        }
    }
    now
}

/// Each node's streams opened are read by the other, and each header handed
/// on passes.
fn subscribe(a: &mut Node, b: &mut Node) {
    for topic in a.opened() {
        b.subscribed(topic);
    }
    for topic in b.opened() {
        a.subscribed(topic);
    }
    a.level1(SeacastVerdict::Passed);
    b.level1(SeacastVerdict::Passed);
}

fn is_chunk(frame: &[u8]) -> bool {
    !chunks(frame).is_empty()
}

/// The chunk a frame carries: what its sender attached, and its frame
/// decompressed.
fn chunks(frame: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let pieces = seacast_waggle::decode_object_pieces(&frame[1..]).unwrap();
    match pieces.metadata.split_first() {
        Some((&seacast_waggle::KIND_CHUNK, attachment)) => {
            let data = snap::raw::Decoder::new().decompress_vec(pieces.pieces).unwrap();
            vec![(attachment.to_vec(), data)]
        }
        _ => Vec::new(),
    }
}

/// A chunk of `group` on topic `t`, as a frame.
fn chunk_frame(t: usize, group: GroupId, attachment: &[u8], snappy: &[u8]) -> Vec<u8> {
    let wire = WireTypes::identity().with(TypeId(AGGREGATES as u8), 3);
    let mut out = vec![0; seacast_waggle::chunk_frame_len(attachment.len(), snappy.len())];
    seacast_waggle::write_chunk(&group, &wire, attachment, snappy, &mut out);
    let (msg, _) = seacast_waggle::split_frame(&out, usize::MAX).unwrap().unwrap();
    let mut frame = vec![t as u8];
    frame.extend_from_slice(msg);
    frame
}

/// An envelope of `len` bytes from one node to the other, as chunks alone.
fn crosses(len: usize, keep: impl FnMut(&[u8]) -> bool) {
    body_crosses(GossipTopic::ExecutionPayload, envelope(len), false, keep);
}

/// `ssz` of `topic` from one node to the other. `whole`: it is also to be
/// sent and forwarded whole.
fn body_crosses(topic: GossipTopic, ssz: Vec<u8>, whole: bool, keep: impl FnMut(&[u8]) -> bool) {
    body_crosses_with(topic, ssz, whole, SeacastTuning::default(), keep);
}

fn body_crosses_with(
    topic: GossipTopic,
    ssz: Vec<u8>,
    whole: bool,
    tuning: SeacastTuning,
    mut keep: impl FnMut(&[u8]) -> bool,
) {
    let start = Instant::now();
    let set = |handler: &mut GossipHandler| handler.set_seacast_tuning(tuning);
    let (mut a, mut b) = (Node::with(start, set), Node::with(start, set));
    let now = run(&mut a, &mut b, start, |_| true);

    assert_eq!(a.handler.seacast_publish(topic, &ssz), !whole);
    // A payload's chunk carries the body's context, and the group key at its
    // slot (`seacast-lite.md` §1, §2). An aggregate's carries none: its claim
    // goes before the first frame to the peer, and before no other.
    let kind = KINDS.iter().find(|kind| kind.whole == topic).unwrap();
    let context = (kind.context)(&ssz).unwrap();
    let claim = kind.meta.map(|meta| meta(&ssz).unwrap());
    let (mut named, mut claims) = (0, 0);
    run(&mut a, &mut b, now, |frame| {
        for (attachment, chunk) in chunks(frame) {
            let (attachment, chunk) = (&attachment[..], &chunk[..]);
            let f = kind.layout.split(chunk, &[]).unwrap();
            let context = &context[..kind.layout.context_len()];
            assert_eq!(&chunk[..context.len()], context);
            assert_eq!(f.group, kind.layout.group_key(&group_id(&f.descriptor), context));
            if !attachment.is_empty() {
                assert_eq!(Some(attachment), claim.as_ref().map(|claim| &claim[..]));
                assert_eq!(named, 0);
                claims += 1;
            }
            named += 1;
        }
        keep(frame)
    });
    assert!(named > 0);
    assert_eq!(claims, claim.is_some() as usize);

    let delivered = b.delivered(topic);
    assert_eq!(delivered.len(), 1);
    assert!(delivered[0].0 == ssz);
    assert_eq!(delivered[0].1, whole);
    assert!(a.delivered(topic).is_empty());
    assert_eq!((a.penalties(), b.penalties()), (0, 0));
}

#[test]
fn a_coded_envelope_crosses_a_link() {
    crosses(300_000, |_| true);
}

/// Over the size that is coded, the envelope travels as its segments alone.
#[test]
fn an_uncoded_envelope_crosses_a_link() {
    crosses(3_000_000, |_| true);
}

/// An aggregate travels as chunks on its own topic, and not whole, as an
/// envelope does.
#[test]
fn an_aggregate_crosses_a_link() {
    body_crosses(GossipTopic::BeaconAggregateAndProof, aggregate(200_000), false, |_| true);
}

/// An aggregate whose votes one taken has is held, and taken once it is
/// whole and passes level 2. So is one with a vote more.
#[test]
fn a_covered_aggregate_is_taken_once_whole() {
    let topic = GossipTopic::BeaconAggregateAndProof;
    let start = Instant::now();
    let (mut a, mut b) = (Node::new(start), Node::new(start));
    let mut now = run(&mut a, &mut b, start, |_| true);
    // One vote, the same vote from another aggregator, then two votes. The
    // second is not ours to send: its frames are another's.
    for (len, bits, ours) in [(200_000, 0b11, true), (200_001, 0b11, false), (200_002, 0b111, true)]
    {
        let ssz = aggregate_of(len, bits);
        let mut sent = !ours;
        if ours {
            a.handler.seacast_publish(topic, &ssz);
        } else {
            for frame in aggregate_frames(&mut a, &ssz, false).0 {
                b.receive(&frame, now);
            }
        }
        now = run(&mut a, &mut b, now, |frame| {
            sent |= is_chunk(frame);
            true
        });
        assert!(sent);
        let delivered = b.delivered(topic);
        assert_eq!(delivered.len(), 1);
        assert!(delivered[0].0 == ssz);
        assert_eq!((a.penalties(), b.penalties()), (0, 0));
    }
}

/// With a control stream a type, the messages without pieces go on the
/// control topic, and an envelope crosses as on one stream.
#[test]
fn an_envelope_crosses_with_a_control_stream_a_type() {
    let start = Instant::now();
    let two = |handler: &mut GossipHandler| {
        handler.set_seacast_tuning(SeacastTuning {
            waggle_control_stream: true,
            ..SeacastTuning::default()
        })
    };
    let (mut a, mut b) = (Node::with(start, two), Node::with(start, two));
    let mut topics = [0usize; silver_common::WAGGLE_TOPICS.len()];
    let mut count = |frame: &[u8]| {
        topics[frame[0] as usize] += 1;
        true
    };
    let now = run(&mut a, &mut b, start, &mut count);
    let ssz = envelope(300_000);
    assert!(a.handler.seacast_publish(GossipTopic::ExecutionPayload, &ssz));
    run(&mut a, &mut b, now, &mut count);
    let delivered = b.delivered(GossipTopic::ExecutionPayload);
    assert_eq!(delivered.len(), 1);
    assert!(delivered[0].0 == ssz);
    assert_eq!((a.penalties(), b.penalties()), (0, 0));
    assert!(topics[PAYLOADS] > 0);
    assert!(topics[silver_common::waggle_control_topic(PAYLOADS) as usize] > 0, "{topics:?}");
}

/// Pull-only policy: the source sends no chunk until asked, and the envelope
/// still crosses on offers and asks alone.
#[test]
fn a_node_not_eager_pushes_nothing() {
    let start = Instant::now();
    let pull_only = |handler: &mut GossipHandler| {
        handler.set_seacast_tuning(SeacastTuning {
            policy: SeacastPolicy::PullOnly,
            ..SeacastTuning::default()
        })
    };
    let (mut a, mut b) = (Node::with(start, pull_only), Node::with(start, pull_only));
    let now = run(&mut a, &mut b, start, |_| true);
    let ssz = envelope(300_000);
    assert!(a.handler.seacast_publish(GossipTopic::ExecutionPayload, &ssz));
    a.tick(now + Duration::from_millis(50));
    let first = a.frames();
    assert!(!first.is_empty());
    assert!(!first.iter().any(|frame| is_chunk(frame)));
    for frame in &first {
        b.receive(frame, now + Duration::from_millis(50));
    }
    run(&mut a, &mut b, now + Duration::from_millis(50), |_| true);
    let delivered = b.delivered(GossipTopic::ExecutionPayload);
    assert_eq!(delivered.len(), 1);
    assert!(delivered[0].0 == ssz);
}

/// A pull-only node pushes nothing, and is pushed to as any other: its
/// envelope crosses on offers and asks alone, its peer's on a push.
#[test]
fn a_pull_only_node_pushes_nothing() {
    for from_a in [false, true] {
        let start = Instant::now();
        let pull_only =
            SeacastTuning { policy: SeacastPolicy::PullOnly, ..SeacastTuning::default() };
        let mut a = Node::with(start, |handler| handler.set_seacast_tuning(pull_only));
        let mut b = Node::new(start);
        let mut now = run(&mut a, &mut b, start, |_| true);
        let (source, sink) = if from_a { (&mut a, &mut b) } else { (&mut b, &mut a) };
        let ssz = envelope(300_000);
        assert!(source.handler.seacast_publish(GossipTopic::ExecutionPayload, &ssz));
        now += Duration::from_millis(50);
        source.tick(now);
        let first = source.frames();
        assert!(!first.is_empty(), "from a: {from_a}");
        assert_eq!(first.iter().any(|frame| is_chunk(frame)), !from_a, "from a: {from_a}");
        for frame in &first {
            sink.receive(frame, now);
        }
        run(&mut a, &mut b, now, |_| true);
        let sink = if from_a { &mut b } else { &mut a };
        let delivered = sink.delivered(GossipTopic::ExecutionPayload);
        assert_eq!(delivered.len(), 1, "from a: {from_a}");
        assert!(delivered[0].0 == ssz);
    }
}

/// A peer whose gossip fell behind is on a slow link while it is behind, and
/// once caught up until `link_slow_for` has passed since it last fell behind.
#[test]
fn a_backlog_marks_the_link_slow_for_a_while() {
    let start = Instant::now();
    let mut node = Node::new(start);
    let slow_for = SeacastTuning::default().link_slow_for;
    let slow = |node: &Node| node.handler.seacast.core.as_ref().unwrap().slow.len();
    let backlog = |high| PeerEvent::P2pGossipBacklog {
        p2p_peer: CONNECTION,
        high,
        bytes: 1,
        wait_ms: 100,
        drain_ms: 0,
    };
    assert_eq!(slow(&node), 0);
    let mut stale = backlog(true);
    if let PeerEvent::P2pGossipBacklog { p2p_peer, .. } = &mut stale {
        *p2p_peer = PeerConnectionId::new(PEER, 1);
    }
    node.handler.seacast_peer_event(&stale);
    assert_eq!(slow(&node), 0);
    // Caught up from a fall not seen: no mark.
    node.handler.seacast_peer_event(&backlog(false));
    assert_eq!(slow(&node), 0);
    node.handler.seacast_peer_event(&backlog(true));
    node.handler.seacast_peer_event(&backlog(true));
    assert_eq!(slow(&node), 1);
    // Behind: held past `slow_for`.
    node.tick(Instant::now() + 2 * slow_for);
    assert_eq!(slow(&node), 1);
    // Caught up at once: held until `slow_for` past the last fall.
    node.handler.seacast_peer_event(&backlog(false));
    node.tick(Instant::now() + slow_for - Duration::from_secs(1));
    assert_eq!(slow(&node), 1);
    node.tick(Instant::now() + slow_for + Duration::from_secs(1));
    assert_eq!(slow(&node), 0);
}

/// With the aggregates' kind off the node has no topic for it: an aggregate
/// goes whole, its segment topic is left unsubscribed and its whole topic is
/// not.
#[test]
fn aggregates_off_go_whole() {
    let start = Instant::now();
    let mut node = Node::new(start);
    node.handler.set_seacast_aggregates(false);
    node.handler.seacast.core = None;
    node.tick(start);
    let topics = &node.handler.seacast.core.as_ref().unwrap().topics;
    assert_eq!(topics.len(), AGGREGATES);
    assert_eq!(topics[PAYLOADS].kind.segments, GossipTopic::ExecutionPayloadSegment);
    assert!(
        !node.handler.seacast_publish(GossipTopic::BeaconAggregateAndProof, &aggregate(200_000))
    );
    node.tick(start + Duration::from_millis(50));
    assert!(!node.frames().iter().any(|frame| is_chunk(frame)));
    assert!(node.handler.seacast_skips(GossipTopic::BeaconAggregateAndProofSegment));
    assert!(!node.handler.seacast_skips(GossipTopic::BeaconAggregateAndProof));
    assert!(node.handler.seacast_skips(GossipTopic::ExecutionPayload));
    assert!(!node.handler.seacast_skips(GossipTopic::ExecutionPayloadSegment));
}

/// Payloads off, an envelope goes whole, the stream of its chunk topic is not
/// opened and nothing is written on the peer's, not the JOIN. The aggregates'
/// type keeps its id and runs.
#[test]
fn payloads_off_go_whole() {
    let start = Instant::now();
    // Whether an envelope went as chunks, and whether a frame of each type
    // was written.
    let made = |payloads: bool| {
        let mut node = Node::with(start, |handler| handler.set_seacast_payloads(payloads));
        let opened = [PAYLOADS as u8, AGGREGATES as u8];
        assert_eq!(node.opened(), opened[usize::from(!payloads)..]);
        node.subscribed(PAYLOADS as u8);
        node.subscribed(AGGREGATES as u8);
        let topic = GossipTopic::ExecutionPayload;
        let chunks = node.handler.seacast_publish(topic, &envelope(300_000));
        node.tick(start + Duration::from_millis(50));
        let frames = node.frames();
        let of = |t| frames.iter().any(|f| silver_common::waggle_type(f[0]).unwrap().0 == t);
        (node, [chunks, of(PAYLOADS), of(AGGREGATES)])
    };
    assert_eq!(made(true).1, [true, true, true]);
    let (mut node, written) = made(false);
    assert_eq!(written, [false, false, true]);
    assert!(node.handler.seacast_skips(GossipTopic::ExecutionPayloadSegment));
    assert!(!node.handler.seacast_skips(GossipTopic::ExecutionPayload));
    assert!(node.handler.seacast_skips(GossipTopic::BeaconAggregateAndProof));
    assert!(!node.handler.seacast_skips(GossipTopic::BeaconAggregateAndProofSegment));
    assert!(
        node.handler.seacast_publish(GossipTopic::BeaconAggregateAndProof, &aggregate(200_000))
    );
}

/// A body whose slot and block cannot be read goes whole, as chunks never.
#[test]
fn an_envelope_without_its_block_goes_whole() {
    let mut ssz = envelope(300_000);
    let payload_at = SIGNED_PQ_FIXED..SIGNED_PQ_FIXED + 4;
    ssz[payload_at].copy_from_slice(&(EXECUTION_PAYLOAD_ENVELOPE_MIN as u32 + 1).to_le_bytes());
    let start = Instant::now();
    let mut node = Node::new(start);
    assert!(!node.handler.seacast_publish(GossipTopic::ExecutionPayload, &ssz));
    node.tick(start + Duration::from_millis(50));
    assert!(!node.frames().iter().any(|frame| is_chunk(frame)));
}

/// An envelope and an aggregate of one slot cross in the one node, with
/// every third chunk message lost: an ask and a holding name no topic, and
/// each is taken for the type whose store has its group.
#[test]
fn two_kinds_cross_in_one_node() {
    let start = Instant::now();
    let seacast = |handler: &mut GossipHandler| {
        handler.set_seacast_tuning(SeacastTuning {
            policy: SeacastPolicy::Seacast,
            ..SeacastTuning::default()
        });
    };
    let (mut a, mut b) = (Node::with(start, seacast), Node::with(start, seacast));
    let now = run(&mut a, &mut b, start, |_| true);
    let (envelope, aggregate) = (envelope(300_000), aggregate(200_000));
    a.handler.seacast_publish(GossipTopic::ExecutionPayload, &envelope);
    a.handler.seacast_publish(GossipTopic::BeaconAggregateAndProof, &aggregate);
    let mut seen = 0;
    run(&mut a, &mut b, now, |frame| {
        seen += is_chunk(frame) as usize;
        !is_chunk(frame) || seen % 3 != 0
    });
    let mut bodies = Vec::new();
    b.events.retain(|event| {
        let GossipHandlerEvent::NewGossip(msg) = event else {
            return true;
        };
        let ssz = b.handler.written(msg.ssz).to_vec();
        bodies.push((msg.topic, ssz));
        false
    });
    bodies.sort_by_key(|(topic, _)| *topic != GossipTopic::ExecutionPayload);
    assert_eq!(bodies, [
        (GossipTopic::ExecutionPayload, envelope),
        (GossipTopic::BeaconAggregateAndProof, aggregate)
    ]);
    assert_eq!((a.penalties(), b.penalties()), (0, 0));
}

/// Every third chunk message is lost: the receiver decodes from what
/// arrives, parity among it.
#[test]
fn a_coded_envelope_is_decoded_under_loss() {
    let mut seen = 0;
    let tuning = SeacastTuning { policy: SeacastPolicy::Seacast, ..SeacastTuning::default() };
    body_crosses_with(GossipTopic::ExecutionPayload, envelope(300_000), false, tuning, |frame| {
        seen += is_chunk(frame) as usize;
        !is_chunk(frame) || seen % 3 != 0
    });
}

/// A chunk that names a block known at another slot is its sender's fault,
/// and its group is not assembled.
#[test]
fn a_chunk_for_a_block_of_another_slot_is_rejected() {
    for (block_slot, taken) in [(SLOT, true), (SLOT + 1, false)] {
        let start = Instant::now();
        let (mut a, mut b) = (Node::new(start), Node::new(start));
        let now = run(&mut a, &mut b, start, |_| true);
        b.handler.seacast_block(BLOCK_ROOT, block_slot);
        a.handler.seacast_publish(GossipTopic::ExecutionPayload, &envelope(300_000));
        run(&mut a, &mut b, now, |_| true);
        assert_eq!(b.delivered(GossipTopic::ExecutionPayload).len(), taken as usize);
        assert_eq!(b.penalties() == 0, taken);
    }
}

/// A group whose chunks name another slot than its body's completes and is
/// not handed on. No chunk of it is at fault.
#[test]
fn a_body_of_another_slot_than_its_chunks_is_not_delivered() {
    for (named, delivered) in [(SLOT, 1), (SLOT + 1, 0)] {
        let start = Instant::now();
        let mut node = Node::new(start);
        let ssz = envelope(300_000);
        let (d, shards) =
            build_group::<Vec<u8>, _, _>(&ssz, &mut VecBufferPool, &SnappyBlockCompressor);
        let context = context(named, &BLOCK_ROOT);
        let key = group_key(&group_id(&d), named);
        let mut encoder = snap::raw::Encoder::new();
        for shard in &shards {
            let chunk = build_chunk(&context, &key, &d, shard.index, &shard.proof, &shard.data);
            let snappy = encoder.compress_vec(&chunk).unwrap();
            let group = GroupId::new(TypeId(PAYLOADS as u8), key, 0);
            node.receive(&chunk_frame(PAYLOADS, group, &[], &snappy), start);
        }
        node.tick(start + Duration::from_millis(50));
        assert_eq!(node.delivered(GossipTopic::ExecutionPayload).len(), delivered);
        assert_eq!(node.penalties(), 0);
    }
}

/// A decoded envelope is handed on and its group left in its decode until
/// Beacon State's verdict: complete once accepted, dropped once rejected.
#[test]
fn an_envelope_waits_for_its_verdict() {
    for passed in [true, false] {
        let start = Instant::now();
        let mut node = Node::new(start);
        let ssz = envelope(300_000);
        let (d, shards) =
            build_group::<Vec<u8>, _, _>(&ssz, &mut VecBufferPool, &SnappyBlockCompressor);
        let context = context(SLOT, &BLOCK_ROOT);
        let key = group_key(&group_id(&d), SLOT);
        let group = GroupId::new(TypeId(PAYLOADS as u8), key, 0);
        let mut encoder = snap::raw::Encoder::new();
        for shard in &shards {
            let chunk = build_chunk(&context, &key, &d, shard.index, &shard.proof, &shard.data);
            let snappy = encoder.compress_vec(&chunk).unwrap();
            node.receive(&chunk_frame(PAYLOADS, group, &[], &snappy), start);
        }
        node.tick(start + Duration::from_millis(50));
        assert_eq!(node.delivered(GossipTopic::ExecutionPayload).len(), 1);
        let state =
            |node: &Node| node.handler.seacast.core.as_ref().unwrap().node.group_state(&group);
        assert_eq!(state(&node), Some(GroupState::Decoding));

        node.verdict(passed);
        let concluded = if passed { GroupState::Complete } else { GroupState::Invalid };
        assert_eq!(state(&node), Some(concluded));
        node.tick(start + Duration::from_millis(100));
        assert!(node.delivered(GossipTopic::ExecutionPayload).is_empty());
    }
}

/// The chunks of `ssz` as frames on the aggregates' topic, and the group's
/// key. `spoil`: one parity segment is not the code's, under a root that
/// commits to it.
fn aggregate_frames(node: &mut Node, ssz: &[u8], spoil: bool) -> (Vec<Vec<u8>>, [u8; 32]) {
    let (mut d, shards) =
        build_group::<Vec<u8>, _, _>(ssz, &mut VecBufferPool, &SnappyBlockCompressor);
    let mut segments: Vec<Vec<u8>> = shards.iter().map(|shard| shard.data.clone()).collect();
    if spoil {
        segments.last_mut().unwrap()[0] ^= 1;
    }
    let tree = build_merkle_layers(&segments);
    d.root = tree.root();
    let claim = aggregate_meta(ssz).unwrap();
    let layout = Layout::Attached;
    let key = layout.group_key(&group_id(&d), &[]);
    let mut encoder = snap::raw::Encoder::new();
    let _ = node;
    let frame = |(index, data): (usize, &Vec<u8>)| {
        let chunk = layout.build(&[], &key, &d, index as u32, &tree.proof(index), data);
        let snappy = encoder.compress_vec(&chunk).unwrap();
        let group = GroupId::new(TypeId(AGGREGATES as u8), key, 0);
        chunk_frame(AGGREGATES, group, &claim, &snappy)
    };
    (segments.iter().enumerate().map(frame).collect(), key)
}

fn held(node: &Node, key: &[u8; 32]) -> Option<bool> {
    node.handler.seacast.core.as_ref().unwrap().catalog.types[AGGREGATES].codec.store.held(key)
}

/// Every chunk message of a group is counted with its bytes as sent, a copy
/// of a chunk held too; the chunks taken count each once.
#[test]
fn copies_of_a_chunk_are_counted() {
    let start = Instant::now();
    let mut node = Node::new(start);
    let (frames, key) = aggregate_frames(&mut node, &aggregate_of(200_000, 0b011), false);
    let counts = |node: &Node| {
        let core = node.handler.seacast.core.as_ref().unwrap();
        core.catalog.types[AGGREGATES].codec.store.counts(&key)
    };
    // A frame here is its topic's index, then its `ObjectPieces`: the pieces
    // are the chunk as sent.
    let sent =
        |frame: &[u8]| seacast_waggle::decode_object_pieces(&frame[1..]).unwrap().pieces.len();
    node.receive(&frames[0], start);
    assert_eq!(counts(&node), Some((1, 1, sent(&frames[0]) as u32)));
    node.receive(&frames[0], start);
    node.receive(&frames[1], start);
    let bytes = 2 * sent(&frames[0]) + sent(&frames[1]);
    assert_eq!(counts(&node), Some((2, 3, bytes as u32)));
}

/// Of the aggregates of a slot and committee one is forwarded: the first,
/// until one with strictly more of the votes comes.
#[test]
fn the_aggregate_with_the_most_votes_is_forwarded() {
    let start = Instant::now();
    let mut node = Node::new(start);
    let bodies = [(0, 0b011), (1, 0b110), (2, 0b111), (3, 0b111)]
        .map(|(len, bits)| aggregate_of(200_000 + len, bits));
    let [first, other, more, same] =
        bodies.each_ref().map(|ssz| aggregate_frames(&mut node, ssz, false));
    node.receive(&first.0[0], start);
    node.receive(&other.0[0], start);
    assert_eq!([&first, &other].map(|(_, key)| held(&node, key)), [Some(false), Some(true)]);
    node.receive(&more.0[0], start);
    node.receive(&same.0[0], start);
    let groups = [&first, &other, &more, &same];
    assert_eq!(groups.map(|(_, key)| held(&node, key)), [true, true, false, true].map(Some));
}

/// When the aggregate forwarded fails level 2, the held one with the most
/// votes is forwarded in its place.
#[test]
fn the_next_best_aggregate_is_forwarded_when_the_best_fails() {
    let topic = GossipTopic::BeaconAggregateAndProof;
    let start = Instant::now();
    let mut node = Node::new(start);
    let bodies = [0b111, 0b001, 0b011].map(|bits| aggregate_of(200_000 + bits, bits as u8));
    let (best, best_key) = aggregate_frames(&mut node, &bodies[0], true);
    let (least, least_key) = aggregate_frames(&mut node, &bodies[1], false);
    let (next, next_key) = aggregate_frames(&mut node, &bodies[2], false);

    // The best is left one data segment short, for the code to compute from
    // the spoiled parity.
    node.receive(&best[1], start);
    node.receive(&least[0], start);
    node.receive(&next[0], start);
    let held_of = |node: &Node| [best_key, least_key, next_key].map(|key| held(node, &key));
    assert_eq!(held_of(&node), [false, true, true].map(Some));

    for frame in &best[2..] {
        node.receive(frame, start);
    }
    node.tick(start + Duration::from_millis(50));
    assert_eq!(held_of(&node), [true, true, false].map(Some));
    assert!(node.delivered(topic).is_empty());

    for frame in &next[1..] {
        node.receive(frame, start + Duration::from_millis(50));
    }
    node.tick(start + Duration::from_millis(100));
    let delivered = node.delivered(topic);
    assert_eq!(delivered.len(), 1);
    assert!(delivered[0].0 == bodies[2]);
}

/// When the aggregate forwarded passes level 2 it stands for its slot and
/// committee: no held one is forwarded in its place before its own level 2.
#[test]
fn no_aggregate_takes_the_place_of_one_that_passed() {
    let start = Instant::now();
    let mut node = Node::new(start);
    let bodies = [0b011, 0b110].map(|bits| aggregate_of(200_000 + bits, bits as u8));
    let (first, first_key) = aggregate_frames(&mut node, &bodies[0], false);
    let (other, other_key) = aggregate_frames(&mut node, &bodies[1], false);
    node.receive(&first[0], start);
    node.receive(&other[0], start);
    for frame in &first[1..] {
        node.receive(frame, start);
    }
    node.tick(start + Duration::from_millis(50));
    assert_eq!(node.delivered(GossipTopic::BeaconAggregateAndProof).len(), 1);
    node.verdict(true);
    assert_eq!([first_key, other_key].map(|key| held(&node, &key)), [false, true].map(Some));
}

/// A decoded aggregate is handed on and its group left as it was until
/// Beacon State's verdict. Rejected, the held one with the most votes is
/// forwarded in its place.
#[test]
fn the_next_best_aggregate_is_forwarded_when_the_best_is_rejected() {
    let topic = GossipTopic::BeaconAggregateAndProof;
    let start = Instant::now();
    let mut node = Node::new(start);
    let bodies = [0b111, 0b011].map(|bits| aggregate_of(200_000 + bits, bits as u8));
    let (best, best_key) = aggregate_frames(&mut node, &bodies[0], false);
    let (next, next_key) = aggregate_frames(&mut node, &bodies[1], false);
    node.receive(&best[0], start);
    node.receive(&next[0], start);
    for frame in &best[1..] {
        node.receive(frame, start);
    }
    node.tick(start + Duration::from_millis(50));
    let delivered = node.delivered(topic);
    assert_eq!(delivered.len(), 1);
    assert!(delivered[0].0 == bodies[0]);
    let held_of = |node: &Node| [best_key, next_key].map(|key| held(node, &key));
    assert_eq!(held_of(&node), [false, true].map(Some));

    node.verdict(false);
    assert_eq!(held_of(&node), [true, false].map(Some));
}

/// An aggregate of ours is not sent as chunks where one held whole has its
/// votes. One with a vote more is.
#[test]
fn our_aggregate_is_not_sent_under_one_that_has_its_votes() {
    let topic = GossipTopic::BeaconAggregateAndProof;
    let start = Instant::now();
    let (mut a, mut b) = (Node::new(start), Node::new(start));
    let mut now = run(&mut a, &mut b, start, |_| true);
    for frame in aggregate_frames(&mut b, &aggregate_of(200_000, 0b0111), false).0 {
        a.receive(&frame, now);
    }
    now = run(&mut a, &mut b, now, |_| true);
    assert_eq!(a.delivered(topic).len(), 1);
    a.verdict(true);
    for (len, bits, ours) in
        [(200_001, 0b0011, false), (200_002, 0b0111, false), (200_003, 0b1111, true)]
    {
        a.handler.seacast_publish(topic, &aggregate_of(len, bits));
        let mut sent = false;
        now = run(&mut a, &mut b, now, |frame| {
            sent |= is_chunk(frame);
            true
        });
        assert_eq!(sent, ours, "{bits:b}");
    }
}

/// A held aggregate that is whole is decoded where it lies, handed on, and
/// let go once Beacon State accepts it. One that fails to decode, or that
/// Beacon State rejects, stays held.
#[test]
fn a_held_aggregate_is_taken_once_it_passes_level_2() {
    let topic = GossipTopic::BeaconAggregateAndProof;
    for (spoil, passed) in [(false, true), (false, false), (true, false)] {
        let start = Instant::now();
        let mut node = Node::new(start);
        let (best, covered) = (aggregate_of(200_000, 0b111), aggregate_of(200_001, 0b011));
        let (best, _) = aggregate_frames(&mut node, &best, false);
        let (frames, key) = aggregate_frames(&mut node, &covered, spoil);
        node.receive(&best[0], start);
        // Without its first data segment, which the code computes.
        for frame in &frames[1..] {
            node.receive(frame, start);
        }
        node.tick(start + Duration::from_millis(50));
        let delivered = node.delivered(topic);
        assert_eq!(delivered.len(), !spoil as usize);
        assert!(delivered.iter().all(|(body, _)| *body == covered));
        assert_eq!(held(&node, &key), Some(true));
        node.verdict(passed);
        assert_eq!(held(&node, &key), Some(!passed));
    }
}

/// A chunk of a group freed at the end of its slot opens no assembly: a
/// late copy takes no share of the slot it comes in.
#[test]
fn a_freed_group_is_not_opened_again() {
    let start = Instant::now();
    let mut node = Node::new(start);
    let (frames, key) = aggregate_frames(&mut node, &aggregate_of(200_000, 0b111), false);
    node.receive(&frames[0], start);
    let core = node.handler.seacast.core.as_mut().unwrap();
    let wall_slot = core.catalog.types[AGGREGATES].host.wall_slot;
    let store = &mut core.catalog.types[AGGREGATES].codec.store;
    assert!(store.find(&key).is_some());
    store.expire(wall_slot + 1);
    assert!(store.find(&key).is_none());
    node.receive(&frames[1], start);
    let core = node.handler.seacast.core.as_ref().unwrap();
    assert!(core.catalog.types[AGGREGATES].codec.store.find(&key).is_none());
}

/// A chunk's write is put off while its group is held, and made once the
/// group passes level 2. Failed, it is never made.
#[test]
fn the_writes_of_a_held_group_wait_for_its_level_2() {
    for passed in [true, false] {
        let start = Instant::now();
        let mut node = Node::new(start);
        let (best, covered) = (aggregate_of(200_000, 0b111), aggregate_of(200_001, 0b011));
        let (best, _) = aggregate_frames(&mut node, &best, false);
        let (frames, key) = aggregate_frames(&mut node, &covered, false);
        node.receive(&best[0], start);
        node.receive(&frames[3], start);

        let core = node.handler.seacast.core.as_mut().unwrap();
        let store = &mut core.catalog.types[AGGREGATES].codec.store;
        let at = store.find(&key).unwrap();
        let chunk = store.chunk(at, 3).unwrap();
        assert!(store.withheld(&chunk));
        store.defer(&chunk, PEER);
        assert_eq!(store.pop_deferred(), None);
        store.settle(at, passed, false);
        assert_eq!(store.pop_deferred(), passed.then_some((PEER, chunk)));
        assert_eq!(store.pop_deferred(), None);
    }
}

/// An aggregate that passes level 2 after one that has its votes passed is
/// handed on to Beacon State and never forwarded. One with a vote more is
/// forwarded.
#[test]
fn an_aggregate_a_valid_one_covers_is_never_forwarded() {
    let topic = GossipTopic::BeaconAggregateAndProof;
    let start = Instant::now();
    let mut node = Node::new(start);
    let bodies = [(0, 0b0111), (1, 0b0011), (2, 0b0111), (3, 0b1001)]
        .map(|(len, bits)| aggregate_of(200_000 + len, bits));
    let mut now = start;
    let mut forwarded = Vec::new();
    for ssz in &bodies {
        let (frames, key) = aggregate_frames(&mut node, ssz, false);
        for frame in &frames[1..] {
            node.receive(frame, now);
        }
        now += Duration::from_millis(50);
        node.tick(now);
        let delivered = node.delivered(topic);
        assert_eq!(delivered.len(), 1);
        assert!(delivered[0].0 == *ssz);
        node.verdict(true);
        forwarded.push(held(&node, &key) == Some(false));
    }
    assert_eq!(forwarded, [true, false, false, true]);
}

/// A node whose aggregates travel in the messages of EIP-8529.
fn woof_node(now: Instant, coded: bool) -> Node {
    woof_tuned(now, SeacastTuning { woof_coded: coded, ..SeacastTuning::default() })
}

/// [`woof_node`] with `tuning`.
fn woof_tuned(now: Instant, tuning: SeacastTuning) -> Node {
    Node::with(now, |handler| {
        handler.set_seacast_tuning(SeacastTuning { woof: true, measure_woof: true, ..tuning })
    })
}

/// The transport tests use a header fixture and stand in for Beacon State's
/// verdict.
fn publish_woof_fixture(node: &mut Node, ssz: &[u8]) -> bool {
    let core = node.handler.seacast.core.as_mut().unwrap();
    let chunking = core.catalog.types[AGGREGATES].codec.woof.unwrap();
    let proof = SignedAggregateAndProofPqView::proof(ssz);
    let mut segments = Vec::new();
    let size = match chunking {
        Chunking::Plain => chunking.max_chunk(),
        Chunking::Coded => {
            woof::coded_segments(proof, &mut segments);
            woof::coded_size(proof.len())
        }
    };
    let chunk = |index: usize| match chunking {
        Chunking::Plain => woof::plain_chunk(proof, index),
        Chunking::Coded => &segments[index * size..][..size],
    };
    let tree = ChunkTree::of(&std::array::from_fn(|index| seacast_codec::sha256(chunk(index))));
    let mut header = Vec::with_capacity(woof::MAX_HEADER);
    woof::write_header(ssz, &tree.root(), &mut header);
    core.publish_woof_chunks(AGGREGATES, &header, &tree, chunking, size, chunk) == Ok(true)
}

/// What a frame of the aggregates' type carries in EIP-8529's messages: its
/// `AggregateID`, its metadata and its piece, decompressed. Every frame of
/// the type names an aggregate: none is a JOIN, GRAFT or PRUNE. `None`: of
/// another type.
fn woof_message(frame: &[u8]) -> Option<(AggregateId, Option<Metadata>, Vec<u8>)> {
    let (t, _) = silver_common::waggle_type(frame[0]).unwrap();
    if t != AGGREGATES {
        return None;
    }
    let pieces = seacast_waggle::decode_object_pieces(&frame[1..]).unwrap();
    let message = seacast_woof::decode(pieces).unwrap();
    let piece = match message.pieces.is_empty() {
        true => Vec::new(),
        false => snap::raw::Decoder::new().decompress_vec(message.pieces).unwrap(),
    };
    Some((AggregateId::from_bytes(message.object_id).unwrap(), message.metadata, piece))
}

/// What one node wrote to the other of an aggregate in EIP-8529's messages.
#[derive(Default)]
struct Written {
    id: Option<AggregateId>,
    root: Option<[u8; 32]>,
    /// The last `have`, and the union of `request`.
    have: u64,
    request: u64,
    /// The chunks sent, and how many a second time.
    chunks: u64,
    again: usize,
    headers: usize,
}

impl Written {
    /// Checks a frame against what the EIP holds its sender to: one id, a
    /// `have` that never loses a bit, no request for a chunk announced, the
    /// header with the first chunk and no other, each chunk proved to the
    /// header's root.
    fn see(&mut self, frame: &[u8], chunking: Chunking) {
        let Some((id, metadata, piece)) = woof_message(frame) else {
            return;
        };
        assert_eq!(*self.id.get_or_insert(id), id);
        assert_eq!(id.slot, SLOT);
        if let Some(metadata) = metadata {
            assert_eq!(metadata.have & self.have, self.have);
            assert_eq!(metadata.request & metadata.have, 0);
            assert!(metadata.have != 0 || metadata.request != 0);
            self.have = metadata.have;
            self.request |= metadata.request;
        }
        if piece.is_empty() {
            return;
        }
        let (header, chunk) = woof::read_piece(&piece, chunking.max_chunk()).unwrap();
        if !header.is_empty() {
            assert_eq!(self.chunks, 0);
            let header = Header::read(header).unwrap();
            assert_eq!(header.id(), id);
            self.root = Some(header.proof_chunks_root);
            self.headers += 1;
        }
        assert!(chunk.leaf(&self.root.unwrap()).is_some());
        self.again += (self.chunks >> chunk.index & 1) as usize;
        self.chunks |= 1 << chunk.index;
    }
}

/// An aggregate of `len` bytes from one node to the other in EIP-8529's
/// messages. `keep` says whether a frame from the source arrives. Gives what
/// the source wrote, then what the other did.
fn woof_crosses(coded: bool, len: usize, keep: impl FnMut(&[u8]) -> bool) -> [Written; 2] {
    woof_crosses_by(SeacastTuning { woof_coded: coded, ..SeacastTuning::default() }, len, keep)
}

/// [`woof_crosses`] between two nodes of `tuning`.
fn woof_crosses_by(
    tuning: SeacastTuning,
    len: usize,
    mut keep: impl FnMut(&[u8]) -> bool,
) -> [Written; 2] {
    let topic = GossipTopic::BeaconAggregateAndProof;
    let chunking = if tuning.woof_coded { Chunking::Coded } else { Chunking::Plain };
    let ssz = aggregate(len);
    let start = Instant::now();
    let (mut a, mut b) = (woof_tuned(start, tuning), woof_tuned(start, tuning));
    let mut now = run(&mut a, &mut b, start, |_| true);
    assert!(publish_woof_fixture(&mut a, &ssz));

    let mut written = [Written::default(), Written::default()];
    for _ in 0..60 {
        now += Duration::from_millis(50);
        a.tick(now);
        b.tick(now);
        subscribe(&mut a, &mut b);
        let (to_b, to_a) = (a.frames(), b.frames());
        for frame in &to_b {
            written[0].see(frame, chunking);
            if keep(frame) {
                b.receive(frame, now);
            }
        }
        for frame in &to_a {
            written[1].see(frame, chunking);
            a.receive(frame, now);
        }
    }
    assert_eq!((written[0].headers, written[1].headers), (1, 0));
    assert_eq!(written[1].chunks, 0);
    assert!(written[0].chunks.count_ones() as usize >= chunking.k());

    let delivered = b.delivered(topic);
    assert_eq!(delivered.len(), 1);
    assert!(delivered[0].0 == ssz);
    assert!(!delivered[0].1);
    assert!(a.delivered(topic).is_empty());
    assert_eq!((a.penalties(), b.penalties()), (0, 0));

    // What the other node holds of each chunk is a piece for its next peer,
    // the chunks it computed among them.
    let (id, root) = (written[0].id.unwrap(), written[0].root.unwrap());
    let store = &b.handler.seacast.core.as_ref().unwrap().catalog.types[AGGREGATES].codec.store;
    let at = store.find(&id.header_root).unwrap();
    let mut piece = Vec::new();
    for index in 0..woof::CHUNKS {
        let frame = store.chunk(at, index).unwrap();
        piece.clear();
        woof::write_piece(&[], frame.as_bytes(), frame.tail(), &mut piece);
        let (_, chunk) = woof::read_piece(&piece, chunking.max_chunk()).unwrap();
        assert_eq!(chunk.index, index);
        assert!(chunk.leaf(&root).is_some());
    }
    written
}

/// An aggregate travels as the EIP's 64 plain chunks, each sent once, and
/// its header with the first.
#[test]
fn an_aggregate_crosses_in_the_messages_of_eip_8529() {
    let tuning = SeacastTuning { waggle_control_stream: true, ..SeacastTuning::default() };
    let [source, _] = woof_crosses_by(tuning, 200_000, |_| true);
    assert_eq!((source.chunks, source.again), (u64::MAX, 0));
}

/// A proof shorter than the chunks are many leaves its last chunks empty.
#[test]
fn a_short_aggregate_crosses_in_the_messages_of_eip_8529() {
    let proof = 40;
    woof_crosses(false, SIGNED_PQ_FIXED + 16 + ATTESTATION_PQ_FIXED + 1 + proof, |_| true);
}

/// With coded chunks no chunk is sent twice either.
#[test]
fn an_aggregate_crosses_in_coded_chunks() {
    let [source, _] = woof_crosses(true, 200_000, |_| true);
    assert_eq!(source.again, 0);
}

/// Every third chunk message is lost: the receiver decodes from what
/// arrives, parity among it. The first, which has the header, arrives. By
/// SEACAST's rules: by the EIP's a chunk is asked of a peer one at a time
/// and served to it once, so one lost from the only peer is not had again.
#[test]
fn an_aggregate_in_coded_chunks_is_decoded_under_loss() {
    let mut seen = 0;
    let tuning = SeacastTuning {
        woof_coded: true,
        policy: SeacastPolicy::Seacast,
        ..SeacastTuning::default()
    };
    woof_crosses_by(tuning, 200_000, |frame| {
        let chunk = woof_message(frame).is_some_and(|(_, _, piece)| !piece.is_empty());
        seen += chunk as usize;
        !chunk || seen % 3 != 0
    });
}

/// A plain chunk that is lost is asked for, and sent again. By SEACAST's
/// rules: by the EIP's a chunk is written to a peer once, pushed or served.
#[test]
fn a_plain_chunk_lost_is_asked_for() {
    let mut seen = 0;
    let tuning = SeacastTuning { policy: SeacastPolicy::Seacast, ..SeacastTuning::default() };
    let [source, other] = woof_crosses_by(tuning, 200_000, |frame| {
        let chunk = woof_message(frame).is_some_and(|(_, _, piece)| !piece.is_empty());
        seen += chunk as usize;
        !chunk || seen != 7
    });
    assert_eq!(source.again, 1);
    assert_eq!(other.request.count_ones(), 1);
}

#[test]
fn woof_pull_only_pushes_at_the_source_and_announces_at_the_relay() {
    const DOWNSTREAM: usize = 2;
    let start = Instant::now();
    let tuning = SeacastTuning { policy: SeacastPolicy::WoofPullOnly, ..SeacastTuning::default() };
    let (mut source, mut relay) = (woof_sink_by(start, tuning), woof_sink_by(start, tuning));
    relay.handler.seacast.peers.insert(
        DOWNSTREAM,
        SeacastPeer::new(
            silver_common::PeerConnectionId::new(DOWNSTREAM, 0),
            [DOWNSTREAM as u8; 32],
        ),
    );
    let core = relay.handler.seacast.core.as_deref_mut().unwrap();
    core.connect(DOWNSTREAM, [DOWNSTREAM as u8; 32]);
    core.subscribed(DOWNSTREAM, AGGREGATES as u8);
    assert_eq!(core.catalog.types[AGGREGATES].params.pull.start_delay, 0.0);

    assert!(publish_woof_fixture(&mut source, &aggregate(200_000)));
    let arrival = start + Duration::from_millis(50);
    source.tick(arrival);
    let frame = source
        .frames()
        .into_iter()
        .find(|frame| woof_message(frame).is_some_and(|(_, _, piece)| !piece.is_empty()))
        .expect("the source pushes a chunk before receiving a request");
    let (_, _, piece) = woof_message(&frame).unwrap();
    let (_, chunk) = woof::read_piece(&piece, Chunking::Plain.max_chunk()).unwrap();

    relay.receive(&frame, arrival);
    relay.tick(arrival);
    assert_eq!(relay.level1(SeacastVerdict::Passed), 1);
    relay.tick(arrival + Duration::from_millis(50));

    let mut announced = 0;
    for event in &relay.events {
        if let GossipHandlerEvent::SendWaggle { peer_id, topic, tcache, .. } = *event &&
            peer_id.index() == DOWNSTREAM &&
            topic as usize == AGGREGATES
        {
            let bytes = relay.handler.mcache_publish.read_buffer(tcache).unwrap();
            let (frame, _) = seacast_waggle::split_frame(bytes, usize::MAX).unwrap().unwrap();
            let pieces = seacast_waggle::decode_object_pieces(frame).unwrap();
            let message = seacast_woof::decode(pieces).unwrap();
            assert!(message.pieces.is_empty(), "the relay must wait for a request");
            announced |= message.metadata.unwrap_or_default().have;
        }
    }
    assert_eq!(announced, 1 << chunk.index);
}

/// In EIP-8529's messages a peer's stream of the aggregates' topic is its
/// JOIN and its GRAFT, and the stream's end its leaving. Ours are the stream
/// this node opens, once.
#[test]
fn a_topic_stream_is_the_join_and_the_graft() {
    let start = Instant::now();
    let mut a = woof_node(start, false);
    assert!(a.handler.seacast_skips(GossipTopic::BeaconAggregateAndProof));
    assert!(a.handler.seacast_skips(GossipTopic::BeaconAggregateAndProofSegment));
    let t = TypeId(AGGREGATES as u8);
    let state = |node: &Node| {
        let node = &node.handler.seacast.core.as_ref().unwrap().node;
        let related = node.in_set(node.out_pushees(t, 0, 0), PEER as PeerId) &&
            node.in_set(node.in_pushers(t, 0, 0), PEER as PeerId);
        (node.join_recv(PEER as PeerId, t).is_some(), related)
    };
    assert_eq!(a.opened(), [PAYLOADS as u8, AGGREGATES as u8]);
    assert_eq!(state(&a), (false, false));
    // The control topic's stream says nothing of the type.
    a.subscribed(silver_common::waggle_control_topic(AGGREGATES));
    assert_eq!(state(&a), (false, false));
    a.subscribed(AGGREGATES as u8);
    assert_eq!(state(&a), (true, true));

    let mut stream_id =
        silver_common::P2pStreamId::new(CONNECTION, 3, silver_common::StreamProtocol::Waggle, true);
    stream_id.set_topic(AGGREGATES as u8);
    a.handler.seacast_peer_event(&PeerEvent::P2pStreamClosed { stream_id, application_id: None });
    assert_eq!(state(&a), (false, false));
    a.subscribed(AGGREGATES as u8);
    assert_eq!(state(&a), (true, true));
    // No message of the type was written, and no stream opened again.
    a.subscribed(PAYLOADS as u8);
    a.tick(start + Duration::from_millis(50));
    assert!(a.opened().is_empty());
    let frames = a.frames();
    assert!(!frames.is_empty() && frames.iter().all(|frame| frame[0] as usize == PAYLOADS));
}

/// A node that boots on Heze has no WOOF node and opens no stream: it makes
/// one on the PQ digest at the fork. A peer's stream read before then is the
/// peer's JOIN to that node. The two nodes then carry an aggregate.
#[test]
fn woof_starts_on_the_pq_digest_at_a_live_fork() {
    let start = Instant::now();
    let (mut source, mut sink) = (woof_at_heze(start), woof_at_heze(start));
    assert!(source.handler.seacast.core.is_none());
    assert!(source.opened().is_empty());
    sink.subscribed(AGGREGATES as u8);
    sink.tick(start);
    assert!(sink.handler.seacast.core.is_none());

    for node in [&mut source, &mut sink] {
        node.handler.set_domains(DOMAIN, Some(HEZE));
        node.tick(start);
        node.handler.seacast_clock(SLOT, start, Duration::from_secs(12));
    }
    let core = sink.handler.seacast.core.as_ref().unwrap();
    assert_eq!(core.domain, DOMAIN);
    let pq_topic = GossipTopic::BeaconAggregateAndProof.to_wire(&hex::encode(DOMAIN.digest()));
    assert_eq!(core.topics[AGGREGATES].name, pq_topic);
    let t = TypeId(AGGREGATES as u8);
    assert!(core.node.join_recv(PEER as PeerId, t).is_some());
    assert!(core.node.in_set(core.node.out_pushees(t, 0, 0), PEER as PeerId));

    let now = run(&mut source, &mut sink, start, |_| true);
    let ssz = aggregate(200_000);
    assert!(publish_woof_fixture(&mut source, &ssz));
    run(&mut source, &mut sink, now, |_| true);
    let delivered = sink.delivered(GossipTopic::BeaconAggregateAndProof);
    assert_eq!(delivered.len(), 1);
    assert!(delivered[0].0 == ssz);
}

/// Only a peer's streams still open at the fork are its JOINs there.
#[test]
fn a_stream_closed_before_the_fork_is_no_join_on_the_pq_digest() {
    let start = Instant::now();
    let mut sink = woof_at_heze(start);
    sink.subscribed(AGGREGATES as u8);
    let mut stream_id =
        silver_common::P2pStreamId::new(CONNECTION, 3, silver_common::StreamProtocol::Waggle, true);
    stream_id.set_topic(AGGREGATES as u8);
    sink.handler
        .seacast_peer_event(&PeerEvent::P2pStreamClosed { stream_id, application_id: None });

    sink.handler.set_domains(DOMAIN, Some(HEZE));
    sink.tick(start);
    let core = sink.handler.seacast.core.as_ref().unwrap();
    assert!(core.node.join_recv(PEER as PeerId, TypeId(AGGREGATES as u8)).is_none());
}

/// Our stream of `topic` to the peer ended: the peer closed or refused it.
fn closed_ours(node: &mut Node, topic: u8) {
    let mut stream_id = P2pStreamId::new(CONNECTION, 4, StreamProtocol::Waggle, false);
    stream_id.set_topic(topic);
    node.handler
        .seacast_peer_event(&PeerEvent::P2pStreamClosed { stream_id, application_id: None });
}

/// At the fork a node opens its aggregate stream under the PQ digest. A
/// peer whose clock is behind still routes Heze and may refuse it. The
/// stream is opened again after a delay that doubles with each refusal,
/// under the same digest, so the pair gets its stream once the peer forks.
#[test]
fn a_refused_stream_is_opened_again_after_a_delay() {
    let start = Instant::now();
    let at = |ms: u64| start + Duration::from_millis(ms);
    let mut node = woof_at_heze(start);
    node.handler.set_domains(DOMAIN, Some(HEZE));
    node.tick(start);
    let aggregates = AGGREGATES as u8;
    assert!(node.opened().contains(&aggregates));

    // A second close told of the same stream is no second refusal.
    closed_ours(&mut node, aggregates);
    closed_ours(&mut node, aggregates);
    node.tick(at(499));
    assert!(node.opened().is_empty());
    node.tick(at(500));
    assert_eq!(node.opened(), [aggregates]);

    closed_ours(&mut node, aggregates);
    node.tick(at(1499));
    assert!(node.opened().is_empty());
    node.tick(at(1500));
    assert_eq!(node.opened(), [aggregates]);
    node.tick(at(5000));
    assert!(node.opened().is_empty());
}

/// A stream the node never opened is not opened on its close, and none is
/// opened to a peer gone before its delay ended.
#[test]
fn only_our_stream_to_a_connected_peer_is_opened_again() {
    let start = Instant::now();
    let mut node = woof_sink(start);
    closed_ours(&mut node, waggle_control_topic(AGGREGATES));
    closed_ours(&mut node, AGGREGATES as u8);
    let peer_id = silver_common::PeerId::default();
    node.handler.seacast_peer_event(&PeerEvent::P2pDisconnect { p2p_peer: CONNECTION, peer_id });
    node.tick(start + Duration::from_secs(1));
    assert!(node.opened().is_empty());
}

const HEZE: GossipDomain = GossipDomain::new([6; 4], ForkName::Heze);

/// A WOOF node that boots before the PQ fork.
fn woof_at_heze(now: Instant) -> Node {
    Node::with(now, |handler| {
        handler.set_seacast_tuning(SeacastTuning { woof: true, ..SeacastTuning::default() });
        handler.set_domains(HEZE, None);
    })
}

/// The chunk messages of `ssz` in EIP-8529's messages, as a source of its
/// own writes them to a peer, the first with the header, and the group's
/// key.
fn woof_frames(ssz: &[u8], start: Instant) -> (Vec<Vec<u8>>, [u8; 32]) {
    let (mut source, mut sink) = (woof_node(start, false), woof_node(start, false));
    let mut now = run(&mut source, &mut sink, start, |_| true);
    assert!(publish_woof_fixture(&mut source, ssz));
    let mut frames = Vec::new();
    for _ in 0..20 {
        now += Duration::from_millis(50);
        source.tick(now);
        let chunk = |frame: &Vec<u8>| woof_message(frame).is_some_and(|(_, _, p)| !p.is_empty());
        frames.extend(source.frames().into_iter().filter(chunk));
    }
    assert_eq!(frames.len(), woof::CHUNKS);
    let (id, ..) = woof_message(&frames[0]).unwrap();
    (frames, id.header_root)
}

/// A node that a peer on the aggregates' topic has joined.
fn woof_sink(start: Instant) -> Node {
    woof_sink_by(start, SeacastTuning::default())
}

/// [`woof_sink`] of `tuning`.
fn woof_sink_by(start: Instant, tuning: SeacastTuning) -> Node {
    let mut node = woof_tuned(start, tuning);
    node.opened();
    node.subscribed(AGGREGATES as u8);
    node
}

/// Sends chunks on our subscription without subscribing to our announcements.
fn connect_woof_source(node: &mut Node) -> usize {
    let peer = 2;
    node.handler
        .seacast
        .peers
        .insert(peer, SeacastPeer::new(PeerConnectionId::new(peer, 0), [peer as u8; 32]));
    let core = node.handler.seacast.core.as_deref_mut().unwrap();
    core.node.connect_peer(peer as PeerId, false, &mut core.env, &core.catalog);
    peer
}

#[test]
fn woof_requests_its_first_chunk_from_an_offer_and_parks_on_timeout() {
    let start = Instant::now();
    let mut node = woof_sink_by(start, SeacastTuning {
        policy: SeacastPolicy::Woof,
        ..SeacastTuning::default()
    });
    let id = AggregateId { slot: SLOT, aggregator_index: 1, header_root: [2; 32] };
    let offered = 1 << 7;
    let metadata = Metadata { have: offered, request: 0 }.to_bytes();
    let mut framed = Vec::new();
    seacast_waggle::encode_object_pieces(&id.to_bytes(), &metadata, &[], &mut framed);
    let mut frame = vec![AGGREGATES as u8];
    frame.extend_from_slice(seacast_waggle::split_frame(&framed, 1 << 20).unwrap().unwrap().0);

    node.receive(&frame, start);
    assert!(node.frames().iter().all(|frame| woof_message(frame).is_none()));
    let sent = start + Duration::from_millis(60);
    node.tick(sent);

    let requests: Vec<_> = node.frames().iter().filter_map(|frame| woof_message(frame)).collect();
    assert_eq!(requests, vec![(id, Some(Metadata { have: 0, request: offered }), Vec::new())]);
    assert!(node.headers().is_empty());

    let core = node.handler.seacast.core.as_ref().unwrap();
    let group = topic_group(TypeId(AGGREGATES as u8), id.header_root);
    let pull = &core.catalog.types[AGGREGATES].params.pull;
    let timeout = Duration::from_secs_f64(pull.promise + pull.ask_per_byte * pull.ask_bytes as f64);

    node.tick(sent + timeout - Duration::from_millis(1));
    let core = node.handler.seacast.core.as_ref().unwrap();
    assert!(!core.node.parked(PEER as PeerId, &group, core.env.now));

    node.tick(sent + timeout + Duration::from_millis(1));
    let core = node.handler.seacast.core.as_ref().unwrap();
    assert!(core.node.parked(PEER as PeerId, &group, core.env.now + 0.099));
    assert!(!core.node.parked(PEER as PeerId, &group, core.env.now + 0.101));
}

/// The header of an aggregate goes to Beacon State once, at the group's
/// first chunk, and the group waits for the word on it: nothing of it is
/// told to a peer, and its body is not handed on though every chunk is
/// there. Passed, the group is taken.
#[test]
fn a_group_waits_for_the_word_on_its_header() {
    let topic = GossipTopic::BeaconAggregateAndProof;
    let start = Instant::now();
    let ssz = aggregate(200_000);
    let (frames, _) = woof_frames(&ssz, start);
    let mut node = woof_sink(start);
    let source = connect_woof_source(&mut node);
    let mut now = start;
    for frame in &frames {
        node.receive_from(source, frame, now);
    }
    now += Duration::from_millis(50);
    node.tick(now);
    let headers = node.headers();
    assert_eq!(headers.len(), 1);
    let (aggregate_id, _, piece) = woof_message(&frames[0]).unwrap();
    let (header, _) = woof::read_piece(&piece, Chunking::Plain.max_chunk()).unwrap();
    assert!(headers[0].0 == header);
    // It is what Beacon State reads on the chunk topic.
    let handed = GossipTopic::BeaconAggregateAndProofSegment;
    assert_eq!(handed.check_pq_signed_message(&headers[0].0), Ok(()));
    assert!(node.frames().iter().all(|frame| woof_message(frame).is_none()));
    assert!(node.delivered(topic).is_empty());
    assert!(
        !node.events.iter().any(|event| matches!(event, GossipHandlerEvent::WoofMeasurement(_)))
    );

    node.handler.seacast_verdict(headers[0].1, SeacastVerdict::Passed);
    now += Duration::from_millis(50);
    node.tick(now);
    assert!(node.headers().is_empty());
    let delivered = node.delivered(topic);
    assert_eq!(delivered.len(), 1);
    assert!(delivered[0].0 == ssz);
    let arrivals: Vec<_> = node
        .events
        .iter()
        .filter_map(|event| match event {
            GossipHandlerEvent::WoofMeasurement(WoofMeasurement::Received { id, .. }) => Some(*id),
            _ => None,
        })
        .collect();
    assert_eq!(arrivals, [WoofAggregateId {
        slot: aggregate_id.slot,
        aggregator_index: aggregate_id.aggregator_index,
        header_root: aggregate_id.header_root,
    }]);
    assert!(node.frames().iter().any(|frame| woof_message(frame).is_some()));
    assert_eq!(node.penalties(), 0);
}

/// A header Beacon State rejects costs the sender of its chunks, and one
/// whose votes Beacon State has costs none: neither group is taken. One it
/// cannot tell of goes to it again at the next block.
#[test]
fn a_group_is_taken_by_the_word_on_its_header() {
    let topic = GossipTopic::BeaconAggregateAndProof;
    let start = Instant::now();
    let (frames, _) = woof_frames(&aggregate(200_000), start);
    let taken = |verdict: SeacastVerdict, node: &mut Node| {
        for frame in &frames {
            node.receive(frame, start);
        }
        node.tick(start + Duration::from_millis(50));
        assert_eq!(node.level1(verdict), 1);
        node.tick(start + Duration::from_millis(100));
        let told = node.frames().iter().any(|frame| woof_message(frame).is_some());
        (node.delivered(topic).len(), told, node.penalties() > 0)
    };
    let mut node = woof_sink(start);
    assert_eq!(taken(SeacastVerdict::Rejected, &mut node), (0, false, true));
    let mut node = woof_sink(start);
    assert_eq!(taken(SeacastVerdict::Seen, &mut node), (0, false, false));

    let mut node = woof_sink(start);
    assert_eq!(taken(SeacastVerdict::Unverifiable, &mut node), (0, false, false));
    node.tick(start + Duration::from_millis(150));
    assert!(node.headers().is_empty());
    node.handler.seacast_block(BLOCK_ROOT, SLOT);
    node.tick(start + Duration::from_millis(200));
    assert_eq!(node.level1(SeacastVerdict::Passed), 1);
    node.tick(start + Duration::from_millis(250));
    assert_eq!(node.delivered(topic).len(), 1);
}

/// In EIP-8529's messages the header has the votes of its aggregate, and of
/// the aggregates of a slot and committee one is forwarded, as in SEACAST's
/// own frames: the first, until one with strictly more of the votes comes.
#[test]
fn the_aggregate_with_the_most_votes_is_forwarded_by_its_header() {
    let start = Instant::now();
    let mut node = woof_sink(start);
    let bodies = [(0, 0b011), (1, 0b110), (2, 0b111), (3, 0b111)]
        .map(|(len, bits)| aggregate_by(200_000 + len, bits, len as u64));
    let [first, other, more, same] = bodies.each_ref().map(|ssz| woof_frames(ssz, start));
    node.receive(&first.0[0], start);
    node.receive(&other.0[0], start);
    assert_eq!([&first, &other].map(|(_, key)| held(&node, key)), [Some(true), Some(true)]);
    node.tick(start + Duration::from_millis(50));
    assert_eq!(node.level1(SeacastVerdict::Passed), 2);
    assert_eq!([&first, &other].map(|(_, key)| held(&node, key)), [Some(false), Some(true)]);
    node.receive(&more.0[0], start + Duration::from_millis(50));
    node.receive(&same.0[0], start + Duration::from_millis(50));
    node.tick(start + Duration::from_millis(100));
    assert_eq!(node.level1(SeacastVerdict::Passed), 2);
    let groups = [&first, &other, &more, &same];
    assert_eq!(groups.map(|(_, key)| held(&node, key)), [true, true, false, true].map(Some));

    let competing = woof_frames(&aggregate_by(200_004, 0b1111, 2), start);
    let now = start + Duration::from_millis(150);
    for frame in &competing.0 {
        node.receive(frame, now);
    }
    node.tick(now);
    assert!(node.headers().is_empty());
    node.tick(now + Duration::from_millis(50));
    assert_eq!(held(&node, &more.1), Some(false));
    assert!(node.delivered(GossipTopic::BeaconAggregateAndProof).is_empty());
}

/// Nothing of a held aggregate is written to a peer that was told nothing of
/// it: a `have` is an offer to the peer that reads it.
#[test]
fn a_held_aggregate_in_the_messages_of_eip_8529_is_not_forwarded() {
    let start = Instant::now();
    let mut node = woof_sink(start);
    let source = connect_woof_source(&mut node);
    let [first, other] = [0b111, 0b011]
        .map(|bits| woof_frames(&aggregate_by(200_000 + bits, bits as u8, bits as u64), start));
    let mut now = start;
    let mut written = |node: &mut Node, frames: &[Vec<u8>]| {
        for frame in frames {
            node.receive_from(source, frame, now);
        }
        for _ in 0..4 {
            now += Duration::from_millis(50);
            node.tick(now);
            node.level1(SeacastVerdict::Passed);
        }
        let of = |frame: &Vec<u8>| woof_message(frame).map(|(id, ..)| id.header_root);
        node.frames().iter().filter_map(of).collect::<Vec<_>>()
    };
    let told = written(&mut node, &first.0[..8]);
    assert!(!told.is_empty() && told.iter().all(|key| *key == first.1));
    let told = written(&mut node, &other.0[..8]);
    assert!(told.iter().all(|key| *key != other.1));
    assert_eq!(held(&node, &other.1), Some(true));
}

/// With the coverage check off, an aggregate whose votes the one forwarded
/// has is forwarded too, from level 1: nothing is held back.
#[test]
fn without_the_coverage_check_no_aggregate_is_held() {
    let start = Instant::now();
    let tuning = SeacastTuning { aggregate_coverage_check: false, ..SeacastTuning::default() };
    let mut node = woof_sink_by(start, tuning);
    let source = connect_woof_source(&mut node);
    let [first, other] = [0b111, 0b011]
        .map(|bits| woof_frames(&aggregate_by(200_000 + bits, bits as u8, bits as u64), start));
    let mut now = start;
    let mut written = |node: &mut Node, frames: &[Vec<u8>]| {
        for frame in frames {
            node.receive_from(source, frame, now);
        }
        for _ in 0..4 {
            now += Duration::from_millis(50);
            node.tick(now);
            node.level1(SeacastVerdict::Passed);
        }
        let of = |frame: &Vec<u8>| woof_message(frame).map(|(id, ..)| id.header_root);
        node.frames().iter().filter_map(of).collect::<Vec<_>>()
    };
    assert!(written(&mut node, &first.0[..8]).contains(&first.1));
    assert!(written(&mut node, &other.0[..8]).contains(&other.1));
    assert_eq!([&first, &other].map(|(_, key)| held(&node, key)), [Some(false); 2]);
}

/// A group is kept to the end of its slot. By the EIP's rules an aggregate is
/// kept two slots more and the disparity of the clocks, the EIP's tracking
/// window, and a message about it after that is ignored. `retention_slots`
/// sets it for either.
#[test]
fn an_aggregate_is_kept_for_its_tracking_window() {
    let start = Instant::now();
    let (frames, key) = woof_frames(&aggregate(200_000), start);
    let (id, ..) = woof_message(&frames[0]).unwrap();
    let (mut framed, mut have) = (Vec::new(), vec![frames[0][0]]);
    let metadata = Metadata { have: u64::MAX, request: 0 }.to_bytes();
    seacast_waggle::encode_object_pieces(&id.to_bytes(), &metadata, &[], &mut framed);
    have.extend_from_slice(seacast_waggle::split_frame(&framed, 1 << 20).unwrap().unwrap().0);
    // The aggregate is held until `ms` after the start of its slot.
    let kept_to = |tuning: SeacastTuning, ms: u64| {
        let mut node = woof_sink_by(start, tuning);
        node.receive(&frames[0], start);
        node.tick(start + Duration::from_millis(50));
        assert_eq!(node.level1(SeacastVerdict::Passed), 1);
        node.tick(start + Duration::from_millis(ms - 100));
        assert!(held(&node, &key).is_some());
        let at = start + Duration::from_millis(ms + 100);
        node.tick(at);
        assert!(held(&node, &key).is_none());
        // A chunk of a group that ended opens it no more, and nothing is
        // asked of a peer that tells of it.
        node.frames();
        node.receive(&frames[1], at);
        node.receive(&have, at);
        for step in 1..=40 {
            node.tick(at + Duration::from_millis(50) * step);
        }
        assert!(held(&node, &key).is_none());
        assert!(node.frames().iter().all(|frame| woof_message(frame).is_none()));
    };
    let eip = SeacastTuning::default();
    kept_to(eip, 36_500);
    let ours = SeacastTuning { policy: SeacastPolicy::Seacast, ..eip };
    kept_to(ours, 12_000);
    kept_to(SeacastTuning { retention_slots: Some(1), ..ours }, 24_500);
    kept_to(SeacastTuning { retention_slots: Some(0), ..eip }, 12_000);
}

/// Beacon State has the votes of an aggregate that came whole: the node
/// keeps it and sends a chunk a peer asks for, as the EIP has a node send a
/// chunk it holds. One Beacon State rejects is dropped.
#[test]
fn an_aggregate_whose_votes_are_seen_is_served() {
    let topic = GossipTopic::BeaconAggregateAndProof;
    let start = Instant::now();
    let (frames, key) = woof_frames(&aggregate(200_000), start);
    let (id, _, piece) = woof_message(&frames[0]).unwrap();
    let index = woof::read_piece(&piece, Chunking::Plain.max_chunk()).unwrap().1.index;
    let (mut framed, mut request) = (Vec::new(), vec![frames[0][0]]);
    let metadata = Metadata { have: 0, request: 1 << index }.to_bytes();
    seacast_waggle::encode_object_pieces(&id.to_bytes(), &metadata, &[], &mut framed);
    request.extend_from_slice(seacast_waggle::split_frame(&framed, 1 << 20).unwrap().unwrap().0);
    // The chunks the node sends a peer that asks for one after `verdict`.
    let served = |verdict: SeacastVerdict| {
        let mut node = woof_sink(start);
        for frame in &frames {
            node.receive(frame, start);
        }
        node.tick(start + Duration::from_millis(50));
        assert_eq!(node.level1(SeacastVerdict::Passed), 1);
        node.tick(start + Duration::from_millis(100));
        assert_eq!(node.delivered(topic).len(), 1);
        for hash in std::mem::take(&mut node.handed) {
            node.handler.seacast_verdict(hash, verdict);
        }
        assert_eq!(held(&node, &key), Some(verdict != SeacastVerdict::Passed));
        // The peer's connection closes and opens: it sent the node nothing.
        let core = node.handler.seacast.core.as_deref_mut().unwrap();
        core.disconnect(PEER);
        core.connect(PEER, [PEER as u8; 32]);
        node.opened();
        node.subscribed(AGGREGATES as u8);
        node.frames();
        node.receive(&request, start + Duration::from_millis(150));
        node.tick(start + Duration::from_millis(200));
        let chunk = |f: &Vec<u8>| woof_message(f).is_some_and(|(_, _, piece)| !piece.is_empty());
        node.frames().iter().filter(|f| chunk(f)).count()
    };
    assert_eq!(served(SeacastVerdict::Passed), 1);
    assert_eq!(served(SeacastVerdict::Seen), 1);
    assert_eq!(served(SeacastVerdict::Rejected), 0);
}

/// An aggregate held from its first chunk tells a peer nothing. Once it
/// passes level 2 with no other of its votes passed it is forwarded, and the
/// peer is told all the node has of it: its `have` changes no more.
#[test]
fn a_held_aggregate_that_passes_is_told() {
    let topic = GossipTopic::BeaconAggregateAndProof;
    let start = Instant::now();
    let mut node = woof_sink(start);
    let source = connect_woof_source(&mut node);
    let [first, late] = [0b011, 0b110]
        .map(|bits| woof_frames(&aggregate_by(200_000 + bits, bits as u8, bits as u64), start));
    let (id, ..) = woof_message(&late.0[0]).unwrap();
    // Of `late`: the `have` the node wrote.
    let told = |node: &mut Node| {
        let of = |f: &Vec<u8>| woof_message(f).filter(|m| m.0 == id)?.1;
        node.frames().iter().filter_map(of).fold(0, |have, m| have | m.have)
    };
    node.receive(&first.0[0], start);
    for frame in &late.0 {
        node.receive_from(source, frame, start);
    }
    node.tick(start + Duration::from_millis(50));
    assert_eq!(node.level1(SeacastVerdict::Passed), 2);
    node.tick(start + Duration::from_millis(100));
    assert_eq!(held(&node, &late.1), Some(true));
    assert_eq!(told(&mut node), 0);

    assert_eq!(node.delivered(topic).len(), 1);
    node.verdict(true);
    assert_eq!(held(&node, &late.1), Some(false));
    node.tick(start + Duration::from_millis(151));
    assert_eq!(told(&mut node), u64::MAX);
}

/// The aggregate forwarded fails level 2: the held one that takes its place
/// is told to a peer, with the chunks the node has of it.
#[test]
fn a_held_aggregate_is_told_when_it_takes_the_place_of_one_that_failed() {
    let topic = GossipTopic::BeaconAggregateAndProof;
    let start = Instant::now();
    let mut node = woof_sink(start);
    let source = connect_woof_source(&mut node);
    let [first, late] = [0b011, 0b110]
        .map(|bits| woof_frames(&aggregate_by(200_000 + bits, bits as u8, bits as u64), start));
    let (id, ..) = woof_message(&late.0[0]).unwrap();
    let mut has = 0u64;
    for frame in &first.0 {
        node.receive_from(source, frame, start);
    }
    for frame in &late.0[..8] {
        let (_, _, piece) = woof_message(frame).unwrap();
        has |= 1 << woof::read_piece(&piece, Chunking::Plain.max_chunk()).unwrap().1.index;
        node.receive_from(source, frame, start);
    }
    node.tick(start + Duration::from_millis(50));
    assert_eq!(node.level1(SeacastVerdict::Passed), 2);
    node.tick(start + Duration::from_millis(100));
    assert_eq!(held(&node, &late.1), Some(true));
    node.frames();

    assert_eq!(node.delivered(topic).len(), 1);
    node.verdict(false);
    assert_eq!(held(&node, &late.1), Some(false));
    node.tick(start + Duration::from_millis(151));
    let of = |f: &Vec<u8>| woof_message(f).filter(|m| m.0 == id)?.1;
    assert_eq!(node.frames().iter().filter_map(of).fold(0, |have, m| have | m.have), has);
}

/// The HAVEs of an aggregate that are queued together are one `have`: a
/// source tells a peer of all its chunks in one message.
#[test]
fn the_haves_queued_together_are_one_message() {
    let start = Instant::now();
    let (mut source, mut sink) = (woof_node(start, false), woof_node(start, false));
    let now = run(&mut source, &mut sink, start, |_| true);
    let ssz = aggregate(200_000);
    assert!(publish_woof_fixture(&mut source, &ssz));
    source.tick(now + Duration::from_millis(50));
    let told = source.frames().iter().filter_map(|f| woof_message(f)?.1).collect::<Vec<_>>();
    assert_eq!(told.iter().map(|m| (m.have, m.request)).collect::<Vec<_>>(), [(u64::MAX, 0)]);
}

/// A peer whose stream of the topic opens is told what the node holds of an
/// aggregate it forwards: it was told nothing, and the node's `have` may not
/// change again. It is the node's announcement to a relation that joins.
#[test]
fn a_peer_that_joins_is_told_what_is_held() {
    let start = Instant::now();
    let mut node = woof_sink(start);
    let (frames, _) = woof_frames(&aggregate(200_000), start);
    let mut held = 0u64;
    for frame in &frames[..8] {
        let (_, _, piece) = woof_message(frame).unwrap();
        held |= 1 << woof::read_piece(&piece, Chunking::Plain.max_chunk()).unwrap().1.index;
        node.receive(frame, start);
    }
    node.tick(start + Duration::from_millis(50));
    assert_eq!(node.level1(SeacastVerdict::Passed), 1);
    node.tick(start + Duration::from_millis(100));
    node.frames();

    let core = node.handler.seacast.core.as_deref_mut().unwrap();
    core.disconnect(PEER);
    core.connect(PEER, [PEER as u8; 32]);
    node.opened();
    node.subscribed(AGGREGATES as u8);
    node.tick(start + Duration::from_millis(150));
    let told = node.frames().iter().filter_map(|f| woof_message(f)?.1).collect::<Vec<_>>();
    assert_eq!(told.iter().map(|m| (m.have, m.request)).collect::<Vec<_>>(), [(held, 0)]);
}

/// An aggregate held after a peer was told of it: the peer is told of the
/// chunks that come after, as the EIP has a `have` follow every change, and
/// none is pushed. A chunk a peer requests is sent, to a peer told nothing of
/// the aggregate too.
#[test]
fn a_held_aggregate_is_told_on_and_served() {
    let start = Instant::now();
    let mut node = woof_sink(start);
    let source = connect_woof_source(&mut node);
    let [first, more] = [0b011, 0b111]
        .map(|bits| woof_frames(&aggregate_by(200_000 + bits, bits as u8, bits as u64), start));
    let (id, _, piece) = woof_message(&first.0[0]).unwrap();
    let mut now = start;
    // Of `first`: the `have` the node wrote, and its chunks.
    let mut written = |node: &mut Node, peer, frames: &[Vec<u8>]| {
        for frame in frames {
            node.receive_from(peer, frame, now);
        }
        let (mut have, mut chunks) = (0, 0);
        for _ in 0..4 {
            now += Duration::from_millis(50);
            node.tick(now);
            node.level1(SeacastVerdict::Passed);
            for (of, metadata, piece) in node.frames().iter().filter_map(|f| woof_message(f)) {
                if of == id {
                    have |= metadata.map_or(0, |m| m.have);
                    chunks += !piece.is_empty() as usize;
                }
            }
        }
        (have, chunks)
    };
    let (told, _) = written(&mut node, source, &first.0[..8]);
    assert_ne!(told, 0);
    written(&mut node, source, &more.0[..1]);
    assert_eq!(held(&node, &first.1), Some(true));
    let (after, sent) = written(&mut node, source, &first.0[8..16]);
    assert!(after & told == told && after.count_ones() > told.count_ones());
    assert_eq!(sent, 0);

    // The peer's connection closes and opens: it was told nothing, and is
    // told nothing of a held aggregate at its join.
    let core = node.handler.seacast.core.as_deref_mut().unwrap();
    core.disconnect(PEER);
    core.connect(PEER, [PEER as u8; 32]);
    node.opened();
    node.subscribed(AGGREGATES as u8);
    let index = woof::read_piece(&piece, Chunking::Plain.max_chunk()).unwrap().1.index;
    let (mut framed, mut request) = (Vec::new(), vec![first.0[0][0]]);
    let metadata = Metadata { have: 0, request: 1 << index }.to_bytes();
    seacast_waggle::encode_object_pieces(&id.to_bytes(), &metadata, &[], &mut framed);
    request.extend_from_slice(seacast_waggle::split_frame(&framed, 1 << 20).unwrap().unwrap().0);
    assert_eq!(written(&mut node, PEER, &[request]), (0, 1));
    assert_eq!(node.penalties(), 0);
}

/// EIP-8529: a node holds the header of one aggregate of a slot and
/// aggregator, the first valid one. Nothing of another is taken after, at no
/// cost to its sender, and of two whose headers wait the first to pass is
/// held. Each comes from its own sender, as a sender names one aggregate of
/// a slot and aggregator.
#[test]
fn one_header_is_held_of_a_slot_and_aggregator() {
    let topic = GossipTopic::BeaconAggregateAndProof;
    let start = Instant::now();
    let at = |ms: u64| start + Duration::from_millis(ms);
    let bodies = [0b011, 0b110].map(|bits| aggregate_of(200_000, bits));
    let [first, other] = bodies.each_ref().map(|ssz| woof_frames(ssz, start));
    let ids = [&first, &other].map(|(frames, _)| woof_message(&frames[0]).unwrap().0);
    assert_eq!((ids[0].slot, ids[0].aggregator_index), (ids[1].slot, ids[1].aggregator_index));
    assert_ne!(first.1, other.1);

    let mut node = woof_sink(start);
    let second = connect_woof_source(&mut node);
    for frame in &first.0 {
        node.receive(frame, start);
    }
    node.tick(at(50));
    assert_eq!(node.level1(SeacastVerdict::Passed), 1);
    for frame in &other.0 {
        node.receive_from(second, frame, at(50));
    }
    node.tick(at(100));
    assert!(node.headers().is_empty());
    assert_eq!(held(&node, &other.1), None);
    let delivered = node.delivered(topic);
    assert_eq!(delivered.len(), 1);
    assert!(delivered[0].0 == bodies[0]);
    assert_eq!(node.penalties(), 0);

    // Both wait for the word: the second to pass is not taken.
    let mut node = woof_sink(start);
    let second = connect_woof_source(&mut node);
    for frame in &other.0 {
        node.receive_from(second, frame, start);
    }
    for frame in &first.0 {
        node.receive(frame, start);
    }
    node.tick(at(50));
    assert_eq!(node.level1(SeacastVerdict::Passed), 2);
    node.tick(at(100));
    let delivered = node.delivered(topic);
    assert_eq!(delivered.len(), 1);
    assert!(delivered[0].0 == bodies[1]);
    assert_eq!(node.penalties(), 0);
}

/// EIP-8529 holds a sender to what it sent and told. A second copy of a
/// chunk from it is not read, nor is a `have` without a chunk an earlier one
/// had, nor a `request` of a chunk it sent. Each costs it, and a message
/// within the rules costs it nothing. By SEACAST's rules, which ask at once
/// for every chunk a `have` is read to add.
#[test]
fn a_sender_is_held_to_what_it_sent_and_told() {
    let start = Instant::now();
    let (frames, key) = woof_frames(&aggregate(200_000), start);
    let (id, ..) = woof_message(&frames[0]).unwrap();
    let metadata = |have: u64, request: u64| {
        let (mut framed, mut frame) = (Vec::new(), vec![frames[0][0]]);
        let metadata = Metadata { have, request }.to_bytes();
        seacast_waggle::encode_object_pieces(&id.to_bytes(), &metadata, &[], &mut framed);
        frame.extend_from_slice(seacast_waggle::split_frame(&framed, 1 << 20).unwrap().unwrap().0);
        frame
    };
    let mut now = start;
    // The chunks the node asks for and those it sends, in a part of the slot.
    let mut written = |node: &mut Node| {
        let (mut asked, mut sent) = (0, 0);
        for _ in 0..20 {
            now += Duration::from_millis(50);
            node.tick(now);
            node.level1(SeacastVerdict::Passed);
            for (_, metadata, piece) in node.frames().iter().filter_map(|f| woof_message(f)) {
                asked |= metadata.map_or(0, |m| m.request);
                sent += !piece.is_empty() as usize;
            }
        }
        (asked, sent)
    };

    let tuning = SeacastTuning { policy: SeacastPolicy::Seacast, ..SeacastTuning::default() };
    let mut node = woof_sink_by(start, tuning);
    node.receive(&frames[0], start);
    written(&mut node);
    assert_eq!(node.penalties(), 0);
    node.receive(&frames[0], start);
    let counts = node.handler.seacast.core.as_ref().unwrap();
    let counts = counts.catalog.types[AGGREGATES].codec.store.counts(&key);
    assert_eq!(counts.map(|(taken, read, _)| (taken, read)), Some((1, 1)));
    written(&mut node);
    assert_eq!(node.penalties(), 1);

    node.receive(&metadata(0b0110, 0), start);
    assert_eq!(written(&mut node).0, 0b0110);
    assert_eq!(node.penalties(), 1);
    node.receive(&metadata(0b1000, 0), start);
    assert_eq!(written(&mut node).0 & 0b1000, 0);
    assert_eq!(node.penalties(), 2);
    node.receive(&metadata(0b1110, 0), start);
    assert_eq!(written(&mut node).0 & 0b1000, 0b1000);
    assert_eq!(node.penalties(), 2);

    node.receive(&metadata(0b1110, 0b0001), start);
    assert_eq!(written(&mut node).1, 0);
    assert_eq!(node.penalties(), 3);
}

/// A `have` of chunk 7 of the aggregate `id`, as a peer announces it.
fn have_of(id: AggregateId) -> Vec<u8> {
    let (mut framed, mut frame) = (Vec::new(), vec![AGGREGATES as u8]);
    let metadata = Metadata { have: 1 << 7, request: 0 }.to_bytes();
    seacast_waggle::encode_object_pieces(&id.to_bytes(), &metadata, &[], &mut framed);
    frame.extend_from_slice(seacast_waggle::split_frame(&framed, 1 << 20).unwrap().unwrap().0);
    frame
}

/// Whether the node took the id of the aggregate whose header's root is
/// `root` from a message.
fn took(node: &Node, root: &[u8; 32]) -> bool {
    let core = node.handler.seacast.core.as_ref().unwrap();
    core.catalog.types[AGGREGATES].codec.store.id_of(root).is_some()
}

/// `id` from `peer` at `now`: whether the node took it, and whether it cost
/// the peer.
fn announce(node: &mut Node, peer: usize, id: AggregateId, now: Instant) -> (bool, bool) {
    node.tick(now);
    let before = node.penalties();
    node.receive_from(peer, &have_of(id), now);
    node.tick(now);
    (took(node, &id.header_root), node.penalties() > before)
}

/// EIP-8529 IGNOREs an id of a slot that has not begun, with the disparity
/// of the clocks, or whose tracking window has ended. Neither costs the
/// sender.
#[test]
fn an_id_outside_its_tracking_window_is_ignored() {
    let start = Instant::now();
    let ms = |ms: u64| start + Duration::from_millis(ms);
    let id =
        |slot: u64, root: u8| AggregateId { slot, aggregator_index: 5, header_root: [root; 32] };
    let slot_ms = 12_000;
    let mut node = woof_sink(start);
    // The next slot, within the disparity of its start, and before it.
    assert_eq!(announce(&mut node, PEER, id(SLOT + 1, 1), ms(slot_ms - 600)), (false, false));
    assert_eq!(announce(&mut node, PEER, id(SLOT + 1, 1), ms(slot_ms - 400)), (true, false));
    // The window of slot `SLOT - 3` ends with the disparity past `SLOT`'s start.
    let mut node = woof_sink(start);
    assert_eq!(announce(&mut node, PEER, id(SLOT - 3, 2), ms(400)), (true, false));
    let mut node = woof_sink(start);
    assert_eq!(announce(&mut node, PEER, id(SLOT - 3, 2), ms(600)), (false, false));
}

/// With Beacon State's word on a slot, an id whose aggregator is not one of
/// its committees' is rejected before its header, and costs its sender. An
/// aggregator of the slot is taken.
#[test]
fn an_id_of_a_validator_not_aggregating_its_slot_is_rejected() {
    let start = Instant::now();
    let mut node = woof_sink(start);
    let mut word = SlotAggregators::new(SLOT, DOMAIN.digest());
    assert!(word.push(5));
    node.handler.seacast_aggregators(word);
    let id = |aggregator_index: u64| AggregateId {
        slot: SLOT,
        aggregator_index,
        header_root: [aggregator_index as u8; 32],
    };
    assert_eq!(announce(&mut node, PEER, id(5), start), (true, false));
    assert_eq!(announce(&mut node, PEER, id(4), start), (false, true));
}

/// An id of a slot whose epoch has another digest than the topic's is
/// ignored, at no cost: around the fork that is the slot before PQ.
#[test]
fn an_id_on_the_topic_of_another_digest_than_its_slot_is_ignored() {
    let start = Instant::now();
    let mut node = woof_sink(start);
    node.handler.seacast_aggregators(SlotAggregators::new(SLOT, HEZE.digest()));
    let id = AggregateId { slot: SLOT, aggregator_index: 5, header_root: [5; 32] };
    assert_eq!(announce(&mut node, PEER, id, start), (false, false));
}

/// A sender names one aggregate of a slot and aggregator. A second from it
/// is rejected and costs it. Another sender may name that one.
#[test]
fn a_sender_naming_two_aggregates_of_a_slot_and_aggregator_is_rejected() {
    let start = Instant::now();
    let mut node = woof_sink(start);
    let second = connect_woof_source(&mut node);
    let id = |root: u8| AggregateId { slot: SLOT, aggregator_index: 5, header_root: [root; 32] };
    assert_eq!(announce(&mut node, PEER, id(1), start), (true, false));
    assert_eq!(announce(&mut node, PEER, id(1), start), (true, false));
    assert_eq!(announce(&mut node, PEER, id(2), start), (false, true));
    assert_eq!(announce(&mut node, second, id(2), start), (true, false));
}

/// By the EIP's rules one chunk is asked of a peer at a time
/// (`MAX_REQUESTS_PER_PEER`); by SEACAST's, every chunk it tells of.
#[test]
fn a_peer_is_asked_for_one_chunk_at_a_time_by_the_rules_of_eip_8529() {
    let start = Instant::now();
    let (frames, _) = woof_frames(&aggregate(200_000), start);
    let (id, ..) = woof_message(&frames[0]).unwrap();
    let (mut framed, mut have) = (Vec::new(), vec![frames[0][0]]);
    let metadata = Metadata { have: 0b0110, request: 0 }.to_bytes();
    seacast_waggle::encode_object_pieces(&id.to_bytes(), &metadata, &[], &mut framed);
    have.extend_from_slice(seacast_waggle::split_frame(&framed, 1 << 20).unwrap().unwrap().0);

    let asked = |policy: SeacastPolicy| {
        let mut node = woof_sink_by(start, SeacastTuning { policy, ..SeacastTuning::default() });
        node.receive(&frames[0], start);
        let (mut now, mut asked) = (start, 0);
        for step in 0..8 {
            now += Duration::from_millis(50);
            node.tick(now);
            node.level1(SeacastVerdict::Passed);
            for (_, metadata, _) in node.frames().iter().filter_map(|f| woof_message(f)) {
                asked |= metadata.map_or(0, |m| m.request);
            }
            if step == 3 {
                node.receive(&have, now);
            }
        }
        asked
    };
    assert_eq!(asked(SeacastPolicy::Woof).count_ones(), 1);
    assert_eq!(asked(SeacastPolicy::Seacast), 0b0110);
}

#[test]
fn a_prepared_woof_aggregate_publishes_once_after_its_local_verdict() {
    use silver_common::{
        LocalGossipFailure, TReadMode,
        ssz_view::{ProvedAttestationView, bitvector_word},
        test_util::TestReader,
    };

    let start = Instant::now();
    let mut node = woof_node(start, false);
    let mut body = aggregate(200_000);
    body[SIGNED_PQ_FIXED + 16 + ATTESTATION_PQ_FIXED - COMMITTEE_BITS_SIZE_PQ] = 1;
    let attestation = SignedAggregateAndProofPqView::aggregate(&body);
    let proof = SignedAggregateAndProofPqView::proof(&body);
    let aggregator = SignedAggregateAndProofPqView::aggregator_index(&body);
    let committee =
        bitvector_word(AttestationPqView::committee_bits(attestation)).trailing_zeros() as u64;
    let mut producer = TCache::producer(TCacheId::BeaconStateHandoff, 1 << 20);
    let mut reader = TestReader::new(TCacheTable::from_iter([producer.cache_ref()]));
    reader.open(TCacheId::BeaconStateHandoff, "woof_test", TReadMode::Sliding).unwrap();
    let ssz = producer
        .write_with(ProvedAttestationView::len(attestation, proof), |out| {
            ProvedAttestationView::write(out, attestation, proof)
        })
        .unwrap();
    let read = reader.acquire(ssz);
    let data_root = silver_common::ssz_hash::hash_attestation_data(
        AttestationPqView::data(attestation).as_bytes(),
    );
    let handler = &mut node.handler;
    let (id, unsigned) =
        handler.prepare_woof_aggregate(SLOT, committee, aggregator, data_root, &read).unwrap();
    let bytes = handler.written(unsigned);
    let mut header = vec![0; SIGNED_PQ_FIXED];
    header[..4].copy_from_slice(&(SIGNED_PQ_FIXED as u32).to_le_bytes());
    header.extend_from_slice(bytes);
    assert_eq!(Header::read(&header).unwrap().id().header_root, id);
    assert_eq!(
        handler.prepare_woof_aggregate(SLOT, committee, aggregator, data_root, &read).unwrap().0,
        id
    );
    assert!(handler.prepare_woof_aggregate(SLOT, committee, aggregator, [0; 32], &read).is_none());
    header[SIGNED_PQ_FIXED + 12] ^= 1;
    assert!(matches!(
        handler.submit_woof_aggregate(1, id, &header),
        Err(LocalGossipFailure::Invalid)
    ));
    header[SIGNED_PQ_FIXED + 12] ^= 1;

    let msg = handler.submit_woof_aggregate(2, id, &header).unwrap().unwrap();
    assert_eq!(msg.woof_aggregate, silver_common::WoofAggregateInput::Local);
    assert_eq!(msg.ssz.id(), TCacheId::PqInput);
    let full = handler.written(msg.ssz);
    assert_eq!(&full[4..4 + header.len()], header.as_slice());
    assert_eq!(&full[4 + header.len()..], proof);
    assert!(handler.submit_woof_aggregate(3, id, &header).unwrap().is_none());
    let store = |h: &GossipHandler| {
        h.seacast.core.as_ref().unwrap().catalog.types[AGGREGATES].codec.store.find(&id)
    };
    assert!(store(handler).is_none());
    assert!(!handler.settle_woof_publication(MessageId::default(), Ok(()), false, |_, _| panic!()));
    let core = handler.seacast.core.take();
    let mut replies = Vec::new();
    assert!(handler.settle_woof_publication(msg.msg_hash, Ok(()), false, |id, result| {
        replies.push((id, result))
    }));
    assert_eq!(replies, [
        (2, Err(LocalGossipFailure::Internal)),
        (3, Err(LocalGossipFailure::Internal))
    ]);
    handler.seacast.core = core;
    let chunks = &mut handler.seacast.core.as_mut().unwrap().node.chunks;
    let room = std::mem::replace(chunks, seacast_core::PreallocMap::with_capacity(0));
    assert!(matches!(
        handler.submit_woof_aggregate(4, id, &header),
        Err(LocalGossipFailure::ChunkTableFull)
    ));
    assert!(store(handler).is_none());
    handler.seacast.core.as_mut().unwrap().node.chunks = room;
    assert!(handler.submit_woof_aggregate(4, id, &header).unwrap().is_none());
    assert!(store(handler).is_some());
    assert!(handler.woof_already_published(id));
    assert!(handler.submit_woof_aggregate(5, id, &header).unwrap().is_none());
    assert!(!handler.settle_woof_publication(msg.msg_hash, Ok(()), false, |_, _| panic!()));
    let mut publications =
        std::iter::from_fn(|| handler.pop_event()).filter_map(|event| match event {
            GossipHandlerEvent::WoofMeasurement(WoofMeasurement::Published {
                id,
                message,
                outcome,
                ..
            }) => Some((id, message, outcome)),
            _ => None,
        });
    assert!(matches!(publications.next(), Some((_, _, AggregatePublicationOutcome::Failed))));
    let Some((published, message, AggregatePublicationOutcome::Accepted)) = publications.next()
    else {
        panic!("the retried origin was admitted");
    };
    assert_eq!(published.header_root, id);
    assert_eq!(message, msg.msg_hash);
    assert!(publications.next().is_none());
    handler.expire_woof_preparations(SLOT + 1, |_, _| panic!());
    assert!(matches!(
        handler.submit_woof_aggregate(6, id, &header),
        Err(LocalGossipFailure::TimedOut)
    ));
    assert!(store(handler).is_some());
}

/// A header Beacon State rejects costs the peer it came from and no other:
/// the chunks of another peer hold to the root the key commits. A peer that
/// left is not charged under its id. The next header of the object is
/// checked on its own, and its group is taken.
#[test]
fn a_rejected_header_costs_the_peer_it_came_from_alone() {
    const OTHER: usize = 2;
    let topic = GossipTopic::BeaconAggregateAndProof;
    let start = Instant::now();
    let at = |ms: u64| start + Duration::from_millis(ms);
    let (frames, key) = woof_frames(&aggregate(200_000), start);
    let charged = |node: &Node| {
        let peer = |event: &GossipHandlerEvent| match event {
            GossipHandlerEvent::PeerEvent(PeerEvent::P2pGossipInvalidControl { p2p_peer }) => {
                Some(p2p_peer.index())
            }
            _ => None,
        };
        node.events.iter().filter_map(peer).collect::<Vec<_>>()
    };
    // The header and a chunk from the peer, the other chunks from another.
    let sink = || {
        let mut node = woof_sink(start);
        node.handler.seacast.peers.insert(
            OTHER,
            SeacastPeer::new(silver_common::PeerConnectionId::new(OTHER, 0), [OTHER as u8; 32]),
        );
        let core = node.handler.seacast.core.as_deref_mut().unwrap();
        core.connect(OTHER, [OTHER as u8; 32]);
        core.subscribed(OTHER, AGGREGATES as u8);
        node.receive(&frames[0], start);
        for frame in &frames[1..] {
            node.receive_from(OTHER, frame, start);
        }
        node.tick(at(50));
        node
    };

    let mut node = sink();
    assert_eq!(node.level1(SeacastVerdict::Rejected), 1);
    node.tick(at(100));
    assert_eq!(charged(&node), [PEER]);
    assert_eq!(held(&node, &key), None);
    for frame in &frames {
        node.receive_from(OTHER, frame, at(100));
    }
    node.tick(at(150));
    assert_eq!(node.level1(SeacastVerdict::Passed), 1);
    node.tick(at(200));
    assert_eq!(node.delivered(topic).len(), 1);
    assert_eq!(charged(&node), [PEER]);

    let mut node = sink();
    node.handler.seacast.core.as_deref_mut().unwrap().disconnect(PEER);
    assert_eq!(node.level1(SeacastVerdict::Rejected), 1);
    node.tick(at(100));
    assert!(charged(&node).is_empty());
}

/// A second header of an aggregate, of another signature, that comes with a
/// chunk of it while the first waits for its word is kept. The first
/// rejected, at the cost of its peer alone, the second is checked in its
/// place and the chunks that waited are taken by its word. Rejected too, it
/// costs the peer it came from, if that one is still there. The headers here
/// are fixtures: Beacon State's word on each is the test's.
#[test]
fn an_alternate_header_is_checked_when_the_first_is_rejected() {
    const OTHER: usize = 2;
    let topic = GossipTopic::BeaconAggregateAndProof;
    let start = Instant::now();
    let at = |ms: u64| start + Duration::from_millis(ms);
    let (frames, key) = woof_frames(&aggregate(200_000), start);
    let max = Chunking::Plain.max_chunk();
    let (id, _, piece) = woof_message(&frames[0]).unwrap();
    let first = woof::read_piece(&piece, max).unwrap().0.to_vec();
    // The same `AggregateHeader` under another signature, with chunk 1.
    let mut second = first.clone();
    second[4] ^= 1;
    let (_, _, piece) = woof_message(&frames[1]).unwrap();
    let (_, chunk) = woof::read_piece(&piece, max).unwrap();
    let mut with_second = Vec::new();
    woof::write_piece(&second, chunk.head, chunk.chunk, &mut with_second);
    let snappy = snap::raw::Encoder::new().compress_vec(&with_second).unwrap();
    let metadata = seacast_waggle::decode_object_pieces(&frames[1][1..]).unwrap().metadata;
    let (mut framed, mut alternate) = (Vec::new(), vec![frames[1][0]]);
    seacast_waggle::encode_object_pieces(&id.to_bytes(), metadata, &snappy, &mut framed);
    alternate.extend_from_slice(seacast_waggle::split_frame(&framed, 1 << 20).unwrap().unwrap().0);

    let charged = |node: &Node| {
        let peer = |event: &GossipHandlerEvent| match event {
            GossipHandlerEvent::PeerEvent(PeerEvent::P2pGossipInvalidControl { p2p_peer }) => {
                Some(p2p_peer.index())
            }
            _ => None,
        };
        node.events.iter().filter_map(peer).collect::<Vec<_>>()
    };
    // The first header rejected: the second is handed on, the group kept.
    let sink = || {
        let mut node = woof_sink(start);
        node.handler.seacast.peers.insert(
            OTHER,
            SeacastPeer::new(silver_common::PeerConnectionId::new(OTHER, 0), [OTHER as u8; 32]),
        );
        let core = node.handler.seacast.core.as_deref_mut().unwrap();
        core.connect(OTHER, [OTHER as u8; 32]);
        core.subscribed(OTHER, AGGREGATES as u8);
        node.receive(&frames[0], start);
        node.receive_from(OTHER, &alternate, start);
        for frame in &frames[2..] {
            node.receive_from(OTHER, frame, start);
        }
        node.tick(at(50));
        let headers = node.headers();
        assert_eq!(headers.len(), 1);
        assert!(headers[0].0 == first);
        node.handler.seacast_verdict(headers[0].1, SeacastVerdict::Rejected);
        node.tick(at(100));
        assert_eq!(charged(&node), [PEER]);
        assert!(held(&node, &key).is_some());
        assert!(node.delivered(topic).is_empty());
        (node, headers[0].1)
    };

    let (mut node, stale) = sink();
    let headers = node.headers();
    assert_eq!(headers.len(), 1);
    assert!(headers[0].0 == second);
    // The word on the first again is on no header held.
    node.handler.seacast_verdict(stale, SeacastVerdict::Rejected);
    node.handler.seacast_verdict(headers[0].1, SeacastVerdict::Passed);
    node.tick(at(150));
    assert!(node.headers().is_empty());
    assert_eq!(node.delivered(topic).len(), 1);
    assert_eq!(charged(&node), [PEER]);

    let (mut node, _) = sink();
    assert_eq!(node.level1(SeacastVerdict::Rejected), 1);
    node.tick(at(150));
    assert_eq!(charged(&node), [PEER, OTHER]);
    assert_eq!(held(&node, &key), None);

    let (mut node, _) = sink();
    node.handler.seacast.core.as_deref_mut().unwrap().disconnect(OTHER);
    assert_eq!(node.level1(SeacastVerdict::Rejected), 1);
    node.tick(at(150));
    assert_eq!(charged(&node), [PEER]);
    assert_eq!(held(&node, &key), None);
}

/// An aggregate with no word on its header yet is not ranked: it does not
/// take the place of the forwarded one that fails. It is ranked once its
/// header passes.
#[test]
fn an_aggregate_without_the_word_on_its_header_is_not_promoted() {
    let topic = GossipTopic::BeaconAggregateAndProof;
    let start = Instant::now();
    let at = |ms: u64| start + Duration::from_millis(ms);
    let mut node = woof_sink(start);
    let [first, late] = [0b011, 0b110]
        .map(|bits| woof_frames(&aggregate_by(200_000 + bits, bits as u8, bits as u64), start));
    for frame in &first.0 {
        node.receive(frame, start);
    }
    node.tick(at(50));
    assert_eq!(node.level1(SeacastVerdict::Passed), 1);
    node.receive(&late.0[0], at(50));
    node.tick(at(100));
    let waiting = node.headers();
    assert_eq!(waiting.len(), 1);
    assert_eq!(node.delivered(topic).len(), 1);
    node.verdict(false);
    assert_eq!(held(&node, &late.1), Some(true));
    node.handler.seacast_verdict(waiting[0].1, SeacastVerdict::Passed);
    assert_eq!(held(&node, &late.1), Some(false));
}

/// No word from Beacon State on a body whose header passed, as when its
/// read of the body lapsed, is no failure of the proof. The body is handed
/// on once more, and with no word again its group is left as it was.
#[test]
fn a_body_with_no_verdict_is_handed_on_again_and_not_failed() {
    let topic = GossipTopic::BeaconAggregateAndProof;
    let start = Instant::now();
    let at = |ms: u64| start + Duration::from_millis(ms);
    let (frames, key) = woof_frames(&aggregate(200_000), start);
    let mut node = woof_sink(start);
    for frame in &frames {
        node.receive(frame, start);
    }
    node.tick(at(50));
    assert_eq!(node.level1(SeacastVerdict::Passed), 1);
    node.tick(at(100));
    let group = topic_group(TypeId(AGGREGATES as u8), key);
    for (step, handed) in [1, 1, 0].into_iter().enumerate() {
        assert_eq!(node.delivered(topic).len(), handed, "{step}");
        for hash in std::mem::take(&mut node.handed) {
            node.handler.seacast_verdict(hash, SeacastVerdict::Unverifiable);
        }
        node.tick(at(150 + 50 * step as u64));
        assert_eq!(held(&node, &key), Some(false));
        assert!(!node.handler.seacast.core.as_ref().unwrap().node.dropped(&group));
    }
    assert_eq!(node.penalties(), 0);
}

/// A preparation of `node` for the aggregate `body`: its id and the header
/// to submit, with no signature.
fn woof_preparation(node: &mut Node, body: &[u8]) -> ([u8; 32], Vec<u8>) {
    use silver_common::{
        TReadMode,
        ssz_view::{ProvedAttestationView, bitvector_word},
        test_util::TestReader,
    };

    let attestation = SignedAggregateAndProofPqView::aggregate(body);
    let proof = SignedAggregateAndProofPqView::proof(body);
    let aggregator = SignedAggregateAndProofPqView::aggregator_index(body);
    let committee =
        bitvector_word(AttestationPqView::committee_bits(attestation)).trailing_zeros() as u64;
    let mut producer = TCache::producer(TCacheId::BeaconStateHandoff, 1 << 20);
    let mut reader = TestReader::new(TCacheTable::from_iter([producer.cache_ref()]));
    reader.open(TCacheId::BeaconStateHandoff, "woof_test", TReadMode::Sliding).unwrap();
    let ssz = producer
        .write_with(ProvedAttestationView::len(attestation, proof), |out| {
            ProvedAttestationView::write(out, attestation, proof)
        })
        .unwrap();
    let data_root = silver_common::ssz_hash::hash_attestation_data(
        AttestationPqView::data(attestation).as_bytes(),
    );
    let handler = &mut node.handler;
    let (id, unsigned) = handler
        .prepare_woof_aggregate(SLOT, committee, aggregator, data_root, &reader.acquire(ssz))
        .unwrap();
    let mut header = vec![0; SIGNED_PQ_FIXED];
    header[..4].copy_from_slice(&(SIGNED_PQ_FIXED as u32).to_le_bytes());
    header.extend_from_slice(handler.written(unsigned));
    (id, header)
}

/// The aggregate `aggregate_of(len, bits)` of committee 0, which a
/// preparation needs named.
fn committee_aggregate(len: usize, bits: u8) -> Vec<u8> {
    let mut body = aggregate_of(len, bits);
    body[SIGNED_PQ_FIXED + 16 + ATTESTATION_PQ_FIXED - COMMITTEE_BITS_SIZE_PQ] = 1;
    body
}

/// A local submission whose votes Beacon State has already is answered as a
/// success, and so is its retry. Seen is no validation: nothing is sent.
#[test]
fn a_redundant_woof_submission_succeeds_and_sends_nothing() {
    let start = Instant::now();
    let mut node = woof_node(start, false);
    let (id, header) = woof_preparation(&mut node, &committee_aggregate(200_000, 1));
    let handler = &mut node.handler;
    let msg = handler.submit_woof_aggregate(1, id, &header).unwrap().unwrap();
    assert!(handler.submit_woof_aggregate(2, id, &header).unwrap().is_none());
    assert!(!handler.woof_already_published(id));
    let mut replies = Vec::new();
    assert!(handler.settle_woof_publication(msg.msg_hash, Ok(()), true, |id, result| {
        replies.push((id, result))
    }));
    assert_eq!(replies, [(1, Ok(())), (2, Ok(()))]);
    assert!(handler.woof_already_published(id));
    assert!(handler.submit_woof_aggregate(3, id, &header).unwrap().is_none());
    let core = handler.seacast.core.as_ref().unwrap();
    assert!(core.catalog.types[AGGREGATES].codec.store.find(&id).is_none());
    node.tick(start + Duration::from_millis(50));
    assert!(node.frames().iter().all(|frame| woof_message(frame).is_none()));
}

/// A local submission that passed, and whose votes an aggregate that passed
/// level 2 meanwhile has, is answered as a success and not sent. One Beacon
/// State did not judge is checked again when it is submitted again. The
/// source skips it with the coverage check off too, where relays hold none.
#[test]
fn a_covered_woof_submission_succeeds_and_one_not_judged_is_checked_again() {
    covered_woof_submission(SeacastTuning::default());
    covered_woof_submission(SeacastTuning {
        aggregate_coverage_check: false,
        ..SeacastTuning::default()
    });
}

fn covered_woof_submission(tuning: SeacastTuning) {
    use silver_common::LocalGossipFailure;

    let topic = GossipTopic::BeaconAggregateAndProof;
    let start = Instant::now();
    let at = |ms: u64| start + Duration::from_millis(ms);
    // Of another aggregator: a slot and aggregator have one header.
    let mut covering = committee_aggregate(200_001, 0b111);
    covering[SIGNED_PQ_FIXED..][..8].copy_from_slice(&5u64.to_le_bytes());
    let (frames, _) = woof_frames(&covering, start);
    let mut node = woof_sink_by(start, tuning);
    let (id, header) = woof_preparation(&mut node, &committee_aggregate(200_000, 0b011));
    let msg = node.handler.submit_woof_aggregate(1, id, &header).unwrap().unwrap();
    let mut replies = Vec::new();
    let unverifiable = Err(LocalGossipFailure::Unverifiable);
    assert!(node.handler.settle_woof_publication(
        msg.msg_hash,
        unverifiable,
        false,
        |id, result| { replies.push((id, result)) }
    ));
    assert!(!node.handler.woof_already_published(id));
    let again = node.handler.submit_woof_aggregate(2, id, &header).unwrap().unwrap();

    for frame in &frames {
        node.receive(frame, start);
    }
    node.tick(at(50));
    assert_eq!(node.level1(SeacastVerdict::Passed), 1);
    node.tick(at(100));
    assert_eq!(node.delivered(topic).len(), 1);
    node.verdict(true);
    node.frames();

    let covering = SignedAggregateAndProofPqView::aggregate(&covering);
    let claim = claim_of_aggregate(covering).unwrap();
    let data = AttestationPqView::data(covering);
    let mut other_block = *data.as_bytes();
    other_block[16] ^= 1;
    let core = node.handler.seacast.core.as_ref().unwrap();
    let store = &core.catalog.types[AGGREGATES].codec.store;
    assert!(store.covered(&claim, Some(data)));
    assert!(
        !store
            .covered(&claim, Some(silver_common::ssz_view::AttestationDataView::new(&other_block)))
    );

    assert!(node.handler.settle_woof_publication(again.msg_hash, Ok(()), false, |id, result| {
        replies.push((id, result))
    }));
    assert_eq!(replies, [(1, unverifiable), (2, Ok(()))]);
    assert!(node.handler.woof_already_published(id));
    let core = node.handler.seacast.core.as_ref().unwrap();
    assert!(core.catalog.types[AGGREGATES].codec.store.find(&id).is_none());
    node.tick(at(150));
    let chunk = |f: &Vec<u8>| woof_message(f).is_some_and(|(_, _, piece)| !piece.is_empty());
    assert!(!node.frames().iter().any(chunk));
}
