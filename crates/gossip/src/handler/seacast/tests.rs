//! Two handlers, each the other's peer 1, exchanging the Waggle messages they
//! emit. A frame here is its topic's index, then its `ObjectPieces`.

use std::time::{Duration, Instant};

use seacast_codec::build_merkle_layers;
use seacast_core::GroupState;
use seacast_gossipsub::{build_chunk, group_key};
use silver_common::{
    ForkName, GossipDomain, GossipTopic, TCache, TCacheId, TCacheProducer, TCacheTable, TProducer,
    ssz_view::{
        ATTESTATION_PQ_FIXED, EXECUTION_PAYLOAD_ENVELOPE_MIN, SIGNED_PQ_FIXED,
        SignedAggregateAndProofPqView, SignedExecutionPayloadEnvelopePqView,
    },
};

use super::*;

const DOMAIN: GossipDomain = GossipDomain::new([7; 4], ForkName::Pq);
const PEER: usize = 1;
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
            protobuf,
            Some(DOMAIN),
        )
        .unwrap();
        handler.open_tcaches().unwrap();
        set(&mut handler);
        // The node sends its JOINs to the peer, and keeps its relations.
        handler.seacast.peers.insert(PEER, [PEER as u8; 32]);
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
        let lanes = self.handler.seacast.core.as_ref().is_some_and(|core| core.control_stream);
        self.events.retain(|event| {
            let GossipHandlerEvent::SendWaggle { peer_id, topic, tcache, .. } = *event else {
                return true;
            };
            assert_eq!(peer_id, PEER);
            let bytes = self.handler.mcache_publish.read_buffer(tcache).unwrap();
            let (msg, used) = seacast_waggle::split_frame(bytes, usize::MAX).unwrap().unwrap();
            assert_eq!(used, bytes.len());
            // Chunks go on the type's chunk topic, the rest on its control topic,
            // or on the chunk topic with one stream a type.
            let pieces = seacast_waggle::decode_object_pieces(msg).unwrap();
            let (_, control) = silver_common::waggle_type(topic).unwrap();
            assert_eq!(control, lanes && pieces.pieces.is_empty());
            let mut frame = vec![topic];
            frame.extend_from_slice(msg);
            frames.push(frame);
            false
        });
        frames
    }

    fn receive(&mut self, frame: &[u8], now: Instant) {
        let events = &mut self.events;
        self.handler.seacast_waggle(PEER, frame[0], &frame[1..], now, &mut |e| events.push(e));
    }

    /// The bodies handed on as received on `topic`, and whether each is to
    /// be forwarded whole.
    fn delivered(&mut self, topic: GossipTopic) -> Vec<(Vec<u8>, bool)> {
        let mut bodies = Vec::new();
        self.events.retain(|event| {
            let GossipHandlerEvent::NewGossip(msg) = event else {
                return true;
            };
            assert_eq!(msg.topic, topic);
            let ssz = self.handler.incoming_gossip_publish.read_buffer(msg.ssz).unwrap().to_vec();
            bodies.push((ssz, msg.protobuf.is_some()));
            self.handed.push(msg.msg_hash);
            false
        });
        bodies
    }

    /// Beacon State's verdict on every body taken by `delivered`.
    fn verdict(&mut self, passed: bool) {
        for hash in std::mem::take(&mut self.handed) {
            self.handler.seacast_verdict(hash, passed);
        }
    }

    fn penalties(&self) -> usize {
        self.events.iter().filter(|e| matches!(e, GossipHandlerEvent::PeerEvent(_))).count()
    }
}

/// A peer whose Waggle stream of a type's chunk or control topic ends has
/// left the type: its JOIN for the type goes, and the other type's stays. A
/// stream that ends before its subscription is read names no topic.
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
        let mut stream_id =
            silver_common::P2pStreamId::new(PEER, 3, silver_common::StreamProtocol::Waggle, true);
        stream_id.set_topic(topic);
        PeerEvent::P2pStreamClosed { stream_id }
    };
    a.handler.seacast_peer_event(&closed(silver_common::WAGGLE_NO_TOPIC));
    assert!(joined(&a, PAYLOADS) && joined(&a, AGGREGATES));
    a.handler.seacast_peer_event(&closed(PAYLOADS as u8));
    assert!(!joined(&a, PAYLOADS) && joined(&a, AGGREGATES));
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

/// Runs both nodes for a part of the slot. `keep` says
/// whether a frame from the source arrives.
fn run(a: &mut Node, b: &mut Node, start: Instant, mut keep: impl FnMut(&[u8]) -> bool) -> Instant {
    let mut now = start;
    for _ in 0..60 {
        now += Duration::from_millis(50);
        a.tick(now);
        b.tick(now);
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
fn body_crosses(
    topic: GossipTopic,
    ssz: Vec<u8>,
    whole: bool,
    mut keep: impl FnMut(&[u8]) -> bool,
) {
    let start = Instant::now();
    let (mut a, mut b) = (Node::new(start), Node::new(start));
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

/// Not eager: the source sends no chunk until asked, and the envelope still
/// crosses on offers and asks alone.
#[test]
fn a_node_not_eager_pushes_nothing() {
    let start = Instant::now();
    let pull_only = |handler: &mut GossipHandler| {
        handler.set_seacast_tuning(SeacastTuning { eager: false, ..SeacastTuning::default() })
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

/// A pull-only node tells its peer, which then pushes it nothing: an envelope
/// crosses both ways on offers and asks alone.
#[cfg(feature = "seacast-pull-only")]
#[test]
fn a_pull_only_node_is_pushed_nothing() {
    for from_a in [false, true] {
        let start = Instant::now();
        let pull_only = SeacastTuning { pull_only: true, ..SeacastTuning::default() };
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
        assert!(!first.iter().any(|frame| is_chunk(frame)), "from a: {from_a}");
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
        p2p_peer: PEER,
        high,
        bytes: 1,
        wait_ms: 100,
        drain_ms: 0,
    };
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
    let (mut a, mut b) = (Node::new(start), Node::new(start));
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
        let ssz = b.handler.incoming_gossip_publish.read_buffer(msg.ssz).unwrap().to_vec();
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
    crosses(300_000, |frame| {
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
        store.settle(at, passed);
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
