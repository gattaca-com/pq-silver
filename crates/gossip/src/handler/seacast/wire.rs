//! What the node sends, as framed Waggle messages in the outgoing tcache: one
//! `ObjectPieces` per message, on the stream its peer opened for the
//! message's type (`seacast-bindings.md` §3).

use seacast_codec::ChunkBytes;
use seacast_core::{ChunkMsg, GroupId, Have, Join, Timestamp, TypeId};
use seacast_gossipsub::{Layout, PayloadCatalog};
use seacast_waggle::{
    ControlMessage, FrameOut, WireTypes, chunk_frame_len, write_chunk, write_entry,
};
use seacast_woof::{Metadata, chunk_bits, have_bits, message_len, write_message};
use silver_common::{
    Error, GossipTraffic, PeerConnectionId, TCacheProducer, TCacheRead, TProducer, WAGGLE_TOPICS,
    WAGGLE_TYPES, routes, typed, waggle_control_topic,
};

use super::{
    Topic,
    host::Host,
    store::{Buf, StoreCodec},
    woof,
};
use crate::GossipHandlerEvent;

pub(super) struct Scratch {
    /// A chunk's frame gathered, then its snappy.
    frame: Vec<u8>,
    snappy: Vec<u8>,
    encoder: snap::raw::Encoder,
    /// A chunk's claim.
    claim: Vec<u8>,
    /// A HAVE of an aggregate in EIP-8529's messages, taken for the peer
    /// being written to and not written yet (`Out::flush_have`).
    have: Option<Have>,
}

impl Default for Scratch {
    fn default() -> Self {
        Self {
            frame: Vec::new(),
            snappy: Vec::new(),
            encoder: snap::raw::Encoder::new(),
            claim: Vec::new(),
            have: None,
        }
    }
}

/// A peer's Waggle streams, and the JOINs that wait for them. A Waggle stream
/// is its opener's subscription: this node writes a topic's messages to a
/// peer on the stream the peer opened for it, and reads the peer's on its own.
#[derive(Clone, Copy, Default)]
pub(super) struct PeerStreams {
    /// The topics (`WAGGLE_TOPICS`) the peer has an open stream of: a bit a
    /// topic.
    pub(super) open: u8,
    /// The types whose JOIN the node gave for the peer, our streams of
    /// which are opened: a bit a type.
    pub(super) joined: u8,
    /// Those whose JOIN waits to be written to the peer.
    pub(super) owed: u8,
    /// The peer's JOIN of a type not in EIP-8529's messages, as read on our
    /// stream: the node's while the peer's streams of the type are open.
    pub(super) join: [Option<Join>; WAGGLE_TYPES],
    /// Our streams the peer closed or refused, by topic.
    pub(super) reopen: [Reopen; WAGGLE_TOPICS.len()],
}

/// Our stream of a topic that the peer closed or refused while connected,
/// such as one named under a digest the peer did not route yet at a fork.
/// It is opened again after a delay that doubles with each close, so a peer
/// that keeps refusing it is not asked in a loop.
#[derive(Clone, Copy, Default)]
pub(super) struct Reopen {
    at: Option<Timestamp>,
    closes: u8,
}

const REOPEN_DELAY_SECS: f64 = 0.5;
/// The longest delay is `REOPEN_DELAY_SECS << MAX_REOPEN_DOUBLINGS`, 32 s.
const MAX_REOPEN_DOUBLINGS: u8 = 6;

impl Reopen {
    /// A second close told of the stream before it is opened again changes
    /// nothing.
    pub(super) fn schedule(&mut self, now: Timestamp) -> Timestamp {
        *self.at.get_or_insert_with(|| {
            let doublings = self.closes.min(MAX_REOPEN_DOUBLINGS);
            self.closes = self.closes.saturating_add(1);
            now + REOPEN_DELAY_SECS * f64::from(1u8 << doublings)
        })
    }

    fn take_due(&mut self, now: Timestamp) -> bool {
        let due = self.at.is_some_and(|at| at <= now);
        if due {
            self.at = None;
        }
        due
    }
}

impl PeerStreams {
    /// Our streams due to be opened again at `now`, a bit a topic, and when
    /// the next of the others is.
    pub(super) fn take_reopens(&mut self, now: Timestamp) -> (u8, Option<Timestamp>) {
        let (mut due, mut next) = (0, None::<Timestamp>);
        for (topic, reopen) in self.reopen.iter_mut().enumerate() {
            if reopen.take_due(now) {
                due |= 1 << topic;
            } else if let Some(at) = reopen.at {
                next = Some(next.map_or(at, |next| next.min(at)));
            }
        }
        (due, next)
    }

    /// Whether the peer's streams of type `t` are open, the control topic's
    /// among them with a control stream a type: what a JOIN, the first
    /// message on them (`seacast-bindings.md` §3), waits for.
    pub(super) fn ready(&self, t: usize, control_stream: bool) -> bool {
        let need = 1 << t | u8::from(control_stream) << waggle_control_topic(t);
        self.open & need == need
    }
}

/// The messages to one peer.
pub(super) struct Out<'a, F> {
    pub(super) peer: usize,
    pub(super) connection: PeerConnectionId,
    /// The digest of the node's domain, which names our streams' topics.
    pub(super) fork_digest: [u8; 4],
    /// By type: the topic, and its catalog for the store.
    pub(super) topics: &'a [Topic],
    pub(super) types: &'a mut [PayloadCatalog<Host, StoreCodec>],
    pub(super) wire: WireTypes,
    /// Messages without pieces on the type's control topic; off, on its chunk
    /// topic.
    pub(super) control_stream: bool,
    pub(super) streams: &'a mut PeerStreams,
    pub(super) producer: &'a mut TProducer,
    pub(super) reader: &'a mut typed::Reader<routes::Gossip>,
    pub(super) scratch: &'a mut Scratch,
    pub(super) emit: &'a mut F,
}

/// A framed message of `len` bytes, written by `write` in place in the
/// outgoing tcache.
fn to_tcache(
    producer: &mut TProducer,
    len: usize,
    write: impl FnOnce(&mut [u8]) -> usize,
) -> Result<TCacheRead, Error> {
    let mut reservation = producer.reserve(len, true).ok_or(Error::BufferTooSmall)?;
    let written = write(&mut producer.reservation_buffer(&mut reservation)?[..len]);
    debug_assert_eq!(written, len);
    reservation.increment_offset(len);
    std::io::Write::flush(&mut reservation)?;
    Ok(reservation.read())
}

impl<F: FnMut(GossipHandlerEvent)> Out<'_, F> {
    /// To the peer on its stream of `topic` (`WAGGLE_TOPICS`). A peer
    /// without one has left the topic: it is sent nothing of it.
    fn send(&mut self, topic: u8, tcache: TCacheRead, traffic: GossipTraffic) {
        if self.streams.open & (1 << topic) == 0 {
            return;
        }
        (self.emit)(GossipHandlerEvent::SendWaggle {
            peer_id: self.connection,
            topic,
            tcache,
            traffic,
        });
    }

    /// Our stream of `topic` to the peer, our subscription, is opened if
    /// there is none: the peer writes the topic's messages to us on it.
    pub(super) fn open(&mut self, topic: u8) {
        let (peer_id, fork_digest) = (self.connection, self.fork_digest);
        (self.emit)(GossipHandlerEvent::OpenWaggle { peer_id, topic, fork_digest });
        silver_log::debug!(target: "woof", peer = self.peer, topic, "tx open");
    }

    /// Writes what `SeacastNode::next_to_send` gave.
    pub(super) fn write(&mut self, entry: &seacast_core::QueueEntry<Buf>) {
        let wire = self.wire;
        write_entry(entry, &wire, self);
    }

    /// The chunk's message: written once, pinned, and sent again from there.
    /// An aggregate's goes with its claim to a peer that is not known to have
    /// it, and that message is the peer's alone.
    fn chunk_message(&mut self, t: usize, frame: &Buf) -> Option<TCacheRead> {
        if self.types[t].codec.woof.is_some() {
            return self.woof_chunk(t, frame);
        }
        let store = &mut self.types[t].codec.store;
        let key = store.key(frame)?;
        let attached = store.layout(frame) == Some(Layout::Attached);
        let s = &mut *self.scratch;
        s.claim.clear();
        if attached && let Some(claim) = store.claim_for(frame, self.peer) {
            s.claim.extend_from_slice(claim);
        }
        let with_claim = !s.claim.is_empty();
        if !with_claim && let Some(pinned) = store.wire(frame) {
            return Some(pinned.to_read());
        }
        s.frame.clear();
        s.frame.extend_from_slice(frame.as_bytes());
        s.frame.extend_from_slice(frame.tail());
        s.snappy.resize(snap::raw::max_compress_len(s.frame.len()), 0);
        let len = s.encoder.compress(&s.frame, &mut s.snappy).ok()?;
        let group = GroupId::new(TypeId(t as u8), key, 0);
        let (claim, snappy) = (&s.claim, &s.snappy[..len]);
        let frame_len = chunk_frame_len(claim.len(), snappy.len());
        let read = to_tcache(self.producer, frame_len, |out| {
            write_chunk(&group, &self.wire, claim, snappy, out)
        })
        .ok()?;
        if !with_claim {
            *store.wire(frame) =
                Some(self.reader.acquire_in::<routes::ControlGossip>(read).into_inner());
        }
        Some(read)
    }

    /// The chunk's message, of an aggregate in EIP-8529's messages: its
    /// `AggregatePiece`, with the header to a peer that is not known to hold
    /// it. Without one it is written once and pinned.
    fn woof_chunk(&mut self, t: usize, frame: &Buf) -> Option<TCacheRead> {
        let store = &mut self.types[t].codec.store;
        let named = store.id_of(&store.key(frame)?)?;
        let id = named.to_bytes();
        let s = &mut *self.scratch;
        s.claim.clear();
        if let Some(header) = store.header_for(frame, self.peer) {
            s.claim.extend_from_slice(header);
        }
        let with_header = !s.claim.is_empty();
        let (peer, index, bytes) = (self.peer, frame.index(), frame.tail().len());
        if !with_header && let Some(pinned) = store.wire(frame) {
            silver_log::debug!(target: "woof", peer, id = %named, index, header = false, len = bytes, "tx chunk");
            return Some(pinned.to_read());
        }
        s.frame.clear();
        woof::write_piece(&s.claim, frame.as_bytes(), frame.tail(), &mut s.frame);
        s.snappy.resize(snap::raw::max_compress_len(s.frame.len()), 0);
        let len = s.encoder.compress(&s.frame, &mut s.snappy).ok()?;
        let snappy = &s.snappy[..len];
        let frame_len = message_len(id.len(), false, snappy.len());
        let read = to_tcache(self.producer, frame_len, |out| write_message(&id, None, snappy, out))
            .ok()?;
        if !with_header {
            *store.wire(frame) =
                Some(self.reader.acquire_in::<routes::ControlGossip>(read).into_inner());
        }
        silver_log::debug!(target: "woof", peer, id = %named, index, header = with_header, len = bytes, "tx chunk");
        Some(read)
    }

    /// A HAVE or a WANT of an aggregate in EIP-8529's messages, as a
    /// `ProofChunkMetadata`: its `have` is all that was told to the peer of
    /// the aggregate, the message's bits among them, and a WANT's `request`
    /// names none of those. `None`: nothing to write.
    fn woof_control(&mut self, t: usize, message: &ControlMessage) -> Option<TCacheRead> {
        let store = &mut self.types[t].codec.store;
        let (group, have, request) = match message {
            ControlMessage::Have(have) => (have.group, have_bits(have)?, 0),
            ControlMessage::Want(want) => (want.group, 0, chunk_bits(&want.bits)?),
            _ => return None,
        };
        let have = match store.find(&group.key) {
            Some(at) => store.announce(at, self.peer, have),
            // Nothing is held of a group known by its peers' word.
            None => 0,
        };
        let metadata = Metadata { have, request: request & !have };
        let empty = match message {
            ControlMessage::Want(_) => metadata.request == 0,
            _ => metadata.have == 0,
        };
        if empty {
            return None;
        }
        let named = store.id_of(&group.key)?;
        let id = named.to_bytes();
        let len = message_len(id.len(), true, 0);
        let read =
            to_tcache(self.producer, len, |out| write_message(&id, Some(&metadata), &[], out))
                .ok()?;
        silver_log::debug!(
            target: "woof",
            peer = self.peer,
            id = %named,
            have = %format_args!("{:016x}", metadata.have),
            request = %format_args!("{:016x}", metadata.request),
            "tx metadata"
        );
        // The message has all that the peer is told of the aggregate.
        if self.scratch.have.is_some_and(|held| held.group == group) {
            self.scratch.have = None;
        }
        Some(read)
    }

    /// A HAVE of an aggregate in EIP-8529's messages: added to what the peer
    /// is told, and written as one `have` with the HAVEs of the aggregate
    /// queued behind it. It is the EIP's batching (`ANNOUNCE_INTERVAL`)
    /// without its wait.
    fn woof_have(&mut self, t: usize, have: &Have) {
        if self.scratch.have.is_some_and(|held| held.group != have.group) {
            self.flush_have();
        }
        let store = &mut self.types[t].codec.store;
        if let (Some(at), Some(bits)) = (store.find(&have.group.key), have_bits(have)) {
            store.announce(at, self.peer, bits);
            self.scratch.have = Some(*have);
        }
    }

    /// Writes the `have` that waited. Called before the writes to another
    /// peer.
    pub(super) fn flush_have(&mut self) {
        let Some(have) = self.scratch.have else {
            return;
        };
        let t = have.group.type_id.0 as usize;
        let traffic = if have.offer { GossipTraffic::IHAVE } else { GossipTraffic::IDONTWANT };
        if let Some(read) = self.woof_control(t, &ControlMessage::Have(have)) {
            self.send(t as u8, read, traffic);
        }
        self.scratch.have = None;
    }

    /// The chunk `frame` of type `t`, to the peer.
    pub(super) fn chunk(&mut self, t: usize, frame: &Buf) {
        let traffic = GossipTraffic::of(self.topics[t].kind.segments);
        if let Some(read) = self.chunk_message(t, frame) {
            self.send(t as u8, read, traffic);
        }
    }
}

impl<F: FnMut(GossipHandlerEvent)> FrameOut<Buf> for Out<'_, F> {
    fn control(&mut self, message: &ControlMessage, frame: &[u8]) {
        let t = message.object_type().0 as usize;
        if t >= self.topics.len() {
            return;
        }
        // A group that is held is not offered. In EIP-8529's messages a
        // holding is a `have` too, which its reader takes as an offer, and a
        // peer told of the group before is owed every change of it.
        if let ControlMessage::Have(have) = message &&
            (have.offer || self.types[t].codec.woof.is_some()) &&
            self.types[t].codec.store.held(&have.group.key) == Some(true) &&
            !self.types[t].codec.store.announced(&have.group.key, self.peer)
        {
            return;
        }
        let traffic = match message {
            ControlMessage::Have(have) if have.offer => GossipTraffic::IHAVE,
            ControlMessage::Have(_) => GossipTraffic::IDONTWANT,
            ControlMessage::Want(_) => GossipTraffic::IWANT,
            _ => GossipTraffic::CONTROL,
        };
        let woof = self.types[t].codec.woof.is_some();
        if let ControlMessage::Join(_) = message {
            // Once: a JOIN that waited comes here again (`seacast_flush`).
            if self.streams.joined & (1 << t) == 0 {
                self.streams.joined |= 1 << t;
                self.open(t as u8);
                if self.control_stream && !woof {
                    self.open(waggle_control_topic(t));
                }
            }
            // In EIP-8529's messages our stream of the topic is our JOIN and
            // our GRAFT: neither is written.
            if woof {
                return;
            }
            // The first message to the peer on the type's topics: it waits
            // for the peer's streams of them (`Core::subscribed`).
            self.streams.owed |= 1 << t;
            if !self.streams.ready(t, self.control_stream) {
                return;
            }
            self.streams.owed &= !(1 << t);
        }
        let named = matches!(message, ControlMessage::Have(_) | ControlMessage::Want(_));
        if woof && !named {
            return;
        }
        if woof && let ControlMessage::Have(have) = message {
            return self.woof_have(t, have);
        }
        let written = match woof {
            true => self.woof_control(t, message),
            false => to_tcache(self.producer, frame.len(), |out| {
                out.copy_from_slice(frame);
                frame.len()
            })
            .ok(),
        };
        if let Some(read) = written {
            let topic =
                if self.control_stream && !woof { waggle_control_topic(t) } else { t as u8 };
            self.send(topic, read, traffic);
        }
    }

    fn chunk(&mut self, chunk: &ChunkMsg<Buf>) {
        let t = chunk.group.type_id.0 as usize;
        // A chunk of an assembly freed since it was queued is not sent.
        let Some(store) = self.types.get_mut(t).map(|of| &mut of.codec.store) else {
            return;
        };
        if !store.live(&chunk.frame) {
            return;
        }
        // A held group is not pushed. A chunk the peer requested is sent.
        if store.withheld(&chunk.frame) && !store.asked(&chunk.frame, self.peer) {
            store.defer(&chunk.frame, self.peer);
            return;
        }
        Out::chunk(self, t, &chunk.frame);
    }
}
