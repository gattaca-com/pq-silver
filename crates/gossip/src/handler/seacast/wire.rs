//! What the node sends, as framed Waggle messages in the outgoing tcache: one
//! `ObjectPieces` per message, on the stream of the message's type
//! (`seacast-bindings.md` §3).

use seacast_codec::ChunkBytes;
use seacast_core::{ChunkMsg, GroupId, TypeId};
use seacast_gossipsub::{Layout, PayloadCatalog};
use seacast_waggle::{
    ControlMessage, FrameOut, WireTypes, chunk_frame_len, write_chunk, write_entry,
};
use silver_common::{
    Error, GossipTraffic, TCacheProducer, TCacheRead, TCacheReader, TProducer, waggle_control_topic,
};

use super::{
    Topic,
    host::Host,
    store::{Buf, StoreCodec},
};
use crate::GossipHandlerEvent;

pub(super) struct Scratch {
    /// A chunk's frame gathered, then its snappy.
    frame: Vec<u8>,
    snappy: Vec<u8>,
    encoder: snap::raw::Encoder,
    /// A chunk's claim.
    claim: Vec<u8>,
}

impl Default for Scratch {
    fn default() -> Self {
        Self {
            frame: Vec::new(),
            snappy: Vec::new(),
            encoder: snap::raw::Encoder::new(),
            claim: Vec::new(),
        }
    }
}

/// The messages to one peer.
pub(super) struct Out<'a, F> {
    pub(super) peer: usize,
    /// By type: the topic, and its catalog for the store.
    pub(super) topics: &'a [Topic],
    pub(super) types: &'a mut [PayloadCatalog<Host, StoreCodec>],
    pub(super) wire: WireTypes,
    /// Messages without pieces on the type's control topic; off, on its chunk
    /// topic.
    pub(super) control_stream: bool,
    pub(super) producer: &'a mut TProducer,
    pub(super) reader: &'a mut TCacheReader,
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
    Ok(reservation.read())
}

impl<F: FnMut(GossipHandlerEvent)> Out<'_, F> {
    /// To the peer on `topic` (`WAGGLE_TOPICS`).
    fn send(&mut self, topic: u8, tcache: TCacheRead, traffic: GossipTraffic) {
        (self.emit)(GossipHandlerEvent::SendWaggle { peer_id: self.peer, topic, tcache, traffic });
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
            *store.wire(frame) = Some(self.reader.acquire(read));
        }
        Some(read)
    }

    /// Our mode for type `t`, to the peer: this node takes no chunk it has
    /// not asked for.
    #[cfg(feature = "seacast-pull-only")]
    pub(super) fn mode(&mut self, t: usize) {
        let mut frame = [0u8; seacast_waggle::MAX_CONTROL_FRAME];
        let len = seacast_waggle::write_mode(TypeId(t as u8), &self.wire, true, &mut frame);
        let written = to_tcache(self.producer, len, |out| {
            out.copy_from_slice(&frame[..len]);
            len
        });
        if let Ok(read) = written {
            let topic = if self.control_stream { waggle_control_topic(t) } else { t as u8 };
            self.send(topic, read, GossipTraffic::CONTROL);
        }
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
        // A group that is held is not offered.
        if let ControlMessage::Have(have) = message &&
            have.offer &&
            self.types[t].codec.store.held(&have.group.key) == Some(true)
        {
            return;
        }
        let traffic = match message {
            ControlMessage::Have(have) if have.offer => GossipTraffic::IHAVE,
            ControlMessage::Have(_) => GossipTraffic::IDONTWANT,
            ControlMessage::Want(_) => GossipTraffic::IWANT,
            _ => GossipTraffic::CONTROL,
        };
        let written = to_tcache(self.producer, frame.len(), |out| {
            out.copy_from_slice(frame);
            frame.len()
        });
        if let Ok(read) = written {
            let topic = if self.control_stream { waggle_control_topic(t) } else { t as u8 };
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
        if store.withheld(&chunk.frame) {
            store.defer(&chunk.frame, self.peer);
            return;
        }
        Out::chunk(self, t, &chunk.frame);
    }
}
