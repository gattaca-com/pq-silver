use std::{hash::Hash, ptr::addr_of, slice};

use flux::type_hash_derive::TypeHash;
use quinn_proto::{ConnectionHandle, StreamId, VarInt};

use crate::StreamProtocol;

/// Synthetic stream used as the origin of gossip submitted locally rather
/// than received from a connected peer. Its impossible connection handle
/// means normal gossip fanout excludes no live peer.
pub const LOCAL_GOSSIP_STREAM_ID: P2pStreamId =
    P2pStreamId::new(usize::MAX, 0, StreamProtocol::GossipSub, false);

/// P2p stream id.
/// N.B. for PartialEq and Hash only connection and stream fields are used, so
/// streams of two connections that held one slot in turn can compare equal.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct P2pStreamId {
    connection: usize,
    stream: u64,
    /// The endpoint-wide number of the connection, which tells apart the
    /// connections that hold one `connection` slot in turn.
    generation: u32,
    protocol: StreamProtocol,
    incoming: bool,
    _padding: [u8; 2],
}

impl P2pStreamId {
    pub const fn new(
        connection: usize,
        stream: u64,
        protocol: StreamProtocol,
        incoming: bool,
    ) -> Self {
        Self { connection, stream, generation: 0, protocol, incoming, _padding: [0u8; 2] }
    }

    /// The stream on the connection numbered `generation`.
    pub const fn with_generation(self, generation: u32) -> Self {
        Self { generation, ..self }
    }

    pub fn protocol(&self) -> StreamProtocol {
        self.protocol
    }

    pub fn peer(&self) -> usize {
        self.connection
    }

    /// The endpoint-wide number of this stream's connection. A verdict
    /// reached after the connection closed carries it, so it can be dropped
    /// instead of charging the next connection in the slot.
    pub fn generation(&self) -> u32 {
        self.generation
    }

    pub fn stream(&self) -> u64 {
        self.stream
    }

    pub fn is_incoming(&self) -> bool {
        self.incoming
    }

    pub fn stream_id(&self) -> StreamId {
        StreamId::from(self)
    }

    pub fn set_protocol(&mut self, protocol: StreamProtocol) {
        self.protocol = protocol;
    }
}

impl From<&P2pStreamId> for ConnectionHandle {
    fn from(value: &P2pStreamId) -> Self {
        ConnectionHandle(value.connection)
    }
}

impl From<&P2pStreamId> for StreamId {
    fn from(value: &P2pStreamId) -> Self {
        StreamId::from(unsafe { VarInt::from_u64_unchecked(value.stream) })
    }
}

impl PartialEq for P2pStreamId {
    fn eq(&self, other: &Self) -> bool {
        self.connection == other.connection && self.stream == other.stream
    }
}

impl Eq for P2pStreamId {}

impl Hash for P2pStreamId {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.connection.hash(state);
        self.stream.hash(state);
    }
}

impl AsRef<[u8]> for P2pStreamId {
    fn as_ref(&self) -> &[u8] {
        let ptr = addr_of!(*self) as *const u8;
        unsafe { slice::from_raw_parts(ptr, size_of::<P2pStreamId>()) }
    }
}

impl From<&[u8]> for &P2pStreamId {
    fn from(value: &[u8]) -> Self {
        let slot = value.as_ptr() as *const P2pStreamId;
        unsafe { &*slot }
    }
}
