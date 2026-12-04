use std::sync::atomic::{AtomicBool, Ordering};

use flux::{timing::IngestionTime, type_hash_derive::TypeHash};

use crate::{GossipTopic, MessageId};

static MEASURING: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
#[repr(u8)]
pub enum ClObjectKind {
    BeaconBlock,
    ExecutionPayloadEnvelope,
}

impl ClObjectKind {
    /// Off by default: a measured object costs clock reads where it is
    /// validated.
    pub fn start_measuring() {
        MEASURING.store(true, Ordering::Relaxed);
    }

    #[inline]
    pub fn measuring() -> bool {
        MEASURING.load(Ordering::Relaxed)
    }

    /// The kind whose validation and publication are measured on `topic`.
    /// An envelope's are not: parking it for its unseen block ends as an
    /// ignore does, and no verdict tells the two apart.
    pub fn attempted(topic: GossipTopic) -> Option<Self> {
        (topic == GossipTopic::BeaconBlock).then_some(Self::BeaconBlock)
    }

    #[inline]
    pub fn measured(topic: GossipTopic) -> Option<Self> {
        Self::measuring().then(|| Self::attempted(topic)).flatten()
    }
}

/// What a decoded block or envelope states of itself.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct ClObject {
    pub kind: ClObjectKind,
    pub slot: u64,
    /// `None` where no check computed it.
    pub beacon_block_root: Option<[u8; 32]>,
    /// A block's proposer, an envelope's builder.
    pub index: u64,
    /// An envelope's.
    pub execution_block_hash: Option<[u8; 32]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
#[repr(u8)]
pub enum ClOutcome {
    Accepted,
    Rejected,
    Duplicate,
    Ignored,
    /// Parked until its parent arrives.
    UnknownParent,
    /// Parked for another reason.
    Deferred,
}

/// The first validation of an object the gossip tile delivered.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct ClAttempt {
    pub kind: ClObjectKind,
    pub message: MessageId,
    pub fork_digest: [u8; 4],
    /// The beacon API submitted it.
    pub local: bool,
    pub started: IngestionTime,
    pub finished: IngestionTime,
    /// A block relayed on its gossip checks was accepted then. `outcome` may
    /// still be a reject from the state transition that follows.
    pub relayed: Option<IngestionTime>,
    pub outcome: ClOutcome,
    /// `None` for a message that does not decode.
    pub object: Option<ClObject>,
}
