use std::sync::atomic::{AtomicBool, Ordering};

use flux::{timing::IngestionTime, type_hash_derive::TypeHash};

use crate::{GossipTopic, MessageId, PayloadValidationStatus};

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

    pub fn of(topic: GossipTopic) -> Option<Self> {
        match topic {
            GossipTopic::BeaconBlock => Some(Self::BeaconBlock),
            GossipTopic::ExecutionPayload => Some(Self::ExecutionPayloadEnvelope),
            _ => None,
        }
    }

    #[inline]
    pub fn measured(topic: GossipTopic) -> Option<Self> {
        Self::measuring().then(|| Self::of(topic)).flatten()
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
    /// Parked until its parent or its block arrives.
    UnknownParent,
    Deferred,
}

/// One validation of a block or an envelope the gossip tile delivered.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct ClAttempt {
    pub kind: ClObjectKind,
    pub message: MessageId,
    pub fork_digest: [u8; 4],
    /// The beacon API submitted it.
    pub local: bool,
    pub received: IngestionTime,
    pub started: IngestionTime,
    pub finished: IngestionTime,
    pub outcome: ClOutcome,
    /// `None` for a message that does not decode.
    pub object: Option<ClObject>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
#[repr(C, u8)]
pub enum ClStageResult {
    /// Fork choice holds the block, or the envelope's payload as verified.
    Imported,
    /// The envelope's block has its data columns, or needs none.
    DataAvailable,
    /// The EL answered `engine_newPayload` for the envelope.
    Execution(PayloadValidationStatus),
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct ClStage {
    pub object: ClObject,
    pub observed: IngestionTime,
    pub result: ClStageResult,
}
