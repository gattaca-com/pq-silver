use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering};

use flux::{type_hash_derive::TypeHash, utils::directories::local_share_dir};

use super::{GOSSIP_TOPIC_COUNTER_SLOTS, GossipTopic, gossip_topic_for_counter_slot};
use crate::{metrics::map_counters, util::decode_varint};

/// Where a gossip frame's bytes are counted: the counter slot of the topic
/// whose payload it carries, IHAVE, IWANT or IDONTWANT, or control for the
/// rest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
pub struct GossipTraffic(u16);

impl GossipTraffic {
    pub const CONTROL: Self = Self(GOSSIP_TOPIC_COUNTER_SLOTS as u16);
    pub const IHAVE: Self = Self(GOSSIP_TOPIC_COUNTER_SLOTS as u16 + 1);
    pub const IWANT: Self = Self(GOSSIP_TOPIC_COUNTER_SLOTS as u16 + 2);
    pub const IDONTWANT: Self = Self(GOSSIP_TOPIC_COUNTER_SLOTS as u16 + 3);
    pub const SLOTS: usize = GOSSIP_TOPIC_COUNTER_SLOTS + 4;

    pub fn of(topic: GossipTopic) -> Self {
        Self(topic.counter_slot() as u16)
    }

    /// The `GossipTopic::counter_slot` of a topic's payload; None for
    /// control traffic.
    pub fn topic_slot(self) -> Option<usize> {
        let slot = self.0 as usize;
        (slot < GOSSIP_TOPIC_COUNTER_SLOTS).then_some(slot)
    }

    /// None for control traffic.
    pub fn category(self) -> Option<GossipCategory> {
        self.topic_slot().and_then(gossip_topic_for_counter_slot).map(GossipCategory::of)
    }

    /// Observer-side label of counter `slot`.
    pub fn label(slot: usize) -> String {
        match slot {
            s if s == Self::CONTROL.0 as usize => return "control".to_string(),
            s if s == Self::IHAVE.0 as usize => return "ihave".to_string(),
            s if s == Self::IWANT.0 as usize => return "iwant".to_string(),
            s if s == Self::IDONTWANT.0 as usize => return "idontwant".to_string(),
            _ => {}
        }
        gossip_topic_for_counter_slot(slot)
            .map_or_else(|| format!("slot_{slot}"), |topic| topic.to_string())
    }
}

/// Gossip bytes per `GossipTraffic` slot. Each direction has one writing
/// tile and its own file, so the two never share a cache line.
#[derive(Clone, Copy, Debug)]
pub enum GossipTrafficBytes {
    /// Frame bytes as the network tile writes them.
    Sent,
    /// Compressed payload per published message, and the encoded IHAVE,
    /// IWANT and IDONTWANT entries; the rest of each frame goes to control.
    Recv,
}

impl GossipTrafficBytes {
    pub const SENT_FILE: &str = "gossip_bytes_sent";
    pub const RECV_FILE: &str = "gossip_bytes_recv";
    const BYTES: usize = GossipTraffic::SLOTS * size_of::<AtomicU64>();

    #[inline]
    pub fn add(self, traffic: GossipTraffic, bytes: usize) {
        let mut base = self.shmem().load(Ordering::Relaxed);
        if base.is_null() {
            base = self.lazy_init();
        }
        unsafe { &*base.add(traffic.0 as usize) }.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn get(self, traffic: GossipTraffic) -> u64 {
        let mut base = self.shmem().load(Ordering::Relaxed);
        if base.is_null() {
            base = self.lazy_init();
        }
        unsafe { &*base.add(traffic.0 as usize) }.load(Ordering::Relaxed)
    }

    fn shmem(self) -> &'static AtomicPtr<AtomicU64> {
        static SENT: AtomicPtr<AtomicU64> = AtomicPtr::new(std::ptr::null_mut());
        static RECV: AtomicPtr<AtomicU64> = AtomicPtr::new(std::ptr::null_mut());
        match self {
            Self::Sent => &SENT,
            Self::Recv => &RECV,
        }
    }

    #[cold]
    #[inline(never)]
    fn lazy_init(self) -> *mut AtomicU64 {
        let file = match self {
            Self::Sent => Self::SENT_FILE,
            Self::Recv => Self::RECV_FILE,
        };
        map_counters(local_share_dir().as_ref(), "silver", file, Self::BYTES, self.shmem())
            .unwrap_or_else(|e| panic!("GossipTrafficBytes {file} init failed: {e}"));
        self.shmem().load(Ordering::Relaxed)
    }
}

/// The payload categories of the `eth.cl.gossip.*` metrics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GossipCategory {
    Attestation,
    Aggregate,
    BeaconBlock,
    ExecutionPayloadEnvelope,
    DataAvailability,
    OtherClGossip,
}

impl GossipCategory {
    pub const ALL: [Self; 6] = [
        Self::Attestation,
        Self::Aggregate,
        Self::BeaconBlock,
        Self::ExecutionPayloadEnvelope,
        Self::DataAvailability,
        Self::OtherClGossip,
    ];

    pub fn of(topic: GossipTopic) -> Self {
        match topic {
            GossipTopic::BeaconAttestation(_) => Self::Attestation,
            GossipTopic::BeaconAggregateAndProof | GossipTopic::BeaconAggregateAndProofSegment => {
                Self::Aggregate
            }
            GossipTopic::BeaconBlock => Self::BeaconBlock,
            GossipTopic::ExecutionPayload | GossipTopic::ExecutionPayloadSegment => {
                Self::ExecutionPayloadEnvelope
            }
            GossipTopic::DataColumnSidecar(_) => Self::DataAvailability,
            GossipTopic::VoluntaryExit |
            GossipTopic::ProposerSlashing |
            GossipTopic::AttesterSlashing |
            GossipTopic::SyncCommitteeContributionAndProof |
            GossipTopic::SyncCommittee(_) |
            GossipTopic::LightClientFinalityUpdate |
            GossipTopic::LightClientOptimisticUpdate |
            GossipTopic::BlsToExecutionChange |
            GossipTopic::ExecutionPayloadBid |
            GossipTopic::PayloadAttestationMessage |
            GossipTopic::ProposerPreferences => Self::OtherClGossip,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Attestation => "attestation",
            Self::Aggregate => "aggregate",
            Self::BeaconBlock => "beacon_block",
            Self::ExecutionPayloadEnvelope => "execution_payload_envelope",
            Self::DataAvailability => "data_availability",
            Self::OtherClGossip => "other_cl_gossip",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GossipPayloadTotal {
    pub bytes: u64,
    pub copies: u64,
}

// Each direction has one writing tile: keep the two off a shared cache line.
#[repr(align(64))]
struct CategoryTotals {
    bytes: [AtomicU64; GossipCategory::ALL.len()],
    copies: [AtomicU64; GossipCategory::ALL.len()],
}

impl CategoryTotals {
    const fn new() -> Self {
        Self {
            bytes: [const { AtomicU64::new(0) }; GossipCategory::ALL.len()],
            copies: [const { AtomicU64::new(0) }; GossipCategory::ALL.len()],
        }
    }
}

/// Complete publish payloads crossing a boundary of the gossip stack, per
/// category: compressed bytes and copies. Duplicates and invalid payloads
/// count. Zero at process start.
#[derive(Clone, Copy, Debug)]
pub enum GossipPayloadCopies {
    /// Decoded from a peer's frame, before deduplication and validation.
    Received,
    /// Accepted by a peer's outbound queue.
    Queued,
}

impl GossipPayloadCopies {
    /// Off by default: counting a queued copy reads its frame header.
    pub fn enable() {
        ENABLED.store(true, Ordering::Relaxed);
    }

    #[inline]
    pub fn enabled() -> bool {
        ENABLED.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn add(self, category: GossipCategory, bytes: usize) {
        let totals = self.totals();
        totals.bytes[category as usize].fetch_add(bytes as u64, Ordering::Relaxed);
        totals.copies[category as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub fn total(self, category: GossipCategory) -> GossipPayloadTotal {
        let totals = self.totals();
        GossipPayloadTotal {
            bytes: totals.bytes[category as usize].load(Ordering::Relaxed),
            copies: totals.copies[category as usize].load(Ordering::Relaxed),
        }
    }

    fn totals(self) -> &'static CategoryTotals {
        static RECEIVED: CategoryTotals = CategoryTotals::new();
        static QUEUED: CategoryTotals = CategoryTotals::new();
        match self {
            Self::Received => &RECEIVED,
            Self::Queued => &QUEUED,
        }
    }
}

static ENABLED: AtomicBool = AtomicBool::new(false);

/// Length of `Message.data` in the frame of one publish:
/// `len | RPC { publish { data, topic } }`. None for another layout.
pub fn publish_payload_len(frame: &[u8]) -> Option<usize> {
    fn delimited_field_2(frame: &[u8], at: usize) -> Option<(u64, usize)> {
        (*frame.get(at)? == 2 << 3 | 2).then(|| decode_varint(frame, at + 1).ok()).flatten()
    }

    let (_, rpc) = decode_varint(frame, 0).ok()?;
    let (_, message) = delimited_field_2(frame, rpc)?;
    let (data_len, _) = delimited_field_2(frame, message)?;
    Some(data_len as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_follows_every_topic_slot() {
        assert_eq!(GossipTraffic::label(GossipTraffic::CONTROL.0 as usize), "control");
        assert_eq!(GossipTraffic::label(GossipTraffic::IHAVE.0 as usize), "ihave");
        assert_eq!(GossipTraffic::label(GossipTraffic::IWANT.0 as usize), "iwant");
        assert_eq!(GossipTraffic::label(GossipTraffic::IDONTWANT.0 as usize), "idontwant");
        assert_eq!(GossipTraffic::IDONTWANT.0 as usize, GossipTraffic::SLOTS - 1);
        let topic = GossipTopic::DataColumnSidecar(127);
        assert!(GossipTraffic::of(topic).0 < GossipTraffic::CONTROL.0);
        assert_eq!(GossipTraffic::label(GossipTraffic::of(topic).0 as usize), topic.to_string());
    }

    #[test]
    fn every_topic_slot_has_a_category() {
        assert_eq!(GossipTraffic::CONTROL.category(), None);
        assert_eq!(GossipTraffic::IWANT.category(), None);
        for (topic, category) in [
            (GossipTopic::BeaconAttestation(63), GossipCategory::Attestation),
            (GossipTopic::BeaconAggregateAndProof, GossipCategory::Aggregate),
            (GossipTopic::BeaconBlock, GossipCategory::BeaconBlock),
            (GossipTopic::ExecutionPayload, GossipCategory::ExecutionPayloadEnvelope),
            (GossipTopic::DataColumnSidecar(127), GossipCategory::DataAvailability),
            (GossipTopic::ExecutionPayloadBid, GossipCategory::OtherClGossip),
        ] {
            assert_eq!(GossipTraffic::of(topic).category(), Some(category), "{topic:?}");
        }
    }

    #[test]
    fn publish_payload_len_reads_only_a_publish_frame() {
        // len 10 | publish { data: "abc", topic: "t" }
        let frame = hex::decode("0a12081203616263220174").unwrap();
        assert_eq!(publish_payload_len(&frame), Some(3));
        // len 2 | control {}
        assert_eq!(publish_payload_len(&[0x02, 0x1a, 0x00]), None);
        assert_eq!(publish_payload_len(&frame[..3]), None);
        assert_eq!(publish_payload_len(&[]), None);
    }
}
