use flux::{
    timing::{IngestionTime, Nanos},
    type_hash_derive::TypeHash,
};

use crate::{
    ClAttempt, ClObject, ClObjectKind, ForkName, GossipTopic, LOCAL_GOSSIP_STREAM_ID, MessageId,
    NewGossipMsg, PqMergeFailure, PqTarget, declare_counters, merkle::bitlist_len,
};

/// Data bits of the longest aggregation bitlist a sample carries.
pub const PQ_SAMPLE_BITS: usize = 2048;

/// The native WOOF AggregateID shared by publishers and receivers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, TypeHash)]
#[repr(C)]
pub struct WoofAggregateId {
    pub slot: u64,
    pub aggregator_index: u64,
    pub header_root: [u8; 32],
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(u8)]
pub enum AggregatePublicationOutcome {
    Accepted,
    DuplicateSuppressed,
    Failed,
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub enum WoofMeasurement {
    Received {
        id: WoofAggregateId,
        fork_digest: [u8; 4],
        at: IngestionTime,
    },
    Published {
        id: WoofAggregateId,
        /// Correlates with Beacon State's decoded metadata for the submission.
        message: MessageId,
        fork_digest: [u8; 4],
        invoked: IngestionTime,
        returned: IngestionTime,
        outcome: AggregatePublicationOutcome,
    },
}

/// What the measurement exporter reports. A time is read where its event
/// happens, on the wall clock and on the TSC, so tiles share one monotonic
/// origin.
#[expect(
    clippy::large_enum_variant,
    reason = "one queue orders a sample before the measurements that join it"
)]
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub enum PqMeasurement {
    Woof(WoofMeasurement),
    /// A measured object left the gossip handler for validation.
    Received {
        topic: GossipTopic,
        message: MessageId,
        fork_digest: [u8; 4],
        at: IngestionTime,
    },
    Aggregate(PqAggregateSample),
    /// The peer manager fanned out an aggregate, block or envelope the beacon
    /// API submitted.
    LocalSent {
        topic: GossipTopic,
        message: MessageId,
        fork_digest: [u8; 4],
        requested: IngestionTime,
        returned: IngestionTime,
    },
    /// The beacon API submitted a block or an envelope for validation and
    /// gossip.
    LocalSubmitted {
        kind: ClObjectKind,
        message: MessageId,
        slot: u64,
        handoff: IngestionTime,
    },
    Object(ClAttempt),
    /// A block entered fork choice.
    BlockImported {
        object: ClObject,
        at: IngestionTime,
    },
    /// Validation refused a message the beacon API submitted.
    LocalRefused {
        message: MessageId,
        at: IngestionTime,
    },
    /// A local aggregator's duty for a committee. `due` and `collect_until`
    /// are since genesis.
    AggregateDuty {
        slot: u64,
        committee: u16,
        known: IngestionTime,
        due: Nanos,
        collect_until: Nanos,
        committee_len: u16,
        committees_per_slot: u8,
    },
    /// A local aggregator's proof for one vote data of a committee opened.
    AggregateTarget {
        slot: u64,
        committee: u16,
        /// As in `PqTarget::Aggregate`.
        data: u32,
        committee_len: u16,
        committees_per_slot: u8,
    },
    /// A local proposal's block proof opened.
    BlockDuty {
        block_slot: u64,
        known: IngestionTime,
    },
    /// The aggregator dropped the duty's proofs at `cutoff`, since genesis.
    AggregateDutyExpired {
        slot: u64,
        committee: u16,
        at: IngestionTime,
        cutoff: Nanos,
    },
    BlockDutyExpired {
        block_slot: u64,
        at: IngestionTime,
        cutoff: Nanos,
    },
    MergeSent {
        request_id: u64,
        target: PqTarget,
        queued: IngestionTime,
        proofs: u16,
        signatures: u16,
        /// Attestation data the merged proof names.
        data: u16,
        vote_slots: PqVoteSlots,
        /// The target's proof is one of `proofs`.
        extends: bool,
    },
    /// One prover call, as the prover tile timed it.
    Proved {
        request_id: u64,
        started: IngestionTime,
        finished: IngestionTime,
    },
    MergeSettled {
        request_id: u64,
        settled: IngestionTime,
        claims: u32,
        proof_len: u32,
        failure: Option<PqMergeFailure>,
    },
    /// The VC read an aggregate proof, or block production a block proof.
    ProofRead {
        target: PqTarget,
        at: IngestionTime,
    },
}

impl PqMeasurement {
    /// Network deliveries only: an API submission has its handoff.
    pub fn received(m: &NewGossipMsg) -> Option<Self> {
        let measured = match m.topic {
            GossipTopic::BeaconAggregateAndProof => m.domain.format() == ForkName::Pq,
            topic => ClObjectKind::measured(topic).is_some(),
        };
        (measured && m.stream_id != LOCAL_GOSSIP_STREAM_ID).then(|| Self::Received {
            topic: m.topic,
            message: m.msg_hash,
            fork_digest: m.domain.digest(),
            at: IngestionTime::now(),
        })
    }
}

/// One validation of a `SignedAggregateAndProof`.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct PqAggregateSample {
    pub message: MessageId,
    pub fork_digest: [u8; 4],
    /// Submitted through the beacon API, not received over gossip.
    pub local: bool,
    pub verdict: PqAggregateVerdict,
    pub pooled: PqPooled,
    pub ssz_len: u32,
    /// `None`: a stateless check ended the validation.
    pub started: Option<IngestionTime>,
    pub finished: IngestionTime,
    /// Read last, once the pool store has resolved.
    pub closed: IngestionTime,
    pub proof_verify: Option<Nanos>,
    /// `None`: the SSZ layout check failed.
    pub vote: Option<PqAggregateVote>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
#[repr(u8)]
pub enum PqAggregateVerdict {
    Accepted,
    Rejected,
    AlreadySeen,
    Future,
    TooOld,
    Ignored,
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(u8)]
pub enum PqPooled {
    /// Validation did not accept the aggregate.
    NotReached,
    /// No local block packs it.
    Unwanted,
    Refused,
    Stored,
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct PqAggregateVote {
    pub slot: u64,
    pub data_root: [u8; 32],
    /// `None`: the committee bits select no committee, or several.
    pub committee: Option<u16>,
    /// Of the shuffling the validation read. `None`: it read none.
    pub committee_len: Option<u16>,
    pub proof_len: u32,
    pub bit_len: u32,
    /// The SSZ bitlist with its delimiter. Zero past `PQ_SAMPLE_BITS` data
    /// bits.
    pub bits: [u8; PQ_SAMPLE_BITS / 8 + 1],
}

impl PqAggregateVote {
    /// `None`: `bitlist` is no SSZ bitlist.
    pub fn new(slot: u64, data_root: [u8; 32], proof_len: usize, bitlist: &[u8]) -> Option<Self> {
        if bitlist.last().is_none_or(|&last| last == 0) {
            return None;
        }
        let mut bits = [0; PQ_SAMPLE_BITS / 8 + 1];
        if let Some(out) = bits.get_mut(..bitlist.len()) {
            out.copy_from_slice(bitlist);
        }
        Some(Self {
            slot,
            data_root,
            committee: None,
            committee_len: None,
            proof_len: proof_len as u32,
            bit_len: bitlist_len(bitlist) as u32,
            bits,
        })
    }

    /// `None` past `PQ_SAMPLE_BITS` data bits.
    pub fn bitlist(&self) -> Option<&[u8]> {
        let bit_len = self.bit_len as usize;
        (bit_len <= PQ_SAMPLE_BITS).then(|| &self.bits[..bit_len / 8 + 1])
    }

    pub fn signers(&self) -> Option<u32> {
        let ones = self.bitlist()?.iter().map(|byte| byte.count_ones()).sum::<u32>();
        Some(ones - 1)
    }
}

/// Vote slots as bits over `first`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, TypeHash)]
#[repr(C)]
pub struct PqVoteSlots {
    pub first: u64,
    pub offsets: u64,
}

impl PqVoteSlots {
    pub fn of(slots: impl Iterator<Item = u64> + Clone) -> Self {
        let first = slots.clone().min().unwrap_or_default();
        let offsets = slots.fold(0, |offsets, slot| {
            debug_assert!(slot - first < 64, "one merge spans a few slots");
            offsets | 1u64.checked_shl((slot - first) as u32).unwrap_or(0)
        });
        Self { first, offsets }
    }

    /// Ascending.
    pub fn iter(self) -> impl Iterator<Item = u64> {
        (0..64).filter(move |offset| self.offsets >> offset & 1 == 1).map(move |o| self.first + o)
    }
}

// Served as `silver_events_total{group="pq_measurement"}`: the node's form of
// `pq_measurement_generated_total{event}`,
// `pq_measurement_dropped_total{event}`
// and `pq_measurement_export_errors_total`.
declare_counters! {
    pub PqMeasurementCounters => "pq_measurement" {
        GeneratedContext,
        GeneratedAggregateReceived,
        GeneratedAggregateProcessed,
        GeneratedAggregatePublished,
        GeneratedOperationAdmitted,
        GeneratedOperationCompleted,
        GeneratedDutyScheduled,
        GeneratedDutyCompleted,
        DroppedContext,
        DroppedAggregateReceived,
        DroppedAggregateProcessed,
        DroppedAggregatePublished,
        DroppedOperationAdmitted,
        DroppedOperationCompleted,
        DroppedDutyScheduled,
        DroppedDutyCompleted,
        // Records a receiver rejected without naming them.
        DroppedUnknown,
        ExportErrors,
        // Join state evicted before its closing measurement arrived.
        SummaryEvictions,
        // First deliveries an earlier tracking loss left uncertain.
        ReceiptsWithheld,
        GeneratedTrafficContext,
        DroppedTrafficContext,
        // Failed calls of the gossip metrics export, and the points a receiver
        // rejected.
        MetricExportErrors,
        MetricPointsRejected,
        GeneratedClContext,
        GeneratedObjectPublished,
        GeneratedObjectReceived,
        GeneratedObjectProcessed,
        GeneratedObjectStage,
        DroppedClContext,
        DroppedObjectPublished,
        DroppedObjectReceived,
        DroppedObjectProcessed,
        DroppedObjectStage,
    }
}
