use flux::{
    communication::ShmemData, spine::SpineQueue, spine_derive::from_spine, tile::TileInfo,
    type_hash_derive::TypeHash,
};

use crate::ssz_view::{VRFProof, XMSSPubkey, XMSSSignature};

/// The VC's duty tile and its signer tiles, each owning a share of the keys.
/// A signer loop can take ~0.3 s on a bottom tree, so each queue holds a few
/// slots of every key's requests.
#[from_spine("silver_vc")]
#[derive(Debug)]
pub struct VcSpine {
    pub tile_info: ShmemData<TileInfo>,
    #[queue(size(2usize.pow(14)))]
    pub signer_requests: SpineQueue<SignerRequest>,
    #[queue(size(2usize.pow(13)))]
    pub signer_events: SpineQueue<SignerEvent>,
    #[queue(size(2usize.pow(10)))]
    pub vc_stats: SpineQueue<VcStat>,
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C, u8)]
pub enum SignerRequest {
    Sign(SignRequest),
    /// The wall clock reached `slot`: the trees it signs in are prepared.
    PrepareFor {
        slot: u64,
    },
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[expect(clippy::large_enum_variant, reason = "carried by value in a spine queue slot")]
#[repr(C, u8)]
pub enum SignerEvent {
    /// Each of a signer tile's keys, then `Ready`, before any answer.
    KeyLoaded(XMSSPubkey),
    Ready,
    Signed {
        request: SignRequest,
        answer: SignAnswer,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
#[repr(C)]
pub struct SignRequest {
    pub slot: u64,
    pub purpose: SignPurpose,
    pub pubkey: XMSSPubkey,
    pub work: KeyWork,
}

/// What a signature is for, carrying what its publish needs, so an answer is
/// published without finding its duty again.
/// An attestation also carries its source epoch, which the signer checks
/// against surround votes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
#[repr(C, u8)]
pub enum SignPurpose {
    Attestation { validator_index: u64, committee_index: u64, source_epoch: u64 },
    Aggregate { validator_index: u64, served: ServedAggregate },
    PayloadAttestation { validator_index: u64 },
    ProposerPreferences { validator_index: u64, dependent_root: [u8; 32] },
    Randao { validator_index: u64 },
    Block,
    Envelope,
}

impl SignPurpose {
    pub fn kind(&self) -> SignKind {
        match self {
            Self::Attestation { .. } => SignKind::Attestation,
            Self::Aggregate { .. } => SignKind::Aggregate,
            Self::PayloadAttestation { .. } => SignKind::PayloadAttestation,
            Self::ProposerPreferences { .. } => SignKind::ProposerPreferences,
            Self::Randao { .. } => SignKind::Randao,
            Self::Block => SignKind::Block,
            Self::Envelope => SignKind::Envelope,
        }
    }
}

/// A `SignPurpose` without its fields; it indexes per-kind arrays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SignKind {
    Attestation,
    Aggregate,
    PayloadAttestation,
    ProposerPreferences,
    Randao,
    Block,
    Envelope,
}

impl SignKind {
    pub const ALL: [Self; 7] = [
        Self::Attestation,
        Self::Aggregate,
        Self::PayloadAttestation,
        Self::ProposerPreferences,
        Self::Randao,
        Self::Block,
        Self::Envelope,
    ];
    pub const COUNT: usize = Self::ALL.len();

    pub fn name(self) -> &'static str {
        match self {
            Self::Attestation => "attestation",
            Self::Aggregate => "aggregate",
            Self::PayloadAttestation => "payload attestation",
            Self::ProposerPreferences => "proposer preferences",
            Self::Randao => "RANDAO reveal",
            Self::Block => "block",
            Self::Envelope => "envelope",
        }
    }
}

const _: () = {
    let mut at = 0;
    while at < SignKind::COUNT {
        assert!(SignKind::ALL[at] as usize == at, "SignKind::ALL out of declaration order");
        at += 1;
    }
};

/// Where a served `{"aggregate", "proof"}` object sits in the duty tile's
/// buffer of its slot's aggregates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
#[repr(C)]
pub struct ServedAggregate {
    pub start: u32,
    pub end: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
#[repr(C, u8)]
pub enum KeyWork {
    Sign {
        leaf_index: u32,
        signing_root: [u8; 32],
    },
    /// The RANDAO reveal, which PQ makes a VRF proof of the slot rather than a
    /// signature.
    VrfProof,
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[expect(clippy::large_enum_variant, reason = "carried by value in a spine queue slot")]
#[repr(C, u8)]
pub enum SignAnswer {
    Signature(XMSSSignature),
    VrfProof(VRFProof),
    Refused,
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[expect(clippy::large_enum_variant, reason = "carried by value in a spine queue slot")]
#[repr(C, u8)]
pub enum VcStat {
    Slot(SlotReport),
    Signing(SigningReport),
}

/// What the duty tile saw of a slot that ended.
#[derive(Clone, Copy, Debug, Default, TypeHash)]
#[repr(C)]
pub struct SlotReport {
    pub slot: u64,
    pub keys: u32,
    pub indices_known: u32,
    pub node_healthy: bool,
    /// The latest head the node announced.
    pub head_slot: u64,
    pub duties: SlotDuties,
    /// Beacon node calls answered during the slot, by `BeaconCall`.
    pub calls: [CallStats; BeaconCall::COUNT],
    /// Our proposals after the slot, soonest first.
    pub next_proposals: NextProposals,
    pub attestation: Vote,
    pub payload_attestation: Vote,
    pub signed: [SignCount; SignKind::COUNT],
    pub proposal: ProposalOutcome,
}

/// How a slot's attestation or PTC round ended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, TypeHash)]
#[repr(u8)]
pub enum VoteOutcome {
    /// None of our keys had the duty.
    #[default]
    NoDuty,
    /// The slot ended before the node served the data.
    NotFetched,
    /// The node had nothing to vote on.
    NoData,
    /// The data could not be fetched or signed over.
    Missed,
    /// Sent for signing over the data for `Vote::block_root`.
    Voted,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, TypeHash)]
#[repr(C)]
pub struct Vote {
    pub outcome: VoteOutcome,
    /// A PTC vote's: whether the payload was seen.
    pub payload_present: bool,
    pub block_root: [u8; 32],
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, TypeHash)]
#[repr(C)]
pub struct SignCount {
    pub signed: u32,
    pub refused: u32,
}

impl SignCount {
    pub fn record(&mut self, answer: &SignAnswer) {
        match answer {
            SignAnswer::Refused => self.refused += 1,
            SignAnswer::Signature(_) | SignAnswer::VrfProof(_) => self.signed += 1,
        }
    }
}

/// How far a slot's proposal got by the slot's end, in order. Any stage
/// short of `Published` missed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, TypeHash)]
#[repr(u8)]
pub enum ProposalStage {
    /// Not our slot, or proposals are off.
    #[default]
    None,
    /// Waiting for its RANDAO reveal.
    Due,
    Producing,
    SigningBlock,
    PublishingBlock,
    SigningEnvelope,
    PublishingEnvelope,
    /// The block, and its envelope if it came with one, published.
    Published,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, TypeHash)]
#[repr(C)]
pub struct ProposalOutcome {
    pub stage: ProposalStage,
    pub validator_index: u64,
    /// Zero until a block is produced.
    pub block_root: [u8; 32],
}

/// Our keys' duties at one slot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, TypeHash)]
#[repr(C)]
pub struct SlotDuties {
    pub attesters: u32,
    pub aggregators: u32,
    pub ptc: u32,
    pub proposers: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, TypeHash)]
#[repr(C)]
pub struct ProposalDuty {
    pub slot: u64,
    pub validator_index: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, TypeHash)]
#[repr(C)]
pub struct NextProposals {
    len: u32,
    duties: [ProposalDuty; 8],
}

impl NextProposals {
    /// False once full.
    pub fn push(&mut self, duty: ProposalDuty) -> bool {
        let Some(free) = self.duties.get_mut(self.len as usize) else { return false };
        *free = duty;
        self.len += 1;
        true
    }

    pub fn as_slice(&self) -> &[ProposalDuty] {
        &self.duties[..self.len as usize]
    }
}

/// The beacon node calls a VC makes, by kind; it indexes per-call arrays.
#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
#[repr(u8)]
pub enum BeaconCall {
    ValidatorIndices,
    AttesterDuties,
    ProposerDuties,
    PtcDuties,
    Subscriptions,
    PrepareProposers,
    AttestationData,
    AggregateAttestation,
    PayloadAttestationData,
    ProduceBlock,
    PublishAttestations,
    PublishAggregates,
    PublishPayloadAttestations,
    PublishPreferences,
    PublishBlock,
    PublishEnvelope,
}

impl BeaconCall {
    pub const ALL: [Self; 16] = [
        Self::ValidatorIndices,
        Self::AttesterDuties,
        Self::ProposerDuties,
        Self::PtcDuties,
        Self::Subscriptions,
        Self::PrepareProposers,
        Self::AttestationData,
        Self::AggregateAttestation,
        Self::PayloadAttestationData,
        Self::ProduceBlock,
        Self::PublishAttestations,
        Self::PublishAggregates,
        Self::PublishPayloadAttestations,
        Self::PublishPreferences,
        Self::PublishBlock,
        Self::PublishEnvelope,
    ];
    pub const COUNT: usize = Self::ALL.len();

    pub fn name(self) -> &'static str {
        match self {
            Self::ValidatorIndices => "validator indices",
            Self::AttesterDuties => "attester duties",
            Self::ProposerDuties => "proposer duties",
            Self::PtcDuties => "ptc duties",
            Self::Subscriptions => "subscriptions",
            Self::PrepareProposers => "prepare proposers",
            Self::AttestationData => "attestation data",
            Self::AggregateAttestation => "aggregate",
            Self::PayloadAttestationData => "payload att. data",
            Self::ProduceBlock => "produce block",
            Self::PublishAttestations => "pub attestations",
            Self::PublishAggregates => "pub aggregates",
            Self::PublishPayloadAttestations => "pub payload atts",
            Self::PublishPreferences => "pub preferences",
            Self::PublishBlock => "pub block",
            Self::PublishEnvelope => "pub envelope",
        }
    }
}

const _: () = {
    let mut at = 0;
    while at < BeaconCall::COUNT {
        assert!(BeaconCall::ALL[at] as usize == at, "BeaconCall::ALL out of declaration order");
        at += 1;
    }
};

/// One kind of call: how many the node answered or failed, the objects
/// they carried, and their round trips. An unsent call has no round trip.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, TypeHash)]
#[repr(C)]
pub struct CallStats {
    pub ok: u32,
    pub failed: u32,
    pub unsent: u32,
    /// Objects in the answered publishes; one per other call.
    pub items: u32,
    pub rtt_max_us: u32,
    pub rtt_total_us: u64,
}

impl CallStats {
    pub fn record(&mut self, ok: bool, items: u32, rtt_us: u32) {
        if ok {
            self.ok += 1;
            self.items += items;
        } else {
            self.failed += 1;
        }
        self.rtt_total_us += u64::from(rtt_us);
        self.rtt_max_us = self.rtt_max_us.max(rtt_us);
    }

    pub fn record_unsent(&mut self) {
        self.unsent += 1;
    }

    pub fn add(&mut self, other: &Self) {
        self.ok += other.ok;
        self.failed += other.failed;
        self.unsent += other.unsent;
        self.items += other.items;
        self.rtt_total_us += other.rtt_total_us;
        self.rtt_max_us = self.rtt_max_us.max(other.rtt_max_us);
    }

    pub fn calls(&self) -> u32 {
        self.ok + self.failures()
    }

    pub fn failures(&self) -> u32 {
        self.failed + self.unsent
    }

    pub fn rtt_avg_us(&self) -> u64 {
        self.rtt_total_us / u64::from((self.ok + self.failed).max(1))
    }
}

/// Signatures finished per this long of the slot.
pub const DONE_BIN_MS: u32 = 500;
/// 16 s of bins; the last also holds anything later. 32 at most, for
/// `Default`.
pub const DONE_BINS: usize = 32;

/// What one signer tile did during a slot that ended.
#[derive(Clone, Copy, Debug, Default, TypeHash)]
#[repr(C)]
pub struct SigningReport {
    pub slot: u64,
    pub signer: u32,
    pub keys: u32,
    /// The most requests waiting for the signer at once.
    pub queued_max: u32,
    /// By `SignKind`.
    pub kinds: [SignStats; SignKind::COUNT],
    /// One per key per bottom tree.
    pub prepares: SignStats,
    /// Signatures and proofs finished, by `DONE_BIN_MS` into the slot.
    pub done_bins: [u16; DONE_BINS],
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, TypeHash)]
#[repr(C)]
pub struct SignStats {
    pub count: u32,
    pub refused: u32,
    pub took_max_us: u32,
    pub waited_max_us: u32,
    pub took_total_us: u64,
    /// When the first and last finished, in ms into the slot; 0 with none.
    pub done_first_ms: u32,
    pub done_last_ms: u32,
}

impl SignStats {
    pub fn record(&mut self, ok: bool, waited_us: u32, took_us: u32, done_ms: u32) {
        self.done_first_ms =
            if self.count == 0 { done_ms } else { self.done_first_ms.min(done_ms) };
        self.done_last_ms = self.done_last_ms.max(done_ms);
        self.count += 1;
        self.refused += u32::from(!ok);
        self.took_total_us += u64::from(took_us);
        self.took_max_us = self.took_max_us.max(took_us);
        self.waited_max_us = self.waited_max_us.max(waited_us);
    }

    pub fn add(&mut self, other: &Self) {
        if other.count > 0 {
            self.done_first_ms = if self.count == 0 {
                other.done_first_ms
            } else {
                self.done_first_ms.min(other.done_first_ms)
            };
            self.done_last_ms = self.done_last_ms.max(other.done_last_ms);
        }
        self.count += other.count;
        self.refused += other.refused;
        self.took_total_us += other.took_total_us;
        self.took_max_us = self.took_max_us.max(other.took_max_us);
        self.waited_max_us = self.waited_max_us.max(other.waited_max_us);
    }

    pub fn took_avg_us(&self) -> u64 {
        self.took_total_us / u64::from(self.count.max(1))
    }
}
