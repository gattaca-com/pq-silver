use std::collections::VecDeque;

use seacast_core::{GroupBits, GroupState, TypeId};
use seacast_gossipsub::topic_group;
use silver_common::{
    AggregatePublicationOutcome, BroadcastValidation, ForkName, GossipTopic, IngestionTime,
    LOCAL_GOSSIP_STREAM_ID, LocalGossipFailure, LocalGossipResult, MessageId, Nanos, NewGossipMsg,
    SszCache, TCacheProducer, TCacheRead, TRead, WoofAggregateId, WoofMeasurement,
    msg_id_valid_snappy,
    ssz_hash::hash_attestation_data,
    ssz_hash_pq::hash_tree_root_aggregate_header,
    ssz_view::{
        AGGREGATE_HEADER_PQ_FIXED as HEADER_FIXED, AttestationPqView, MAX_COMMITTEES_PER_SLOT_PQ,
        MAX_STARK_PROOF_SIZE, ProvedAttestationView, SIGNED_PQ_FIXED, bitvector_word,
    },
};

use super::{
    AGGREGATES, ChunkTree, Chunking, Core, GossipHandler, GossipHandlerEvent, Header, woof,
};
use crate::message::ssz_ring;

// Four aggregator duties per committee. Each preparation owns at most one
// proof.
const MAX_PREPARED: usize = 4 * MAX_COMMITTEES_PER_SLOT_PQ;
const MAX_WAITERS: usize = 8;

pub(super) struct PreparedWoof {
    slot: u64,
    aggregator: u64,
    committee: u64,
    data_root: [u8; 32],
    id: [u8; 32],
    message: Vec<u8>,
    proof: Vec<u8>,
    tree: ChunkTree,
    submission: Option<Submission>,
}

impl PreparedWoof {
    fn aggregate_id(&self) -> WoofAggregateId {
        WoofAggregateId { slot: self.slot, aggregator_index: self.aggregator, header_root: self.id }
    }
}

struct Submission {
    hash: MessageId,
    header: Vec<u8>,
    waiters: Vec<u64>,
    state: SubmissionState,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SubmissionState {
    Checking,
    Validated,
    Published,
    /// Its votes were known: answered as a success, and never sent. Not a
    /// validation: Beacon State may not have checked its signature or proof.
    Redundant,
}

/// The state the submission is left in.
fn publish_prepared(
    core: &mut Core,
    header: &[u8],
    tree: &ChunkTree,
    proof: &[u8],
    id: WoofAggregateId,
    message: MessageId,
    events: Option<&mut VecDeque<GossipHandlerEvent>>,
) -> Result<SubmissionState, LocalGossipFailure> {
    let invoked = events.is_some().then(IngestionTime::now);
    let sent = core.publish_woof_chunks(
        AGGREGATES,
        header,
        tree,
        Chunking::Plain,
        Chunking::Plain.max_chunk(),
        |i| woof::plain_chunk(proof, i),
    );
    if let (Some(events), Some(invoked)) = (events, invoked) {
        let returned = IngestionTime::now();
        // The native call can return without admitting the group when its
        // tables are full. Confirm the origin is complete and holds every chunk.
        let outcome = match sent {
            Some(true) => {
                let group = topic_group(TypeId(AGGREGATES as u8), id.header_root);
                let complete = core
                    .node
                    .groups
                    .get(&group)
                    .is_some_and(|rec| rec.state == Some(GroupState::Complete));
                let held = core.node.groups.bits(&group, GroupBits::Mine);
                if complete && held.is_some_and(|bits| bits.popcount() as usize == woof::CHUNKS) {
                    AggregatePublicationOutcome::Accepted
                } else {
                    AggregatePublicationOutcome::Failed
                }
            }
            Some(false) => AggregatePublicationOutcome::DuplicateSuppressed,
            None => AggregatePublicationOutcome::Failed,
        };
        events.push_back(GossipHandlerEvent::WoofMeasurement(WoofMeasurement::Published {
            id,
            message,
            fork_digest: core.domain.digest(),
            invoked,
            returned,
            outcome,
        }));
    }
    match sent {
        Some(true) => Ok(SubmissionState::Published),
        Some(false) => Ok(SubmissionState::Redundant),
        None => Err(LocalGossipFailure::Internal),
    }
}

impl GossipHandler {
    pub fn woof_aggregates_enabled(&self) -> bool {
        self.seacast.aggregates && self.seacast.tuning.woof
    }

    /// Keeps the proof and its tree on Control for the rest of the duty.
    pub fn prepare_woof_aggregate(
        &mut self,
        slot: u64,
        committee: u64,
        aggregator: u64,
        data_root: [u8; 32],
        read: &TRead,
    ) -> Option<([u8; 32], TCacheRead)> {
        let core = self.seacast.core.as_deref()?;
        let catalog = core.catalog.types.get(AGGREGATES)?;
        if core.domain.format() != ForkName::Pq ||
            !catalog.joined ||
            catalog.host.wall_slot != slot ||
            catalog.codec.woof != Some(Chunking::Plain)
        {
            return None;
        }
        let entry = match self
            .seacast
            .prepared
            .iter()
            .position(|p| p.slot == slot && p.aggregator == aggregator)
        {
            Some(index)
                if self.seacast.prepared[index].committee == committee &&
                    self.seacast.prepared[index].data_root == data_root =>
            {
                &self.seacast.prepared[index]
            }
            Some(_) => return None,
            None => {
                if self.seacast.prepared.len() == MAX_PREPARED {
                    return None;
                }
                let (bytes, _) = read.buffer().ok()?;
                let fixed = bytes.get(..ProvedAttestationView::FIXED)?;
                let attestation_at = u32::from_le_bytes(fixed[..4].try_into().ok()?) as usize;
                let proof_at = u32::from_le_bytes(fixed[4..].try_into().ok()?) as usize;
                if attestation_at != ProvedAttestationView::FIXED {
                    return None;
                }
                let aggregate = bytes.get(attestation_at..proof_at)?;
                let proof = bytes.get(proof_at..)?;
                if aggregate.len() > woof::MAX_HEADER ||
                    proof.is_empty() ||
                    proof.len() > MAX_STARK_PROOF_SIZE
                {
                    return None;
                }
                let mut message = Vec::with_capacity(HEADER_FIXED + aggregate.len());
                message.extend_from_slice(&aggregator.to_le_bytes());
                message.extend_from_slice(&(HEADER_FIXED as u32).to_le_bytes());
                message.extend_from_slice(&[0; 32]);
                message.extend_from_slice(aggregate);
                let proof = proof.to_vec();
                read.revalidate().ok()?;
                let aggregate = &message[HEADER_FIXED..];
                if !AttestationPqView::check_canonical(aggregate) ||
                    AttestationPqView::data(aggregate).slot() != slot ||
                    hash_attestation_data(AttestationPqView::data(aggregate).as_bytes()) !=
                        data_root ||
                    bitvector_word(AttestationPqView::committee_bits(aggregate)) !=
                        1u64.checked_shl(u32::try_from(committee).ok()?)?
                {
                    return None;
                }
                let tree = ChunkTree::of(&std::array::from_fn(|i| {
                    seacast_codec::sha256(woof::plain_chunk(&proof, i))
                }));
                let root = tree.root();
                let id = hash_tree_root_aggregate_header(aggregator, aggregate, &root);
                message[12..HEADER_FIXED].copy_from_slice(&root);
                self.seacast.prepared.push(PreparedWoof {
                    slot,
                    aggregator,
                    committee,
                    data_root,
                    id,
                    message,
                    proof,
                    tree,
                    submission: None,
                });
                self.seacast.prepared.last()?
            }
        };
        let ssz = self
            .incoming_gossip_publish
            .write_with(entry.message.len(), |out| out.copy_from_slice(&entry.message))?;
        Some((entry.id, ssz))
    }

    /// Returns a request to validate, or joins it to an identical in-flight
    /// submission.
    pub fn submit_woof_aggregate(
        &mut self,
        request_id: u64,
        id: [u8; 32],
        header: &[u8],
    ) -> Result<Option<NewGossipMsg>, LocalGossipFailure> {
        use LocalGossipFailure::{Internal, Invalid, TimedOut};
        let core = self.seacast.core.as_deref_mut().ok_or(Invalid)?;
        let entry = self.seacast.prepared.iter_mut().find(|p| p.id == id).ok_or(TimedOut)?;
        if Header::read(header).is_none() ||
            header.get(SIGNED_PQ_FIXED..) != Some(entry.message.as_slice())
        {
            return Err(Invalid);
        }
        let aggregate_id = entry.aggregate_id();
        if let Some(pending) = &mut entry.submission {
            if pending.header != header {
                return Err(Invalid);
            }
            return match pending.state {
                SubmissionState::Published | SubmissionState::Redundant => Ok(None),
                SubmissionState::Validated => {
                    pending.state = publish_prepared(
                        core,
                        header,
                        &entry.tree,
                        &entry.proof,
                        aggregate_id,
                        pending.hash,
                        self.seacast.tuning.measure_woof.then_some(&mut self.events),
                    )?;
                    entry.proof = Vec::new();
                    Ok(None)
                }
                SubmissionState::Checking if pending.waiters.len() < MAX_WAITERS => {
                    pending.waiters.push(request_id);
                    Ok(None)
                }
                SubmissionState::Checking => Err(Internal),
            };
        }
        let hash = msg_id_valid_snappy("woof local submission", header);
        let len = 4 + header.len() + entry.proof.len();
        let topic = GossipTopic::BeaconAggregateAndProof;
        let ring = ssz_ring(
            topic,
            core.domain.format(),
            &mut self.incoming_gossip_publish,
            self.pq_input_publish.as_mut(),
        );
        let ssz = ring
            .write_with(len, |out| {
                out[..4].copy_from_slice(&(header.len() as u32).to_le_bytes());
                out[4..4 + header.len()].copy_from_slice(header);
                out[4 + header.len()..].copy_from_slice(&entry.proof);
            })
            .ok_or(Internal)?;
        entry.submission = Some(Submission {
            hash,
            header: header.to_vec(),
            waiters: vec![request_id],
            state: SubmissionState::Checking,
        });
        Ok(Some(NewGossipMsg {
            stream_id: LOCAL_GOSSIP_STREAM_ID,
            topic,
            domain: core.domain,
            ssz_cache: SszCache::Gossip,
            woof_aggregate: silver_common::WoofAggregateInput::Local,
            validation: BroadcastValidation::Consensus,
            msg_hash: hash,
            recv_ts: Nanos::now(),
            ssz,
            protobuf: None,
        }))
    }

    /// The submission of `id` is settled as a success: sent, or redundant.
    pub fn woof_already_published(&self, id: [u8; 32]) -> bool {
        use SubmissionState::{Published, Redundant};
        self.seacast.prepared.iter().any(|p| {
            p.id == id &&
                p.submission.as_ref().is_some_and(|s| matches!(s.state, Published | Redundant))
        })
    }

    pub fn expire_woof_preparations(
        &mut self,
        slot: u64,
        mut reply: impl FnMut(u64, LocalGossipResult),
    ) {
        self.seacast.prepared.retain(|p| {
            let keep = p.slot >= slot;
            if !keep && let Some(s) = &p.submission {
                for &id in &s.waiters {
                    reply(id, Err(LocalGossipFailure::TimedOut));
                }
            }
            keep
        });
    }

    /// Only the local, fully validated submission can release these chunks.
    /// `seen`: the header signature passed and Beacon State has the votes.
    /// The submission succeeds without sending the proof.
    pub fn settle_woof_publication(
        &mut self,
        hash: MessageId,
        result: LocalGossipResult,
        seen: bool,
        mut reply: impl FnMut(u64, LocalGossipResult),
    ) -> bool {
        let Some(p) = self.seacast.prepared.iter_mut().find(|p| {
            p.submission
                .as_ref()
                .is_some_and(|s| s.hash == hash && s.state == SubmissionState::Checking)
        }) else {
            return false
        };
        let mut s = p.submission.take().expect("matched submission");
        let id = p.aggregate_id();
        let validated = !seen && result.is_ok();
        let state = match (seen, result) {
            (true, _) => Ok(SubmissionState::Redundant),
            (false, Ok(())) => {
                let core = self.seacast.core.as_deref_mut();
                core.ok_or(LocalGossipFailure::Internal).and_then(|core| {
                    publish_prepared(
                        core,
                        &s.header,
                        &p.tree,
                        &p.proof,
                        id,
                        hash,
                        self.seacast.tuning.measure_woof.then_some(&mut self.events),
                    )
                })
            }
            (false, Err(failure)) => Err(failure),
        };
        for id in s.waiters.drain(..) {
            reply(id, state.map(|_| ()));
        }
        // A validated candidate survives a failed send: its retry sends it
        // without a second check. One not judged is checked again.
        match state {
            Ok(state) => {
                p.proof = Vec::new();
                s.state = state;
                p.submission = Some(s);
            }
            Err(_) if validated => {
                s.state = SubmissionState::Validated;
                p.submission = Some(s);
            }
            Err(_) => {}
        }
        true
    }
}
