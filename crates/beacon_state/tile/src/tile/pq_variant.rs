pub use aggregation_committees::process_aggregation_committee_window as process_aggregation_window;
pub(crate) use stark::AttestationStatements;
pub use stark::StarkClaims as ProofClaims;

mod aggregation_committees;
pub(super) mod aggregator_subnets;
mod gossip;
pub mod leanvm_verifier;
pub(super) mod local_proposal_slots;
pub(super) mod muted_peers;
mod packing;
pub(super) mod pq_table_feed;
pub(super) mod served_proofs;
mod stark;

use silver_beacon_state_data::{
    BeaconState, BodyOffsets, Epoch, EpochView, EpochWriteView, Slot, SpecConfig, StateReadView,
    StateWriterView, ValidatorsView, pq_variant::StateTail,
};
use silver_common::{
    ForkName, NewGossipMsg, compute_subnet_for_attestation,
    ssz_view::{AttestationDataView, BeaconBlockBodyPqView},
};

use super::{BeaconStateTile, Producers};
use crate::{
    Error, Result,
    error::BlockError,
    stf::{
        BlockAttestations, BlockInput, BlockVote, BlockVotes, EpochShuffling, StfScratch,
        VoteTarget, process_attester_slashings,
    },
};

pub(crate) fn validate_body(body: &BodyOffsets) -> Result<()> {
    if !body.serialized().is_some_and(BeaconBlockBodyPqView::check_variant_fields) {
        return Err(Error::MalformedPqBody);
    }
    Ok(())
}

pub(crate) fn process_attestations(
    cfg: &SpecConfig,
    view: &mut StateWriterView,
    epoch: &EpochView,
    input: &BlockInput,
    parent_slot: Slot,
    scratch: &mut StfScratch,
    out: &mut BlockVotes,
) -> Result<u64> {
    let offsets = &input.body;
    let block_slot = input.header.slot;
    let proposer_index = input.proposer_index();
    let mut proposer_reward = 0;
    let active = &mut scratch.active;
    let body = offsets.serialized().expect("a PQ body is parsed whole");
    let claims = &mut scratch.stark;
    claims.begin(body);
    if let Some(section) = offsets.attester_slashings() {
        proposer_reward += process_attester_slashings(
            &mut *view,
            *epoch,
            cfg,
            section,
            &mut out.slashed,
            Some(claims),
        )?;
    }
    let block_statements = claims.statement_count();
    if let Some(section) = offsets.attestations() {
        let parent_slot = Some(parent_slot);
        let attestations =
            BlockAttestations::new(view, *epoch, block_slot, parent_slot, input.shuffling);
        proposer_reward += attestations.process_body(
            view,
            section,
            proposer_index,
            &mut out.votes,
            active,
            Some(claims),
        )?;
    }
    let proof = BeaconBlockBodyPqView::proof(body);
    if claims.statement_count() > block_statements {
        claims.push_proof(block_statements, proof);
    } else if !proof.is_empty() {
        return Err(input.invalid(BlockError::ProofWithoutAttestations));
    }

    Ok(proposer_reward)
}

pub(crate) fn attesting_indices(
    validators: &ValidatorsView,
    _tail: &StateTail,
    epoch: Epoch,
    out: &mut Vec<u32>,
) {
    validators.active_indices_into(epoch, out);
}

pub(crate) fn proposer_candidates(
    validators: &ValidatorsView,
    _tail: &StateTail,
    epoch: Epoch,
    out: &mut Vec<u32>,
) {
    validators.active_indices_into(epoch, out);
}

pub(crate) fn before_ptc_window(
    _view: &mut StateWriterView,
    _epoch: &mut EpochWriteView,
    _current: Epoch,
) {
}

pub(crate) fn after_ptc_window(
    view: &mut StateWriterView,
    epoch: &mut EpochWriteView,
    current: Epoch,
    lookahead: &EpochShuffling,
) {
    process_aggregation_window(view, epoch, current, lookahead);
}

pub(crate) fn initialize_tail(view: &mut StateWriterView, epoch: &mut EpochWriteView) {
    aggregation_committees::initialize_tail(view, epoch);
}

pub(crate) fn genesis_body_tail() -> &'static [u8] {
    &[]
}

pub(crate) fn initialize_genesis(state: &mut BeaconState, _spec: &SpecConfig) {
    aggregation_committees::initialize_genesis(state);
}

pub(super) fn check_vote(
    _head: &StateReadView,
    shuffling: &EpochShuffling,
    data: AttestationDataView,
    committee_index: usize,
    attester_index: usize,
    subnet: u64,
) -> std::result::Result<(usize, usize), &'static str> {
    let att_slot = data.slot();
    if committee_index >= shuffling.committees_per_slot {
        return Err("attestation committee index out of range");
    }
    if subnet !=
        compute_subnet_for_attestation(
            ForkName::Pq,
            shuffling.committees_per_slot as u64,
            att_slot,
            committee_index as u64,
        )
    {
        return Err("attestation wrong subnet");
    }
    let committee = shuffling.committee(att_slot, committee_index);
    let Some(committee_position) = committee.iter().position(|&v| v == attester_index as u32)
    else {
        return Err("attester not in committee");
    };
    let committee_len = committee.len();

    Ok((committee_position, committee_len))
}

impl BeaconStateTile {
    pub(super) fn record_pq_votes(&mut self, target: VoteTarget, indices: &[u32]) {
        let count = self.head_validator_count();
        self.fork_choice.record_or_defer_votes(target, indices, count, self.ticker.current_slot());
    }

    pub(super) fn record_pq_block_vote(&mut self, vote: &BlockVote, indices: &[u32], count: usize) {
        if self.fork_choice.is_consistent_vote(vote) {
            self.fork_choice.record_votes(&vote.target, indices, count);
        }
    }

    pub(super) fn defer_pq_aggregate(
        &mut self,
        aggregate: NewGossipMsg,
        producers: &mut Producers,
    ) {
        self.flush_aggregates(producers);
        self.flush_votes(producers);
        self.handle_gossip(aggregate.ssz, aggregate, false, producers);
    }
}
