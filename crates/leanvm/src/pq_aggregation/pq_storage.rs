use rustc_hash::FxHashMap;
use silver_beacon_state_data::{B256, Slot};
use silver_common::{
    ChainCheckpoints, LeafKey, Nanos, POOL_SLOTS, PqMergeFailure, TCacheRead, TargetKey, routes,
    ticker::SlotTicker, typed,
};

use super::{
    VerifiedVote,
    attestation_root::{AttestationRoot, Candidate, WaitingVotes},
    claims::{ClaimCheck, Committee},
    merge_planner::{LostInput, Merge, MergeInputs, MergePlanner},
    proof_record::{ProofOutput, ProofRecord},
    proof_sources::ProofSources,
    proof_store::{ProofId, ProofStore},
    proof_targets::{AggregateTarget, ProofTargets},
    running_proof::{MergeProof, ProvedGroup},
    slot_aggregates::{AggregateInput, AggregateRefused},
    slot_votes::VoteRefused,
    stats::Stats,
};
use crate::Producers;

/// Why a bare block proof did not take its best aggregate.
pub(super) enum Unseeded {
    /// The aggregate's bytes left `PqInput`; its source slots are cleared.
    Lost,
    Unserved,
}

#[derive(Default)]
pub(super) struct PqStorage {
    /// The newest slot whose block imported.
    block_imported: Slot,
    roots: FxHashMap<(Slot, B256), AttestationRoot>,
    sources: ProofSources,
    proofs: ProofStore,
    targets: ProofTargets,
    claim_check: ClaimCheck,
}

impl PqStorage {
    pub(super) fn view<'a>(
        &'a self,
        stats: &'a Stats,
        now: Nanos,
        head: Option<ChainCheckpoints>,
    ) -> MergePlanner<'a> {
        MergePlanner {
            sources: &self.sources,
            proofs: &self.proofs,
            targets: &self.targets,
            stats,
            imported: self.block_imported,
            now,
            head,
        }
    }

    pub(super) fn block_wants_votes(&self, slot: Slot) -> bool {
        self.targets.block_wants_votes(slot)
    }

    pub(super) fn store_vote(&mut self, vote: &VerifiedVote) -> Result<(), VoteRefused> {
        self.sources.add_vote(vote, &mut self.proofs)
    }

    /// A vote whose root is not served yet waits with it. A served root hands
    /// the candidate back.
    pub(super) fn vote_for_root(
        &mut self,
        vote: &VerifiedVote,
        candidate: Candidate,
        stored_for_block: bool,
    ) -> Option<Candidate> {
        let root = self.roots.entry((vote.slot(), vote.data_root)).or_default();
        root.on_vote(vote, candidate, stored_for_block)
    }

    /// The committees waiting for the root, the first time it is served.
    pub(super) fn serve_root(
        &mut self,
        slot: Slot,
        root: B256,
    ) -> Option<FxHashMap<usize, WaitingVotes>> {
        self.roots.entry((slot, root)).or_default().serve()
    }

    pub(super) fn open_aggregate_proof(
        &mut self,
        key: LeafKey,
        committee: Committee,
        due: Nanos,
        last_position: u64,
    ) -> bool {
        self.targets.open_aggregate_proof(key, committee, due, last_position)
    }

    pub(super) fn store_aggregate(
        &mut self,
        input: AggregateInput<'_>,
    ) -> Result<(), AggregateRefused> {
        self.sources.add_aggregate(input, &mut self.proofs)
    }

    pub(super) fn bound_pins_to(&mut self, input_capacity: usize) {
        self.sources.bound_pins_to(input_capacity);
    }

    /// Clears the oldest source slots, and the votes waiting for roots in
    /// them, while their pins trail `newest` by more than the pin span.
    /// Returns how many slots it cleared.
    pub(super) fn bound_pin_span(&mut self, newest: u64) -> usize {
        let cleared = self.sources.bound_pin_span(newest, &mut self.proofs);
        if let Some(&last) = cleared.iter().max() {
            self.roots.retain(|(slot, _), _| *slot > last);
        }
        cleared.len()
    }

    /// Clears the source slots up to `slot`, whose bytes the ring reused.
    pub(super) fn drop_lost(&mut self, slot: Slot) {
        self.roots.retain(|(root_slot, _), _| *root_slot > slot);
        self.sources.clear_through(slot, &mut self.proofs);
    }

    pub(super) fn expiring_blocks(&self, floor: Slot) -> impl Iterator<Item = Slot> + '_ {
        self.targets.block_proofs().range(..=floor).map(|(&slot, _)| slot)
    }

    /// Returns the source floor: a block of `floor + 1` may still include
    /// the `POOL_SLOTS` slots below `floor`.
    pub(super) fn prune_before(&mut self, floor: Slot) -> Slot {
        let source_floor = floor.saturating_sub(POOL_SLOTS);
        self.roots.retain(|(slot, _), _| *slot >= floor);
        self.targets.prune_before(floor, &mut self.proofs);
        self.sources.prune_before(source_floor, &mut self.proofs);
        source_floor
    }

    pub(super) fn on_block_imported(&mut self, slot: Slot) {
        self.block_imported = self.block_imported.max(slot);
    }

    /// Returns whether the votes were marked.
    pub(super) fn include_on_chain(&mut self, slot: Slot, validators: &[u32]) -> bool {
        if slot >= self.block_imported {
            let imported = self.block_imported;
            silver_log::error!(slot, imported, "on-chain PQ attestation did not precede its block");
            return false;
        }
        self.sources.include_on_chain(slot, validators, &mut self.proofs);
        true
    }

    pub(super) fn has_block_proof(&self, slot: Slot) -> bool {
        self.targets.has_block_proof(slot)
    }

    pub(super) fn set_local_proposals(
        &mut self,
        slots: &[Slot],
        is_gloas: bool,
        ticker: &SlotTicker,
    ) {
        self.targets.set_local_proposals(slots, is_gloas, ticker);
    }

    pub(super) fn aggregate_proof(&self, key: &LeafKey) -> Option<&AggregateTarget> {
        self.targets.aggregate_proofs().get(key)
    }

    pub(super) fn next_bare_block_proof(&self, after: Option<Slot>) -> Option<Slot> {
        self.targets.next_bare_block_proof(after)
    }

    /// The block proof takes the stored aggregate as its proof once
    /// `output` serves it. An aggregate lost to the ring clears its source
    /// slots.
    pub(super) fn take_best_aggregate(
        &mut self,
        slot: Slot,
        id: ProofId,
        group: ProvedGroup,
        output: &mut ProofOutput,
        reader: &mut typed::Reader<routes::LeanVm>,
    ) -> Result<(usize, TCacheRead), Unseeded> {
        let Some(proof) = self.proofs.proof(id) else {
            silver_log::warn!(slot, "seeded aggregate lost to the PqInput ring");
            self.drop_lost(group.committee.slot());
            return Err(Unseeded::Lost);
        };
        let record = ProofRecord::block([&group].into_iter());
        let (read, _) = output.publish(reader, &record, proof).ok_or(Unseeded::Unserved)?;
        self.targets.take_best_aggregate(slot, id, group, &mut self.proofs);
        Ok((self.proofs.claims(id).len(), read))
    }

    /// The target's proof is gone from its ring: the target is bare again,
    /// with no failure counted.
    pub(super) fn reset_lost(&mut self, key: &TargetKey) {
        self.targets.reset_lost(key, &mut self.proofs);
    }

    pub(super) fn inputs<'a>(&'a self, merge: &Merge) -> Result<MergeInputs<'a>, LostInput> {
        merge.inputs(&self.proofs, &self.sources)
    }

    pub(super) fn report(&self, merge: &Merge, merge_id: u64, producers: &mut Producers) {
        merge.report(merge_id, &self.sources, producers);
    }

    /// Counts a merge that made no proof against its target.
    pub(super) fn fail(&mut self, key: &TargetKey, failure: PqMergeFailure) {
        let checked = self.targets.check(
            key,
            Err(failure),
            None,
            &self.proofs,
            &mut self.claim_check,
            |_, _| true,
        );
        debug_assert!(checked.is_err());
    }

    /// The merge's proof replaces the target's if it proves exactly the
    /// merge, and `output` serves it. The claims and the read of the served
    /// proof, or why the merge failed. An `output` that cannot serve it
    /// leaves the target as it was and counts no failure.
    pub(super) fn settle(
        &mut self,
        key: &TargetKey,
        proved: &MergeProof,
        merge: &Merge,
        output: &mut ProofOutput,
        reader: &mut typed::Reader<routes::LeanVm>,
    ) -> Result<(usize, TCacheRead), PqMergeFailure> {
        let sources = &self.sources;
        let running = merge.running_id();
        let groups = self.targets.check(
            key,
            Ok(proved),
            running,
            &self.proofs,
            &mut self.claim_check,
            |proofs, visit| merge.visit_members(proofs, sources, visit),
        )?;
        let Some(record) = ProofRecord::of(key, &groups) else {
            silver_log::error!(target = key.name(), "aggregate proof of several committees");
            return Err(PqMergeFailure::MalformedAnswer);
        };
        let (read, proof) =
            output.publish(reader, &record, &proved.proof).ok_or(PqMergeFailure::OutputFull)?;
        let claims = self.targets.apply(key, groups, &proved.claims, proof, &mut self.proofs);
        let id = self.targets.proof_id(key).expect("applied proof");
        self.proofs.record_made(id, merge.shape().output(claims).sized(proved.proof.len()));
        Ok((claims, read))
    }
}
