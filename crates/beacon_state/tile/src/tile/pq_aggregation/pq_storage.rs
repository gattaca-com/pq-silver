use rustc_hash::FxHashMap;
use silver_beacon_state_data::{B256, Slot};
use silver_common::{
    LeanVmReq, Nanos, TCacheProducer, TProducer, leanvm::ProofBody, ticker::SlotTicker,
};

use super::{
    Claim, VerifiedVote,
    attestation_root::{AttestationRoot, Candidate, WaitingVotes},
    claims::{ClaimCheck, Committee},
    merge_planner::{Merge, MergePlanner},
    proof_sources::ProofSources,
    proof_store::{ProofId, ProofStore},
    proof_targets::{AggregateTarget, LeafKey, ProofTargets, TargetKey},
    proved::POOL_SLOTS,
    running_proof::{ProvedAggregate, ProvedGroup},
    slot_aggregates::AggregateRefused,
    slot_votes::VoteRefused,
    stats::Stats,
};
use crate::tile::Producers;

#[derive(Default)]
pub(super) struct PqStorage {
    /// The newest slot whose block imported.
    block_imported: Slot,
    roots: FxHashMap<(Slot, B256), AttestationRoot>,
    /// Every attestation root counts as served, for a node with no validator
    /// client to serve one.
    serve_all: bool,
    sources: ProofSources,
    proofs: ProofStore,
    targets: ProofTargets,
    claim_check: ClaimCheck,
}

impl PqStorage {
    pub(super) fn view<'a>(&'a self, stats: &'a Stats, now: Nanos) -> MergePlanner<'a> {
        MergePlanner {
            sources: &self.sources,
            proofs: &self.proofs,
            targets: &self.targets,
            stats,
            imported: self.block_imported,
            now,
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
        let serve_all = self.serve_all;
        let root = self.roots.entry((vote.slot(), vote.data_root)).or_insert_with(|| {
            if serve_all { AttestationRoot::Served } else { AttestationRoot::default() }
        });
        root.on_vote(vote, candidate, stored_for_block)
    }

    pub(super) fn serve_all_roots(&mut self) {
        self.serve_all = true;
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
        attestation: &[u8],
        attesters: &[u32],
        claims: &[Claim],
        proof: &[u8],
    ) -> Result<u64, AggregateRefused> {
        self.sources.add_aggregate(attestation, attesters, claims, proof, &mut self.proofs)
    }

    pub(super) fn expiring_blocks(&self, floor: Slot) -> impl Iterator<Item = Slot> + '_ {
        self.targets.block_proofs().range(..=floor).map(|(&slot, _)| slot)
    }

    pub(super) fn prune_before(&mut self, floor: Slot) {
        self.roots.retain(|(slot, _), _| *slot >= floor);
        self.targets.prune_before(floor, &mut self.proofs);
        self.sources.prune_before(floor.saturating_sub(POOL_SLOTS), &mut self.proofs);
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

    /// The target and the claims its proof holds.
    pub(super) fn aggregate_proof(&self, key: &LeafKey) -> Option<(&AggregateTarget, usize)> {
        let target = self.targets.aggregate_proofs().get(key)?;
        let claims = target.proof.id.map_or(0, |id| self.proofs.claims(id).len());
        Some((target, claims))
    }

    pub(super) fn served_aggregate<'a>(
        &'a self,
        target: &'a AggregateTarget,
    ) -> Option<ProvedAggregate<'a>> {
        target.proof.aggregate(&self.proofs)
    }

    pub(super) fn block_claims(&self, block_slot: Slot) -> usize {
        self.targets.block_claims(block_slot, &self.proofs)
    }

    pub(super) fn block_proof(&self, slot: Slot) -> Option<(Vec<Vec<u8>>, &[u8])> {
        self.targets.block_proof(slot, &self.proofs)
    }

    pub(super) fn next_bare_block_proof(&self, after: Option<Slot>) -> Option<Slot> {
        self.targets.next_bare_block_proof(after)
    }

    pub(super) fn take_best_aggregate(&mut self, slot: Slot, id: ProofId, group: ProvedGroup) {
        self.targets.take_best_aggregate(slot, id, group, &mut self.proofs);
    }

    /// `None` while the tcache is full.
    pub(super) fn write_request(
        &self,
        merge: &Merge,
        request_id: u64,
        tcache: &mut TProducer,
    ) -> Option<LeanVmReq> {
        let body = tcache.write_with(merge.shape().request_bytes, |out| {
            merge.write(out, &self.proofs, &self.sources)
        })?;
        Some(merge.request(request_id, body, &self.proofs))
    }

    pub(super) fn report(&self, merge: &Merge, request_id: u64, producers: &mut Producers) {
        merge.report(request_id, &self.sources, producers);
    }

    /// Holds the proofs of `merge` while it is in flight.
    pub(super) fn pin(&mut self, merge: &Merge) {
        for id in merge.proof_ids() {
            self.proofs.share(id);
        }
    }

    /// Releases what `pin` held. The claims of the target's proof, or why the
    /// merge failed.
    pub(super) fn settle(
        &mut self,
        key: &TargetKey,
        response: Result<ProofBody<'_>, &'static str>,
        merge: &Merge,
    ) -> Result<usize, &'static str> {
        let sources = &self.sources;
        let finished = self.targets.settle(
            key,
            response,
            merge.running_id(),
            &mut self.proofs,
            &mut self.claim_check,
            |proofs, visit| merge.visit_members(proofs, sources, visit),
        );
        if let Ok(claims) = finished &&
            let Some(id) = self.targets.proof_id(key)
        {
            self.proofs.record_made(id, merge.shape().output(claims));
        }
        for id in merge.proof_ids() {
            self.proofs.release(id);
        }
        finished
    }
}
