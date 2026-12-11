use std::{
    collections::{BTreeMap, hash_map::Entry},
    ops::{Bound, RangeInclusive},
};

use rustc_hash::FxHashMap;
use silver_beacon_state_data::{AGGREGATORS_PER_COMMITTEE, Slot};
use silver_common::{
    AcquiredRange, LeafKey, Nanos, PqAggregationCounters, PqMergeFailure, TargetKey, pool,
    ticker::{BASIS_POINTS, SlotTicker, attestation_due_bps},
};

use super::{
    claims::{Claim, ClaimCheck, Committee},
    proof_sources::SourceSlot,
    proof_store::{MAX_AGGREGATE_PROOFS, ProofId, ProofStore},
    running_proof::{MergeProof, ProvedGroup, ProvedGroups, RunningProof, VisitMember},
};

/// The proof of one local aggregator duty: the votes of one committee for
/// one attestation data.
pub(super) struct AggregateTarget {
    pub committee: Committee,
    pub due: Nanos,
    /// The last place a local aggregator of the committee holds.
    /// This position selects the deadline tracker.
    pub last_position: u64,
    pub proof: RunningProof,
}

impl AggregateTarget {
    /// Votes of `group` neither in the proof nor on chain.
    pub(super) fn waiting(&self, entry: &SourceSlot) -> usize {
        let covered = self.proof.covered(&self.committee);
        entry
            .votes
            .group(&self.committee)
            .map_or(0, |group| group.waiting(&covered, &entry.on_chain).count())
    }

    /// No vote of the committee can join the proof.
    pub(super) fn covers_committee(&self) -> bool {
        self.proof.groups().any(|group| {
            group.committee == self.committee && group.positions.count() == group.committee_len
        })
    }
}

/// The proof for a local proposal: stored aggregates and votes of the
/// `POOL_SLOTS` attestation slots its block may include.
pub(super) struct BlockTarget {
    pub due: Nanos,
    /// The attestation due time of the slot before. From then, that slot's
    /// block no longer takes the older slots' votes.
    pub older_open: Nanos,
    /// The last aggregate of the newest slot is due. Before it, aggregates
    /// are about to bring that slot's votes.
    pub votes_open: Nanos,
    pub proof: RunningProof,
}

impl BlockTarget {
    /// The attestation slots block `slot` may take at `now`. The older ones
    /// wait until block `slot − 1` imports or its attestations are due.
    pub(super) fn input_slots(
        &self,
        slot: Slot,
        now: Nanos,
        imported: Slot,
    ) -> RangeInclusive<Slot> {
        let (oldest, newest) = pool(slot).into_inner();
        let open = imported + 1 >= slot || now >= self.older_open;
        (if open { oldest } else { newest })..=newest
    }

    /// The newest input slot waits for its last aggregate to be due.
    pub(super) fn vote_slots(
        &self,
        slot: Slot,
        now: Nanos,
        imported: Slot,
    ) -> impl Iterator<Item = Slot> {
        let slots = self.input_slots(slot, now, imported);
        let (newest, open) = (*slots.end(), now >= self.votes_open);
        slots.filter(move |&input| open || input < newest)
    }
}

/// Owns the running proofs for local aggregator duties and block proposals.
/// Only the methods here change them.
#[derive(Default)]
pub(super) struct ProofTargets {
    aggregate_proofs: FxHashMap<LeafKey, AggregateTarget>,
    proved_aggregates: usize,
    /// By block slot.
    block_proofs: BTreeMap<Slot, BlockTarget>,
}

impl ProofTargets {
    pub(super) fn aggregate_proofs(&self) -> &FxHashMap<LeafKey, AggregateTarget> {
        &self.aggregate_proofs
    }

    pub(super) fn block_proofs(&self) -> &BTreeMap<Slot, BlockTarget> {
        &self.block_proofs
    }

    pub(super) fn bare_block_proofs(&self) -> impl Iterator<Item = (Slot, &BlockTarget)> {
        self.block_proofs
            .iter()
            .filter_map(|(&slot, block)| block.proof.id.is_none().then_some((slot, block)))
    }

    pub(super) fn next_bare_block_proof(&self, after: Option<Slot>) -> Option<Slot> {
        let lower = after.map_or(Bound::Unbounded, Bound::Excluded);
        self.block_proofs
            .range((lower, Bound::Unbounded))
            .find_map(|(&slot, target)| target.proof.id.is_none().then_some(slot))
    }

    /// Returns whether the target is new.
    pub(super) fn open_aggregate_proof(
        &mut self,
        key: LeafKey,
        committee: Committee,
        due: Nanos,
        last_position: u64,
    ) -> bool {
        let Entry::Vacant(entry) = self.aggregate_proofs.entry(key) else { return false };
        entry.insert(AggregateTarget { committee, due, last_position, proof: Default::default() });
        true
    }

    pub(super) fn has_block_proof(&self, slot: Slot) -> bool {
        self.block_proofs.contains_key(&slot)
    }

    /// `slots` are coming block slots a local validator proposes. A slot no
    /// longer among them keeps its target until it is pruned.
    pub(super) fn set_local_proposals(
        &mut self,
        slots: &[Slot],
        is_gloas: bool,
        ticker: &SlotTicker,
    ) {
        let slot_ms = ticker.slot_duration().as_millis() as u64;
        let attestation_due =
            Nanos::from_millis(slot_ms * attestation_due_bps(is_gloas) / BASIS_POINTS);
        let last_aggregator = AGGREGATORS_PER_COMMITTEE as u64 - 1;
        for &slot in slots {
            self.block_proofs.entry(slot).or_insert_with(|| {
                let older_open = ticker.slot_start(slot.saturating_sub(1)) + attestation_due;
                let votes_open = ticker.pq_aggregate_due(*pool(slot).end(), last_aggregator);
                let due = ticker.slot_start(slot);
                BlockTarget { due, older_open, votes_open, proof: RunningProof::default() }
            });
        }
    }

    pub(super) fn block_wants_votes(&self, slot: Slot) -> bool {
        self.block_proofs.keys().any(|&block| pool(block).contains(&slot))
    }

    /// Keeps aggregate proofs from `floor` and block proofs after it.
    pub(super) fn prune_before(&mut self, floor: Slot, proofs: &mut ProofStore) {
        self.aggregate_proofs.retain(|key, target| {
            if key.slot >= floor {
                return true;
            }
            if let Some(id) = target.proof.id {
                proofs.release(id);
                self.proved_aggregates -= 1;
            }
            false
        });
        self.block_proofs.retain(|&slot, block| {
            if slot > floor {
                return true;
            }
            if let Some(id) = block.proof.id {
                proofs.release(id);
            }
            false
        });
    }

    pub(super) fn take_best_aggregate(
        &mut self,
        slot: Slot,
        id: ProofId,
        group: ProvedGroup,
        proofs: &mut ProofStore,
    ) {
        PqAggregationCounters::PqMergedClaims.set(proofs.claims(id).len() as u64);
        if let Some(block) = self.block_proofs.get_mut(&slot) {
            block.proof.take_aggregate(id, group, proofs);
        }
    }

    pub(super) fn reset_lost(&mut self, key: &TargetKey, proofs: &mut ProofStore) {
        let Some(proof) = self.running_proof(key) else { return };
        let had_proof = proof.reset(proofs);
        if had_proof && matches!(key, TargetKey::AggregateProof(_)) {
            self.proved_aggregates -= 1;
        }
    }

    fn running_proof(&mut self, key: &TargetKey) -> Option<&mut RunningProof> {
        match key {
            TargetKey::AggregateProof(target) => {
                self.aggregate_proofs.get_mut(target).map(|target| &mut target.proof)
            }
            TargetKey::BlockProof(slot) => {
                self.block_proofs.get_mut(slot).map(|block| &mut block.proof)
            }
        }
    }

    /// The groups the target's proof holds if `proved` proves exactly the
    /// merge into `running`, or why the merge failed.
    pub(super) fn check(
        &mut self,
        key: &TargetKey,
        proved: Result<&MergeProof, PqMergeFailure>,
        running: Option<ProofId>,
        proofs: &ProofStore,
        check: &mut ClaimCheck,
        visit: impl Fn(&ProofStore, &mut VisitMember<'_>) -> bool,
    ) -> Result<ProvedGroups, PqMergeFailure> {
        let allow_new = match key {
            TargetKey::AggregateProof(_) => self.proved_aggregates < MAX_AGGREGATE_PROOFS,
            TargetKey::BlockProof(_) => true,
        };
        let proof = self.running_proof(key).ok_or(PqMergeFailure::TargetPruned)?;
        let checked = proof.check(proved, running, proofs, allow_new, check, visit);
        if let Err(failure) = checked {
            let (slot, target, reason) = (key.slot(), key.name(), failure.reason());
            silver_log::warn!(slot, target, reason, "merge failed");
            if proof.is_stopped() {
                silver_log::warn!(slot, target, "target stopped after repeated failures");
            }
        }
        checked
    }

    /// Takes the proof `check` accepted. Returns the claims it holds.
    pub(super) fn apply(
        &mut self,
        key: &TargetKey,
        groups: ProvedGroups,
        claims: &[Claim],
        proof: AcquiredRange,
        proofs: &mut ProofStore,
    ) -> usize {
        let target = self.running_proof(key).expect("checked target");
        let bare = target.id.is_none();
        target.apply(groups, claims, proof, proofs);
        match key {
            TargetKey::AggregateProof(_) => self.proved_aggregates += usize::from(bare),
            TargetKey::BlockProof(_) => {
                PqAggregationCounters::PqMergedClaims.set(claims.len() as u64)
            }
        }
        claims.len()
    }

    pub(super) fn proof_id(&self, key: &TargetKey) -> Option<ProofId> {
        match key {
            TargetKey::AggregateProof(target) => self.aggregate_proofs.get(target)?.proof.id,
            TargetKey::BlockProof(slot) => self.block_proofs.get(slot)?.proof.id,
        }
    }
}
