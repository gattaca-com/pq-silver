use flux::utils::ArrayVec;
use silver_beacon_state_data::Slot;
use silver_common::Nanos;

pub use self::policy::{Growth, MergePolicy, MergeStart, Percent, Rate, RateSchedule};
use self::{
    budget::{Budget, Outcome},
    live_targets::{Live, LiveTargets, MAX_LIVE, Window},
    pick::NamedData,
    queue::PickQueue,
};
pub(super) use self::{pick::Merge, planner::Planner};
use super::{
    bits::Bits,
    cost_model::ChildProof,
    proof_sources::ProofSources,
    proof_store::ProofStore,
    proof_targets::{AggregateTarget, BlockTarget, LeafKey, ProofTargets, TargetKey, pool},
    running_proof::RunningProof,
    slot_aggregates::StoredAggregate,
    slot_votes::VoteGroup,
    stats::Stats,
};
use crate::tile::IDLE_WAKE;

mod budget;
mod live_targets;
mod pick;
mod planner;
mod policy;
mod queue;

/// The slot clock counts whole milliseconds.
const TICK: Nanos = Nanos::from_millis(1);

/// The tile loop may wake late because it parks for up to `IDLE_WAKE`.
/// A held merge starts early to allow for the park and clock rounding.
const WAKE_SLACK: Nanos = Nanos(IDLE_WAKE.as_nanos() as u64 + TICK.0);

pub(super) struct Sent {
    pub key: TargetKey,
    pub new_votes: usize,
    pub groups: usize,
    pub horizon: Nanos,
    pub deadline: Nanos,
    pub predicted: Nanos,
}

pub(super) struct Pass {
    pub sent: Option<Sent>,
    /// When the planner must run again if no event runs it first.
    pub wake: Option<Nanos>,
}

#[derive(Default)]
pub(super) struct Scratch {
    live: ArrayVec<Live, MAX_LIVE>,
    pick: PickQueue,
}

/// A pass decides which target merges next and what its merge takes.
/// It borrows what it reads and keeps nothing.
pub(super) struct MergePlanner<'a> {
    pub sources: &'a ProofSources,
    pub proofs: &'a ProofStore,
    pub targets: &'a ProofTargets,
    pub stats: &'a Stats,
    /// The newest slot whose block imported.
    pub imported: Slot,
    pub now: Nanos,
    pub policy: MergePolicy,
}

impl MergePlanner<'_> {
    /// A live block proof without a proof takes its best eligible
    /// aggregate as its proof, with no request: the highest rank, then the
    /// older slot, then the earlier arrival.
    pub(super) fn best_aggregate(&self, slot: Slot) -> Option<&StoredAggregate> {
        if !self.is_live_block_proof(slot) {
            return None;
        }
        let rank = |stored: &StoredAggregate| {
            stored.rank(stored.useful.count_outside(&Bits::default()), self.stats.cost())
        };
        let order = |left: &&StoredAggregate, right: &&StoredAggregate| {
            (rank(left).total_cmp(&rank(right)))
                .then(right.group.committee.slot().cmp(&left.group.committee.slot()))
                .then(right.arrival.cmp(&left.arrival))
        };
        self.block_aggregates(slot)
            .map(|(_, row)| row)
            .filter(|stored| stored.useful != Bits::default())
            .max_by(order)
    }

    pub(super) fn best_aggregate_gate(&self) -> Option<Nanos> {
        let mut wake = None;
        for (slot, block) in self.targets.bare_block_proofs() {
            if block.votes_open > self.now {
                Self::wake(&mut wake, block.votes_open);
            }
            if block.input_slots(slot, self.now, self.imported).start() != pool(slot).start() {
                Self::wake(&mut wake, block.older_open);
            }
        }
        wake
    }

    /// The planner picks the target with the earliest deadline and a
    /// waiting vote, and plans a merge to end by its horizon. A held merge
    /// keeps the lane: the pass returns, and no later target is tried before
    /// the wake.
    pub(super) fn plan_next_merge(
        &self,
        idle: bool,
        scratch: &mut Scratch,
        merge: &mut Merge,
    ) -> Pass {
        let (live, queue) = LiveTargets::fill(self, scratch);
        let mut wake = None;
        if let Some(gate) = live.gate(self) {
            Self::wake(&mut wake, gate);
        }
        for window in live.windows(self.now) {
            let budget = self.budget(window, idle);
            self.pick(&budget, queue, merge);
            match budget.outcome(merge) {
                Outcome::Skip { retry } => {
                    if let Some(at) = retry {
                        Self::wake(&mut wake, at);
                    }
                }
                Outcome::Wait(at) => {
                    Self::wake(&mut wake, at);
                    return Pass { sent: None, wake };
                }
                Outcome::Send(sent) => return Pass { sent: Some(sent), wake },
            }
        }
        Pass { sent: None, wake }
    }

    /// The only reader of the policy.
    fn budget(&self, window: Window, idle: bool) -> Budget<'_> {
        Budget::new(window, idle, self.now, self.stats.cost(), self.policy)
    }

    /// A block proof is live from its first aggregate of the newest slot
    /// it may include, or once a stored vote of that slot is eligible.
    fn is_live_block_proof(&self, slot: Slot) -> bool {
        let newest = *pool(slot).end();
        self.sources.slot(newest).is_some_and(|entry| {
            !entry.aggregates.is_empty() ||
                (self.now >= self.block(slot).votes_open && !entry.votes.is_empty())
        })
    }

    fn block(&self, slot: Slot) -> &BlockTarget {
        &self.targets.block_proofs()[&slot]
    }

    fn aggregate_proof(&self, key: &LeafKey) -> &AggregateTarget {
        &self.targets.aggregate_proofs()[key]
    }

    fn target(&self, key: &TargetKey) -> (&RunningProof, Nanos) {
        match key {
            TargetKey::AggregateProof(target) => {
                let target = self.aggregate_proof(target);
                (
                    &target.proof,
                    self.stats.aggregate_proof_deadline(target.due, target.last_position),
                )
            }
            TargetKey::BlockProof(slot) => {
                let block = self.block(*slot);
                (&block.proof, self.stats.block_proof_deadline(block.due))
            }
        }
    }

    fn block_aggregates(&self, slot: Slot) -> impl Iterator<Item = (usize, &StoredAggregate)> {
        self.block(slot)
            .input_slots(slot, self.now, self.imported)
            .filter_map(|input| self.sources.slot(input))
            .flat_map(|entry| entry.aggregates.indexed())
    }

    /// The heads block `slot` can name in its open vote slots. A proof never
    /// drops a head, so these are the heads it names, then the leading heads
    /// of each slot, the oldest slot first, while the data cap admits them.
    ///
    /// A leading head whose votes are all on chain keeps its place. A head
    /// outside the lead then waits, though the proof has room for it.
    fn block_heads(&self, slot: Slot) -> NamedData {
        let block = self.block(slot);
        let slots = block.vote_slots(slot, self.now, self.imported);
        let mut named = NamedData::of(&block.proof);
        for slot in slots {
            let Some(entry) = self.sources.slot(slot) else { continue };
            for data in entry.votes.leading() {
                if named.admits(data) {
                    named.add(data);
                }
            }
        }
        named
    }

    fn block_vote_groups(&self, slot: Slot) -> impl Iterator<Item = VoteGroup<'_>> {
        let slots = move || self.block(slot).vote_slots(slot, self.now, self.imported);
        let heads = self.block_heads(slot).into_heads();
        heads.filter(move |(slot, _)| slots().any(|open| open == *slot)).flat_map(|(slot, data)| {
            self.sources
                .slot(slot)
                .into_iter()
                .flat_map(move |entry| entry.votes.head_groups(&data))
        })
    }

    /// Votes `key` may merge at `now` that are neither in its proof nor on
    /// chain.
    fn waiting(&self, key: &TargetKey, coverage: &mut PickQueue) -> usize {
        match key {
            TargetKey::AggregateProof(target) => {
                let aggregate_proof = self.aggregate_proof(target);
                self.sources.slot(target.slot).map_or(0, |entry| aggregate_proof.waiting(entry))
            }
            TargetKey::BlockProof(slot) => {
                let (aggregates, votes) =
                    (self.block_aggregates(*slot), self.block_vote_groups(*slot));
                let proof = &self.block(*slot).proof;
                coverage.new_votes(aggregates.map(|(_, row)| row), votes, proof, self.sources)
            }
        }
    }

    /// The latest time a merge of one more input into `key` may start and
    /// still end by the deadline.
    fn latest_start(&self, key: &TargetKey) -> Nanos {
        let (proof, deadline) = self.target(key);
        let running = proof.id.map(|id| ChildProof::of(self.proofs.len(id)));
        deadline.saturating_sub(self.stats.cost().planned(&key.one_input_merge(running)))
    }

    /// Makes the planner run again by the first millisecond at or after `at`.
    fn wake(wake: &mut Option<Nanos>, at: Nanos) {
        let at = Nanos(at.0.next_multiple_of(TICK.0));
        *wake = Some(wake.map_or(at, |held| held.min(at)));
    }
}

#[cfg(test)]
mod tests;
