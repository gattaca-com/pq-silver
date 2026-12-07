use std::mem;

use flux::spine::SpineProducers;
use silver_common::{Nanos, PqEvent};

#[cfg(test)]
use super::Merge;
use super::{
    super::{pq_storage::PqStorage, prover_client::Draft, stats::Stats},
    MergePolicy, Scratch, Sent,
};
use crate::tile::Producers;

/// The merge a pass that may not hold would send.
#[cfg(test)]
pub(crate) struct NextMerge {
    pub planned: Nanos,
    pub latest_start: Nanos,
}

#[derive(Default)]
pub(in super::super) struct Planner {
    policy: MergePolicy,
    /// An event or an answer came since the last pass.
    due: bool,
    /// When a pass runs if no event runs it first. It survives events while
    /// the prover is busy, so a held merge is not lost.
    wake: Option<Nanos>,
    scratch: Box<Scratch>,
}

impl Planner {
    pub(in super::super) fn new(policy: MergePolicy) -> Self {
        Self { policy, ..Self::default() }
    }

    pub(in super::super) fn use_rate_2_only(&mut self) {
        self.policy.rate_1_from_mu = None;
    }

    pub(in super::super) fn mark(&mut self) {
        self.due = true;
    }

    /// Whether a pass runs now. Clears the mark, and the wake if it is due.
    pub(in super::super) fn take_due(&mut self, now: Nanos) -> bool {
        if self.wake.is_some_and(|at| now >= at) {
            self.wake = None;
            self.due = true;
        }
        mem::take(&mut self.due)
    }

    /// Each bare live block proof takes its best aggregate, even while the
    /// prover is busy, after the due local aggregates join the sources. Brings
    /// the wake forward to the next gate or due.
    pub(in super::super) fn seed(
        &mut self,
        storage: &mut PqStorage,
        stats: &Stats,
        now: Nanos,
        producers: &mut Producers,
    ) {
        if let Some(due) = storage.offer_due_aggregates(now) {
            self.wake_by(due);
        }
        let mut after = None;
        while let Some(slot) = storage.next_bare_block_proof(after) {
            after = Some(slot);
            let view = storage.view(stats, now);
            let Some(best) = view.best_aggregate(slot) else { continue };
            let (id, group, arrival) = (best.proof, best.group, best.arrival);
            storage.take_best_aggregate(slot, id, group);
            producers.produce(PqEvent::AggregateTaken { block_slot: slot, arrival });
        }
        if let Some(gate) = storage.view(stats, now).best_aggregate_gate() {
            self.wake_by(gate);
        }
    }

    fn wake_by(&mut self, at: Nanos) {
        self.wake = Some(self.wake.map_or(at, |held| held.min(at)));
    }

    #[cfg(test)]
    pub(in super::super) fn next_merge(
        &self,
        storage: &PqStorage,
        stats: &Stats,
        now: Nanos,
    ) -> Option<NextMerge> {
        let mut merge = Merge::default();
        let view = storage.view(stats, now);
        let pass = view.plan_next_merge(self.policy, false, &mut Box::default(), &mut merge);
        let planned = stats.cost().planned(merge.shape());
        let latest_start = pass.sent?.horizon.saturating_sub(self.policy.fit.of(planned));
        Some(NextMerge { planned, latest_start })
    }

    /// One pass. Its wake replaces the held one.
    pub(in super::super) fn plan(
        &mut self,
        storage: &PqStorage,
        stats: &Stats,
        now: Nanos,
        draft: Draft<'_>,
    ) -> Option<Sent> {
        let view = storage.view(stats, now);
        let pass = view.plan_next_merge(self.policy, draft.idle, &mut self.scratch, draft.merge);
        self.wake = pass.wake;
        pass.sent
    }
}
