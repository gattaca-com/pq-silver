use std::mem;

use flux::spine::SpineProducers;
use silver_common::{ChainCheckpoints, Nanos, PqEvent, PqProof, TargetKey, routes, typed};

use super::{
    super::{
        pq_storage::{PqStorage, Unseeded},
        proof_record::ProofOutput,
        stats::Stats,
    },
    Merge, MergePolicy, Scratch, Sent,
};
use crate::Producers;

/// The merge the next pass plans, and until when it holds it.
#[cfg(test)]
pub(crate) struct NextMerge {
    pub planned: Nanos,
    pub held_until: Option<Nanos>,
}

#[derive(Default)]
pub(in super::super) struct Planner {
    policy: MergePolicy,
    /// An event or an answer came since the last pass.
    due: bool,
    /// When a pass runs if no event runs it first. It survives events, so a
    /// held merge is not lost.
    wake: Option<Nanos>,
    scratch: Box<Scratch>,
    /// Local blocks build on the head chain.
    head: Option<ChainCheckpoints>,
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

    pub(in super::super) fn set_head_checkpoints(&mut self, head: Option<ChainCheckpoints>) {
        if self.head != head {
            self.head = head;
            self.mark();
        }
    }

    /// A pass runs by `at` at the latest.
    pub(in super::super) fn wake_by(&mut self, at: Nanos) {
        self.wake = Some(self.wake.map_or(at, |held| held.min(at)));
    }

    /// Whether a pass runs now. Clears the mark, and the wake if it is due.
    pub(in super::super) fn take_due(&mut self, now: Nanos) -> bool {
        if self.wake.is_some_and(|at| now >= at) {
            self.wake = None;
            self.due = true;
        }
        mem::take(&mut self.due)
    }

    /// Each bare live block proof takes its best aggregate, which `output`
    /// serves. Brings the wake forward to the next gate. A seed lost to the
    /// ring marks a pass, as the next best may still serve.
    pub(in super::super) fn seed(
        &mut self,
        storage: &mut PqStorage,
        stats: &Stats,
        now: Nanos,
        output: &mut ProofOutput,
        reader: &mut typed::Reader<routes::LeanVm>,
        producers: &mut Producers,
    ) {
        let mut after = None;
        while let Some(slot) = storage.next_bare_block_proof(after) {
            after = Some(slot);
            let view = storage.view(stats, now, self.head);
            let Some(best) = view.best_aggregate(slot) else { continue };
            let (id, group, arrival) = (best.proof, best.group, best.arrival);
            let (claims, read) = match storage.take_best_aggregate(slot, id, group, output, reader)
            {
                Ok(served) => served,
                Err(Unseeded::Lost) => {
                    self.mark();
                    continue;
                }
                Err(Unseeded::Unserved) => continue,
            };
            producers.produce(PqEvent::AggregateTaken { block_slot: slot, arrival });
            let target = TargetKey::BlockProof(slot);
            producers.produce(PqProof { target, claims: claims as u32, read });
        }
        if let Some(gate) = storage.view(stats, now, self.head).best_aggregate_gate() {
            self.wake = Some(self.wake.map_or(gate, |held| held.min(gate)));
        }
    }

    #[cfg(test)]
    pub(in super::super) fn next_merge(
        &self,
        storage: &PqStorage,
        stats: &Stats,
        now: Nanos,
    ) -> Option<NextMerge> {
        let mut merge = Merge::default();
        let view = storage.view(stats, now, self.head);
        let pass = view.plan_next_merge(self.policy, &mut Box::default(), &mut merge);
        if merge.is_empty() {
            return None;
        }
        let planned = stats.cost().planned(merge.shape());
        let held_until = if pass.sent.is_some() { None } else { pass.wake };
        Some(NextMerge { planned, held_until })
    }

    /// When the next pass is due, since genesis: at once after an event.
    pub(in super::super) fn next_pass(&self) -> Option<Nanos> {
        if self.due { Some(Nanos::ZERO) } else { self.wake }
    }

    /// One pass. Its wake replaces the held one.
    pub(in super::super) fn plan(
        &mut self,
        storage: &PqStorage,
        stats: &Stats,
        now: Nanos,
        draft: &mut Merge,
    ) -> Option<Sent> {
        let view = storage.view(stats, now, self.head);
        let pass = view.plan_next_merge(self.policy, &mut self.scratch, draft);
        self.wake = pass.wake;
        pass.sent
    }
}
