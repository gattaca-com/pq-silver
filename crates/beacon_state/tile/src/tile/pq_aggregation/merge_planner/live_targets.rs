use std::cmp::Reverse;

use flux::utils::ArrayVec;
use silver_beacon_state_data::Slot;
use silver_common::{Nanos, ssz_view::MAX_COMMITTEES_PER_SLOT_PQ};

use super::{
    super::{
        proof_store::MAX_BLOCK_PROOFS,
        proof_targets::{BlockTarget, TargetKey, pool},
        proved::{DATA_PER_SLOT, POOL_SLOTS},
    },
    MergePlanner,
    queue::PickQueue,
};

/// A rate-1 proof owes a merge at rate 2 before its read, so the reader
/// takes the small proof. The close takes no new vote, but a vote that
/// comes before it starts joins it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Close {
    /// Held to its latest start, for votes to join.
    Held,
    /// No vote can join, so waiting gains nothing.
    Now,
}

#[derive(Clone, Copy)]
pub(super) struct Live {
    deadline: Nanos,
    waiting: usize,
    key: TargetKey,
    /// Of one more input, so a later target's merge leaves room for it.
    latest_start: Nanos,
    has_proof: bool,
    merges: u32,
    close: Option<Close>,
}

// At most four retained duty slots with their leading groups.
pub(super) const MAX_LIVE: usize =
    POOL_SLOTS as usize * DATA_PER_SLOT * MAX_COMMITTEES_PER_SLOT_PQ + MAX_BLOCK_PROOFS;

/// One target's turn: what merges, and when its merge must end.
#[derive(Clone, Copy)]
pub(super) struct Window {
    pub waiting: usize,
    pub key: TargetKey,
    pub deadline: Nanos,
    /// The deadline, or the latest start of an earlier-deadline target.
    pub horizon: Nanos,
    pub has_proof: bool,
    pub merges: u32,
    pub close: Option<Close>,
}

/// The targets with a deadline ahead, the earliest first, with ties favoring
/// more waiting votes.
pub(super) struct LiveTargets<'s>(&'s [Live]);

impl<'s> LiveTargets<'s> {
    /// An aggregate proof waits while its head does not lead its slot. A
    /// block packs only `DATA_PER_SLOT` heads of a slot. The pick queue
    /// counts coverage here, and comes back for the pass.
    pub(super) fn fill(
        view: &MergePlanner<'_>,
        live: &'s mut ArrayVec<Live, MAX_LIVE>,
        pick: &mut PickQueue,
        one_shot: bool,
    ) -> Self {
        live.clear();
        let aggregate_proofs = (view.targets.aggregate_proofs().iter()).filter(|(key, target)| {
            if one_shot && target.proof.id.is_some() {
                return false;
            }
            view.sources.slot(key.slot).is_some_and(|entry| {
                entry.votes.leading().any(|data| *data == target.committee.data)
            })
        });
        let aggregate_proofs =
            aggregate_proofs.map(|(&target, _)| TargetKey::AggregateProof(target));
        let block_proofs =
            view.targets.block_proofs().keys().filter(|&&slot| view.is_live_block_proof(slot));
        let targets = aggregate_proofs.chain(block_proofs.map(|&slot| TargetKey::BlockProof(slot)));
        for key in targets {
            let (proof, deadline) = view.target(&key);
            if deadline > view.now && !proof.is_stopped() {
                let waiting = view.waiting(&key, pick);
                let (latest_start, has_proof) = (view.latest_start(&key), proof.id.is_some());
                let (merges, close) = (proof.merges(), view.close(&key));
                live.push(Live { deadline, waiting, key, latest_start, has_proof, merges, close });
            }
        }
        live.sort_unstable_by_key(|live| (live.deadline, Reverse(live.waiting), live.key));
        Self(live)
    }

    /// Targets with a waiting vote or a close owed. A merge ends before the
    /// latest start of each earlier target still ahead.
    pub(super) fn windows(&self, now: Nanos) -> impl Iterator<Item = Window> + '_ {
        let rows = self.0;
        rows.iter().filter(|live| live.waiting > 0 || live.close.is_some()).map(move |live| {
            let earlier = rows.iter().take_while(|earlier| earlier.deadline < live.deadline);
            let horizon = (earlier.map(|earlier| earlier.latest_start))
                .filter(|start| *start > now)
                .fold(live.deadline, Nanos::min);
            let Live { key, deadline, waiting, has_proof, merges, close, .. } = *live;
            Window { key, deadline, horizon, has_proof, merges, waiting, close }
        })
    }

    /// The clock opens the older slots of a block proof, and the votes of its
    /// newest slot. The earliest such time whose closed slots hold an input:
    /// among the live block proofs for older slots, among all for votes.
    pub(super) fn gate(&self, view: &MergePlanner<'_>) -> Option<Nanos> {
        let block_proofs = self.0.iter().filter_map(|live| match live.key {
            TargetKey::BlockProof(slot) => Some((slot, view.block(slot))),
            TargetKey::AggregateProof(_) => None,
        });
        let holds = |slot| {
            view.sources
                .slot(slot)
                .is_some_and(|entry| !entry.aggregates.is_empty() || !entry.votes.is_empty())
        };
        let behind_the_gate = |(slot, block): &(Slot, &BlockTarget)| {
            let opens = *block.input_slots(*slot, view.now, view.imported).start();
            (*pool(*slot).start()..opens).any(holds)
        };
        let older = block_proofs.filter(behind_the_gate).map(|(_, block)| block.older_open);
        let votes = (view.targets.block_proofs().iter())
            .filter(|(slot, block)| {
                view.now < block.votes_open &&
                    view.sources
                        .slot(*pool(**slot).end())
                        .is_some_and(|entry| !entry.votes.is_empty())
            })
            .map(|(_, block)| block.votes_open);
        older.chain(votes).min()
    }
}
