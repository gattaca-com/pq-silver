use silver_beacon_state_data::{AGGREGATORS_PER_COMMITTEE, Slot};
use silver_common::{Nanos, ticker::SlotTicker};

mod arrivals;
use arrivals::ArrivalCurve;
pub(super) use arrivals::Forecast;

use super::{
    VerifiedVote,
    cost_model::{CostModel, MergeShape, Spread},
    deadline_tracker::DeadlineTracker,
    proof_targets::LeafKey,
};

/// What the aggregator learns from its own traffic: what a prover request
/// costs, and how long before its due time each proof is read.
#[derive(Default)]
pub(super) struct Stats {
    cost: CostModel,
    pub(super) rule: Option<Box<RuleHistory>>,
    /// Indexed by the aggregate proof's last local aggregator position.
    /// A reader can pull all positions at once, even when their due times
    /// differ.
    aggregate_proof_deadlines: [DeadlineTracker; AGGREGATORS_PER_COMMITTEE],
    block_proof_deadline: DeadlineTracker,
}

#[derive(Default)]
pub(super) struct RuleHistory {
    curves: [ArrivalCurve; AGGREGATORS_PER_COMMITTEE],
    pub spread: Spread,
}

impl RuleHistory {
    pub(super) fn vote(&mut self, vote: &VerifiedVote, position: u64, ticker: &SlotTicker) {
        let key = LeafKey::new(vote);
        self.curves[deadline_index(position)].vote(
            key,
            vote.committee_position,
            vote.committee_len,
            ticker.since_genesis(),
            ticker.slot_start(key.slot),
            ticker.slot_duration().as_secs_f64(),
        );
    }

    pub(super) fn forecast(
        &self,
        position: u64,
        key: LeafKey,
        now: Nanos,
        seen: usize,
        committee: usize,
    ) -> Forecast<'_> {
        self.curves[deadline_index(position)].forecast(key, now, seen, committee)
    }
}

impl Stats {
    pub(super) fn cost(&self) -> &CostModel {
        &self.cost
    }

    pub(super) fn aggregate_proof_deadline(&self, due: Nanos, last_position: u64) -> Nanos {
        self.aggregate_proof_deadlines[deadline_index(last_position)].deadline(due)
    }

    pub(super) fn block_proof_deadline(&self, due: Nanos) -> Nanos {
        self.block_proof_deadline.deadline(due)
    }

    pub(super) fn aggregate_proof_read(
        &mut self,
        slot: Slot,
        due: Nanos,
        last_position: u64,
        ticker: &SlotTicker,
    ) {
        let tracker = &mut self.aggregate_proof_deadlines[deadline_index(last_position)];
        tracker.record_read(due, ticker.since_genesis(), ticker.slot_start(slot));
        let early_read_ms = tracker.early_read().as_millis();
        silver_log::debug!(slot, last_position, early_read_ms, "aggregate proof read");
    }

    /// A read before the previous slot opens is a stray call.
    pub(super) fn block_proof_read(&mut self, block_slot: Slot, ticker: &SlotTicker) {
        let spec = ticker.slot_start(block_slot);
        let opens = ticker.slot_start(block_slot.saturating_sub(1));
        self.block_proof_deadline.record_read(spec, ticker.since_genesis(), opens);
    }

    /// Raises the margin for a request in flight for `elapsed` once it is
    /// past its plan. Returns whether the request is overdue.
    pub(super) fn overdue(&mut self, predicted: Nanos, elapsed: Nanos) -> bool {
        self.cost.overdue(predicted, elapsed)
    }

    /// An answer feeds the cost model only when it produced a proof.
    pub(super) fn record_answer(&mut self, shape: &MergeShape, round_trip: Nanos, proved: bool) {
        if proved {
            self.cost.record(shape, round_trip);
        }
    }
}

/// A position past the last uses the last tracker.
fn deadline_index(last_position: u64) -> usize {
    last_position.min(AGGREGATORS_PER_COMMITTEE as u64 - 1) as usize
}

#[cfg(test)]
mod tests;
