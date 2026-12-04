use rustc_hash::FxHashMap;
use silver_beacon_state_data::{AGGREGATORS_PER_COMMITTEE, Slot};
use silver_common::{IngestionTime, SlotSubnets};

const _: () = assert!(SlotSubnets::POSITIONS_PER_SUBNET == AGGREGATORS_PER_COMMITTEE as u64);

#[derive(Default)]
struct Aggregating {
    subnets: u64,
    positions: u64,
}

/// A local aggregator's duty on `subnet`, as its subscription stated it.
pub(super) struct SubscribedDuty {
    pub(super) slot: Slot,
    pub(super) subnet: u64,
    pub(super) known: IngestionTime,
}

/// The attestation subnets a local validator aggregates on, per slot.
#[derive(Default)]
pub(super) struct AggregatorSubnets {
    by_slot: FxHashMap<Slot, Aggregating>,
    /// A committee is known only once its slot's shuffling is.
    unscheduled: Vec<SubscribedDuty>,
    /// Every slot aggregates on every subnet, with no subscription.
    all: bool,
}

impl AggregatorSubnets {
    pub(super) fn record(&mut self, encoded: &[u8]) {
        let known = IngestionTime::now();
        for SlotSubnets { slot, aggregating, aggregator_positions, .. } in
            SlotSubnets::decode_all(encoded)
        {
            self.add(slot, aggregating, aggregator_positions, known);
        }
    }

    /// Aggregates on every subnet of every slot from the next tick on, as if
    /// a local validator subscribed to each, naming no place in the
    /// aggregation committee. For a node with no validator client that still
    /// proves its committees' votes.
    pub(super) fn aggregate_all(&mut self) {
        self.all = true;
    }

    /// Under `aggregate_all`, takes every subnet of `slot` and of the next
    /// slot as subscribed: a validator client subscribes ahead of its slot, so
    /// a vote arriving before the next slot's tick is proved too. Each duty is
    /// still taken at its own slot's tick.
    pub(super) fn on_slot(&mut self, slot: Slot) {
        if self.all {
            let known = IngestionTime::now();
            self.add(slot, u64::MAX, 0, known);
            self.add(slot + 1, u64::MAX, 0, known);
        }
    }

    fn add(
        &mut self,
        slot: Slot,
        aggregating: u64,
        aggregator_positions: u64,
        known: IngestionTime,
    ) {
        if aggregating != 0 {
            let held = self.by_slot.entry(slot).or_default();
            let mut new = aggregating & !held.subnets;
            held.subnets |= aggregating;
            held.positions |= aggregator_positions;
            while new != 0 {
                let subnet = new.trailing_zeros().into();
                self.unscheduled.push(SubscribedDuty { slot, subnet, known });
                new &= new - 1;
            }
        }
    }

    /// The duties of slots up to `slot` not taken before.
    pub(super) fn take_unscheduled(&mut self, slot: Slot) -> Vec<SubscribedDuty> {
        self.unscheduled.extract_if(.., |duty| duty.slot <= slot).collect()
    }

    pub(super) fn aggregates(&self, slot: Slot, subnet: u64) -> bool {
        subnet < u64::BITS as u64 &&
            self.by_slot.get(&slot).is_some_and(|held| held.subnets & (1 << subnet) != 0)
    }

    /// The last place a local aggregator of `subnet` holds in its aggregation
    /// committee; the last place of all when the subscription named none.
    pub(super) fn last_position(&self, slot: Slot, subnet: u64) -> Option<u64> {
        let held = self.by_slot.get(&slot).filter(|_| self.aggregates(slot, subnet))?;
        let last = SlotSubnets::last_aggregator_position(held.positions, subnet);
        Some(last.unwrap_or(SlotSubnets::POSITIONS_PER_SUBNET - 1))
    }

    pub(super) fn prune_before(&mut self, floor: Slot) {
        self.by_slot.retain(|&slot, _| slot >= floor);
        self.unscheduled.retain(|duty| duty.slot >= floor);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn aggregating(slot: Slot, subnet: u64, aggregator_positions: u64) -> SlotSubnets {
        SlotSubnets { slot, attesting: 1 << subnet, aggregating: 1 << subnet, aggregator_positions }
    }

    fn encoded(subnets: &[SlotSubnets]) -> Vec<u8> {
        let mut out = vec![0; subnets.len() * SlotSubnets::SIZE];
        for (subnet, chunk) in subnets.iter().zip(out.chunks_exact_mut(SlotSubnets::SIZE)) {
            subnet.encode(chunk);
        }
        out
    }

    #[test]
    fn subscriptions_add_up_per_slot_and_only_aggregating_ones_count() {
        let mut subnets = AggregatorSubnets::default();
        subnets.record(&encoded(&[
            aggregating(7, 2, SlotSubnets::position_bit(2, 1)),
            SlotSubnets { slot: 7, attesting: 1 << 3, ..SlotSubnets::default() },
            aggregating(8, 5, 0),
        ]));
        subnets.record(&encoded(&[aggregating(7, 0, SlotSubnets::position_bit(0, 0))]));
        subnets.record(&encoded(&[aggregating(7, 0, SlotSubnets::position_bit(0, 2))]));

        assert!(subnets.aggregates(7, 0) && subnets.aggregates(7, 2));
        assert!(!subnets.aggregates(7, 3), "attesting only");
        assert!(!subnets.aggregates(7, 64), "past the mask");
        assert_eq!(subnets.last_position(7, 0), Some(2), "the later of two aggregators");
        assert_eq!(subnets.last_position(7, 2), Some(1));
        assert_eq!(subnets.last_position(7, 3), None, "attesting only");
        assert_eq!(subnets.last_position(8, 5), Some(3), "no place named: the last");

        let duties = subnets.take_unscheduled(7);
        let subscribed: Vec<_> = duties.iter().map(|duty| (duty.slot, duty.subnet)).collect();
        assert_eq!(subscribed, [(7, 2), (7, 0)], "one duty per subnet, slot 8 is not due");
        assert!(subnets.take_unscheduled(7).is_empty());

        subnets.prune_before(8);
        assert!(!subnets.aggregates(7, 2));
        assert!(subnets.aggregates(8, 5));
        assert_eq!(subnets.take_unscheduled(8).len(), 1);
    }

    #[test]
    fn aggregate_all_takes_every_subnet_of_each_slot_once() {
        let mut subnets = AggregatorSubnets::default();
        subnets.on_slot(7);
        assert!(subnets.take_unscheduled(7).is_empty(), "off until asked");

        subnets.record(&encoded(&[aggregating(8, 5, 0)]));
        subnets.aggregate_all();
        subnets.on_slot(8);
        subnets.on_slot(8);
        let every: Vec<_> = (0..u64::BITS as u64).collect();
        let taken = |duties: Vec<SubscribedDuty>| {
            let mut subnets: Vec<_> = duties.iter().map(|duty| duty.subnet).collect();
            subnets.sort();
            subnets
        };
        assert_eq!(taken(subnets.take_unscheduled(8)), every, "each subnet of slot 8 once");
        assert!(every.iter().all(|&subnet| subnets.aggregates(8, subnet)));
        assert_eq!(subnets.last_position(8, 9), Some(SlotSubnets::POSITIONS_PER_SUBNET - 1));

        assert!(every.iter().all(|&subnet| subnets.aggregates(9, subnet)), "early votes prove");
        subnets.on_slot(9);
        assert_eq!(taken(subnets.take_unscheduled(9)), every, "slot 9's duties at its tick, once");
    }
}
