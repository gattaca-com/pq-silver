use std::ops::Range;

use flux::spine::SpineProducers;
use silver_beacon_state_data::{SLOTS_PER_EPOCH, Slot, pq::xmss_pubkey};
use silver_common::{PQ_KEYS_PER_MESSAGE, PqInput};

use crate::tile::{BeaconStateTile, Producers, shuffling_cache::ShufflingRequest};

/// A quarter of the 2^16 `pq_inputs` slots, so the first round cannot lap
/// itself. The cycle sends the rest of a larger registry.
const FIRST_ROUND_MESSAGES: u32 = 1 << 14;

/// Where the next `ValidatorKeys` message starts in the registry.
#[derive(Default)]
pub(in crate::tile) struct KeyCycle {
    next: u32,
    started: bool,
}

impl KeyCycle {
    /// The whole registry the first time, up to `FIRST_ROUND_MESSAGES`.
    /// Then a share that covers it once an epoch, wrapping at its end, so new
    /// validators join the cycle.
    pub(in crate::tile) fn ranges(
        &mut self,
        registry_len: u32,
    ) -> impl Iterator<Item = Range<u32>> + '_ {
        let messages = registry_len.div_ceil(PQ_KEYS_PER_MESSAGE as u32);
        let count = if self.started {
            messages.div_ceil(SLOTS_PER_EPOCH as u32)
        } else {
            messages.min(FIRST_ROUND_MESSAGES)
        };
        self.started |= registry_len > 0;
        (0..count).map(move |_| {
            if self.next >= registry_len {
                self.next = 0;
            }
            let first = self.next;
            self.next = (first + PQ_KEYS_PER_MESSAGE as u32).min(registry_len);
            first..self.next
        })
    }
}

impl BeaconStateTile {
    /// Each slot's committees go out the slot before and again at it, so
    /// one lost message heals.
    pub(in crate::tile) fn feed_pq_tables(&mut self, slot: Slot, producers: &mut Producers) {
        if self.sync_target.is_syncing() || !self.spec.is_pq_at_slot(slot) {
            return;
        }
        self.send_pq_committees(slot + 1, producers);
        self.send_pq_committees(slot, producers);
        self.send_pq_keys(producers);
    }

    fn send_pq_committees(&mut self, slot: Slot, producers: &mut Producers) {
        let state_id = self.aggregate_state(slot);
        let view = self.state.read_view(state_id);
        let Some(request) = ShufflingRequest::new(&view, slot / SLOTS_PER_EPOCH) else {
            silver_log::debug!(slot, "no shuffling for the PQ committees");
            return;
        };
        let tag = request.id().tag();
        let shuffling = self.shuffling_cache.get(request);
        for index in 0..shuffling.committees_per_slot {
            let members = shuffling.committee(slot, index);
            let ranges = PqInput::committee_ranges(slot, tag, index as u16, members);
            ranges.for_each(|range| producers.produce(range));
        }
    }

    fn send_pq_keys(&mut self, producers: &mut Producers) {
        let view = self.state.read_view(self.last_applied);
        if !view.is_pq() {
            return;
        }
        let registry_len = view.validators.count() as u32;
        for range in self.pq_key_cycle.ranges(registry_len) {
            let first = range.start;
            let keys = range.map(|index| *xmss_pubkey(view.validators.pubkey(index as usize)));
            producers.produce(PqInput::validator_keys(first, keys));
        }
    }
}

#[cfg(test)]
mod tests;
