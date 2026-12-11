use silver_beacon_state_data::Slot;
use silver_common::{POOL_SLOTS, PqAggregationCounters};

use super::{
    claims::VerifiedVote,
    proof_store::ProofStore,
    slot_aggregates::{AggregateInput, AggregateRefused, SlotAggregates},
    slot_votes::{SlotVotes, VoteRefused},
};

pub(super) const SOURCE_SLOTS: usize = POOL_SLOTS as usize + 4;
pub(super) const VALIDATOR_INDEX_CAP: usize = 1 << 22;

#[derive(Default)]
pub(super) struct OnChain {
    words: Vec<u64>,
}

impl OnChain {
    fn include(&mut self, slot: Slot, validators: &[u32]) {
        for &validator in validators {
            let index = validator as usize;
            if index >= VALIDATOR_INDEX_CAP {
                silver_log::error!(slot, validator, "on-chain PQ validator above the index cap");
                continue;
            }
            let word = index / u64::BITS as usize;
            if word >= self.words.len() {
                self.words.resize((word + 1).next_power_of_two(), 0);
            }
            self.words[word] |= 1 << (index % u64::BITS as usize);
        }
    }

    pub(super) fn contains(&self, validator: u32) -> bool {
        let index = validator as usize;
        self.words
            .get(index / u64::BITS as usize)
            .is_some_and(|word| word & (1 << (index % u64::BITS as usize)) != 0)
    }
}

#[derive(Default)]
pub(super) struct SourceSlot {
    slot: Option<Slot>,
    /// At most the lowest `PqInput` seq the slot's votes and aggregates pin.
    /// A replaced aggregate leaves it low until `recount_lowest_pin`.
    lowest_pin: Option<u64>,
    pub votes: SlotVotes,
    pub aggregates: SlotAggregates,
    pub on_chain: OnChain,
}

impl SourceSlot {
    fn pin(&mut self, seq: u64) {
        self.lowest_pin = Some(self.lowest_pin.map_or(seq, |lowest| lowest.min(seq)));
    }

    fn recount_lowest_pin(&mut self) {
        self.lowest_pin =
            self.votes.lowest_arrival().into_iter().chain(self.aggregates.lowest_arrival()).min();
    }

    fn clear(&mut self, proofs: &mut ProofStore) {
        self.slot = None;
        self.lowest_pin = None;
        self.votes.clear();
        self.aggregates.clear(proofs);
        self.on_chain.words.clear();
    }
}

pub(super) struct ProofSources {
    slots: Box<[SourceSlot]>,
    floor: Slot,
    /// The widest span of `PqInput` sequence numbers the slots may pin.
    pin_span: u64,
}

impl Default for ProofSources {
    fn default() -> Self {
        Self {
            slots: std::iter::repeat_with(SourceSlot::default).take(SOURCE_SLOTS).collect(),
            floor: 0,
            pin_span: u64::MAX,
        }
    }
}

impl ProofSources {
    fn index(slot: Slot) -> usize {
        (slot % SOURCE_SLOTS as Slot) as usize
    }

    pub(super) fn slot(&self, slot: Slot) -> Option<&SourceSlot> {
        let entry = &self.slots[Self::index(slot)];
        (slot >= self.floor && entry.slot == Some(slot)).then_some(entry)
    }

    pub(super) fn store_slot(
        &mut self,
        slot: Slot,
        proofs: &mut ProofStore,
    ) -> Option<&mut SourceSlot> {
        if slot < self.floor {
            return None;
        }
        self.prune_before(slot.saturating_sub(SOURCE_SLOTS as Slot - 1), proofs);
        let entry = &mut self.slots[Self::index(slot)];
        debug_assert!(entry.slot.is_none() || entry.slot == Some(slot));
        entry.slot = Some(slot);
        Some(entry)
    }

    pub(super) fn add_vote(
        &mut self,
        vote: &VerifiedVote,
        proofs: &mut ProofStore,
    ) -> Result<(), VoteRefused> {
        let committee = SlotVotes::check(vote)?;
        let slot = vote.slot();
        let entry = self.store_slot(slot, proofs).ok_or(VoteRefused::BeforeFloor)?;
        entry.votes.add(committee, vote)?;
        entry.pin(vote.arrival());
        Ok(())
    }

    pub(super) fn add_aggregate(
        &mut self,
        input: AggregateInput<'_>,
        proofs: &mut ProofStore,
    ) -> Result<(), AggregateRefused> {
        let arrival = input.arrival;
        let mut stored = None;
        SlotAggregates::add(input, proofs, |slot, proofs| {
            stored = Some(slot);
            let entry = self.store_slot(slot, proofs)?;
            Some((&mut entry.aggregates, &entry.on_chain))
        })?;
        if let Some(entry) = stored.and_then(|slot| self.slot_mut(slot)) {
            entry.pin(arrival);
        }
        Ok(())
    }

    fn slot_mut(&mut self, slot: Slot) -> Option<&mut SourceSlot> {
        let entry = &mut self.slots[Self::index(slot)];
        (slot >= self.floor && entry.slot == Some(slot)).then_some(entry)
    }

    pub(super) fn clear_through(&mut self, slot: Slot, proofs: &mut ProofStore) {
        for entry in &mut self.slots {
            if entry.slot.is_some_and(|held| held <= slot) {
                entry.clear(proofs);
            }
        }
    }

    /// Pins over half the ring would leave too little room for the gossip
    /// that arrives during a proof.
    pub(super) fn bound_pins_to(&mut self, input_capacity: usize) {
        self.pin_span = input_capacity as u64 / 2;
    }

    /// Clears the slot holding the oldest pin while that pin trails `newest`
    /// by more than the pin span. Returns the cleared slots, oldest first.
    pub(super) fn bound_pin_span(&mut self, newest: u64, proofs: &mut ProofStore) -> Vec<Slot> {
        let span = self.pin_span;
        let trails =
            |lowest: Option<u64>| lowest.is_some_and(|lowest| newest - lowest.min(newest) > span);
        let mut cleared = Vec::new();
        while let Some(entry) = self
            .slots
            .iter_mut()
            .filter(|entry| trails(entry.lowest_pin))
            .min_by_key(|entry| entry.lowest_pin)
        {
            let stale = entry.lowest_pin;
            entry.recount_lowest_pin();
            if entry.lowest_pin == stale {
                cleared.extend(entry.slot);
                entry.clear(proofs);
            }
        }
        if !cleared.is_empty() {
            PqAggregationCounters::PqInputSlotsCleared.add(cleared.len() as u64);
            silver_log::warn!(cleared = cleared.len(), span, "PQ sources cleared to free PqInput");
        }
        cleared
    }

    pub(super) fn include_on_chain(
        &mut self,
        slot: Slot,
        validators: &[u32],
        proofs: &mut ProofStore,
    ) {
        let Some(entry) = self.store_slot(slot, proofs) else { return };
        entry.on_chain.include(slot, validators);
        entry.aggregates.exclude(&entry.on_chain, proofs);
    }

    pub(super) fn prune_before(&mut self, floor: Slot, proofs: &mut ProofStore) {
        if floor > self.floor {
            self.floor = floor;
            for entry in &mut self.slots {
                if entry.slot.is_some_and(|slot| slot < floor) {
                    entry.clear(proofs);
                }
            }
        }
    }
}
