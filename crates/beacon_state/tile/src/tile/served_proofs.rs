use std::collections::BTreeMap;

use flux::spine::SpineProducers;
use rustc_hash::FxHashMap;
use silver_beacon_state_data::Slot;
use silver_common::{
    IngestionTime, LeafKey, Nanos, PqEvent, PqInput, PqMeasurement, PqProof, TCacheRead,
    TCacheReader, TRead, TargetKey,
};

use super::Producers;

pub(super) struct ServedProof {
    pin: TRead,
    claims: u32,
}

impl ServedProof {
    /// `None` once the ring has reused the record.
    pub(super) fn read(&self) -> Option<TCacheRead> {
        self.is_live().then(|| self.pin.to_read())
    }

    pub(super) fn record(&self) -> Option<&[u8]> {
        self.pin.buffer().ok().map(|(record, _)| record)
    }

    /// Whether a `record` read so far was read before the ring reused it.
    pub(super) fn is_live(&self) -> bool {
        self.pin.revalidate().is_ok()
    }
}

/// The newest proof of each live target, pinned in `PqOutput`.
#[derive(Default)]
pub(super) struct ServedProofs {
    aggregates: FxHashMap<LeafKey, ServedProof>,
    blocks: BTreeMap<Slot, ServedProof>,
}

impl ServedProofs {
    /// Replaces the target's proof and releases the older pin. A lapped
    /// read leaves the older proof served.
    pub(super) fn take(&mut self, proof: PqProof, reader: &mut TCacheReader) {
        let target = proof.target;
        let Some(pin) = reader.acquire_strict(proof.read) else {
            silver_log::warn!(target = target.name(), slot = target.slot(), "PQ proof lapped");
            return;
        };
        let served = ServedProof { pin, claims: proof.claims };
        match target {
            TargetKey::AggregateProof(key) => self.aggregates.insert(key, served),
            TargetKey::BlockProof(slot) => self.blocks.insert(slot, served),
        };
    }

    /// Every read, at `at` since genesis, trains the aggregator's deadlines;
    /// a served proof also counts as read. The served record's read, if any.
    pub(super) fn read(
        &self,
        target: TargetKey,
        at: Nanos,
        producers: &mut Producers,
    ) -> Option<TCacheRead> {
        producers.produce(PqInput::ProofRead { target, at });
        let served = match target {
            TargetKey::AggregateProof(key) => self.aggregates.get(&key),
            TargetKey::BlockProof(slot) => self.blocks.get(&slot),
        }?;
        let (target, claims) = (target.pq_target(), served.claims);
        producers.produce(PqEvent::ProofRead { target, claims });
        producers.produce(PqMeasurement::ProofRead { target, at: IngestionTime::now() });
        served.read()
    }

    pub(super) fn block_proof(&self, slot: Slot) -> Option<&ServedProof> {
        self.blocks.get(&slot)
    }

    /// Aggregate proofs live from `floor`, block proofs after it.
    pub(super) fn prune_before(&mut self, floor: Slot) {
        self.aggregates.retain(|key, _| key.slot >= floor);
        self.blocks.retain(|&slot, _| slot > floor);
    }
}

#[cfg(test)]
mod tests;
