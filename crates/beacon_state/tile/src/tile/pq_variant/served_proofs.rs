use std::collections::BTreeMap;

use flux::spine::SpineProducers;
use silver_beacon_state_data::Slot;
use silver_common::{
    IngestionTime, Nanos, PqEvent, PqInput, PqMeasurement, PqProof, TCacheRead, TargetKey, routes,
    typed,
};

use super::Producers;

pub(in crate::tile) struct ServedProof {
    pin: typed::Pin<routes::PqOutput, routes::BeaconState>,
    claims: u32,
}

impl ServedProof {
    /// `None` once the ring has reused the record.
    pub(in crate::tile) fn read(&self) -> Option<TCacheRead> {
        self.is_live().then(|| self.pin.to_read().into_untyped())
    }

    pub(in crate::tile) fn record(&self) -> Option<&[u8]> {
        self.pin.buffer().ok().map(|(record, _)| record)
    }

    /// Whether a `record` read so far was read before the ring reused it.
    pub(in crate::tile) fn is_live(&self) -> bool {
        self.pin.revalidate().is_ok()
    }
}

/// The newest proof of each live target, pinned in `PqOutput`.
#[derive(Default)]
pub(in crate::tile) struct ServedProofs(BTreeMap<TargetKey, ServedProof>);

impl ServedProofs {
    /// Replaces the target's proof and releases the older pin. A lapped
    /// read leaves the older proof served.
    pub(in crate::tile) fn take(
        &mut self,
        proof: PqProof,
        reader: &mut typed::Reader<routes::BeaconState>,
    ) {
        let target = proof.target;
        let Some(pin) = reader.acquire_strict_in::<routes::PqOutput>(proof.read) else {
            silver_log::warn!(target = target.name(), slot = target.slot(), "PQ proof lapped");
            return;
        };
        self.0.insert(target, ServedProof { pin, claims: proof.claims });
    }

    /// Every read, at `at` since genesis, trains the aggregator's deadlines;
    /// a served proof also counts as read. The served record's read, if any.
    pub(in crate::tile) fn read(
        &self,
        target: TargetKey,
        at: Nanos,
        producers: &mut Producers,
    ) -> Option<TCacheRead> {
        producers.produce(PqInput::ProofRead { target, at });
        let served = self.0.get(&target)?;
        let (target, claims) = (target.pq_target(), served.claims);
        producers.produce(PqEvent::ProofRead { target, claims });
        producers.produce(PqMeasurement::ProofRead { target, at: IngestionTime::now() });
        served.read()
    }

    pub(in crate::tile) fn block_proof(&self, slot: Slot) -> Option<&ServedProof> {
        self.0.get(&TargetKey::BlockProof(slot))
    }

    /// Aggregate proofs live from `floor`, block proofs after it.
    pub(in crate::tile) fn prune_before(&mut self, floor: Slot) {
        self.0.retain(|target, _| match target {
            TargetKey::AggregateProof(key) => key.slot >= floor,
            TargetKey::BlockProof(slot) => *slot > floor,
        });
    }
}

#[cfg(test)]
mod tests;
