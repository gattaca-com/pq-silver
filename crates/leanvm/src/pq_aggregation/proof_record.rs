use silver_common::{
    AcquiredRange, TCacheProducer, TCacheRead, TCacheReader, TProducer, TargetKey,
    ssz_view::{AttestationPqView, ProvedAttestationView},
};

use super::{
    claims::Committee,
    proved::on_chain_attestations,
    running_proof::{ProvedGroup, ProvedGroups, groups_of},
};

/// A proof as `PqOutput` serves it: two offsets, a head, then the proof. An
/// aggregate proof's head is its one-committee attestation, the
/// `ProvedAttestation` a validator reads. A block proof's head is the
/// block body's attestation list.
pub(super) struct ProofRecord {
    head: Vec<u8>,
}

impl ProofRecord {
    /// `None` for an aggregate proof of more than one committee.
    pub(super) fn of(key: &TargetKey, groups: &ProvedGroups) -> Option<Self> {
        match key {
            TargetKey::AggregateProof(_) => Self::aggregate(groups),
            TargetKey::BlockProof(_) => Some(Self::block(groups_of(groups))),
        }
    }

    /// `None` for groups of more than one committee, or one out of range.
    fn aggregate(groups: &ProvedGroups) -> Option<Self> {
        let mut groups = groups_of(groups);
        let (Some(group), None) = (groups.next(), groups.next()) else { return None };
        let Committee { data, index } = &group.committee;
        let head = AttestationPqView::encode_one_committee(
            data,
            *index,
            group.committee_len,
            group.positions.iter(),
        )?;
        Some(Self { head })
    }

    pub(super) fn block<'a>(groups: impl Iterator<Item = &'a ProvedGroup> + Clone) -> Self {
        Self {
            head: ProvedAttestationView::encode_attestation_list(&on_chain_attestations(groups)),
        }
    }

    pub(super) fn len(&self, proof: &[u8]) -> usize {
        ProvedAttestationView::len(&self.head, proof)
    }

    pub(super) fn proof_offset(&self) -> usize {
        ProvedAttestationView::FIXED + self.head.len()
    }

    pub(super) fn write(&self, out: &mut [u8], proof: &[u8]) {
        ProvedAttestationView::write(out, &self.head, proof);
    }
}

/// `PqOutput`, written by this tile and pinned through its own reader.
pub(crate) struct ProofOutput<'a> {
    producer: &'a mut TProducer,
    reader: &'a mut TCacheReader,
    /// The length of the last record `PqOutput` had no room for.
    refused: Option<usize>,
}

impl<'a> ProofOutput<'a> {
    pub(crate) fn new(producer: &'a mut TProducer, reader: &'a mut TCacheReader) -> Self {
        Self { producer, reader, refused: None }
    }

    /// The record's read, and a pin of its proof bytes. `None` when
    /// `PqOutput` has no room, or laps the record before it is pinned.
    pub(super) fn publish(
        &mut self,
        record: &ProofRecord,
        proof: &[u8],
    ) -> Option<(TCacheRead, AcquiredRange)> {
        let len = record.len(proof);
        let Some(read) = self.producer.write_with(len, |out| record.write(out, proof)) else {
            silver_log::error!(len, "PqOutput full; proof not served");
            self.refused = Some(len);
            return None;
        };
        let pinned = self.reader.acquire_strict(read).and_then(|pin| {
            pin.with_range(record.proof_offset(), proof.len()).map(|range| (read, range))
        });
        if pinned.is_none() {
            silver_log::error!(seq = read.seq(), "PqOutput lapped a proof before it was pinned");
        }
        pinned
    }

    pub(super) fn take_refused(&mut self) -> Option<usize> {
        self.refused.take()
    }

    /// Whether a record of `len` bytes fits now. Probes with a reservation
    /// it aborts.
    pub(super) fn has_room(&mut self, len: usize) -> bool {
        let Some(reservation) = self.producer.reserve(len, false) else { return false };
        self.producer.abort(reservation);
        true
    }
}
