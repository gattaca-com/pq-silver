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
        let attestations = on_chain_attestations(groups);
        let mut head = Vec::new();
        let mut at = 4 * attestations.len();
        for attestation in &attestations {
            head.extend_from_slice(&(at as u32).to_le_bytes());
            at += attestation.len();
        }
        attestations.iter().for_each(|attestation| head.extend_from_slice(attestation));
        Self { head }
    }

    pub(super) fn len(&self, proof: &[u8]) -> usize {
        self.proof_offset() + proof.len()
    }

    pub(super) fn proof_offset(&self) -> usize {
        ProvedAttestationView::FIXED + self.head.len()
    }

    pub(super) fn write(&self, out: &mut [u8], proof: &[u8]) {
        ProvedAttestationView::write_offsets(out, self.head.len());
        let (head, rest) = out[ProvedAttestationView::FIXED..].split_at_mut(self.head.len());
        head.copy_from_slice(&self.head);
        rest.copy_from_slice(proof);
    }
}

/// `PqOutput`, written by this tile and pinned through its own reader.
pub(crate) struct ProofOutput<'a> {
    pub producer: &'a mut TProducer,
    pub reader: &'a mut TCacheReader,
}

impl ProofOutput<'_> {
    /// The record's read, and a pin of its proof bytes. `None` when
    /// `PqOutput` has no room.
    pub(super) fn publish(
        &mut self,
        record: &ProofRecord,
        proof: &[u8],
    ) -> Option<(TCacheRead, AcquiredRange)> {
        let read = self.producer.write_with(record.len(proof), |out| record.write(out, proof))?;
        let pin = self.reader.acquire_strict(read)?;
        let range = pin.with_range(record.proof_offset(), proof.len())?;
        Some((read, range))
    }
}
