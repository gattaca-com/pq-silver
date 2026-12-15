use silver_beacon_state_data::StateReadView;
use silver_common::TProducer;
use silver_ssz::ssz_view::{
    AttestationDataView, AttesterSlashingPqView, INDEXED_ATTESTATION_PQ_FIXED,
    IndexedAttestationPqView, MAX_ATTESTING_INDICES_PQ, MAX_STARK_PROOF_SIZE,
};

use crate::{Admission, Offence, SlashingPool};

impl SlashingPool {
    /// [`Self::insert_attester_slashing`] for a PQ `AttesterSlashing`.
    pub fn insert_attester_slashing_pq(
        &mut self,
        ssz: &[u8],
        offenders: &[u32],
        head: &StateReadView,
        handoff: &mut TProducer,
    ) -> Admission {
        debug_assert!(AttesterSlashingPqView::check_size(ssz));
        let attestations = [
            AttesterSlashingPqView::attestation_1(ssz),
            AttesterSlashingPqView::attestation_2(ssz),
        ]
        .map(|attestation| {
            (
                IndexedAttestationPqView::attesting_indices(attestation),
                IndexedAttestationPqView::data(attestation).target_epoch(),
            )
        });
        self.insert_attester(ssz, offenders, attestations, true, head, handoff)
    }
}

/// A verified PQ vote with the proof covering exactly these sorted signers.
pub struct IndexedVote<'a> {
    pub data: AttestationDataView<'a>,
    pub signers: &'a [u32],
    pub evidence: &'a [u8],
}

impl IndexedVote<'_> {
    fn valid_size_and_order(&self) -> bool {
        !self.signers.is_empty() &&
            self.signers.len() <= MAX_ATTESTING_INDICES_PQ &&
            self.signers.windows(2).all(|pair| pair[0] < pair[1]) &&
            self.evidence.len() <= MAX_STARK_PROOF_SIZE
    }

    fn encoded_len(&self) -> usize {
        INDEXED_ATTESTATION_PQ_FIXED + 8 * self.signers.len() + self.evidence.len()
    }

    fn encode(&self, out: &mut [u8]) {
        let proof_at = INDEXED_ATTESTATION_PQ_FIXED + 8 * self.signers.len();
        out[..4].copy_from_slice(&(INDEXED_ATTESTATION_PQ_FIXED as u32).to_le_bytes());
        out[4..INDEXED_ATTESTATION_PQ_FIXED - 4].copy_from_slice(self.data.as_bytes());
        out[INDEXED_ATTESTATION_PQ_FIXED - 4..INDEXED_ATTESTATION_PQ_FIXED]
            .copy_from_slice(&(proof_at as u32).to_le_bytes());
        let indices = out[INDEXED_ATTESTATION_PQ_FIXED..proof_at].as_chunks_mut::<8>().0;
        for (index, &signer) in indices.iter_mut().zip(self.signers) {
            *index = u64::from(signer).to_le_bytes();
        }
        out[proof_at..].copy_from_slice(self.evidence);
    }

    pub fn attester_slashing(&self, other: &Self, offence: Offence) -> Option<Vec<u8>> {
        if !self.valid_size_and_order() ||
            !other.valid_size_and_order() ||
            !self.signers.iter().any(|i| other.signers.binary_search(i).is_ok())
        {
            return None;
        }
        let surrounds = |a: AttestationDataView, b: AttestationDataView| {
            a.source_epoch() < b.source_epoch() && b.target_epoch() < a.target_epoch()
        };
        let (first, second) = match offence {
            Offence::DoubleVote
                if self.data.target_epoch() == other.data.target_epoch() &&
                    self.data.as_bytes() != other.data.as_bytes() =>
            {
                (self, other)
            }
            Offence::SurroundVote if surrounds(self.data, other.data) => (self, other),
            Offence::SurroundVote if surrounds(other.data, self.data) => (other, self),
            _ => return None,
        };
        let second_at = 8 + first.encoded_len();
        let mut out = vec![0; second_at + second.encoded_len()];
        out[..4].copy_from_slice(&8u32.to_le_bytes());
        out[4..8].copy_from_slice(&(second_at as u32).to_le_bytes());
        first.encode(&mut out[8..second_at]);
        second.encode(&mut out[second_at..]);
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use silver_ssz::ssz_view::ATTESTATION_DATA_SIZE;

    use super::*;

    #[test]
    fn surround_orders_the_proofs_with_their_signers() {
        let mut outer = [0; ATTESTATION_DATA_SIZE];
        outer[88] = 4;
        let mut inner = [0; ATTESTATION_DATA_SIZE];
        inner[48] = 1;
        inner[88] = 2;
        let a = IndexedVote {
            data: AttestationDataView::new(&inner),
            signers: &[3, 5],
            evidence: &[1, 2],
        };
        let b =
            IndexedVote { data: AttestationDataView::new(&outer), signers: &[5], evidence: &[3] };
        assert!(a.attester_slashing(&b, Offence::DoubleVote).is_none());
        let ssz = a.attester_slashing(&b, Offence::SurroundVote).unwrap();
        assert!(AttesterSlashingPqView::check_size(&ssz));
        let first = AttesterSlashingPqView::attestation_1(&ssz);
        let second = AttesterSlashingPqView::attestation_2(&ssz);
        assert_eq!(IndexedAttestationPqView::proof(first), b.evidence);
        assert_eq!(IndexedAttestationPqView::proof(second), a.evidence);
        assert_eq!(IndexedAttestationPqView::attesting_indices(first), 5u64.to_le_bytes());
        let repeated = IndexedVote { signers: &[5, 5], ..a };
        assert!(repeated.attester_slashing(&b, Offence::SurroundVote).is_none());
    }
}
