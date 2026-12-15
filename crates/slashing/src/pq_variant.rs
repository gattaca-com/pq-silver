use silver_ssz::ssz_view::AttestationDataView;

use crate::Offence;

pub struct IndexedVote<'a> {
    pub data: AttestationDataView<'a>,
    pub signers: &'a [u32],
    pub evidence: &'a [u8],
}

impl IndexedVote<'_> {
    pub fn attester_slashing(&self, _other: &Self, _offence: Offence) -> Option<Vec<u8>> {
        None
    }
}
