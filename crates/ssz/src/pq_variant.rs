pub use silver_preset::MAX_COMMITTEES_PER_SLOT_PQ;

use crate::{
    block_body::BeaconBlockBodyPq,
    body_offsets::{VariableField, field},
    merkle::{B256, ZERO_HASH, hash_variable_list},
    progressive::{ProgressiveContainer, ProgressiveHasher},
    ssz_view::{BeaconBlockBodyPqView, MAX_VALIDATORS_PER_COMMITTEE, VRF_PROOF_SIZE},
};

pub const MAX_ATTESTING_INDICES_PQ: usize =
    MAX_VALIDATORS_PER_COMMITTEE * MAX_COMMITTEES_PER_SLOT_PQ;
pub const MAX_ATTESTATIONS_PQ: usize = 0;
pub const MAX_ATTESTER_SLASHINGS_PQ: usize = 0;
pub const BODY_WIDTH: usize = 13;
pub(crate) const FIELD_SLOTS: usize = 9;
const FIRST_OFFSET: usize = VRF_PROOF_SIZE + size_of::<B256>();
const PQ_AT: [usize; 5] =
    [FIRST_OFFSET, FIRST_OFFSET + 4, FIRST_OFFSET + 8, FIRST_OFFSET + 12, FIRST_OFFSET + 16];
pub const BEACON_BLOCK_BODY_PQ_FIXED: usize = FIRST_OFFSET + PQ_AT.len() * 4;

pub(crate) const PQ_FIELDS: [VariableField; 5] = [
    field("proposer_slashings", 0, PQ_AT[0]),
    field("attester_slashings", 1, PQ_AT[1]),
    field("attestations", 2, PQ_AT[2]),
    field("signed_execution_payload_bid", 6, PQ_AT[3]),
    field("parent_execution_requests", 8, PQ_AT[4]),
];

impl BeaconBlockBodyPq<'_> {
    pub(crate) fn variable_fields(&self) -> [&[u8]; 5] {
        assert!(self.tail.is_empty());
        [
            self.proposer_slashings,
            self.attester_slashings,
            self.attestations,
            self.signed_execution_payload_bid,
            self.parent_execution_requests,
        ]
    }
}

impl BeaconBlockBodyPqView {
    pub const VARIABLE_OFFSETS: [usize; PQ_AT.len()] = PQ_AT;

    pub fn check_variant_fields(body: &[u8]) -> bool {
        AttesterSlashingPqView::check_list(Self::attester_slashings(body)) &&
            AttestationPqView::check_list(Self::attestations(body))
    }

    pub(crate) fn hash_with_tail(_body: &[u8], common: [B256; 7]) -> B256 {
        Self::root_of_active_fields(&common)
    }
}

pub struct AttestationPqView;
pub struct AttesterSlashingPqView;
pub struct IndexedAttestationPqView;
impl AttestationPqView {
    pub fn check_canonical(_bytes: &[u8]) -> bool {
        false
    }
    pub fn check_list(bytes: &[u8]) -> bool {
        bytes.is_empty()
    }
    pub fn hash_list(bytes: &[u8]) -> B256 {
        if !Self::check_list(bytes) {
            return ZERO_HASH;
        }
        hash_variable_list(ProgressiveHasher::new(), bytes, |_| ZERO_HASH)
    }
}
impl AttesterSlashingPqView {
    pub fn check_canonical(_bytes: &[u8]) -> bool {
        false
    }
    pub fn check_list(bytes: &[u8]) -> bool {
        bytes.is_empty()
    }
    pub fn hash_list(bytes: &[u8]) -> B256 {
        if !Self::check_list(bytes) {
            return ZERO_HASH;
        }
        hash_variable_list(ProgressiveHasher::new(), bytes, |_| ZERO_HASH)
    }
}
impl IndexedAttestationPqView {
    pub fn check_canonical(_bytes: &[u8]) -> bool {
        false
    }
}
