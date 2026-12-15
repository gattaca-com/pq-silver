mod attestation;
mod views;
use attestation::attestation_proof_root;
pub use attestation::{hash_tree_root_aggregate_and_proof, hash_tree_root_aggregate_header};
pub use silver_preset::MAX_COMMITTEES_PER_SLOT_PQ;
pub use views::*;

use crate::{
    block_body::BeaconBlockBodyPq,
    body_offsets::{VariableField, field},
    merkle::{B256, hash_variable_list},
    progressive::{ProgressiveContainer, ProgressiveHasher},
    ssz_view::{
        BeaconBlockBodyPqView, MAX_ATTESTER_SLASHINGS_ELECTRA, MAX_VALIDATORS_PER_COMMITTEE,
        VRF_PROOF_SIZE, variable_list_ok,
    },
};

pub const MAX_STARK_PROOF_SIZE: usize = 1 << 20;
pub const COMMITTEE_BITS_SIZE_PQ: usize = MAX_COMMITTEES_PER_SLOT_PQ.div_ceil(8);
pub const MAX_ATTESTING_INDICES_PQ: usize =
    MAX_VALIDATORS_PER_COMMITTEE * MAX_COMMITTEES_PER_SLOT_PQ;
pub const MAX_ATTESTATIONS_PQ: usize = 16;
pub const MAX_ATTESTER_SLASHINGS_PQ: usize = MAX_ATTESTER_SLASHINGS_ELECTRA;
pub const BODY_WIDTH: usize = 14;
pub(crate) const FIELD_SLOTS: usize = 10;
const FIRST_OFFSET: usize = VRF_PROOF_SIZE + size_of::<B256>();
const PQ_AT: [usize; 6] = [
    FIRST_OFFSET,
    FIRST_OFFSET + 4,
    FIRST_OFFSET + 8,
    FIRST_OFFSET + 12,
    FIRST_OFFSET + 16,
    FIRST_OFFSET + 20,
];
pub const BEACON_BLOCK_BODY_PQ_FIXED: usize = FIRST_OFFSET + PQ_AT.len() * 4;

pub(crate) const PQ_FIELDS: [VariableField; 6] = [
    field("proposer_slashings", 0, PQ_AT[0]),
    field("attester_slashings", 1, PQ_AT[1]),
    field("attestations", 2, PQ_AT[2]),
    field("signed_execution_payload_bid", 6, PQ_AT[3]),
    field("parent_execution_requests", 8, PQ_AT[4]),
    field("proof", 9, PQ_AT[5]),
];

impl BeaconBlockBodyPq<'_> {
    pub(crate) fn variable_fields(&self) -> [&[u8]; 6] {
        [
            self.proposer_slashings,
            self.attester_slashings,
            self.attestations,
            self.signed_execution_payload_bid,
            self.parent_execution_requests,
            self.tail,
        ]
    }
}

impl BeaconBlockBodyPqView {
    pub const VARIABLE_OFFSETS: [usize; PQ_AT.len()] = PQ_AT;

    pub fn proof(body: &[u8]) -> &[u8] {
        Self::field(body, 5)
    }

    pub fn check_variant_fields(body: &[u8]) -> bool {
        AttesterSlashingPqView::check_list(Self::attester_slashings(body)) &&
            AttestationPqView::check_list(Self::attestations(body)) &&
            Self::proof(body).len() <= MAX_STARK_PROOF_SIZE
    }

    pub(crate) fn hash_with_tail(body: &[u8], common: [B256; 7]) -> B256 {
        let [randao, graffiti, proposers, slashings, attestations, bid, requests] = common;
        Self::root_of_active_fields(&[
            randao,
            graffiti,
            proposers,
            slashings,
            attestations,
            bid,
            requests,
            attestation_proof_root(Self::proof(body)),
        ])
    }
}

impl AttestationPqView {
    pub fn check_list(bytes: &[u8]) -> bool {
        variable_list_ok(bytes, usize::MAX, Self::check_canonical)
    }
    pub(crate) fn hash_list(bytes: &[u8]) -> B256 {
        hash_variable_list(ProgressiveHasher::new(), bytes, Self::root_of_canonical)
    }
}
impl AttesterSlashingPqView {
    pub fn check_list(bytes: &[u8]) -> bool {
        variable_list_ok(bytes, usize::MAX, Self::check_size)
    }
    pub(crate) fn hash_list(bytes: &[u8]) -> B256 {
        hash_variable_list(ProgressiveHasher::new(), bytes, Self::root_of_canonical)
    }
}
