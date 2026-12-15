use std::sync::LazyLock;

use flux_profiler::timed;

use crate::{
    merkle::{B256, FixedContainer, hash_fixed_bytes, merkleize},
    progressive::{
        ProgressiveContainer, active_fields, merkleize_progressive, mix_in_active_fields,
        packed_active_fields,
    },
    ssz_hash_gloas::{
        RequestCountOutOfBounds,
        request_lists::{RequestList, RequestLists},
    },
    ssz_view::{
        BUILDER_PREREGISTRATION_REQUEST_SIZE, BuilderDepositRequestView, BuilderExitRequestView,
        BuilderPqRegistrationRequestView, BuilderPreregistrationRequestView,
        ConsolidationRequestView, DepositRequestView, MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD,
        MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD, MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD,
        MAX_BUILDER_PREREGISTRATION_REQUESTS_PER_PAYLOAD, MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD,
        MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD,
        MAX_VALIDATOR_PREREGISTRATION_REQUESTS_PER_PAYLOAD,
        MAX_VOLUNTARY_EXIT_REQUESTS_PER_PAYLOAD, MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD,
        VALIDATOR_PREREGISTRATION_REQUEST_SIZE, VOLUNTARY_EXIT_REQUEST_SIZE,
        ValidatorPqRegistrationRequestView, ValidatorPreregistrationRequestView,
        VoluntaryExitRequestView, WithdrawalRequestView,
    },
};

/// SSZ `ExecutionRequests()`: ten offsets, each to the end of the fixed part.
pub const EMPTY_EXECUTION_REQUESTS_PQ: [u8; 40] = {
    let mut ssz = [0; 40];
    let mut at = 0;
    while at < ssz.len() {
        ssz[at] = ssz.len() as u8;
        at += 4;
    }
    ssz
};

pub static EMPTY_EXECUTION_REQUESTS_PQ_ROOT: LazyLock<B256> =
    LazyLock::new(|| ExecutionRequestsPqView::hash_tree_root(&[]));

pub struct ExecutionRequestsPqView;

impl ProgressiveContainer for ExecutionRequestsPqView {
    const ACTIVE_FIELDS: B256 = active_fields(10, &[]);
}

impl ExecutionRequestsPqView {
    /// Deposits are unbounded per consensus-specs #5436.
    const LISTS: RequestLists<10> = RequestLists([
        RequestList::of::<DepositRequestView>("deposit", usize::MAX),
        RequestList::of::<WithdrawalRequestView>("withdrawal", MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD),
        RequestList::of::<ConsolidationRequestView>(
            "consolidation",
            MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD,
        ),
        RequestList::of::<BuilderDepositRequestView>(
            "builder_deposit",
            MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD,
        ),
        RequestList::of::<BuilderExitRequestView>(
            "builder_exit",
            MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD,
        ),
        RequestList::of::<ValidatorPqRegistrationRequestView>(
            "validator_pq_registration",
            MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD,
        ),
        RequestList::of::<BuilderPqRegistrationRequestView>(
            "builder_pq_registration",
            MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD,
        ),
        RequestList::of::<ValidatorPreregistrationRequestView>(
            "validator_preregistration",
            MAX_VALIDATOR_PREREGISTRATION_REQUESTS_PER_PAYLOAD,
        ),
        RequestList::of::<BuilderPreregistrationRequestView>(
            "builder_preregistration",
            MAX_BUILDER_PREREGISTRATION_REQUESTS_PER_PAYLOAD,
        ),
        RequestList::of::<VoluntaryExitRequestView>(
            "voluntary_exit",
            MAX_VOLUNTARY_EXIT_REQUESTS_PER_PAYLOAD,
        ),
    ]);

    pub fn sections(data: &[u8]) -> [&[u8]; 10] {
        Self::LISTS.sections(data)
    }

    pub fn compute_pre_fork_execution_requests_root(data: &[u8]) -> B256 {
        let roots = Self::LISTS.roots(data);
        mix_in_active_fields(&merkleize_progressive(&roots[..7]), &packed_active_fields(7))
    }

    pub fn check_canonical(data: &[u8]) -> bool {
        Self::LISTS.check_canonical(data)
    }

    /// Spec `verify_execution_requests_limits`.
    pub fn check_counts(data: &[u8]) -> Result<(), RequestCountOutOfBounds> {
        Self::LISTS.check_counts(data)
    }

    #[timed]
    pub fn hash_tree_root(data: &[u8]) -> B256 {
        Self::root_of_active_fields(&Self::LISTS.roots(data))
    }
}

impl FixedContainer for ValidatorPreregistrationRequestView {
    const SSZ_SIZE: usize = VALIDATOR_PREREGISTRATION_REQUEST_SIZE;

    #[timed]
    fn hash_tree_root(bytes: &[u8]) -> B256 {
        let request = bytes.try_into().unwrap();
        merkleize(&[
            hash_fixed_bytes(Self::pubkey(request)),
            *Self::withdrawal_credentials(request),
            hash_fixed_bytes(Self::vrf_root(request)),
        ])
    }
}

impl FixedContainer for BuilderPreregistrationRequestView {
    const SSZ_SIZE: usize = BUILDER_PREREGISTRATION_REQUEST_SIZE;

    #[timed]
    fn hash_tree_root(bytes: &[u8]) -> B256 {
        let request = bytes.try_into().unwrap();
        merkleize(&[
            hash_fixed_bytes(Self::pubkey(request)),
            *Self::withdrawal_credentials(request),
        ])
    }
}

impl FixedContainer for VoluntaryExitRequestView {
    const SSZ_SIZE: usize = VOLUNTARY_EXIT_REQUEST_SIZE;

    /// A single-field container's root is its field's root.
    #[timed]
    fn hash_tree_root(bytes: &[u8]) -> B256 {
        hash_fixed_bytes(Self::pubkey(bytes.try_into().unwrap()))
    }
}
