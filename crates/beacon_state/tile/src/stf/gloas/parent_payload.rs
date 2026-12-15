use silver_beacon_state_data::{
    B256, BodyOffsets, BuilderPendingWithdrawal, EpochView, ForkName, SLOTS_PER_EPOCH, Slot,
    SpecConfig, StateWriterView,
};
use silver_common::{
    ssz_hash_gloas::{
        ExecutionRequestsView, RequestCountOutOfBounds, RequestsLayout as BlsRequestsLayout,
    },
    ssz_hash_pq::{
        EMPTY_EXECUTION_REQUESTS_PQ, EMPTY_EXECUTION_REQUESTS_PQ_ROOT, ExecutionRequestsPqView,
    },
    ssz_view::ExecutionPayloadBidView,
};

use super::builders::{
    BUILDER_DEPOSIT_SSZ, BUILDER_EXIT_SSZ, process_builder_deposit_request,
    process_builder_exit_request, process_builder_preregistration_requests, settle_builder_payment,
};
use crate::{
    error::ParentExecutionPayloadError as E,
    stf::{
        heze::{
            process_builder_pq_registration_requests, process_validator_pq_registration_requests,
        },
        process_consolidation_requests, process_deposit_requests,
        process_validator_preregistration_requests, process_voluntary_exit_requests,
        process_withdrawal_requests,
    },
};

const SPE: usize = SLOTS_PER_EPOCH as usize;

/// Validate and apply the parent block's execution payload. The
/// child's bid declares the parent FULL (matching `parent_block_hash`) or
/// EMPTY; FULL applies the parent's deferred execution requests and settles its
/// builder payment, EMPTY must carry no requests.
pub fn process_parent_execution_payload(
    view: &mut StateWriterView,
    epoch: &EpochView,
    cfg: &SpecConfig,
    body: &BodyOffsets<'_>,
    parent_slot: Slot,
) -> Result<(), E> {
    let bid = body.bid().ok_or(E::Malformed)?;
    let requests = body.parent_execution_requests();
    let bid_parent_block_hash = *ExecutionPayloadBidView::parent_block_hash(bid);
    let parent_bid = &view.slot.state().latest_execution_payload_bid;

    let layout = RequestsLayout::for_fork(epoch.fork_name(view.imm));
    if !layout.check_canonical(requests) {
        return Err(E::Malformed);
    }

    if bid_parent_block_hash != parent_bid.block_hash {
        // Parent was EMPTY: no execution requests may be carried.
        if requests != layout.empty() {
            return Err(E::EmptyParentHasRequests);
        }
        return Ok(());
    }

    // Parent was FULL: the carried requests must match the parent bid's
    // commitment. A bid from before Heze committed to the Gloas container,
    // which the upgrade cannot recompute.
    let got =
        if layout == RequestsLayout::Pq && parent_bid.slot / SLOTS_PER_EPOCH < cfg.pq_fork_epoch {
            if layout.sections(requests)[7..].iter().any(|list| !list.is_empty()) {
                return Err(E::Malformed);
            }
            ExecutionRequestsPqView::compute_pre_fork_execution_requests_root(requests)
        } else if layout == RequestsLayout::Heze &&
            parent_bid.slot / SLOTS_PER_EPOCH < cfg.heze_fork_epoch
        {
            let [.., validator_pq_registrations, builder_pq_registrations] =
                ExecutionRequestsView::sections(requests);
            if !validator_pq_registrations.is_empty() || !builder_pq_registrations.is_empty() {
                return Err(E::PqRegistrationsBeforeHeze);
            }
            ExecutionRequestsView::hash_tree_root_as(requests, BlsRequestsLayout::Gloas)
        } else {
            layout.hash_tree_root(requests)
        };
    let expected = parent_bid.execution_requests_root;
    if got != expected {
        return Err(E::RequestsRootMismatch { expected, got });
    }
    layout.check_counts(requests)?;
    apply_parent_execution_payload(view, epoch, cfg, requests, parent_slot);
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RequestsLayout {
    Gloas,
    Heze,
    Pq,
}

impl RequestsLayout {
    pub(crate) fn for_fork(fork: ForkName) -> Self {
        match fork {
            ForkName::Pq => Self::Pq,
            ForkName::Heze => Self::Heze,
            _ => Self::Gloas,
        }
    }

    pub(crate) fn to_layout(self, requests: &[u8]) -> Box<[u8]> {
        match self {
            Self::Pq if BlsRequestsLayout::of(requests) == Some(BlsRequestsLayout::Heze) => {
                let mut out = Vec::with_capacity(requests.len() + 12);
                for offset in requests[..28].as_chunks::<4>().0 {
                    out.extend_from_slice(&(u32::from_le_bytes(*offset) + 12).to_le_bytes());
                }
                out.extend_from_slice(
                    [(requests.len() as u32 + 12).to_le_bytes(); 3].as_flattened(),
                );
                out.extend_from_slice(&requests[28..]);
                out.into()
            }
            Self::Pq => requests.into(),
            Self::Gloas | Self::Heze => ExecutionRequestsView::to_layout(
                requests,
                BlsRequestsLayout::for_fork(self == Self::Heze),
            ),
        }
    }

    pub(crate) fn hash_tree_root(self, requests: &[u8]) -> B256 {
        match self {
            Self::Gloas | Self::Heze => ExecutionRequestsView::hash_tree_root(requests),
            Self::Pq => ExecutionRequestsPqView::hash_tree_root(requests),
        }
    }

    pub(crate) fn empty(self) -> &'static [u8] {
        match self {
            Self::Gloas => BlsRequestsLayout::Gloas.empty(),
            Self::Heze => BlsRequestsLayout::Heze.empty(),
            Self::Pq => &EMPTY_EXECUTION_REQUESTS_PQ,
        }
    }

    pub(crate) fn empty_root(self) -> B256 {
        match self {
            Self::Gloas => BlsRequestsLayout::Gloas.empty_root(),
            Self::Heze => BlsRequestsLayout::Heze.empty_root(),
            Self::Pq => *EMPTY_EXECUTION_REQUESTS_PQ_ROOT,
        }
    }

    pub(crate) fn check_canonical(self, requests: &[u8]) -> bool {
        match self {
            Self::Gloas | Self::Heze => {
                BlsRequestsLayout::of(requests) ==
                    Some(BlsRequestsLayout::for_fork(self == Self::Heze)) &&
                    ExecutionRequestsView::check_canonical(requests)
            }
            Self::Pq => ExecutionRequestsPqView::check_canonical(requests),
        }
    }

    pub(crate) fn check_counts(self, requests: &[u8]) -> Result<(), RequestCountOutOfBounds> {
        match self {
            Self::Gloas | Self::Heze => ExecutionRequestsView::check_counts(requests),
            Self::Pq => ExecutionRequestsPqView::check_counts(requests),
        }
    }

    pub(crate) fn sections(self, requests: &[u8]) -> [&[u8]; 10] {
        match self {
            Self::Gloas | Self::Heze => {
                let mut sections: [&[u8]; 10] = [&[]; 10];
                sections[..7].copy_from_slice(&ExecutionRequestsView::sections(requests));
                sections
            }
            Self::Pq => ExecutionRequestsPqView::sections(requests),
        }
    }
}

pub(crate) fn apply_parent_execution_payload(
    view: &mut StateWriterView,
    epoch: &EpochView,
    cfg: &SpecConfig,
    requests: &[u8],
    parent_slot: Slot,
) {
    let (parent_value, parent_fee_recipient, parent_builder_index, parent_block_hash) = {
        let pb = &view.slot.state().latest_execution_payload_bid;
        (pb.value, pb.fee_recipient, pb.builder_index, pb.block_hash)
    };
    let current_epoch = view.slot.state().slot / SLOTS_PER_EPOCH;
    let parent_epoch = parent_slot / SLOTS_PER_EPOCH;
    let finalized_epoch = epoch.state().finalized_checkpoint.epoch;

    // Settled before the requests, so a builder exit sees the payment still
    // pending. The window entry is used, or a direct withdrawal once it aged out.
    if parent_epoch == current_epoch {
        settle_builder_payment(view, SPE + (parent_slot % SLOTS_PER_EPOCH) as usize);
    } else if current_epoch > 0 && parent_epoch == current_epoch - 1 {
        settle_builder_payment(view, (parent_slot % SLOTS_PER_EPOCH) as usize);
    } else if parent_value > 0 {
        view.pending.builder_withdrawals.push(BuilderPendingWithdrawal {
            fee_recipient: parent_fee_recipient,
            amount: parent_value,
            builder_index: parent_builder_index,
        });
    }

    // The parent's deferred execution requests apply at this (child) slot.
    let layout = RequestsLayout::for_fork(epoch.fork_name(view.imm));
    let [
        deposits,
        withdrawals,
        consolidations,
        builder_deposits,
        builder_exits,
        validator_registrations,
        builder_registrations,
        validator_requests,
        builder_requests,
        voluntary_exits,
    ] = layout.sections(requests);
    process_deposit_requests(view, deposits);
    process_withdrawal_requests(view, cfg, withdrawals);
    process_consolidation_requests(view, cfg, consolidations);
    for i in 0..builder_deposits.len() / BUILDER_DEPOSIT_SSZ {
        process_builder_deposit_request(
            view,
            cfg,
            &builder_deposits[i * BUILDER_DEPOSIT_SSZ..][..BUILDER_DEPOSIT_SSZ],
        );
    }
    for i in 0..builder_exits.len() / BUILDER_EXIT_SSZ {
        process_builder_exit_request(
            view,
            cfg,
            finalized_epoch,
            &builder_exits[i * BUILDER_EXIT_SSZ..][..BUILDER_EXIT_SSZ],
        );
    }
    match layout {
        RequestsLayout::Pq => {
            process_validator_preregistration_requests(view, validator_requests);
            process_builder_preregistration_requests(view, builder_requests);
            process_voluntary_exit_requests(view, cfg, voluntary_exits);
        }
        RequestsLayout::Heze => {
            process_validator_pq_registration_requests(view, validator_registrations);
            process_builder_pq_registration_requests(view, builder_registrations);
        }
        RequestsLayout::Gloas => {}
    }

    let slot = view.slot.state_mut();
    slot.set_payload_available(parent_slot, true);
    slot.latest_block_hash = parent_block_hash;
}

#[cfg(test)]
mod tests {
    use silver_beacon_state_data::{
        BodyFork, EpochState, EpochStateFinalized, ExecutionPayloadBid, Fork, pq::PQ_FORK_VERSION,
    };
    use silver_ssz::{
        block_body::BeaconBlockBodyPq,
        ssz_view::{
            BUILDER_PREREGISTRATION_REQUEST_SIZE, VALIDATOR_PREREGISTRATION_REQUEST_SIZE,
            VOLUNTARY_EXIT_REQUEST_SIZE, VRF_PROOF_SIZE, XMSS_SIGNATURE_SIZE,
        },
    };

    use super::*;
    use crate::test_state::TestState;

    const PARENT_HASH: B256 = [1; 32];
    const PARENT_SLOT: Slot = SLOTS_PER_EPOCH - 1;

    fn at_pq_fork(requests: &[u8], commitment: B256, parent_block_hash: B256) -> Result<(), E> {
        let cfg = SpecConfig {
            pq_fork_epoch: 1,
            heze_fork_epoch: 0,
            gloas_fork_epoch: 0,
            ..SpecConfig::mainnet()
        };
        let mut state = TestState::new(
            EpochStateFinalized::from_state(EpochState {
                fork: Fork { current_version: PQ_FORK_VERSION, epoch: 1, ..Default::default() },
                ..Default::default()
            }),
            &[],
        );
        let (mut view, epoch, _) = state.view();
        view.slot.state_mut().slot = SLOTS_PER_EPOCH;
        view.slot.state_mut().latest_execution_payload_bid = ExecutionPayloadBid {
            slot: PARENT_SLOT,
            block_hash: PARENT_HASH,
            execution_requests_root: commitment,
            ..Default::default()
        };
        let mut signed_bid = Vec::new();
        ExecutionPayloadBid { parent_block_hash, ..Default::default() }
            .write_signed_ssz(&[0; XMSS_SIGNATURE_SIZE], &mut signed_bid);
        let body = BeaconBlockBodyPq {
            randao_reveal: &[0; VRF_PROOF_SIZE],
            graffiti: &[0; 32],
            proposer_slashings: &[],
            attester_slashings: &[],
            attestations: &[],
            signed_execution_payload_bid: &signed_bid,
            parent_execution_requests: requests,
            tail: &[],
        };
        let mut bytes = vec![0; body.ssz_len()];
        body.encode(&mut bytes);
        let body = BodyOffsets::validated(&bytes, BodyFork::Pq).unwrap();
        let result = process_parent_execution_payload(
            &mut view,
            &epoch.finalized_view(),
            &cfg,
            &body,
            PARENT_SLOT,
        );
        let applied = result.is_ok() && parent_block_hash == PARENT_HASH;
        assert_eq!(view.slot.state().payload_available(PARENT_SLOT), applied);
        assert_eq!(
            view.slot.state().latest_block_hash,
            if applied { PARENT_HASH } else { [0; 32] }
        );
        result
    }

    #[test]
    fn full_heze_parent_requires_heze_commitment_and_empty_pq_lists() {
        let heze_root = RequestsLayout::Heze.empty_root();
        let empty = RequestsLayout::Pq.empty();
        at_pq_fork(empty, heze_root, PARENT_HASH).unwrap();
        assert!(matches!(
            at_pq_fork(empty, RequestsLayout::Pq.empty_root(), PARENT_HASH),
            Err(E::RequestsRootMismatch { .. })
        ));

        for (list, size) in [
            (7, VALIDATOR_PREREGISTRATION_REQUEST_SIZE),
            (8, BUILDER_PREREGISTRATION_REQUEST_SIZE),
            (9, VOLUNTARY_EXIT_REQUEST_SIZE),
        ] {
            let mut requests = empty.to_vec();
            let end = (requests.len() + size) as u32;
            for offset in requests[4 * (list + 1)..].chunks_exact_mut(4) {
                offset.copy_from_slice(&end.to_le_bytes());
            }
            requests.resize(end as usize, 1);
            assert!(matches!(at_pq_fork(&requests, heze_root, PARENT_HASH), Err(E::Malformed)));
        }
    }

    #[test]
    fn empty_heze_parent_carries_only_empty_pq_requests() {
        let mut requests = RequestsLayout::Pq.empty().to_vec();
        at_pq_fork(&requests, [2; 32], [0; 32]).unwrap();
        requests.extend([1; VOLUNTARY_EXIT_REQUEST_SIZE]);
        assert!(matches!(at_pq_fork(&requests, [2; 32], [0; 32]), Err(E::EmptyParentHasRequests)));
    }
}
