use silver_beacon_state_data::{
    B256, BodyFork, BodyOffsets, BuilderPendingWithdrawal, EpochView, SLOTS_PER_EPOCH, Slot,
    SpecConfig, StateWriterView,
};
use silver_common::{
    ssz_hash_gloas::{
        EMPTY_EXECUTION_REQUESTS, EMPTY_EXECUTION_REQUESTS_ROOT, ExecutionRequestsView,
        RequestCountOutOfBounds,
    },
    ssz_hash_pq::{
        EMPTY_EXECUTION_REQUESTS_PQ, EMPTY_EXECUTION_REQUESTS_PQ_ROOT, ExecutionRequestsPqView,
    },
    ssz_view::ExecutionPayloadBidView,
};

use super::{
    bid::bid_message,
    builders::{
        BUILDER_DEPOSIT_SSZ, BUILDER_EXIT_SSZ, process_builder_deposit_request,
        process_builder_exit_request, process_builder_preregistration_requests,
        settle_builder_payment,
    },
};
use crate::{
    error::ParentExecutionPayloadError as E,
    stf::{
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
    body: &BodyOffsets,
    parent_slot: Slot,
) -> Result<(), E> {
    let is_pq = body.fork() == BodyFork::Pq;
    let bid = body.signed_bid().and_then(|bid| bid_message(bid, is_pq)).ok_or(E::Malformed)?;
    let requests = body.parent_execution_requests();
    let layout = RequestsLayout::for_fork(is_pq);
    let bid_parent_block_hash: [u8; 32] = *ExecutionPayloadBidView::parent_block_hash(bid);
    let parent_bid_block_hash = view.slot.state().latest_execution_payload_bid.block_hash;

    if bid_parent_block_hash != parent_bid_block_hash {
        // Parent was EMPTY: no execution requests may be carried.
        if layout.hash_tree_root(requests) != layout.empty_root() {
            return Err(E::EmptyParentHasRequests);
        }
        return Ok(());
    }

    // Parent was FULL: the carried requests must match the parent bid's commitment.
    let expected = view.slot.state().latest_execution_payload_bid.execution_requests_root;
    let got = layout.hash_tree_root(requests);
    if got != expected {
        return Err(E::RequestsRootMismatch { expected, got });
    }
    layout.check_counts(requests)?;
    apply_parent_execution_payload(view, epoch, cfg, requests, parent_slot);
    Ok(())
}

/// Gloas `ExecutionRequests` or PQ's, which adds preregistration and
/// voluntary exit requests.
#[derive(Clone, Copy)]
pub(crate) enum RequestsLayout {
    Gloas,
    Pq,
}

impl RequestsLayout {
    pub(crate) fn for_fork(is_pq: bool) -> Self {
        if is_pq { Self::Pq } else { Self::Gloas }
    }

    pub(crate) fn hash_tree_root(self, requests: &[u8]) -> B256 {
        match self {
            Self::Gloas => ExecutionRequestsView::hash_tree_root(requests),
            Self::Pq => ExecutionRequestsPqView::hash_tree_root(requests),
        }
    }

    pub(crate) fn empty(self) -> &'static [u8] {
        match self {
            Self::Gloas => &EMPTY_EXECUTION_REQUESTS,
            Self::Pq => &EMPTY_EXECUTION_REQUESTS_PQ,
        }
    }

    pub(crate) fn empty_root(self) -> B256 {
        match self {
            Self::Gloas => *EMPTY_EXECUTION_REQUESTS_ROOT,
            Self::Pq => *EMPTY_EXECUTION_REQUESTS_PQ_ROOT,
        }
    }

    pub(crate) fn check_canonical(self, requests: &[u8]) -> bool {
        match self {
            Self::Gloas => ExecutionRequestsView::check_canonical(requests),
            Self::Pq => ExecutionRequestsPqView::check_canonical(requests),
        }
    }

    pub(crate) fn check_counts(self, requests: &[u8]) -> Result<(), RequestCountOutOfBounds> {
        match self {
            Self::Gloas => ExecutionRequestsView::check_counts(requests),
            Self::Pq => ExecutionRequestsPqView::check_counts(requests),
        }
    }

    /// The eight PQ request lists; Gloas has no lists past builder exits.
    pub(crate) fn sections(self, requests: &[u8]) -> [&[u8]; 8] {
        match self {
            Self::Gloas => {
                let [deposits, withdrawals, consolidations, builder_deposits, builder_exits] =
                    ExecutionRequestsView::sections(requests);
                [
                    deposits,
                    withdrawals,
                    consolidations,
                    builder_deposits,
                    builder_exits,
                    &[],
                    &[],
                    &[],
                ]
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
    let [
        deposits,
        withdrawals,
        consolidations,
        builder_deposits,
        builder_exits,
        validator_preregistrations,
        builder_preregistrations,
        voluntary_exits,
    ] = RequestsLayout::for_fork(epoch.is_pq(view.imm)).sections(requests);
    // A preregistration request reveals its key before the block lands.
    // A deposit for that key in the same payload then has to match the binding.
    process_validator_preregistration_requests(view, validator_preregistrations);
    process_builder_preregistration_requests(view, builder_preregistrations);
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
    process_voluntary_exit_requests(view, cfg, voluntary_exits);

    let slot = view.slot.state_mut();
    slot.set_payload_available(parent_slot, true);
    slot.latest_block_hash = parent_block_hash;
}

#[cfg(test)]
mod tests {
    use silver_beacon_state_data::BeaconState;

    use super::*;

    const GENESIS: &str =
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/pq/genesis.ssz_snappy");

    /// PQ execution requests with one deposit and one preregistration.
    fn requests(deposit: &[u8], preregistration: &[u8]) -> Vec<u8> {
        let lists: [&[u8]; 8] = [deposit, &[], &[], &[], &[], preregistration, &[], &[]];
        let mut offset = 4 * lists.len();
        let mut ssz = Vec::new();
        for list in lists {
            ssz.extend_from_slice(&(offset as u32).to_le_bytes());
            offset += list.len();
        }
        lists.iter().for_each(|list| ssz.extend_from_slice(list));
        ssz
    }

    #[test]
    fn preregistration_before_deposit_for_same_pubkey() {
        let ssz = snap::Decoder::new().decompress_vec(&std::fs::read(GENESIS).unwrap()).unwrap();
        let cfg = SpecConfig {
            gloas_fork_epoch: 0,
            eip8483_fork_epoch: 0,
            pq_fork_epoch: 0,
            ..SpecConfig::reference()
        };
        let mut bs = BeaconState::decompose(&ssz, &cfg, None).unwrap();
        let sid = bs.roll_fresh();
        let (mut view, epoch, _) = bs.roll_from(sid);
        let epoch = epoch.view_opt(sid.epoch_idx);

        let pubkey = [0x42; 32];
        let vrf_root = [0x88; 32];
        let mut owner = [0; 32];
        owner[0] = 0x01;
        owner[12..].fill(0x66);
        let mut attacker = owner;
        attacker[12..].fill(0x77);
        let preregistration = [pubkey, owner, vrf_root].concat();
        // The same key with other withdrawal credentials, in the same payload.
        let deposit = [
            &[0; 16][..],
            &pubkey,
            &attacker,
            &32_000_000_000u64.to_le_bytes(),
            &vrf_root,
            &[0; 64],
            &0u64.to_le_bytes(),
        ]
        .concat();
        let pending_deposits = view.pending.deposits.reader().len();

        apply_parent_execution_payload(
            &mut view,
            &epoch,
            &cfg,
            &requests(&deposit, &preregistration),
            0,
        );

        assert_eq!(view.pending.deposits.reader().len(), pending_deposits);
        let preregistrations: Vec<_> = view.preregistrations.validators().reader().iter().collect();
        assert_eq!(preregistrations.len(), 1);
        assert_eq!(preregistrations[0].pubkey, pubkey);
        assert_eq!(preregistrations[0].withdrawal_credentials, owner);
    }
}
