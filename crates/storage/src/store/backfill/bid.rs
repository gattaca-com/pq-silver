use silver_beacon_state_data::{
    BUILDER_INDEX_SELF_BUILD, BeaconStateReader, SLOTS_PER_EPOCH, SpecConfig, StateReadView,
    bls::{self, DOMAIN_BEACON_BUILDER},
    pq::xmss_pubkey,
    xmss::SignatureCheck,
};
use silver_common::{
    ExecutionBlockHeader, MAX_BLOBS_PER_BLOCK, SignedBlockLayout,
    merkle::B256,
    ssz_hash_gloas::{ExecutionRequestsView, RequestsLayout},
    ssz_hash_pq::ExecutionRequestsPqView,
    ssz_view::{
        BYTES_PER_KZG_COMMITMENT, ExecutionPayloadBidView,
        ExecutionPayloadEnvelopeView as Envelope, ExecutionPayloadView as Payload,
        SignedExecutionPayloadEnvelopePqView, SignedExecutionPayloadEnvelopeView,
    },
};

pub(super) struct Commitments {
    bytes: [u8; MAX_BLOBS_PER_BLOCK * BYTES_PER_KZG_COMMITMENT],
    len: usize,
}

impl Commitments {
    /// `None` for a list longer than any valid block carries.
    fn new(commitments: &[u8]) -> Option<Self> {
        let mut bytes = [0u8; MAX_BLOBS_PER_BLOCK * BYTES_PER_KZG_COMMITMENT];
        bytes.get_mut(..commitments.len())?.copy_from_slice(commitments);
        Some(Self { bytes, len: commitments.len() })
    }

    pub(super) fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

pub(super) struct Bid {
    proposer_index: u64,
    parent_root: B256,
    parent_hash: B256,
    builder_index: u64,
    prev_randao: B256,
    gas_limit: u64,
    block_hash: B256,
    requests_root: B256,
    pub(super) commitments: Commitments,
}

impl Bid {
    pub(super) fn of(block: &[u8], layout: SignedBlockLayout) -> Option<Self> {
        let bid = layout.bid(block)?;
        Some(Self {
            proposer_index: layout.proposer_index(block),
            parent_root: layout.parent_root(block),
            parent_hash: *ExecutionPayloadBidView::parent_block_hash(bid),
            builder_index: ExecutionPayloadBidView::builder_index(bid),
            prev_randao: *ExecutionPayloadBidView::prev_randao(bid),
            gas_limit: ExecutionPayloadBidView::gas_limit(bid),
            block_hash: *ExecutionPayloadBidView::block_hash(bid),
            requests_root: *ExecutionPayloadBidView::execution_requests_root(bid),
            commitments: Commitments::new(ExecutionPayloadBidView::blob_kzg_commitments(bid))?,
        })
    }

    pub(super) fn matches_envelope(
        &self,
        signed: &[u8],
        slot: u64,
        spec: &SpecConfig,
        state: &BeaconStateReader,
    ) -> bool {
        let layout = SignedBlockLayout::at_slot(spec, slot);
        let canonical = match layout {
            SignedBlockLayout::Fulu => false,
            SignedBlockLayout::Gloas | SignedBlockLayout::Heze => {
                SignedExecutionPayloadEnvelopeView::check_canonical(signed)
            }
            SignedBlockLayout::Pq => SignedExecutionPayloadEnvelopePqView::check_canonical(signed),
        };
        if !canonical {
            return false;
        }
        let envelope = layout.envelope_message(signed).expect("canonical envelope");
        let payload = Envelope::payload(envelope);
        // The finalized root index already matched beacon_block_root to this slot.
        Envelope::builder_index(envelope) == self.builder_index &&
            *Envelope::parent_beacon_block_root(envelope) == self.parent_root &&
            Payload::slot_number(payload) == slot &&
            *Payload::parent_hash(payload) == self.parent_hash &&
            *Payload::prev_randao(payload) == self.prev_randao &&
            Payload::gas_limit(payload) == self.gas_limit &&
            *Payload::block_hash(payload) == self.block_hash &&
            self.matches_commitments(layout, payload, Envelope::execution_requests(envelope)) &&
            state.read(|view| self.verify_signature(&view, signed, slot, spec)).unwrap_or(false)
    }

    fn matches_commitments(
        &self,
        layout: SignedBlockLayout,
        payload: &[u8],
        requests: &[u8],
    ) -> bool {
        if layout == SignedBlockLayout::Pq {
            ExecutionRequestsPqView::check_counts(requests).is_ok() &&
                ExecutionRequestsPqView::hash_tree_root(requests) == self.requests_root &&
                ExecutionBlockHeader::with_request_lists(
                    payload,
                    &self.parent_root,
                    ExecutionRequestsPqView::sections(requests),
                )
                .is_some_and(|header| header.hash() == self.block_hash)
        } else {
            let expected = RequestsLayout::for_fork(layout == SignedBlockLayout::Heze);
            RequestsLayout::of(requests) == Some(expected) &&
                ExecutionRequestsView::check_counts(requests).is_ok() &&
                ExecutionRequestsView::hash_tree_root(requests) == self.requests_root &&
                ExecutionBlockHeader::gloas(payload, &self.parent_root, requests)
                    .is_some_and(|header| header.hash() == self.block_hash)
        }
    }

    fn verify_signature(
        &self,
        view: &StateReadView,
        signed: &[u8],
        slot: u64,
        spec: &SpecConfig,
    ) -> bool {
        if view.slot.slot_number() < slot {
            return false;
        }
        let epoch = slot / SLOTS_PER_EPOCH;
        let pq = spec.is_pq_at(epoch);
        if view.is_pq() != pq {
            // A PQ state no longer holds the BLS keys of earlier blocks.
            return !pq;
        }
        let pubkey = if self.builder_index == BUILDER_INDEX_SELF_BUILD {
            let proposer = self.proposer_index as usize;
            if proposer >= view.validators.count() {
                return false;
            }
            view.validators.pubkey(proposer)
        } else {
            let Some(builder) = view.builders.get(self.builder_index as usize) else { return true };
            if builder.deposit_epoch >= epoch {
                return true;
            }
            &builder.pubkey
        };
        let domain = bls::compute_domain(
            DOMAIN_BEACON_BUILDER,
            spec.fork_version_at(epoch),
            &view.imm.genesis_validators_root,
        );
        if pq {
            SignatureCheck::execution_payload_envelope(signed, xmss_pubkey(pubkey), &domain)
                .is_some_and(|check| check.verify())
        } else {
            let root =
                Envelope::hash_tree_root(SignedExecutionPayloadEnvelopeView::message(signed));
            let signature = SignedExecutionPayloadEnvelopeView::signature(signed);
            bls::verify_one_compressed(
                pubkey,
                signature,
                &bls::compute_signing_root(&root, &domain),
            )
        }
    }
}

#[cfg(test)]
mod tests;
