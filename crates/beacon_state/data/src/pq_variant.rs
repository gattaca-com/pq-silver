mod aggregation_committee_window;
use std::io::{self, Write};

pub use aggregation_committee_window::{
    AGGREGATION_COMMITTEE_WINDOW_LEN, AGGREGATORS_PER_COMMITTEE, AggregationCommittee,
    AggregationCommitteeWindow,
};
pub use silver_preset::pq_variant::PQ_FORK_VERSION;
use silver_ssz::{
    ssz_hash::compute_signing_root,
    ssz_view::{SignedAggregateAndProofPqView, XMSSPubkey},
};

use crate::{
    B256, BLSPubkey, DecomposeError, EpochReadView, EpochWriteView, MIN_SEED_LOOKAHEAD,
    SLOTS_PER_EPOCH, StateReadView, decompose::common::u32_le, pq::KeyScheme, types::Slot,
    xmss::SignatureCheck,
};
pub const MIN_ATTESTATION_INCLUSION_DELAY_PQ: Slot = 2;

/// Only a new request may be dropped. Queued deposits always have a registry
/// key.
pub fn validator_deposit_pubkey(
    pubkey: &BLSPubkey,
    _withdrawal_credentials: &B256,
    _from_request: bool,
) -> Option<BLSPubkey> {
    Some(KeyScheme::Xmss.deposit_pubkey(pubkey))
}

impl<'a> SignatureCheck<'a> {
    pub fn aggregate_and_proof(
        signed: &'a [u8],
        aggregator_pubkey: &'a XMSSPubkey,
        domain: &B256,
    ) -> Self {
        Self {
            public_key: aggregator_pubkey,
            signing_root: compute_signing_root(
                &SignedAggregateAndProofPqView::message_root(signed),
                domain,
            ),
            signature: SignedAggregateAndProofPqView::signature(signed),
        }
    }
}

#[derive(Default)]
pub struct StateTail {
    pub aggregation_committee_window: AggregationCommitteeWindow,
}

// Epoch rolls reuse the destination window's retained SSZ allocation.
impl Clone for StateTail {
    fn clone(&self) -> Self {
        Self { aggregation_committee_window: self.aggregation_committee_window.clone() }
    }

    fn clone_from(&mut self, source: &Self) {
        self.aggregation_committee_window.clone_from(&source.aggregation_committee_window);
    }
}

impl StateTail {
    pub const WIDTH: usize = 51;
    pub const GAPS: &'static [usize] = &[8, 9, 10, 22, 23, 28, 46, 47];
    pub const ROOT_COUNT: usize = Self::WIDTH - Self::GAPS.len() - 42;
    pub(crate) const FIXED_SIZE: usize = size_of::<u32>();

    pub(crate) fn variable_start(ssz: &[u8], fixed_at: usize) -> usize {
        u32_le(ssz, fixed_at) as usize
    }

    pub(crate) fn decode(
        ssz: &[u8],
        _fixed_at: usize,
        variable_at: usize,
    ) -> Result<Self, DecomposeError> {
        Ok(Self {
            aggregation_committee_window: AggregationCommitteeWindow::from_ssz(
                &ssz[variable_at..],
            )?,
        })
    }

    pub(crate) fn variable_len(&self) -> usize {
        self.aggregation_committee_window.ssz_len()
    }

    pub(crate) fn write_fixed(&self, w: &mut impl Write, offset: u32) -> io::Result<()> {
        w.write_all(&offset.to_le_bytes())
    }

    pub(crate) fn write_variable(&self, w: &mut impl Write) -> io::Result<()> {
        self.aggregation_committee_window.write_ssz(w)
    }

    pub fn roots(&self) -> [B256; Self::ROOT_COUNT] {
        [self.aggregation_committee_window.hash_root()]
    }
}

impl<'a> EpochReadView<'a> {
    pub fn aggregation_committee_window(&self) -> &'a AggregationCommitteeWindow {
        &self.pq_tail().aggregation_committee_window
    }
}

impl EpochWriteView<'_> {
    pub fn rotate_aggregation_committee_window(
        &mut self,
        committees_per_slot: usize,
        committee: impl FnMut(usize, usize) -> AggregationCommittee,
    ) {
        self.pq_tail_mut().aggregation_committee_window.rotate(committees_per_slot, committee);
    }
}

impl StateReadView<'_> {
    /// `None` outside the aggregation committee window.
    pub fn aggregators(
        &self,
        slot: Slot,
        committee_index: usize,
    ) -> Option<impl Iterator<Item = u64> + '_> {
        let window_epoch = (slot / SLOTS_PER_EPOCH + 1).checked_sub(self.slot.current_epoch())?;
        if window_epoch > MIN_SEED_LOOKAHEAD + 1 {
            return None;
        }
        let window_slot = (window_epoch * SLOTS_PER_EPOCH + slot % SLOTS_PER_EPOCH) as usize;
        Some(self.epoch.aggregation_committee_window().aggregators(window_slot, committee_index))
    }
}
