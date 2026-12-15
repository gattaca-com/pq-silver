use silver_beacon_state_data::{B256, Slot};
pub use silver_common::leanvm::{Claim, claim};
use silver_common::{
    LeafKey, PqVote, TRead,
    leanvm::MAX_PROOF_CLAIMS,
    ssz_view::{
        ATTESTATION_DATA_SIZE, AttestationDataView, SINGLE_ATT_PQ_SIZE, SigningRoot,
        SingleAttestationPqView, XMSSPubkey,
    },
};

pub(super) struct ClaimCheck {
    seen: [u64; MAX_PROOF_CLAIMS.div_ceil(64)],
    remaining: usize,
}

impl Default for ClaimCheck {
    fn default() -> Self {
        Self { seen: [0; MAX_PROOF_CLAIMS.div_ceil(64)], remaining: 0 }
    }
}

impl ClaimCheck {
    pub(super) fn reset(&mut self, len: usize) {
        self.seen[..len.div_ceil(64)].fill(0);
        self.remaining = len;
    }

    pub(super) fn mark(&mut self, index: usize) {
        let (word, bit) = (&mut self.seen[index / 64], 1 << (index % 64));
        if *word & bit == 0 {
            *word |= bit;
            self.remaining -= 1;
        }
    }

    pub(super) fn complete(&self) -> bool {
        self.remaining == 0
    }
}

/// A single attestation whose XMSS signature the beacon state tile has
/// verified, with the facts only that tile has. `single` is read through
/// `pin`.
pub struct VerifiedVote<'a> {
    pub pin: &'a TRead,
    pub single: &'a [u8; SINGLE_ATT_PQ_SIZE],
    pub data_root: B256,
    pub message: SigningRoot,
    pub pubkey: XMSSPubkey,
    pub validator: u32,
    /// Index in the committee, which has `committee_len` members.
    pub committee_position: usize,
    pub committee_len: usize,
    /// Of the vote's epoch.
    pub committees_per_slot: usize,
}

impl<'a> VerifiedVote<'a> {
    /// `None` once the ring has reused the single attestation.
    pub(super) fn new(pin: &'a TRead, vote: &PqVote) -> Option<Self> {
        let single = pin.buffer().ok()?.0.try_into().ok()?;
        Some(Self {
            pin,
            single,
            data_root: vote.data_root,
            message: vote.message,
            pubkey: vote.pubkey,
            validator: vote.validator,
            committee_position: vote.committee_position as usize,
            committee_len: vote.committee_len as usize,
            committees_per_slot: vote.committees_per_slot as usize,
        })
    }

    pub(super) fn leaf_key(&self) -> LeafKey {
        LeafKey {
            slot: self.slot(),
            committee_index: SingleAttestationPqView::committee_index(self.single),
            data_root: self.data_root,
        }
    }

    pub(super) fn arrival(&self) -> u64 {
        self.pin.seq()
    }

    pub(super) fn slot(&self) -> Slot {
        SingleAttestationPqView::data(self.single).slot()
    }

    pub(super) fn committee(&self) -> Committee {
        let data = *SingleAttestationPqView::data(self.single).as_bytes();
        Committee { data, index: SingleAttestationPqView::committee_index(self.single) as usize }
    }
}

/// One committee voting for one attestation data. Aggregates of two
/// committees share no claim.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct Committee {
    pub data: [u8; ATTESTATION_DATA_SIZE],
    pub index: usize,
}

impl Committee {
    pub(super) fn slot(&self) -> Slot {
        AttestationDataView::new(&self.data).slot()
    }
}

#[cfg(test)]
mod tests;
