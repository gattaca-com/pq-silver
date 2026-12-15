use std::io::{self, Write};

pub use silver_preset::pq_variant::PQ_FORK_VERSION;

use crate::{
    B256, BLSPubkey, DecomposeError, MIN_ATTESTATION_INCLUSION_DELAY, pq::KeyScheme, types::Slot,
};

/// Only a new request may be dropped. Queued deposits always have a registry
/// key.
pub fn validator_deposit_pubkey(
    pubkey: &BLSPubkey,
    _withdrawal_credentials: &B256,
    _from_request: bool,
) -> Option<BLSPubkey> {
    Some(KeyScheme::Xmss.deposit_pubkey(pubkey))
}

pub const MIN_ATTESTATION_INCLUSION_DELAY_PQ: Slot = MIN_ATTESTATION_INCLUSION_DELAY;

#[derive(Clone, Default)]
pub struct StateTail {}

impl StateTail {
    pub const WIDTH: usize = 50;
    pub const GAPS: &'static [usize] = &[8, 9, 10, 22, 23, 28, 46, 47];
    pub const ROOT_COUNT: usize = Self::WIDTH - Self::GAPS.len() - 42;
    pub(crate) const FIXED_SIZE: usize = 0;

    pub(crate) fn variable_start(ssz: &[u8], _fixed_at: usize) -> usize {
        ssz.len()
    }

    pub(crate) fn decode(
        _ssz: &[u8],
        _fixed_at: usize,
        _variable_at: usize,
    ) -> Result<Self, DecomposeError> {
        Ok(Self::default())
    }

    pub(crate) fn variable_len(&self) -> usize {
        0
    }

    pub(crate) fn write_fixed(&self, w: &mut impl Write, _offset: u32) -> io::Result<()> {
        w.write_all(&[])
    }

    pub(crate) fn write_variable(&self, w: &mut impl Write) -> io::Result<()> {
        w.write_all(&[])
    }

    pub fn roots(&self) -> [B256; Self::ROOT_COUNT] {
        []
    }
}
