use std::{
    hash::Hash,
    io::{self, Write},
};

use silver_ssz::ssz_view::{BUILDER_PQ_DATA_SIZE, VALIDATOR_PQ_DATA_SIZE, XMSS_PUBKEY_SIZE};

use crate::{
    decompose::u64_le,
    merkle::{hash_fixed_bytes, merkleize, uint64_chunk},
    types::{B256, BLSPubkey},
};

pub type XmssPubkey = [u8; XMSS_PUBKEY_SIZE];

/// One element of an EIP-8483 registration list. `Key` names the registrant,
/// who holds at most one live registration.
pub trait PqRegistration: Copy + PartialEq + Send + Sync + 'static {
    type Key: Copy + Eq + Hash;
    const SSZ_SIZE: usize;
    const FIELD: &'static str;

    fn key(&self) -> Self::Key;
    /// Unique across the list's live registrations that hold one.
    fn xmss_pubkey(&self) -> Option<&XmssPubkey>;
    fn leaf(&self) -> B256;
    fn read_ssz(src: &[u8]) -> Self;
    fn write_ssz<W: Write>(&self, w: &mut W) -> io::Result<()>;
}

/// A registration whose `target_index` is another validator is a
/// consolidation into it, with zero `pq_data`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatorPqRegistration {
    pub validator_index: u64,
    /// The leanXMSS public key, plus VRF reserved bytes.
    pub pq_data: [u8; VALIDATOR_PQ_DATA_SIZE],
    pub target_index: u64,
    /// In ETH.
    pub sweep_threshold: u16,
}

impl ValidatorPqRegistration {
    pub fn own(
        validator_index: u64,
        pq_data: [u8; VALIDATOR_PQ_DATA_SIZE],
        sweep_threshold: u16,
    ) -> Self {
        Self { validator_index, pq_data, target_index: validator_index, sweep_threshold }
    }

    pub fn consolidation(validator_index: u64, target_index: u64) -> Self {
        debug_assert_ne!(validator_index, target_index);
        Self {
            validator_index,
            pq_data: [0; VALIDATOR_PQ_DATA_SIZE],
            target_index,
            sweep_threshold: 0,
        }
    }

    #[inline]
    pub fn is_for_itself(&self) -> bool {
        self.target_index == self.validator_index
    }
}

impl PqRegistration for ValidatorPqRegistration {
    type Key = u64;

    const FIELD: &'static str = "validator_pq_registrations";
    const SSZ_SIZE: usize = 8 + VALIDATOR_PQ_DATA_SIZE + 8 + 2;

    #[inline]
    fn key(&self) -> u64 {
        self.validator_index
    }

    #[inline]
    fn xmss_pubkey(&self) -> Option<&XmssPubkey> {
        self.is_for_itself().then(|| self.pq_data.first_chunk().expect("an XMSS public key prefix"))
    }

    #[inline]
    fn leaf(&self) -> B256 {
        merkleize(&[
            uint64_chunk(self.validator_index),
            hash_fixed_bytes(&self.pq_data),
            uint64_chunk(self.target_index),
            uint64_chunk(self.sweep_threshold.into()),
        ])
    }

    fn read_ssz(src: &[u8]) -> Self {
        let target_at = 8 + VALIDATOR_PQ_DATA_SIZE;
        Self {
            validator_index: u64_le(src, 0),
            pq_data: src[8..target_at].try_into().unwrap(),
            target_index: u64_le(src, target_at),
            sweep_threshold: u16::from_le_bytes([src[target_at + 8], src[target_at + 9]]),
        }
    }

    fn write_ssz<W: Write>(&self, w: &mut W) -> io::Result<()> {
        w.write_all(&self.validator_index.to_le_bytes())?;
        w.write_all(&self.pq_data)?;
        w.write_all(&self.target_index.to_le_bytes())?;
        w.write_all(&self.sweep_threshold.to_le_bytes())
    }
}

/// Keyed by public key: a builder index is reused once its builder withdrew.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuilderPqRegistration {
    pub builder_pubkey: BLSPubkey,
    pub pq_data: [u8; BUILDER_PQ_DATA_SIZE],
}

impl PqRegistration for BuilderPqRegistration {
    type Key = BLSPubkey;

    const FIELD: &'static str = "builder_pq_registrations";
    const SSZ_SIZE: usize = 48 + BUILDER_PQ_DATA_SIZE;

    #[inline]
    fn key(&self) -> BLSPubkey {
        self.builder_pubkey
    }

    #[inline]
    fn xmss_pubkey(&self) -> Option<&XmssPubkey> {
        Some(&self.pq_data)
    }

    #[inline]
    fn leaf(&self) -> B256 {
        merkleize(&[hash_fixed_bytes(&self.builder_pubkey), hash_fixed_bytes(&self.pq_data)])
    }

    fn read_ssz(src: &[u8]) -> Self {
        Self {
            builder_pubkey: src[..48].try_into().unwrap(),
            pq_data: src[48..Self::SSZ_SIZE].try_into().unwrap(),
        }
    }

    fn write_ssz<W: Write>(&self, w: &mut W) -> io::Result<()> {
        w.write_all(&self.builder_pubkey)?;
        w.write_all(&self.pq_data)
    }
}
