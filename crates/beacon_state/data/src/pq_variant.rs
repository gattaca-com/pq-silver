use std::io::{self, Write};

pub use silver_preset::pq_variant::PQ_FORK_VERSION;

use crate::{
    AggregationCommitteeWindow, B256, DecomposeError, decompose::common::u32_le, types::Slot,
};
pub const MIN_ATTESTATION_INCLUSION_DELAY_PQ: Slot = 2;

#[derive(Clone, Default)]
pub struct StateTail {
    pub aggregation_committee_window: AggregationCommitteeWindow,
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
