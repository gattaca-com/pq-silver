use flux_profiler::timed;

use super::{
    delta::EpochStateDelta, effective_increments::EffectiveIncrements, ptc_window::PtcWindow,
};
use crate::{
    decompose::{
        common::{F17, F18, F19, F20, F29, F37, StateLayout, read_checkpoint, read_fork, u64_le},
        gloas::{G_DEPOSIT_BALANCE_TO_CONSUME, G_PROPOSER_LOOKAHEAD, G_PTC_WINDOW},
    },
    gloas::PTC_WINDOW_LEN,
    pq::PQ_FORK_VERSION,
    pq_variant::StateTail,
    types::{EpochState, PTC_SIZE_PQ},
};

// size: ~680 B stack (Box headers + EpochState); the 393 KB PTC window and its
// 3 KB of cached roots are the only heap.
#[derive(Clone, Default)]
pub struct EpochStateFinalized {
    pub(crate) state: EpochState,
    /// [New in Gloas]
    pub(crate) ptc_window: PtcWindow,
    pub(crate) pq_tail: StateTail,
    pub(crate) increments: EffectiveIncrements,
}

impl EpochStateFinalized {
    #[inline]
    pub fn state(&self) -> &EpochState {
        &self.state
    }

    /// The published base is mutated only via [`promote`](Self::promote).
    pub fn from_state(state: EpochState) -> Self {
        let ptc_window = if state.fork.current_version == PQ_FORK_VERSION {
            PtcWindow::new(vec![0; PTC_WINDOW_LEN * PTC_SIZE_PQ].into_boxed_slice())
        } else {
            PtcWindow::default()
        };
        Self {
            state,
            ptc_window,
            pq_tail: StateTail::default(),
            increments: EffectiveIncrements::default(),
        }
    }

    pub(crate) fn with_increments(mut self, effective_balances: impl Iterator<Item = u64>) -> Self {
        self.increments.refill(effective_balances);
        self
    }

    /// Adopt a fork's delta as the base — the data half of finalization.
    pub(super) fn promote(&mut self, delta: &EpochStateDelta) {
        self.state = delta.state;
        self.ptc_window.clone_from(&delta.ptc_window);
        self.pq_tail.clone_from(&delta.pq_tail);
        self.increments.clone_from(&delta.increments);
    }

    #[timed]
    pub(crate) fn from_ssz_fulu(ssz: &[u8]) -> Self {
        Self { state: read_epoch_state(ssz, StateLayout::Fulu, F37, F29), ..Default::default() }
    }

    pub(crate) fn from_ssz_gloas(ssz: &[u8], layout: StateLayout) -> Self {
        let ptc_window_at = layout.at(G_PTC_WINDOW);
        let ptc_window = (0..PTC_WINDOW_LEN * layout.ptc_size())
            .map(|i| u64_le(ssz, ptc_window_at + i * size_of::<u64>()))
            .collect();

        Self {
            state: read_epoch_state(
                ssz,
                layout,
                layout.at(G_PROPOSER_LOOKAHEAD),
                layout.at(G_DEPOSIT_BALANCE_TO_CONSUME),
            ),
            ptc_window: PtcWindow::new(ptc_window),
            pq_tail: StateTail::default(),
            increments: EffectiveIncrements::default(),
        }
    }
}

fn read_epoch_state(
    ssz: &[u8],
    layout: StateLayout,
    lookahead_off: usize,
    deposit_balance_off: usize,
) -> EpochState {
    EpochState {
        proposer_lookahead: std::array::from_fn(|i| u64_le(ssz, lookahead_off + i * 8)),
        justification_bits: ssz[layout.at(F17)] & 0x0F,
        previous_justified_checkpoint: read_checkpoint(ssz, layout.at(F18)),
        current_justified_checkpoint: read_checkpoint(ssz, layout.at(F19)),
        finalized_checkpoint: read_checkpoint(ssz, layout.at(F20)),
        deposit_balance_to_consume: u64_le(ssz, deposit_balance_off),
        fork: read_fork(ssz),
    }
}
