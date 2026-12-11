use flux::type_hash_derive::TypeHash;
use silver_beacon_state_data::{B256, Checkpoint, Epoch, SLOTS_PER_EPOCH, StateReadView};

use crate::ssz_view::AttestationDataView;

/// The FFG checkpoints a block on one chain checks a vote against, for
/// targets in the chain's current and previous epoch. Spec
/// `process_attestation` requires only the source to match. Another target
/// root costs the vote its target flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
#[repr(C)]
pub struct ChainCheckpoints {
    current_epoch: Epoch,
    /// Indexed by whether the target is the current epoch, as are the
    /// justified checkpoints.
    target_roots: [B256; 2],
    justified_epochs: [Epoch; 2],
    justified_roots: [B256; 2],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetMatch {
    Matching,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckpointMismatch {
    TargetEpochOutOfWindow { target: Epoch, prev: Epoch, curr: Epoch },
    SourceMismatch { expected_epoch: Epoch, expected_root: B256, got_epoch: Epoch, got_root: B256 },
    OtherTargetUnderOldSource { target_epoch: Epoch, source_epoch: Epoch },
}

impl ChainCheckpoints {
    /// `view` is the chain's state in the epoch of its newest votes. A block
    /// in the next epoch checks those votes against the same checkpoints.
    pub fn new(view: &StateReadView) -> Self {
        let state_slot = view.slot.slot_number();
        let chain_root = view.slot.state().latest_block_root;
        let current_epoch = state_slot / SLOTS_PER_EPOCH;
        let target_root = |epoch: Epoch| {
            let slot = epoch * SLOTS_PER_EPOCH;
            if slot < state_slot { view.block_roots.at_slot(slot) } else { chain_root }
        };
        let epoch = view.epoch.state();
        Self::from_justified(
            current_epoch,
            [target_root(current_epoch.saturating_sub(1)), target_root(current_epoch)],
            [epoch.previous_justified_checkpoint, epoch.current_justified_checkpoint],
        )
    }

    fn from_justified(
        current_epoch: Epoch,
        target_roots: [B256; 2],
        justified: [Checkpoint; 2],
    ) -> Self {
        Self {
            current_epoch,
            target_roots,
            justified_epochs: justified.map(|checkpoint| checkpoint.epoch),
            justified_roots: justified.map(|checkpoint| checkpoint.root),
        }
    }

    /// A vote with another target root is only includable when its committees
    /// match the chain's. A source justified at the epoch before the target
    /// guarantees it if the vote's own chain holds that source. Both chains
    /// then share every block up to the target's shuffling seed, the RANDAO
    /// mix two epochs back. Nothing here checks the vote's own chain.
    pub fn check(&self, data: AttestationDataView) -> Result<TargetMatch, CheckpointMismatch> {
        let target_epoch = data.target_epoch();
        let previous_epoch = self.current_epoch.saturating_sub(1);
        let is_current = target_epoch == self.current_epoch;
        if !is_current && target_epoch != previous_epoch {
            return Err(CheckpointMismatch::TargetEpochOutOfWindow {
                target: target_epoch,
                prev: previous_epoch,
                curr: self.current_epoch,
            });
        }
        let (justified_epoch, justified_root) =
            (self.justified_epochs[is_current as usize], self.justified_roots[is_current as usize]);
        if data.source_epoch() != justified_epoch || *data.source_root() != justified_root {
            return Err(CheckpointMismatch::SourceMismatch {
                expected_epoch: justified_epoch,
                expected_root: justified_root,
                got_epoch: data.source_epoch(),
                got_root: *data.source_root(),
            });
        }
        if *data.target_root() == self.target_roots[is_current as usize] {
            return Ok(TargetMatch::Matching);
        }
        if justified_epoch + 1 != target_epoch {
            return Err(CheckpointMismatch::OtherTargetUnderOldSource {
                target_epoch,
                source_epoch: justified_epoch,
            });
        }
        Ok(TargetMatch::Other)
    }

    /// Whether a block on the chain packs `data` with its target flag.
    pub fn packs_with_target(&self, data: AttestationDataView) -> bool {
        matches!(self.check(data), Ok(TargetMatch::Matching))
    }

    /// A chain whose current-epoch checkpoints are those `data` votes for.
    #[cfg(any(test, feature = "test-util"))]
    pub fn matching(data: AttestationDataView) -> Self {
        let source = Checkpoint { epoch: data.source_epoch(), root: *data.source_root() };
        Self::from_justified(data.target_epoch(), [B256::default(), *data.target_root()], [
            Checkpoint::default(),
            source,
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssz_view::ATTESTATION_DATA_SIZE;

    const EPOCH: Epoch = 10;
    const JUSTIFIED: [Checkpoint; 2] =
        [Checkpoint { epoch: EPOCH - 2, root: [8; 32] }, Checkpoint {
            epoch: EPOCH - 1,
            root: [9; 32],
        }];
    const TARGET_ROOTS: [B256; 2] = [[1; 32], [2; 32]];

    fn checkpoints(justified: [Checkpoint; 2]) -> ChainCheckpoints {
        ChainCheckpoints::from_justified(EPOCH, TARGET_ROOTS, justified)
    }

    fn data(
        target_epoch: Epoch,
        source: Checkpoint,
        target_root: B256,
    ) -> [u8; ATTESTATION_DATA_SIZE] {
        let mut data = [0; ATTESTATION_DATA_SIZE];
        data[0..8].copy_from_slice(&(target_epoch * SLOTS_PER_EPOCH).to_le_bytes());
        data[48..56].copy_from_slice(&source.epoch.to_le_bytes());
        data[56..88].copy_from_slice(&source.root);
        data[88..96].copy_from_slice(&target_epoch.to_le_bytes());
        data[96..128].copy_from_slice(&target_root);
        data
    }

    fn check(data: &[u8; ATTESTATION_DATA_SIZE]) -> Result<TargetMatch, CheckpointMismatch> {
        checkpoints(JUSTIFIED).check(AttestationDataView::new(data))
    }

    #[test]
    fn each_target_epoch_has_its_own_target_and_source() {
        let [previous_source, current_source] = JUSTIFIED;
        let [previous_root, current_root] = TARGET_ROOTS;

        assert_eq!(
            check(&data(EPOCH, current_source, current_root)).ok(),
            Some(TargetMatch::Matching)
        );
        assert_eq!(
            check(&data(EPOCH - 1, previous_source, previous_root)).ok(),
            Some(TargetMatch::Matching)
        );
        assert!(matches!(
            check(&data(EPOCH, previous_source, current_root)),
            Err(CheckpointMismatch::SourceMismatch { .. })
        ));
        assert!(matches!(
            check(&data(EPOCH - 2, previous_source, previous_root)),
            Err(CheckpointMismatch::TargetEpochOutOfWindow { .. })
        ));
    }

    #[test]
    fn other_target_needs_the_source_of_the_epoch_before() {
        let [previous_source, current_source] = JUSTIFIED;
        let old_source = Checkpoint { epoch: EPOCH - 2, root: [8; 32] };
        let lagging = checkpoints([previous_source, old_source]);

        assert_eq!(check(&data(EPOCH, current_source, [7; 32])).ok(), Some(TargetMatch::Other));
        assert_eq!(
            check(&data(EPOCH - 1, previous_source, [7; 32])).ok(),
            Some(TargetMatch::Other)
        );
        assert!(matches!(
            lagging.check(AttestationDataView::new(&data(EPOCH, old_source, [7; 32]))),
            Err(CheckpointMismatch::OtherTargetUnderOldSource { .. })
        ));
    }
}
