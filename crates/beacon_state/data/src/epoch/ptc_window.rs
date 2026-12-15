use std::slice::ChunksExact;

use crate::{
    gloas::{PTC_WINDOW_LEN, PtcCommittee},
    merkle::{B256, MerkleStack, hash_uint64_vector, merkleize},
    types::{Epoch, MIN_SEED_LOOKAHEAD, PTC_SIZE, PTC_SIZE_PQ, SLOTS_PER_EPOCH},
};

const SPE: usize = SLOTS_PER_EPOCH as usize;

const EMPTY_COMMITTEE_ROOT: B256 = MerkleStack::empty_root(PTC_SIZE * size_of::<u64>() / 32);

/// Only the newest epoch changes on rotation. Cache the other committee roots.
pub struct PtcWindow {
    committees: Box<[u64]>,
    roots: Box<[B256; PTC_WINDOW_LEN]>,
    root: B256,
}

// Manual so `clone_from` copies into the existing boxes; the derived default
// would reallocate the 393 KB window on every roll/promote.
impl Clone for PtcWindow {
    fn clone(&self) -> Self {
        Self { committees: self.committees.clone(), roots: self.roots.clone(), root: self.root }
    }

    fn clone_from(&mut self, source: &Self) {
        self.committees.clone_from(&source.committees);
        self.roots.clone_from(&source.roots);
        self.root = source.root;
    }
}

impl Default for PtcWindow {
    fn default() -> Self {
        let roots = Box::new([EMPTY_COMMITTEE_ROOT; PTC_WINDOW_LEN]);
        Self {
            root: merkleize(&roots[..]),
            committees: vec![0; PTC_WINDOW_LEN * PTC_SIZE].into_boxed_slice(),
            roots,
        }
    }
}

impl PtcWindow {
    pub(crate) fn new(committees: Box<[u64]>) -> Self {
        let size = committees.len() / PTC_WINDOW_LEN;
        assert!(
            matches!(size, PTC_SIZE | PTC_SIZE_PQ) && committees.len() == size * PTC_WINDOW_LEN
        );
        let roots = Box::new(std::array::from_fn(|i| {
            hash_uint64_vector(&committees[i * size..(i + 1) * size])
        }));
        Self { root: merkleize(&roots[..]), committees, roots }
    }

    pub(super) fn copy_committees<const N: usize>(
        &mut self,
        committees: &[PtcCommittee<N>; PTC_WINDOW_LEN],
    ) {
        if N != self.committee_size() {
            *self = Self::new(committees.as_flattened().into());
            return;
        }
        self.committees.copy_from_slice(committees.as_flattened());
        for (root, committee) in self.roots.iter_mut().zip(committees) {
            *root = hash_uint64_vector(committee);
        }
        self.root = merkleize(&self.roots[..]);
    }

    pub fn committee_size(&self) -> usize {
        self.committees.len() / PTC_WINDOW_LEN
    }

    pub fn committees(&self) -> ChunksExact<'_, u64> {
        self.committees.chunks_exact(self.committee_size())
    }

    /// Spec `get_ptc` for every slot of `epoch`: the window holds the epoch
    /// before `state_epoch` through `MIN_SEED_LOOKAHEAD` epochs after it.
    pub fn epoch_committees(
        &self,
        state_epoch: Epoch,
        epoch: Epoch,
    ) -> Option<ChunksExact<'_, u64>> {
        let window_epoch = (epoch + 1).checked_sub(state_epoch)?;
        if window_epoch > 1 + MIN_SEED_LOOKAHEAD {
            return None;
        }
        let size = self.committee_size();
        let start = window_epoch as usize * SPE * size;
        Some(self.committees[start..start + SPE * size].chunks_exact(size))
    }

    #[inline]
    pub fn hash_root(&self) -> B256 {
        self.root
    }

    /// Shift the window one epoch forward, hashing only the committees that
    /// entered it.
    pub(super) fn rotate<const N: usize>(&mut self, new_last_epoch: &[PtcCommittee<N>]) {
        assert_eq!(N, self.committee_size());
        debug_assert_eq!(new_last_epoch.len(), SPE);
        self.committees.copy_within(SPE * N.., 0);
        self.committees[(PTC_WINDOW_LEN - SPE) * N..]
            .copy_from_slice(new_last_epoch.as_flattened());
        self.roots.copy_within(SPE.., 0);
        for (root, committee) in self.roots[PTC_WINDOW_LEN - SPE..].iter_mut().zip(new_last_epoch) {
            *root = hash_uint64_vector(committee);
        }
        self.root = merkleize(&self.roots[..]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gloas::zeroed_ptc_window;

    #[test]
    fn replacing_committees_preserves_both_allocations() {
        let mut window = PtcWindow::default();
        let committees = window.committees.as_ptr();
        let roots = window.roots.as_ptr();
        let mut replacement = zeroed_ptc_window();
        replacement[1][2] = 7;
        window.copy_committees(&replacement);
        assert_eq!(window.committees.as_ptr(), committees);
        assert_eq!(window.roots.as_ptr(), roots);
        assert_eq!(window.committees().nth(1).unwrap()[2], 7);
        assert_eq!(
            window.hash_root(),
            PtcWindow::new(replacement.as_flattened().into()).hash_root()
        );
    }
}
