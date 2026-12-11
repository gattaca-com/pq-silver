use silver_beacon_state_data::{B256, Slot};
use silver_common::{AcquiredRead, PqAggregateSample, PqInput, PqMember, WoofAggregateInput};

/// A list that arrives in chunks, `count` items in all.
pub(super) struct Chunked<T> {
    items: Vec<T>,
    count: usize,
}

impl<T: Copy> Chunked<T> {
    pub(super) fn new(count: u32) -> Self {
        Self { items: Vec::with_capacity(count as usize), count: count as usize }
    }

    /// False if `chunk` overruns the count.
    fn extend(&mut self, chunk: &[T]) -> bool {
        let fits = self.items.len() + chunk.len() <= self.count;
        if fits {
            self.items.extend_from_slice(chunk);
        }
        fits
    }

    fn is_complete(&self) -> bool {
        self.items.len() == self.count
    }

    pub(super) fn into_items(self) -> Vec<T> {
        self.items
    }
}

/// An input whose list follows it on `pq_inputs`. Its producer sends the
/// chunks straight after it, so any other input in between means a chunk
/// was lost.
#[expect(clippy::large_enum_variant, reason = "one is held at a time")]
pub(super) enum PendingInput {
    Aggregate {
        pin: AcquiredRead,
        woof: WoofAggregateInput,
        message: B256,
        sample: Option<PqAggregateSample>,
        members: Chunked<PqMember>,
    },
    OnChain {
        slot: Slot,
        validators: Chunked<u32>,
    },
}

impl PendingInput {
    /// False if `chunk` does not continue this input.
    pub(super) fn extend(&mut self, chunk: &PqInput) -> bool {
        match (self, chunk) {
            (
                Self::Aggregate { members, .. },
                PqInput::AggregateMembers { members: chunk, len },
            ) => chunk.get(..usize::from(*len)).is_some_and(|chunk| members.extend(chunk)),
            (
                Self::OnChain { validators, .. },
                PqInput::OnChainValidators { validators: chunk, len },
            ) => chunk.get(..usize::from(*len)).is_some_and(|chunk| validators.extend(chunk)),
            _ => false,
        }
    }

    pub(super) fn is_complete(&self) -> bool {
        match self {
            Self::Aggregate { members, .. } => members.is_complete(),
            Self::OnChain { validators, .. } => validators.is_complete(),
        }
    }
}
