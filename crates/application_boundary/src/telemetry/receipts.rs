//! First observations per `observe_delivery` of the 0.6 reference
//! (`tools/reference/cl_lifecycle.py`): one receipt per gossip ID and
//! window, within a bounded key budget.

use std::collections::{HashMap, VecDeque};

use silver_common::{IngestionTime, MessageId, Nanos};

pub(super) const WINDOW_SLOTS: u64 = 64;
pub(super) const KEYS_MAX: usize = 4096;

enum Entry {
    Observed {
        receipt: u64,
        bound: bool,
        expires: u64,
    },
    /// Evidence for the key, without a receipt.
    Suppressed {
        expires: u64,
    },
}

impl Entry {
    fn expires(&self) -> u64 {
        match self {
            Self::Observed { expires, .. } | Self::Suppressed { expires } => *expires,
        }
    }
}

pub(super) enum Observed {
    New,
    /// A receipt in the window covers it.
    Known,
    /// Tracking lost the key: the window is full.
    Lost,
    /// A loss or a suppressed key leaves its first observation uncertain.
    Withheld,
}

pub(super) struct Receipts {
    genesis: Nanos,
    slot_duration: Nanos,
    entries: HashMap<MessageId, Entry>,
    /// Slots are nondecreasing, so expiries are too. A re-inserted key leaves
    /// a stale pair behind.
    expiries: VecDeque<(u64, MessageId)>,
    slot: u64,
    loss_until: Option<u64>,
}

impl Receipts {
    pub(super) fn new(genesis: Nanos, slot_duration: Nanos) -> Self {
        Self {
            genesis,
            slot_duration,
            entries: HashMap::new(),
            expiries: VecDeque::new(),
            slot: 0,
            loss_until: None,
        }
    }

    /// `receipt` names the receipt if this delivery is the first.
    pub(super) fn observe(
        &mut self,
        message: MessageId,
        at: IngestionTime,
        receipt: u64,
    ) -> Observed {
        // The wall clock may step back; the receiver timeline may not.
        let since_genesis = at.real().0.saturating_sub(self.genesis.0);
        self.slot = self.slot.max(since_genesis / self.slot_duration.0);
        self.retire();

        let expires = self.slot + WINDOW_SLOTS;
        let suppressed = match self.entries.get(&message) {
            Some(Entry::Observed { .. }) => return Observed::Known,
            Some(Entry::Suppressed { .. }) => true,
            None if self.entries.len() >= KEYS_MAX => {
                self.loss_until = Some(self.loss_until.map_or(expires, |until| until.max(expires)));
                return Observed::Lost;
            }
            None => false,
        };
        let incomplete = self.loss_until.is_some_and(|until| self.slot < until);
        let (entry, observed) = if incomplete || suppressed {
            (Entry::Suppressed { expires }, Observed::Withheld)
        } else {
            (Entry::Observed { receipt, bound: false, expires }, Observed::New)
        };
        self.entries.insert(message, entry);
        self.expiries.push_back((expires, message));
        observed
    }

    /// The receipt of `message`, and whether this is its first attempt.
    pub(super) fn bind(&mut self, message: MessageId) -> Option<(u64, bool)> {
        let Some(Entry::Observed { receipt, bound, .. }) = self.entries.get_mut(&message) else {
            return None;
        };
        let first = !*bound;
        *bound = true;
        Some((*receipt, first))
    }

    fn retire(&mut self) {
        while let Some(&(expires, message)) = self.expiries.front() {
            if expires > self.slot {
                return;
            }
            self.expiries.pop_front();
            if self.entries.get(&message).is_some_and(|entry| entry.expires() == expires) {
                self.entries.remove(&message);
            }
        }
    }
}
