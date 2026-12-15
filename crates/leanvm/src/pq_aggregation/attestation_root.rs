use std::mem;

use rustc_hash::FxHashMap;
use silver_beacon_state_data::B256;
use silver_common::{
    Nanos, TRead,
    ssz_view::{SigningRoot, XMSSPubkey},
    ticker::SlotTicker,
};

use super::{
    claims::{Committee, VerifiedVote},
    stats::Stats,
};

pub(super) enum AttestationRoot {
    Waiting(FxHashMap<usize, WaitingVotes>),
    Served,
}

impl Default for AttestationRoot {
    fn default() -> Self {
        Self::Waiting(FxHashMap::default())
    }
}

impl AttestationRoot {
    pub(super) fn serve(&mut self) -> Option<FxHashMap<usize, WaitingVotes>> {
        match mem::replace(self, Self::Served) {
            Self::Waiting(committees) => Some(committees),
            Self::Served => None,
        }
    }

    pub(super) fn on_vote(
        &mut self,
        vote: &VerifiedVote,
        candidate: Candidate,
        stored_for_block: bool,
    ) -> Option<Candidate> {
        match self {
            Self::Served => Some(candidate),
            Self::Waiting(committees) => {
                committees
                    .entry(candidate.committee.index)
                    .or_insert_with(|| WaitingVotes::new(candidate))
                    .record(vote, stored_for_block);
                None
            }
        }
    }
}

struct WaitingVote {
    /// The single attestation in `PqInput`.
    pin: TRead,
    message: SigningRoot,
    pubkey: XMSSPubkey,
    validator: u32,
    committee_position: usize,
}

pub(super) struct WaitingVotes {
    candidate: Candidate,
    stored_for_block: bool,
    votes: Vec<WaitingVote>,
}

pub(super) struct Candidate {
    pub committee: Committee,
    pub committee_len: usize,
    pub committees_per_slot: usize,
    pub position: u64,
    pub due: Nanos,
}

impl Candidate {
    pub(super) fn for_vote(
        vote: &VerifiedVote,
        last_position: Option<u64>,
        at: Nanos,
        ticker: &SlotTicker,
        stats: &Stats,
    ) -> Option<Self> {
        let position = last_position?;
        let slot = vote.slot();
        let due = ticker.pq_aggregate_due(slot, position);
        if at >= stats.aggregate_proof_deadline(due, position) {
            silver_log::debug!(slot, "vote after its aggregate proof's deadline");
            return None;
        }
        Some(Self {
            committee: vote.committee(),
            committee_len: vote.committee_len,
            committees_per_slot: vote.committees_per_slot,
            position,
            due,
        })
    }
}

impl WaitingVotes {
    fn new(candidate: Candidate) -> Self {
        Self { candidate, stored_for_block: false, votes: Vec::new() }
    }

    fn record(&mut self, vote: &VerifiedVote, stored_for_block: bool) {
        if stored_for_block {
            self.stored_for_block = true;
        } else {
            self.votes.push(WaitingVote {
                pin: vote.pin.clone(),
                message: vote.message,
                pubkey: vote.pubkey,
                validator: vote.validator,
                committee_position: vote.committee_position,
            });
        }
    }

    pub(super) fn promote(
        self,
        root: B256,
        now: Nanos,
        stats: &Stats,
        mut store: impl FnMut(&VerifiedVote) -> bool,
    ) -> Option<Candidate> {
        if now >= stats.aggregate_proof_deadline(self.candidate.due, self.candidate.position) {
            return None;
        }
        let mut stored = self.stored_for_block;
        for vote in self.votes {
            let Some(single) =
                vote.pin.buffer().ok().and_then(|(single, _)| single.try_into().ok())
            else {
                silver_log::warn!(seq = vote.pin.seq(), "waiting vote lost to the PqInput ring");
                continue;
            };
            let verified = VerifiedVote {
                pin: &vote.pin,
                single,
                message: vote.message,
                pubkey: vote.pubkey,
                validator: vote.validator,
                committee_position: vote.committee_position,
                data_root: root,
                committee_len: self.candidate.committee_len,
                committees_per_slot: self.candidate.committees_per_slot,
            };
            stored |= store(&verified);
        }
        stored.then_some(self.candidate)
    }
}
