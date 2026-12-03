use silver_beacon_state_data::B256;
use silver_common::{Nanos, ssz_view::SINGLE_ATT_PQ_SIZE};

use super::{
    claims::{Committee, VerifiedVote},
    proof_sources::ProofSources,
    proof_store::ProofStore,
};

struct WaitingVote {
    single: Box<[u8; SINGLE_ATT_PQ_SIZE]>,
    message: B256,
    pubkey: B256,
    validator: u32,
    committee_position: usize,
}

pub(super) struct WaitingVotes {
    pub candidate: Candidate,
    stored_for_block: bool,
    votes: Vec<WaitingVote>,
}

pub(super) struct Candidate {
    pub committee: Committee,
    pub committee_len: usize,
    pub position: u64,
    pub due: Nanos,
}

impl WaitingVotes {
    pub(super) fn new(candidate: Candidate) -> Self {
        Self { candidate, stored_for_block: false, votes: Vec::new() }
    }

    pub(super) fn record(&mut self, vote: &VerifiedVote, stored_for_block: bool) {
        if stored_for_block {
            self.stored_for_block = true;
        } else {
            self.votes.push(WaitingVote {
                single: Box::new(*vote.single),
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
        sources: &mut ProofSources,
        proofs: &mut ProofStore,
    ) -> Option<Candidate> {
        let mut stored = self.stored_for_block;
        for vote in self.votes {
            let verified = VerifiedVote {
                single: &vote.single,
                message: vote.message,
                pubkey: vote.pubkey,
                validator: vote.validator,
                committee_position: vote.committee_position,
                data_root: root,
                committee_len: self.candidate.committee_len,
            };
            stored |= sources.add_vote(&verified, proofs).is_ok();
        }
        stored.then_some(self.candidate)
    }
}
