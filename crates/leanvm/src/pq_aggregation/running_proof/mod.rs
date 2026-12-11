use silver_common::{
    AcquiredRange, PqMergeFailure,
    leanvm::{MAX_GROUPS, MAX_PROOF_CLAIMS},
    ssz_view::MAX_STARK_PROOF_SIZE,
};

use super::{
    bits::Bits,
    claims::{Claim, ClaimCheck, Committee},
    proof_store::{ProofId, ProofStore},
    segments::Segments,
};

/// Failed merges in a row that stop a target.
const MAX_FAILURES: u8 = 3;

pub(super) const MEMBER_BYTES: usize = size_of::<u32>() + size_of::<u16>();

pub(super) type VisitMember<'a> = dyn FnMut(&Committee, usize, usize, &Claim) -> bool + 'a;

#[derive(Clone, Copy)]
pub(super) struct ProvedGroup {
    pub committee: Committee,
    pub committee_len: usize,
    pub positions: Bits,
}

impl ProvedGroup {
    pub(super) fn bitlist(&self) -> Vec<u8> {
        let mut bits = vec![0; self.committee_len / 8 + 1];
        for position in self.positions.iter() {
            bits[position / 8] |= 1 << (position % 8);
        }
        bits[self.committee_len / 8] |= 1 << (self.committee_len % 8);
        bits
    }

    pub(super) fn records<'a>(
        &'a self,
        proofs: &'a ProofStore,
        proof: ProofId,
    ) -> impl Iterator<Item = (usize, u32, &'a Claim)> {
        let claims = proofs.claims(proof);
        let tail = proofs.tail(proof, claims.len() * MEMBER_BYTES);
        self.positions.iter().zip(tail.as_chunks::<MEMBER_BYTES>().0).map(|(position, record)| {
            let validator = u32::from_le_bytes(record.first_chunk().copied().unwrap());
            let rank = u16::from_le_bytes(record.last_chunk().copied().unwrap());
            (position, validator, &claims[usize::from(rank)])
        })
    }
}

pub(super) type ProvedGroups = Segments<ProvedGroup, { MAX_GROUPS.div_ceil(4) }, 4>;

/// What the prover returned for a merge: the claims, ascending, and the proof.
#[derive(Clone, Copy)]
pub(super) struct Proved<'a> {
    pub claims: &'a [Claim],
    pub proof: &'a [u8],
}

/// A failed merge leaves the proof of the target as it was.
#[derive(Default)]
pub(super) struct RunningProof {
    pub id: Option<ProofId>,
    groups: ProvedGroups,
    failures: u8,
    /// Merges that replaced the proof. A taken aggregate is not one.
    merges: u32,
}

impl RunningProof {
    pub(super) fn groups(&self) -> impl ExactSizeIterator<Item = &ProvedGroup> + Clone {
        groups_of(&self.groups)
    }

    pub(super) fn covered(&self, committee: &Committee) -> Bits {
        self.groups()
            .find(|group| group.committee == *committee)
            .map_or_else(Bits::default, |group| group.positions)
    }

    /// The groups the proof holds once the merge of `visit`'s members into
    /// `running` settles.
    fn merged_groups(
        &self,
        running: Option<ProofId>,
        proofs: &ProofStore,
        visit: impl Fn(&ProofStore, &mut VisitMember<'_>) -> bool,
    ) -> ProvedGroups {
        let mut groups = if self.id == running { self.groups.clone() } else { Default::default() };
        visit(proofs, &mut |committee, len, position, _| {
            include(&mut groups, committee, len, position);
            true
        });
        groups
    }

    /// The groups of the proof `proved` makes, if it proves exactly the
    /// merge of `visit`'s members into `running`. A failure counts toward
    /// stopping the target.
    pub(super) fn check(
        &mut self,
        proved: Result<Proved<'_>, PqMergeFailure>,
        running: Option<ProofId>,
        proofs: &ProofStore,
        allow_new: bool,
        check: &mut ClaimCheck,
        visit: impl Fn(&ProofStore, &mut VisitMember<'_>) -> bool,
    ) -> Result<ProvedGroups, PqMergeFailure> {
        let checked = proved.and_then(|Proved { claims, proof }| {
            if !claims.is_sorted_by(|left, right| left < right) ||
                claims.len() > MAX_PROOF_CLAIMS ||
                proof.len() > MAX_STARK_PROOF_SIZE
            {
                return Err(PqMergeFailure::MalformedAnswer);
            }
            check.reset(claims.len());
            let mut replies = claims.iter().enumerate();
            let mut held = running.into_iter().flat_map(|id| proofs.claims(id));
            let held_matches = held.all(|claim| {
                let Some((index, found)) = replies.find(|&(_, found)| found >= claim) else {
                    return false;
                };
                if found != claim {
                    return false;
                }
                check.mark(index);
                true
            });
            let mut mark = |_: &Committee, _, _, claim: &Claim| {
                let Ok(index) = claims.binary_search(claim) else { return false };
                check.mark(index);
                true
            };
            if !held_matches || !visit(proofs, &mut mark) || !check.complete() {
                return Err(PqMergeFailure::OtherClaims);
            }
            if !allow_new && self.id.is_none() {
                return Err(PqMergeFailure::TooManyAggregateProofs);
            }
            Ok(self.merged_groups(running, proofs, &visit))
        });
        if checked.is_err() {
            self.failures = self.failures.saturating_add(1);
        }
        checked
    }

    /// Takes the proof `check` accepted. `proof` pins its bytes.
    pub(super) fn apply(
        &mut self,
        groups: ProvedGroups,
        claims: &[Claim],
        proof: AcquiredRange,
        proofs: &mut ProofStore,
    ) {
        self.groups = groups;
        self.id = Some(proofs.replace_response(self.id, claims, proof));
        self.failures = 0;
        self.merges += 1;
    }

    /// Drops the proof, keeping the failure count. Whether it held one.
    pub(super) fn reset(&mut self, proofs: &mut ProofStore) -> bool {
        self.groups = ProvedGroups::default();
        self.id.take().inspect(|&id| proofs.release(id)).is_some()
    }

    pub(super) fn take_aggregate(
        &mut self,
        id: ProofId,
        group: ProvedGroup,
        proofs: &mut ProofStore,
    ) {
        debug_assert!(self.id.is_none(), "only a target without a proof takes an aggregate");
        proofs.share(id);
        self.id = Some(id);
        self.groups.push(group);
    }

    pub(super) fn merges(&self) -> u32 {
        self.merges
    }

    pub(super) fn is_stopped(&self) -> bool {
        self.failures >= MAX_FAILURES
    }
}

pub(super) fn groups_of(
    groups: &ProvedGroups,
) -> impl ExactSizeIterator<Item = &ProvedGroup> + Clone {
    (0..groups.len()).map(|index| groups.get(index))
}

/// A held position keeps its member, as fixed by the verified committee
/// mapping.
fn include(
    groups: &mut ProvedGroups,
    committee: &Committee,
    committee_len: usize,
    position: usize,
) {
    let index = groups_of(groups).position(|group| group.committee == *committee);
    let index = index.unwrap_or_else(|| {
        groups.push(ProvedGroup {
            committee: *committee,
            committee_len,
            positions: Bits::default(),
        })
    });
    groups.get_mut(index).positions.insert(position);
}

#[cfg(test)]
mod tests;
