use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    ops::Index,
};

use flux::timing::Nanos;
use silver_beacon_state_data::AGGREGATORS_PER_COMMITTEE;
use silver_common::{
    PqEvent, PqMergeVotes, PqTarget,
    ticker::{AGGREGATE_DUE_BPS_PQ, AGGREGATOR_DELAY_BPS, BASIS_POINTS, attestation_due_bps},
};
use silver_stages::SlotClock;

/// Slots kept for browsing; older ones are dropped.
const KEPT_SLOTS: u64 = 64;
/// A block proof reaches back a few slots, so its inputs outlive its slot.
const INPUT_MARGIN_SLOTS: u64 = 8;
/// The attestation slot a block proof's newest votes come from.
const INCLUSION_DELAY: u64 = 2;

/// Times are milliseconds since genesis; slot `s` starts at `s * slot_ms`.
pub struct TimeBase {
    genesis: Nanos,
    pub slot_ms: f64,
    pub attestation_due_ms: f64,
    pub aggregate_due_ms: f64,
    pub aggregator_delay_ms: f64,
}

impl TimeBase {
    fn new(clock: &SlotClock, gloas: bool) -> Self {
        let slot_ms = clock.slot_duration().0 as f64 / 1e6;
        let share = |bps: u64| slot_ms * bps as f64 / BASIS_POINTS as f64;
        Self {
            genesis: clock.slot_start(0),
            slot_ms,
            attestation_due_ms: share(attestation_due_bps(gloas)),
            aggregate_due_ms: share(AGGREGATE_DUE_BPS_PQ),
            aggregator_delay_ms: share(AGGREGATOR_DELAY_BPS),
        }
    }

    pub fn ms(&self, t: Nanos) -> f64 {
        t.0.saturating_sub(self.genesis.0) as f64 / 1e6
    }

    pub fn slot_start(&self, slot: u64) -> f64 {
        slot as f64 * self.slot_ms
    }

    pub fn slot_at(&self, ms: f64) -> u64 {
        (ms / self.slot_ms).max(0.0) as u64
    }

    pub fn aggregators(&self) -> u8 {
        AGGREGATORS_PER_COMMITTEE as u8
    }
}

/// Ids stay valid while the front is pruned: an item's id is its position
/// counted from the first ever pushed.
pub struct Arena<T> {
    base: usize,
    items: VecDeque<T>,
}

impl<T> Arena<T> {
    fn new() -> Self {
        Self { base: 0, items: VecDeque::new() }
    }

    fn push(&mut self, item: T) -> usize {
        self.items.push_back(item);
        self.base + self.items.len() - 1
    }

    pub fn get(&self, id: usize) -> Option<&T> {
        id.checked_sub(self.base).and_then(|at| self.items.get(at))
    }

    fn get_mut(&mut self, id: usize) -> Option<&mut T> {
        id.checked_sub(self.base).and_then(|at| self.items.get_mut(at))
    }

    pub fn ids(&self) -> std::ops::Range<usize> {
        self.base..self.base + self.items.len()
    }

    fn first_kept(&self, keep: impl Fn(&T) -> bool) -> usize {
        self.base + self.items.iter().position(keep).unwrap_or(self.items.len())
    }

    fn drop_before(&mut self, id: usize) {
        let dropped = id.saturating_sub(self.base).min(self.items.len());
        self.items.drain(..dropped);
        self.base += dropped;
    }
}

impl<T> Index<usize> for Arena<T> {
    type Output = T;

    fn index(&self, id: usize) -> &T {
        self.get(id).expect("an id kept by a live slot")
    }
}

#[derive(Default)]
pub struct SlotInfo {
    served_roots: BTreeSet<u32>,
    /// Size by committee index; 0 until a vote or aggregate names it.
    pub committees: Vec<u16>,
    pub votes: Vec<usize>,
    pub aggregates: Vec<usize>,
}

impl SlotInfo {
    pub fn served(&self, data: u32) -> Option<bool> {
        (!self.served_roots.is_empty()).then(|| self.served_roots.contains(&data))
    }

    pub fn members(&self) -> usize {
        self.committees.iter().map(|&size| usize::from(size)).sum()
    }

    fn note_committee(&mut self, committee: u8, size: u16) {
        let index = usize::from(committee);
        if self.committees.len() <= index {
            self.committees.resize(index + 1, 0);
        }
        self.committees[index] = size;
    }
}

pub struct Vote {
    pub slot: u64,
    pub committee: u8,
    pub data: u32,
    pub validator: u32,
    pub received: f64,
    pub proved_by: Option<usize>,
    pub block_job: Option<usize>,
}

pub struct Aggregate {
    pub slot: u64,
    pub committee: u8,
    pub sender: Sender,
    pub received: f64,
    pub attesters: u16,
    pub committee_len: u16,
    pub used_in: Option<(usize, usize)>,
}

/// Ours has no position: the node serves one aggregate to every local
/// aggregator of the committee, whatever position each holds.
impl Aggregate {
    pub fn ours(&self) -> bool {
        self.sender == Sender::Ours
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Sender {
    Ours,
    Peer { aggregator: u32, position: u8 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetKey {
    Aggregate { committee: u8, data: u32 },
    Block { block_slot: u64 },
}

pub struct Target {
    /// The attestation slot it is listed under: its votes', or a block's
    /// newest.
    pub slot: u64,
    pub key: TargetKey,
    /// `f64::INFINITY` until the proof is requested.
    pub read: f64,
    pub read_claims: Option<u32>,
    pub jobs: Vec<usize>,
    pub taken: Option<TakenAggregate>,
}

/// A stored aggregate a block proof took as its proof, with no merge.
#[derive(Clone, Copy)]
pub struct TakenAggregate {
    pub aggregate: usize,
    pub at: f64,
}

pub enum Member {
    Running {
        job: usize,
        claims: usize,
    },
    /// The proof a block merge builds on is an aggregate it took.
    Taken(usize),
    Vote(usize),
    Aggregate {
        index: usize,
        gain: usize,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobOutcome {
    Ok,
    Late,
    Refused(&'static str),
}

pub struct Job {
    pub id: u64,
    pub target: usize,
    pub sent: f64,
    /// `f64::INFINITY` until answered.
    pub answered: f64,
    pub claims_in: usize,
    pub new_claims: usize,
    pub claims_out: usize,
    pub outcome: JobOutcome,
    pub members: Vec<Member>,
    /// By slot, votes it took that arrived before surfer attached, so name
    /// no vote.
    pub unseen_votes: Vec<(u64, usize)>,
}

impl Job {
    pub fn new_votes(&self) -> usize {
        self.members.iter().filter(|member| matches!(member, Member::Vote(_))).count()
    }

    pub fn new_aggregates(&self) -> usize {
        self.members.iter().filter(|member| matches!(member, Member::Aggregate { .. })).count()
    }
}

/// What the PQ aggregator reported, shaped for the Attestations tab.
pub struct PqData {
    pub time: TimeBase,
    pub slots: BTreeMap<u64, SlotInfo>,
    pub votes: Arena<Vote>,
    pub aggregates: Arena<Aggregate>,
    pub targets: Arena<Target>,
    pub jobs: Arena<Job>,
    target_ids: HashMap<PqTarget, usize>,
    job_ids: HashMap<u64, usize>,
    vote_ids: HashMap<(u64, u8, u16), usize>,
    /// A merge's votes come on their own queue, so they can be read before
    /// the `MergeSent` that names their job.
    early_votes: Vec<PqMergeVotes>,
    arrivals: HashMap<u64, usize>,
    floor: u64,
}

impl PqData {
    pub fn new(clock: &SlotClock, gloas: bool) -> Self {
        Self {
            time: TimeBase::new(clock, gloas),
            slots: BTreeMap::new(),
            votes: Arena::new(),
            aggregates: Arena::new(),
            targets: Arena::new(),
            jobs: Arena::new(),
            target_ids: HashMap::new(),
            job_ids: HashMap::new(),
            vote_ids: HashMap::new(),
            early_votes: Vec::new(),
            arrivals: HashMap::new(),
            floor: 0,
        }
    }

    pub fn slot(&self, slot: u64) -> &SlotInfo {
        static EMPTY: SlotInfo = SlotInfo {
            served_roots: BTreeSet::new(),
            committees: Vec::new(),
            votes: Vec::new(),
            aggregates: Vec::new(),
        };
        self.slots.get(&slot).unwrap_or(&EMPTY)
    }

    pub fn aggregates_of(&self, slot: u64) -> &[usize] {
        &self.slot(slot).aggregates
    }

    pub fn targets_of(&self, slot: u64) -> impl Iterator<Item = usize> + '_ {
        self.targets.ids().filter(move |&id| self.targets[id].slot == slot)
    }

    pub fn apply(&mut self, at: Nanos, event: PqEvent) {
        let now = self.time.ms(at);
        match event {
            PqEvent::DataServed { slot, data } => {
                self.slots.entry(slot).or_default().served_roots.insert(data);
            }
            PqEvent::Vote { slot, committee, data, position, committee_len, validator } => {
                let committee = committee as u8;
                let id = self.votes.push(Vote {
                    slot,
                    committee,
                    data,
                    validator,
                    received: now,
                    proved_by: None,
                    block_job: None,
                });
                let info = self.slots.entry(slot).or_default();
                info.note_committee(committee, committee_len);
                info.votes.push(id);
                self.vote_ids.insert((slot, committee, position), id);
            }
            PqEvent::Aggregate {
                slot,
                committee,
                aggregator,
                position,
                attesters,
                committee_len,
                arrival,
            } => {
                let committee = committee as u8;
                let id = self.aggregates.push(Aggregate {
                    slot,
                    committee,
                    sender: Sender::Peer { aggregator, position },
                    received: now,
                    attesters,
                    committee_len,
                    used_in: None,
                });
                let info = self.slots.entry(slot).or_default();
                info.note_committee(committee, committee_len);
                info.aggregates.push(id);
                if let Some(arrival) = arrival {
                    self.arrivals.insert(arrival, id);
                }
            }
            PqEvent::AggregateDuty { slot, committee, data, .. } => {
                self.target(PqTarget::Aggregate { slot, committee, data }, None);
            }
            PqEvent::BlockDuty { block_slot } => {
                self.target(PqTarget::Block { slot: block_slot }, None);
            }
            PqEvent::AggregateTaken { block_slot, arrival } => {
                let target = self.target(PqTarget::Block { slot: block_slot }, None);
                let Some(&aggregate) = self.arrivals.get(&arrival) else { return };
                if let Some(held) = self.targets.get_mut(target) {
                    held.taken = Some(TakenAggregate { aggregate, at: now });
                }
            }
            PqEvent::MergeSent { request_id, target, proofs, claims_in, .. } => {
                let target = self.target(target, None);
                // A merge builds on the target's last good proof, or the
                // aggregate it took. With no proofs it starts a branch.
                let running = (self.targets[target].jobs.iter().rev().copied())
                    .find(|&job| {
                        self.jobs[job].outcome == JobOutcome::Ok && self.jobs[job].answered <= now
                    })
                    .filter(|_| proofs > 0);
                let taken = self.targets[target].taken.filter(|taken| taken.at <= now);
                let members = match (running, taken) {
                    (Some(job), _) => vec![Member::Running { job, claims: claims_in as usize }],
                    (None, Some(taken)) => vec![Member::Taken(taken.aggregate)],
                    (None, None) => Vec::new(),
                };
                let job = self.jobs.push(Job {
                    id: request_id,
                    target,
                    sent: now,
                    answered: f64::INFINITY,
                    claims_in: claims_in as usize,
                    new_claims: 0,
                    unseen_votes: Vec::new(),
                    claims_out: claims_in as usize,
                    outcome: JobOutcome::Ok,
                    members,
                });
                self.targets.get_mut(target).expect("just made").jobs.push(job);
                self.job_ids.insert(request_id, job);
                let early: Vec<_> = self
                    .early_votes
                    .extract_if(.., |votes| votes.request_id == request_id)
                    .collect();
                for votes in early {
                    self.apply_votes(&votes);
                }
            }
            PqEvent::MergeProof { request_id, arrival, new_votes } => {
                let Some(&job) = self.job_ids.get(&request_id) else { return };
                let Some(&index) = self.arrivals.get(&arrival) else { return };
                let gain = usize::from(new_votes);
                if let Some(job) = self.jobs.get_mut(job) {
                    job.members.push(Member::Aggregate { index, gain });
                    job.new_claims += gain;
                }
            }
            PqEvent::MergeSettled { request_id, claims, failure } => {
                self.settle(request_id, now, claims, failure)
            }
            PqEvent::ProofRead { target, claims } => self.read(target, now, claims),
        }
    }

    pub fn apply_votes(&mut self, votes: &PqMergeVotes) {
        const EARLY_KEPT: usize = 64;
        let Some(&job) = self.job_ids.get(&votes.request_id) else {
            if self.early_votes.len() == EARLY_KEPT {
                self.early_votes.remove(0);
            }
            self.early_votes.push(*votes);
            return;
        };
        let committee = votes.committee as u8;
        let positions: Vec<usize> = (votes.positions.iter().enumerate())
            .flat_map(|(word, &bits)| {
                (0..64).filter(move |bit| bits >> bit & 1 == 1).map(move |bit| word * 64 + bit)
            })
            .collect();
        let members: Vec<Member> = (positions.iter())
            .filter_map(|&position| {
                self.vote_ids.get(&(votes.slot, committee, position as u16)).copied()
            })
            .map(Member::Vote)
            .collect();
        let settled = self
            .jobs
            .get(job)
            .is_some_and(|held| held.outcome == JobOutcome::Ok && held.answered.is_finite());
        if let Some(job) = self.jobs.get_mut(job) {
            job.new_claims += positions.len();
            let unseen = positions.len() - members.len();
            match job.unseen_votes.iter_mut().find(|(slot, _)| *slot == votes.slot) {
                Some((_, count)) => *count += unseen,
                None if unseen > 0 => job.unseen_votes.push((votes.slot, unseen)),
                None => {}
            }
            job.members.extend(members);
        }
        // A fast job can settle before its votes are read.
        if settled {
            self.mark_inputs(job, Some(job));
        }
    }

    fn target(&mut self, target: PqTarget, key: Option<TargetKey>) -> usize {
        if let Some(&id) = self.target_ids.get(&target) {
            if let (Some(key), Some(held)) = (key, self.targets.get_mut(id)) {
                held.key = key;
            }
            return id;
        }
        let (slot, key) = match target {
            PqTarget::Aggregate { slot, committee, data } => {
                (slot, key.unwrap_or(TargetKey::Aggregate { committee: committee as u8, data }))
            }
            PqTarget::Block { slot } => {
                (slot.saturating_sub(INCLUSION_DELAY), TargetKey::Block { block_slot: slot })
            }
        };
        let id = self.targets.push(Target {
            slot,
            key,
            read: f64::INFINITY,
            read_claims: None,
            jobs: Vec::new(),
            taken: None,
        });
        self.target_ids.insert(target, id);
        id
    }

    fn settle(
        &mut self,
        request_id: u64,
        now: f64,
        claims: u32,
        failure: Option<silver_common::PqMergeFailure>,
    ) {
        let Some(&id) = self.job_ids.get(&request_id) else { return };
        let Some(job) = self.jobs.get_mut(id) else { return };
        job.answered = now;
        let read = self.targets[job.target].read;
        job.outcome = match failure {
            Some(failure) => JobOutcome::Refused(failure.reason()),
            None if now > read => JobOutcome::Late,
            None => JobOutcome::Ok,
        };
        if job.outcome != JobOutcome::Ok {
            job.new_claims = 0;
            return;
        }
        job.claims_out = claims as usize;
        self.mark_inputs(id, Some(id));
    }

    /// Points the job's votes and aggregates at it, or clears them.
    fn mark_inputs(&mut self, job: usize, by: Option<usize>) {
        let block = matches!(self.targets[self.jobs[job].target].key, TargetKey::Block { .. });
        let marks: Vec<(bool, usize, usize)> = (self.jobs[job].members.iter())
            .filter_map(|member| match *member {
                Member::Vote(index) => Some((true, index, 0)),
                Member::Aggregate { index, gain } => Some((false, index, gain)),
                Member::Taken(index) => {
                    Some((false, index, usize::from(self.aggregates[index].attesters)))
                }
                Member::Running { .. } => None,
            })
            .collect();
        for (vote, index, gain) in marks {
            if vote {
                let Some(held) = self.votes.get_mut(index) else { continue };
                let slot = if block { &mut held.block_job } else { &mut held.proved_by };
                if by.is_some() && slot.is_none() || by.is_none() && *slot == Some(job) {
                    *slot = by;
                }
            } else if let Some(held) = self.aggregates.get_mut(index) &&
                (held.used_in.is_none() || by.is_none())
            {
                held.used_in = by.map(|job| (job, gain));
            }
        }
    }

    /// A proof requested: what it held was given. An aggregate proof is also
    /// published as this node's aggregate.
    fn read(&mut self, target: PqTarget, now: f64, claims: u32) {
        let id = self.target(target, None);
        let Some(held) = self.targets.get_mut(id) else { return };
        held.read = now;
        held.read_claims = Some(claims);
        let (slot, key) = (held.slot, held.key);
        let late: Vec<usize> = (held.jobs.iter().copied())
            .filter(|&job| {
                self.jobs[job].outcome == JobOutcome::Ok && self.jobs[job].answered > now
            })
            .collect();
        for job in late {
            self.mark_inputs(job, None);
            if let Some(job) = self.jobs.get_mut(job) {
                job.outcome = JobOutcome::Late;
                job.claims_out = job.claims_in;
            }
        }
        if let TargetKey::Aggregate { committee, .. } = key {
            let committee_len =
                self.slot(slot).committees.get(usize::from(committee)).copied().unwrap_or(0);
            let index = self.aggregates.push(Aggregate {
                slot,
                committee,
                sender: Sender::Ours,
                received: now,
                attesters: claims as u16,
                committee_len,
                used_in: None,
            });
            self.slots.entry(slot).or_default().aggregates.push(index);
        }
    }

    /// Claims of the target's proof answered by `end`; at its request, what
    /// the node said it gave.
    pub fn proven(&self, target: usize, end: f64) -> usize {
        let held = &self.targets[target];
        if end >= held.read &&
            let Some(claims) = held.read_claims
        {
            return claims as usize;
        }
        let taken = (held.taken.filter(|taken| taken.at <= end))
            .map_or(0, |taken| usize::from(self.aggregates[taken.aggregate].attesters));
        // Branches run beside the main proof, so the best one is the proof.
        (held.jobs.iter())
            .map(|&job| &self.jobs[job])
            .filter(|job| job.outcome == JobOutcome::Ok && job.answered <= end)
            .map(|job| job.claims_out)
            .max()
            .unwrap_or(taken)
    }

    /// Members of the committee an aggregate proof covers, once a vote or
    /// aggregate has named its size.
    pub fn committee_size(&self, target: usize) -> Option<usize> {
        let held = &self.targets[target];
        let TargetKey::Aggregate { committee, .. } = held.key else { return None };
        let size = *self.slot(held.slot).committees.get(usize::from(committee))?;
        (size > 0).then_some(usize::from(size))
    }

    /// Claims in a block proof by `end` from slots before its own: votes,
    /// aggregates' gains, and votes taken before surfer attached.
    pub fn proven_older(&self, target: usize, end: f64) -> usize {
        let held = &self.targets[target];
        let older = |slot| slot != held.slot;
        (held.jobs.iter())
            .map(|&job| &self.jobs[job])
            .filter(|job| job.outcome == JobOutcome::Ok && job.answered <= end)
            .map(|job| {
                let unseen: usize = (job.unseen_votes.iter())
                    .filter(|&&(slot, _)| older(slot))
                    .map(|&(_, count)| count)
                    .sum();
                let seen: usize = (job.members.iter())
                    .map(|member| match *member {
                        Member::Vote(index) if older(self.votes[index].slot) => 1,
                        Member::Aggregate { index, gain } if older(self.aggregates[index].slot) => {
                            gain
                        }
                        Member::Taken(index) if older(self.aggregates[index].slot) => {
                            usize::from(self.aggregates[index].attesters)
                        }
                        _ => 0,
                    })
                    .sum();
                unseen + seen
            })
            .sum()
    }

    /// Votes the target could hold by `cutoff`. For a block proof, by
    /// committee of its newest slot, the larger of the votes received and its
    /// best aggregate: a lower bound on their union. Older slots count only
    /// what it took by then, since earlier blocks mostly carry the rest.
    pub fn available(&self, target: usize, cutoff: f64) -> usize {
        let held = &self.targets[target];
        match held.key {
            TargetKey::Aggregate { committee, data } => (self.slot(held.slot).votes.iter())
                .map(|&id| &self.votes[id])
                .filter(|vote| {
                    vote.committee == committee && vote.data == data && vote.received <= cutoff
                })
                .count(),
            TargetKey::Block { .. } => {
                let older = |slot| slot != held.slot;
                let taken = (held.taken.filter(|taken| taken.at <= cutoff))
                    .map(|taken| &self.aggregates[taken.aggregate])
                    .filter(|aggregate| older(aggregate.slot))
                    .map_or(0, |aggregate| usize::from(aggregate.attesters));
                let merged: usize = (held.jobs.iter())
                    .map(|&job| &self.jobs[job])
                    .filter(|job| {
                        job.sent <= cutoff && !matches!(job.outcome, JobOutcome::Refused(_))
                    })
                    .flat_map(|job| &job.members)
                    .map(|member| match *member {
                        Member::Vote(index) if older(self.votes[index].slot) => 1,
                        Member::Aggregate { index, gain } if older(self.aggregates[index].slot) => {
                            gain
                        }
                        _ => 0,
                    })
                    .sum();
                self.slot_votes(held.slot, cutoff) + taken + merged
            }
        }
    }

    fn slot_votes(&self, slot: u64, cutoff: f64) -> usize {
        let info = self.slot(slot);
        (0..info.committees.len() as u8)
            .map(|committee| {
                let votes = (info.votes.iter())
                    .filter(|&&id| {
                        self.votes[id].committee == committee && self.votes[id].received <= cutoff
                    })
                    .count();
                let best = (info.aggregates.iter())
                    .map(|&id| &self.aggregates[id])
                    .filter(|aggregate| {
                        aggregate.committee == committee && aggregate.received <= cutoff
                    })
                    .map(|aggregate| usize::from(aggregate.attesters))
                    .max()
                    .unwrap_or(0);
                votes.max(best)
            })
            .sum()
    }

    /// Drops slots older than the kept window, and what only they used.
    pub fn prune(&mut self, current_slot: u64) {
        let floor = current_slot.saturating_sub(KEPT_SLOTS);
        if floor <= self.floor {
            return;
        }
        self.floor = floor;
        let input_floor = floor.saturating_sub(INPUT_MARGIN_SLOTS);
        let cut = self.cut(floor, input_floor);
        self.slots.retain(|&slot, _| slot >= input_floor);
        self.targets.drop_before(cut.targets);
        self.jobs.drop_before(cut.jobs);
        self.votes.drop_before(cut.votes);
        self.aggregates.drop_before(cut.aggregates);
        self.target_ids.retain(|_, id| *id >= self.targets.base);
        self.job_ids.retain(|_, id| *id >= self.jobs.base);
        self.vote_ids.retain(|_, id| *id >= self.votes.base);
        self.arrivals.retain(|_, id| *id >= self.aggregates.base);
    }

    /// The first id kept in each arena. Slots do not follow arrival order,
    /// so the cuts lower until nothing kept names a dropped item.
    fn cut(&self, floor: u64, input_floor: u64) -> Cut {
        let mut cut = Cut {
            targets: self.targets.first_kept(|target| target.slot >= floor),
            jobs: self.jobs.ids().end,
            votes: self.votes.first_kept(|vote| vote.slot >= input_floor),
            aggregates: self.aggregates.first_kept(|aggregate| aggregate.slot >= input_floor),
        };
        loop {
            let before = cut;
            for target in cut.targets..self.targets.ids().end {
                if let Some(&first) = self.targets[target].jobs.first() {
                    cut.jobs = cut.jobs.min(first);
                }
                if let Some(taken) = self.targets[target].taken {
                    cut.aggregates = cut.aggregates.min(taken.aggregate);
                }
            }
            for job in cut.jobs..self.jobs.ids().end {
                let held = &self.jobs[job];
                cut.targets = cut.targets.min(held.target);
                for member in &held.members {
                    match *member {
                        Member::Running { job, .. } => cut.jobs = cut.jobs.min(job),
                        Member::Vote(index) => cut.votes = cut.votes.min(index),
                        Member::Aggregate { index, .. } | Member::Taken(index) => {
                            cut.aggregates = cut.aggregates.min(index)
                        }
                    }
                }
            }
            for vote in cut.votes..self.votes.ids().end {
                let held = &self.votes[vote];
                for job in [held.proved_by, held.block_job].into_iter().flatten() {
                    cut.jobs = cut.jobs.min(job);
                }
            }
            for aggregate in cut.aggregates..self.aggregates.ids().end {
                if let Some((job, _)) = self.aggregates[aggregate].used_in {
                    cut.jobs = cut.jobs.min(job);
                }
            }
            if cut == before {
                return cut;
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Cut {
    targets: usize,
    jobs: usize,
    votes: usize,
    aggregates: usize,
}

#[cfg(test)]
mod tests {
    use silver_common::{PqMergeFailure, RefusalCode};

    use super::*;

    const GENESIS_SECS: u64 = 1_000;
    const SLOT_MS: u64 = 12_000;
    const SLOT: u64 = 10;

    fn data() -> PqData {
        PqData::new(&SlotClock::new(GENESIS_SECS, SLOT_MS), true)
    }

    fn at(slot: u64, ms: u64) -> Nanos {
        Nanos::from_millis(GENESIS_SECS * 1_000 + slot * SLOT_MS + ms)
    }

    fn vote(position: u16) -> PqEvent {
        vote_for(position, 0)
    }

    fn vote_for(position: u16, data: u32) -> PqEvent {
        PqEvent::Vote {
            slot: SLOT,
            committee: 0,
            data,
            position,
            committee_len: 8,
            validator: 100 + u32::from(position),
        }
    }

    fn sent(request_id: u64, target: PqTarget, claims_in: u32) -> PqEvent {
        PqEvent::MergeSent {
            request_id,
            target,
            proofs: 0,
            signatures: 0,
            claims_in,
            predicted: Nanos(0),
            idle: false,
        }
    }

    fn votes(request_id: u64, positions: &[usize]) -> PqMergeVotes {
        let mut words = [0; 32];
        positions.iter().for_each(|&position| words[position / 64] |= 1 << (position % 64));
        PqMergeVotes { request_id, slot: SLOT, committee: 0, positions: words }
    }

    fn settled(request_id: u64, claims: u32, failure: Option<PqMergeFailure>) -> PqEvent {
        PqEvent::MergeSettled { request_id, claims, failure }
    }

    const AGGREGATE_PROOF: PqTarget = PqTarget::Aggregate { slot: SLOT, committee: 0, data: 0 };

    fn vote_statuses(data: &PqData) -> Vec<Option<bool>> {
        let slot = data.slot(SLOT);
        slot.votes.iter().map(|&id| slot.served(data.votes[id].data)).collect()
    }

    #[test]
    fn only_votes_for_a_served_root_match() {
        let mut data = data();
        data.apply(at(SLOT, 0), PqEvent::DataServed { slot: SLOT, data: 42 });
        data.apply(at(SLOT, 1), vote_for(0, 42));
        data.apply(at(SLOT, 2), vote_for(1, 7));
        assert_eq!(vote_statuses(&data), [Some(true), Some(false)]);
        assert_eq!(data.targets_of(SLOT).count(), 0);
    }

    #[test]
    fn a_late_serve_updates_votes_already_received() {
        let mut data = data();
        data.apply(at(SLOT, 0), vote_for(0, 1));
        data.apply(at(SLOT, 1), vote_for(1, 2));
        data.apply(at(SLOT, 2), PqEvent::DataServed { slot: SLOT, data: 2 });
        assert_eq!(vote_statuses(&data), [Some(false), Some(true)]);
        data.apply(at(SLOT, 3), PqEvent::DataServed { slot: SLOT, data: 1 });
        assert_eq!(vote_statuses(&data), [Some(true), Some(true)]);
    }

    #[test]
    fn votes_have_unknown_status_until_a_serve_in_their_slot() {
        let mut data = data();
        data.apply(at(SLOT, 1), vote(0));
        assert_eq!(vote_statuses(&data), [None]);
        data.apply(at(SLOT + 1, 0), PqEvent::DataServed { slot: SLOT + 1, data: 0 });
        assert_eq!(vote_statuses(&data), [None]);
    }

    #[test]
    fn a_merge_answered_before_the_request_proves_its_votes() {
        let mut data = data();
        (0..3)
            .for_each(|position| data.apply(at(SLOT, 1_000 + u64::from(position)), vote(position)));
        data.apply(at(SLOT, 1_100), PqEvent::AggregateDuty {
            slot: SLOT,
            committee: 0,
            data: 0,
            position: 1,
            due: Nanos(0),
        });
        data.apply(at(SLOT, 1_200), sent(7, AGGREGATE_PROOF, 0));
        data.apply_votes(&votes(7, &[0, 2]));
        data.apply(at(SLOT, 1_900), settled(7, 2, None));
        data.apply(at(SLOT, 7_000), PqEvent::ProofRead { target: AGGREGATE_PROOF, claims: 2 });

        let job = data.job_ids[&7];
        assert_eq!(data.jobs[job].outcome, JobOutcome::Ok);
        assert_eq!(data.jobs[job].new_votes(), 2);
        let proved: Vec<_> =
            data.slot(SLOT).votes.iter().map(|&id| data.votes[id].proved_by).collect();
        assert_eq!(proved, [Some(job), None, Some(job)]);
        let target = data.jobs[job].target;
        assert_eq!(data.targets[target].key, TargetKey::Aggregate { committee: 0, data: 0 });
        assert_eq!(
            (data.proven(target, f64::INFINITY), data.available(target, f64::INFINITY)),
            (2, 3)
        );
    }

    #[test]
    fn a_merge_answered_after_the_request_is_late_and_proves_nothing() {
        let mut data = data();
        data.apply(at(SLOT, 1_000), vote(0));
        data.apply(at(SLOT, 1_200), sent(7, AGGREGATE_PROOF, 0));
        data.apply_votes(&votes(7, &[0]));
        data.apply(at(SLOT, 6_000), PqEvent::ProofRead { target: AGGREGATE_PROOF, claims: 0 });
        data.apply(at(SLOT, 6_500), settled(7, 1, None));

        let job = &data.jobs[data.job_ids[&7]];
        assert_eq!(job.outcome, JobOutcome::Late);
        assert_eq!(data.votes[data.slot(SLOT).votes[0]].proved_by, None);
        assert_eq!(data.proven(job.target, f64::INFINITY), 0);
    }

    #[test]
    fn a_request_after_the_answer_turns_a_good_merge_late() {
        let mut data = data();
        data.apply(at(SLOT, 1_000), vote(0));
        data.apply(at(SLOT, 1_200), sent(7, AGGREGATE_PROOF, 0));
        data.apply_votes(&votes(7, &[0]));
        data.apply(at(SLOT, 6_500), settled(7, 1, None));
        assert_eq!(data.votes[data.slot(SLOT).votes[0]].proved_by, Some(data.job_ids[&7]));

        data.apply(at(SLOT, 6_000 - 1), PqEvent::ProofRead { target: AGGREGATE_PROOF, claims: 0 });
        assert_eq!(data.jobs[data.job_ids[&7]].outcome, JobOutcome::Late);
        assert_eq!(data.votes[data.slot(SLOT).votes[0]].proved_by, None);
    }

    #[test]
    fn a_refused_merge_keeps_its_reason_and_proves_nothing() {
        let mut data = data();
        data.apply(at(SLOT, 1_000), vote(0));
        data.apply(at(SLOT, 1_200), sent(7, AGGREGATE_PROOF, 0));
        data.apply_votes(&votes(7, &[0]));
        let refused = PqMergeFailure::ProverRefused { code: RefusalCode::InvalidSignature };
        data.apply(at(SLOT, 1_900), settled(7, 0, Some(refused)));

        let job = &data.jobs[data.job_ids[&7]];
        assert_eq!(job.outcome, JobOutcome::Refused(refused.reason()));
        assert_eq!(data.votes[data.slot(SLOT).votes[0]].proved_by, None);
    }

    #[test]
    fn a_block_merge_credits_the_aggregate_it_took() {
        let mut data = data();
        let aggregate = PqEvent::Aggregate {
            slot: SLOT,
            committee: 0,
            aggregator: 9,
            position: 2,
            attesters: 6,
            committee_len: 8,
            arrival: Some(42),
        };
        data.apply(at(SLOT, 8_500), aggregate);
        let block = PqTarget::Block { slot: SLOT + 2 };
        data.apply(at(SLOT, 8_600), PqEvent::BlockDuty { block_slot: SLOT + 2 });
        data.apply(at(SLOT, 9_000), sent(8, block, 0));
        data.apply(at(SLOT, 9_000), PqEvent::MergeProof {
            request_id: 8,
            arrival: 42,
            new_votes: 6,
        });
        data.apply(at(SLOT, 10_000), settled(8, 6, None));

        let job = data.job_ids[&8];
        let index = data.slot(SLOT).aggregates[0];
        assert_eq!(data.aggregates[index].used_in, Some((job, 6)));
        let target = data.jobs[job].target;
        assert_eq!(data.targets[target].slot, SLOT);
        assert_eq!(data.available(target, f64::INFINITY), 6);
    }

    fn aggregate_at(slot: u64, attesters: u16, arrival: u64) -> PqEvent {
        PqEvent::Aggregate {
            slot,
            committee: 0,
            aggregator: 9,
            position: 0,
            attesters,
            committee_len: 8,
            arrival: Some(arrival),
        }
    }

    #[test]
    fn a_block_merge_builds_on_the_aggregate_it_took() {
        let mut data = data();
        data.apply(at(SLOT, 8_500), aggregate_at(SLOT, 6, 42));
        let block = PqTarget::Block { slot: SLOT + 2 };
        data.apply(at(SLOT, 8_600), PqEvent::BlockDuty { block_slot: SLOT + 2 });
        data.apply(at(SLOT, 8_700), PqEvent::AggregateTaken { block_slot: SLOT + 2, arrival: 42 });
        let target = data.target_ids[&block];
        assert_eq!(data.proven(target, data.time.ms(at(SLOT, 8_650))), 0);
        assert_eq!(data.proven(target, data.time.ms(at(SLOT, 8_700))), 6);

        data.apply(at(SLOT, 9_000), sent(8, block, 6));
        data.apply(at(SLOT, 10_000), settled(8, 6, None));

        let job = data.job_ids[&8];
        let index = data.slot(SLOT).aggregates[0];
        assert!(matches!(data.jobs[job].members[..], [Member::Taken(taken)] if taken == index));
        assert_eq!(data.jobs[job].new_aggregates(), 0);
        assert_eq!(data.aggregates[index].used_in, Some((job, 6)));
    }

    #[test]
    fn a_block_counts_older_slots_by_what_it_took() {
        let mut data = data();
        data.apply(at(SLOT, 8_000), aggregate_at(SLOT - 1, 8, 41));
        data.apply(at(SLOT, 8_500), aggregate_at(SLOT, 6, 42));
        let block = PqTarget::Block { slot: SLOT + 2 };
        data.apply(at(SLOT, 8_600), PqEvent::BlockDuty { block_slot: SLOT + 2 });
        data.apply(at(SLOT, 9_000), sent(8, block, 0));
        data.apply(at(SLOT, 9_000), PqEvent::MergeProof {
            request_id: 8,
            arrival: 42,
            new_votes: 6,
        });
        data.apply(at(SLOT, 10_000), settled(8, 6, None));
        data.apply(at(SLOT, 10_500), sent(9, block, 6));
        data.apply(at(SLOT, 10_500), PqEvent::MergeProof {
            request_id: 9,
            arrival: 41,
            new_votes: 3,
        });

        let target = data.target_ids[&block];
        assert_eq!(data.available(target, data.time.ms(at(SLOT, 9_000))), 6);
        assert_eq!(data.available(target, data.time.ms(at(SLOT, 10_500))), 6 + 3);
    }

    #[test]
    fn merge_votes_read_before_their_merge_still_land() {
        let mut data = data();
        data.apply(at(SLOT, 1_000), vote(0));
        data.apply_votes(&votes(7, &[0]));
        data.apply(at(SLOT, 1_200), sent(7, AGGREGATE_PROOF, 0));

        let job = data.job_ids[&7];
        assert_eq!(data.jobs[job].new_votes(), 1);
        assert!(data.early_votes.is_empty());
    }

    #[test]
    fn merge_votes_from_before_attaching_are_counted_unseen() {
        let mut data = data();
        data.apply(at(SLOT, 1_000), vote(0));
        data.apply(at(SLOT, 1_200), sent(7, AGGREGATE_PROOF, 0));
        data.apply_votes(&votes(7, &[0, 1, 2]));

        let job = &data.jobs[data.job_ids[&7]];
        assert_eq!((job.new_votes(), job.new_claims), (1, 3));
        assert_eq!(job.unseen_votes, [(SLOT, 2)]);
    }

    #[test]
    fn a_block_proof_counts_votes_before_its_slot_as_older() {
        let mut data = data();
        data.apply(at(SLOT, 1_000), vote(0));
        let block = PqTarget::Block { slot: SLOT + 3 };
        data.apply(at(SLOT + 1, 0), sent(7, block, 0));
        data.apply_votes(&votes(7, &[0, 1]));
        data.apply(at(SLOT + 1, 100), settled(7, 2, None));

        let target = data.target_ids[&block];
        assert_eq!(data.proven_older(target, f64::INFINITY), 2);
    }

    #[test]
    fn votes_read_after_their_job_settled_are_proved_by_it() {
        let mut data = data();
        data.apply(at(SLOT, 1_000), vote(0));
        data.apply(at(SLOT, 1_200), sent(7, AGGREGATE_PROOF, 0));
        data.apply(at(SLOT, 1_230), settled(7, 1, None));
        data.apply_votes(&votes(7, &[0]));

        let job = data.job_ids[&7];
        let vote = data.slot(SLOT).votes[0];
        assert_eq!(data.votes[vote].proved_by, Some(job));
    }

    #[test]
    fn a_branch_does_not_lower_the_proof() {
        let mut data = data();
        data.apply(at(SLOT, 1_000), sent(7, AGGREGATE_PROOF, 0));
        data.apply(at(SLOT, 1_100), settled(7, 155, None));
        data.apply(at(SLOT, 3_000), sent(8, AGGREGATE_PROOF, 0));
        data.apply(at(SLOT, 3_100), settled(8, 1, None));

        let target = data.target_ids[&AGGREGATE_PROOF];
        assert_eq!(data.proven(target, data.time.ms(at(SLOT, 4_000))), 155);
        assert!(data.jobs[data.job_ids[&8]].members.is_empty());
    }

    #[test]
    fn pruning_old_slots_keeps_newer_ids_valid() {
        let mut data = data();
        data.apply(at(SLOT, 1_000), vote(0));
        let late_slot = SLOT + KEPT_SLOTS + INPUT_MARGIN_SLOTS + 1;
        let newer = PqEvent::Vote {
            slot: late_slot,
            committee: 0,
            data: 0,
            position: 0,
            committee_len: 8,
            validator: 1,
        };
        data.apply(at(late_slot, 1_000), newer);
        data.prune(late_slot);

        assert!(data.slots.get(&SLOT).is_none());
        let id = data.slot(late_slot).votes[0];
        assert_eq!(data.votes[id].validator, 1);
        assert!(data.votes.get(id - 1).is_none());
    }

    #[test]
    fn pruning_keeps_the_jobs_of_a_target_behind_a_newer_one() {
        let mut data = data();
        data.apply(at(SLOT, 0), PqEvent::AggregateDuty {
            slot: SLOT + KEPT_SLOTS,
            committee: 0,
            data: 0,
            position: 0,
            due: Nanos(0),
        });
        data.apply(at(SLOT, 1_000), vote(0));
        data.apply(at(SLOT, 1_200), sent(7, AGGREGATE_PROOF, 0));
        data.apply_votes(&votes(7, &[0]));
        data.apply(at(SLOT, 1_900), settled(7, 1, None));
        data.prune(SLOT + KEPT_SLOTS + INPUT_MARGIN_SLOTS + 1);

        let target = data.target_ids[&AGGREGATE_PROOF];
        let job = data.targets[target].jobs[0];
        assert_eq!(data.jobs[job].target, target);
        let Member::Vote(vote) = data.jobs[job].members[0] else { panic!("a vote member") };
        assert_eq!(data.votes[vote].proved_by, Some(job));
    }
}
