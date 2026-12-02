use std::collections::BTreeMap;

use silver_beacon_state_data::Slot;
use silver_common::{Nanos, PqMergeFailure, PqTarget};

/// Above this share of unverified votes the replay itself is broken.
const MAX_LOST: f64 = 0.01;

#[derive(Default)]
pub struct SlotRecord {
    pub written: Vec<Nanos>,
    pub verified: Vec<Nanos>,
    pub committees: BTreeMap<u16, Committee>,
    pub targets: Vec<Target>,
}

#[derive(Default)]
pub struct Committee {
    pub size: u16,
    pub votes: usize,
}

pub struct Target {
    pub target: PqTarget,
    pub duty: Option<Duty>,
    pub jobs: Vec<Job>,
    pub reads: Vec<Read>,
}

/// `due` is into the slot.
pub struct Duty {
    pub position: u8,
    pub due: Nanos,
}

#[derive(Clone, Copy)]
pub struct Read {
    pub at: Nanos,
    pub claims: u32,
}

pub struct Job {
    pub id: u64,
    pub sent: Nanos,
    pub settled: Option<Nanos>,
    pub predicted: Nanos,
    pub proofs: u16,
    pub signatures: u16,
    pub claims_in: u32,
    pub claims_out: Option<u32>,
    pub idle: bool,
    pub failure: Option<PqMergeFailure>,
}

impl SlotRecord {
    pub fn on_vote(&mut self, committee: u16, size: u16, at: Nanos) {
        self.verified.push(at);
        let held = self.committees.entry(committee).or_default();
        held.size = size;
        held.votes += 1;
    }

    pub fn target_mut(&mut self, target: PqTarget) -> &mut Target {
        let index = match self.targets.iter().position(|held| held.target == target) {
            Some(index) => index,
            None => {
                let reads = Vec::new();
                self.targets.push(Target { target, duty: None, jobs: Vec::new(), reads });
                self.targets.len() - 1
            }
        };
        &mut self.targets[index]
    }

    pub fn job_mut(&mut self, id: u64) -> Option<&mut Job> {
        self.targets.iter_mut().flat_map(|target| &mut target.jobs).find(|job| job.id == id)
    }

    pub fn merges_settled(&self) -> bool {
        self.targets.iter().flat_map(|target| &target.jobs).all(|job| job.settled.is_some())
    }

    pub fn sort_times(&mut self) {
        self.verified.sort_unstable();
    }

    fn aggregate_targets(&self) -> impl Iterator<Item = &Target> {
        self.targets.iter().filter(|held| matches!(held.target, PqTarget::Aggregate { .. }))
    }

    pub fn aggregate_jobs(&self) -> impl Iterator<Item = &Job> {
        self.aggregate_targets().flat_map(|target| &target.jobs)
    }

    pub fn aggregate_reads(&self) -> Vec<Read> {
        let mut reads: Vec<_> =
            self.aggregate_targets().flat_map(|target| target.reads.iter().copied()).collect();
        reads.sort_by_key(|read| read.at);
        reads
    }

    /// Votes that never verified, and aggregate proofs that hold other
    /// claims than their merge sent.
    pub fn problems(&self, slot: Slot) -> Vec<String> {
        let mut problems = Vec::new();
        let missing = self.written.len().saturating_sub(self.verified.len());
        if missing as f64 > MAX_LOST * self.written.len() as f64 {
            problems.push(format!(
                "slot {slot}: {missing} of {} votes never verified",
                self.written.len()
            ));
        }
        for job in self.aggregate_jobs() {
            let sent = job.claims_in + u32::from(job.signatures);
            if let Some(claims) = job.claims_out.filter(|&claims| claims != sent) {
                problems.push(format!(
                    "slot {slot} request {}: {claims} claims proved, {sent} sent",
                    job.id
                ));
            }
        }
        problems
    }
}

impl Job {
    pub fn settle(&mut self, at: Nanos, claims: u32, failure: Option<PqMergeFailure>) {
        self.settled = Some(at);
        self.failure = failure;
        self.claims_out = failure.is_none().then_some(claims);
    }
}
