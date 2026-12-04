use std::{
    collections::{BTreeMap, HashMap},
    fs::File,
    io::{BufWriter, Write},
};

use flux::{spine::SpineAdapter, timing::InternalMessage};
use silver_beacon_state_data::Slot;
use silver_common::{Nanos, PqEvent, PqMergeVotes, PqTarget, SilverSpine};

pub use self::run_setup::RunSetup;
use self::{
    slot_page::SlotPage,
    slot_record::{Job, Read, SlotRecord, Target},
};

mod run_setup;
mod slot_axis;
mod slot_page;
mod slot_record;

/// Pairs each vote's write with its `PqEvent::Vote`, logs every PQ event in
/// `pq_dump`'s line format, and gathers each slot's votes and merges.
pub struct Report {
    log: BufWriter<File>,
    slot_starts: SlotStarts,
    votes_per_slot: usize,
    slots: BTreeMap<Slot, SlotRecord>,
    merge_slots: HashMap<u64, Slot>,
}

/// Unix time of each slot's start.
#[derive(Clone, Copy)]
pub struct SlotStarts {
    pub genesis: Nanos,
    pub slot: Nanos,
    pub attestation_due: Nanos,
}

impl SlotStarts {
    fn of(&self, slot: Slot) -> Nanos {
        self.genesis + self.slot * slot
    }

    fn ms_into(&self, slot: Slot, at: Nanos) -> f64 {
        at.saturating_sub(self.of(slot)).as_millis()
    }
}

impl Report {
    pub fn new(log: File, slot_starts: SlotStarts, votes_per_slot: usize) -> Self {
        Self {
            log: BufWriter::new(log),
            slot_starts,
            votes_per_slot,
            slots: BTreeMap::new(),
            merge_slots: HashMap::new(),
        }
    }

    pub fn on_written(&mut self, slot: Slot, at: Nanos) {
        self.slots.entry(slot).or_default().written.push(at);
    }

    pub fn consume(&mut self, adapter: &mut SpineAdapter<SilverSpine>, skipped: Nanos) {
        adapter.consume_internal_message(|message: &mut InternalMessage<PqEvent>, _| {
            let at = message.publish_t() + skipped;
            let event = *message.data();
            let _ = writeln!(self.log, "{} E {event:?}", at.0);
            self.on_event(event, at);
        });
        let log = &mut self.log;
        adapter.consume_internal_message(|message: &mut InternalMessage<PqMergeVotes>, _| {
            let votes = message.data();
            let count: u32 = votes.positions.iter().map(|word| word.count_ones()).sum();
            let (request_id, slot, committee) = (votes.request_id, votes.slot, votes.committee);
            let at = (message.publish_t() + skipped).0;
            let _ = writeln!(log, "{at} V {request_id} {slot} {committee} {count}");
        });
    }

    fn on_event(&mut self, event: PqEvent, at: Nanos) {
        match event {
            PqEvent::Vote { slot, .. } => {
                self.slots.entry(slot).or_default().verified.push(at);
            }
            PqEvent::AggregateDuty { slot, committee, data, .. } => {
                self.target(PqTarget::Aggregate { slot, committee, data });
            }
            PqEvent::BlockDuty { block_slot } => {
                self.target(PqTarget::Block { slot: block_slot });
            }
            PqEvent::MergeSent {
                request_id,
                target,
                proofs,
                signatures,
                claims_in,
                predicted,
                idle,
            } => {
                self.merge_slots.insert(request_id, listed_slot(target));
                self.target(target).jobs.push(Job {
                    id: request_id,
                    sent: at,
                    settled: None,
                    predicted,
                    proofs,
                    signatures,
                    claims_in,
                    claims_out: None,
                    idle,
                    failure: None,
                });
            }
            PqEvent::MergeSettled { request_id, claims, failure } => {
                let record = self.merge_slots.get(&request_id).and_then(|s| self.slots.get_mut(s));
                if let Some(job) = record.and_then(|record| record.job_mut(request_id)) {
                    job.settle(at, claims, failure);
                }
            }
            PqEvent::ProofRead { target, claims } => {
                self.target(target).reads.push(Read { at, claims })
            }
            PqEvent::DataServed { .. } |
            PqEvent::Aggregate { .. } |
            PqEvent::MergeProof { .. } |
            PqEvent::AggregateTaken { .. } => {}
        }
    }

    pub fn can_skip_idle(&self) -> bool {
        self.slots.values().all(SlotRecord::can_skip_idle)
    }

    pub fn merges_settled(&self) -> bool {
        self.slots.values().all(SlotRecord::merges_settled)
    }

    fn target(&mut self, target: PqTarget) -> &mut Target {
        self.slots.entry(listed_slot(target)).or_default().target_mut(target)
    }

    /// Each measured slot's page; an error when votes went missing or a
    /// proof did not hold the claims its merge sent.
    pub fn finish(mut self, warm_up: usize) -> Result<String, String> {
        let _ = self.log.flush();
        let mut rendered = String::new();
        let mut problems = Vec::new();
        for (i, (&slot, record)) in self.slots.iter_mut().enumerate() {
            record.sort_times();
            problems.extend(record.problems(slot));
            if i >= warm_up {
                SlotPage {
                    slot,
                    record,
                    starts: self.slot_starts,
                    votes_per_slot: self.votes_per_slot,
                }
                .render(&mut rendered);
            }
        }
        if problems.is_empty() {
            Ok(rendered)
        } else {
            Err(format!("{rendered}\n{}", problems.join("\n")))
        }
    }
}

/// A block proof is listed under its block's slot, as surfer lists it.
fn listed_slot(target: PqTarget) -> Slot {
    match target {
        PqTarget::Aggregate { slot, .. } | PqTarget::Block { slot } => slot,
    }
}
