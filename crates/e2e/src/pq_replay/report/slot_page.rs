use std::fmt::Write;

use silver_beacon_state_data::Slot;
use silver_common::{Nanos, PqMergeFailure, PqTarget};
use silver_metrics::table::{Column, Table};

use super::{
    SlotStarts,
    slot_axis::{COLUMN_MS, SlotAxis},
    slot_record::{Job, Read, SlotRecord, Target},
};

/// A measured slot as surfer's PQ attestations tab shows it, in text.
pub struct SlotPage<'a> {
    pub slot: Slot,
    pub record: &'a SlotRecord,
    pub starts: SlotStarts,
}

impl SlotPage<'_> {
    pub fn render(&self, out: &mut String) {
        self.arrivals(out);
        for target in &self.record.targets {
            self.target(target, out);
        }
    }

    fn ms(&self, at: Nanos) -> f64 {
        self.starts.ms_into(self.slot, at)
    }

    fn secs(&self, at: Nanos) -> String {
        format!("{:.3}s", self.ms(at) / 1_000.0)
    }

    fn arrivals(&self, out: &mut String) {
        let axis = SlotAxis::new(self.starts.slot);
        let received = &self.record.written;
        let reads = self.record.aggregate_reads();
        let due = self.starts.attestation_due.as_millis();
        let read_marks = reads.iter().map(|read| (self.ms(read.at), '▼'));
        let marks = axis.marks([(due, '│')].into_iter().chain(read_marks));
        let times: Vec<_> = reads.iter().map(|read| self.secs(read.at)).collect();
        let _ = writeln!(out, "\nvotes received per {COLUMN_MS:.0} ms, by second into the slot");
        let _ = writeln!(out, "  {:<9} {}", "", axis.seconds());
        let strip = axis.histogram(received.iter().map(|&at| self.ms(at)));
        let _ = writeln!(out, "  {:<9}|{strip}| {}", "received", received.len());
        let _ = writeln!(
            out,
            "  {:<9}|{marks}| │ attestation due {:.3}s · ▼ read {}",
            "",
            due / 1_000.0,
            times.join(" ")
        );
    }

    /// Its merges in the order sent, with each read where it fell.
    fn target(&self, target: &Target, out: &mut String) {
        let size = match target.target {
            PqTarget::Aggregate { committee, .. } => self.record.committees.get(&committee),
            PqTarget::Block { .. } => None,
        }
        .map(|held| held.size);
        let title = match (target.target, &target.duty) {
            (PqTarget::Aggregate { committee, data, .. }, Some(duty)) => format!(
                "committee {committee} proof (data {data}), aggregator p{} due {:.3}s",
                duty.position,
                duty.due.as_millis() / 1_000.0
            ),
            (PqTarget::Aggregate { committee, data, .. }, None) => {
                format!("committee {committee} proof (data {data})")
            }
            (PqTarget::Block { slot }, _) => format!("proposal {slot} proof"),
        };
        let mut table = Table::new(vec![
            Column::left("leanVM job"),
            Column::right("sent"),
            Column::right("settled"),
            Column::right("took"),
            Column::right("predicted"),
            Column::left("prover"),
            Column::right("proofs"),
            Column::right("votes"),
            Column::right("claims"),
            Column::left("result"),
        ]);
        let mut reads = target.reads.iter().peekable();
        for job in &target.jobs {
            while let Some(read) = reads.next_if(|read| read.at <= job.sent) {
                table.row(self.read_row(read, size));
            }
            table.row(self.job_row(job, &target.reads));
        }
        reads.for_each(|read| table.row(self.read_row(read, size)));
        let _ = write!(out, "\n{title}\n{}", table.render());
    }

    fn job_row(&self, job: &Job, reads: &[Read]) -> Vec<String> {
        let mut result = match (job.settled, job.failure) {
            (None, _) => "unsettled".to_owned(),
            (Some(_), None) => "proved".to_owned(),
            (Some(_), Some(PqMergeFailure::NoAnswer)) => "lost".to_owned(),
            (Some(_), Some(failure)) => format!("refused: {}", failure.reason()),
        };
        let missed = reads
            .iter()
            .rev()
            .find(|read| job.sent < read.at && job.settled.is_none_or(|settled| settled > read.at));
        if let Some(read) = missed {
            result.push_str(&format!(", ended after the {} read", self.secs(read.at)));
        }
        let claims_out = job.claims_out.map_or("—".into(), |claims| claims.to_string());
        vec![
            format!("#{}", job.id),
            self.secs(job.sent),
            job.settled.map_or("—".into(), |at| self.secs(at)),
            job.settled.map_or("—".into(), |at| ms(at.saturating_sub(job.sent))),
            ms(job.predicted),
            if job.idle { "idle" } else { "warm" }.into(),
            job.proofs.to_string(),
            format!("+{}", job.signatures),
            format!("{} → {claims_out}", job.claims_in),
            result,
        ]
    }

    fn read_row(&self, read: &Read, size: Option<u16>) -> Vec<String> {
        let served = size.map_or("served".into(), |size| {
            format!("served, {} of the committee", share(read.claims, size))
        });
        let mut row = vec![String::new(); 10];
        row[0] = "▼ read".into();
        row[1] = self.secs(read.at);
        row[8] = read.claims.to_string();
        row[9] = served;
        row
    }
}

fn ms(duration: Nanos) -> String {
    format!("{:.0}ms", duration.as_millis())
}

fn share(claims: u32, of: u16) -> String {
    format!("{:.1}%", f64::from(claims) * 100.0 / f64::from(of.max(1)))
}
