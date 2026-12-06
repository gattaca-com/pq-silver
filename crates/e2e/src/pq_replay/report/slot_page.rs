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
    pub votes_per_slot: usize,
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
        let aggregate = matches!(target.target, PqTarget::Aggregate { .. });
        let mut table = Table::new(vec![
            Column::left("proof"),
            Column::right("start"),
            Column::right("time"),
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
                table.row(self.read_row(read, aggregate));
            }
            table.row(self.job_row(job, &target.reads));
        }
        reads.for_each(|read| table.row(self.read_row(read, aggregate)));
        let _ = write!(out, "\n{}", table.render());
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
            job.settled.map_or("—".into(), |at| ms(at.saturating_sub(job.sent))),
            ms(job.predicted),
            if job.idle { "idle" } else { "warm" }.into(),
            job.proofs.to_string(),
            format!("+{}", job.signatures),
            format!("{} → {claims_out}", job.claims_in),
            result,
        ]
    }

    fn read_row(&self, read: &Read, aggregate: bool) -> Vec<String> {
        let served = if aggregate {
            let total = self.votes_per_slot;
            let percent = 100.0 * f64::from(read.claims) / total as f64;
            format!("served {}/{total} distribution votes ({percent:.1}%)", read.claims)
        } else {
            "served".into()
        };
        let mut row = vec![String::new(); 9];
        row[0] = "▼ read".into();
        row[1] = self.secs(read.at);
        row[7] = read.claims.to_string();
        row[8] = served;
        row
    }
}

fn ms(duration: Nanos) -> String {
    format!("{:.0}ms", duration.as_millis())
}
