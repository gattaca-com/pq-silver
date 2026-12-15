//! The validator client's per-slot reports, read from its `vc_stats` spine
//! queue with a broadcast consumer of surfer's own. The duty tile reports a
//! slot's duties, publishes and beacon node calls; each signer tile reports
//! its signatures and bottom trees. Rows merge them by slot.

use std::{collections::VecDeque, path::Path};

use flux::{spine::SpineAdapter, tile::Tile};
use silver_common::{
    VcSpine,
    vc_spine::{
        BeaconCall, CallStats, DONE_BINS, ProposalStage, SignCount, SignKind, SignStats,
        SigningReport, SlotDuties, SlotReport, VcStat, Vote, VoteOutcome,
    },
};

const SLOT_HISTORY_LEN: usize = 64;

/// Every signer tile's report of one slot, added up.
#[derive(Clone, Copy, Default)]
pub struct Signing {
    pub queued_max: u32,
    pub kinds: [SignStats; SignKind::COUNT],
    pub prepares: SignStats,
    /// Signatures and proofs finished, by `DONE_BIN_MS` into their slot.
    pub done_bins: [u64; DONE_BINS],
}

impl Signing {
    fn add(&mut self, report: &SigningReport) {
        self.queued_max = self.queued_max.max(report.queued_max);
        self.kinds.iter_mut().zip(&report.kinds).for_each(|(kind, other)| kind.add(other));
        self.prepares.add(&report.prepares);
        let bins = self.done_bins.iter_mut().zip(&report.done_bins);
        bins.for_each(|(bin, other)| *bin += u64::from(*other));
    }

    /// Every kind of signature together.
    pub fn signatures(&self) -> SignStats {
        let mut all = SignStats::default();
        self.kinds.iter().for_each(|kind| all.add(kind));
        all
    }
}

pub struct VcSlot {
    pub slot: u64,
    pub report: Option<SlotReport>,
    pub signing: Signing,
    /// The signer tiles that reported the slot, and their keys.
    pub signers: u32,
    pub signer_keys: u32,
}

/// Everything reported since surfer attached.
#[derive(Default)]
pub struct VcTotals {
    pub slots: u32,
    pub duties: SlotDuties,
    pub outcomes: Outcomes,
    pub calls: [CallStats; BeaconCall::COUNT],
    pub signing: Signing,
}

/// Of the slots with a duty, how many ended well.
#[derive(Clone, Copy, Default)]
pub struct Tally {
    pub done: u32,
    pub due: u32,
}

impl Tally {
    fn add(&mut self, due: bool, done: bool) {
        self.due += u32::from(due);
        self.done += u32::from(due && done);
    }
}

#[derive(Default)]
pub struct Outcomes {
    /// Slots whose attestation round voted.
    pub attestations: Tally,
    pub payload_attestations: Tally,
    /// Our proposals that published.
    pub proposals: Tally,
    pub signed: [SignCount; SignKind::COUNT],
}

impl Outcomes {
    fn add(&mut self, report: &SlotReport) {
        let voted = |vote: &Vote| vote.outcome == VoteOutcome::Voted;
        self.attestations.add(report.duties.attesters > 0, voted(&report.attestation));
        self.payload_attestations.add(report.duties.ptc > 0, voted(&report.payload_attestation));
        let stage = report.proposal.stage;
        self.proposals.add(stage != ProposalStage::None, stage == ProposalStage::Published);
        for (total, slot) in self.signed.iter_mut().zip(&report.signed) {
            total.signed += slot.signed;
            total.refused += slot.refused;
        }
    }
}

#[derive(Default)]
struct VcStatsTile {
    /// Ascending by slot.
    slots: VecDeque<VcSlot>,
    totals: VcTotals,
}

impl VcStatsTile {
    fn record(&mut self, stat: VcStat) {
        match stat {
            VcStat::Slot(report) => {
                let totals = &mut self.totals;
                totals.slots += 1;
                totals.duties.attesters += report.duties.attesters;
                totals.duties.aggregators += report.duties.aggregators;
                totals.duties.ptc += report.duties.ptc;
                totals.duties.proposers += report.duties.proposers;
                totals.outcomes.add(&report);
                totals
                    .calls
                    .iter_mut()
                    .zip(&report.calls)
                    .for_each(|(total, slot)| total.add(slot));
                self.slot_mut(report.slot).report = Some(report);
            }
            VcStat::Signing(report) => {
                self.totals.signing.add(&report);
                let held = self.slot_mut(report.slot);
                held.signing.add(&report);
                held.signers += 1;
                held.signer_keys += report.keys;
            }
        }
        if self.slots.len() > SLOT_HISTORY_LEN {
            self.slots.pop_front();
        }
    }

    fn slot_mut(&mut self, slot: u64) -> &mut VcSlot {
        let at = self.slots.partition_point(|held| held.slot < slot);
        if self.slots.get(at).is_none_or(|held| held.slot != slot) {
            let held = VcSlot {
                slot,
                report: None,
                signing: Signing::default(),
                signers: 0,
                signer_keys: 0,
            };
            self.slots.insert(at, held);
        }
        &mut self.slots[at]
    }
}

impl Tile<VcSpine> for VcStatsTile {
    fn loop_body(&mut self, adapter: &mut SpineAdapter<VcSpine>) {
        adapter.consume(|stat: VcStat, _| self.record(stat));
    }
}

pub struct Vc {
    tile: VcStatsTile,
    adapter: SpineAdapter<VcSpine>,
}

impl Vc {
    pub fn open(base_dir: &Path) -> Self {
        let tile = VcStatsTile::default();
        let mut spine = VcSpine::new_with_base_dir(base_dir, None);
        let adapter = SpineAdapter::connect_tile(&tile, &mut spine);
        Self { tile, adapter }
    }

    pub fn sample(&mut self) {
        self.tile.loop_body(&mut self.adapter);
    }

    pub fn is_empty(&self) -> bool {
        self.tile.slots.is_empty()
    }

    /// Ascending by slot.
    pub fn slots(&self) -> &VecDeque<VcSlot> {
        &self.tile.slots
    }

    pub fn slot(&self, slot: u64) -> Option<&VcSlot> {
        self.tile.slots.iter().find(|held| held.slot == slot)
    }

    /// The duty tile's latest report.
    pub fn latest(&self) -> Option<&SlotReport> {
        self.tile.slots.iter().rev().find_map(|held| held.report.as_ref())
    }

    pub fn totals(&self) -> &VcTotals {
        &self.tile.totals
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signing(slot: u64, signer: u32, count: u32) -> VcStat {
        let mut report =
            SigningReport { slot, signer, keys: 2, queued_max: signer, ..Default::default() };
        report.kinds[SignKind::Attestation as usize] =
            SignStats { count, took_total_us: 18_000 * u64::from(count), ..Default::default() };
        VcStat::Signing(report)
    }

    #[test]
    fn signer_tiles_add_up_by_slot_beside_the_duty_report() {
        let mut tile = VcStatsTile::default();
        tile.record(signing(6, 0, 3));
        tile.record(signing(5, 1, 2));
        tile.record(signing(5, 0, 1));
        tile.record(VcStat::Slot(SlotReport { slot: 5, keys: 4, ..Default::default() }));

        let slots: Vec<_> = tile.slots.iter().map(|held| held.slot).collect();
        assert_eq!(slots, [5, 6]);
        let five = &tile.slots[0];
        assert_eq!((five.signers, five.signer_keys, five.signing.queued_max), (2, 4, 1));
        assert_eq!(five.signing.signatures().count, 3);
        assert_eq!(five.report.map(|report| report.keys), Some(4));
        assert!(tile.slots[1].report.is_none());
        assert_eq!(tile.totals.signing.signatures().count, 6);
    }
}
