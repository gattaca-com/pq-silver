use std::time::{Duration, Instant};

use silver_common::vc_spine::{
    DONE_BIN_MS, DONE_BINS, SignKind, SignRequest, SignStats, SigningReport,
};

/// A signature in a prepared tree takes ~18 ms on one core; one this slow
/// most likely built its bottom tree first.
const SLOW: Duration = Duration::from_millis(200);

/// Each slot's signing work, by kind, logged and reported once the slot
/// ends: a starved host shows as long waits for the signer.
#[derive(Default)]
pub struct SigningTimes {
    /// `None` before the first slot starts.
    slot: Option<u64>,
    /// When this tile heard the slot start.
    started: Option<Instant>,
    kinds: [SignStats; SignKind::COUNT],
    queued_max: u32,
    prepares: SignStats,
    done_bins: [u16; DONE_BINS],
}

impl SigningTimes {
    pub fn answered(&mut self, request: &SignRequest, ok: bool, waited: Duration, took: Duration) {
        let kind = request.purpose.kind();
        // A reveal's first proof builds its VRF tree, which logs on its own.
        let xmss = kind != SignKind::Randao;
        if xmss && took > SLOW {
            let ms = took.as_millis() as u64;
            silver_log::warn!(slot = request.slot, kind = kind.name(), ms, "slow signature");
        }
        let done_ms = self.done_ms();
        let bin = (done_ms / DONE_BIN_MS) as usize;
        let bin = &mut self.done_bins[bin.min(DONE_BINS - 1)];
        *bin = bin.saturating_add(1);
        self.kinds[kind as usize].record(ok, micros(waited), micros(took), done_ms);
    }

    fn done_ms(&self) -> u32 {
        self.started
            .map_or(0, |started| started.elapsed().as_millis().min(u128::from(u32::MAX)) as u32)
    }

    pub fn queued(&mut self, waiting: usize) {
        self.queued_max = self.queued_max.max(waiting as u32);
    }

    pub fn prepared(&mut self, ok: bool, took: Duration) {
        let done_ms = self.done_ms();
        self.prepares.record(ok, 0, micros(took), done_ms);
    }

    /// The slot that ended, logged, once the wall clock reaches `slot`.
    /// `signer` and `keys` are left to the caller.
    pub fn slot_started(&mut self, slot: u64) -> Option<SigningReport> {
        if self.slot == Some(slot) {
            return None;
        }
        let Some(ended) = self.slot.replace(slot) else {
            self.started = Some(Instant::now());
            return None;
        };
        for (kind, stats) in SignKind::ALL.iter().zip(&self.kinds) {
            if stats.count > 0 {
                silver_log::info!(
                    slot = ended,
                    kind = kind.name(),
                    count = stats.count,
                    avg_ms = stats.took_avg_us() / 1_000,
                    max_ms = stats.took_max_us / 1_000,
                    max_wait_ms = stats.waited_max_us / 1_000,
                    "signed"
                );
            }
        }
        let report = SigningReport {
            slot: ended,
            queued_max: self.queued_max,
            kinds: self.kinds,
            prepares: self.prepares,
            done_bins: self.done_bins,
            ..SigningReport::default()
        };
        *self = Self { slot: Some(slot), started: Some(Instant::now()), ..Self::default() };
        Some(report)
    }
}

fn micros(duration: Duration) -> u32 {
    duration.as_micros().min(u128::from(u32::MAX)) as u32
}

#[cfg(test)]
mod tests {
    use silver_common::{
        ssz_view::XMSS_PUBKEY_SIZE,
        vc_spine::{KeyWork, SignPurpose},
    };

    use super::*;

    #[test]
    fn a_slot_is_reported_by_kind_once_the_next_starts() {
        let request = |purpose| SignRequest {
            slot: 5,
            purpose,
            pubkey: [0; XMSS_PUBKEY_SIZE],
            work: KeyWork::Sign { signing_root: [0; 32] },
        };
        let mut times = SigningTimes::default();
        assert!(times.slot_started(5).is_none(), "no slot ended yet");
        let attestation =
            request(SignPurpose::Attestation { validator_index: 1, committee_index: 0 });
        times.answered(&attestation, true, Duration::ZERO, Duration::from_millis(18));
        times.answered(&attestation, false, Duration::from_millis(3), Duration::from_millis(20));
        times.answered(
            &request(SignPurpose::Block),
            true,
            Duration::ZERO,
            Duration::from_millis(19),
        );
        times.queued(4);
        assert!(times.slot_started(5).is_none(), "the same slot keeps counting");

        let report = times.slot_started(6).expect("slot 5 ended");
        let attestations = report.kinds[SignKind::Attestation as usize];
        assert_eq!((report.slot, report.queued_max), (5, 4));
        assert_eq!((attestations.count, attestations.refused), (2, 1));
        assert_eq!((attestations.took_max_us, attestations.waited_max_us), (20_000, 3_000));
        assert_eq!(report.kinds[SignKind::Block as usize].count, 1);
        assert_eq!(report.done_bins.iter().map(|&count| u32::from(count)).sum::<u32>(), 3);
        assert_eq!(report.done_bins[0], 3, "all done within the first bin");
        assert!(
            times
                .slot_started(7)
                .is_some_and(|report| report.kinds[SignKind::Attestation as usize].count == 0)
        );
    }
}
