use silver_common::Nanos;

use super::super::{bits::Bits, proof_targets::LeafKey};

const BUCKETS: usize = 256;

/// One sampled committee per duty position per slot. Keep the first target
/// when several committees have the same position so their votes never mix.
pub(in super::super) struct ArrivalCurve {
    target: Option<LeafKey>,
    members: Bits,
    counts: [u16; BUCKETS],
    previous: [f64; BUCKETS],
    committee: usize,
    first: Nanos,
    width: f64,
    learned: bool,
}

impl Default for ArrivalCurve {
    fn default() -> Self {
        Self {
            target: None,
            members: Bits::default(),
            counts: [0; BUCKETS],
            previous: [0.0; BUCKETS],
            committee: 0,
            first: Nanos(0),
            width: 1.0,
            learned: false,
        }
    }
}

impl ArrivalCurve {
    pub(super) fn vote(
        &mut self,
        key: LeafKey,
        member: usize,
        committee: usize,
        now: Nanos,
        start: Nanos,
        duration: f64,
    ) {
        if self.target.is_none_or(|old| key.slot > old.slot) {
            self.learned = self.target.is_some_and(|old| old.slot.checked_add(1) == Some(key.slot));
            if self.learned {
                let mut count = 0;
                for (share, bucket) in self.previous.iter_mut().zip(self.counts) {
                    count += usize::from(bucket);
                    *share = count as f64 / self.committee as f64;
                }
            }
            self.members = Bits::default();
            self.counts.fill(0);
            self.target = Some(key);
            self.committee = committee;
            self.first = now;
            self.width = duration / BUCKETS as f64;
        }
        if self.target == Some(key) && self.members.insert(member) {
            let into_slot = now.saturating_sub(start).as_secs();
            let bucket = (into_slot / self.width) as usize;
            self.counts[bucket.min(BUCKETS - 1)] += 1;
        }
    }

    fn reaches(&self, share: f64) -> f64 {
        if share <= 0.0 {
            return 0.0;
        }
        let i = self.previous.partition_point(|&held| held < share);
        if i == BUCKETS {
            return f64::INFINITY;
        }
        let before = i.checked_sub(1).map_or(0.0, |prev| self.previous[prev]);
        (i as f64 + (share - before) / (self.previous[i] - before)) * self.width
    }

    fn share_at(&self, time: f64) -> f64 {
        let bucket = time.max(0.0) / self.width;
        let i = bucket as usize;
        if i >= BUCKETS {
            return self.previous[BUCKETS - 1];
        }
        let before = i.checked_sub(1).map_or(0.0, |prev| self.previous[prev]);
        before + (self.previous[i] - before) * (bucket - i as f64)
    }

    pub(in super::super) fn forecast(
        &self,
        key: LeafKey,
        now: Nanos,
        seen: usize,
        committee: usize,
    ) -> Forecast<'_> {
        let source = if self.learned && self.target.is_some_and(|target| target.slot == key.slot) {
            Source::Previous { curve: self, origin: self.reaches(seen as f64 / committee as f64) }
        } else if self.target == Some(key) {
            Source::Rate(seen as f64 / now.saturating_sub(self.first).as_secs().max(0.001))
        } else {
            Source::Rate(0.0)
        };
        Forecast { seen, committee, source }
    }
}

enum Source<'a> {
    Previous { curve: &'a ArrivalCurve, origin: f64 },
    Rate(f64),
}

/// Times are seconds ahead of the pass that anchored this forecast.
pub(in super::super) struct Forecast<'a> {
    seen: usize,
    committee: usize,
    source: Source<'a>,
}

impl Forecast<'_> {
    #[cfg(test)]
    pub(in super::super) fn constant_rate(seen: usize, committee: usize, rate: f64) -> Self {
        Self { seen, committee, source: Source::Rate(rate) }
    }

    pub(in super::super) fn count_at(&self, ahead: f64) -> usize {
        let count = match self.source {
            Source::Previous { curve, origin } => {
                curve.share_at(origin + ahead) * self.committee as f64
            }
            Source::Rate(rate) => self.seen as f64 + rate * ahead,
        };
        (count as usize).min(self.committee).max(self.seen)
    }

    pub(in super::super) fn time_of(&self, count: usize) -> f64 {
        if count <= self.seen {
            return 0.0;
        }
        if count > self.committee {
            return f64::INFINITY;
        }
        match self.source {
            Source::Previous { curve, origin } if origin.is_finite() => {
                curve.reaches(count as f64 / self.committee as f64) - origin
            }
            Source::Previous { .. } => f64::INFINITY,
            Source::Rate(rate) => (count - self.seen) as f64 / rate,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchors_unique_arrivals_to_the_current_committee_and_seen_count() {
        let mut curve = ArrivalCurve::default();
        let key = LeafKey { slot: 1, committee_index: 0, data_root: Default::default() };
        let next = LeafKey { slot: 2, ..key };
        let mut add =
            |key, member, ms| curve.vote(key, member, 4, Nanos::from_millis(ms), Nanos(0), 0.256);
        add(key, 0, 2);
        add(key, 0, 4);
        add(LeafKey { committee_index: 1, ..key }, 1, 5);
        add(key, 1, 6);
        add(next, 0, 20);
        add(key, 2, 7);
        let f = curve.forecast(next, Nanos::from_millis(23), 2, 8);
        assert_eq!(f.count_at(0.0), 2);
        assert_eq!(f.count_at(0.005), 4);
        assert!((f.time_of(4) - 0.004).abs() < 1e-12);
        assert!(f.time_of(5).is_infinite());
        let full = curve.forecast(next, Nanos::from_millis(25), 6, 8);
        assert_eq!(full.count_at(0.5), 6);
        assert!(full.time_of(7).is_infinite());
    }
}
