use silver_common::{Nanos, leanvm::MAX_SIGNATURES};

use super::{
    super::{
        cost_model::{ChildProof, CostModel, MergeShape, Stretch},
        stats::Forecast,
    },
    WAKE_SLACK,
    budget::{Budget, last_passing},
};

pub(super) struct Chain<'a> {
    pub forecast: Forecast<'a>,
    pub model: &'a CostModel,
    pub stretch: Stretch,
    /// Seconds from the current pass to the target's horizon.
    pub left: f64,
}

#[derive(Clone, Copy)]
struct Closing {
    votes: usize,
    start: f64,
    value: f64,
}

pub(super) enum Decision {
    NoFit,
    Wait { delay: Nanos, floor: usize },
    Send(usize),
}

fn shape(signatures: usize, child: Option<ChildProof>) -> MergeShape {
    let base = MergeShape { signatures, ..Default::default() };
    child.map_or(base, |proof| base.with_child(proof))
}

impl Chain<'_> {
    fn closing(&self, at: f64, hand: usize, child: Option<ChildProof>) -> Closing {
        let start = |votes| at.max(self.forecast.time_of(hand + votes));
        let fits = |votes| {
            let t = start(votes);
            t < self.left &&
                t + self.stretch.factor * self.model.seconds(&shape(votes, child)) <= self.left
        };
        let limit = self.forecast.count_at(self.left).saturating_sub(hand).min(MAX_SIGNATURES);
        if limit == 0 || !fits(1) {
            return Closing { votes: 0, start: self.left, value: hand as f64 };
        }
        let votes = last_passing(1, limit + 1, fits);
        Closing {
            votes,
            start: start(votes),
            value: hand as f64 + self.stretch.covered * votes as f64,
        }
    }

    fn sized(&self, floor: usize, child: Option<ChildProof>) -> usize {
        let batch = |votes| shape(votes, child);
        if let Some(under) = Budget::under_step(&batch, floor) &&
            under as f64 * self.model.seconds(&batch(floor)) >
                floor as f64 * self.model.seconds(&batch(under))
        {
            return under;
        }
        floor
    }

    fn value(
        &self,
        mut at: f64,
        mut hand: usize,
        mut child: Option<ChildProof>,
        mut first: Option<usize>,
    ) -> f64 {
        let mut best = if first.is_some() { -1.0 } else { self.closing(at, hand, child).value };
        for _ in 0..16 {
            let votes = first.take().unwrap_or_else(|| {
                let waiting = self.forecast.count_at(at).saturating_sub(hand).min(MAX_SIGNATURES);
                self.sized(waiting, child)
            });
            if votes == 0 {
                break;
            }
            let batch = shape(votes, child);
            hand += votes;
            at += self.model.seconds(&batch);
            if at >= self.left {
                break;
            }
            child = Some(batch.output(hand));
            let closing = self.closing(at, hand, child);
            if closing.votes == 0 {
                break;
            }
            best = best.max(closing.value);
        }
        best
    }

    pub(super) fn decide(&self, hand: usize, child: Option<ChildProof>, floor: usize) -> Decision {
        let close = self.closing(0.0, hand, child);
        if close.votes == 0 {
            return Decision::NoFit;
        }
        let (mut best, mut send) =
            if close.votes <= floor { (close.value, Some(close.votes)) } else { (-1.0, None) };
        let under = Budget::under_step(&|v| shape(v, child), floor);
        for votes in [Some(floor), under].into_iter().flatten() {
            let value = self.value(0.0, hand, child, Some(votes));
            if value > best {
                (best, send) = (value, Some(votes));
            }
        }
        let (mut wake, mut wake_floor) = (close.start, close.votes);
        let mut wait = close.votes > floor && close.value > best;
        if child.is_none() {
            let mut rung = floor as f64;
            let available = self.forecast.count_at(close.start);
            let mut first = true;
            loop {
                rung = (rung * std::f64::consts::SQRT_2).max(rung + 1.0);
                let votes = rung.ceil() as usize;
                if votes > available {
                    break;
                }
                let t = self.forecast.time_of(votes);
                if t >= close.start {
                    break;
                }
                if t <= 0.0 {
                    continue;
                }
                if first {
                    (wake, wake_floor) = (t, votes);
                    first = false;
                }
                if wait || self.value(t, hand, None, None) > best {
                    wait = true;
                    break;
                }
            }
        }
        if !wait && let Some(votes) = send {
            return Decision::Send(votes);
        }
        let latest = self.left -
            self.stretch.factor * self.model.seconds(&shape(floor, child)) -
            WAKE_SLACK.as_secs();
        if latest <= 0.0 {
            return Decision::Send(floor);
        }
        Decision::Wait {
            delay: Nanos::from_secs_f64(wake.max(0.001).min(latest)),
            floor: wake_floor,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq_aggregation::cost_model::Spread;

    /// 1,024 votes arrive at a constant rate over a 4.2 s window.
    #[test]
    fn a_rolling_chain_sends_only_merges_that_end_in_time_and_none_once_none_fits() {
        let model = CostModel::default();
        let mut spread = Spread::default();
        for _ in 0..32 {
            spread.record(1.01);
        }
        let stretch = spread.stretch();
        let chain = |ms: u64, seen| Chain {
            forecast: Forecast::constant_rate(seen, 1024, seen as f64 / (ms as f64 / 1000.0)),
            model: &model,
            stretch,
            left: (4200 - ms) as f64 / 1000.0,
        };
        assert!(
            matches!(chain(1, 1).decide(0, None, 1), Decision::Wait { .. }),
            "more votes are due long before the window ends"
        );
        let (mut hand, mut child) = (0, None);
        for (ms, seen) in [(350, 139), (1240, 491), (2400, 800), (3500, 1024)] {
            let chain = chain(ms, seen);
            let Decision::Send(votes) = chain.decide(hand, child, seen - hand) else { continue };
            assert!((1..=seen - hand).contains(&votes), "{votes} of {}", seen - hand);
            let merge = shape(votes, child);
            let seconds = stretch.factor * model.seconds(&merge);
            assert!(seconds <= chain.left, "at {ms} ms: {seconds} s > {} s", chain.left);
            hand += votes;
            child = Some(merge.output(hand));
        }
        assert!(hand > 0, "no merge went out");
        assert!(matches!(chain(4199, 1024).decide(hand, child, 1024 - hand), Decision::NoFit));
    }
}
