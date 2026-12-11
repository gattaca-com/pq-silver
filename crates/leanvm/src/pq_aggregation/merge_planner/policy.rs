use silver_common::Nanos;
use silver_config::PqAggregatorStrategy;

use super::super::cost_model::{CostModel, MergeShape};

/// Integer, so 100 and 200 reproduce the unscaled and the doubled value
/// exactly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Percent(pub u32);

impl Percent {
    pub(super) fn of(self, time: Nanos) -> Nanos {
        Nanos(time.0.saturating_mul(u64::from(self.0)) / 100)
    }
}

/// How many waiting votes a merge takes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Sizing {
    /// All that end by the horizon.
    #[default]
    Fill,
    /// A merge stops under a trace step when that proves more votes per
    /// predicted second.
    PerSecond,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MergePolicy {
    pub rule: bool,
    /// Hold a single rate-2 aggregate merge to its latest safe start.
    pub one_shot: bool,
    /// A bare target holds its first merge until it and one top-up of this
    /// share of its votes just fit before its horizon. `100` splits the
    /// time left between two merges of equal votes, whatever the prover's
    /// speed. `None` sends at the first vote.
    pub split: Option<Percent>,
    /// How long a multi-input merge may be planned, against the longest
    /// round trip in the cost window. `None` sets no limit.
    pub growth: Option<Percent>,
    /// A merge must end with its plan scaled by this inside the horizon.
    pub fit: Percent,
    /// leanVM's `log_inv_rate`: the proof's code rate is `2^-rate`. Every
    /// rate gives 125-bit security. Rate 1 proves faster and makes a larger
    /// proof, which costs the merge that consumes it more. A consumed merge
    /// of a trace of `2^rate_1_from_mu` words or more proves at rate 1.
    /// Every other merge proves at rate 2: the last before a read, a smaller
    /// one, and a block proof's. So readers and blocks take the small proof.
    pub rate_1_from_mu: Option<u8>,
    /// A consumed merge takes the consumed rate only while a last merge of
    /// this share of its votes fits after it. Room for one vote is not
    /// enough when the consumed merge runs long.
    pub close: Percent,
    pub sizing: Sizing,
}

/// On one core rate 1 saves more on a merge of `2^24` words or more than it
/// costs the merge that consumes it.
impl Default for MergePolicy {
    fn default() -> Self {
        let (growth, fit, rate_1_from_mu) = (Some(Percent(200)), Percent(100), Some(24));
        Self {
            rule: false,
            one_shot: false,
            split: None,
            growth,
            fit,
            rate_1_from_mu,
            close: Percent(0),
            sizing: Sizing::Fill,
        }
    }
}

impl From<PqAggregatorStrategy> for MergePolicy {
    fn from(strategy: PqAggregatorStrategy) -> Self {
        match strategy {
            PqAggregatorStrategy::PredictMergeTime => Self::reserve_top_up(),
            PqAggregatorStrategy::PredictDistribution => Self::rolling(),
            PqAggregatorStrategy::Greedy => Self::default(),
            PqAggregatorStrategy::OneShot => Self::one_shot(),
        }
    }
}

impl MergePolicy {
    /// The plan for a devnet box, between one and three local leanVM cores:
    /// the first merge held to leave room for a top-up of as many votes,
    /// later merges stopping under a trace step where that pays, rate 1
    /// where it pays, and 5% of each plan kept in hand.
    pub fn reserve_top_up() -> Self {
        let split = Some(Percent(100));
        Self { split, fit: Percent(105), sizing: Sizing::PerSecond, ..Self::default() }
    }

    pub fn one_shot() -> Self {
        Self { one_shot: true, growth: None, rate_1_from_mu: None, ..Self::default() }
    }

    pub fn rolling() -> Self {
        Self { rule: true, ..Self::reserve_top_up() }
    }

    /// What a merge of `shape` takes of the prover: its plan scaled by `fit`,
    /// and for a bare target the reserve its split holds.
    pub(super) fn spends(self, model: &CostModel, shape: &MergeShape, bare: bool) -> Nanos {
        self.fit.of(model.planned(shape)) + self.reserve(model, shape, bare)
    }

    /// The room a bare target's merge of `shape` leaves for the top-up its
    /// split holds it for.
    pub(super) fn reserve(self, model: &CostModel, shape: &MergeShape, bare: bool) -> Nanos {
        match self.split {
            Some(share) if bare => self.follow_up(model, shape, share),
            _ => Nanos(0),
        }
    }

    /// The plan, scaled by `fit`, of a last merge into the proof of `shape`
    /// of `share` of its new votes, at least one.
    pub(super) fn follow_up(self, model: &CostModel, shape: &MergeShape, share: Percent) -> Nanos {
        let votes = (shape.signatures * share.0 as usize / 100).max(1);
        let top_up = MergeShape { signatures: votes, ..MergeShape::default() };
        let claims = shape.claims_in + shape.signatures;
        self.fit.of(model.planned(&top_up.with_child(shape.output(claims))))
    }

    /// The longest plan of a multi-input merge into a proof of `merges`
    /// merges. A held start does not limit the merge it holds. With no
    /// round trip seen, a limited merge takes one input.
    pub(super) fn growth_cap(self, merges: u32, longest: Option<Nanos>) -> Nanos {
        let held = merges == 0 && self.split.is_some();
        match self.growth {
            Some(limit) if !held => longest.map_or(Nanos(0), |longest| limit.of(longest)),
            _ => Nanos(u64::MAX),
        }
    }
}
