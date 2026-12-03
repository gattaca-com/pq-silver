use std::str::FromStr;

use silver_common::Nanos;

/// Integer, so 100 and 200 reproduce the unscaled and the doubled value
/// exactly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Percent(pub u32);

impl Percent {
    pub(super) fn of(self, time: Nanos) -> Nanos {
        Nanos(time.0.saturating_mul(u64::from(self.0)) / 100)
    }
}

/// How long a multi-input merge may be planned, against the longest round
/// trip in the cost window. `None` sets no limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Growth {
    pub early: Option<Percent>,
    /// Merges of a target that `early` covers.
    pub early_merges: u32,
    pub then: Option<Percent>,
}

impl Growth {
    /// With no round trip seen, a limited merge takes one input.
    pub(super) fn cap(self, merged: u32, longest: Option<Nanos>) -> Nanos {
        let limit = if merged < self.early_merges { self.early } else { self.then };
        let Some(limit) = limit else { return Nanos(u64::MAX) };
        longest.map_or(Nanos(0), |longest| limit.of(longest))
    }
}

/// When a target without a proof sends its first merge.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MergeStart {
    #[default]
    AtFirstVote,
    /// As late as leaves room for `top_ups` one-input merges before its
    /// horizon, in one merge. `top_ups: 0` proves once.
    Latest { top_ups: u32 },
    /// At this long before its deadline, or as late as still ends by its
    /// horizon if that is earlier.
    At { before_deadline: Nanos },
    /// As late as leaves room before its horizon for one top-up of `top_up`
    /// of its own votes. `100` splits the time left between two merges of
    /// equal votes, whatever the prover's speed.
    Split { top_up: Percent },
}

impl MergeStart {
    /// How long a bare target's merge with `spare` time waits, keeping
    /// `reserve` for its top-ups. `None` sends now.
    pub(super) fn wait(self, spare: Nanos, reserve: Nanos, to_deadline: Nanos) -> Option<Nanos> {
        match self {
            Self::AtFirstVote => None,
            Self::Latest { .. } | Self::Split { .. } => Some(spare.saturating_sub(reserve)),
            Self::At { before_deadline } => {
                Some(to_deadline.saturating_sub(before_deadline).min(spare))
            }
        }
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

impl FromStr for Sizing {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        match text {
            "fill" => Ok(Self::Fill),
            "per-second" => Ok(Self::PerSecond),
            _ => Err(format!("size: fill or per-second, got {text}")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MergePolicy {
    pub start: MergeStart,
    pub growth: Growth,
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
        let growth = Growth { early: None, early_merges: 0, then: Some(Percent(200)) };
        let (start, fit, rate_1_from_mu) = (MergeStart::AtFirstVote, Percent(100), Some(24));
        Self { start, growth, fit, rate_1_from_mu, close: Percent(0), sizing: Sizing::Fill }
    }
}

impl MergePolicy {
    /// The plan for a devnet box, between one and three local leanVM cores:
    /// the first merge held to leave room for a top-up of as many votes,
    /// later merges stopping under a trace step where that pays, rate 1
    /// where it pays, and 5% of each plan kept in hand.
    pub fn devnet() -> Self {
        let held = Self::from(MergeStart::Split { top_up: Percent(100) });
        Self { fit: Percent(105), sizing: Sizing::PerSecond, ..held }
    }
}

/// A held start also lifts the growth limit of the merge it holds.
impl From<MergeStart> for MergePolicy {
    fn from(start: MergeStart) -> Self {
        let early_merges = u32::from(start != MergeStart::AtFirstVote);
        let growth = Growth { early_merges, ..Self::default().growth };
        Self { start, growth, ..Self::default() }
    }
}

/// `PRESET[,key=value]…`. Presets: `devnet`, `greedy`, `latest:N`, `split:P`,
/// `at:MS`. Keys: `start` (`vote`, `latest:N`, `split:P`, `at:MS`), `growth`
/// (`P`, `none`, `PxN/Q`), `fit` (`P`), `rate` (`2`, `1@MU`), `close` (`P`),
/// `size` (`fill`, `per-second`). Percentages are integers.
impl FromStr for MergePolicy {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let mut parts = text.split(',');
        let mut policy = match parts.next().unwrap_or_default() {
            "greedy" => Self::default(),
            "devnet" => Self::devnet(),
            start => Self::from(start.parse::<MergeStart>()?),
        };
        for part in parts {
            let (key, value) = part.split_once('=').ok_or(format!("expected key=value: {part}"))?;
            match key {
                "start" => policy.start = value.parse()?,
                "growth" => match value.split_once('x') {
                    Some((early, rest)) => {
                        let (early_merges, then) =
                            rest.split_once('/').ok_or(format!("growth=PxN/Q: {value}"))?;
                        policy.growth = Growth {
                            early: limit(early)?,
                            early_merges: early_merges.parse().map_err(|_| value.to_owned())?,
                            then: limit(then)?,
                        };
                    }
                    None => policy.growth.then = limit(value)?,
                },
                "fit" => policy.fit = Percent(value.parse().map_err(|_| value.to_owned())?),
                "rate" => policy.rate_1_from_mu = rate_1_from_mu(value)?,
                "close" => policy.close = Percent(value.parse().map_err(|_| value.to_owned())?),
                "size" => policy.sizing = value.parse()?,
                _ => return Err(format!("unknown policy key {key}")),
            }
        }
        Ok(policy)
    }
}

impl FromStr for MergeStart {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let error = || format!("start: vote, latest:N, split:P or at:MS, got {text}");
        if let Some(top_ups) = text.strip_prefix("latest:") {
            return top_ups.parse().map(|top_ups| Self::Latest { top_ups }).map_err(|_| error());
        }
        if let Some(percent) = text.strip_prefix("split:") {
            let top_up = percent.parse().map(Percent).map_err(|_| error())?;
            return Ok(Self::Split { top_up });
        }
        if let Some(ms) = text.strip_prefix("at:") {
            let before_deadline = ms.parse().map(Nanos::from_millis).map_err(|_| error())?;
            return Ok(Self::At { before_deadline });
        }
        match text {
            "vote" => Ok(Self::AtFirstVote),
            _ => Err(error()),
        }
    }
}

fn rate_1_from_mu(text: &str) -> Result<Option<u8>, String> {
    if text == "2" {
        return Ok(None);
    }
    let mu = text.strip_prefix("1@").ok_or(format!("rate: 2 or 1@MU, got {text}"))?;
    mu.parse().map(Some).map_err(|_| format!("rate: mu {mu}"))
}

fn limit(text: &str) -> Result<Option<Percent>, String> {
    if text == "none" {
        return Ok(None);
    }
    text.parse().map(|percent| Some(Percent(percent))).map_err(|_| format!("growth: {text}"))
}
