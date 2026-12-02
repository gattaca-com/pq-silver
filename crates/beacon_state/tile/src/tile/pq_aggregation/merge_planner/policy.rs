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
}

impl MergeStart {
    /// How long a bare target's merge with `spare` time waits. `None` sends
    /// now.
    pub(super) fn wait(self, spare: Nanos, after: Nanos, to_deadline: Nanos) -> Option<Nanos> {
        match self {
            Self::AtFirstVote => None,
            Self::Latest { top_ups } => Some(spare.saturating_sub(after * top_ups)),
            Self::At { before_deadline } => {
                Some(to_deadline.saturating_sub(before_deadline).min(spare))
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MergePolicy {
    pub start: MergeStart,
    pub growth: Growth,
    /// A merge must end with its plan scaled by this inside the horizon.
    pub fit: Percent,
}

impl Default for MergePolicy {
    fn default() -> Self {
        let growth = Growth { early: None, early_merges: 0, then: Some(Percent(200)) };
        Self { start: MergeStart::AtFirstVote, growth, fit: Percent(100) }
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

/// `PRESET[,key=value]…`. Presets: `greedy`, `latest:N`, `at:MS`. Keys:
/// `start` (`vote`, `latest:N`, `at:MS`), `growth` (`P`, `none`, `PxN/Q`),
/// `fit` (`P`). Percentages are integers.
impl FromStr for MergePolicy {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let mut parts = text.split(',');
        let mut policy = match parts.next().unwrap_or_default() {
            "greedy" | "first-vote" => Self::default(),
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
                _ => return Err(format!("unknown policy key {key}")),
            }
        }
        Ok(policy)
    }
}

impl FromStr for MergeStart {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let error = || format!("start: vote, latest:N or at:MS, got {text}");
        if let Some(top_ups) = text.strip_prefix("latest:") {
            return top_ups.parse().map(|top_ups| Self::Latest { top_ups }).map_err(|_| error());
        }
        if let Some(ms) = text.strip_prefix("at:") {
            let before_deadline = ms.parse().map(Nanos::from_millis).map_err(|_| error())?;
            return Ok(Self::At { before_deadline });
        }
        match text {
            "vote" | "first-vote" => Ok(Self::AtFirstVote),
            _ => Err(error()),
        }
    }
}

fn limit(text: &str) -> Result<Option<Percent>, String> {
    if text == "none" {
        return Ok(None);
    }
    text.parse().map(|percent| Some(Percent(percent))).map_err(|_| format!("growth: {text}"))
}
