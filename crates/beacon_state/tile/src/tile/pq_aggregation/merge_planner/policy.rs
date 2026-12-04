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

impl MergePolicy {
    /// The plan for a devnet box, between one and three local leanVM cores:
    /// the first merge held to leave room for a top-up of as many votes,
    /// later merges stopping under a trace step where that pays, rate 1
    /// where it pays, and 5% of each plan kept in hand.
    pub fn devnet() -> Self {
        let split = Some(Percent(100));
        Self { split, fit: Percent(105), sizing: Sizing::PerSecond, ..Self::default() }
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

/// `rule` selects the rolling aggregate planner. Otherwise use
/// `PRESET[,key=value]…`. Presets: `devnet`, `greedy`, `split:P`. Keys: `start`
/// (`vote`, `split:P`), `growth` (`P`, `none`), `fit` (`P`), `rate`
/// (`2`, `1@MU`), `close` (`P`), `size` (`fill`, `per-second`). Percentages
/// are integers.
impl FromStr for MergePolicy {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        if text == "one-shot" {
            return Ok(Self {
                one_shot: true,
                growth: None,
                rate_1_from_mu: None,
                ..Self::default()
            });
        }
        if text == "rule" {
            return Ok(Self { rule: true, ..Self::devnet() });
        }
        let mut parts = text.split(',');
        let mut policy = match parts.next().unwrap_or_default() {
            "greedy" => Self::default(),
            "devnet" => Self::devnet(),
            start => Self { split: split(start)?, ..Self::default() },
        };
        for part in parts {
            let (key, value) = part.split_once('=').ok_or(format!("expected key=value: {part}"))?;
            match key {
                "start" => policy.split = split(value)?,
                "growth" => policy.growth = limit(value)?,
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

fn split(text: &str) -> Result<Option<Percent>, String> {
    if text == "vote" {
        return Ok(None);
    }
    let percent = text.strip_prefix("split:").and_then(|percent| percent.parse().ok());
    percent
        .map(|percent| Some(Percent(percent)))
        .ok_or(format!("start: vote or split:P, got {text}"))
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
