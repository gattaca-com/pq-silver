use std::{num::NonZeroUsize, str::FromStr};

/// A vote total and one arrival curve per slot. A single curve repeats.
pub struct Distribution {
    pub votes: NonZeroUsize,
    pub curves: Vec<ArrivalCurve>,
}

impl FromStr for Distribution {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let mut lines = text.trim().lines();
        let votes = lines
            .next()
            .and_then(|line| line.trim().strip_prefix("votes="))
            .and_then(|count| count.parse::<NonZeroUsize>().ok())
            .ok_or("expected votes=N on the first line, with N greater than zero")?;
        let curves = lines
            .enumerate()
            .map(|(i, line)| {
                line.trim().parse().map_err(|error| format!("line {}: {error}", i + 2))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if curves.is_empty() {
            return Err("expected at least one arrival curve after the vote total".into());
        }
        Ok(Self { votes, curves })
    }
}

/// The share of a slot's votes arrived by each time into the slot, as
/// `t_ms:percent` points, linear between them.
pub struct ArrivalCurve {
    points: Vec<CurvePoint>,
}

struct CurvePoint {
    t_ms: f64,
    percent: f64,
}

impl ArrivalCurve {
    /// Milliseconds into the slot at which each of `votes` votes arrives, the
    /// first at 0% and the last at 100%.
    pub fn offsets_ms(&self, votes: usize) -> impl Iterator<Item = u64> + '_ {
        let last = votes.saturating_sub(1).max(1) as f64;
        (0..votes).map(move |k| self.time_at(100.0 * k as f64 / last).round() as u64)
    }

    fn time_at(&self, percent: f64) -> f64 {
        let pair = (self.points.windows(2))
            .find(|pair| percent <= pair[1].percent)
            .expect("the curve ends at 100%");
        let (from, to) = (&pair[0], &pair[1]);
        let fraction = (percent - from.percent) / (to.percent - from.percent);
        from.t_ms + fraction * (to.t_ms - from.t_ms)
    }
}

impl FromStr for ArrivalCurve {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let point = |item: &str| {
            let (t_ms, percent) = item.split_once(':')?;
            Some(CurvePoint {
                t_ms: t_ms.parse::<u64>().ok()? as f64,
                percent: percent.parse().ok()?,
            })
        };
        let points = (text.split(','))
            .map(|item| point(item).ok_or(format!("expected `t_ms:percent`, got `{item}`")))
            .collect::<Result<Vec<_>, _>>()?;
        let increasing =
            points.windows(2).all(|p| p[0].t_ms < p[1].t_ms && p[0].percent < p[1].percent);
        let spans_all = points.len() >= 2 &&
            points[0].percent == 0.0 &&
            points[points.len() - 1].percent == 100.0;
        if !increasing || !spans_all {
            return Err(format!(
                "`{text}`: times and percents must increase, from 0% to 100% over 2+ points"
            ));
        }
        Ok(Self { points })
    }
}

#[cfg(test)]
mod tests {
    use super::{ArrivalCurve, Distribution};

    #[test]
    fn distribution_sizes_every_slot_from_its_header() {
        let schedule: Distribution = "votes=3\n5:0,15:100\n20:0,30:100\n".parse().unwrap();
        let slots: Vec<Vec<_>> = schedule
            .curves
            .iter()
            .map(|curve| curve.offsets_ms(schedule.votes.get()).collect())
            .collect();
        assert_eq!(slots, [vec![5, 10, 15], vec![20, 25, 30]]);
        for input in ["", "5:0,15:100", "votes=3", "votes=0\n5:0,15:100", "votes=3\n5:0"] {
            assert!(input.parse::<Distribution>().is_err(), "{input}");
        }
    }

    #[test]
    fn samples_between_points() {
        let curve: ArrivalCurve = "1000:0,2000:50,4000:100".parse().unwrap();
        assert_eq!(curve.offsets_ms(5).collect::<Vec<_>>(), [1000, 1500, 2000, 3000, 4000]);
        assert_eq!(curve.offsets_ms(1).collect::<Vec<_>>(), [1000]);
    }

    #[test]
    fn rejects_malformed_curves() {
        for text in
            ["", "1000:0", "1000:0,2000:90", "1000:5,2000:100", "2000:0,1000:100", "1000:0,x"]
        {
            assert!(text.parse::<ArrivalCurve>().is_err(), "{text}");
        }
    }
}
