use super::WINDOW;

#[derive(Clone, Copy, Debug)]
pub(in super::super) struct Stretch {
    pub factor: f64,
    pub covered: f64,
}

#[derive(Default)]
pub(in super::super) struct Spread {
    logs: [f64; WINDOW],
    next: usize,
    n: usize,
}

impl Spread {
    pub(in super::super) fn record(&mut self, ratio: f64) {
        if ratio <= 0.0 || !ratio.is_finite() {
            return;
        }
        self.logs[self.next] = ratio.ln().max(0.0);
        self.next = (self.next + 1) % WINDOW;
        self.n = (self.n + 1).min(WINDOW);
    }

    pub(in super::super) fn stretch(&self) -> Stretch {
        if self.n == 0 {
            return Stretch { factor: 1.0, covered: 0.0 };
        }
        let n = self.n as f64;
        let seen = n / (n + 1.0);
        let s = (self.logs[..self.n].iter().map(|x| x * x).sum::<f64>() / n).sqrt();
        if s == 0.0 {
            return Stretch { factor: 1.0, covered: seen };
        }
        // The stage-9 score peaks at k³ − k = 2/s under its inverse-cost approximation.
        let mut k = (2.0 / s).cbrt().max(1.2);
        for _ in 0..6 {
            k -= (k * k * k - k - 2.0 / s) / (3.0 * k * k - 1.0);
        }
        let newest = self.logs[(self.next + WINDOW - 1) % WINDOW];
        let margin = k * s;
        let extra = if newest > margin { newest } else { 0.0 };
        Stretch { factor: (margin + extra).exp(), covered: seen * (1.0 - 1.0 / (k * k)) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_sided_spread_matches_the_reference_margins() {
        for (s, factor, covered) in
            [(0.010_f64, 1.061, 0.94), (0.04, 1.163, 0.90), (0.1, 1.328, 0.85)]
        {
            let mut spread = Spread::default();
            for _ in 0..WINDOW {
                spread.record(s.exp());
            }
            let stretch = spread.stretch();
            assert!((stretch.factor - factor).abs() < 0.001);
            assert!((stretch.covered - covered).abs() < 0.006);
        }
    }
}
