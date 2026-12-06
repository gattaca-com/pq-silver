use std::{array, collections::VecDeque};

use silver_common::{Nanos, leanvm::ProofLen};

pub(super) use self::trace_shape::{ChildProof, TableRows};

mod spread;
mod trace_shape;
pub(super) use spread::{Spread, Stretch};

/// Per request, padded Keccak row, other padded word, VM cycle, Keccak row,
/// and committed codeword word.
const TERMS: usize = 6;
pub(super) const WINDOW: usize = 32;
/// The pull towards the scaled defaults, against one sample's relative error.
/// Strong enough to pin a term the window never exercises, weak enough that
/// a few samples of one merge shape outweigh it.
const PRIOR_WEIGHT: f64 = 0.01;
/// A window this short fits its few samples almost exactly, so its residuals
/// say nothing about the next shape: on one core, a top-up ran 22% over a fit
/// that held one smaller top-up.
const COLD_SAMPLES: usize = 6;
const COLD_MARGIN: f64 = 1.2;
/// Seconds per term on the devnet stand-in: one core of an EPYC 4585PX at
/// leanVM's `x86v4` tier, fitted on 105 bench shapes and 190 replay merges.
/// The online fit scales each term to the box.
const DEFAULT_SECONDS: [f64; TERMS] = [0.049_4, 2.278e-6, 3.171e-8, 1.264e-7, 1.824e-5, 6.754e-9];
/// leanVM's rate until the planner picks one.
pub(super) const DEFAULT_LOG_INV_RATE: u8 = 2;
/// A fresh merge's Keccak table holds `2^15` rows from 88 votes to 175.
const KECCAK_2_15_VOTES: (usize, usize) = (88, 175);

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct MergeShape {
    pub proofs: usize,
    pub signatures: usize,
    /// Summed over the input proofs.
    pub claims_in: usize,
    pub request_bytes: usize,
    pub children: TableRows,
    pub log_inv_rate: u8,
}

impl Default for MergeShape {
    fn default() -> Self {
        Self {
            proofs: 0,
            signatures: 0,
            claims_in: 0,
            request_bytes: 0,
            children: TableRows::default(),
            log_inv_rate: DEFAULT_LOG_INV_RATE,
        }
    }
}

impl MergeShape {
    /// An input proof known by its size alone.
    pub(super) fn with_proof(self, len: ProofLen) -> Self {
        self.with_input(len, ChildProof::of(len))
    }

    pub(super) fn with_input(self, len: ProofLen, child: ChildProof) -> Self {
        let shape = Self { request_bytes: self.request_bytes + len.bytes(), ..self };
        shape.with_child(child)
    }

    /// The model does not price request bytes, so they stay.
    pub(super) fn with_child(mut self, child: ChildProof) -> Self {
        self.proofs += 1;
        self.claims_in += child.claims;
        self.children.add_child(child);
        self
    }

    /// The proof this merge makes, holding `claims`.
    pub(super) fn output(&self, claims: usize) -> ChildProof {
        ChildProof { mu: self.mu(), log_inv_rate: self.log_inv_rate, claims }
    }

    pub(super) fn mu(&self) -> u8 {
        self.children.trace(self.signatures, self.proofs).mu
    }

    /// The trace sizes whose steps cost most: the committed `2^mu` words and
    /// the padded Keccak table.
    pub(super) fn steps(&self) -> (u8, u64) {
        let trace = self.children.trace(self.signatures, self.proofs);
        (trace.mu, trace.keccak_padded as u64)
    }

    fn features(&self) -> [f64; TERMS] {
        self.trace_features(self.children.trace(self.signatures, self.proofs))
    }

    fn trace_features(&self, trace: trace_shape::TraceShape) -> [f64; TERMS] {
        let codeword = 2f64.powi(i32::from(trace.mu + self.log_inv_rate));
        let (keccak, other) = (trace.keccak_padded, trace.other_words);
        [1.0, keccak, other, trace.cycles, trace.keccak_rows, codeword]
    }
}

struct Sample {
    /// Each term's seconds at the defaults.
    terms: [f64; TERMS],
    seconds: f64,
    with_input: bool,
}

/// The geometric mean of round trip over what the defaults predict, for
/// merges without an input proof and for merges with one. A box can run one
/// class on the defaults and the other 1.4× over them, and no non-negative
/// `scales` fit both. A median flips between merge shapes that cost the
/// defaults' ratios apart.
#[derive(Clone, Copy)]
struct ClassScale([f64; 2]);

impl ClassScale {
    /// A class without a sample takes the other's scale.
    fn of(window: &VecDeque<Sample>) -> Self {
        let mean = |with_input: bool| {
            let log_ratios = (window.iter())
                .filter(|sample| sample.with_input == with_input)
                .map(|sample| (sample.seconds / sample.terms.iter().sum::<f64>()).ln());
            let (sum, count) =
                log_ratios.fold((0.0, 0), |(sum, count), log| (sum + log, count + 1));
            (count > 0).then(|| (sum / f64::from(count)).exp())
        };
        let (fresh, with_input) = (mean(false), mean(true));
        Self([fresh.or(with_input).unwrap_or(1.0), with_input.or(fresh).unwrap_or(1.0)])
    }

    fn at(self, with_input: bool) -> f64 {
        self.0[usize::from(with_input)]
    }
}

/// Fits up to `WINDOW` proof-producing requests with measurable round trips.
///
/// The fit scales each term of the defaults, after the class's scale. It
/// minimises relative errors, pulled weakly towards one. So a term the
/// window never exercises stays at its scaled default. Fitting scales rather
/// than seconds keeps the equations well conditioned: the terms' units differ
/// by eight orders of magnitude.
pub(super) struct CostModel {
    /// Every term is positive, so the prior and the scale are defined.
    defaults: [f64; TERMS],
    window: VecDeque<Sample>,
    /// Of each default scaled to its class, at least zero.
    scales: [f64; TERMS],
    scale: ClassScale,
    /// The largest round trip over the current fit's prediction in the
    /// window, at least 1. A send-time ratio judges a model already refitted:
    /// the refit took the error into the scales, and the ratio would add it
    /// again.
    margin: f64,
    /// A floor under `margin`, from a request seen past its plan. It holds
    /// until the next sample, so it outlives a slow request that ends
    /// without a proof.
    overdue: f64,
}

impl Default for CostModel {
    fn default() -> Self {
        Self::new(DEFAULT_SECONDS)
    }
}

impl CostModel {
    fn new(defaults: [f64; TERMS]) -> Self {
        debug_assert!(defaults.iter().all(|&seconds| seconds > 0.0));
        let window = VecDeque::with_capacity(WINDOW);
        let scale = ClassScale([1.0; 2]);
        Self { defaults, window, scales: [1.0; TERMS], scale, margin: 1.0, overdue: 1.0 }
    }

    pub(super) fn predict(&self, shape: &MergeShape) -> Nanos {
        Nanos::from_secs_f64(self.seconds(shape))
    }

    pub(super) fn planned(&self, shape: &MergeShape) -> Nanos {
        Nanos::from_secs_f64(self.margin() * self.seconds(shape))
    }

    /// What an input proof of `claims` adds to an empty merge.
    pub(super) fn proof_seconds(&self, claims: usize) -> f64 {
        let empty = MergeShape::default();
        self.seconds(&empty.with_child(ChildProof::fresh(claims))) - self.seconds(&empty)
    }

    /// A vote's cost while the Keccak table holds it.
    pub(super) fn signature_seconds(&self) -> f64 {
        let votes = |signatures| MergeShape { signatures, ..MergeShape::default() };
        let (first, last) = KECCAK_2_15_VOTES;
        (self.seconds(&votes(last)) - self.seconds(&votes(first))) / (last - first) as f64
    }

    pub(super) fn seconds(&self, shape: &MergeShape) -> f64 {
        self.scale.at(shape.proofs > 0) * dot(&self.scales, &self.terms(shape))
    }

    pub(super) fn closing_seconds(&self, shape: &MergeShape, child: Option<ChildProof>) -> f64 {
        let trace = shape.children.trace(shape.signatures, shape.proofs).closing(child);
        let features = shape.trace_features(trace);
        let terms = array::from_fn(|term| self.defaults[term] * features[term]);
        self.scale.at(shape.proofs > 0) * dot(&self.scales, &terms)
    }

    fn terms(&self, shape: &MergeShape) -> [f64; TERMS] {
        let features = shape.features();
        array::from_fn(|term| self.defaults[term] * features[term])
    }

    pub(super) fn longest_round_trip(&self) -> Option<Nanos> {
        let seconds = self.window.iter().map(|sample| sample.seconds);
        seconds.max_by(f64::total_cmp).map(Nanos::from_secs_f64)
    }

    /// The window's margin, raised by a request in flight past its plan.
    pub(super) fn margin(&self) -> f64 {
        let cold = (1..=COLD_SAMPLES).contains(&self.window.len());
        let floor = if cold { COLD_MARGIN } else { 1.0 };
        self.margin.max(self.overdue).max(floor)
    }

    /// Raises the margin to `elapsed / predicted` for a request still in
    /// flight, if that is larger: whether the request is past its plan. It
    /// adds no sample.
    pub(super) fn overdue(&mut self, predicted: Nanos, elapsed: Nanos) -> bool {
        let ratio = elapsed.as_secs() / predicted.as_secs();
        let raised = ratio.is_finite() && ratio > self.margin();
        if raised {
            self.overdue = ratio;
        }
        raised
    }

    /// A zero round trip is below the clock's resolution and has no relative
    /// error, so it is not recorded.
    pub(super) fn record(&mut self, shape: &MergeShape, round_trip: Nanos) {
        let seconds = round_trip.as_secs();
        if seconds <= 0.0 {
            return;
        }
        if self.window.len() == WINDOW {
            self.window.pop_front();
        }
        let terms = self.terms(shape);
        self.window.push_back(Sample { terms, seconds, with_input: shape.proofs > 0 });
        self.overdue = 1.0;
        self.refit();
    }

    fn refit(&mut self) {
        self.scale = ClassScale::of(&self.window);
        let fitted = self.fit();
        if fitted.iter().all(|seconds| seconds.is_finite()) {
            self.scales = fitted;
        }
        let residuals = (self.window.iter()).map(|sample| {
            sample.seconds / (self.scale.at(sample.with_input) * dot(&self.scales, &sample.terms))
        });
        self.margin = residuals.filter(|ratio| ratio.is_finite()).fold(1.0, f64::max);
    }

    /// Solves with every coefficient free, then fixes the most negative one
    /// at zero and solves again, until none is negative.
    fn fit(&self) -> [f64; TERMS] {
        let mut clamped = [false; TERMS];
        loop {
            let solution = NormalEquations::new(&self.window, self.scale, &clamped).solve();
            let most_negative = (0..TERMS)
                .filter(|&term| solution[term] < 0.0)
                .min_by(|&left, &right| solution[left].total_cmp(&solution[right]));
            match most_negative {
                Some(term) => clamped[term] = true,
                None => return solution,
            }
        }
    }
}

/// `matrix · a = rhs` for the coefficients `a` minimising
/// `Σ ((s · a · x − t) / t)² + PRIOR_WEIGHT · Σ_k (a_k − 1)²` over the samples
/// `(x, t)` of class scale `s`, with the clamped coefficients fixed at zero.
struct NormalEquations {
    matrix: [[f64; TERMS]; TERMS],
    rhs: [f64; TERMS],
}

impl NormalEquations {
    fn new(window: &VecDeque<Sample>, scale: ClassScale, clamped: &[bool; TERMS]) -> Self {
        let mut matrix = [[0.0; TERMS]; TERMS];
        let mut rhs = [0.0; TERMS];
        for sample in window {
            let scaled = scale.at(sample.with_input) / sample.seconds;
            let weighted = sample.terms.map(|term| scaled * term);
            for ((row, value), &left) in matrix.iter_mut().zip(&mut rhs).zip(&weighted) {
                for (cell, &right) in row.iter_mut().zip(&weighted) {
                    *cell += left * right;
                }
                *value += left;
            }
        }
        for term in 0..TERMS {
            matrix[term][term] += PRIOR_WEIGHT;
            rhs[term] += PRIOR_WEIGHT;
            if clamped[term] {
                matrix[term] = [0.0; TERMS];
                matrix.iter_mut().for_each(|row| row[term] = 0.0);
                matrix[term][term] = 1.0;
                rhs[term] = 0.0;
            }
        }
        Self { matrix, rhs }
    }

    /// Gaussian elimination with partial pivoting. The prior makes the
    /// matrix positive definite, so no pivot is zero.
    fn solve(mut self) -> [f64; TERMS] {
        for column in 0..TERMS {
            let pivot = (column..TERMS)
                .max_by(|&a, &b| {
                    self.matrix[a][column].abs().total_cmp(&self.matrix[b][column].abs())
                })
                .unwrap_or(column);
            self.matrix.swap(column, pivot);
            self.rhs.swap(column, pivot);
            let (pivot_row, pivot_rhs) = (self.matrix[column], self.rhs[column]);
            for row in column + 1..TERMS {
                let factor = self.matrix[row][column] / pivot_row[column];
                let cells = self.matrix[row].iter_mut().zip(&pivot_row).skip(column);
                cells.for_each(|(cell, &pivot)| *cell -= factor * pivot);
                self.rhs[row] -= factor * pivot_rhs;
            }
        }
        let mut solution = [0.0; TERMS];
        for row in (0..TERMS).rev() {
            let known: f64 =
                (row + 1..TERMS).map(|term| self.matrix[row][term] * solution[term]).sum();
            solution[row] = (self.rhs[row] - known) / self.matrix[row][row];
        }
        solution
    }
}

fn dot(coefficients: &[f64; TERMS], features: &[f64; TERMS]) -> f64 {
    coefficients.iter().zip(features).map(|(coefficient, feature)| coefficient * feature).sum()
}

#[cfg(test)]
mod tests;
