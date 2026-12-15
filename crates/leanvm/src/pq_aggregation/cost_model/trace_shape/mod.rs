use std::array;

use silver_common::leanvm::ProofLen;

use super::DEFAULT_LOG_INV_RATE;

/// The rows leanVM's guest fills, measured with leanVM's bench at tag
/// `bindings-v0.19.2`: VM cycles, the six tables, and memory cells.
const CYCLES: usize = 0;
const KECCAK: usize = 1;
const MEMORY: usize = 7;
const COLUMNS: usize = 8;

/// Committed words per padded row, cycles and memory aside: KECCAK, XOR,
/// DEREF, SET, MUL, JUMP.
const TABLE_WIDTHS: [(usize, f64); 6] =
    [(KECCAK, 92.0), (2, 13.0), (3, 14.0), (4, 7.0), (5, 13.0), (6, 14.0)];
const MEMORY_WIDTH: f64 = 3.0;
/// The bytecode counter column, `2^19` words for a guest of `2^18.52`
/// instructions.
const BYTECODE_WORDS: f64 = (1 << 19) as f64;
const MIN_KECCAK_LOG: i32 = 9;
const MIN_MU: u8 = 16;

const MERGE: [f64; COLUMNS] = [20_435.0, 6.0, 39.0, 2_822.0, 17_440.0, 103.0, 31.0, 20_514.0];
// The 0.19 measurements below used 64 bytes per claim. Refit the table
// coefficients together before changing the Keccak padding thresholds.
const CLAIM_HASH_ROWS: f64 = 64.0 / 136.0;
const SIGNATURE: [f64; COLUMNS] =
    [800.9, 186.0 + CLAIM_HASH_ROWS, 184.77, 170.29, 108.20, 110.19, 41.01, 1_330.7];
/// A merge with input proofs runs the recursion's own setup too.
const RECURSION_CYCLES: f64 = 600.0;
/// An input proof's rows at its `mu` of 20, and per `mu` above it. A rate-1
/// proof has more queries to open. Rates 3 and 4 open fewer, so the rate-2
/// rows bound them.
const CHILD_AT_RATE_1: [f64; COLUMNS] =
    [189_577.0, 5_448.0, 56_192.0, 36_823.0, 10_839.0, 70_570.0, 9_720.0, 239_109.0];
const CHILD_PER_MU_AT_RATE_1: [f64; COLUMNS] =
    [3_914.0, 322.0, 1_122.0, 744.0, 358.0, 1_237.0, 147.0, 5_406.0];
const CHILD_AT_RATE_2: [f64; COLUMNS] =
    [136_940.0, 3_701.0, 36_595.0, 30_926.0, 8_978.0, 50_994.0, 5_670.0, 174_652.0];
const CHILD_PER_MU_AT_RATE_2: [f64; COLUMNS] =
    [3_352.0, 283.0, 899.0, 681.0, 355.0, 1_023.0, 130.0, 4_603.0];
const CHILD_PER_CLAIM: [f64; COLUMNS] = [25.5, 1.1, 8.5, 11.0, 0.3, 4.5, 0.1, 42.1];
const CHILD_BASE_MU: u8 = 20;
/// Keccak rows for verifying a rate-2 child, before hashing its claims.
/// Measured from the guest's proof transcripts. WHIR opens an extra level at
/// mu 24. A straight line across that jump misprices a whole padded table.
const RATE_2_KECCAK: [f64; 8] =
    [3_870.0, 4_000.0, 4_080.0, 4_200.0, 5_100.0, 5_350.0, 5_550.0, 5_690.0];

/// A proof's size is `PROOF_KIB_AT_MU_20[rate - 1] + 7 KiB` per `mu` above 20.
const PROOF_KIB_AT_MU_20: [f64; 4] = [233.0, 163.0, 136.0, 122.0];
const PROOF_KIB_PER_MU: f64 = 7.0;
/// Between the largest rate-2 proof, 214 KiB, and the smallest rate-1 one.
const RATE_1_FROM_KIB: f64 = 220.0;

/// What a merge's cost depends on in an input proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super) struct ChildProof {
    pub mu: u8,
    pub log_inv_rate: u8,
    pub claims: usize,
}

impl ChildProof {
    /// leanVM does not expose a proof's shape. Its size separates rate 1
    /// from rate 2. It gives a fresh proof's `mu` to about one step, and a
    /// merge's output's to about three: a proof with one input commits
    /// `2^23` words in fewer bytes than a fresh proof of `2^20`.
    pub(in super::super) fn of(len: ProofLen) -> Self {
        let kib = f64::from(len.proof) / 1024.0;
        let log_inv_rate = if kib >= RATE_1_FROM_KIB { 1 } else { DEFAULT_LOG_INV_RATE };
        let above = (kib - PROOF_KIB_AT_MU_20[usize::from(log_inv_rate) - 1]) / PROOF_KIB_PER_MU;
        let mu = (f64::from(CHILD_BASE_MU) + above.round()).clamp(20.0, 32.0) as u8;
        Self { mu, log_inv_rate, claims: len.claims as usize }
    }

    /// A proof made from `claims` votes alone.
    pub(in super::super) fn fresh(claims: usize) -> Self {
        let mu = TableRows::default().trace(claims, 0).mu;
        Self { mu, log_inv_rate: DEFAULT_LOG_INV_RATE, claims }
    }

    fn rows(&self) -> TableRows {
        let (base, per_mu) = match self.log_inv_rate {
            1 => (CHILD_AT_RATE_1, CHILD_PER_MU_AT_RATE_1),
            _ => (CHILD_AT_RATE_2, CHILD_PER_MU_AT_RATE_2),
        };
        let mu = f64::from(self.mu.saturating_sub(CHILD_BASE_MU));
        let claims = self.claims as f64;
        let mut rows = array::from_fn(|column| {
            base[column] + per_mu[column] * mu + CHILD_PER_CLAIM[column] * claims
        });
        if self.log_inv_rate == 2 &&
            let Some(&verify) =
                RATE_2_KECCAK.get(usize::from(self.mu.saturating_sub(CHILD_BASE_MU)))
        {
            // The parent hashes the child list and the output list.
            rows[KECCAK] = verify + 2.0 * CLAIM_HASH_ROWS * claims;
        }
        TableRows(rows)
    }
}

/// Rows per column. Rows are exactly additive in signatures and input
/// proofs; only padding makes time step.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(in super::super) struct TableRows([f64; COLUMNS]);

impl TableRows {
    pub(in super::super) fn add_child(&mut self, child: ChildProof) {
        let rows = child.rows();
        self.0.iter_mut().zip(rows.0).for_each(|(sum, rows)| *sum += rows);
    }

    /// The trace of a merge of `signatures` and the input proofs these rows
    /// came from.
    pub(super) fn trace(&self, signatures: usize, proofs: usize) -> TraceShape {
        let recursion = if proofs > 0 { RECURSION_CYCLES } else { 0.0 };
        let rows: [f64; COLUMNS] = array::from_fn(|column| {
            MERGE[column] + SIGNATURE[column] * signatures as f64 + self.0[column]
        });
        let padded = |rows: f64, min_log: i32| 2f64.powi(log2_ceil(rows).max(min_log));
        let keccak_padded = padded(rows[KECCAK], MIN_KECCAK_LOG);
        let tables: f64 = (TABLE_WIDTHS.iter())
            .map(|&(column, width)| {
                let min_log = if column == KECCAK { MIN_KECCAK_LOG } else { 0 };
                width * padded(rows[column], min_log)
            })
            .sum();
        let words = MEMORY_WIDTH * padded(rows[MEMORY], 0) + BYTECODE_WORDS + tables;
        TraceShape {
            keccak_padded,
            other_words: words - TABLE_WIDTHS[0].1 * keccak_padded,
            cycles: rows[CYCLES] + recursion,
            keccak_rows: rows[KECCAK],
            mu: (log2_ceil(words) as u8).max(MIN_MU),
        }
    }
}

/// The committed polynomial: every table padded to a power of two and
/// stacked into `2^mu` words.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(in super::super) struct TraceShape {
    pub keccak_padded: f64,
    pub other_words: f64,
    pub cycles: f64,
    pub keccak_rows: f64,
    pub mu: u8,
}

impl TraceShape {
    /// Independent guest calibration measured up to 24.53 extra Keccak rows
    /// for a rate-2 child. Price the next table size when it lies within that
    /// observed range. Only the padded work changes; the fitted row count
    /// stays.
    pub(super) fn closing(mut self, child: Option<ChildProof>) -> Self {
        let calibrated = child.is_some_and(|c| c.log_inv_rate == 2 && (20..=27).contains(&c.mu));
        if calibrated && self.keccak_rows + 25.0 > self.keccak_padded {
            self.keccak_padded *= 2.0;
            let words = self.other_words + TABLE_WIDTHS[0].1 * self.keccak_padded;
            self.mu = (log2_ceil(words) as u8).max(MIN_MU);
        }
        self
    }
}

fn log2_ceil(value: f64) -> i32 {
    value.max(1.0).log2().ceil() as i32
}

#[cfg(test)]
mod tests;
