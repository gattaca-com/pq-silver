use std::array;

use silver_common::leanvm::ProofLen;

use super::DEFAULT_LOG_INV_RATE;

/// The rows leanVM's guest fills, measured with leanVM's prover at tag
/// `bindings-v0.24.0-beta.1`: VM cycles, the six tables, and memory cells.
const CYCLES: usize = 0;
const KECCAK: usize = 1;
const MEMORY: usize = 7;
const COLUMNS: usize = 8;

/// Committed words per padded row, cycles and memory aside: KECCAK, XOR,
/// DEREF, SET, MUL, JUMP.
const TABLE_WIDTHS: [(usize, f64); 6] =
    [(KECCAK, 99.0), (2, 15.0), (3, 15.0), (4, 8.0), (5, 15.0), (6, 14.0)];
const MEMORY_WIDTH: f64 = 4.0;
const BYTECODE_WORDS: f64 = (1 << 19) as f64;
const MIN_KECCAK_LOG: i32 = 9;
const MIN_MU: u8 = 16;

const MERGE: [f64; COLUMNS] = [17_682.0, 7.4, 87.0, 3_359.0, 14_003.0, 176.0, 49.0, 17_918.0];
const CLAIM_HASH_ROWS: f64 = 80.0 / 136.0;
const SIGNATURE: [f64; COLUMNS] =
    [836.57, 130.0 + CLAIM_HASH_ROWS, 290.21, 91.25, 200.75, 87.88, 35.89, 1_763.43];
/// A merge with input proofs runs the recursion's own setup too.
const RECURSION_CYCLES: f64 = 324.0;
/// An input proof's rows, Keccak aside: a base, per KiB of the proof and per
/// claim. The guest opens what the proof holds, so its size gives these rows
/// to 1%, where its `mu` gives them to 5%. A rate-1 proof has more queries to
/// open. Rates 3 and 4 open fewer, so the rate-2 rows bound them.
const CHILD_AT_RATE_1: [f64; COLUMNS] =
    [98_543.0, 0.0, 18_561.0, 28_938.0, 16_746.0, 30_368.0, 536.0, 128_922.0];
const CHILD_PER_KIB_AT_RATE_1: [f64; COLUMNS] =
    [407.58, 0.0, 146.71, 67.54, -11.08, 153.60, 42.08, 499.44];
const CHILD_PER_CLAIM_AT_RATE_1: [f64; COLUMNS] =
    [29.71, 0.0, 9.21, 13.51, 1.53, 4.20, -0.79, 51.05];
const CHILD_AT_RATE_2: [f64; COLUMNS] =
    [68_678.0, 0.0, 15_705.0, 16_742.0, 7_736.0, 28_120.0, 1_220.0, 89_228.0];
const CHILD_PER_KIB_AT_RATE_2: [f64; COLUMNS] =
    [454.80, 0.0, 133.75, 104.39, 12.08, 143.32, 36.35, 576.47];
const CHILD_PER_CLAIM_AT_RATE_2: [f64; COLUMNS] =
    [28.75, 0.0, 9.95, 12.36, 0.87, 4.67, -0.43, 49.21];
/// The most rows the fit misses an input proof's by, per table. A merge sized
/// to a table's last row would cross into the next padded size on that miss,
/// which cost a 2-core replay 13% to 24% over its plan.
const CHILD_SLACK_AT_RATE_1: [f64; COLUMNS] =
    [0.0, 40.0, 3_339.0, 3_226.0, 3_377.0, 2_957.0, 1_463.0, 7_585.0];
const CHILD_SLACK_AT_RATE_2: [f64; COLUMNS] =
    [0.0, 40.0, 1_317.0, 1_497.0, 1_309.0, 1_172.0, 670.0, 2_686.0];
/// Fresh votes miss by up to 200 rows in 400,000, and by one Keccak row.
const MERGE_SLACK: [f64; COLUMNS] = [0.0, 2.0, 300.0, 300.0, 300.0, 300.0, 300.0, 300.0];
const CHILD_BASE_MU: u8 = 20;
/// Keccak rows for verifying a child of each `mu` from 20, before hashing its
/// claims. WHIR opens an extra level at `mu` 24 for rate 2 and at 26 for
/// rate 1. A straight line across that jump misprices a whole padded table.
const RATE_1_KECCAK: [f64; 8] =
    [5_821.0, 6_017.0, 6_182.0, 6_267.0, 6_686.0, 6_890.0, 8_365.0, 8_591.0];
const RATE_2_KECCAK: [f64; 8] =
    [3_935.0, 4_076.0, 4_185.0, 4_303.0, 5_230.0, 5_505.0, 5_683.0, 5_823.0];

/// A proof's KiB at `mu` 20 with the smallest Keccak table, per `mu` above
/// it, and per doubling of its Keccak table, by rate. Fitted to 6 KiB RMS at
/// rate 2 and 13 KiB at rate 1.
const PROOF_KIB: [[f64; 3]; 2] = [[242.1, -11.41, 17.90], [177.7, -1.22, 8.36]];
/// A fresh proof's KiB at `mu` 20, and the mean a `mu` adds across measured
/// proofs, whose Keccak tables grow with it.
const FRESH_KIB_AT_MU_20: [f64; 2] = [257.0, 186.0];
const FRESH_KIB_PER_MU: [f64; 2] = [11.0, 8.5];
/// Between the largest rate-2 proof measured, 254.4 KiB for 1,600 votes, and
/// the smallest rate-1 one, 255.2 KiB.
const RATE_1_FROM_KIB: f64 = 255.0;

/// What a merge's cost depends on in an input proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super) struct ChildProof {
    pub mu: u8,
    pub log_inv_rate: u8,
    pub claims: usize,
    pub kib: u16,
}

impl ChildProof {
    /// leanVM does not expose a proof's shape. Its size separates rate 1
    /// from rate 2, by a margin of 1 KiB at the extremes, and gives `mu` to
    /// about three steps.
    pub(in super::super) fn of(len: ProofLen) -> Self {
        let kib = f64::from(len.proof) / 1024.0;
        let log_inv_rate = if kib >= RATE_1_FROM_KIB { 1 } else { DEFAULT_LOG_INV_RATE };
        let rate = usize::from(log_inv_rate) - 1;
        let above = (kib - FRESH_KIB_AT_MU_20[rate]) / FRESH_KIB_PER_MU[rate];
        let mu = (f64::from(CHILD_BASE_MU) + above.round()).clamp(20.0, 32.0) as u8;
        Self { mu, log_inv_rate, claims: len.claims as usize, kib: kib.round() as u16 }
    }

    /// A proof made from `claims` votes alone.
    pub(in super::super) fn fresh(claims: usize) -> Self {
        TableRows::default().trace(claims, 0).proof(DEFAULT_LOG_INV_RATE, claims)
    }

    /// This proof at the size it came out with.
    pub(in super::super) fn sized(self, proof_len: usize) -> Self {
        Self { kib: (proof_len as f64 / 1024.0).round() as u16, ..self }
    }

    fn rows(&self) -> [f64; COLUMNS] {
        let (base, per_kib, per_claim, keccak) = match self.log_inv_rate {
            1 => {
                (CHILD_AT_RATE_1, CHILD_PER_KIB_AT_RATE_1, CHILD_PER_CLAIM_AT_RATE_1, RATE_1_KECCAK)
            }
            _ => {
                (CHILD_AT_RATE_2, CHILD_PER_KIB_AT_RATE_2, CHILD_PER_CLAIM_AT_RATE_2, RATE_2_KECCAK)
            }
        };
        let (kib, claims) = (f64::from(self.kib), self.claims as f64);
        let mut rows = array::from_fn(|column| {
            base[column] + per_kib[column] * kib + per_claim[column] * claims
        });
        let above = usize::from(self.mu.saturating_sub(CHILD_BASE_MU));
        // The parent hashes the child list and the output list.
        rows[KECCAK] = keccak[above.min(keccak.len() - 1)] + 2.0 * CLAIM_HASH_ROWS * claims;
        rows
    }

    fn slack(&self) -> [f64; COLUMNS] {
        if self.log_inv_rate == 1 { CHILD_SLACK_AT_RATE_1 } else { CHILD_SLACK_AT_RATE_2 }
    }
}

/// Rows per column. Rows are exactly additive in signatures and input
/// proofs; only padding makes time step. A table pads its rows and their
/// slack, so a plan steps before the prover can.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(in super::super) struct TableRows {
    rows: [f64; COLUMNS],
    slack: [f64; COLUMNS],
}

impl TableRows {
    pub(in super::super) fn add_child(&mut self, child: ChildProof) {
        self.rows.iter_mut().zip(child.rows()).for_each(|(sum, rows)| *sum += rows);
        self.slack.iter_mut().zip(child.slack()).for_each(|(sum, slack)| *sum += slack);
    }

    /// The trace of a merge of `signatures` and the input proofs these rows
    /// came from.
    pub(super) fn trace(&self, signatures: usize, proofs: usize) -> TraceShape {
        let recursion = if proofs > 0 { RECURSION_CYCLES } else { 0.0 };
        let rows: [f64; COLUMNS] = array::from_fn(|column| {
            MERGE[column] + SIGNATURE[column] * signatures as f64 + self.rows[column]
        });
        let padded = |column: usize, min_log: i32| {
            let most = rows[column] + self.slack[column] + MERGE_SLACK[column];
            2f64.powi(log2_ceil(most).max(min_log))
        };
        let keccak_padded = padded(KECCAK, MIN_KECCAK_LOG);
        let tables: f64 = (TABLE_WIDTHS.iter())
            .map(|&(column, width)| {
                let min_log = if column == KECCAK { MIN_KECCAK_LOG } else { 0 };
                width * padded(column, min_log)
            })
            .sum();
        let words = MEMORY_WIDTH * padded(MEMORY, 0) + BYTECODE_WORDS + tables;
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
    /// The proof of this trace at `log_inv_rate`, holding `claims`, at its
    /// predicted size.
    pub(super) fn proof(&self, log_inv_rate: u8, claims: usize) -> ChildProof {
        let [base, per_mu, per_keccak_log] = PROOF_KIB[usize::from(log_inv_rate.min(2)) - 1];
        let mu = f64::from(self.mu.saturating_sub(CHILD_BASE_MU));
        let keccak_log = self.keccak_padded.log2() - f64::from(MIN_KECCAK_LOG);
        let kib = base + per_mu * mu + per_keccak_log * keccak_log;
        ChildProof { mu: self.mu, log_inv_rate, claims, kib: kib.round() as u16 }
    }
}

fn log2_ceil(value: f64) -> i32 {
    value.max(1.0).log2().ceil() as i32
}

#[cfg(test)]
mod tests;
