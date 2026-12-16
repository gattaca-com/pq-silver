use super::*;

fn fresh(signatures: usize) -> TraceShape {
    TableRows::default().trace(signatures, 0)
}

fn on(child: ChildProof, signatures: usize) -> TraceShape {
    let mut rows = TableRows::default();
    rows.add_child(child);
    rows.trace(signatures, 1)
}

/// A proof leanVM 0.24 made: its `mu`, rate, claims and bytes.
fn measured(mu: u8, log_inv_rate: u8, claims: usize, bytes: usize) -> ChildProof {
    ChildProof { mu, log_inv_rate, claims, kib: 0 }.sized(bytes)
}

fn mu_of(committed_words: u64) -> u8 {
    committed_words.next_power_of_two().trailing_zeros() as u8
}

/// leanVM 0.24's `TOTAL_COMMITTED` and Keccak rows for fresh votes.
const FRESH: [(usize, u64, f64); 12] = [
    (1, 915_712, 138.0),
    (50, 2_641_920, 6_537.0),
    (100, 4_759_552, 13_066.0),
    (200, 8_470_528, 26_125.0),
    (250, 9_568_256, 32_655.0),
    (300, 15_433_728, 39_184.0),
    (450, 16_416_768, 58_772.0),
    (500, 18_612_224, 65_302.0),
    (700, 31_326_208, 91_419.0),
    (1_000, 36_700_160, 130_596.0),
    (1_300, 60_162_048, 169_772.0),
    (2_000, 72_876_032, 261_184.0),
];

#[test]
fn calibration_fresh_votes_commit_the_measured_mu_and_keccak_table() {
    for (votes, committed, keccak_rows) in FRESH {
        let trace = fresh(votes);
        assert_eq!(trace.mu, mu_of(committed), "{votes} votes");
        assert!((trace.keccak_rows - keccak_rows).abs() < 2.0, "{votes} votes: {trace:?}");
        let padded = (keccak_rows as u64).next_power_of_two().max(512) as f64;
        assert_eq!(trace.keccak_padded, padded, "{votes} votes");
    }
}

/// leanVM 0.24 merges of one input proof and votes: the input, the votes,
/// and the merge's `TOTAL_COMMITTED`.
#[test]
fn calibration_merges_commit_the_measured_mu() {
    let rate_2_of_100 = measured(23, 2, 100, 198_480);
    let rate_2_of_350 = measured(24, 2, 350, 242_296);
    let rate_2_of_451 = measured(24, 2, 451, 242_488);
    let rate_2_of_1000 = measured(26, 2, 1_000, 235_688);
    let rate_1_of_350 = measured(24, 1, 350, 335_480);
    let rate_1_of_454 = measured(25, 1, 454, 301_968);
    let rate_1_of_1000 = measured(26, 1, 1_000, 313_936);
    let chained = measured(25, 2, 950, 230_480);
    for (child, votes, committed) in [
        (rate_2_of_100, 100, 10_551_296),
        (rate_2_of_100, 500, 31_260_672),
        (rate_2_of_350, 300, 20_578_304),
        (rate_2_of_350, 500, 31_260_672),
        (rate_2_of_451, 544, 32_309_248),
        (rate_2_of_451, 740, 36_700_160),
        (rate_2_of_1000, 300, 20_578_304),
        (rate_1_of_350, 300, 20_578_304),
        (rate_1_of_454, 536, 32_309_248),
        (rate_1_of_1000, 500, 31_260_672),
        (chained, 300, 20_578_304),
    ] {
        assert_eq!(on(child, votes).mu, mu_of(committed), "{votes} votes on {child:?}");
    }
}

/// On a 451-claim rate-2 proof, 700 votes committed `2^25` words and 727
/// committed `2^26`: one table crossed by 1,400 rows. The model must not
/// place that step later than the prover did.
#[test]
fn calibration_a_merge_steps_no_later_than_the_prover_did() {
    let child = measured(24, 2, 451, 242_488);
    assert_eq!(on(child, 600).mu, 25);
    assert_eq!(on(child, 727).mu, 26);
}

#[test]
fn calibration_a_rate_1_child_adds_the_measured_rows() {
    let cycles = |child| on(child, 1).cycles - fresh(1).cycles;
    for (child, measured_cycles) in [
        (measured(24, 2, 350, 242_296), 186_561.0),
        (measured(24, 1, 350, 335_480), 241_606.0),
        (measured(26, 2, 1_000, 235_688), 200_988.0),
        (measured(26, 1, 1_000, 313_936), 253_191.0),
    ] {
        let predicted: f64 = cycles(child);
        assert!((predicted / measured_cycles - 1.0).abs() < 0.03, "{child:?}: {predicted}");
    }
}

/// Bytes of leanVM 0.24 proofs at each rate, with the `mu` that made them.
#[test]
fn calibration_a_proof_size_gives_its_rate_and_mu_to_within_three() {
    let read = |bytes: u32| ChildProof::of(ProofLen { claims: 5, proof: bytes });
    for (bytes, rate, mu) in [
        (190_576, 2, 20),
        (198_480, 2, 23),
        (242_296, 2, 24),
        (249_680, 2, 25),
        (260_456, 2, 26),
        (262_608, 1, 20),
        (267_216, 1, 23),
        (301_680, 1, 25),
        (356_584, 1, 26),
    ] {
        let proof = read(bytes);
        assert_eq!(proof.log_inv_rate, rate, "{bytes} bytes");
        assert!(proof.mu.abs_diff(mu) <= 3, "{bytes} bytes: mu {}", proof.mu);
        assert_eq!(proof.claims, 5);
    }
}

/// leanVM 0.24 proof sizes by the trace that made them.
#[test]
fn calibration_a_planned_proof_is_sized_within_an_eighth_of_the_measured_one() {
    for (votes, rate, bytes) in [
        (100, 2, 198_480.0),
        (350, 2, 242_296.0),
        (700, 2, 249_680.0),
        (1_000, 2, 235_688.0),
        (350, 1, 335_480.0),
        (700, 1, 346_960.0),
        (1_000, 1, 313_936.0),
    ] {
        let planned = f64::from(fresh(votes).proof(rate, votes).kib) * 1024.0;
        assert!(
            (planned / bytes - 1.0f64).abs() < 0.125,
            "{votes} votes at rate {rate}: {planned}"
        );
    }
}

#[test]
fn every_vote_and_every_input_proof_adds_rows_and_never_shrinks_the_trace() {
    let child = ChildProof::fresh(300);
    let mut previous = fresh(0);
    for votes in 1..2_048 {
        let (trace, merged) = (fresh(votes), on(child, votes));
        assert!(trace.cycles > previous.cycles && trace.keccak_rows > previous.keccak_rows);
        assert!(trace.mu >= previous.mu && trace.keccak_padded >= previous.keccak_padded);
        assert!(merged.cycles > trace.cycles && merged.keccak_rows > trace.keccak_rows);
        assert!(merged.mu >= trace.mu && merged.keccak_padded >= trace.keccak_padded);
        previous = trace;
    }
}
