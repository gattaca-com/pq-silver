use super::*;

fn fresh(signatures: usize) -> TraceShape {
    TableRows::default().trace(signatures, 0)
}

fn on(child: ChildProof, signatures: usize) -> TraceShape {
    let mut rows = TableRows::default();
    rows.add_child(child);
    rows.trace(signatures, 1)
}

/// The vote counts from 100 whose Keccak table is twice the size of one
/// vote fewer. Below 100 the steps are too small to matter.
fn steps(trace: impl Fn(usize) -> TraceShape) -> Vec<usize> {
    (100..1_500)
        .filter(|&votes| trace(votes).keccak_padded > trace(votes - 1).keccak_padded)
        .collect()
}

/// leanVM's bench: the fresh step is one vote wide.
#[test]
fn a_fresh_keccak_table_doubles_at_176_352_703_and_1406_votes() {
    assert_eq!(steps(fresh), [176, 352, 703, 1_406]);
}

/// The row model's steps on a 700-claim proof are 144, 320, 671 and 1,374
/// votes; the bench agrees.
#[test]
fn an_input_proof_moves_every_step_down_by_about_32_votes() {
    let child = ChildProof { mu: 25, log_inv_rate: 2, claims: 700 };
    let shifted = steps(|votes| on(child, votes));
    let expected = [144, 320, 671, 1_374];
    assert_eq!(shifted.len(), expected.len(), "{shifted:?}");
    for (step, expected) in shifted.iter().zip(expected) {
        assert!(step.abs_diff(expected) <= 2, "{shifted:?}");
    }
}

/// `TOTAL_COMMITTED` on leanVM's bench, rate 2.
#[test]
fn fresh_proofs_commit_the_measured_mu() {
    for (votes, mu) in [(1, 20), (175, 23), (176, 24), (700, 25), (1_400, 26), (1_420, 27)] {
        assert_eq!(fresh(votes).mu, mu, "{votes} votes");
    }
}

#[test]
fn a_rate_1_child_adds_more_rows_than_a_rate_2_child() {
    let child = |log_inv_rate| ChildProof { mu: 24, log_inv_rate, claims: 300 };
    let (rate_1, rate_2) = (on(child(1), 10), on(child(2), 10));
    assert!(rate_1.cycles - rate_2.cycles > 50_000.0, "{rate_1:?} against {rate_2:?}");
}

/// Measured proof sizes, KiB: rate 2 holds 163 at `mu` 20 and 204 at 26,
/// rate 1 holds 233 at 20 and 282 at 26.
#[test]
fn a_proof_size_gives_its_rate_and_mu_to_within_one() {
    let child = |kib: u32, claims| ChildProof::of(ProofLen { claims, proof: kib * 1024 });
    for (kib, rate, mu) in [(163, 2, 20), (204, 2, 26), (233, 1, 20), (282, 1, 26)] {
        let proof = child(kib, 5);
        assert_eq!(proof.log_inv_rate, rate, "{kib} KiB");
        assert!(proof.mu.abs_diff(mu) <= 1, "{kib} KiB: mu {}", proof.mu);
        assert_eq!(proof.claims, 5);
    }
}

/// Measured on the slot-4 replay fixture. One vote doubled the Keccak table
/// for two fresh children and a child made by a previous top-up.
#[test]
fn rate_two_top_ups_cross_the_measured_keccak_steps() {
    let chained = ChildProof { mu: 25, log_inv_rate: 2, claims: 847 };
    for (child, last, padded) in [
        (ChildProof::fresh(199), 323, 65_536.0),
        (ChildProof::fresh(376), 320, 65_536.0),
        (chained, 54, 16_384.0),
    ] {
        assert_eq!(on(child, last).keccak_padded, padded);
        assert_eq!(on(child, last + 1).keccak_padded, padded * 2.0);
    }
}

#[test]
fn closing_prices_both_sides_of_a_measured_recursive_padding_boundary() {
    for claims in [789, 791] {
        let child = ChildProof { mu: 24, log_inv_rate: 2, claims };
        let mut rows = TableRows::default();
        rows.add_child(child);
        let smaller = rows.trace(319, 1);
        let edge = rows.trace(320, 1);
        assert_eq!(smaller.closing(Some(child)).keccak_padded, 65_536.0);
        assert_eq!(edge.keccak_padded, 65_536.0);
        assert_eq!(edge.closing(Some(child)).keccak_padded, 131_072.0);
        assert_eq!(edge.closing(Some(child)).keccak_rows, edge.keccak_rows);
    }
}
