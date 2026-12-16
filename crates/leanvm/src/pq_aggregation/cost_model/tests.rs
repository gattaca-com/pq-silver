use super::*;

/// Seconds per term of the synthetic box: a shape unlike the defaults.
const TRUTH: [f64; TERMS] = [0.03, 4.0e-6, 2.5e-8, 2.0e-7, 1.4e-5, 9.0e-9];

/// A fixed pseudo-random sequence, so every run sees the same samples.
struct Noise(u64);

impl Noise {
    /// In `[0, 1)`.
    fn next(&mut self) -> f64 {
        self.0 =
            self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 11) as f64 / (1u64 << 53) as f64
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() * bound as f64) as usize
    }

    fn shape(&mut self) -> MergeShape {
        let mut shape = MergeShape { signatures: self.below(1_500), ..MergeShape::default() };
        for _ in 0..self.below(4) {
            let mu = 20 + self.below(8) as u8;
            let (claims, kib) = (self.below(2_000), 190 + self.below(60) as u16);
            shape = shape.with_child(ChildProof { mu, log_inv_rate: 2, claims, kib });
        }
        shape
    }

    /// The round trip of `shape` on a box costing `truth`, with up to 5% noise.
    fn round_trip(&mut self, truth: &[f64; TERMS], shape: &MergeShape) -> Nanos {
        Nanos::from_secs_f64(dot(truth, &shape.features()) * (0.95 + 0.1 * self.next()))
    }
}

fn feed(model: &mut CostModel, truth: &[f64; TERMS], count: usize, noise: &mut Noise) {
    feed_shapes(model, truth, count, noise, Noise::shape);
}

fn feed_shapes(
    model: &mut CostModel,
    truth: &[f64; TERMS],
    count: usize,
    noise: &mut Noise,
    shape: impl Fn(&mut Noise) -> MergeShape,
) {
    for _ in 0..count {
        let shape = shape(noise);
        let round_trip = noise.round_trip(truth, &shape);
        model.record(&shape, round_trip);
    }
}

fn votes(signatures: usize) -> MergeShape {
    MergeShape { signatures, ..MergeShape::default() }
}

fn child(claims: usize) -> ChildProof {
    ChildProof::fresh(claims)
}

/// A cold aggregate proof, an extension, and two proof-only merges.
fn probes() -> [MergeShape; 4] {
    let proofs =
        |count| (0..count).fold(MergeShape::default(), |shape, _| shape.with_child(child(600)));
    [votes(40), votes(120).with_child(child(300)), proofs(9), proofs(2)]
}

fn seconds(model: &CostModel) -> [f64; 4] {
    probes().map(|probe| model.predict(&probe).as_secs())
}

/// The mean relative error over shapes like those sampled, on a box costing
/// `truth`. The prior keeps it above the noise when `truth` is far from the
/// defaults in shape.
fn error(model: &CostModel, truth: &[f64; TERMS]) -> f64 {
    let (mut noise, count) = (Noise(97), 200);
    let errors = (0..count).map(|_| {
        let shape = noise.shape();
        (model.predict(&shape).as_secs() / dot(truth, &shape.features()) - 1.0).abs()
    });
    errors.sum::<f64>() / count as f64
}

fn scaled(costs: &[f64; TERMS], factor: f64) -> [f64; TERMS] {
    costs.map(|seconds| seconds * factor)
}

fn ms(model: &CostModel, shape: &MergeShape) -> f64 {
    model.predict(shape).as_secs() * 1e3
}

#[test]
fn an_empty_window_predicts_the_defaults() {
    let model = CostModel::default();
    for probe in probes() {
        let defaults = Nanos::from_secs_f64(dot(&DEFAULT_SECONDS, &probe.features()));
        assert_eq!(model.predict(&probe), defaults);
    }
}

#[test]
fn the_scale_of_the_defaults_does_not_matter() {
    let predictions = [0.1, 1.0, 10.0].map(|factor| {
        let mut model = CostModel::new(scaled(&DEFAULT_SECONDS, factor));
        feed(&mut model, &TRUTH, WINDOW, &mut Noise(7));
        seconds(&model)
    });
    for other in &predictions[1..] {
        for (left, right) in predictions[0].iter().zip(other) {
            assert!((left / right - 1.0).abs() < 1e-6, "{left} against {right}");
        }
    }
}

#[test]
fn predictions_follow_a_change_of_speed_within_one_window() {
    for factor in [3.0, 1.0 / 3.0] {
        let (mut model, mut noise) = (CostModel::default(), Noise(11));
        feed(&mut model, &TRUTH, 2 * WINDOW, &mut noise);
        assert!(error(&model, &TRUTH) < 0.1, "{}", error(&model, &TRUTH));
        let changed = scaled(&TRUTH, factor);
        feed(&mut model, &changed, WINDOW, &mut noise);
        assert!(error(&model, &changed) < 0.1, "factor {factor}: {}", error(&model, &changed));
    }
}

#[test]
fn one_slow_request_stays_covered_until_it_leaves_the_window() {
    let (mut model, mut noise) = (CostModel::default(), Noise(13));
    feed(&mut model, &TRUTH, WINDOW, &mut noise);
    let shape = noise.shape();
    let predicted = model.predict(&shape);
    model.record(&shape, predicted * 3u64);
    let covered = model.planned(&shape).as_secs() / predicted.as_secs();
    assert!(covered > 3.0 - 1e-6, "{covered}");

    feed(&mut model, &TRUTH, WINDOW, &mut noise);
    assert!(model.margin() < 1.5, "{}", model.margin());
}

#[test]
fn a_cost_that_falls_with_keccak_rows_never_lowers_a_prediction() {
    // Each Keccak row saves time, so a fit without the clamp prices it below zero.
    let truth = [0.05, 2.0e-6, 3.0e-8, 1.0e-7, -6.0e-6, 7.0e-9];
    let (mut model, mut noise) = (CostModel::default(), Noise(19));
    feed(&mut model, &truth, WINDOW, &mut noise);
    let without_signatures = votes(0).with_child(child(300));
    let with_signatures = MergeShape { signatures: 100, ..without_signatures };
    let without = model.predict(&without_signatures);
    let with = model.predict(&with_signatures);
    assert!(without > Nanos::ZERO && with > Nanos::ZERO);
    assert!(with >= without, "{with:?} < {without:?}");
}

#[test]
fn collinear_samples_keep_the_total_right() {
    let (mut model, mut noise) = (CostModel::default(), Noise(23));
    let one_proof = |noise: &mut Noise| votes(noise.below(1_500)).with_child(child(700));
    feed_shapes(&mut model, &TRUTH, WINDOW, &mut noise, one_proof);
    let probe = votes(150).with_child(child(700));
    let (predicted, actual) = (model.predict(&probe).as_secs(), dot(&TRUTH, &probe.features()));
    assert!((predicted / actual - 1.0).abs() < 0.05, "{predicted} against {actual}");
}

#[test]
fn degenerate_samples_never_give_a_non_finite_prediction() {
    let mut model = CostModel::default();
    let empty = MergeShape::default();
    model.record(&empty, Nanos::ZERO);

    model.record(&empty, Nanos::from_millis(300));
    assert!(seconds(&model).into_iter().all(f64::is_finite));
    assert!(model.predict(&empty) > Nanos::ZERO);
    assert!(model.margin().is_finite());

    let mut tiny = DEFAULT_SECONDS;
    tiny[TERMS - 1] = 1e-300;
    let mut model = CostModel::new(tiny);
    let shape = votes(10).with_child(child(100));
    model.record(&shape, Nanos::from_millis(500));
    let after = model.predict(&shape).as_secs();
    assert!(after.is_finite() && after > 0.0, "{after}");
}

#[test]
fn a_window_of_six_samples_or_fewer_keeps_a_margin_of_1_2() {
    let mut model = CostModel::default();
    assert_eq!(model.margin(), 1.0, "no sample");
    let shape = votes(100);
    let round_trip = model.predict(&shape);
    for samples in 1..=COLD_SAMPLES {
        model.record(&shape, round_trip);
        let margin = model.margin();
        assert!((margin - COLD_MARGIN).abs() < 1e-6, "{samples} samples, {margin}");
    }
    model.record(&shape, round_trip);
    let margin = model.margin();
    assert!((margin - 1.0).abs() < 1e-6, "the fit's own margin, {margin}");
}

/// A box whose padded words cost 40× the defaults: the defaults underrate
/// the first request 10×. The refit scales to the box, so that ratio adds
/// nothing to a plan.
#[test]
fn a_misjudged_cold_start_inflates_no_plan() {
    let truth = {
        let mut truth = DEFAULT_SECONDS;
        truth[2] *= 40.0;
        truth
    };
    let mut model = CostModel::default();
    let mut answer = |shape: MergeShape| {
        model.record(&shape, Nanos::from_secs_f64(dot(&truth, &shape.features())));
        model.margin()
    };
    assert!(answer(votes(1)) < 1.5);
    let margin = answer(votes(42).with_child(child(1)));
    assert!(margin < 1.5, "{margin}");

    let next = votes(50).with_child(child(43));
    let longest = model.longest_round_trip().unwrap();
    assert!(model.planned(&next) < longest * 2u64, "{:?}", model.planned(&next));
}

/// Fresh proofs of leanVM 0.24 on one core of a Ryzen 9 9950X, `x86v4`:
/// votes, `mu`, then proof bytes and milliseconds at rates 1 and 2.
const LEAVES: [(usize, u8, [usize; 2], [f64; 2]); 13] = [
    (1, 20, [262_608, 190_576], [103.5, 117.2]),
    (50, 22, [261_288, 195_528], [363.8, 412.2]),
    (100, 23, [267_216, 198_480], [625.5, 735.0]),
    (200, 24, [284_496, 214_224], [1_167.4, 1_409.4]),
    (250, 24, [290_808, 218_872], [1_334.8, 1_567.5]),
    (300, 24, [331_640, 239_640], [1_692.0, 1_985.0]),
    (350, 24, [335_480, 242_296], [1_883.5, 2_172.2]),
    (450, 24, [338_328, 244_088], [2_211.2, 2_515.4]),
    (500, 25, [301_680, 226_192], [2_699.6, 3_093.0]),
    (600, 25, [343_408, 247_856], [3_328.0, 3_946.3]),
    (700, 25, [346_960, 249_680], [3_691.3, 4_286.1]),
    (1_000, 26, [313_936, 235_688], [5_162.8, 6_429.2]),
    (1_300, 26, [356_584, 257_192], [6_912.3, 8_640.1]),
];

/// Fresh proofs of `mu` 26 run up to 8% over the fit.
const FRESH_TOLERANCE: f64 = 0.09;
const MERGE_TOLERANCE: f64 = 0.07;

const ADDED_VOTES: [usize; 4] = [1, 100, 300, 500];

/// Merges onto one of `LEAVES` on the same box: the child's votes and rate,
/// the output rate, then milliseconds for each of `ADDED_VOTES`.
const MERGES: [(usize, u8, u8, [f64; 4]); 16] = [
    (100, 2, 2, [614.4, 1_317.1, 2_617.9, 3_816.9]),
    (100, 2, 1, [511.8, 1_068.5, 2_128.7, 3_194.1]),
    (100, 1, 2, [774.9, 1_388.6, 2_706.8, 3_879.0]),
    (100, 1, 1, [638.2, 1_141.0, 2_227.3, 3_274.3]),
    (350, 2, 2, [665.6, 1_371.1, 2_671.8, 3_849.4]),
    (350, 2, 1, [549.0, 1_132.4, 2_192.2, 3_222.2]),
    (350, 1, 2, [1_009.3, 1_491.3, 2_734.5, 3_901.4]),
    (350, 1, 1, [777.4, 1_220.5, 2_259.6, 3_290.1]),
    (700, 2, 2, [773.3, 1_375.3, 2_692.2, 3_866.0]),
    (700, 2, 1, [636.5, 1_132.1, 2_210.5, 3_242.6]),
    (700, 1, 2, [1_012.1, 1_609.8, 2_762.9, 3_929.7]),
    (700, 1, 1, [786.8, 1_316.1, 2_277.6, 3_303.8]),
    (1_000, 2, 2, [737.9, 1_389.9, 2_698.5, 3_874.3]),
    (1_000, 2, 1, [606.7, 1_139.9, 2_221.8, 3_251.8]),
    (1_000, 1, 2, [1_137.2, 1_590.4, 2_805.3, 3_981.6]),
    (1_000, 1, 1, [875.6, 1_335.6, 2_319.7, 3_374.1]),
];

fn at(log_inv_rate: u8, shape: MergeShape) -> MergeShape {
    MergeShape { log_inv_rate, ..shape }
}

/// The measured proof of `claims` votes at `log_inv_rate`.
fn leaf(claims: usize, log_inv_rate: u8) -> ChildProof {
    let &(_, mu, bytes, _) = LEAVES.iter().find(|leaf| leaf.0 == claims).unwrap();
    ChildProof { mu, log_inv_rate, claims, kib: 0 }.sized(bytes[usize::from(log_inv_rate) - 1])
}

fn off_by(model: &CostModel, shape: &MergeShape, observed_ms: f64) -> f64 {
    ms(model, shape) / observed_ms - 1.0
}

#[test]
fn calibration_fresh_proofs_cost_the_measured_time_at_both_rates() {
    let model = CostModel::default();
    for (signatures, _, _, observed) in LEAVES {
        for log_inv_rate in [1, 2] {
            let observed = observed[usize::from(log_inv_rate) - 1];
            let error = off_by(&model, &at(log_inv_rate, votes(signatures)), observed);
            assert!(
                error.abs() < FRESH_TOLERANCE,
                "{signatures} votes at rate {log_inv_rate}: {error}"
            );
        }
    }
}

#[test]
fn calibration_merges_cost_the_measured_time_for_each_child_and_rate() {
    let model = CostModel::default();
    for (claims, child_rate, log_inv_rate, observed) in MERGES {
        for (signatures, observed) in ADDED_VOTES.into_iter().zip(observed) {
            let shape = at(log_inv_rate, votes(signatures).with_child(leaf(claims, child_rate)));
            let error = off_by(&model, &shape, observed);
            // The prover ended 7% under `mu` 26. The guard band plans that merge a step up.
            let guarded = (claims, child_rate, signatures) == (700, 1, 500);
            let most = if guarded { 0.25 } else { MERGE_TOLERANCE };
            assert!(
                (-MERGE_TOLERANCE..most).contains(&error),
                "{signatures} votes on {claims} at rate {child_rate}, out at {log_inv_rate}: {error}"
            );
        }
    }
}

/// The same box after two seconds without work.
#[test]
fn calibration_an_idle_prover_costs_what_a_warm_one_does() {
    let model = CostModel::default();
    let fresh = [(100, 2, 743.7), (100, 1, 665.0), (350, 2, 2_186.8), (350, 1, 1_898.5)];
    for (signatures, log_inv_rate, observed) in fresh {
        let error = off_by(&model, &at(log_inv_rate, votes(signatures)), observed);
        assert!(
            error.abs() < FRESH_TOLERANCE,
            "{signatures} votes at rate {log_inv_rate}: {error}"
        );
    }
    let merges = [
        (350, 2, 2, 2_728.3),
        (350, 1, 2, 2_757.7),
        (350, 2, 1, 2_219.4),
        (700, 2, 2, 2_716.1),
        (700, 1, 2, 2_791.5),
        (700, 2, 1, 2_238.6),
    ];
    for (claims, child_rate, log_inv_rate, observed) in merges {
        let shape = at(log_inv_rate, votes(300).with_child(leaf(claims, child_rate)));
        let error = off_by(&model, &shape, observed);
        assert!(
            error.abs() < MERGE_TOLERANCE,
            "300 votes on {claims} at rate {child_rate}: {error}"
        );
    }
}

/// Measured, 200 → 250 → 300 votes took 158 then 418 ms, and 400 → 450 → 500
/// → 550 took 147, 578 then 418 ms. The Keccak table doubles at 251 and 502
/// votes, and `mu` steps at 451.
#[test]
fn calibration_fifty_votes_across_a_padding_step_cost_far_more_than_fifty_inside_one() {
    let model = CostModel::default();
    let fifty_from = |from| ms(&model, &votes(from + 50)) - ms(&model, &votes(from));
    for (inside, across) in [(200, 250), (400, 450), (400, 500)] {
        let (inside_ms, across_ms) = (fifty_from(inside), fifty_from(across));
        assert!(
            across_ms > 1.5 * inside_ms,
            "from {across}: {across_ms} ms, {inside_ms} ms inside"
        );
    }
}

/// Measured, rate 1 saves 13–18% on fresh votes. A rate-1 child of 350 or
/// 700 votes costs a one-vote merge 240–340 ms more, and a 300-vote one 60–70
/// ms.
#[test]
fn calibration_rate_1_proves_faster_and_costs_its_consumer_more() {
    let model = CostModel::default();
    for signatures in [100, 350, 700, 1_000] {
        let saved = 1.0 - ms(&model, &at(1, votes(signatures))) / ms(&model, &votes(signatures));
        assert!((0.08..0.22).contains(&saved), "{signatures} votes: {saved}");
    }
    for claims in [350, 700] {
        let extra = |signatures| {
            let consumer = |rate| votes(signatures).with_child(leaf(claims, rate));
            ms(&model, &consumer(1)) - ms(&model, &consumer(2))
        };
        assert!((150.0..450.0).contains(&extra(1)), "{claims} claims: {}", extra(1));
        assert!((0.0..150.0).contains(&extra(300)), "{claims} claims: {}", extra(300));
    }
}

/// Measured, a one-vote merge onto 350 votes took 666 ms against 117 ms for
/// the vote alone, and 350 → 450 fresh votes took 3.4 ms each.
#[test]
fn calibration_an_input_proof_costs_about_a_hundred_and_sixty_votes_inside_a_table() {
    let model = CostModel::default();
    let proof_ms = model.proof_seconds(350) * 1e3;
    assert!((proof_ms / (665.6 - 117.2) - 1.0).abs() < 0.15, "{proof_ms}");
    let in_table = (model.seconds(&votes(450)) - model.seconds(&votes(350))) / 100.0;
    let votes_per_proof = model.proof_seconds(350) / in_table;
    assert!((110.0..=220.0).contains(&votes_per_proof), "{votes_per_proof}");
}

/// Measured, 1,300 fresh votes took 6.6 ms each: a batch pays the table
/// steps it crosses.
#[test]
fn calibration_a_batched_vote_costs_the_measured_share_of_a_full_batch() {
    let model = CostModel::default();
    let vote_ms = model.signature_seconds() * 1e3;
    assert!((vote_ms / 6.6 - 1.0).abs() < 0.15, "{vote_ms}");
}

/// Round trips from one leanVM core: each slot proves one vote fresh, then
/// adds about 50 votes to that proof. The two shapes cost the defaults'
/// ratios 10× apart, so a median scale flipped with every fresh sample.
#[test]
fn alternating_fresh_and_added_merges_keep_the_added_cost() {
    let fresh = votes(1);
    let added = |signatures| votes(signatures).with_child(child(1));
    let answer = |model: &mut CostModel, shape: MergeShape, round_trip_ms| {
        model.record(&shape, Nanos::from_millis(round_trip_ms));
    };
    let mut model = CostModel::default();
    for (signatures, added_ms, fresh_ms) in [(43, 1_201, 134), (52, 1_072, 127), (49, 1_153, 147)] {
        answer(&mut model, fresh, 110);
        answer(&mut model, added(signatures), added_ms);
        answer(&mut model, fresh, fresh_ms);
        let next = model.predict(&added(50));
        assert!(next > Nanos::from_millis(600), "{next:?} after a fresh merge");
        assert!(model.margin() < 2.0, "{}", model.margin());
    }
}

/// A box whose merges with an input proof cost 1.35× its merges without.
/// One slot of each teaches the model both classes.
#[test]
fn a_slow_class_of_merges_leaves_the_other_class_its_cost() {
    let truth = |shape: &MergeShape| {
        let slow = if shape.proofs > 0 { 1.35 } else { 1.0 };
        slow * dot(&DEFAULT_SECONDS, &shape.features())
    };
    let slots = [(220, 159), (158, 324), (156, 310), (175, 266), (173, 261)];
    let mut model = CostModel::default();
    for (slot, (first, added)) in slots.into_iter().enumerate() {
        for shape in [votes(first), votes(added).with_child(child(first))] {
            let ratio = truth(&shape) / model.predict(&shape).as_secs();
            assert!(slot == 0 || (0.9..1.1).contains(&ratio), "slot {slot}: {ratio} of {shape:?}");
            model.record(&shape, Nanos::from_secs_f64(truth(&shape)));
        }
    }
}
