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
            shape = shape.with_child(ChildProof { mu, log_inv_rate: 2, claims: self.below(2_000) });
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

/// A model with a full window, and a request in flight with its prediction.
fn in_flight() -> (CostModel, MergeShape, Nanos) {
    let (mut model, mut noise) = (CostModel::default(), Noise(37));
    feed(&mut model, &TRUTH, WINDOW, &mut noise);
    let shape = noise.shape();
    let predicted = model.predict(&shape);
    (model, shape, predicted)
}

#[test]
fn a_request_past_its_plan_raises_every_plan_with_its_elapsed_time() {
    let (mut model, _, predicted) = in_flight();
    let other = probes()[1];
    let prediction = model.predict(&other);
    let longest = model.longest_round_trip().unwrap();
    for factor in [3u64, 5] {
        assert!(model.overdue(predicted, predicted * factor));
        let ratio = model.planned(&other).as_secs() / prediction.as_secs();
        assert!((ratio - factor as f64).abs() < 1e-6, "{ratio}");
        assert_eq!(model.predict(&other), prediction);
        assert_eq!(model.longest_round_trip(), Some(longest));
    }
    assert!(predicted * 5u64 > longest, "the overdue request would change the history");
}

#[test]
fn a_request_within_its_plan_leaves_the_margin() {
    let (mut model, _, predicted) = in_flight();
    let margin = model.margin();
    assert!(!model.overdue(predicted, predicted));
    assert!(!model.overdue(Nanos::ZERO, predicted), "no prediction");
    assert_eq!(model.margin(), margin);
}

#[test]
fn the_answer_of_an_overdue_request_keeps_its_plan_covered() {
    let (mut model, shape, predicted) = in_flight();
    assert!(model.overdue(predicted, predicted * 3u64));
    model.record(&shape, predicted * 4u64);
    let covered = model.planned(&shape).as_secs() / predicted.as_secs();
    assert!(covered > 4.0 - 1e-6, "{covered}");
}

#[test]
fn a_slow_request_without_a_proof_holds_the_margin_until_the_next_sample() {
    let (mut model, _, predicted) = in_flight();
    assert!(model.overdue(predicted, predicted * 3u64));
    let shape = probes()[0];
    let next = model.predict(&shape);
    assert!((model.margin() - 3.0).abs() < 1e-9, "the request gave no sample");
    model.record(&shape, next);
    assert!(model.margin() < 1.5, "{}", model.margin());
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

/// Box E, one core, `x86v4`, median of three bench passes.
#[test]
fn the_defaults_match_the_stand_in_box() {
    let model = CostModel::default();
    let on_700 = |signatures| {
        votes(signatures).with_child(ChildProof { mu: 25, log_inv_rate: 2, claims: 700 })
    };
    let measured = [
        (votes(1), 112.0),
        (votes(175), 1_000.0),
        (votes(700), 3_961.0),
        (votes(1_400), 8_305.0),
        (votes(1_420), 10_959.0),
        (on_700(1), 571.0),
        (on_700(150), 1_524.0),
    ];
    for (shape, observed) in measured {
        let predicted = ms(&model, &shape);
        assert!(
            (predicted / observed - 1.0).abs() < 0.12,
            "{shape:?}: {predicted} against {observed}"
        );
    }
}

/// leanVM's bench, box E at one core: 175 → 176 votes is 1,000 → 1,277 ms,
/// and a vote inside a step costs 3.9–4.6 ms.
#[test]
fn one_vote_across_a_keccak_step_costs_as_much_as_fifty_inside_it() {
    let model = CostModel::default();
    for step in [176, 352, 703, 1_406] {
        let across = ms(&model, &votes(step)) - ms(&model, &votes(step - 1));
        let inside = ms(&model, &votes(step - 1)) - ms(&model, &votes(step - 51));
        assert!(across > inside, "step {step}: {across} ms across, {inside} ms for 50 inside");
    }
}

/// Box E, one core: rate 1 is 13% faster for 700 fresh votes, and a rate-1
/// proof costs the merge that consumes it 46–128 ms more.
#[test]
fn rate_1_proves_faster_and_costs_its_consumer_more() {
    let model = CostModel::default();
    let at = |log_inv_rate| MergeShape { log_inv_rate, ..votes(700) };
    let saved = 1.0 - ms(&model, &at(1)) / ms(&model, &at(2));
    assert!((0.05..0.25).contains(&saved), "{saved}");
    let consumer =
        |log_inv_rate| votes(150).with_child(ChildProof { mu: 25, log_inv_rate, claims: 700 });
    let extra = ms(&model, &consumer(1)) - ms(&model, &consumer(2));
    assert!((20.0..200.0).contains(&extra), "{extra}");
}

/// On the bench one input proof costs 110–125 votes of in-step time. A
/// fresh merge's Keccak table holds `2^15` rows from 88 votes to 175.
#[test]
fn an_input_proof_costs_a_hundred_votes_or_more() {
    let model = CostModel::default();
    let in_step = (model.seconds(&votes(175)) - model.seconds(&votes(88))) / (175 - 88) as f64;
    let votes_per_proof = model.proof_seconds(700) / in_step;
    assert!((100.0..=160.0).contains(&votes_per_proof), "{votes_per_proof}");
}

/// Merged in one batch, votes cross Keccak table steps, so an input proof
/// costs about as much as 70 of them.
#[test]
fn an_input_proof_costs_about_seventy_batched_votes() {
    let model = CostModel::default();
    let votes_per_proof = model.proof_seconds(125) / model.signature_seconds();
    assert!((60.0..=80.0).contains(&votes_per_proof), "{votes_per_proof}");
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

/// Replay `head-p2`, one leanVM core: merges with an input proof ran 1.3× to
/// 1.4× the defaults, merges without one ran on them.
#[test]
fn a_slow_class_of_merges_leaves_the_other_class_its_cost() {
    let fresh = |signatures, log_inv_rate| MergeShape { log_inv_rate, ..votes(signatures) };
    let on = |mu, log_inv_rate, claims, signatures| {
        votes(signatures).with_child(ChildProof { mu, log_inv_rate, claims })
    };
    let slots = [
        [(fresh(220, 1), 1_449), (on(24, 1, 220, 159), 2_142)],
        [(fresh(158, 2), 1_002), (on(23, 2, 158, 324), 3_011)],
        [(fresh(156, 2), 961), (on(23, 2, 156, 310), 2_752)],
        [(fresh(175, 2), 1_042), (on(23, 2, 175, 266), 2_863)],
        [(fresh(173, 2), 1_033), (on(23, 2, 173, 261), 2_832)],
    ];
    let mut model = CostModel::default();
    for (slot, merges) in slots.into_iter().enumerate() {
        for (shape, round_trip_ms) in merges {
            let predicted = model.predict(&shape);
            let ratio = round_trip_ms as f64 / 1e3 / predicted.as_secs();
            assert!(slot == 0 || (0.9..1.1).contains(&ratio), "slot {slot}: {ratio} of {shape:?}");
            model.record(&shape, Nanos::from_millis(round_trip_ms));
        }
    }
}
