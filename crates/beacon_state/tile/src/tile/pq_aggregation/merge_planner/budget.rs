use silver_common::Nanos;

use super::{
    super::{
        cost_model::{CostModel, DEFAULT_LOG_INV_RATE, MergeShape},
        proof_targets::TargetKey,
    },
    Merge, MergePolicy, Sent, Sizing, WAKE_SLACK,
    live_targets::{Close, Window},
    policy::Percent,
};

/// What the next merge of one target may cost in this pass.
pub(super) struct Budget<'a> {
    pub window: Window,
    idle: bool,
    now: Nanos,
    model: &'a CostModel,
    policy: MergePolicy,
    growth_cap: Nanos,
    pub(super) rule_votes: Option<usize>,
}

impl<'a> Budget<'a> {
    pub(super) fn new(
        window: Window,
        idle: bool,
        now: Nanos,
        model: &'a CostModel,
        policy: MergePolicy,
    ) -> Self {
        let growth_cap = policy.growth_cap(window.merges, model.longest_round_trip());
        Self { window, idle, now, model, policy, growth_cap, rule_votes: None }
    }

    /// Without a proof, a single input goes out even past the horizon. A
    /// bare target's merge keeps the room its start reserves for top-ups, so
    /// a held merge stops under a trace step that would spend that room.
    pub(super) fn refuses(&self, shape: &MergeShape, inputs: usize) -> bool {
        if let Some(limit) = self.rule_votes {
            return shape.signatures > limit;
        }
        let planned = self.model.planned(shape);
        let fitted = self.policy.fit.of(planned) + self.reserve(shape);
        let late = (self.window.has_proof || inputs > 1) && fitted > self.time_left();
        late || (inputs > 1 && planned > self.growth_cap)
    }

    /// Of the first `taken` waiting votes, how many a merge with `before`
    /// other new votes takes. Per-second sizing stops under each trace step
    /// `taken` crosses while the merge left under it proves more votes per
    /// predicted second, and a later merge still fits after it. A bare
    /// target's first merge is sized by its start: a held merge is still
    /// gathering votes.
    pub(super) fn sized(
        &self,
        before: usize,
        taken: usize,
        shape: impl Fn(usize) -> MergeShape,
    ) -> usize {
        if self.rule_votes.is_some() || self.policy.sizing == Sizing::Fill || !self.window.has_proof
        {
            return taken;
        }
        let per_second = |votes: usize, shape: &MergeShape| {
            (before + votes) as f64 / self.model.planned(shape).as_secs()
        };
        let (mut best, mut best_rate) = (taken, per_second(taken, &shape(taken)));
        while let Some(under) = Self::under_step(&shape, best) {
            let cut = shape(under);
            let rate = per_second(under, &cut);
            if rate <= best_rate || self.is_last(&cut) {
                break;
            }
            (best, best_rate) = (under, rate);
        }
        best
    }

    /// The most votes below `count` whose merge lies under the trace step
    /// that `count` votes cross.
    pub(super) fn under_step(shape: &impl Fn(usize) -> MergeShape, count: usize) -> Option<usize> {
        if count <= 1 {
            return None;
        }
        let steps = shape(count).steps();
        if shape(1).steps() == steps {
            return None;
        }
        Some(last_passing(1, count, |votes| shape(votes).steps() != steps))
    }

    pub(super) fn sent(&self, merge: &Merge) -> Sent {
        let Window { key, deadline, horizon, .. } = self.window;
        Sent {
            key,
            new_votes: merge.new_votes(),
            groups: merge.groups_len(),
            horizon,
            deadline,
            predicted: self.model.predict(merge.shape()),
            idle: self.idle,
            stretch: None,
        }
    }

    fn time_left(&self) -> Nanos {
        self.window.horizon.saturating_sub(self.now)
    }

    /// `shape` at the rate the policy gives it. A merge is consumed while the
    /// policy's closing merge fits after it at rate 1. A block proof goes
    /// into a block.
    pub(super) fn rated(&self, shape: MergeShape) -> MergeShape {
        let last = MergeShape { log_inv_rate: DEFAULT_LOG_INV_RATE, ..shape };
        if self.rule_votes.is_some() ||
            matches!(self.window.key, TargetKey::BlockProof(_)) ||
            self.policy.rate_1_from_mu.is_none_or(|from_mu| shape.mu() < from_mu)
        {
            return last;
        }
        let consumed = MergeShape { log_inv_rate: 1, ..shape };
        if self.closes(&consumed) { consumed } else { last }
    }

    /// How long a merge of `shape` may wait and still end by the horizon.
    fn spare(&self, shape: &MergeShape) -> Nanos {
        self.time_left().saturating_sub(self.policy.fit.of(self.model.planned(shape)))
    }

    /// The plan of a one-input merge into the proof of `shape`, which holds
    /// `claims`.
    fn after(&self, shape: &MergeShape, claims: usize) -> Nanos {
        self.model.planned(&self.window.key.one_input_merge(Some(shape.output(claims))))
    }

    /// The plan, scaled by `fit`, of a last merge into the proof of `shape`
    /// of `share` of its new votes, at least one.
    fn follow_up(&self, shape: &MergeShape, share: Percent) -> Nanos {
        let votes = (shape.signatures * share.0 as usize / 100).max(1);
        let top_up = MergeShape { signatures: votes, ..MergeShape::default() };
        let claims = shape.claims_in + shape.signatures;
        self.policy.fit.of(self.model.planned(&top_up.with_child(shape.output(claims))))
    }

    /// The room a bare target's merge of `shape` leaves for the top-up its
    /// split holds it for.
    fn reserve(&self, shape: &MergeShape) -> Nanos {
        match self.policy.split {
            Some(share) if !self.window.has_proof => self.follow_up(shape, share),
            _ => Nanos(0),
        }
    }

    fn closes(&self, shape: &MergeShape) -> bool {
        self.follow_up(shape, self.policy.close) <= self.spare(shape)
    }

    fn is_last(&self, shape: &MergeShape) -> bool {
        self.after(shape, shape.claims_in + shape.signatures) > self.spare(shape)
    }

    /// When the close the target owes starts. `None` when none is owed, or
    /// when it no longer ends by the horizon: the reader then takes the
    /// rate-1 proof. A held close ignores `idle`: it is planned as a late
    /// start anyway.
    pub(super) fn close_start(&self, merge: &Merge) -> Option<Nanos> {
        let close = self.window.close?;
        let planned = self.policy.fit.of(self.model.planned(merge.shape()));
        if planned > self.time_left() {
            return None;
        }
        let wait = self.time_left() - planned;
        match close {
            Close::Held if wait > WAKE_SLACK => Some(self.now + wait - WAKE_SLACK),
            _ => Some(self.now),
        }
    }

    /// Until when a merge waits, keeping the prover. Only an idle pass
    /// waits: a bare target as its split says, a target with a proof while
    /// no further merge would fit after it. A held merge would start idle
    /// after an answer and exceed its plan. A bare merge the budget cut goes
    /// out at once: waiting only shrinks its room.
    pub(super) fn hold(&self, merge: &Merge) -> Option<Nanos> {
        if !self.idle {
            return None;
        }
        let spare = self.spare(merge.shape());
        let wait = if self.window.has_proof {
            (self.after(merge.shape(), merge.claims()) > spare).then_some(spare)?
        } else if merge.is_cut() || (self.policy.split.is_none() && !self.policy.one_shot) {
            return None;
        } else {
            spare.saturating_sub(self.reserve(merge.shape()))
        };
        (wait > WAKE_SLACK).then(|| self.now + wait - WAKE_SLACK)
    }
}

/// The largest value in `passing..failing` that passes, for a `test` that
/// passes up to some value and fails above it.
pub(super) fn last_passing(
    mut passing: usize,
    mut failing: usize,
    test: impl Fn(usize) -> bool,
) -> usize {
    while failing - passing > 1 {
        let middle = passing + (failing - passing) / 2;
        if test(middle) {
            passing = middle;
        } else {
            failing = middle;
        }
    }
    passing
}
