use silver_common::Nanos;

use super::{
    super::{
        cost_model::{CostModel, MergeShape},
        proof_targets::TargetKey,
    },
    Merge, MergePolicy, MergeStart, RateSchedule, Sent, Sizing, WAKE_SLACK,
    live_targets::Window,
};

pub(super) enum Outcome {
    /// Nothing fits. `retry` is the horizon when it is earlier than the
    /// deadline.
    Skip {
        retry: Option<Nanos>,
    },
    /// The merge is held until then, and keeps the prover.
    Wait(Nanos),
    Send(Sent),
}

/// What the next merge of one target may cost in this pass.
pub(super) struct Budget<'a> {
    pub window: Window,
    /// The merge does not go out straight after an answer.
    pub idle: bool,
    now: Nanos,
    model: &'a CostModel,
    policy: MergePolicy,
    growth_cap: Nanos,
}

impl<'a> Budget<'a> {
    pub(super) fn new(
        window: Window,
        idle: bool,
        now: Nanos,
        model: &'a CostModel,
        policy: MergePolicy,
    ) -> Self {
        let growth_cap = policy.growth.cap(window.merges, model.longest_round_trip());
        Self { window, idle, now, model, policy, growth_cap }
    }

    /// Without a proof, a single input goes out even past the horizon. A
    /// bare target's merge keeps the room its start reserves for top-ups, so
    /// a held merge stops under a trace step that would spend that room.
    pub(super) fn refuses(&self, shape: &MergeShape, inputs: usize) -> bool {
        let planned = self.model.planned(shape);
        let fitted = self.policy.fit.of(planned) + self.reserve(shape);
        let late = (self.window.has_proof || inputs > 1) && fitted > self.time_left();
        late || (inputs > 1 && planned > self.growth_cap)
    }

    /// Of the first `taken` of `waiting` votes, how many a merge with
    /// `before` other new votes takes. Per-second sizing stops under the
    /// trace step `taken` crosses while that pays. A merge a later merge
    /// consumes stops where it proves the most votes per predicted second.
    /// The last merge stops only when the later merge it leaves room for
    /// takes more of the waiting votes than it gives up. A bare target's
    /// first merge is sized by its start: a held merge is still gathering
    /// votes.
    pub(super) fn sized(
        &self,
        before: usize,
        taken: usize,
        waiting: usize,
        shape: impl Fn(usize) -> MergeShape,
    ) -> usize {
        if self.policy.sizing == Sizing::Fill || !self.window.has_proof {
            return taken;
        }
        let full = shape(taken);
        if self.ends_the_target(&full) {
            let Some(under) = Self::under_step(&shape, taken) else { return taken };
            let cut = shape(under);
            if self.ends_the_target(&cut) {
                return taken;
            }
            let follow_up = self.follow_up(&cut, waiting - under);
            return if under + follow_up > taken { under } else { taken };
        }
        let per_second = |votes: usize, shape: &MergeShape| {
            (before + votes) as f64 / self.model.planned(shape).as_secs()
        };
        let (mut best, mut best_rate) = (taken, per_second(taken, &full));
        while let Some(under) = Self::under_step(&shape, best) {
            let rate = per_second(under, &shape(under));
            if rate <= best_rate {
                break;
            }
            (best, best_rate) = (under, rate);
        }
        best
    }

    /// The most votes below `count` whose merge lies under the trace step
    /// that `count` votes cross.
    fn under_step(shape: &impl Fn(usize) -> MergeShape, count: usize) -> Option<usize> {
        let steps = shape(count).steps();
        if count <= 1 || shape(1).steps() == steps {
            return None;
        }
        let (mut under, mut at) = (1, count);
        while at - under > 1 {
            let middle = under + (at - under) / 2;
            if shape(middle).steps() == steps {
                at = middle;
            } else {
                under = middle;
            }
        }
        Some(under)
    }

    fn ends_the_target(&self, shape: &MergeShape) -> bool {
        self.is_last(shape, shape.claims_in + shape.signatures)
    }

    /// The most of `waiting` votes a last merge into the proof of `shape`
    /// takes in the time `shape` leaves.
    fn follow_up(&self, shape: &MergeShape, waiting: usize) -> usize {
        let (claims, spare) = (shape.claims_in + shape.signatures, self.spare(shape));
        let fits = |votes| self.policy.fit.of(self.top_up(shape, claims, votes)) <= spare;
        let (mut fit, mut over) = (0, waiting + 1);
        while over - fit > 1 {
            let middle = fit + (over - fit) / 2;
            if fits(middle) {
                fit = middle;
            } else {
                over = middle;
            }
        }
        fit
    }

    /// In an idle pass a merge may wait: a bare target as its start says,
    /// a target with a proof while a further merge would still fit after it.
    /// A held merge would start idle after an answer and exceed its plan. A
    /// bare merge the budget cut goes out at once: waiting only shrinks its
    /// room.
    pub(super) fn outcome(&self, merge: &Merge) -> Outcome {
        let Window { key, deadline, horizon, .. } = self.window;
        if merge.is_empty() {
            return Outcome::Skip { retry: (horizon < deadline).then_some(horizon) };
        }
        if self.idle &&
            let Some(at) = self.hold(merge)
        {
            return Outcome::Wait(at);
        }
        Outcome::Send(Sent {
            key,
            new_votes: merge.new_votes(),
            groups: merge.groups_len(),
            horizon,
            deadline,
            predicted: self.model.predict(merge.shape()),
        })
    }

    fn time_left(&self) -> Nanos {
        self.window.horizon.saturating_sub(self.now)
    }

    /// `shape` at the rate the policy gives it. A merge is consumed unless
    /// no one-input merge fits after it, which the consumed rate decides. A
    /// block proof goes into a block.
    pub(super) fn rated(&self, shape: MergeShape) -> MergeShape {
        let schedule = self.policy.rate;
        let last = MergeShape { log_inv_rate: RateSchedule::LAST.get(), ..shape };
        if matches!(self.window.key, TargetKey::BlockProof(_)) {
            return last;
        }
        let consumed = MergeShape { log_inv_rate: schedule.consumed_at(shape.mu()).get(), ..shape };
        let claims = shape.claims_in + shape.signatures;
        if consumed.log_inv_rate == last.log_inv_rate || self.is_last(&consumed, claims) {
            return last;
        }
        consumed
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

    /// The plan of a last merge of `votes` new votes into the proof of
    /// `shape`, which holds `claims`.
    fn top_up(&self, shape: &MergeShape, claims: usize, votes: usize) -> Nanos {
        let log_inv_rate = RateSchedule::LAST.get();
        let top_up = MergeShape { signatures: votes, log_inv_rate, ..MergeShape::default() };
        self.model.planned(&top_up.with_child(shape.output(claims)))
    }

    /// The room a bare target's merge of `shape` leaves for the top-ups its
    /// start holds it for.
    fn reserve(&self, shape: &MergeShape) -> Nanos {
        if self.window.has_proof {
            return Nanos(0);
        }
        let claims = shape.claims_in + shape.signatures;
        let top_ups = match self.policy.start {
            MergeStart::Latest { top_ups } => self.after(shape, claims) * top_ups,
            MergeStart::Split { top_up } => {
                self.top_up(shape, claims, top_up.of_votes(shape.signatures).max(1))
            }
            MergeStart::AtFirstVote | MergeStart::At { .. } => Nanos(0),
        };
        self.policy.fit.of(top_ups)
    }

    fn is_last(&self, shape: &MergeShape, claims: usize) -> bool {
        self.after(shape, claims) > self.spare(shape)
    }

    fn hold(&self, merge: &Merge) -> Option<Nanos> {
        let spare = self.spare(merge.shape());
        let wait = if self.window.has_proof {
            (self.after(merge.shape(), merge.claims()) > spare).then_some(spare)?
        } else if merge.is_cut() {
            return None;
        } else {
            let to_deadline = self.window.deadline.saturating_sub(self.now);
            self.policy.start.wait(spare, self.reserve(merge.shape()), to_deadline)?
        };
        (wait > WAKE_SLACK).then(|| self.now + wait - WAKE_SLACK)
    }
}
