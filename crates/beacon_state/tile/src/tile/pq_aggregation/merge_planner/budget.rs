use silver_common::Nanos;

use super::{
    super::{
        cost_model::{CostModel, MergeShape},
        proof_targets::TargetKey,
    },
    Merge, MergePolicy, MergeStart, RateSchedule, Sent, WAKE_SLACK,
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
