use silver_common::Nanos;

use super::{
    super::cost_model::{CostModel, MergeShape},
    Merge, MergePolicy, Sent, WAKE_SLACK,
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

    /// Without a proof, a single input goes out even past the horizon.
    pub(super) fn refuses(&self, shape: &MergeShape, inputs: usize) -> bool {
        let planned = self.model.planned(shape);
        let fitted = self.policy.fit.of(planned);
        let late = (self.window.has_proof || inputs > 1) && fitted > self.time_left();
        late || (inputs > 1 && planned > self.growth_cap)
    }

    /// In an idle pass a merge may wait: a bare target as its start says,
    /// a target with a proof while a further merge would still fit after it.
    /// A held merge would start idle after an answer and exceed its plan.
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

    /// How long a merge of `shape` may wait and still end by the horizon.
    fn spare(&self, shape: &MergeShape) -> Nanos {
        self.time_left().saturating_sub(self.policy.fit.of(self.model.planned(shape)))
    }

    fn hold(&self, merge: &Merge) -> Option<Nanos> {
        let spare = self.spare(merge.shape());
        let output = merge.shape().output(merge.claims());
        let after = self.model.planned(&self.window.key.one_input_merge(Some(output)));
        let wait = if self.window.has_proof {
            (after > spare).then_some(spare)?
        } else {
            let to_deadline = self.window.deadline.saturating_sub(self.now);
            self.policy.start.wait(spare, after, to_deadline)?
        };
        (wait > WAKE_SLACK).then(|| self.now + wait - WAKE_SLACK)
    }
}
