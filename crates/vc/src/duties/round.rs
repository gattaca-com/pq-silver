use silver_common::vc_spine::{Vote, VoteOutcome};

use crate::beacon_link::RequestId;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Due,
    Fetching(RequestId),
    /// Its duties went for signing over the data with `data_root`.
    Signing {
        data_root: [u8; 32],
        vote: Vote,
    },
    Missed,
    NoData,
}

/// What a round's duties sign over, and the vote it casts.
pub struct RoundSigned {
    pub data_root: [u8; 32],
    pub block_root: [u8; 32],
    pub payload_present: bool,
}

/// One slot's duties of a kind, which all sign one value fetched once in the
/// slot they fall due.
pub struct DataRound {
    kind: &'static str,
    slot: u64,
    stage: Stage,
    /// The served data, published with each signature.
    json: String,
}

impl DataRound {
    pub fn new(kind: &'static str) -> Self {
        Self { kind, slot: u64::MAX, stage: Stage::NoData, json: String::new() }
    }

    /// Only the first call in a slot makes it due.
    pub fn due(&mut self, slot: u64) {
        if self.slot != slot {
            self.slot = slot;
            self.stage = Stage::Due;
        }
    }

    pub fn is_due(&self, slot: u64) -> bool {
        self.slot == slot && self.stage == Stage::Due
    }

    pub fn fetching(&mut self, id: RequestId) {
        debug_assert_eq!(self.stage, Stage::Due);
        self.stage = Stage::Fetching(id);
    }

    /// When `id` is this round's fetch, keeps the served JSON and hands the
    /// data to `sign`.
    pub fn on_data<V>(
        &mut self,
        id: RequestId,
        served: Result<(V, &str), &'static str>,
        sign: impl FnOnce(u64, &V) -> Result<RoundSigned, &'static str>,
    ) {
        if self.stage != Stage::Fetching(id) {
            return;
        }
        let signed = served.and_then(|(data, json)| {
            self.json.clear();
            self.json.push_str(json);
            sign(self.slot, &data)
        });
        self.stage = match signed {
            Ok(RoundSigned { data_root, block_root, payload_present }) => {
                let vote = Vote { outcome: VoteOutcome::Voted, payload_present, block_root };
                Stage::Signing { data_root, vote }
            }
            Err(error) => {
                silver_log::warn!(slot = self.slot, kind = self.kind, error, "missed");
                Stage::Missed
            }
        };
    }

    pub fn on_fetch_failed(&mut self, id: RequestId) {
        if self.stage == Stage::Fetching(id) {
            silver_log::warn!(slot = self.slot, kind = self.kind, "missed: no data");
            self.stage = Stage::Missed;
        }
    }

    /// The node has no data for the slot, so there is nothing to sign.
    pub fn on_no_data(&mut self, id: RequestId) {
        if self.stage == Stage::Fetching(id) {
            silver_log::info!(slot = self.slot, kind = self.kind, "nothing to sign: no data");
            self.stage = Stage::NoData;
        }
    }

    pub fn signed_root(&self, slot: u64) -> Option<&[u8; 32]> {
        match &self.stage {
            Stage::Signing { data_root, .. } if self.slot == slot => Some(data_root),
            _ => None,
        }
    }

    /// How the round of `slot`, which has duties, ended.
    pub fn vote(&self, slot: u64) -> Vote {
        let outcome = match self.stage {
            _ if self.slot != slot => VoteOutcome::NotFetched,
            Stage::Signing { vote, .. } => return vote,
            Stage::Due | Stage::Fetching(_) => VoteOutcome::NotFetched,
            Stage::Missed => VoteOutcome::Missed,
            Stage::NoData => VoteOutcome::NoData,
        };
        Vote { outcome, ..Vote::default() }
    }

    pub fn signed_json(&self, slot: u64) -> Option<&str> {
        self.signed_root(slot).map(|_| self.json.as_str())
    }
}
