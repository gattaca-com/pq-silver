use serde::Deserialize;
use silver_common::{
    json_fields::{bytes, uint64},
    ssz_view::XMSSPubkey,
};

use crate::beacon_link::CommitteeSubscription;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttesterDuty {
    /// Position in `Validators`.
    pub key: usize,
    pub validator_index: u64,
    pub committee_index: u64,
    pub committees_at_slot: u64,
    pub slot: u64,
}

impl AttesterDuty {
    pub(crate) fn subscription(&self) -> CommitteeSubscription {
        CommitteeSubscription {
            validator_index: self.validator_index,
            committee_index: self.committee_index,
            committees_at_slot: self.committees_at_slot,
            slot: self.slot,
            is_aggregator: false,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct AttesterAssignment {
    #[serde(deserialize_with = "bytes")]
    pub pubkey: XMSSPubkey,
    #[serde(deserialize_with = "uint64")]
    pub validator_index: u64,
    #[serde(deserialize_with = "uint64")]
    pub committee_index: u64,
    #[serde(deserialize_with = "uint64")]
    pub committees_at_slot: u64,
    #[serde(deserialize_with = "uint64")]
    pub slot: u64,
}

impl AttesterAssignment {
    pub(crate) fn for_key(self, key: usize) -> AttesterDuty {
        AttesterDuty {
            key,
            validator_index: self.validator_index,
            committee_index: self.committee_index,
            committees_at_slot: self.committees_at_slot,
            slot: self.slot,
        }
    }
}
