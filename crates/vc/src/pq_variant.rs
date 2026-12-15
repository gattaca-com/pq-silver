pub(crate) mod aggregations;
use serde::Deserialize;
use silver_beacon_state_data::AGGREGATORS_PER_COMMITTEE;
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
    /// Spec `get_aggregate_due_ms(position)` sets when it broadcasts.
    pub aggregator_position: Option<u8>,
}

impl AttesterDuty {
    pub(crate) fn subscription(&self) -> CommitteeSubscription {
        CommitteeSubscription {
            validator_index: self.validator_index,
            committee_index: self.committee_index,
            committees_at_slot: self.committees_at_slot,
            slot: self.slot,
            is_aggregator: self.aggregator_position.is_some(),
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
    #[serde(default)]
    pub(crate) is_aggregator: Option<bool>,
    /// Present only for a member of its committee's aggregation committee.
    #[serde(default, deserialize_with = "optional_uint64")]
    pub(crate) aggregator_position: Option<u64>,
}

impl AttesterAssignment {
    /// Its place in the order its committee's aggregators broadcast in. A
    /// node that flags an aggregator without a position puts it first.
    pub fn aggregator_position(&self) -> Option<u64> {
        match (self.aggregator_position, self.is_aggregator) {
            (Some(position), _) => Some(position),
            (None, Some(true)) => Some(0),
            (None, _) => None,
        }
    }
}

fn optional_uint64<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<u64>, D::Error> {
    uint64(deserializer).map(Some)
}

impl AttesterAssignment {
    pub(crate) fn for_key(self, key: usize) -> AttesterDuty {
        AttesterDuty {
            key,
            aggregator_position: self
                .aggregator_position()
                .map(|position| position.min(AGGREGATORS_PER_COMMITTEE as u64 - 1) as u8),
            validator_index: self.validator_index,
            committee_index: self.committee_index,
            committees_at_slot: self.committees_at_slot,
            slot: self.slot,
        }
    }
}
