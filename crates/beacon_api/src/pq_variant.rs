pub(crate) mod aggregate_attestation;
pub(crate) mod aggregate_submission;
use serde::Deserialize;
use silver_beacon_state_data::{
    AGGREGATORS_PER_COMMITTEE, Slot, SpecConfig, StateReadView,
    pq::MIN_ATTESTATION_INCLUSION_DELAY_PQ,
};
use silver_common::{
    GossipTopic, SlotSubnets, SubnetsBySlot,
    json_fields::HexBytes,
    ssz_view::{
        ATTESTATION_DATA_SIZE, ATTESTER_SLASHING_PQ_MAX, BeaconBlockBodyPqView,
        INDEXED_ATTESTATION_PQ_FIXED, MAX_ATTESTATIONS_PQ, MAX_ATTESTING_INDICES_PQ,
        MAX_COMMITTEES_PER_SLOT_PQ, MAX_STARK_PROOF_SIZE, SIGNED_AGG_PROOF_PQ_MAX,
        variable_list_items,
    },
    ticker::{AGGREGATE_DUE_BPS_PQ, AGGREGATION_CUTOFF_BPS, AGGREGATOR_DELAY_BPS},
};

use crate::{
    ctx::ApiCtx,
    http::{ids::uint64_list, json::Json, response::Response, router::Request},
    submission::{SubmittedEntry, post_single_submission},
    validator::{attestation_data::AttestationData, attester_duties::AttesterDuty},
};

pub(crate) fn configured(spec: &SpecConfig) -> [(&'static str, u64); 12] {
    [
        ("MAX_STARK_PROOF_SIZE", MAX_STARK_PROOF_SIZE as u64),
        ("MAX_SIGNED_AGGREGATE_AND_PROOF_SIZE_PQ", SIGNED_AGG_PROOF_PQ_MAX as u64),
        ("MAX_ATTESTER_SLASHING_SIZE_PQ", ATTESTER_SLASHING_PQ_MAX as u64),
        ("AGGREGATORS_PER_COMMITTEE", AGGREGATORS_PER_COMMITTEE as u64),
        ("AGGREGATION_CUTOFF_BPS", AGGREGATION_CUTOFF_BPS),
        ("AGGREGATE_DUE_BPS_PQ", AGGREGATE_DUE_BPS_PQ),
        ("AGGREGATOR_DELAY_BPS", AGGREGATOR_DELAY_BPS),
        ("MAX_COMMITTEES_PER_SLOT_PQ", MAX_COMMITTEES_PER_SLOT_PQ as u64),
        ("MIN_ATTESTATION_INCLUSION_DELAY_PQ", MIN_ATTESTATION_INCLUSION_DELAY_PQ),
        ("MAX_ATTESTATIONS_PQ", MAX_ATTESTATIONS_PQ as u64),
        ("X_MAX_COMMITTEE_COUNT_PER_SLOT", spec.pq.x_max_committee_count_per_slot),
        ("ATTESTATION_SUBNET_COUNT_PQ", spec.pq.attestation_subnet_count_pq),
    ]
}

pub(crate) fn post_attester_slashing(req: &Request, ctx: &ApiCtx, resp: &mut Response) {
    post_single_submission::<SubmittedAttesterSlashing>(req, ctx, resp);
}
#[derive(Deserialize)]
struct SubmittedAttesterSlashing<'a> {
    #[serde(borrow)]
    attestation_1: IndexedAttestation<'a>,
    #[serde(borrow)]
    attestation_2: IndexedAttestation<'a>,
}

#[derive(Deserialize)]
struct IndexedAttestation<'a> {
    #[serde(deserialize_with = "uint64_list")]
    attesting_indices: Vec<u64>,
    data: AttestationData,
    #[serde(borrow)]
    proof: HexBytes<'a, MAX_STARK_PROOF_SIZE>,
}

impl IndexedAttestation<'_> {
    fn proof_at(&self) -> usize {
        INDEXED_ATTESTATION_PQ_FIXED + 8 * self.attesting_indices.len()
    }

    fn ssz_len(&self) -> usize {
        self.proof_at() + self.proof.byte_len()
    }

    fn encode(&self, ssz: &mut [u8]) {
        let proof_at = self.proof_at();
        ssz[0..4].copy_from_slice(&(INDEXED_ATTESTATION_PQ_FIXED as u32).to_le_bytes());
        let data = &mut ssz[4..4 + ATTESTATION_DATA_SIZE];
        self.data.encode(data.try_into().expect("ATTESTATION_DATA_SIZE bytes"));
        ssz[4 + ATTESTATION_DATA_SIZE..INDEXED_ATTESTATION_PQ_FIXED]
            .copy_from_slice(&(proof_at as u32).to_le_bytes());
        let indices = ssz[INDEXED_ATTESTATION_PQ_FIXED..proof_at].as_chunks_mut().0;
        for (chunk, index) in indices.iter_mut().zip(&self.attesting_indices) {
            *chunk = index.to_le_bytes();
        }
        self.proof.decode_into(&mut ssz[proof_at..]);
    }
}

impl SubmittedEntry for SubmittedAttesterSlashing<'_> {
    fn accept(&self, _: &ApiCtx) -> Result<impl IntoIterator<Item = GossipTopic>, &'static str> {
        let attestations = [&self.attestation_1, &self.attestation_2];
        if attestations.iter().any(|a| a.attesting_indices.len() > MAX_ATTESTING_INDICES_PQ) {
            return Err("attesting_indices exceeds MAX_ATTESTING_INDICES_PQ");
        }
        Ok([GossipTopic::AttesterSlashing])
    }

    fn ssz_len(&self) -> usize {
        8 + self.attestation_1.ssz_len() + self.attestation_2.ssz_len()
    }

    fn encode(&self, ssz: &mut [u8]) {
        debug_assert_eq!(ssz.len(), self.ssz_len());
        let second_at = 8 + self.attestation_1.ssz_len();
        ssz[0..4].copy_from_slice(&8u32.to_le_bytes());
        ssz[4..8].copy_from_slice(&(second_at as u32).to_le_bytes());
        self.attestation_1.encode(&mut ssz[8..second_at]);
        self.attestation_2.encode(&mut ssz[second_at..]);
    }
}

pub(crate) struct DutyFields {
    aggregator_position: Option<u64>,
}
impl DutyFields {
    pub(crate) fn read(
        view: &StateReadView,
        slot: Slot,
        committee: usize,
        validator_index: u64,
    ) -> Self {
        let aggregator_position = view
            .aggregators(slot, committee)
            .and_then(|mut aggregators| aggregators.position(|member| member == validator_index))
            .map(|position| position as u64);
        Self { aggregator_position }
    }
    pub(crate) fn subscribe(&self, duty: &AttesterDuty, by_slot: &mut SubnetsBySlot) {
        if let Some(position) = self.aggregator_position {
            by_slot.insert(SlotSubnets::pq_aggregator(
                duty.slot,
                duty.committees_at_slot,
                duty.committee_index,
                position,
            ));
        }
    }
    pub(crate) fn write(&self, json: &mut Json) {
        json.key("is_aggregator");
        json.bool(self.aggregator_position.is_some());
        if let Some(position) = self.aggregator_position {
            json.key("aggregator_position");
            json.quoted_u64(position);
        }
    }
}
impl Json<'_> {
    pub(crate) fn committee_counts(&mut self, spec: &SpecConfig) {
        self.key("X_COMMITTEE_COUNTS");
        self.begin_array();
        for count in &spec.pq.x_committee_counts {
            self.quoted_u64(*count);
        }
        self.end_array();
    }

    pub(crate) fn pq_attestations(&mut self, body: &[u8]) {
        self.key("attester_slashings");
        self.begin_array();
        for slashing in variable_list_items(BeaconBlockBodyPqView::attester_slashings(body)) {
            self.attester_slashing(slashing);
        }
        self.end_array();
        self.key("attestations");
        self.begin_array();
        for attestation in variable_list_items(BeaconBlockBodyPqView::attestations(body)) {
            self.attestation_pq(attestation);
        }
        self.end_array();
    }
    pub(crate) fn pq_body_tail(&mut self, body: &[u8]) {
        self.key("proof");
        self.hex(BeaconBlockBodyPqView::proof(body));
    }
}
