use silver_beacon_state_data::{B256, SpecConfig};
pub(super) use silver_common::ssz_view::AGGREGATE_HEADER_PQ_FIXED as HEADER_FIXED;
use silver_common::{
    BeaconApiRequest, TCacheRead, routes,
    ssz_view::{AttestationPqView, SIGNED_AGG_HEADER_PQ_MAX, SIGNED_PQ_FIXED},
    typed,
};

use crate::{
    ctx::ApiCtx,
    http::{
        ids::parse_root,
        response::Response,
        router::{Outcome, Request},
    },
    validator::attestation_data::{CommitteeQuery, uint64_query},
};

pub(crate) fn aggregate_attestation(req: &Request<'_>, ctx: &ApiCtx, resp: &mut Response<'_>) {
    let Some(committee) = CommitteeQuery::parse(req, ctx, resp) else {
        return;
    };
    let Some(data_root) =
        req.query_value("attestation_data_root").and_then(|root| parse_root(&root))
    else {
        resp.error(400, "attestation_data_root is a required Root query parameter");
        return;
    };

    let aggregator_index = match req.query_value("aggregate_format").as_deref() {
        None => None,
        Some("woof") => {
            if !ctx.spec.is_pq_at_slot(committee.slot) {
                return resp.error(400, "WOOF aggregate headers require the PQ fork");
            }
            let Some(index) = uint64_query(req, "aggregator_index") else {
                return resp.error(400, "aggregator_index is required for WOOF aggregates");
            };
            Some(index)
        }
        Some(_) => return resp.error(400, "unknown aggregate_format"),
    };
    resp.defer(Outcome::AwaitingAggregate(AggregateRequest {
        committee,
        data_root,
        aggregator_index,
    }));
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AggregateRequest {
    pub(crate) committee: CommitteeQuery,
    pub(crate) data_root: B256,
    pub(crate) aggregator_index: Option<u64>,
}

impl AggregateRequest {
    pub(crate) fn state_request(self, request_id: u64) -> BeaconApiRequest {
        BeaconApiRequest::AggregateAttestation {
            request_id,
            slot: self.committee.slot,
            committee_index: self.committee.committee_index,
            data_root: self.data_root,
            woof_aggregator: self.aggregator_index,
        }
    }

    pub(crate) fn prepare_request(self, request_id: u64, ssz: TCacheRead) -> BeaconApiRequest {
        BeaconApiRequest::PrepareWoofAggregate {
            request_id,
            slot: self.committee.slot,
            committee_index: self.committee.committee_index,
            aggregator_index: self.aggregator_index.expect("WOOF request"),
            data_root: self.data_root,
            ssz,
        }
    }

    pub(crate) fn respond(
        self,
        resp: &mut Response<'_>,
        ssz: Option<TCacheRead>,
        reader: &mut typed::Reader<routes::BeaconApi>,
        spec: &SpecConfig,
    ) {
        let Some(ssz) = ssz else {
            return resp.error(404, "no matching aggregate found");
        };
        let posted = reader.acquire_in::<routes::AggregateCaches>(ssz);
        match posted.buffer() {
            Ok((bytes, _)) => {
                let version = spec.fork_at_slot(self.committee.slot).name();
                resp.versioned_json(version, |json| json.proved_attestation(bytes));
            }
            Err(e) => {
                silver_log::warn!(?e, slot = self.committee.slot, "served aggregate unavailable");
                resp.error(500, "the aggregate could not be read");
            }
        }
    }

    pub(crate) fn respond_woof(
        self,
        resp: &mut Response<'_>,
        preparation_id: &B256,
        ssz: Option<TCacheRead>,
        reader: &mut typed::Reader<routes::BeaconApi>,
        spec: &SpecConfig,
    ) {
        let Some(ssz) = ssz else {
            return resp.error(404, "no matching WOOF aggregate could be prepared");
        };
        let posted = reader.acquire_in::<routes::ControlProcessing>(ssz);
        let Ok((bytes, _)) = posted.buffer() else {
            return resp.error(500, "the prepared WOOF header could not be read");
        };
        let mut scratch = [0; SIGNED_AGG_HEADER_PQ_MAX - SIGNED_PQ_FIXED];
        let Some(header) = scratch.get_mut(..bytes.len()) else {
            return resp.error(500, "the prepared WOOF header is malformed");
        };
        header.copy_from_slice(bytes);
        if posted.revalidate().is_err() {
            return resp.error(500, "the prepared WOOF header was overwritten");
        }
        let Some(aggregate) = header.get(HEADER_FIXED..) else {
            return resp.error(500, "the prepared WOOF header is malformed");
        };
        let index = u64::from_le_bytes(header[..8].try_into().expect("fixed header"));
        if Some(index) != self.aggregator_index ||
            header[8..12] != (HEADER_FIXED as u32).to_le_bytes() ||
            !AttestationPqView::check_canonical(aggregate) ||
            AttestationPqView::data(aggregate).slot() != self.committee.slot
        {
            return resp.error(500, "the prepared WOOF header does not match the duty");
        }
        let version = spec.fork_at_slot(self.committee.slot).name();
        resp.json_with_headers(&[("Eth-Consensus-Version", version)], |json| {
            json.begin_object();
            json.key("version");
            json.string(version);
            json.key("data");
            json.begin_object();
            json.key("aggregator_index");
            json.quoted_u64(index);
            json.key("aggregate");
            json.attestation_pq(aggregate);
            json.key("proof_chunks_root");
            json.hex(&header[12..HEADER_FIXED]);
            json.end_object();
            json.key("preparation_id");
            json.hex(preparation_id);
            json.end_object();
        });
    }
}

#[cfg(test)]
mod tests {
    use silver_httpcore::ParsedRequest;

    use super::*;
    use crate::{
        http::router::Outcome,
        submission::tests::{SLOT, ctx},
        testing::{dispatch, request, status_code},
    };

    fn get(ctx: &ApiCtx, query: &str) -> (Outcome, Vec<u8>) {
        dispatch(ctx, &ParsedRequest {
            query,
            ..request("GET", "/eth/v2/validator/aggregate_attestation")
        })
    }

    fn query(slot: u64, committee_index: u64) -> String {
        format!(
            "slot={slot}&attestation_data_root=0x{}&committee_index={committee_index}",
            "ab".repeat(32)
        )
    }

    #[test]
    fn request_defers_to_the_state_tile_with_what_the_query_names() {
        let (outcome, out) = get(&ctx(), &query(SLOT, 0));
        assert!(out.is_empty());
        assert_eq!(
            outcome,
            Outcome::AwaitingAggregate(AggregateRequest {
                committee: CommitteeQuery { slot: SLOT, committee_index: 0 },
                data_root: [0xab; 32],
                aggregator_index: None,
            })
        );
    }

    #[test]
    fn missing_or_malformed_parameters_are_400() {
        let ctx = ctx();
        for query in [
            "",
            &format!("slot={SLOT}&committee_index=0"),
            &format!("slot={SLOT}&attestation_data_root=0x{}", "ab".repeat(32)),
            &format!("slot={SLOT}&attestation_data_root=0xab&committee_index=0"),
            &format!("slot=+1&attestation_data_root=0x{}&committee_index=0", "ab".repeat(32)),
        ] {
            let (outcome, out) = get(&ctx, query);
            assert_eq!(outcome, Outcome::Response(None), "{query}");
            assert_eq!(status_code(&out), "400", "{query}");
        }
    }
}
