use std::fmt::Write;

use silver_common::{
    merkle::ZERO_HASH,
    ssz_hash::hash_attestation_data,
    ssz_hash_pq::{hash_tree_root_aggregate_and_proof, hash_tree_root_aggregate_header},
    ssz_view::{AttestationPqView, XMSSSignature, bitvector_word},
    vc_spine::ServedAggregate,
};

use crate::{
    beacon_link::{Aggregate, BeaconRequests, RequestId},
    duties::schedule::AttesterDuty,
};

/// Times a signed WOOF header is posted, the first included.
const POST_ATTEMPTS: u8 = 3;

struct Fetch {
    id: RequestId,
    aggregator: AttesterDuty,
    data_root: [u8; 32],
}

/// A signed WOOF header as posted: the same body and preparation id go out
/// again, and nothing is signed a second time.
struct Post {
    id: RequestId,
    body: String,
    attempts: u8,
    again: bool,
}

/// One slot's aggregates: one fetch per aggregator, each hashed once served.
/// A slot's positions fetch in turn, so its fetches and served objects
/// accumulate until the next slot.
pub struct Aggregations {
    pub(super) woof: bool,
    slot: u64,
    fetches: Vec<Fetch>,
    /// Legacy proved objects or WOOF submission bodies up to the signature.
    served: String,
    posts: Vec<Post>,
    attestation_scratch: Vec<u8>,
    proof_scratch: Vec<u8>,
}

impl Aggregations {
    pub fn new(woof: bool) -> Self {
        Self {
            woof,
            slot: u64::MAX,
            fetches: Vec::new(),
            served: String::new(),
            posts: Vec::new(),
            attestation_scratch: Vec::new(),
            proof_scratch: Vec::new(),
        }
    }

    pub fn fetching(
        &mut self,
        slot: u64,
        data_root: [u8; 32],
        fetches: impl IntoIterator<Item = (RequestId, AttesterDuty)>,
    ) {
        if self.slot != slot {
            self.slot = slot;
            self.served.clear();
            self.fetches.clear();
            self.posts.clear();
        }
        self.fetches.extend(fetches.into_iter().map(|(id, aggregator)| Fetch {
            id,
            aggregator,
            data_root,
        }));
    }

    /// The aggregator and the root of its message in the configured format.
    pub fn on_aggregate(
        &mut self,
        id: RequestId,
        aggregate: &Aggregate<'_>,
    ) -> Option<(AttesterDuty, [u8; 32], ServedAggregate)> {
        let &Fetch { aggregator, data_root, .. } =
            self.fetches.iter().find(|fetch| fetch.id == id)?;
        let (slot, committee) = (self.slot, aggregator.committee_index);
        let start = self.served.len() as u32;
        if self.woof {
            let header = aggregate
                .parse_header(&mut self.attestation_scratch)
                .inspect_err(|error| silver_log::warn!(slot, committee, error, "aggregate dropped"))
                .ok()?;
            let attestation = &self.attestation_scratch;
            let root = hash_tree_root_aggregate_header(
                header.aggregator_index,
                attestation,
                &header.proof_chunks_root,
            );
            if root == ZERO_HASH {
                silver_log::warn!(slot, committee, "WOOF header is malformed");
                return None;
            }
            let data = AttestationPqView::data(attestation);
            if header.aggregator_index != aggregator.validator_index ||
                data.slot() != slot ||
                hash_attestation_data(data.as_bytes()) != data_root ||
                Some(bitvector_word(AttestationPqView::committee_bits(attestation))) !=
                    u32::try_from(committee).ok().and_then(|index| 1u64.checked_shl(index))
            {
                silver_log::warn!(slot, committee, "WOOF header does not match duty");
                return None;
            }
            write!(
                self.served,
                "{{\"preparation_id\":\"0x{}\",\"signed_header\":{{\"message\":{},\"signature\":",
                hex::encode(header.preparation_id),
                header.json
            )
            .expect("writes to a String");
            return Some((aggregator, root, ServedAggregate {
                start,
                end: self.served.len() as u32,
            }));
        }
        let json = aggregate
            .parse(&mut self.attestation_scratch, &mut self.proof_scratch)
            .inspect_err(|error| silver_log::warn!(slot, committee, error, "aggregate dropped"))
            .ok()?;
        let root = hash_tree_root_aggregate_and_proof(
            aggregator.validator_index,
            &self.attestation_scratch,
            &self.proof_scratch,
        );
        if root == ZERO_HASH {
            silver_log::warn!(slot, committee, "aggregate malformed");
            return None;
        }
        self.served.push_str(json);
        Some((aggregator, root, ServedAggregate { start, end: self.served.len() as u32 }))
    }

    pub fn served(&self, slot: u64, served: ServedAggregate) -> Option<&str> {
        (self.slot == slot).then(|| &self.served[served.start as usize..served.end as usize])
    }

    /// Posts the WOOF header served as `served` with its signature.
    pub fn post(
        &mut self,
        slot: u64,
        served: ServedAggregate,
        signature: &XMSSSignature,
        requests: &mut BeaconRequests,
    ) {
        let Some(prepared) = self.served(slot, served) else { return };
        let body = format!("{prepared}\"0x{}\"}}}}", hex::encode(signature));
        let id = requests.publish_woof_aggregate(slot, body.as_bytes());
        self.posts.push(Post { id, body, attempts: 1, again: false });
    }

    /// The post `id` failed in a way that may pass: it goes out again within
    /// its duty's slot, up to `POST_ATTEMPTS` times in all.
    pub fn on_post_failed(&mut self, id: RequestId, slot: u64) {
        if self.slot == slot &&
            let Some(post) = self.posts.iter_mut().find(|post| post.id == id)
        {
            post.again = post.attempts < POST_ATTEMPTS;
        }
    }

    // shortcut: a retry goes out at the next tick with no delay, so an outage
    // longer than a few ticks uses the attempts up; add a delay if that shows.
    pub fn repost(&mut self, slot: u64, requests: &mut BeaconRequests) {
        if self.slot != slot {
            return;
        }
        for post in self.posts.iter_mut().filter(|post| post.again) {
            post.id = requests.publish_woof_aggregate(slot, post.body.as_bytes());
            post.attempts += 1;
            post.again = false;
        }
    }
}
