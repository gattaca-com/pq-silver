use flux::{spine::SpineProducers, timing::Instant};
use silver_beacon_state_data::{
    B256, ForkName, MIN_SEED_LOOKAHEAD, SLOTS_PER_EPOCH, Slot, StateId, bls, pq::xmss_pubkey,
    xmss::SignatureCheck,
};
use silver_common::{
    BeaconStateEvent, BlockSource, GossipTopic, IngestionTime, LOCAL_GOSSIP_STREAM_ID, Nanos,
    NewGossipMsg, P2pStreamId, PqAggregateSample, PqAggregateVerdict, PqAggregateVote, PqEvent,
    PqInput, PqMeasurement, PqPooled, SlotAggregators, WoofAggregateInput,
    leanvm::claim,
    routes::{GossipCaches, GossipPin, PayloadCaches, PersistCaches},
    ssz_hash_pq::hash_tree_root_aggregate_header,
    ssz_view::{
        AttestationDataView, BeaconBlockHeaderView, MAX_COMMITTEES_PER_SLOT_PQ,
        PROPOSER_SLASHING_PQ_SIZE, ProposerSlashingPqView, padded_signing_root,
    },
};
use silver_ssz::ssz_view::{
    ATTESTATION_PQ_FIXED, AttestationPqView, MAX_STARK_PROOF_SIZE, SignedAggregateAndProofPqView,
    SignedAggregateHeaderPqView, SingleAttestationPqView, WoofAggregatePqView, bitvector_word,
};

use crate::{
    counters::BeaconStateCounters,
    merkle, stf,
    tile::{
        BeaconStateTile, Feedback, Producers,
        gossip::{AttestedBlock, PreparedPqAttestation},
        parked_slashings::ParkedSlashing,
        seen_aggregates::Coverage,
        shuffling_cache::ShufflingRequest,
    },
};
/// What the PQ aggregator needs beside the aggregate's gossip bytes.
struct PqAggregateForward {
    shuffling: u64,
    signing_root: B256,
}

struct PqAggregateVotes {
    target: stf::VoteTarget,
    committee_index: u64,
    data_root: B256,
    aggregator_index: usize,
    shuffling: u64,
}

#[derive(Clone, Copy)]
enum PqAggregateSignature<'a> {
    Legacy(&'a [u8]),
    Header(&'a [u8]),
    AuthenticatedHeader,
}

struct PqAggregateMessage<'a> {
    aggregator_index: u64,
    attestation: &'a [u8],
    proof: &'a [u8],
    signature: PqAggregateSignature<'a>,
}

impl<'a> PqAggregateMessage<'a> {
    fn read(m: &NewGossipMsg, bytes: &'a [u8]) -> Option<Self> {
        if m.woof_aggregate == WoofAggregateInput::None {
            use SignedAggregateAndProofPqView as View;
            return View::check_size(bytes).then(|| Self {
                aggregator_index: View::aggregator_index(bytes),
                attestation: View::aggregate(bytes),
                proof: View::proof(bytes),
                signature: PqAggregateSignature::Legacy(bytes),
            });
        }
        use SignedAggregateHeaderPqView as View;
        let (header, proof) = WoofAggregatePqView::split(bytes)?;
        if !View::check_size(header) || proof.len() > MAX_STARK_PROOF_SIZE {
            return None;
        }
        Some(Self {
            aggregator_index: View::aggregator_index(header),
            attestation: View::aggregate(header),
            proof,
            signature: match m.woof_aggregate {
                WoofAggregateInput::Local => PqAggregateSignature::Header(header),
                // Control only reassembles peer proofs with an authenticated header.
                WoofAggregateInput::Reassembled => PqAggregateSignature::AuthenticatedHeader,
                WoofAggregateInput::None => unreachable!(),
            },
        })
    }
}

fn check_pq_aggregate_fields(aggregate: &[u8]) -> Result<(), Feedback> {
    if AttestationPqView::data(aggregate).index() > 1 {
        return Err(Feedback::reject("aggregate data index"));
    }
    if bitvector_word(AttestationPqView::committee_bits(aggregate)).count_ones() != 1 {
        return Err(Feedback::reject("aggregate committee bits"));
    }
    Ok(())
}

impl BeaconStateTile {
    pub(in crate::tile) fn precheck_pq_gossip(
        &self,
        topic: GossipTopic,
        bytes: &[u8],
    ) -> Result<(), Feedback> {
        use silver_common::ssz_view::{
            BeaconBlockHeaderView as Header, ProposerSlashingPqView as Slashing,
            SingleAttestationPqView as Attestation,
        };

        if let Err(reason) = topic.check_pq_signed_message(bytes) {
            return Err(Feedback::reject(reason));
        }
        match topic {
            GossipTopic::BeaconAttestation(_) => {
                let attestation = bytes.try_into().expect("checked PQ attestation size");
                let data = Attestation::data(attestation);
                if data.index() > 1 {
                    return Err(Feedback::reject("attestation data index"));
                }
            }
            GossipTopic::BeaconAggregateAndProofSegment => {
                check_pq_aggregate_fields(SignedAggregateHeaderPqView::aggregate(bytes))?;
            }
            GossipTopic::ProposerSlashing => {
                let slashing = bytes.try_into().expect("checked PQ slashing size");
                let a = Slashing::header_1(slashing);
                let b = Slashing::header_2(slashing);
                if a == b ||
                    Header::slot(a) != Header::slot(b) ||
                    Header::proposer_index(a) != Header::proposer_index(b)
                {
                    return Err(Feedback::reject("proposer slashing headers do not conflict"));
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub(in crate::tile) fn handle_pq_operation(
        &mut self,
        m: &NewGossipMsg,
        pin: &GossipPin,
        data: &[u8],
        producers: &mut Producers,
    ) -> Feedback {
        if m.topic == GossipTopic::BeaconAggregateAndProof {
            return self.handle_pq_aggregate_gossip(m, pin, data, producers);
        }
        if let Err(feedback) = self.precheck_pq_gossip(m.topic, data) {
            return feedback;
        }
        match m.topic {
            GossipTopic::AttesterSlashing => self.handle_pq_attester_slashing(m.stream_id, data),
            GossipTopic::ProposerPreferences => self.handle_proposer_preferences(
                data,
                ForkName::Pq,
                m.stream_id == LOCAL_GOSSIP_STREAM_ID,
            ),
            GossipTopic::ExecutionPayloadBid => {
                self.handle_execution_payload_bid(data, ForkName::Pq)
            }
            GossipTopic::ProposerSlashing => {
                self.handle_pq_proposer_slashing(data.try_into().expect("checked PQ slashing size"))
            }
            GossipTopic::BeaconAggregateAndProofSegment => self.handle_pq_aggregate_header(data),
            GossipTopic::ExecutionPayload => match pin
                .clone()
                .try_narrow::<PersistCaches>()
                .expect("envelope cache")
                .try_narrow::<PayloadCaches>()
            {
                Ok(payload) => self.handle_execution_payload_envelope(
                    payload.into(),
                    data,
                    BlockSource::Gossip,
                    producers,
                ),
                Err(_) => Feedback::Ignore,
            },

            _ => Feedback::Ignore,
        }
    }

    pub(in crate::tile) fn is_woof_aggregator(
        &mut self,
        slot: Slot,
        committee: u64,
        validator: u64,
    ) -> bool {
        // A preparation only lives during its duty, and arbitrary future slots
        // must not trigger state advancement to an unbounded API input.
        if slot != self.ticker.current_slot() || !self.spec.is_pq_at_slot(slot) {
            return false;
        }
        let Ok(committee) = usize::try_from(committee) else { return false };
        let state_id = self.aggregate_state(slot);
        self.state
            .read_view(state_id)
            .aggregators(slot, committee)
            .is_some_and(|mut selected| selected.any(|index| index == validator))
    }

    /// The aggregators of `slot` and the next, by the head state, once the
    /// next is PQ: a slot before the fork goes with none and its own digest.
    /// Each slot goes at two ticks, so a tick missed loses none. A slot the
    /// head's window does not cover or has not filled is not told: its ids
    /// are not checked before their headers.
    pub(in crate::tile) fn post_slot_aggregators(&mut self, slot: Slot, producers: &mut Producers) {
        if !self.spec.is_pq_at_slot(slot + 1) {
            return;
        }
        let gvr = self.state.state().immutable.genesis_validators_root;
        let view = self.state.read_view(self.canonical_state_id());
        for slot in [slot, slot + 1] {
            let digest = self.spec.fork_digest_at(slot / SLOTS_PER_EPOCH, &gvr);
            let mut aggregators = SlotAggregators::new(slot, digest);
            if self.spec.is_pq_at_slot(slot) {
                for committee in 0..MAX_COMMITTEES_PER_SLOT_PQ {
                    for validator in view.aggregators(slot, committee).into_iter().flatten() {
                        aggregators.push(validator);
                    }
                }
                if aggregators.is_empty() {
                    continue;
                }
            }
            producers.produce(BeaconStateEvent::SlotAggregators(aggregators));
        }
    }

    pub(in crate::tile) fn aggregate_state(&mut self, slot: Slot) -> StateId {
        let head = self.canonical_state_id();
        let head_epoch = self.slot_state_at(head).slot / SLOTS_PER_EPOCH;
        if head_epoch + MIN_SEED_LOOKAHEAD < slot / SLOTS_PER_EPOCH {
            self.epoch_start_state(head, slot)
        } else {
            head
        }
    }

    /// Authenticate the WOOF chunk root before Control admits the group.
    fn handle_pq_aggregate_header(&mut self, header: &[u8]) -> Feedback {
        let aggregator_index = SignedAggregateHeaderPqView::aggregator_index(header);
        let aggregate = SignedAggregateHeaderPqView::aggregate(header);
        let (state_id, votes, _) = match self.check_pq_aggregate(aggregator_index, aggregate, false)
        {
            Ok(checked) => checked,
            Err(feedback) => return feedback,
        };
        match self.verify_pq_aggregator(PqAggregateSignature::Header(header), state_id, &votes) {
            Ok(_) => Feedback::Accept,
            Err(feedback) => feedback,
        }
    }

    /// Validates an aggregate and publishes the measurement of it. The
    /// aggregator publishes it instead for an aggregate it is sent.
    fn handle_pq_aggregate_gossip(
        &mut self,
        m: &NewGossipMsg,
        pin: &GossipPin,
        signed: &[u8],
        producers: &mut Producers,
    ) -> Feedback {
        let now = IngestionTime::now();
        let mut sample = PqAggregateSample {
            message: m.msg_hash,
            fork_digest: m.domain.digest(),
            local: m.stream_id == LOCAL_GOSSIP_STREAM_ID,
            verdict: PqAggregateVerdict::Rejected,
            ssz_len: signed.len() as u32,
            started: None,
            finished: now,
            closed: now,
            proof_verify: None,
            pooled: PqPooled::NotReached,
            vote: None,
        };
        let mut forward = None;
        let feedback = match PqAggregateMessage::read(m, signed) {
            Some(message) => {
                sample.vote = self.pq_aggregate_vote(message.attestation, message.proof.len());
                match check_pq_aggregate_fields(message.attestation) {
                    Ok(()) => self.handle_pq_aggregate(
                        m.stream_id,
                        pin,
                        message,
                        &mut sample,
                        &mut forward,
                        producers,
                    ),
                    Err(feedback) => feedback,
                }
            }
            None => Feedback::reject("invalid PQ signed message"),
        };
        sample.verdict = match feedback {
            Feedback::Accept => PqAggregateVerdict::Accepted,
            Feedback::Reject { .. } => PqAggregateVerdict::Rejected,
            Feedback::AlreadySeen => PqAggregateVerdict::AlreadySeen,
            Feedback::Future => PqAggregateVerdict::Future,
            Feedback::TooOld => PqAggregateVerdict::TooOld,
            _ => PqAggregateVerdict::Ignored,
        };
        // An accepted aggregate finished before its pool insertion.
        sample.closed = IngestionTime::now();
        if feedback != Feedback::Accept {
            sample.finished = sample.closed;
        }
        match forward {
            Some(PqAggregateForward { shuffling, signing_root }) => {
                let (read, woof) = (pin.to_read().into_untyped(), m.woof_aggregate);
                producers.produce(PqInput::Aggregate {
                    read,
                    shuffling,
                    signing_root,
                    woof,
                    sample,
                });
            }
            // A reassembled WOOF delivery has a synthetic local stream, but
            // its decoded sample cannot belong to an origin publication.
            None if m.woof_aggregate == WoofAggregateInput::Reassembled => {}
            None => producers.produce(PqMeasurement::Aggregate(sample)),
        }
        feedback
    }

    fn pq_aggregate_vote(
        &mut self,
        attestation: &[u8],
        proof_len: usize,
    ) -> Option<PqAggregateVote> {
        let data = AttestationPqView::data(attestation);
        let mut vote = PqAggregateVote::new(
            data.slot(),
            self.attestation_root_memo.data_root(data.as_bytes()),
            proof_len,
            AttestationPqView::aggregation_bits(attestation),
        )?;
        let committee_bits = bitvector_word(AttestationPqView::committee_bits(attestation));
        vote.committee =
            (committee_bits.count_ones() == 1).then(|| committee_bits.trailing_zeros() as u16);
        Some(vote)
    }

    /// Sets `forward` for an aggregate a local block wants.
    fn handle_pq_aggregate(
        &mut self,
        sender: P2pStreamId,
        pin: &GossipPin,
        message: PqAggregateMessage<'_>,
        sample: &mut PqAggregateSample,
        forward: &mut Option<PqAggregateForward>,
        producers: &mut Producers,
    ) -> Feedback {
        sample.started = Some(IngestionTime::now());
        let verify_covered = matches!(message.signature, PqAggregateSignature::Header(_));
        let (state_id, votes, coverage) = match self.check_pq_aggregate(
            message.aggregator_index,
            message.attestation,
            verify_covered,
        ) {
            Ok(checked) => checked,
            Err(feedback) => return feedback,
        };
        // The check matched the bitlist to the committee it read.
        if let Some(vote) = &mut sample.vote {
            vote.committee_len = Some(vote.bit_len as u16);
        }
        let position = match self.verify_pq_aggregator(message.signature, state_id, &votes) {
            Ok(position) => position,
            Err(feedback) => return feedback,
        };
        let Some(coverage) = coverage else { return Feedback::AlreadySeen };
        self.arrival_timers.aggregate(votes.target.attestation_slot, &self.ticker);

        let merges = self.has_local_proposers();

        let data = AttestationPqView::data(message.attestation);
        let view = self.state.read_view(state_id);
        let domain = Self::attester_domain(&self.spec, &mut self.fork_data_roots, &view, data);
        let (_, attestation_root) = self.attestation_root_memo.roots(data.as_bytes(), &domain);
        let attesters = &self.stf_scratch.active;
        let pubkey = |attester: u32| xmss_pubkey(view.validators.pubkey(attester as usize));
        let signing_root = padded_signing_root(&attestation_root);
        let claims = attesters.iter().map(|&attester| claim(pubkey(attester), &signing_root));
        let verify_start = Instant::now();
        let valid = self.leanvm_verifier.verify(claims, message.proof);
        sample.finished = IngestionTime::now();
        sample.proof_verify =
            Some(Nanos::from(sample.finished.internal().elapsed_since(verify_start)));
        if !valid {
            self.muted_peers.mute(sender);
            return Feedback::reject("STARK proof invalid");
        }
        *forward = merges.then_some(PqAggregateForward {
            shuffling: votes.shuffling,
            signing_root: attestation_root,
        });
        sample.pooled = if merges { PqPooled::NotReached } else { PqPooled::Unwanted };
        let arrival = forward.is_some().then(|| pin.seq());
        self.commit_pq_aggregate(message, votes, position, coverage, arrival, producers);
        Feedback::Accept
    }

    /// The checks of an aggregate that need its `Attestation` and its
    /// aggregator alone. Local WOOF submissions defer the seen verdict
    /// until their header signature has been checked.
    fn check_pq_aggregate(
        &mut self,
        aggregator_index: u64,
        aggregate: &[u8],
        verify_covered: bool,
    ) -> Result<(StateId, PqAggregateVotes, Option<Coverage>), Feedback> {
        let data = AttestationPqView::data(aggregate);
        let slot = data.slot();
        let target_epoch = data.target_epoch();
        if !self.spec.is_pq_at_slot(slot) {
            return Err(Feedback::reject("XMSS aggregate before the PQ fork"));
        }
        if target_epoch != slot / SLOTS_PER_EPOCH {
            return Err(Feedback::reject("aggregate target epoch mismatch"));
        }
        if !self.attestation_slot_is_open(slot) {
            return Err(self.slot_window_miss(slot));
        }

        let committee_bits = bitvector_word(AttestationPqView::committee_bits(aggregate));
        let committee_index = committee_bits.trailing_zeros() as usize;
        let bits = AttestationPqView::aggregation_bits(aggregate);
        let data_root = self.attestation_root_memo.data_root(data.as_bytes());
        let aggregator_index = aggregator_index as usize;
        let coverage = match self.unseen_aggregate_coverage(
            slot,
            target_epoch,
            committee_index as u64,
            aggregator_index,
            data_root,
            bits,
        ) {
            Ok(coverage) => Some(coverage),
            Err(Feedback::AlreadySeen) if verify_covered => None,
            Err(feedback) => return Err(feedback),
        };

        let state_id = self.aggregate_state(slot);
        let view = self.state.read_view(state_id);
        let count = view.validators.count();
        if aggregator_index >= count {
            return Err(Feedback::reject("aggregator index out of range"));
        }
        let Some(request) = ShufflingRequest::new(&view, target_epoch) else {
            return Err(Feedback::Ignore);
        };
        let AttestedBlock::Ready { payload_present } =
            self.check_attested_block(data, request.id())?
        else {
            return Err(Feedback::Ignore);
        };

        let shuffling_tag = request.id().tag();
        let shuffling = self.shuffling_cache.get(request);
        if committee_index >= shuffling.committees_per_slot {
            return Err(Feedback::reject("aggregate committee index out of range"));
        }
        if merkle::bitlist_len(bits) != shuffling.committee(slot, committee_index).len() {
            return Err(Feedback::reject("aggregate bits do not match committee size"));
        }
        let attesters = &mut self.stf_scratch.active;
        if stf::AttestedCommittees::new(aggregate, true, &shuffling)
            .and_then(|committees| committees.attesters_into(count, attesters))
            .is_err() ||
            attesters.is_empty()
        {
            return Err(Feedback::reject("aggregate has no attesters"));
        }

        let votes = PqAggregateVotes {
            target: stf::VoteTarget {
                block_root: *data.beacon_block_root(),
                target_epoch,
                attestation_slot: slot,
                payload_present,
            },
            committee_index: committee_index as u64,
            data_root,
            aggregator_index,
            shuffling: shuffling_tag,
        };
        Ok((state_id, votes, coverage))
    }

    fn verify_pq_aggregator(
        &mut self,
        signature: PqAggregateSignature<'_>,
        state_id: StateId,
        aggregate: &PqAggregateVotes,
    ) -> Result<u8, Feedback> {
        let target = aggregate.target;
        let view = self.state.read_view(state_id);
        let committee_index = aggregate.committee_index as usize;
        let Some(mut aggregators) = view.aggregators(target.attestation_slot, committee_index)
        else {
            return Err(Feedback::Ignore);
        };
        let aggregator = aggregate.aggregator_index as u64;
        let Some(position) = aggregators.position(|selected| selected == aggregator) else {
            return Err(Feedback::reject("aggregator not selected"));
        };
        if matches!(signature, PqAggregateSignature::AuthenticatedHeader) {
            return Ok(position as u8);
        }
        let Some(pubkey) = view.validator_xmss_pubkey(aggregate.aggregator_index) else {
            return Err(Feedback::Ignore);
        };
        let domain = bls::domain_from_fork_data(
            bls::DOMAIN_AGGREGATE_AND_PROOF,
            &self.fork_data_roots.root(
                self.spec.fork_version_at(target.target_epoch),
                &view.imm.genesis_validators_root,
            ),
        );
        let check = match signature {
            PqAggregateSignature::Legacy(signed) => {
                SignatureCheck::aggregate_and_proof(signed, pubkey, &domain)
            }
            PqAggregateSignature::Header(header) => {
                use SignedAggregateHeaderPqView as View;
                let root = hash_tree_root_aggregate_header(
                    View::aggregator_index(header),
                    View::aggregate(header),
                    View::proof_chunks_root(header),
                );
                SignatureCheck {
                    public_key: pubkey,
                    signing_root: bls::compute_signing_root(&root, &domain),
                    signature: View::signature(header),
                }
            }
            PqAggregateSignature::AuthenticatedHeader => unreachable!(),
        };
        if !check.verify() {
            return Err(Feedback::reject("aggregate bad signature"));
        }
        Ok(position as u8)
    }

    pub(in crate::tile) fn park_pq_slashing(&mut self, m: NewGossipMsg, producers: &mut Producers) {
        let pin = self.reader.acquire_in::<GossipCaches>(m.ssz);
        let Ok((data, _)) = pin.buffer() else { return };
        let checked = (self.precheck_pq_gossip(m.topic, data))
            .and_then(|()| self.check_pq_attester_slashing(data));
        match checked {
            Ok(()) => {
                if let Some(dropped) = self.parked_slashings.park(ParkedSlashing { msg: m, pin }) {
                    dropped.log_lost("queue full");
                }
            }
            Err(Feedback::Reject { reason, .. }) => self.reject_gossip(&m, data, reason, producers),
            Err(feedback) => Self::local_verdict(&m, feedback, producers),
        }
    }

    pub(in crate::tile) fn verify_parked_pq_slashing(&mut self, producers: &mut Producers) -> bool {
        let Some(slashing) = self.parked_slashings.pop_front() else { return false };
        let m = slashing.msg;
        if self.muted_peers.ignores(m.stream_id) {
            return true;
        }
        let Ok((data, _)) = slashing.pin.buffer() else {
            slashing.log_lost("unreadable");
            return true;
        };
        // State moved while it waited, e.g. a block slashed the validator:
        // IGNORE, since the relaying peer checked it against older state.
        if self.check_pq_attester_slashing(data).is_ok() {
            self.handle_pinned_gossip(slashing.pin, m, false, producers);
        }
        true
    }

    pub(in crate::tile) fn drop_parked_pq_slashings(&mut self) {
        while let Some(slashing) = self.parked_slashings.pop_front() {
            slashing.log_lost("syncing");
        }
    }

    fn check_pq_attester_slashing(&mut self, slashing: &[u8]) -> Result<(), Feedback> {
        let view = self.state.read_view(self.canonical_state_id());
        if !view.is_pq() {
            return Err(Feedback::Ignore);
        }
        let seen = |vi| self.seen_attester_slashed.contains(vi);
        let sort_buf = &mut self.attester_slashing_sort_buf;
        let claims = &mut self.stf_scratch.stark;
        match stf::validate_pq_attester_slashing_for_gossip(&view, slashing, seen, sort_buf, claims)
        {
            Ok(true) => Ok(()),
            Ok(false) => Err(Feedback::Ignore),
            Err(e) => {
                silver_log::debug!(error = %e, "attester_slashing gossip rejected");
                Err(Feedback::reject("attester slashing invalid"))
            }
        }
    }

    pub(in crate::tile) fn handle_pq_attester_slashing(
        &mut self,
        sender: P2pStreamId,
        slashing: &[u8],
    ) -> Feedback {
        if let Err(feedback) = self.check_pq_attester_slashing(slashing) {
            return feedback;
        }
        let view = self.state.read_view(self.canonical_state_id());
        let verifier = &mut self.leanvm_verifier;
        match verifier.stark_proofs_valid(&self.stf_scratch.stark, slashing, &view.validators) {
            Some(0) => Feedback::reject("attester slashing without a proof"),
            Some(_) => self.commit_pq_attester_slashing(slashing),
            None => {
                self.muted_peers.mute(sender);
                Feedback::reject("STARK proof invalid")
            }
        }
    }

    /// `arrival` names an aggregate forwarded to the aggregator.
    fn commit_pq_aggregate(
        &mut self,
        message: PqAggregateMessage<'_>,
        aggregate: PqAggregateVotes,
        position: u8,
        coverage: Coverage,
        arrival: Option<u64>,
        producers: &mut Producers,
    ) {
        let target = aggregate.target;
        let (slot, committee_index) = (target.attestation_slot, aggregate.committee_index);
        let bits = AttestationPqView::aggregation_bits(message.attestation);
        self.seen_aggregates.record(slot, committee_index, aggregate.data_root, bits);
        self.seen_aggregators.mark(target.target_epoch, aggregate.aggregator_index);
        BeaconStateCounters::AggregatesAccepted.inc();

        if coverage != Coverage::ByUnion {
            self.fork_choice.record_or_defer_votes(
                target,
                &self.stf_scratch.active,
                self.head_validator_count(),
                self.ticker.current_slot(),
            );
        }
        let attestation = message.attestation;
        if attestation.len() < ATTESTATION_PQ_FIXED {
            return;
        }
        let Some((committee, _)) = AttestationPqView::one_committee_positions(attestation) else {
            return
        };
        producers.produce(PqEvent::Aggregate {
            slot: AttestationPqView::data(attestation).slot(),
            committee: committee as u16,
            aggregator: aggregate.aggregator_index as u32,
            position,
            attesters: self.stf_scratch.active.len() as u16,
            committee_len: merkle::bitlist_len(AttestationPqView::aggregation_bits(attestation))
                as u16,
            arrival,
        });
    }

    fn commit_pq_attester_slashing(&mut self, slashing: &[u8]) -> Feedback {
        let view = self.state.read_view(self.canonical_state_id());
        let validator_count = view.validators.count();
        let equivocators = &mut self.stf_scratch.active;
        if stf::attester_slashing_equivocators(slashing, validator_count, equivocators).is_err() {
            return Feedback::Ignore;
        }
        for &index in equivocators.iter() {
            self.fork_choice.mark_equivocating(index as usize);
            self.seen_attester_slashed.mark(index as usize);
        }
        let admission = self.slashing_pool.insert_attester_slashing_pq(
            slashing,
            equivocators,
            &view,
            &mut self.events_producer,
        );
        silver_log::info!(offenders = equivocators.len(), ?admission, "attester slashing pooled");
        Feedback::Accept
    }

    fn handle_pq_proposer_slashing(
        &mut self,
        slashing: &[u8; PROPOSER_SLASHING_PQ_SIZE],
    ) -> Feedback {
        let header = ProposerSlashingPqView::header_1(slashing);
        let proposer_index = BeaconBlockHeaderView::proposer_index(header) as usize;
        if self.seen_proposer_slashings.contains(proposer_index) {
            return Feedback::AlreadySeen;
        }
        let view = self.state.read_view(self.canonical_state_id());
        if proposer_index >= view.validators.count() {
            return Feedback::reject("proposer slashing index out of range");
        }
        if !view.validators.is_slashable(proposer_index, view.slot.current_epoch()) {
            return Feedback::reject("proposer not slashable");
        }
        let Some(pubkey) = view.validator_xmss_pubkey(proposer_index) else {
            return Feedback::Ignore;
        };

        let header_epoch = BeaconBlockHeaderView::slot(header) / SLOTS_PER_EPOCH;
        let domain = bls::compute_domain(
            bls::DOMAIN_BEACON_PROPOSER,
            view.epoch.fork_version_at(header_epoch),
            &view.imm.genesis_validators_root,
        );
        let checks = SignatureCheck::proposer_slashing(slashing, pubkey, &domain);
        let mut valid = [false; 2];
        SignatureCheck::verify_batch(checks, &mut valid);
        if valid != [true; 2] {
            return Feedback::reject("proposer slashing bad signature");
        }
        self.seen_proposer_slashings.mark(proposer_index);
        let admission =
            self.slashing_pool.insert_proposer_slashing(slashing, &view, &mut self.events_producer);
        silver_log::info!(proposer_index, ?admission, "proposer slashing pooled");
        Feedback::Accept
    }

    /// A vote waiting for its block or payload is buffered until it arrives.
    /// A local aggregator on the vote's subnet also proves it, and so may a
    /// local block that wants its slot. No subnet is joined for the block.
    pub(in crate::tile) fn commit_pq_attestation(
        &mut self,
        p: PreparedPqAttestation,
        producers: &mut Producers,
    ) -> Feedback {
        let checked = p.checked;
        let target = checked.target;
        self.arrival_timers.attestation(target.attestation_slot, &self.ticker);
        producers.produce(p.event());
        self.seen_attesters.mark(target.target_epoch, checked.attester as usize);
        let proves = self.aggregator_subnets.aggregates(target.attestation_slot, p.subnet) ||
            self.local_proposal_slots.block_wants_votes(target.attestation_slot);
        if checked.attested.is_ready() {
            self.record_pq_votes(target, std::slice::from_ref(&checked.attester));
            if proves {
                self.aggregate_pq_vote(&p, producers);
            }
            return Feedback::Accept;
        }

        let data = *SingleAttestationPqView::data(&p.buf).as_bytes();
        let data_root = p.data_root;
        let new_data = self.unknown_root_pq_votes.insert(
            AttestationDataView::new(&data),
            data_root,
            checked.shuffling,
            checked.attester,
            proves.then_some(p),
        );
        self.buffered_vote_feedback(
            new_data,
            checked.attested,
            &target.block_root,
            target.attestation_slot,
        )
    }

    pub(in crate::tile) fn aggregate_pq_vote(
        &mut self,
        p: &PreparedPqAttestation,
        producers: &mut Producers,
    ) {
        let slot = p.checked.target.attestation_slot;
        let position = self.aggregator_subnets.last_position(slot, p.subnet);
        if position.is_some() || self.local_proposal_slots.block_wants_votes(slot) {
            producers.produce(p.input(position, self.ticker.since_genesis()));
        }
    }
}
