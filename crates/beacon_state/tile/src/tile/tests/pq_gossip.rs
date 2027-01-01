use silver_beacon_state_data::{
    BUILDER_INDEX_SELF_BUILD, EpochState, FinalizedValidators, Fork, HashFormat, ValidatorsGroup,
    pq_variant::test_signing::SecretKey, xmss::SignatureCheck,
};
use silver_common::{
    ClObjectKind, ForkName, GossipDomain, PqEvent, compute_subnet_for_attestation,
    ssz_hash::hash_attestation_data,
    ssz_hash_gloas::EMPTY_EXECUTION_REQUESTS_HEZE,
    ssz_view::{
        BEACON_BLOCK_HEADER_SIZE, EXECUTION_PAYLOAD_ENVELOPE_MIN, EXECUTION_PAYLOAD_FIXED_GLOAS,
        PAYLOAD_ATTESTATION_MESSAGE_PQ_SIZE, PROPOSER_PREFERENCES_SIZE, PROPOSER_SLASHING_PQ_SIZE,
        SIGNED_BEACON_BLOCK_HEADER_PQ_SIZE, SIGNED_PQ_FIXED, SIGNED_PROPOSER_PREFERENCES_PQ_SIZE,
        SINGLE_ATT_PQ_SIZE, VRF_NODE_SIZE, XMSS_PUBKEY_SIZE, XMSS_SIGNATURE_SIZE, XMSSPubkey,
    },
    test_util::{SynthBid, SynthBlock, empty_signed_envelope_pq},
};
use silver_slashing::{DoubleProposals, Selection, SignedHeader};
use silver_ssz::ssz_view::SingleAttestationPqView;

use super::*;
use crate::{
    stf::RequestsLayout,
    tile::payload_attributes::{PayloadBasis, PayloadContext},
};

const VALIDATORS: usize = 128;

fn pq_spec() -> SpecConfig {
    SpecConfig {
        fulu_fork_epoch: 0,
        gloas_fork_epoch: 0,
        heze_fork_epoch: 0,
        pq_fork_epoch: 0,
        ..SpecConfig::reference()
    }
}

fn xmss_validator(pubkey: &XMSSPubkey) -> Vec<u8> {
    let mut record = vec![0];
    record.extend_from_slice(pubkey);
    record.extend_from_slice(&[0; VRF_NODE_SIZE + 20]);
    record.extend_from_slice(&MAX_EFFECTIVE_BALANCE.to_le_bytes());
    record.extend_from_slice(&MAX_EFFECTIVE_BALANCE.to_le_bytes());
    record.push(0);
    for epoch in [0, 0, u64::MAX, u64::MAX] {
        record.extend_from_slice(&epoch.to_le_bytes());
    }
    record
}

fn pq_tile(
    pubkey: &XMSSPubkey,
    slot: Slot,
    wall_slot: Slot,
) -> (BeaconStateTile, TProducer, TestSpine, SpineAdapter<SilverSpine>) {
    let (mut tile, gossip, _rpc, spine, adapter) =
        tile_with_producers_on(wall_slot, BeaconState::empty_test(0), pq_spec());
    let checkpoint = Checkpoint { epoch: 0, root: ANCHOR_ROOT };
    let epoch_base = EpochStateFinalized::from_state(EpochState {
        fork: Fork {
            previous_version: tile.spec.pq_fork_version,
            current_version: tile.spec.pq_fork_version,
            epoch: 0,
        },
        current_justified_checkpoint: checkpoint,
        finalized_checkpoint: checkpoint,
        ..Default::default()
    });
    let (_, seeds) = build_seed_finalized(VALIDATORS, false);
    let mut state = BeaconState::for_test(epoch_base, &seeds, slot);
    state.immutable.pq_fork_version = tile.spec.pq_fork_version;
    state.immutable.pq_fork_epoch = tile.spec.pq_fork_epoch;
    state.validators = ValidatorsGroup::new(
        FinalizedValidators::try_new_xmss(&xmss_validator(pubkey).repeat(VALIDATORS)).unwrap(),
        HashFormat::Progressive,
    );
    arm_tile_state(&mut tile, state, &seeds, slot);
    (tile, gossip, spine, adapter)
}

fn pq_gossip_msg(
    tile: &BeaconStateTile,
    gossip: &mut TProducer,
    bytes: &[u8],
    topic: GossipTopic,
) -> NewGossipMsg {
    let mut msg = gossip_msg(gossip, bytes, topic);
    msg.domain = GossipDomain::new(tile.spec.fork_digest_at(0, &[0; 32]), ForkName::Pq);
    msg
}

fn domain(domain_type: u32) -> B256 {
    bls::compute_domain(domain_type, pq_spec().pq_fork_version, &[0; 32])
}

fn gossip_verdicts(adapter: &mut SpineAdapter<SilverSpine>) -> (usize, usize) {
    let mut verdicts = (0, 0);
    adapter.consume(|event: PeerEvent, _| match event {
        PeerEvent::SendGossip { .. } => verdicts.0 += 1,
        PeerEvent::P2pGossipInvalidMsg { .. } => verdicts.1 += 1,
        _ => {}
    });
    verdicts
}

#[test]
fn preferences_for_the_izar_upgrade_epoch_are_ignored_even_after_the_first_block() {
    let key = SecretKey::new(&[7; 32]);
    let (mut tile, mut gossip, _spine, mut adapter) =
        pq_tile(&key.public_key(), SLOTS_PER_EPOCH, SLOTS_PER_EPOCH);
    Arc::make_mut(&mut tile.spec).pq_fork_epoch = 1;
    adapter.consume(|_: PeerEvent, _| {});
    let mut signed = [0u8; SIGNED_PROPOSER_PREFERENCES_PQ_SIZE];
    signed[..32].copy_from_slice(&ANCHOR_ROOT);
    signed[32..40].copy_from_slice(&(SLOTS_PER_EPOCH + 1).to_le_bytes());
    let msg = pq_gossip_msg(&tile, &mut gossip, &signed, GossipTopic::ProposerPreferences);
    tile.on_gossip(msg, &mut adapter.producers);
    assert_eq!(gossip_verdicts(&mut adapter), (0, 0));
}

#[test]
fn preferences_are_accepted_only_with_valid_signatures() {
    let key = SecretKey::new(&[7; 32]);
    let pubkey = key.public_key();
    let (mut tile, mut gossip, _spine, mut adapter) = pq_tile(&pubkey, 0, 0);
    adapter.consume(|_: PeerEvent, _| {});

    let mut signed = [0u8; SIGNED_PROPOSER_PREFERENCES_PQ_SIZE];
    signed[..32].copy_from_slice(&ANCHOR_ROOT);
    signed[32..40].copy_from_slice(&1u64.to_le_bytes());
    let domain = domain(bls::DOMAIN_PROPOSER_PREFERENCES);
    let check = SignatureCheck::proposer_preferences(&signed, &pubkey, &domain);
    let signing_root = check.signing_root;
    for (leaf, accepted) in [(1, false), (9, true)] {
        let mut signing_root = signing_root;
        signing_root[0] ^= u8::from(!accepted);
        signed[PROPOSER_PREFERENCES_SIZE..].copy_from_slice(&key.sign(&signing_root, leaf as u32));
        let msg = pq_gossip_msg(&tile, &mut gossip, &signed, GossipTopic::ProposerPreferences);
        tile.handle_gossip(msg.ssz, msg, true, &mut adapter.producers);

        assert_eq!(tile.seen_proposer_preferences.contains(1, &ANCHOR_ROOT), accepted);
        let verdicts = gossip_verdicts(&mut adapter);
        assert_eq!(verdicts, if accepted { (1, 0) } else { (0, 1) });
    }
}

/// `validator`'s vote for `block_root`, with the anchor as its target, signed
/// at the attestation leaf of `leaf_epoch`, and its subnet.
fn signed_attestation(
    tile: &BeaconStateTile,
    key: &SecretKey,
    validator: u32,
    leaf_epoch: Epoch,
    block_root: B256,
) -> ([u8; SINGLE_ATT_PQ_SIZE], u64) {
    let (att_slot, committee, _, _) = find_committee_for(tile, validator);
    let mut buf = [0u8; SINGLE_ATT_PQ_SIZE];
    buf[..8].copy_from_slice(&(committee as u64).to_le_bytes());
    buf[8..16].copy_from_slice(&u64::from(validator).to_le_bytes());
    buf[16..24].copy_from_slice(&att_slot.to_le_bytes());
    buf[32..64].copy_from_slice(&block_root);
    buf[112..144].copy_from_slice(&ANCHOR_ROOT);
    let signing_root = bls::compute_signing_root(
        &hash_attestation_data(&buf[16..144]),
        &domain(bls::DOMAIN_BEACON_ATTESTER),
    );
    let leaf = leaf_epoch;
    buf[144..].copy_from_slice(&key.sign(&signing_root, leaf as u32));

    let view = tile.state.read_view(tile.canonical_state_id());
    let mut indices = Vec::new();
    let shuffling = stf::EpochShuffling::from_state(&view, 0, &mut indices);
    let subnet = compute_subnet_for_attestation(
        ForkName::Pq,
        shuffling.committees_per_slot as u64,
        att_slot,
        committee as u64,
    );
    (buf, subnet)
}

#[test]
fn batched_votes_accept_different_leaves() {
    let key = SecretKey::new(&[7; 32]);
    let pubkey = key.public_key();
    let (mut tile, mut gossip, _spine, mut adapter) = pq_tile(&pubkey, 0, SLOTS_PER_EPOCH - 1);
    adapter.consume(|_: PeerEvent, _| {});
    let root = tile.head_block_root();
    assert_eq!(root, ANCHOR_ROOT);

    for (validator, leaf_epoch) in [(0, 0), (1, 1)] {
        let (bytes, subnet) = signed_attestation(&tile, &key, validator, leaf_epoch, root);
        let topic = GossipTopic::BeaconAttestation(subnet);
        let msg = pq_gossip_msg(&tile, &mut gossip, &bytes, topic);
        tile.on_gossip(msg, &mut adapter.producers);
    }
    assert_eq!(gossip_verdicts(&mut adapter), (0, 0), "votes wait for the flush");

    tile.flush_votes(&mut adapter.producers);
    assert_eq!(gossip_verdicts(&mut adapter), (2, 0));
    assert!(tile.seen_attesters.contains(0, 0) && tile.seen_attesters.contains(0, 1));
    assert_eq!(voted_weight(&mut tile, root), 2 * MAX_EFFECTIVE_BALANCE);
}

#[test]
fn accepted_local_vote_is_announced_with_its_slot_and_block() {
    let key = SecretKey::new(&[7; 32]);
    let (mut tile, mut gossip, mut spine, mut adapter) =
        pq_tile(&key.public_key(), 0, SLOTS_PER_EPOCH - 1);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: BeaconStateEvent, _| {});
    sink.consume(|_: PqEvent, _| {});
    let root = tile.head_block_root();

    let mut local_slot = 0;
    for (validator, local) in [(0, false), (1, true)] {
        let (bytes, subnet) = signed_attestation(&tile, &key, validator, 0, root);
        let topic = GossipTopic::BeaconAttestation(subnet);
        let mut msg = pq_gossip_msg(&tile, &mut gossip, &bytes, topic);
        if local {
            msg.stream_id = LOCAL_GOSSIP_STREAM_ID;
            local_slot = SingleAttestationPqView::data(&bytes).slot();
        }
        tile.on_gossip(msg, &mut adapter.producers);
    }
    tile.flush_votes(&mut adapter.producers);

    let mut votes = Vec::new();
    sink.consume(|event: PqEvent, _| {
        if let PqEvent::Vote { slot, validator, position, committee_len, .. } = event {
            assert!(position < committee_len);
            votes.push((slot, validator));
        }
    });
    assert_eq!(votes, [(find_committee_for(&tile, 0).0, 0), (local_slot, 1)]);
    let mut announced = Vec::new();
    sink.consume(|event: BeaconStateEvent, _| {
        if let BeaconStateEvent::LocalAttestation { slot, block_root } = event {
            announced.push((slot, block_root));
        }
    });
    assert_eq!(announced, [(local_slot, root)], "only the local vote");
}

/// A vote counts against the peer that delivered it once half of its slot
/// has passed. A local vote has no peer.
#[test]
fn vote_past_half_of_its_slot_is_reported_late_for_its_peer() {
    let key = SecretKey::new(&[7; 32]);
    let slot_ms = pq_spec().slot_duration_ms();
    let late_events = |ms_into_slot: u64, local: bool| {
        let (mut tile, mut gossip, _spine, mut adapter) =
            pq_tile(&key.public_key(), 0, SLOTS_PER_EPOCH - 1);
        adapter.consume(|_: PeerEvent, _| {});
        let root = tile.head_block_root();
        let (bytes, subnet) = signed_attestation(&tile, &key, 0, 0, root);
        let slot = SingleAttestationPqView::data(&bytes).slot();
        tile.ticker.set_since_genesis_ms(slot * slot_ms + ms_into_slot);
        let mut msg =
            pq_gossip_msg(&tile, &mut gossip, &bytes, GossipTopic::BeaconAttestation(subnet));
        if local {
            msg.stream_id = LOCAL_GOSSIP_STREAM_ID;
        }
        let peer = msg.stream_id.peer();
        tile.on_gossip(msg, &mut adapter.producers);
        tile.flush_votes(&mut adapter.producers);
        let mut late = Vec::new();
        adapter.consume(|event: PeerEvent, _| {
            if let PeerEvent::LateAttestation { p2p_peer } = event {
                late.push(p2p_peer == peer);
            }
        });
        late
    };
    let half_slot = slot_ms / 2;
    assert!(late_events(half_slot, false).is_empty(), "half a slot in is still on time");
    assert_eq!(late_events(half_slot + 1, false), [true]);
    assert!(late_events(half_slot + 1, true).is_empty(), "a local vote");
}

#[test]
fn payload_attestation_is_accepted_only_with_a_valid_signature() {
    let key = SecretKey::new(&[7; 32]);
    let pubkey = key.public_key();
    let slot = SLOTS_PER_EPOCH - 1;
    let (mut tile, mut gossip, _spine, mut adapter) = pq_tile(&pubkey, slot, slot);
    adapter.consume(|_: PeerEvent, _| {});

    let mut message = [0u8; PAYLOAD_ATTESTATION_MESSAGE_PQ_SIZE];
    message[8..40].copy_from_slice(&tile.head_block_root());
    message[40..48].copy_from_slice(&slot.to_le_bytes());
    let domain = domain(bls::DOMAIN_PTC_ATTESTER);
    let check = SignatureCheck::payload_attestation_message(&message, &pubkey, &domain);
    let signing_root = check.signing_root;
    for (leaf, accepted) in [(1, false), (9, true)] {
        let mut signing_root = signing_root;
        signing_root[0] ^= u8::from(!accepted);
        message[50..].copy_from_slice(&key.sign(&signing_root, leaf as u32));
        let msg =
            pq_gossip_msg(&tile, &mut gossip, &message, GossipTopic::PayloadAttestationMessage);
        tile.on_gossip(msg, &mut adapter.producers);
        tile.flush_votes(&mut adapter.producers);
        assert_eq!(gossip_verdicts(&mut adapter), if accepted { (1, 0) } else { (0, 1) });
        assert_eq!(tile.seen_ptc.contains(slot, 0), accepted);
    }
}

#[test]
fn conflicting_pq_proposals_preserve_both_xmss_headers() {
    let key = SecretKey::new(&[7; 32]);
    let pubkey = key.public_key();
    let domain = domain(bls::DOMAIN_BEACON_PROPOSER);
    let signed = |tag: u8| {
        let mut block = vec![0; SIGNED_PQ_FIXED + 84];
        block[..4].copy_from_slice(&(SIGNED_PQ_FIXED as u32).to_le_bytes());
        block[SIGNED_PQ_FIXED..][..8].copy_from_slice(&7u64.to_le_bytes());
        block[SIGNED_PQ_FIXED + 8..][..8].copy_from_slice(&42u64.to_le_bytes());
        block[SIGNED_PQ_FIXED + 80..].copy_from_slice(&84u32.to_le_bytes());
        let root = [tag; 32];
        let check = SignatureCheck::block(&block, &pubkey, &root, &domain).unwrap();
        let signature = key.sign(&check.signing_root, tag.into());
        block[4..SIGNED_PQ_FIXED].copy_from_slice(&signature);
        SignedHeader::of_pq_block(&block, &root)
    };
    let mut proposals = DoubleProposals::default();
    assert!(!proposals.observe(signed(1), false));
    assert!(!proposals.observe(signed(1), false));
    assert!(proposals.observe(signed(2), true));
    assert!(!proposals.has_proofs(), "never publish a local conflict");
    assert!(proposals.observe(signed(2), false));
    let proof = proposals.next_proof(|index| index == 42).unwrap().try_into().unwrap();
    assert!(
        SignatureCheck::proposer_slashing(proof, &pubkey, &domain)
            .into_iter()
            .all(|check| check.verify())
    );
    assert!(proposals.is_closed(7, 42, |_| true));
}

#[test]
fn proposer_slashing_needs_both_signatures() {
    let key = SecretKey::new(&[7; 32]);
    let pubkey = key.public_key();
    let (mut tile, mut gossip, _spine, mut adapter) = pq_tile(&pubkey, 0, 0);
    adapter.consume(|_: PeerEvent, _| {});

    let mut slashing = [0u8; PROPOSER_SLASHING_PQ_SIZE];
    slashing[SIGNED_BEACON_BLOCK_HEADER_PQ_SIZE + 16] = 1;
    let checks =
        SignatureCheck::proposer_slashing(&slashing, &pubkey, &domain(bls::DOMAIN_BEACON_PROPOSER));
    let [first, second] = [0, 1].map(|i| key.sign(&checks[i].signing_root, i as u32));

    for (second, accepted) in [(first, false), (second, true)] {
        slashing[BEACON_BLOCK_HEADER_SIZE..][..XMSS_SIGNATURE_SIZE].copy_from_slice(&first);
        slashing[SIGNED_BEACON_BLOCK_HEADER_PQ_SIZE + BEACON_BLOCK_HEADER_SIZE..]
            .copy_from_slice(&second);
        let msg = pq_gossip_msg(&tile, &mut gossip, &slashing, GossipTopic::ProposerSlashing);
        tile.handle_gossip(msg.ssz, msg, true, &mut adapter.producers);
        assert_eq!(gossip_verdicts(&mut adapter), if accepted { (1, 0) } else { (0, 1) });
        assert_eq!(tile.seen_proposer_slashings.contains(0), accepted);
    }

    let mut selection = Selection::default();
    tile.slashing_pool.select(
        &tile.spec,
        &tile.state.read_view(tile.canonical_state_id()),
        &mut selection,
    );
    assert_eq!(selection.proposer_slashings(), slashing, "pooled for a block");
}

/// A canonical PQ envelope, its signature zeroed.
fn unsigned_self_built_envelope(slot: Slot, block_root: B256) -> Vec<u8> {
    let requests_start = EXECUTION_PAYLOAD_ENVELOPE_MIN + EXECUTION_PAYLOAD_FIXED_GLOAS;
    let mut signed =
        vec![0; SIGNED_PQ_FIXED + requests_start + EMPTY_EXECUTION_REQUESTS_HEZE.len()];
    signed[..4].copy_from_slice(&(SIGNED_PQ_FIXED as u32).to_le_bytes());
    let message = &mut signed[SIGNED_PQ_FIXED..];
    message[..4].copy_from_slice(&(EXECUTION_PAYLOAD_ENVELOPE_MIN as u32).to_le_bytes());
    message[4..8].copy_from_slice(&(requests_start as u32).to_le_bytes());
    message[8..16].copy_from_slice(&BUILDER_INDEX_SELF_BUILD.to_le_bytes());
    message[16..48].copy_from_slice(&block_root);
    message[48..80].copy_from_slice(&ANCHOR_ROOT);
    let payload = &mut message[EXECUTION_PAYLOAD_ENVELOPE_MIN..requests_start];
    for pos in [436, 504, 508, 528] {
        payload[pos..][..4].copy_from_slice(&(EXECUTION_PAYLOAD_FIXED_GLOAS as u32).to_le_bytes());
    }
    payload[532..540].copy_from_slice(&slot.to_le_bytes());
    message[requests_start..].copy_from_slice(&EMPTY_EXECUTION_REQUESTS_HEZE);
    signed
}

fn live_spec() -> SpecConfig {
    SpecConfig { heze_fork_epoch: 1, pq_fork_epoch: 5, ..pq_spec() }
}

#[test]
fn heze_head_ignores_preferences_and_rejects_pre_fork_pq_payload_votes() {
    let spec = live_spec();
    let start = spec.pq_fork_epoch * SLOTS_PER_EPOCH;
    let (mut tile, mut gossip, _rpc, _spine, mut adapter) =
        tile_with_producers_on(start, BeaconState::empty_test(0), spec);
    seed_tile(&mut tile, VALIDATORS, start - 1);
    adapter.consume(|_: PeerEvent, _| {});
    let mut signed = [0u8; SIGNED_PROPOSER_PREFERENCES_PQ_SIZE];
    signed[..32].copy_from_slice(&ANCHOR_ROOT);
    signed[32..40].copy_from_slice(&start.to_le_bytes());
    let mut msg = gossip_msg(&mut gossip, &signed, GossipTopic::ProposerPreferences);
    msg.domain = GossipDomain::new(tile.spec.fork_digest_at(5, &[0; 32]), ForkName::Pq);
    tile.on_gossip(msg, &mut adapter.producers);
    assert_eq!(gossip_verdicts(&mut adapter), (0, 0));
    assert!(!tile.seen_proposer_preferences.contains(start, &ANCHOR_ROOT));
    let mut message = [0; PAYLOAD_ATTESTATION_MESSAGE_PQ_SIZE];
    message[40..48].copy_from_slice(&(start - 1).to_le_bytes());
    assert!(matches!(tile.prepare_pq_ptc(&message), Err(Feedback::Reject { .. })));

    let envelope = empty_signed_envelope_pq(start, [4; 32]);
    let mut msg = gossip_msg(&mut gossip, &envelope, GossipTopic::ExecutionPayload);
    msg.domain = GossipDomain::new(tile.spec.fork_digest_at(4, &[0; 32]), ForkName::Heze);
    tile.on_gossip(msg, &mut adapter.producers);
    assert_eq!(gossip_verdicts(&mut adapter), (0, 1));
}

#[test]
fn first_izar_block_precheck_and_orphan_share_the_parent_upgrade() {
    use silver_beacon_state_data::ValidatorPqRegistration;

    let spec = live_spec();
    let start = spec.pq_fork_epoch * SLOTS_PER_EPOCH;
    let (mut tile, _gp, _rpc, _spine, _adapter) =
        tile_with_producers_on(start, BeaconState::empty_test(0), spec);
    let (_, seeds) = build_seed_finalized(SLOTS_PER_EPOCH as usize + 1, false);
    let epoch = EpochStateFinalized::from_state(EpochState {
        fork: Fork { current_version: tile.spec.heze_fork_version, ..Default::default() },
        finalized_checkpoint: Checkpoint { epoch: 3, root: ANCHOR_ROOT },
        ..Default::default()
    });
    let mut state = BeaconState::for_test(epoch, &seeds, start - 1);
    state.immutable.pq_fork_version = tile.spec.pq_fork_version;
    state.immutable.pq_fork_epoch = tile.spec.pq_fork_epoch;
    arm_tile_state(&mut tile, state, &seeds, start - 1);
    let mut fork = tile.state.apply_block_view(tile.last_applied);
    fork.view.adopt_gloas();
    fork.view.slot.state_mut().latest_block_header.slot = start - 1;
    fork.view.slot.state_mut().latest_block_header.state_root = [1; 32];
    // The old schedule names validator zero. Only the other validators register.
    let keys: Vec<_> = (1..=SLOTS_PER_EPOCH).map(|i| SecretKey::new(&[i as u8; 32])).collect();
    for (i, key) in keys.iter().enumerate() {
        let mut data = [0; 80];
        data[..XMSS_PUBKEY_SIZE].copy_from_slice(&key.public_key());
        fork.view.pq_registrations.validators.register(ValidatorPqRegistration::own(
            i as u64 + 1,
            data,
            32,
            3 * SLOTS_PER_EPOCH,
        ));
    }
    let parent = fork.commit();
    tile.last_applied = parent;
    tile.fork_choice.nodes[0].state_id = parent;
    assert_eq!(tile.signing_state(parent, start - 1), parent);
    // Start with an empty cache and the Heze proposer. The known-parent
    // precheck must redraw the schedule before checking the signature.
    let mut child = SynthBlock::pq(start, SynthBid::new(&[])).parent_root(ANCHOR_ROOT).into_bytes();
    let bid = SignedBlockLayout::Pq.bid(&child).unwrap();
    let parent_field = silver_common::ssz_view::ExecutionPayloadBidView::parent_block_root(bid);
    let range = child.subslice_range(parent_field).unwrap();
    child[range].copy_from_slice(&ANCHOR_ROOT);
    assert!(tile.precomputed_epochs.find(ANCHOR_ROOT, 5).is_none());
    let error = tile.parse_and_verify_block(&child, BlockSource::Rpc, false).err().unwrap();
    let PrecheckError::ProposerLookaheadMismatch { expected: proposer, got: 0, .. } = error else {
        panic!("expected the redrawn proposer, got {error:?}");
    };
    assert_ne!(proposer, 0);
    let key = &keys[proposer as usize - 1];
    let advanced = tile.precomputed_epochs.find(ANCHOR_ROOT, 5).unwrap();
    child[SIGNED_PQ_FIXED + 8..SIGNED_PQ_FIXED + 16].copy_from_slice(&proposer.to_le_bytes());
    let root = SignedBlockLayout::Pq.block_root(&child);
    let signing_root = bls::compute_signing_root(&root, &domain(bls::DOMAIN_BEACON_PROPOSER));
    child[4..SIGNED_PQ_FIXED].copy_from_slice(&key.sign(&signing_root, 2));
    let parsed = tile.parse_and_verify_block(&child, BlockSource::Rpc, false).unwrap();
    assert_eq!(parsed.parent_state_id, advanced);
    assert_eq!(parsed.header.proposer_index, proposer);
    child[4] ^= 1;
    assert!(matches!(
        tile.parse_and_verify_block(&child, BlockSource::Rpc, false),
        Err(PrecheckError::InvalidSignature { .. })
    ));
    assert_eq!(tile.proposer_on_head(start), Some(proposer));
    assert_eq!(tile.signing_state(parent, start + 1), advanced);
    assert_eq!(tile.state_at(parent, start), advanced);
    assert_eq!(tile.canonical_state_id(), parent);
    assert!(!tile.state.read_view(parent).is_pq());
    assert_eq!(
        tile.state.read_view(advanced).validator_xmss_pubkey(proposer as usize),
        Some(&key.public_key())
    );

    let mut block = SynthBlock::pq(start, SynthBid::new(&[])).parent_root([2; 32]).into_bytes();
    block[SIGNED_PQ_FIXED + 8..SIGNED_PQ_FIXED + 16].copy_from_slice(&proposer.to_le_bytes());
    let root = SignedBlockLayout::Pq.block_root(&block);
    let signing_root = bls::compute_signing_root(&root, &domain(bls::DOMAIN_BEACON_PROPOSER));
    block[4..SIGNED_PQ_FIXED].copy_from_slice(&key.sign(&signing_root, 1));
    let error = tile.parse_and_verify_block(&block, BlockSource::Rpc, false).err().unwrap();
    assert!(matches!(error, PrecheckError::ParentMissing { scheduled: true, .. }), "{error:?}");
    block[4] ^= 1;
    assert!(matches!(
        tile.parse_and_verify_block(&block, BlockSource::Rpc, false),
        Err(PrecheckError::InvalidSignature { .. })
    ));
}

#[test]
fn izar_payload_attributes_check_the_heze_commitment() {
    let spec = live_spec();
    let start = spec.pq_fork_epoch * SLOTS_PER_EPOCH;
    let (mut tile, _gp, _spine, _adapter) = pq_tile(&[7; XMSS_PUBKEY_SIZE], start, start);
    tile.spec = Arc::new(spec);
    let mut fork = tile.state.apply_block_view(tile.last_applied);
    let parent = fork.view.slot.state_mut();
    parent.latest_block_header.slot = start - 1;
    parent.latest_execution_payload_bid.slot = start - 1;
    parent.latest_execution_payload_bid.execution_requests_root = RequestsLayout::Heze.empty_root();
    tile.last_applied = fork.commit();
    let basis = PayloadBasis {
        slot: start,
        proposer: 0,
        head_root: ANCHOR_ROOT,
        safe_block_hash: [0; 32],
        finalized_block_hash: [0; 32],
        parent_block_number: None,
        timestamp: 0,
        context: PayloadContext {
            fork: ForkName::Pq,
            full_parent: true,
            head_block_hash: [0; 32],
            fee_recipient: [0; 20],
            target_gas_limit: 0,
        },
    };
    assert!(tile.payload_inputs(&basis).is_ok());
}

#[test]
fn rpc_context_tracks_the_item_across_the_upgrade() {
    let spec = live_spec();
    let start = spec.pq_fork_epoch * SLOTS_PER_EPOCH;
    let (tile, _gp, _rpc, _spine, _adapter) =
        tile_with_producers_on(start, BeaconState::empty_test(0), spec);
    let digest = |epoch| {
        tile.spec.fork_digest_at(epoch, &tile.state.state().immutable.genesis_validators_root)
    };
    let block = SynthBlock::heze(start - 1, SynthBid::new(&[])).into_bytes();
    let envelope = unsigned_self_built_envelope(start, ANCHOR_ROOT);
    let mut heze = empty_signed_envelope(start - 1, ANCHOR_ROOT);
    assert!(!tile.valid_rpc_response(GossipTopic::ExecutionPayload, digest(4), &heze));
    heze.truncate(heze.len() - RequestsLayout::Gloas.empty().len());
    heze.extend_from_slice(RequestsLayout::Heze.empty());
    for (topic, bytes, epoch, wrong) in [
        (GossipTopic::BeaconBlock, block, 4, 5),
        (GossipTopic::BeaconBlock, SynthBlock::pq(start, SynthBid::new(&[])).into_bytes(), 5, 4),
        (GossipTopic::ExecutionPayload, envelope, 5, 4),
        (GossipTopic::ExecutionPayload, heze, 4, 5),
    ] {
        assert!(tile.valid_rpc_response(topic, digest(epoch), &bytes));
        assert!(!tile.valid_rpc_response(topic, digest(wrong), &bytes));
    }
    let wrong_scheme = empty_block_at(start, 0, ANCHOR_ROOT);
    assert!(!tile.valid_rpc_response(GossipTopic::BeaconBlock, digest(5), &wrong_scheme));
    assert!(!tile.valid_rpc_response(GossipTopic::BeaconBlock, digest(4), &wrong_scheme));
}

#[test]
fn live_rpc_rejects_wrong_pq_context_before_parking() {
    let (mut tile, _gp, mut rpc, _spine, mut adapter) =
        tile_with_producers_on(1, BeaconState::empty_test(0), pq_spec());
    adapter.consume(|_: PeerEvent, _| {});
    let root = [0xBC; 32];
    let bytes = unsigned_self_built_envelope(1, root);
    let mut digest =
        tile.spec.fork_digest_at(0, &tile.state.state().immutable.genesis_validators_root);
    assert!(tile.valid_rpc_response(GossipTopic::ExecutionPayload, digest, &bytes));
    digest[0] ^= 1;
    assert!(!tile.valid_rpc_response(GossipTopic::ExecutionPayload, digest, &bytes));
    let response = RpcInbound::Response(RpcResponseInbound {
        application_id: RequestId { kind: DataKind::Envelope, origin: Origin::Live, seq: 1 }.into(),
        stream_id: TEST_STREAM_ID,
        response: RpcResponse::ExecutionPayloadEnvelope {
            fork_digest: digest,
            ssz: typed::Read::produced(tcache_write(&mut rpc, &bytes)),
        },
    });
    tile.on_rpc_inbound(response, &mut adapter.producers);
    assert!(!tile.pending_envelopes.holds(&root));
    let mut rejected = 0;
    adapter.consume(|event: PeerEvent, _| {
        if matches!(event, PeerEvent::RpcMisbehaviour {
            offence: silver_common::RpcOffence::ChunkFraming,
            ..
        }) {
            rejected += 1;
        }
    });
    assert_eq!(rejected, 1);
}

#[test]
fn an_envelope_attempt_is_measured_with_its_identity() {
    let key = SecretKey::new(&[7; 32]);
    let (mut tile, mut gossip, _spine, mut adapter) = pq_tile(&key.public_key(), 0, 1);
    adapter.subscribe_broadcast::<PqMeasurement>();
    ClObjectKind::start_measuring();
    let signed = unsigned_self_built_envelope(1, [0xB1; 32]);

    let msg = pq_gossip_msg(&tile, &mut gossip, &signed, GossipTopic::ExecutionPayload);
    tile.handle_gossip(msg.ssz, msg, true, &mut adapter.producers);

    let mut attempts = Vec::new();
    adapter.consume(|measurement: PqMeasurement, _| attempts.push(measurement));
    let [PqMeasurement::Object(attempt)] = attempts[..] else { panic!("{attempts:?}") };
    let object = attempt.object.expect("a canonical envelope");
    assert_eq!(object.kind, ClObjectKind::ExecutionPayloadEnvelope);
    assert_eq!((object.slot, object.beacon_block_root), (1, Some([0xB1; 32])));
    assert!(!attempt.local);
}

/// A PQ envelope that arrives before its block parks only once its signer's
/// XMSS signature verifies against the parent's registry.
#[test]
fn envelope_for_an_unseen_block_parks_only_with_its_signature() {
    let key = SecretKey::new(&[7; 32]);
    let pubkey = key.public_key();
    let (mut tile, mut gossip, _spine, mut adapter) = pq_tile(&pubkey, 0, 1);
    adapter.consume(|_: PeerEvent, _| {});

    let slot: Slot = 1;
    let block_root = [0xB1; 32];
    let mut signed = unsigned_self_built_envelope(slot, block_root);

    let domain = domain(bls::DOMAIN_BEACON_BUILDER);
    let check = SignatureCheck::execution_payload_envelope(&signed, &pubkey, &domain)
        .expect("a canonical PQ envelope");
    let signing_root = check.signing_root;
    for (leaf, parked) in [(12, false), (13, true)] {
        let mut signing_root = signing_root;
        signing_root[0] ^= u8::from(!parked);
        signed[4..SIGNED_PQ_FIXED].copy_from_slice(&key.sign(&signing_root, leaf as u32));
        let read =
            tile.reader.acquire_in::<routes::PayloadCaches>(tcache_write(&mut gossip, &signed));
        let feedback = tile.handle_execution_payload_envelope(
            read.into(),
            &signed,
            BlockSource::Gossip,
            &mut adapter.producers,
        );
        assert_eq!(matches!(feedback, Feedback::Reject { .. }), !parked);
        assert_eq!(tile.pending_envelopes.holds(&block_root), parked);
    }
}

mod attester_slashing;

#[test]
fn heze_registration_lookup_returns_only_requested_self_targets() {
    use silver_beacon_state_data::ValidatorPqRegistration;
    let spec = live_spec();
    let slot = 3 * SLOTS_PER_EPOCH;
    let version = spec.heze_fork_version;
    let (mut tile, _gp, _rpc, _replay, mut boundary) =
        make_tile_and_caches(slot, BeaconState::empty_test(0), spec);
    seed_tile(&mut tile, VALIDATORS, slot);
    let mut fork = tile.state.apply_block_view(tile.last_applied);
    let mut epoch = fork.epoch.roll_fresh();
    epoch.state_mut().fork.current_version = version;
    fork.epoch_idx = Some(epoch.commit());
    for registration in [
        ValidatorPqRegistration::own(1, [7; 80], 32, slot),
        ValidatorPqRegistration::consolidation(2, 1, slot),
        ValidatorPqRegistration::own(3, [9; 80], 32, slot),
    ] {
        fork.view.pq_registrations.validators.register(registration);
    }
    tile.last_applied = fork.commit();
    let ids = tcache_write(&mut boundary, &[1u64.to_le_bytes(), 2u64.to_le_bytes()].concat());
    let records = tile.validator_pq_registrations(ids).unwrap();
    let mut expected = ANCHOR_ROOT.to_vec();
    expected.extend_from_slice(&1u64.to_le_bytes());
    expected.extend_from_slice(&[7; 80]);
    assert_eq!(tile.events_producer.read_buffer(records).unwrap(), expected);
}

/// A node started from a checkpoint file at the first Izar slot, when that slot
/// is empty, anchors on the last Heze block with an Izar state. The next block
/// builds on that block's payload, so the payload must be accepted, though the
/// Izar state holds no BLS keys. On the Heze state the same payload shows that
/// it is valid. A payload that differs from the bid is still refused, and so is
/// a bad signature where the keys are known. Without a signature to check, a
/// body that doesn't hash to its block hash is refused too: otherwise a peer's
/// changed copy, once refused by the execution client, would get the right
/// copy's signature remembered as rejected.
#[test]
fn a_checkpoint_at_the_izar_switch_accepts_its_last_heze_payload() {
    use silver_beacon_state_data::ValidatorPqRegistration;
    use silver_common::{ExecutionBlockHeader, ssz_view::ExecutionPayloadEnvelopeView};

    use crate::tile::gossip::EnvelopeCheck;

    const COUNT: usize = 64;
    let spec = live_spec();
    let start = spec.pq_fork_epoch * SLOTS_PER_EPOCH;
    let slot = start - 1;
    let (mut tile, _gp, _rpc, _spine, _adapter) =
        tile_with_producers_on(start, BeaconState::empty_test(0), spec);
    let (_, seeds) = build_seed_finalized(COUNT, true);
    let cp = Checkpoint { epoch: 3, root: ANCHOR_ROOT };
    let epoch = EpochStateFinalized::from_state(EpochState {
        fork: Fork {
            previous_version: tile.spec.heze_fork_version,
            current_version: tile.spec.heze_fork_version,
            epoch: 1,
        },
        current_justified_checkpoint: cp,
        finalized_checkpoint: cp,
        ..Default::default()
    });
    let mut state = BeaconState::for_test(epoch, &seeds, slot);
    state.immutable.pq_fork_version = tile.spec.pq_fork_version;
    state.immutable.pq_fork_epoch = tile.spec.pq_fork_epoch;
    arm_tile_state(&mut tile, state, &seeds, slot);

    let mut signed = empty_signed_envelope(slot, ANCHOR_ROOT);
    signed.truncate(signed.len() - RequestsLayout::Gloas.empty().len());
    signed.extend_from_slice(RequestsLayout::Heze.empty());
    let timestamp = tile.state.state().immutable.genesis_time + slot * tile.spec.seconds_per_slot();
    let envelope = &mut signed[100..];
    envelope[8..16].copy_from_slice(&BUILDER_INDEX_SELF_BUILD.to_le_bytes());
    envelope[80 + 428..80 + 436].copy_from_slice(&timestamp.to_le_bytes());
    let block_hash = {
        let message = SignedBlockLayout::Gloas.envelope_message(&signed).unwrap();
        ExecutionBlockHeader::gloas(
            ExecutionPayloadEnvelopeView::payload(message),
            ExecutionPayloadEnvelopeView::parent_beacon_block_root(message),
            ExecutionPayloadEnvelopeView::execution_requests(message),
        )
        .unwrap()
        .hash()
    };
    signed[100 + 80 + 472..100 + 80 + 504].copy_from_slice(&block_hash);

    let mut fork = tile.state.apply_block_view(tile.last_applied);
    fork.view.adopt_gloas();
    let header = &mut fork.view.slot.state_mut().latest_block_header;
    header.slot = slot;
    header.state_root = [1; 32];
    let bid = &mut fork.view.slot.state_mut().latest_execution_payload_bid;
    bid.builder_index = BUILDER_INDEX_SELF_BUILD;
    bid.block_hash = block_hash;
    bid.execution_requests_root = RequestsLayout::Heze.empty_root();
    // Every validator has a finalized registration, so none of them exits.
    for i in 0..COUNT as u64 {
        let mut data = [0x99; 80];
        data[..8].copy_from_slice(&(i + 1).to_le_bytes());
        fork.view.pq_registrations.validators.register(ValidatorPqRegistration::own(
            i,
            data,
            32,
            3 * SLOTS_PER_EPOCH,
        ));
    }
    let heze = fork.commit();
    let izar = tile.epoch_start_state(heze, start);
    assert!(tile.state.read_view(izar).is_pq());
    // As `seed_anchor` does for a checkpoint whose latest block is ANCHOR_ROOT.
    tile.bootstrap_root = ANCHOR_ROOT;

    let view = tile.state.read_view(heze);
    let message = SignedBlockLayout::Gloas.envelope_message(&signed).unwrap();
    let domain = bls::compute_domain(
        bls::DOMAIN_BEACON_BUILDER,
        view.epoch.fork_version_at(slot / SLOTS_PER_EPOCH),
        &view.imm.genesis_validators_root,
    );
    let root =
        bls::compute_signing_root(&ExecutionPayloadEnvelopeView::hash_tree_root(message), &domain);
    let proposer = view.slot.state().latest_block_header.proposer_index as usize;
    signed[4..100]
        .copy_from_slice(&test_signing::sign(proposer % test_signing::PRIVKEY_HEX.len(), &root));
    let mut other_block_hash = signed.clone();
    other_block_hash[100 + 80 + 472] ^= 1;
    let mut bad_signature = signed.clone();
    bad_signature[4] ^= 1;
    // gas_used: the bid doesn't name it, so only the block hash catches it.
    let mut other_body = signed.clone();
    other_body[100 + 80 + 420] ^= 1;

    let mut check = |anchor, bytes: &[u8]| {
        tile.fork_choice.nodes[0].state_id = anchor;
        tile.last_applied = anchor;
        tile.validate_execution_payload_envelope(bytes)
    };
    assert!(matches!(check(heze, &signed), EnvelopeCheck::Ready { .. }), "on the Heze state");
    assert!(matches!(check(heze, &bad_signature), EnvelopeCheck::Reject));
    assert!(matches!(check(izar, &signed), EnvelopeCheck::Ready { .. }), "on the Izar state");
    assert!(matches!(check(izar, &other_block_hash), EnvelopeCheck::Reject));
    assert!(matches!(check(izar, &other_body), EnvelopeCheck::Reject), "a body off its hash");
}
