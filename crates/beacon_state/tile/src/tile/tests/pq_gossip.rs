use silver_beacon_state_data::{
    BUILDER_INDEX_SELF_BUILD, EpochState, FinalizedValidators, Fork, HashFormat, ValidatorsGroup,
    pq::PQ_FORK_VERSION,
    xmss::{SignatureCheck, test_signing::SecretKey},
};
use silver_common::{
    ClObjectKind, ForkName, GossipDomain, compute_subnet_for_attestation,
    ssz_hash::hash_attestation_data,
    ssz_view::{
        BEACON_BLOCK_HEADER_SIZE, EXECUTION_PAYLOAD_ENVELOPE_MIN, EXECUTION_PAYLOAD_FIXED_GLOAS,
        PAYLOAD_ATTESTATION_MESSAGE_PQ_SIZE, PROPOSER_PREFERENCES_SIZE, PROPOSER_SLASHING_PQ_SIZE,
        SIGNED_BEACON_BLOCK_HEADER_PQ_SIZE, SIGNED_PQ_FIXED, SIGNED_PROPOSER_PREFERENCES_PQ_SIZE,
        SINGLE_ATT_PQ_SIZE, VRF_NODE_SIZE, XMSS_SIGNATURE_SIZE, XMSSPubkey,
    },
};
use silver_slashing::Selection;
use silver_ssz::ssz_view::SingleAttestationPqView;

use super::*;

const VALIDATORS: usize = 128;

fn pq_spec() -> SpecConfig {
    SpecConfig {
        fulu_fork_epoch: 0,
        gloas_fork_epoch: 0,
        pq_fork_epoch: 0,
        ..SpecConfig::mainnet()
    }
}

fn xmss_validator(pubkey: &XMSSPubkey) -> Vec<u8> {
    let mut record = Vec::new();
    record.extend_from_slice(pubkey);
    record.extend_from_slice(&[0; VRF_NODE_SIZE + 32]);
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
            previous_version: PQ_FORK_VERSION,
            current_version: PQ_FORK_VERSION,
            epoch: 0,
        },
        current_justified_checkpoint: checkpoint,
        finalized_checkpoint: checkpoint,
        ..Default::default()
    });
    let (_, seeds) = build_seed_finalized(VALIDATORS, false);
    let mut state = BeaconState::for_test(epoch_base, &seeds, slot);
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
    bls::compute_domain(domain_type, PQ_FORK_VERSION, &[0; 32])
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
    let bottom = key.bottom_tree(0);
    for (leaf, accepted) in [(1, false), (9, true)] {
        let mut signing_root = signing_root;
        signing_root[0] ^= u8::from(!accepted);
        signed[PROPOSER_PREFERENCES_SIZE..].copy_from_slice(&key.sign(
            &bottom,
            &signing_root,
            leaf as u32,
        ));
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
    let bottom = key.bottom_tree((leaf >> 16) as u32);
    buf[144..].copy_from_slice(&key.sign(&bottom, &signing_root, leaf as u32));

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
    let (mut tile, mut gossip, _spine, mut adapter) = pq_tile(&pubkey, 0, 31);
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
    let (mut tile, mut gossip, mut spine, mut adapter) = pq_tile(&key.public_key(), 0, 31);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: BeaconStateEvent, _| {});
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
    let late_events = |ms_into_slot: u64, local: bool| {
        let (mut tile, mut gossip, _spine, mut adapter) = pq_tile(&key.public_key(), 0, 31);
        adapter.consume(|_: PeerEvent, _| {});
        let root = tile.head_block_root();
        let (bytes, subnet) = signed_attestation(&tile, &key, 0, 0, root);
        let slot = SingleAttestationPqView::data(&bytes).slot();
        tile.ticker.set_since_genesis_ms(slot * 12_000 + ms_into_slot);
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
    assert!(late_events(6_000, false).is_empty(), "half a slot in is still on time");
    assert_eq!(late_events(6_001, false), [true]);
    assert!(late_events(6_001, true).is_empty(), "a local vote");
}

#[test]
fn payload_attestation_is_accepted_only_with_a_valid_signature() {
    let key = SecretKey::new(&[7; 32]);
    let pubkey = key.public_key();
    let slot = 31;
    let (mut tile, mut gossip, _spine, mut adapter) = pq_tile(&pubkey, slot, slot);
    adapter.consume(|_: PeerEvent, _| {});

    let mut message = [0u8; PAYLOAD_ATTESTATION_MESSAGE_PQ_SIZE];
    message[8..40].copy_from_slice(&tile.head_block_root());
    message[40..48].copy_from_slice(&slot.to_le_bytes());
    let domain = domain(bls::DOMAIN_PTC_ATTESTER);
    let check = SignatureCheck::payload_attestation_message(&message, &pubkey, &domain);
    let signing_root = check.signing_root;
    let bottom = key.bottom_tree(0);
    for (leaf, accepted) in [(1, false), (9, true)] {
        let mut signing_root = signing_root;
        signing_root[0] ^= u8::from(!accepted);
        message[50..].copy_from_slice(&key.sign(&bottom, &signing_root, leaf as u32));
        let msg =
            pq_gossip_msg(&tile, &mut gossip, &message, GossipTopic::PayloadAttestationMessage);
        tile.on_gossip(msg, &mut adapter.producers);
        tile.flush_votes(&mut adapter.producers);
        assert_eq!(gossip_verdicts(&mut adapter), if accepted { (1, 0) } else { (0, 1) });
        assert_eq!(tile.seen_ptc.contains(slot, 0), accepted);
    }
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
    let bottom = key.bottom_tree(0);
    let [first, second] = [0, 1].map(|i| key.sign(&bottom, &checks[i].signing_root, i as u32));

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
    tile.slashing_pool.select(&tile.state.read_view(tile.canonical_state_id()), &mut selection);
    assert_eq!(selection.proposer_slashings(), slashing, "pooled for a block");
}

/// A canonical PQ envelope, its signature zeroed.
fn unsigned_self_built_envelope(slot: Slot, block_root: B256) -> Vec<u8> {
    let requests_start = EXECUTION_PAYLOAD_ENVELOPE_MIN + EXECUTION_PAYLOAD_FIXED_GLOAS;
    let mut signed = vec![0; SIGNED_PQ_FIXED + requests_start + 10 * 4];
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
    for offset in message[requests_start..].chunks_exact_mut(4) {
        offset.copy_from_slice(&40u32.to_le_bytes());
    }
    signed
}

#[test]
fn an_envelope_attempt_is_measured_with_its_identity() {
    let key = SecretKey::new(&[7; 32]);
    let (mut tile, mut gossip, _spine, mut adapter) = pq_tile(&key.public_key(), 0, 1);
    adapter.subscribe_broadcast::<PqMeasurement>();
    ClObjectKind::start_measuring();
    let signed = unsigned_self_built_envelope(1, [0xB1; 32]);

    let msg = pq_gossip_msg(&mut tile, &mut gossip, &signed, GossipTopic::ExecutionPayload);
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
    let bottom = key.bottom_tree(0);
    for (leaf, parked) in [(12, false), (13, true)] {
        let mut signing_root = signing_root;
        signing_root[0] ^= u8::from(!parked);
        signed[4..SIGNED_PQ_FIXED].copy_from_slice(&key.sign(&bottom, &signing_root, leaf as u32));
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
