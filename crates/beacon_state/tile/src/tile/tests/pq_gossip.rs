use std::collections::BTreeSet;

use silver_beacon_state_data::{
    BUILDER_INDEX_SELF_BUILD, EpochState, FinalizedValidators, Fork, HashFormat, ValidatorsGroup,
    X_COMMITTEE_COUNT_STAGE_EPOCHS,
    pq::PQ_FORK_VERSION,
    xmss::{
        LeafOffset, SignatureCheck, compute_xmss_attestation_leaf_index, compute_xmss_leaf_index,
    },
};
use silver_common::{
    ClObjectKind, ForkName, GossipDomain, PQ_KEYS_PER_MESSAGE, PqInput, PqPooled,
    ProposerPreparation, SlotSubnets, VerdictStanding, WoofAggregateInput,
    compute_subnet_for_attestation,
    ssz_hash::hash_attestation_data,
    ssz_hash_pq::hash_tree_root_aggregate_header,
    ssz_view::{
        ATTESTATION_PQ_FIXED, BEACON_BLOCK_HEADER_SIZE, EXECUTION_PAYLOAD_ENVELOPE_MIN,
        EXECUTION_PAYLOAD_FIXED_GLOAS, PAYLOAD_ATTESTATION_MESSAGE_PQ_SIZE,
        PROPOSER_PREFERENCES_SIZE, PROPOSER_SLASHING_PQ_SIZE, SIGNED_BEACON_BLOCK_HEADER_PQ_SIZE,
        SIGNED_PQ_FIXED, SIGNED_PROPOSER_PREFERENCES_PQ_SIZE, SINGLE_ATT_PQ_SIZE,
        XMSS_SIGNATURE_SIZE, XMSSPubkey,
    },
};
use silver_crypto_simd::xmss::SecretKey;
use silver_slashing::Selection;
use silver_ssz::ssz_view::{
    AttestationPqView, INDEXED_ATTESTATION_PQ_FIXED, ProvedAttestationView,
    SignedAggregateAndProofPqView, SingleAttestationPqView,
};

use super::*;
use crate::tile::leanvm_verifier::LeanVmVerifier;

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
    record.extend_from_slice(&[0; 32 + 32]);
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
    pq_tile_rotating(pubkey, slot, wall_slot, &[])
}

fn pq_tile_rotating(
    pubkey: &XMSSPubkey,
    slot: Slot,
    wall_slot: Slot,
    committee_counts: &[u64],
) -> (BeaconStateTile, TProducer, TestSpine, SpineAdapter<SilverSpine>) {
    let (mut tile, gossip, _rpc, spine, adapter) =
        tile_with_producers_on(wall_slot, BeaconState::empty_test(0), pq_spec());
    arm_pq_state(&mut tile, pubkey, slot, committee_counts);
    (tile, gossip, spine, adapter)
}

/// A PQ tile with the producer of the `PqOutput` ring it serves proofs from.
fn pq_tile_serving(
    slot: Slot,
) -> (BeaconStateTile, TProducer, TestSpine, SpineAdapter<SilverSpine>) {
    let (mut tile, producers) = make_tile_with_rings(slot, BeaconState::empty_test(0), pq_spec());
    let (spine, adapter) = spine_adapter(&tile);
    arm_pq_state(&mut tile, &SecretKey::new(&[7; 32]).public_key(), slot, &[]);
    (tile, producers.pq_output, spine, adapter)
}

fn arm_pq_state(
    tile: &mut BeaconStateTile,
    pubkey: &XMSSPubkey,
    slot: Slot,
    committee_counts: &[u64],
) {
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
    if !committee_counts.is_empty() {
        state.immutable.pq_fork_epoch = 0;
        state.immutable.x_committee_counts = committee_counts.into();
    }
    arm_tile_state(tile, state, &seeds, slot);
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

fn forwarded_votes(adapter: &mut SpineAdapter<SilverSpine>) -> usize {
    let mut votes = 0;
    adapter.consume(|input: PqInput, _| votes += matches!(input, PqInput::Vote { .. }) as usize);
    votes
}

/// One state serves three epochs, each split by its own rotation stage: in
/// its shuffling, and in the aggregation committee window as the epoch
/// transitions fill it.
#[test]
fn committees_follow_the_rotation_stage_of_their_own_epoch() {
    const COUNTS: [u64; 2] = [4, 2];
    let last_of_first_stage = X_COMMITTEE_COUNT_STAGE_EPOCHS - 1;
    let start = (last_of_first_stage - 1) * SLOTS_PER_EPOCH - 1;
    let key = SecretKey::new(&[7; 32]);
    let (mut tile, ..) = pq_tile_rotating(&key.public_key(), start, start, &COUNTS);

    let spec = pq_spec();
    let state_slot = last_of_first_stage * SLOTS_PER_EPOCH;
    let advanced = BeaconStateTile::process_slots_advance(
        &mut tile.state,
        &spec,
        &mut tile.stf_scratch,
        tile.last_applied,
        state_slot,
    );
    let view = tile.state.read_view(advanced);
    let window = view.epoch.aggregation_committee_window();

    let mut indices = Vec::new();
    for (epoch, per_slot) in
        [(last_of_first_stage - 1, 4), (last_of_first_stage, 4), (last_of_first_stage + 1, 2)]
    {
        let shuffling = stf::EpochShuffling::from_state(&view, epoch, &mut indices);
        assert_eq!(shuffling.committees_per_slot, per_slot, "epoch {epoch}");
        let slot = epoch * SLOTS_PER_EPOCH;
        let members: usize =
            (0..per_slot).map(|index| shuffling.committee(slot, index).len()).sum();
        assert_eq!(members, VALIDATORS / SLOTS_PER_EPOCH as usize, "epoch {epoch}");

        // The start state had no window, so the epoch before the state's is empty.
        if epoch >= last_of_first_stage {
            let filled = (0..)
                .take_while(|&index| window.committee(last_of_first_stage, slot, index).is_some());
            assert_eq!(filled.count(), per_slot, "window of epoch {epoch}");
        }
    }
}

#[test]
fn preferences_are_accepted_only_at_their_own_leaf() {
    let key = SecretKey::new(&[7; 32]);
    let pubkey = key.public_key();
    let (mut tile, mut gossip, _spine, mut adapter) = pq_tile(&pubkey, 0, 0);
    adapter.consume(|_: PeerEvent, _| {});

    let mut signed = [0u8; SIGNED_PROPOSER_PREFERENCES_PQ_SIZE];
    signed[..32].copy_from_slice(&ANCHOR_ROOT);
    signed[32..40].copy_from_slice(&1u64.to_le_bytes());
    let domain = domain(bls::DOMAIN_PROPOSER_PREFERENCES);
    let check = SignatureCheck::proposer_preferences(&signed, &pubkey, &domain);
    let (own_leaf, signing_root) = (check.leaf_index, check.signing_root);
    let bottom = key.bottom_tree((own_leaf >> 16) as u32);

    let proposer_leaf = compute_xmss_leaf_index(1, LeafOffset::BeaconProposer);
    for (leaf, accepted) in [(proposer_leaf, false), (own_leaf, true)] {
        signed[PROPOSER_PREFERENCES_SIZE..].copy_from_slice(&key.sign(
            &bottom,
            &signing_root,
            leaf as u32,
        ));
        let msg = pq_gossip_msg(&tile, &mut gossip, &signed, GossipTopic::ProposerPreferences);
        tile.handle_gossip(msg.ssz, msg, true, false, &mut adapter.producers);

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
    let leaf = compute_xmss_attestation_leaf_index(leaf_epoch);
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
fn batched_votes_count_only_when_signed_at_their_leaf() {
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
    assert_eq!(gossip_verdicts(&mut adapter), (1, 1));
    assert!(tile.seen_attesters.contains(0, 0) && !tile.seen_attesters.contains(0, 1));
    assert_eq!(voted_weight(&mut tile, root), MAX_EFFECTIVE_BALANCE);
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
fn payload_attestation_is_accepted_only_at_its_own_leaf() {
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
    let (own_leaf, signing_root) = (check.leaf_index, check.signing_root);
    let bottom = key.bottom_tree((own_leaf >> 16) as u32);

    let proposer_leaf = compute_xmss_leaf_index(slot, LeafOffset::BeaconProposer);
    for (leaf, accepted) in [(proposer_leaf, false), (own_leaf, true)] {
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
    let bottom = key.bottom_tree((checks[0].leaf_index >> 16) as u32);
    let [first, second] =
        checks.map(|check| key.sign(&bottom, &check.signing_root, check.leaf_index as u32));

    for (second, accepted) in [(first, false), (second, true)] {
        slashing[BEACON_BLOCK_HEADER_SIZE..][..XMSS_SIGNATURE_SIZE].copy_from_slice(&first);
        slashing[SIGNED_BEACON_BLOCK_HEADER_PQ_SIZE + BEACON_BLOCK_HEADER_SIZE..]
            .copy_from_slice(&second);
        let msg = pq_gossip_msg(&tile, &mut gossip, &slashing, GossipTopic::ProposerSlashing);
        tile.handle_gossip(msg.ssz, msg, true, false, &mut adapter.producers);
        assert_eq!(gossip_verdicts(&mut adapter), if accepted { (1, 0) } else { (0, 1) });
        assert_eq!(tile.seen_proposer_slashings.contains(0), accepted);
    }

    let mut selection = Selection::default();
    tile.slashing_pool.select(&tile.state.read_view(tile.canonical_state_id()), &mut selection);
    assert_eq!(selection.proposer_slashings(), slashing, "pooled for a block");
}

fn pq_attester_slashing(target_epoch: u64, first: &[u64], second: &[u64]) -> Vec<u8> {
    let indexed = |marker, indices: &[u64]| {
        let mut ssz = vec![0; INDEXED_ATTESTATION_PQ_FIXED];
        let end = INDEXED_ATTESTATION_PQ_FIXED + 8 * indices.len();
        ssz[..4].copy_from_slice(&(INDEXED_ATTESTATION_PQ_FIXED as u32).to_le_bytes());
        ssz[20] = marker;
        ssz[92..100].copy_from_slice(&target_epoch.to_le_bytes());
        ssz[132..136].copy_from_slice(&(end as u32).to_le_bytes());
        ssz.extend(indices.iter().flat_map(|vi| vi.to_le_bytes()));
        ssz
    };
    wrap_attester_slashing(&indexed(1, first), &indexed(2, second))
}

#[test]
fn pq_attester_slashing_rejects_an_unrepresentable_leaf() {
    let (mut tile, mut gossip, _spine, mut adapter) = pq_tile(&[0; 32], 0, 0);
    adapter.consume(|_: PeerEvent, _| {});
    tile.leanvm_verifier = LeanVmVerifier::Fixed(true);
    let slashing = pq_attester_slashing(u64::MAX, &[0], &[0]);
    let msg = pq_gossip_msg(&tile, &mut gossip, &slashing, GossipTopic::AttesterSlashing);
    tile.handle_gossip(msg.ssz, msg, true, false, &mut adapter.producers);
    assert_eq!(gossip_verdicts(&mut adapter), (0, 1));

    let head = tile.canonical_state_id();
    let mut fork = tile.state.apply_block_view(head);
    let epoch = fork.epoch.view_opt(fork.epoch_idx);
    let slashing_list = [&4u32.to_le_bytes()[..], &slashing].concat();
    assert!(matches!(
        stf::process_attester_slashings(
            &mut fork.view,
            epoch,
            &tile.spec,
            &slashing_list,
            &mut Vec::new(),
            None,
        ),
        Err(crate::error::AttesterSlashingError::AttestationLeafOverflow { .. })
    ));
}

#[test]
fn pq_attester_slashing_checks_unsorted_indices_of_unseen_offenders() {
    let (mut tile, mut gossip, _spine, mut adapter) = pq_tile(&[0; 32], 0, 0);
    adapter.consume(|_: PeerEvent, _| {});
    let slashing = pq_attester_slashing(0, &[2, 0], &[0]);
    let msg = pq_gossip_msg(&tile, &mut gossip, &slashing, GossipTopic::AttesterSlashing);
    tile.handle_gossip(msg.ssz, msg, true, false, &mut adapter.producers);
    assert_eq!(gossip_verdicts(&mut adapter), (0, 1));
    tile.seen_attester_slashed.mark(0);
    tile.handle_gossip(msg.ssz, msg, true, false, &mut adapter.producers);
    assert_eq!(gossip_verdicts(&mut adapter), (0, 0));
}

#[test]
fn pq_attester_slashing_is_pooled_after_proof_verification() {
    let (mut tile, mut gossip, _spine, mut adapter) = pq_tile(&[0; 32], 0, 0);
    adapter.consume(|_: PeerEvent, _| {});
    adapter.consume(|_: BeaconStateEvent, _| {});
    tile.slashing_pool.with_producer(adapter.producers.beacon_events);
    let mut selection = Selection::default();
    for (vi, local) in [(0, false), (1, true)] {
        let slashing = pq_attester_slashing(0, &[vi], &[vi]);
        let mut msg = pq_gossip_msg(&tile, &mut gossip, &slashing, GossipTopic::AttesterSlashing);
        if local {
            msg.stream_id = LOCAL_GOSSIP_STREAM_ID;
        }
        for valid in [false, true] {
            tile.leanvm_verifier = LeanVmVerifier::Fixed(valid);
            tile.handle_gossip(msg.ssz, msg, true, false, &mut adapter.producers);
            assert_eq!(tile.seen_attester_slashed.contains(vi as usize), valid);
            let mut pooled = Vec::new();
            adapter.consume(|event: BeaconStateEvent, _| {
                if let BeaconStateEvent::PoolChange(PoolChange::AttesterSlashingAdded {
                    ssz, ..
                }) = event
                {
                    pooled.push(ssz);
                }
            });
            assert_eq!(pooled.len(), usize::from(valid));
            if let Some(&ssz) = pooled.first() {
                assert_eq!(tile.events_producer.read_buffer(ssz).unwrap(), slashing);
            }
            let view = tile.state.read_view(tile.canonical_state_id());
            tile.slashing_pool.select(&view, &mut selection);
            assert_eq!(
                selection.attester_slashings().get(size_of::<u32>()..) == Some(slashing.as_slice()),
                valid,
            );
        }
    }
}

fn slashing_from(
    tile: &BeaconStateTile,
    gossip: &mut TProducer,
    peer: usize,
    vi: u8,
) -> NewGossipMsg {
    let slashing = pq_attester_slashing(0, &[vi.into()], &[vi.into()]);
    let mut msg = pq_gossip_msg(tile, gossip, &slashing, GossipTopic::AttesterSlashing);
    msg.stream_id = P2pStreamId::new(peer, 0, StreamProtocol::Unset, false);
    msg.msg_hash = MessageId { id: [vi; 20] };
    msg
}

fn parked_validators(tile: &mut BeaconStateTile) -> Vec<u8> {
    std::iter::from_fn(|| tile.parked_slashings.pop_front()).map(|s| s.msg.msg_hash.id[0]).collect()
}

#[test]
fn a_full_slashing_queue_drops_from_the_peer_holding_the_most() {
    let (mut tile, mut gossip, _spine, mut adapter) = pq_tile(&[0; 32], 0, 0);
    adapter.consume(|_: PeerEvent, _| {});
    let unsorted = pq_attester_slashing(0, &[2, 0], &[0]);
    let msg = pq_gossip_msg(&tile, &mut gossip, &unsorted, GossipTopic::AttesterSlashing);
    tile.on_gossip(msg, &mut adapter.producers);
    assert_eq!(gossip_verdicts(&mut adapter), (0, 1), "checked before parking");

    for vi in 0..15 {
        tile.on_gossip(slashing_from(&tile, &mut gossip, 1, vi), &mut adapter.producers);
    }
    tile.on_gossip(slashing_from(&tile, &mut gossip, 2, 15), &mut adapter.producers);
    tile.on_gossip(slashing_from(&tile, &mut gossip, 3, 16), &mut adapter.producers);
    tile.on_gossip(slashing_from(&tile, &mut gossip, 1, 17), &mut adapter.producers);

    let mut expected: Vec<u8> = (0..14).collect();
    expected.extend([15, 16]);
    assert_eq!(parked_validators(&mut tile), expected, "14 evicted, 17 refused");
    assert_eq!(gossip_verdicts(&mut adapter), (0, 0), "lost slashings are ignored");
}

#[test]
fn a_parked_slashing_is_verified_only_from_an_unmuted_peer() {
    let (mut tile, mut gossip, _spine, mut adapter) = pq_tile(&[0; 32], 0, 0);
    adapter.consume(|_: PeerEvent, _| {});
    for (peer, vi) in [(1, 0), (2, 1), (1, 2)] {
        tile.on_gossip(slashing_from(&tile, &mut gossip, peer, vi), &mut adapter.producers);
    }
    let mut verify = |tile: &mut BeaconStateTile, valid| {
        tile.leanvm_verifier = LeanVmVerifier::Fixed(valid);
        let popped = tile.verify_parked_pq_slashing(&mut adapter.producers);
        (popped, gossip_verdicts(&mut adapter))
    };

    assert_eq!(verify(&mut tile, false), (true, (0, 1)), "an invalid proof mutes peer 1");
    assert_eq!(verify(&mut tile, true), (true, (1, 0)));
    assert_eq!(verify(&mut tile, true), (true, (0, 0)), "peer 1 is muted");
    assert_eq!([0, 1, 2].map(|vi| tile.seen_attester_slashed.contains(vi)), [false, true, false]);

    tile.on_gossip(slashing_from(&tile, &mut gossip, 1, 3), &mut adapter.producers);
    assert!(tile.parked_slashings.pop_front().is_none(), "muted on arrival");
}

/// Reads and releases `bytes` of later gossip, so the reader's tail moves
/// past every unpinned entry before it.
fn read_later_gossip(tile: &mut BeaconStateTile, gossip: &mut TProducer, bytes: usize) {
    let topic = GossipTopic::VoluntaryExit;
    for _ in 0..bytes / (64 * 1024) {
        pq_gossip_msg(tile, gossip, &[0; 64 * 1024], topic);
    }
    let last = pq_gossip_msg(tile, gossip, &[0], topic);
    drop(tile.reader.acquire(last.ssz));
    tile.reader.free();
}

#[test]
fn a_parked_slashing_stays_readable_behind_later_gossip() {
    let (mut tile, mut gossip, _spine, mut adapter) = pq_tile(&[0; 32], 0, 0);
    adapter.consume(|_: PeerEvent, _| {});
    tile.leanvm_verifier = LeanVmVerifier::Fixed(true);
    tile.on_gossip(slashing_from(&tile, &mut gossip, 1, 0), &mut adapter.producers);
    read_later_gossip(&mut tile, &mut gossip, 512 * 1024);

    assert!(tile.verify_parked_pq_slashing(&mut adapter.producers));
    assert!(tile.seen_attester_slashed.contains(0));
}

#[test]
fn a_parked_slashing_dropped_by_lag_eviction_is_ignored() {
    let (mut tile, mut gossip, _spine, mut adapter) = pq_tile(&[0; 32], 0, 0);
    adapter.consume(|_: PeerEvent, _| {});
    tile.leanvm_verifier = LeanVmVerifier::Fixed(true);
    tile.on_gossip(slashing_from(&tile, &mut gossip, 1, 0), &mut adapter.producers);
    // Past 90% of the 1 MiB test ring, the reader drops the pin.
    read_later_gossip(&mut tile, &mut gossip, 960 * 1024);

    assert!(tile.verify_parked_pq_slashing(&mut adapter.producers));
    assert_eq!(gossip_verdicts(&mut adapter), (0, 0));
    assert!(!tile.seen_attester_slashed.contains(0), "lost as unreadable");
}

#[test]
fn a_parked_slashing_of_a_validator_slashed_meanwhile_is_ignored() {
    let (mut tile, mut gossip, _spine, mut adapter) = pq_tile(&[0; 32], 0, 0);
    adapter.consume(|_: PeerEvent, _| {});
    tile.leanvm_verifier = LeanVmVerifier::Fixed(true);
    tile.on_gossip(slashing_from(&tile, &mut gossip, 1, 0), &mut adapter.producers);
    slash_head(&mut tile, 0);

    assert!(tile.verify_parked_pq_slashing(&mut adapter.producers));
    assert_eq!(gossip_verdicts(&mut adapter), (0, 0), "IGNORE, not REJECT");
}

#[test]
fn the_loop_verifies_parked_slashings_unmutes_at_slot_start_and_drops_them_on_sync() {
    let (mut tile, mut gossip, _spine, mut adapter) = pq_tile(&[0; 32], 0, 0);
    tile.sync_target = SyncUpdate::Following;
    adapter.consume(|_: PeerEvent, _| {});
    tile.leanvm_verifier = LeanVmVerifier::Fixed(true);
    tile.loop_body(&mut adapter);

    tile.on_gossip(slashing_from(&tile, &mut gossip, 1, 0), &mut adapter.producers);
    tile.loop_body(&mut adapter);
    assert!(tile.seen_attester_slashed.contains(0), "verified by the loop");

    let peer = slashing_from(&tile, &mut gossip, 2, 1).stream_id;
    tile.muted_peers.mute(peer);
    let next_slot = tile.ticker.slot_start(1).as_millis_u64();
    tile.ticker.set_since_genesis_ms(next_slot + 1_000);
    tile.loop_body(&mut adapter);
    assert!(!tile.muted_peers.ignores(peer), "unmuted at slot start");

    tile.on_gossip(slashing_from(&tile, &mut gossip, 3, 2), &mut adapter.producers);
    tile.sync_target = SyncUpdate::SyncingHead { head_root: [0; 32], head_slot: 64 };
    tile.loop_body(&mut adapter);
    assert!(tile.parked_slashings.pop_front().is_none(), "dropped on sync");
    assert!(!tile.seen_attester_slashed.contains(2));
}

#[test]
fn a_local_slashing_is_verified_at_once() {
    let (mut tile, mut gossip, _spine, mut adapter) = pq_tile(&[0; 32], 0, 0);
    tile.leanvm_verifier = LeanVmVerifier::Fixed(true);
    let mut msg = slashing_from(&tile, &mut gossip, 1, 0);
    msg.stream_id = LOCAL_GOSSIP_STREAM_ID;
    tile.on_gossip(msg, &mut adapter.producers);
    assert!(tile.seen_attester_slashed.contains(0));
    assert!(tile.parked_slashings.pop_front().is_none());
}

/// A vote for a block not yet seen waits for it unrelayed, then counts in
/// fork choice and goes to the aggregator of its subnet.
#[test]
fn unknown_root_vote_is_merged_once_its_block_imports() {
    let key = SecretKey::new(&[7; 32]);
    let pubkey = key.public_key();
    let wall_slot = 31;
    let (mut tile, mut gossip, _spine, mut adapter) = pq_tile(&pubkey, 0, wall_slot);
    let now = tile.ticker.slot_start(wall_slot).as_millis_u64() + 1_000;
    tile.ticker.set_since_genesis_ms(now);
    tile.unknown_root_pq_votes.on_slot(wall_slot);
    adapter.consume(|_: PeerEvent, _| {});
    adapter.consume(|_: SyncNeed, _| {});
    adapter.consume(|_: PqInput, _| {});
    let validator = (0..VALIDATORS as u32)
        .find(|&validator| find_committee_for(&tile, validator).0 == wall_slot)
        .expect("a validator attests at the wall slot");
    let late = [0x42; 32];
    let (bytes, subnet) = signed_attestation(&tile, &key, validator, 0, late);
    let mut subscription = [0; SlotSubnets::SIZE];
    let aggregator_positions = SlotSubnets::position_bit(subnet, 0);
    SlotSubnets {
        slot: wall_slot,
        attesting: 1 << subnet,
        aggregating: 1 << subnet,
        aggregator_positions,
    }
    .encode(&mut subscription);
    tile.aggregator_subnets.record(&subscription);

    let msg = pq_gossip_msg(&tile, &mut gossip, &bytes, GossipTopic::BeaconAttestation(subnet));
    tile.on_gossip(msg, &mut adapter.producers);
    tile.flush_votes(&mut adapter.producers);
    assert_eq!(gossip_verdicts(&mut adapter), (0, 0), "held, neither relayed nor rejected");
    let buffered =
        |tile: &BeaconStateTile| tile.unknown_root_pq_votes.next_with_known_block(0, |_| true);
    assert!(buffered(&tile).is_some());
    let mut needs = Vec::new();
    adapter.consume(|need: SyncNeed, _| needs.push(need));
    assert_eq!(needs, [SyncNeed::missing_block(late, wall_slot)]);
    assert_eq!(forwarded_votes(&mut adapter), 0);

    tile.fork_choice
        .on_block(BlockImport { slot: wall_slot, ..anchor_child(late, tile.last_applied) });
    tile.promote_unknown_root_votes(&mut adapter.producers);
    let validator_count = tile.head_validator_count();
    tile.fork_choice.drain_pending_votes(validator_count, wall_slot + 1);
    assert_eq!(voted_weight(&mut tile, late), MAX_EFFECTIVE_BALANCE);
    assert!(buffered(&tile).is_none(), "promoted once");
    assert_eq!(forwarded_votes(&mut adapter), 1, "the vote goes to the aggregator");
}

/// A subscribed aggregator duty is scheduled once, with its committee as the
/// shuffling has it.
#[test]
fn a_subscribed_aggregator_duty_is_scheduled_once() {
    let key = SecretKey::new(&[7; 32]);
    let wall_slot = 30;
    let (mut tile, _gossip, _spine, mut adapter) = pq_tile(&key.public_key(), 0, wall_slot);
    let subscription = |slot: Slot| {
        let subnet = compute_subnet_for_attestation(ForkName::Pq, 1, slot, 0);
        let mut encoded = [0; SlotSubnets::SIZE];
        SlotSubnets {
            slot,
            attesting: 1 << subnet,
            aggregating: 1 << subnet,
            aggregator_positions: SlotSubnets::position_bit(subnet, 1),
        }
        .encode(&mut encoded);
        encoded
    };
    adapter.consume(|_: PqInput, _| {});
    tile.aggregator_subnets.record(&subscription(wall_slot));
    tile.aggregator_subnets.record(&subscription(wall_slot + 1));

    let mut duties = Vec::new();
    tile.schedule_aggregator_duties(wall_slot, &mut adapter.producers);
    tile.schedule_aggregator_duties(wall_slot, &mut adapter.producers);
    adapter.consume(|input: PqInput, _| {
        if let PqInput::AggregatorDuty { .. } = input {
            duties.push(input);
        }
    });
    let [
        PqInput::AggregatorDuty {
            slot, committee, due, committee_len, committees_per_slot, ..
        },
    ] = duties[..]
    else {
        panic!("one duty is due: {duties:?}")
    };
    assert_eq!((slot, committee), (wall_slot, 0));
    assert_eq!((committee_len as usize, committees_per_slot), (VALIDATORS / 32, 1));
    assert_eq!(due, tile.ticker.pq_aggregate_due(wall_slot, 1));
}

const AGGREGATE_SLOT: Slot = 2 * SLOTS_PER_EPOCH;
/// In a `SignedAggregateAndProof`: its message, the aggregate's offset, then
/// the attestation data.
const SOURCE_ROOT_AT: usize = SIGNED_PQ_FIXED + 16 + 4 + 56;

struct PqAggregate {
    signed: Vec<u8>,
    aggregator: usize,
    attesters: u64,
    block_root: B256,
}

impl PqAggregate {
    fn of_committee_zero(tile: &mut BeaconStateTile) -> Self {
        Self::of_committee(tile, 0, usize::MAX)
    }

    /// The first `votes` positions of `committee`, or all it has.
    fn of_committee(tile: &mut BeaconStateTile, committee: usize, votes: usize) -> Self {
        let stub = tile.last_applied;
        let state_id = tile.epoch_start_state(stub, AGGREGATE_SLOT);
        let view = tile.state.read_view(state_id);
        let root = ShufflingId::from_state(&view, 2).unwrap().dependent_root;
        // The anchor as an import leaves it: its header's root is its latest
        // block root.
        let anchor = {
            let mut state = tile.state.write();
            let mut slot_state = state.slot_states.roll_from(stub.slot_idx);
            slot_state.state_mut().latest_block_root = root;
            StateId { slot_idx: slot_state.commit(), ..stub }
        };
        let state_id = tile.epoch_start_state(anchor, AGGREGATE_SLOT);
        let view = tile.state.read_view(state_id);
        let checkpoint = Checkpoint { epoch: 0, root };
        tile.fork_choice = ForkChoice::init(
            checkpoint,
            checkpoint,
            0,
            root,
            ANCHOR_STATE_ROOT,
            [0; 32],
            false,
            anchor,
            VALIDATORS,
        );
        let aggregator = (0..VALIDATORS as u64)
            .find(|&validator| {
                let mut selected =
                    view.aggregators(AGGREGATE_SLOT, committee).expect("within the window");
                selected.any(|selected| selected == validator)
            })
            .expect("the committee has an aggregator");
        let mut indices = Vec::new();
        let epoch = AGGREGATE_SLOT / SLOTS_PER_EPOCH;
        let shuffling = stf::EpochShuffling::from_state(&view, epoch, &mut indices);
        let committee_len = shuffling.committee(AGGREGATE_SLOT, committee).len();

        let mut data = [0u8; 128];
        data[..8].copy_from_slice(&AGGREGATE_SLOT.to_le_bytes());
        data[16..48].copy_from_slice(&root);
        data[56..88].copy_from_slice(&ANCHOR_ROOT);
        data[88..96].copy_from_slice(&epoch.to_le_bytes());
        data[96..].copy_from_slice(&root);
        let votes = votes.min(committee_len);
        let aggregate =
            AttestationPqView::encode_one_committee(&data, committee, committee_len, 0..votes)
                .unwrap();

        let mut signed = vec![0; SIGNED_PQ_FIXED];
        signed[..4].copy_from_slice(&(SIGNED_PQ_FIXED as u32).to_le_bytes());
        signed.extend_from_slice(&aggregator.to_le_bytes());
        signed.extend_from_slice(&16u32.to_le_bytes());
        signed.extend_from_slice(&(16 + aggregate.len() as u32).to_le_bytes());
        signed.extend_from_slice(&aggregate);
        signed.extend_from_slice(b"proof");
        Self { signed, aggregator: aggregator as usize, attesters: votes as u64, block_root: root }
    }

    fn sign(&mut self, key: &SecretKey, leaf_offset: LeafOffset) {
        let pubkey = key.public_key();
        let domain = domain(bls::DOMAIN_AGGREGATE_AND_PROOF);
        let signing_root =
            SignatureCheck::aggregate_and_proof(&self.signed, &pubkey, &domain).signing_root;
        let leaf = compute_xmss_leaf_index(AGGREGATE_SLOT, leaf_offset);
        let bottom = key.bottom_tree((leaf >> 16) as u32);
        self.signed[4..SIGNED_PQ_FIXED].copy_from_slice(&key.sign(
            &bottom,
            &signing_root,
            leaf as u32,
        ));
    }
}

/// The shufflings that `pq_inputs` carries: aggregates, then committee
/// ranges of `slot` and `committee` with their members.
fn sent_shufflings(
    adapter: &mut SpineAdapter<SilverSpine>,
    slot: Slot,
    committee: u16,
) -> (Vec<(u64, PqPooled)>, Vec<(u64, Vec<u32>)>) {
    let (mut aggregates, mut ranges) = (Vec::new(), Vec::new());
    adapter.consume(|input: PqInput, _| match input {
        PqInput::Aggregate { shuffling, sample, .. } => aggregates.push((shuffling, sample.pooled)),
        PqInput::Committee { slot: at, shuffling, committee: index, len, validators, .. }
            if (at, index) == (slot, committee) =>
        {
            ranges.push((shuffling, validators[..usize::from(len)].to_vec()));
        }
        _ => {}
    });
    (aggregates, ranges)
}

fn prepare_local_proposer(tile: &mut BeaconStateTile) {
    let mut preparation = [0; ProposerPreparation::SIZE];
    ProposerPreparation { validator_index: 0, fee_recipient: [1; 20] }.encode(&mut preparation);
    tile.proposer_preparations.record(&preparation, 2);
}

/// A verified aggregate goes to the aggregator, tagged with the shuffling
/// the feed sends its committee under, while a validator here proposes.
/// Otherwise it is measured as unwanted.
#[test]
fn a_verified_aggregate_is_forwarded_only_while_a_validator_here_proposes() {
    let key = SecretKey::new(&[7; 32]);
    for local in [true, false] {
        let (mut tile, mut gossip, _spine, mut adapter) =
            pq_tile(&key.public_key(), 0, AGGREGATE_SLOT + 1);
        adapter.consume(|_: PqInput, _| {});
        adapter.subscribe_broadcast::<PqMeasurement>();
        let mut aggregate = PqAggregate::of_committee(&mut tile, 0, 1);
        aggregate.sign(&key, LeafOffset::AggregateAndProof);
        if local {
            prepare_local_proposer(&mut tile);
        }

        let signed = &aggregate.signed;
        let msg = pq_gossip_msg(&tile, &mut gossip, signed, GossipTopic::BeaconAggregateAndProof);
        tile.leanvm_verifier = LeanVmVerifier::Fixed(true);
        tile.handle_gossip(msg.ssz, msg, true, false, &mut adapter.producers);
        tile.feed_pq_tables(AGGREGATE_SLOT, &mut adapter.producers);
        let (forwarded, ranges) = sent_shufflings(&mut adapter, AGGREGATE_SLOT, 0);
        let mut measured = Vec::new();
        adapter.consume(|measurement: PqMeasurement, _| {
            if let PqMeasurement::Aggregate(sample) = measurement {
                measured.push(sample.pooled);
            }
        });

        if local {
            let fed = ranges.first().map(|&(shuffling, _)| shuffling);
            assert!(fed.is_some(), "the feed sends committee zero");
            assert!(
                matches!(forwarded[..], [(shuffling, PqPooled::NotReached)] if Some(shuffling) == fed),
                "{forwarded:?} under {fed:?}"
            );
            assert!(measured.is_empty(), "the aggregator measures it");
        } else {
            assert!(forwarded.is_empty());
            assert!(matches!(measured[..], [PqPooled::Unwanted]), "{measured:?}");
        }
    }
}

/// An aggregate of committee 1 goes under the shuffling the feed sends that
/// committee with, whose members are the committee's.
#[test]
fn an_aggregate_of_another_committee_is_forwarded_under_its_committees_shuffling() {
    const COMMITTEE: usize = 1;
    let key = SecretKey::new(&[7; 32]);
    let (mut tile, mut gossip, _spine, mut adapter) =
        pq_tile_rotating(&key.public_key(), 0, AGGREGATE_SLOT + 1, &[2]);
    adapter.consume(|_: PqInput, _| {});
    let mut aggregate = PqAggregate::of_committee(&mut tile, COMMITTEE, usize::MAX);
    aggregate.sign(&key, LeafOffset::AggregateAndProof);
    prepare_local_proposer(&mut tile);

    let signed = &aggregate.signed;
    let msg = pq_gossip_msg(&tile, &mut gossip, signed, GossipTopic::BeaconAggregateAndProof);
    tile.leanvm_verifier = LeanVmVerifier::Fixed(true);
    tile.handle_gossip(msg.ssz, msg, true, false, &mut adapter.producers);
    tile.feed_pq_tables(AGGREGATE_SLOT, &mut adapter.producers);
    let (forwarded, ranges) = sent_shufflings(&mut adapter, AGGREGATE_SLOT, COMMITTEE as u16);

    let state_id = tile.aggregate_state(AGGREGATE_SLOT);
    let view = tile.state.read_view(state_id);
    let mut indices = Vec::new();
    let shuffling = stf::EpochShuffling::from_state(&view, 2, &mut indices);
    let members = shuffling.committee(AGGREGATE_SLOT, COMMITTEE).to_vec();
    let [(fed, ref fed_members), ..] = ranges[..] else { panic!("committee 1 is fed: {ranges:?}") };
    assert_eq!(fed_members, &members);
    assert!(matches!(forwarded[..], [(shuffling, _)] if shuffling == fed), "{forwarded:?}");
}

#[test]
fn aggregate_counts_only_once_signed_and_proven() {
    let key = SecretKey::new(&[7; 32]);
    let (mut tile, mut gossip, _spine, mut adapter) =
        pq_tile(&key.public_key(), 0, AGGREGATE_SLOT + 1);
    adapter.consume(|_: PeerEvent, _| {});
    let mut aggregate = PqAggregate::of_committee_zero(&mut tile);
    let mut send = |tile: &mut BeaconStateTile, adapter: &mut SpineAdapter<_>, signed: &[u8]| {
        let msg = pq_gossip_msg(tile, &mut gossip, signed, GossipTopic::BeaconAggregateAndProof);
        tile.handle_gossip(msg.ssz, msg, true, false, &mut adapter.producers);
        gossip_verdicts(adapter)
    };

    tile.leanvm_verifier = LeanVmVerifier::Fixed(true);
    aggregate.sign(&key, LeafOffset::BeaconProposer);
    let sent = send(&mut tile, &mut adapter, &aggregate.signed);
    assert_eq!(sent, (0, 1), "signed at another duty's leaf");

    aggregate.sign(&key, LeafOffset::AggregateAndProof);
    for valid in [false, true] {
        tile.leanvm_verifier = LeanVmVerifier::Fixed(valid);
        let verdicts = send(&mut tile, &mut adapter, &aggregate.signed);
        assert_eq!(verdicts, if valid { (1, 0) } else { (0, 1) });
        assert_eq!(tile.seen_aggregators.contains(2, aggregate.aggregator), valid);
        let weight = if valid { aggregate.attesters * MAX_EFFECTIVE_BALANCE } else { 0 };
        assert_eq!(voted_weight(&mut tile, aggregate.block_root), weight);
    }
    let resent = send(&mut tile, &mut adapter, &aggregate.signed);
    assert_eq!(resent, (0, 0), "already seen");

    aggregate.signed[SOURCE_ROOT_AT] ^= 1;
    aggregate.sign(&key, LeafOffset::AggregateAndProof);
    let second = send(&mut tile, &mut adapter, &aggregate.signed);
    assert_eq!(second, (0, 0), "aggregator already seen");
}

#[test]
fn a_failed_proof_mutes_its_peer_until_the_next_slot() {
    let key = SecretKey::new(&[7; 32]);
    let (mut tile, mut gossip, _spine, mut adapter) =
        pq_tile(&key.public_key(), 0, AGGREGATE_SLOT + 1);
    adapter.consume(|_: PeerEvent, _| {});
    adapter.consume(|_: BeaconStateEvent, _| {});
    let mut aggregate = PqAggregate::of_committee_zero(&mut tile);
    aggregate.sign(&key, LeafOffset::AggregateAndProof);
    let topic = GossipTopic::BeaconAggregateAndProof;
    let mut msg = pq_gossip_msg(&tile, &mut gossip, &aggregate.signed, topic);

    let peer = msg.stream_id;
    msg.stream_id = LOCAL_GOSSIP_STREAM_ID;
    tile.leanvm_verifier = LeanVmVerifier::Fixed(false);
    tile.on_gossip(msg, &mut adapter.producers);
    let mut local = Vec::new();
    adapter.consume(|event: BeaconStateEvent, _| {
        if let BeaconStateEvent::LocalGossipVerdict { result, .. } = event {
            local.push(result);
        }
    });
    assert_eq!(local, [Err(LocalGossipFailure::Invalid)], "the proof was verified");
    assert!(!tile.muted_peers.ignores(LOCAL_GOSSIP_STREAM_ID), "local gossip is never muted");

    let mut send = |tile: &mut BeaconStateTile, msg, valid| {
        tile.leanvm_verifier = LeanVmVerifier::Fixed(valid);
        tile.on_gossip(msg, &mut adapter.producers);
        gossip_verdicts(&mut adapter)
    };

    msg.stream_id = peer;
    assert_eq!(send(&mut tile, msg, false), (0, 1));
    assert_eq!(send(&mut tile, msg, true), (0, 0), "muted: ignored unverified");

    tile.muted_peers.clear();
    assert_eq!(send(&mut tile, msg, true), (1, 0), "unmuted at slot start");
}

#[test]
fn woof_header_authenticates_the_chunks_before_the_proof_counts() {
    let key = SecretKey::new(&[7; 32]);
    let (mut tile, mut gossip, _spine, mut adapter) =
        pq_tile(&key.public_key(), 0, AGGREGATE_SLOT + 1);
    adapter.consume(|_: BeaconStateEvent, _| {});
    adapter.consume(|_: PeerEvent, _| {});
    let aggregate = PqAggregate::of_committee_zero(&mut tile);
    let attestation = SignedAggregateAndProofPqView::aggregate(&aggregate.signed);
    let proof = SignedAggregateAndProofPqView::proof(&aggregate.signed);
    let leaves: [B256; 64] = std::array::from_fn(|i| {
        // The fixture proof fits in 64 one-byte slices.
        merkle::sha256(proof.get(i..i + 1).unwrap_or_default())
    });
    let chunks_root = merkle::merkleize(&leaves);
    let aggregator_index = aggregate.aggregator as u64;
    let root = hash_tree_root_aggregate_header(aggregator_index, attestation, &chunks_root);
    let signing_root = bls::compute_signing_root(&root, &domain(bls::DOMAIN_AGGREGATE_AND_PROOF));
    let leaf = compute_xmss_leaf_index(AGGREGATE_SLOT, LeafOffset::AggregateAndProof);
    let bottom = key.bottom_tree((leaf >> 16) as u32);
    let signature = key.sign(&bottom, &signing_root, leaf as u32);
    let mut header = Vec::new();
    header.extend_from_slice(&(SIGNED_PQ_FIXED as u32).to_le_bytes());
    header.extend_from_slice(&signature);
    header.extend_from_slice(&aggregator_index.to_le_bytes());
    header.extend_from_slice(&44u32.to_le_bytes());
    header.extend_from_slice(&chunks_root);
    header.extend_from_slice(attestation);

    let mut send = |tile: &mut BeaconStateTile,
                    adapter: &mut SpineAdapter<SilverSpine>,
                    bytes: &[u8],
                    topic,
                    woof_aggregate| {
        let mut msg = pq_gossip_msg(tile, &mut gossip, bytes, topic);
        msg.stream_id = LOCAL_GOSSIP_STREAM_ID;
        msg.woof_aggregate = woof_aggregate;
        if woof_aggregate == WoofAggregateInput::None {
            msg.protobuf = None;
        }
        tile.handle_gossip(msg.ssz, msg, true, false, &mut adapter.producers);
        let mut result = None;
        adapter.consume(|event: BeaconStateEvent, _| {
            if let BeaconStateEvent::LocalGossipVerdict { result: verdict, .. } = event {
                assert!(result.replace(verdict).is_none());
            }
        });
        result.expect("one terminal validation verdict")
    };
    let mut tampered = header.clone();
    tampered[SIGNED_PQ_FIXED + 12] ^= 1;
    let mut wrong_leaf = header.clone();
    let wrong = compute_xmss_leaf_index(AGGREGATE_SLOT, LeafOffset::BeaconProposer);
    wrong_leaf[4..8].copy_from_slice(&(wrong as u32).to_le_bytes());
    for (header, expected) in [
        (&tampered, Err(LocalGossipFailure::Invalid)),
        (&wrong_leaf, Err(LocalGossipFailure::Invalid)),
        (&header, Ok(())),
    ] {
        assert_eq!(
            send(
                &mut tile,
                &mut adapter,
                header,
                GossipTopic::BeaconAggregateAndProofSegment,
                WoofAggregateInput::None,
            ),
            expected,
        );
        assert!(!tile.seen_aggregators.contains(2, aggregate.aggregator));
        assert_eq!(voted_weight(&mut tile, aggregate.block_root), 0);
    }

    let assemble = |header: &[u8]| {
        let mut out = (header.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(header);
        out.extend_from_slice(proof);
        out
    };
    let topic = GossipTopic::BeaconAggregateAndProof;
    tile.leanvm_verifier = LeanVmVerifier::Fixed(true);
    assert_eq!(
        send(&mut tile, &mut adapter, &assemble(&tampered), topic, WoofAggregateInput::Local),
        Err(LocalGossipFailure::Invalid),
        "the local submission must also authenticate its header",
    );
    let complete = assemble(&header);
    tile.leanvm_verifier = LeanVmVerifier::Fixed(false);
    assert_eq!(
        send(&mut tile, &mut adapter, &complete, topic, WoofAggregateInput::Reassembled),
        Err(LocalGossipFailure::Invalid),
        "an authenticated header does not waive proof verification",
    );
    assert_eq!(voted_weight(&mut tile, aggregate.block_root), 0);
    tile.leanvm_verifier = LeanVmVerifier::Fixed(true);
    assert_eq!(send(&mut tile, &mut adapter, &complete, topic, WoofAggregateInput::Local), Ok(()),);
    tile.leanvm_verifier = LeanVmVerifier::Fixed(false);
    assert_eq!(
        send(&mut tile, &mut adapter, &assemble(&tampered), topic, WoofAggregateInput::Local),
        Err(LocalGossipFailure::Invalid),
        "a covered submission still needs a valid header signature",
    );
    assert_eq!(
        send(&mut tile, &mut adapter, &complete, topic, WoofAggregateInput::Local),
        Ok(()),
        "a covered submission does not verify or publish the proof again",
    );
    assert_eq!(
        voted_weight(&mut tile, aggregate.block_root),
        aggregate.attesters * MAX_EFFECTIVE_BALANCE
    );
    let (relays, _) = gossip_verdicts(&mut adapter);
    assert_eq!(relays, 0, "a WOOF aggregate must not relay as legacy gossip");
}

#[test]
fn legacy_signed_partial_header_reports_a_verified_superset_before_the_proof() {
    use silver_ssz::ssz_view::{AGGREGATE_HEADER_PQ_FIXED, MAX_STARK_PROOF_SIZE};

    let key = SecretKey::new(&[7; 32]);
    let (mut tile, mut gossip, _spine, mut adapter) =
        pq_tile(&key.public_key(), 0, AGGREGATE_SLOT + 1);
    adapter.consume(|_: BeaconStateEvent, _| {});
    let mut aggregate = PqAggregate::of_committee(&mut tile, 0, 1);
    aggregate.sign(&key, LeafOffset::AggregateAndProof);
    let attestation = SignedAggregateAndProofPqView::aggregate(&aggregate.signed);
    let proof = SignedAggregateAndProofPqView::proof(&aggregate.signed);
    let proof_root =
        merkle::hash_bytelist(merkle::MerkleStack::new(MAX_STARK_PROOF_SIZE / 32), proof);
    let data_root = hash_attestation_data(AttestationPqView::data(attestation).as_bytes());
    let mut covering = AttestationPqView::aggregation_bits(attestation).to_vec();
    assert!(merkle::bitlist_len(&covering) > 1);
    covering[0] |= 0b10;
    let mut header = aggregate.signed[..SIGNED_PQ_FIXED + 8].to_vec();
    header.extend_from_slice(&(AGGREGATE_HEADER_PQ_FIXED as u32).to_le_bytes());
    header.extend_from_slice(&proof_root);
    header.extend_from_slice(attestation);

    let mut check = |tile: &mut BeaconStateTile| {
        let mut msg =
            pq_gossip_msg(tile, &mut gossip, &header, GossipTopic::BeaconAggregateAndProofSegment);
        msg.stream_id = LOCAL_GOSSIP_STREAM_ID;
        msg.protobuf = None;
        tile.handle_gossip(msg.ssz, msg, true, false, &mut adapter.producers);
        let mut actual = None;
        adapter.consume(|event: BeaconStateEvent, _| {
            if let BeaconStateEvent::LocalGossipVerdict { result, standing, .. } = event {
                assert!(actual.replace((result, standing)).is_none());
            }
        });
        actual.unwrap()
    };

    assert_eq!(check(&mut tile), (Ok(()), VerdictStanding::Final));
    tile.seen_aggregates.record(AGGREGATE_SLOT, 0, [0x77; 32], &covering);
    assert_eq!(check(&mut tile), (Ok(()), VerdictStanding::Final));
    tile.seen_aggregates.record(AGGREGATE_SLOT, 0, data_root, &covering);
    assert_eq!(check(&mut tile), (Ok(()), VerdictStanding::Seen));
    tile.set_aggregate_coverage_check(false);
    assert_eq!(check(&mut tile), (Ok(()), VerdictStanding::Final));
    assert!(!tile.seen_aggregators.contains(2, aggregate.aggregator));
}

#[test]
fn only_a_current_pq_aggregator_can_prepare_a_woof_header() {
    let key = SecretKey::new(&[7; 32]);
    let (mut tile, ..) = pq_tile(&key.public_key(), 0, AGGREGATE_SLOT);
    let aggregate = PqAggregate::of_committee_zero(&mut tile);
    let selected = aggregate.aggregator as u64;
    assert!(tile.is_woof_aggregator(AGGREGATE_SLOT, 0, selected));
    assert!(!tile.is_woof_aggregator(AGGREGATE_SLOT, 0, VALIDATORS as u64));
    assert!(!tile.is_woof_aggregator(AGGREGATE_SLOT, u64::MAX, selected));
    assert!(!tile.is_woof_aggregator(u64::MAX, 0, selected));
}

/// A canonical PQ envelope, its signature zeroed.
fn unsigned_self_built_envelope(slot: Slot, block_root: B256) -> Vec<u8> {
    let requests_start = EXECUTION_PAYLOAD_ENVELOPE_MIN + EXECUTION_PAYLOAD_FIXED_GLOAS;
    let mut signed = vec![0; SIGNED_PQ_FIXED + requests_start + 8 * 4];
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
        offset.copy_from_slice(&32u32.to_le_bytes());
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
    tile.handle_gossip(msg.ssz, msg, true, false, &mut adapter.producers);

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
    let check = SignatureCheck::execution_payload_envelope(&signed, slot, &pubkey, &domain)
        .expect("a canonical PQ envelope");
    let (leaf, signing_root) = (check.leaf_index, check.signing_root);
    let bottom = key.bottom_tree((leaf >> 16) as u32);
    let wrong_leaf = compute_xmss_leaf_index(slot, LeafOffset::BeaconProposer);
    for (leaf, parked) in [(wrong_leaf, false), (leaf, true)] {
        signed[4..SIGNED_PQ_FIXED].copy_from_slice(&key.sign(&bottom, &signing_root, leaf as u32));
        let read = tile.reader.acquire(tcache_write(&mut gossip, &signed));
        let feedback = tile.handle_execution_payload_envelope(
            read,
            &signed,
            BlockSource::Gossip,
            &mut adapter.producers,
        );
        assert_eq!(matches!(feedback, Feedback::Reject { .. }), !parked);
        assert_eq!(tile.pending_envelopes.holds(&block_root), parked);
    }
}

/// A verified vote with no aggregator duty and an optional local block target.
/// A validator registered here proposes either way.
struct GapVote {
    tile: BeaconStateTile,
    adapter: SpineAdapter<SilverSpine>,
    _gossip: TProducer,
    _spine: TestSpine,
}

impl GapVote {
    const SLOT: Slot = 31;
    /// A block that may include the votes of `SLOT`.
    const WANTS_SLOT: Slot = Self::SLOT + 2;
    const UNKNOWN_ROOT: B256 = [0x42; 32];

    fn new(block: Option<Slot>, unknown_root: bool) -> Self {
        let key = SecretKey::new(&[7; 32]);
        let (mut tile, mut gossip, spine, mut adapter) = pq_tile(&key.public_key(), 0, Self::SLOT);
        tile.unknown_root_pq_votes.on_slot(Self::SLOT);
        adapter.consume(|_: PeerEvent, _| {});
        adapter.consume(|_: SyncNeed, _| {});
        adapter.consume(|_: PqInput, _| {});
        let mut preparation = [0; ProposerPreparation::SIZE];
        ProposerPreparation { validator_index: 0, fee_recipient: [1; 20] }.encode(&mut preparation);
        tile.proposer_preparations.record(&preparation, 2);
        if let Some(block) = block {
            tile.local_proposal_slots.set(&[block]);
        }

        let validator = (0..VALIDATORS as u32)
            .find(|&validator| find_committee_for(&tile, validator).0 == Self::SLOT)
            .expect("a validator attests at the wall slot");
        let root = if unknown_root { Self::UNKNOWN_ROOT } else { tile.head_block_root() };
        let (bytes, subnet) = signed_attestation(&tile, &key, validator, 0, root);
        let msg = pq_gossip_msg(&tile, &mut gossip, &bytes, GossipTopic::BeaconAttestation(subnet));
        tile.on_gossip(msg, &mut adapter.producers);
        tile.flush_votes(&mut adapter.producers);
        Self { tile, adapter, _gossip: gossip, _spine: spine }
    }

    fn import_the_unknown_block(&mut self) {
        let tile = &mut self.tile;
        let block =
            BlockImport { slot: Self::SLOT, ..anchor_child(Self::UNKNOWN_ROOT, tile.last_applied) };
        tile.fork_choice.on_block(block);
        tile.promote_unknown_root_votes(&mut self.adapter.producers);
    }

    fn assert_buffered_attester_only(&mut self) {
        let buffer = &mut self.tile.unknown_root_pq_votes;
        let votes =
            buffer.take(buffer.next_with_known_block(0, |_| true).expect("a buffered vote"));
        assert_eq!(votes.attesters.len(), 1);
        assert!(votes.aggregated.is_empty());
    }
}

#[test]
fn a_vote_with_no_duty_is_forwarded_for_a_local_block_that_wants_its_slot() {
    let wants = Some(GapVote::WANTS_SLOT);
    assert_eq!(forwarded_votes(&mut GapVote::new(wants, false).adapter), 1);
    let no_block = forwarded_votes(&mut GapVote::new(None, false).adapter);
    assert_eq!(no_block, 0, "no local block wants the slot");
}

#[test]
fn a_buffered_vote_with_no_duty_is_forwarded_once_its_block_imports() {
    let mut gap_vote = GapVote::new(Some(GapVote::WANTS_SLOT), true);
    gap_vote.import_the_unknown_block();
    assert_eq!(forwarded_votes(&mut gap_vote.adapter), 1);
}

#[test]
fn the_buffer_keeps_no_vote_with_no_duty_without_a_block_that_can_include_it() {
    for proposal in [None, Some(GapVote::SLOT + 1)] {
        GapVote::new(proposal, true).assert_buffered_attester_only();
    }
}

/// What the Beacon API serves is the record the aggregator wrote, read
/// through the `PqProof` the tile pinned.
#[test]
fn serve_aggregate_returns_the_pinned_record() {
    let slot = 3;
    let (mut tile, mut pq_output, mut spine, mut adapter) = pq_tile_serving(slot);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: BeaconApiResponse, _| {});
    tile.consume_shared(&mut adapter);
    let key = LeafKey { slot, committee_index: 0, data_root: [4; 32] };
    let attestation =
        AttestationPqView::encode_one_committee(&[5; ATTESTATION_DATA_SIZE], 0, 4, [1, 3]).unwrap();
    let proof = b"aggregate proof";
    let read = pq_output
        .write_with(ProvedAttestationView::len(&attestation, proof), |out| {
            ProvedAttestationView::write(out, &attestation, proof)
        })
        .unwrap();
    let target = TargetKey::AggregateProof(key);
    sink.produce(PqProof { target, claims: 2, read });
    tile.consume_shared(&mut adapter);

    tile.serve_aggregate(9, slot, 0, key.data_root, None, &mut adapter.producers);

    let mut served = None;
    sink.consume(|response: BeaconApiResponse, _| {
        if let BeaconApiResponse::AggregateAttestation { request_id: 9, ssz } = response {
            served = ssz;
        }
    });
    let pin = tile.reader.acquire_strict(served.expect("a served record")).unwrap();
    let (record, _) = pin.buffer().unwrap();
    assert_eq!(ProvedAttestationView::attestation(record), attestation);
    assert_eq!(ProvedAttestationView::proof(record), proof);
}

/// The aggregator admits every vote until it learns the chain's checkpoints.
#[test]
fn the_first_loop_sends_the_head_checkpoints() {
    let (mut tile, _producers) = make_tile_with_rings(1, BeaconState::empty_test(0), pq_spec());
    let (mut spine, mut adapter) = spine_adapter(&tile);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    let sent = |sink: &mut SpineAdapter<SilverSpine>| {
        let mut heads = Vec::new();
        sink.consume(|input: PqInput, _| {
            if let PqInput::HeadCheckpoints(head) = input {
                heads.push(head);
            }
        });
        heads
    };
    sent(&mut sink);
    let anchor = ChainCheckpoints::new(&tile.state.read_view(tile.last_applied));

    tile.loop_body(&mut adapter);
    assert_eq!(sent(&mut sink), [anchor]);

    tile.loop_body(&mut adapter);
    assert_eq!(sent(&mut sink), []);
}

/// Each slot's committees go out the slot before and again at it, beside a
/// round of validator keys.
#[test]
fn the_slot_hooks_send_each_slots_committees_twice_and_cycle_the_keys() {
    let slot = 3;
    let key = SecretKey::new(&[7; 32]);
    let (mut tile, _gossip, mut spine, mut adapter) = pq_tile(&key.public_key(), slot, slot);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    let sent = |sink: &mut SpineAdapter<SilverSpine>| {
        let (mut committees, mut keys) = (BTreeSet::new(), Vec::new());
        sink.consume(|input: PqInput, _| match input {
            PqInput::Committee { slot, committee, offset, len, .. } => {
                committees.insert((slot, committee, offset, len));
            }
            PqInput::ValidatorKeys { first, len, .. } => keys.push(first..first + u32::from(len)),
            _ => {}
        });
        (committees, keys)
    };
    sent(&mut sink);
    let slots = |committees: &BTreeSet<(Slot, u16, u16, u8)>| {
        committees.iter().map(|&(slot, ..)| slot).collect::<BTreeSet<_>>()
    };
    let of_slot = |committees: &BTreeSet<(Slot, u16, u16, u8)>, at: Slot| {
        committees.iter().filter(|&&(slot, ..)| slot == at).copied().collect::<Vec<_>>()
    };

    tile.feed_pq_tables(slot, &mut adapter.producers);
    let (before, first_keys) = sent(&mut sink);
    tile.feed_pq_tables(slot + 1, &mut adapter.producers);
    let (at, second_keys) = sent(&mut sink);

    assert_eq!(slots(&before), BTreeSet::from([slot, slot + 1]));
    assert_eq!(slots(&at), BTreeSet::from([slot + 1, slot + 2]));
    assert!(!of_slot(&before, slot + 1).is_empty());
    assert_eq!(of_slot(&before, slot + 1), of_slot(&at, slot + 1), "sent before and at its slot");
    let members: u32 = before.iter().filter(|c| c.0 == slot).map(|c| u32::from(c.3)).sum();
    assert!(members > 0, "the slot's committees name its members");
    assert_eq!(first_keys.first().map(|range| range.start), Some(0));
    assert!(first_keys.windows(2).all(|pair| pair[0].end == pair[1].start), "contiguous");
    assert_eq!(first_keys.last().map(|range| range.end), Some(VALIDATORS as u32), "every key");
    assert_eq!(second_keys, [0..PQ_KEYS_PER_MESSAGE as u32], "the cycle wraps to the start");
}

/// An included attestation of two committees marks each on its own, under
/// the shuffling the feed sends those committees with.
#[test]
fn an_included_attestation_is_marked_per_committee() {
    const VOTE_SLOT: Slot = 3;
    let key = SecretKey::new(&[7; 32]);
    let (mut tile, _gossip, _spine, mut adapter) =
        pq_tile_rotating(&key.public_key(), 0, VOTE_SLOT + 2, &[2]);
    adapter.consume(|_: PqInput, _| {});
    let state_id = tile.last_applied;
    let lens: Vec<_> = {
        let view = tile.state.read_view(state_id);
        let mut indices = Vec::new();
        let shuffling = stf::EpochShuffling::from_state(&view, 0, &mut indices);
        assert_eq!(shuffling.committees_per_slot, 2);
        (0..2).map(|index| shuffling.committee(VOTE_SLOT, index).len()).collect()
    };
    // Member 1 of committee 0 and member 0 of committee 1, then the delimiter.
    let attested = [1, lens[0]];
    let mut bits = vec![0u8; (lens[0] + lens[1]) / 8 + 1];
    for bit in attested.into_iter().chain([lens[0] + lens[1]]) {
        bits[bit / 8] |= 1 << (bit % 8);
    }
    let mut attestation = Vec::from((ATTESTATION_PQ_FIXED as u32).to_le_bytes());
    let mut data = [0u8; ATTESTATION_DATA_SIZE];
    data[..8].copy_from_slice(&VOTE_SLOT.to_le_bytes());
    attestation.extend_from_slice(&data);
    let mut committee_bits = vec![0; ATTESTATION_PQ_FIXED - 4 - ATTESTATION_DATA_SIZE];
    committee_bits[0] = 0b11;
    attestation.extend_from_slice(&committee_bits);
    attestation.extend_from_slice(&bits);
    let mut attestations = Vec::from(4u32.to_le_bytes());
    attestations.extend_from_slice(&attestation);

    tile.forward_on_chain(VOTE_SLOT + 1, state_id, &attestations, &mut adapter.producers);
    tile.feed_pq_tables(VOTE_SLOT, &mut adapter.producers);
    let (mut marks, mut fed) = (Vec::new(), BTreeSet::new());
    adapter.consume(|input: PqInput, _| match input {
        PqInput::OnChain { slot, shuffling, committee, bits } => {
            let set = (0..8 * bits.len()).filter(|&bit| bits[bit / 8] >> (bit % 8) & 1 == 1);
            marks.push((slot, shuffling, committee, set.collect::<Vec<_>>()));
        }
        PqInput::Committee { slot: VOTE_SLOT, shuffling, .. } => {
            fed.insert(shuffling);
        }
        _ => {}
    });

    let [shuffling] = fed.into_iter().collect::<Vec<_>>()[..] else { panic!("one shuffling") };
    assert_eq!(marks, [(VOTE_SLOT, shuffling, 0, vec![1]), (VOTE_SLOT, shuffling, 1, vec![0])]);
}
