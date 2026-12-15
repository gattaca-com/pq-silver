use blst::min_pk::SecretKey as BlsKey;
use silver_beacon_state_data::{
    BeaconState, BeaconStateOwner, Builder, EpochState, EpochStateFinalized, Fork, ValSeed,
    pq::xmss_pubkey_padded, xmss::test_signing::SecretKey as XmssKey,
};
use silver_common::{
    ssz_hash_pq::EMPTY_EXECUTION_REQUESTS_PQ_ROOT,
    ssz_view::{SIGNED_BLS_FIXED, SIGNED_PQ_FIXED},
    test_util::{SynthBid, SynthBlock, empty_signed_envelope, empty_signed_envelope_pq},
};

use super::{
    super::{fixtures::GLOAS_FORK_SLOT as SLOT, pending::Pending},
    *,
};

fn spec(pq: bool) -> SpecConfig {
    let activation = if pq { 0 } else { u64::MAX };
    SpecConfig {
        gloas_fork_epoch: 0,
        heze_fork_epoch: activation,
        pq_fork_epoch: activation,
        ..SpecConfig::reference()
    }
}

fn state(pq: bool, proposer: [u8; 48], pubkey: [u8; 48], deposit_epoch: u64) -> BeaconStateReader {
    let cfg = spec(pq);
    let current_version = if pq { cfg.pq_fork_version } else { cfg.heze_fork_version };
    let epoch = EpochStateFinalized::from_state(EpochState {
        fork: Fork { current_version, ..Default::default() },
        ..Default::default()
    });
    let mut state = BeaconState::for_test(
        epoch,
        &[ValSeed { pubkey: proposer, ..Default::default() }],
        SLOT * 3,
    );
    state.immutable.pq_fork_version = cfg.pq_fork_version;
    let mut owner = BeaconStateOwner::new(state);
    let mut fork = owner.fresh_fork_writer();
    fork.view.builders.push(Builder { pubkey, deposit_epoch, ..Default::default() });
    let id = fork.commit();
    owner.publish_state_id(id);
    owner.reader()
}

fn pair(pq: bool, builder: u64) -> (Pending, Vec<u8>, B256) {
    let cfg = spec(pq);
    let layout = SignedBlockLayout::at_slot(&cfg, SLOT);
    let (mut signed, start, requests_root) = if pq {
        (
            empty_signed_envelope_pq(SLOT, [0; 32]),
            SIGNED_PQ_FIXED,
            *EMPTY_EXECUTION_REQUESTS_PQ_ROOT,
        )
    } else {
        (empty_signed_envelope(SLOT, [0; 32]), SIGNED_BLS_FIXED, RequestsLayout::Gloas.empty_root())
    };
    let message = &mut signed[start..];
    message[8..16].copy_from_slice(&builder.to_le_bytes());
    let hash = ExecutionBlockHeader::gloas(
        Envelope::payload(message),
        &[0; 32],
        RequestsLayout::Gloas.empty(),
    )
    .unwrap()
    .hash();
    message[80 + 472..80 + 504].copy_from_slice(&hash);
    let bid = SynthBid::new(&[]).block_hash(hash).builder_index(builder);
    let mut block =
        if pq { SynthBlock::pq(SLOT, bid) } else { SynthBlock::gloas(SLOT, bid) }.into_bytes();
    let requests = ExecutionPayloadBidView::execution_requests_root(layout.bid(&block).unwrap());
    let at = requests.as_ptr() as usize - block.as_ptr() as usize;
    block[at..at + 32].copy_from_slice(&requests_root);
    message[16..48].copy_from_slice(&layout.block_root(&block));
    let mut pending = Pending::new();
    pending.seed_block(SLOT, &block, layout, 0, true);
    let root =
        if pq { Envelope::hash_tree_root_pq(message) } else { Envelope::hash_tree_root(message) };
    let domain = bls::compute_domain(DOMAIN_BEACON_BUILDER, cfg.fork_version_at(1), &[0; 32]);
    (pending, signed, bls::compute_signing_root(&root, &domain))
}

#[test]
fn xmss_checks_the_original_builder_or_self_build_proposer() {
    let proposer = XmssKey::new(&[6; 32]);
    let original = XmssKey::new(&[7; 32]);
    let reader = state(
        true,
        xmss_pubkey_padded(&proposer.public_key()),
        xmss_pubkey_padded(&original.public_key()),
        0,
    );
    for (key, builder) in [(original, 0), (proposer, BUILDER_INDEX_SELF_BUILD)] {
        let (mut pending, mut signed, root) = pair(true, builder);
        signed[4..SIGNED_PQ_FIXED].copy_from_slice(&key.sign(&root, 17));
        signed[4] ^= 1;
        assert!(!pending.add_envelope(&signed, SLOT, &spec(true), &reader));
        signed[4] ^= 1;
        assert!(pending.add_envelope(&signed, SLOT, &spec(true), &reader));
        assert!(!pending.add_envelope(&signed, SLOT, &spec(true), &reader));
    }
}

#[test]
fn reused_or_missing_builder_skips_only_the_signature() {
    for (builder, deposit_epoch) in [(0, 1), (0, 2), (1, 0)] {
        let (mut pending, mut signed, _) = pair(true, builder);
        let reader = state(true, [0; 48], [0; 48], deposit_epoch);
        for offset in [8, 48, 80, 80 + 52, 80 + 372, 80 + 412, 80 + 472, 80 + 532] {
            signed[SIGNED_PQ_FIXED + offset] ^= 1;
            assert!(!pending.add_envelope(&signed, SLOT, &spec(true), &reader), "offset {offset}");
            signed[SIGNED_PQ_FIXED + offset] ^= 1;
        }
        let mut altered_requests = signed.clone();
        altered_requests.push(1);
        assert!(!pending.add_envelope(&altered_requests, SLOT, &spec(true), &reader));
        assert!(pending.add_envelope(&signed, SLOT, &spec(true), &reader));
    }
}

#[test]
fn bls_uses_the_block_fork_until_the_state_drops_bls_keys() {
    let key = BlsKey::key_gen(&[1; 32], &[]).unwrap();
    let reader = state(false, [0; 48], key.sk_to_pk().to_bytes(), 0);
    let (mut pending, mut signed, root) = pair(false, 0);
    assert!(!pending.add_envelope(&signed, SLOT, &spec(false), &reader));
    signed[4..SIGNED_BLS_FIXED].copy_from_slice(&key.sign(&root, bls::DST, &[]).to_bytes());
    assert!(pending.add_envelope(&signed, SLOT, &spec(false), &reader));
    let (mut pending, signed, _) = pair(false, 0);
    assert!(pending.add_envelope(&signed, SLOT, &spec(false), &state(true, [0; 48], [0; 48], 0)));
}
