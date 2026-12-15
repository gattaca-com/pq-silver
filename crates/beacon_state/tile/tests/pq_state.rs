//! A PQ `BeaconState` from the spec's SSZ library (`fixtures/pq`), until
//! consensus-spec-tests ship PQ.

#[path = "support/loaded_state.rs"]
mod loaded_state;

use std::path::Path;

use loaded_state::{load_state, snappy_decode};
use silver_beacon_state::{ssz_hash::hash_tree_root_state, stf};
use silver_beacon_state_data::{BeaconState, SpecConfig, pq::KeyScheme};

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/pq/state.ssz_snappy");
const ROOT: &str = "0de80afd6f7c7c3e6ec939feb443bf8c8dd0118a2e0ad095d94ddcf949f69ebc";

/// A 64-validator PQ genesis from the spec's helpers, and its roots after each
/// of three epoch transitions (`fixtures/pq/gen_genesis_epochs.py`).
const GENESIS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/pq/genesis.ssz_snappy");
const EPOCH_ROOTS: [(u64, &str); 3] = [
    (32, "73812dc3062d0ff5767cf606fd5b3da5f42bb4d05042bc403a1e9bc1bb82cc12"),
    (64, "4997e9057a96ec275a1548ada1cf3c887f162f2caf498ea6128aa6b0346a45e1"),
    (96, "b328c17828f0a959982baf7f82edfc9473e207310e403e3356e77ee7d0ccd712"),
];

#[test]
fn state_root_matches_reference() {
    let mut state = load_state(Path::new(FIXTURE));
    assert!(state.bs.is_finalized_post_gloas());
    assert_eq!(state.bs.validators.finalized().scheme(), KeyScheme::Xmss);
    assert_eq!(state.bs.builders.finalized().scheme(), KeyScheme::Xmss);

    let state_id = state.state_id;
    let (mut view, epoch, longtail) = state.view();
    let rv =
        view.read(epoch.view_opt(state_id.epoch_idx), longtail.view_opt(state_id.longtail_idx));
    assert!(rv.is_pq());
    assert_eq!(hex::encode(hash_tree_root_state(&rv)), ROOT);
}

#[test]
fn state_encodes_back_to_its_ssz() {
    let ssz = snappy_decode(Path::new(FIXTURE));
    let state = BeaconState::decompose(&ssz, &SpecConfig::reference(), None).unwrap();
    assert_eq!(state.ssz_len(), ssz.len());
    let mut encoded = Vec::with_capacity(ssz.len());
    state.encode_ssz(&mut encoded).unwrap();
    assert!(encoded == ssz, "PQ encode round-trip mismatch");
}

/// Covers the PQ epoch steps: no sync committee rotation, and the aggregation
/// committee window and preregistration expiry after the PTC window.
#[test]
fn epoch_transitions_match_the_spec() {
    let mut state = load_state(Path::new(GENESIS));
    let cfg = SpecConfig {
        gloas_fork_epoch: 0,
        heze_fork_epoch: 0,
        pq_fork_epoch: 0,
        ..SpecConfig::reference()
    };
    let mut scratch = stf::StfScratch::new(0);
    for (slot, expected) in EPOCH_ROOTS {
        let mut fork = state.bs.fork_writer(state.state_id);
        stf::process_slots(&cfg, &mut fork, slot, &mut scratch);
        let root = hash_tree_root_state(&fork.read());
        state.state_id = fork.commit();
        assert_eq!(hex::encode(root), expected, "state root at slot {slot}");
    }
}

#[test]
fn signed_genesis_matches_the_pinned_pyspec_bytes() {
    // consensus-specs@2f2bf7128, create_signed_genesis_block(pq,
    // genesis.ssz_snappy)
    let state = load_state(Path::new(GENESIS));
    let view = state.bs.read_view(state.state_id);
    let signed = silver_beacon_state::genesis::signed_genesis_block(
        view.slot.state(),
        hash_tree_root_state(&view),
    )
    .unwrap();
    assert_eq!(
        signed,
        snappy_decode(&Path::new(GENESIS).with_file_name("genesis_block.ssz_snappy"))
    );
}
