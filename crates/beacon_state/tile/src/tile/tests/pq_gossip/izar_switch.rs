//! Honest Heze messages that arrive around the first Izar slot. Peers that
//! send them must not be penalized.

use super::*;

const COUNT: usize = 256;
const F: Epoch = 5;

struct Rig {
    tile: BeaconStateTile,
    gossip: TProducer,
    rpc: TProducer,
    _spine: TestSpine,
    adapter: SpineAdapter<SilverSpine>,
}

fn sk_of(validator: u64) -> usize {
    validator as usize % test_signing::PRIVKEY_HEX.len()
}

/// A Heze head at the first slot of F-1, the clock 1 s into `wall_slot`.
/// With `izar_head`, the first Izar block is then imported on it.
fn rig(wall_slot: Slot, izar_head: bool) -> Rig {
    use silver_beacon_state_data::ValidatorPqRegistration;

    let spec = live_spec();
    let start = F * SLOTS_PER_EPOCH;
    let anchor_slot = start - SLOTS_PER_EPOCH;
    let (mut tile, gossip, rpc, spine, adapter) =
        tile_with_producers_on(wall_slot, BeaconState::empty_test(0), spec);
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
    let mut state = BeaconState::for_test(epoch, &seeds, anchor_slot);
    state.immutable.pq_fork_version = tile.spec.pq_fork_version;
    state.immutable.pq_fork_epoch = tile.spec.pq_fork_epoch;
    arm_tile_state(&mut tile, state, &seeds, anchor_slot);
    let mut fork = tile.state.apply_block_view(tile.last_applied);
    fork.view.adopt_gloas();
    fork.view.slot.state_mut().latest_block_header.slot = anchor_slot;
    fork.view.slot.state_mut().latest_block_header.state_root = [1; 32];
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
    let parent = fork.commit();
    tile.last_applied = parent;
    tile.fork_choice.nodes[0].state_id = parent;
    if izar_head {
        let izar = tile.epoch_start_state(parent, start);
        tile.fork_choice.on_tick(start);
        tile.fork_choice.on_block(BlockImport {
            slot: start,
            is_gloas: true,
            ..anchor_child([2; 32], izar)
        });
        tile.fork_choice.recompute_head();
        tile.last_applied = izar;
        assert_eq!(tile.canonical_state_id(), izar);
        assert!(tile.state.read_view(izar).is_pq());
    }
    let mut rig = Rig { tile, gossip, rpc, _spine: spine, adapter };
    rig.adapter.consume(|_: PeerEvent, _| {});
    rig
}

fn bls_domain(domain: u32, epoch: Epoch) -> B256 {
    bls::compute_domain(domain, live_spec().fork_version_at(epoch), &[0; 32])
}

impl Rig {
    fn heze_msg(&mut self, bytes: &[u8], topic: GossipTopic) -> NewGossipMsg {
        let mut msg = gossip_msg(&mut self.gossip, bytes, topic);
        msg.domain =
            GossipDomain::new(self.tile.spec.fork_digest_at(F - 1, &[0; 32]), ForkName::Heze);
        msg
    }

    /// `(relayed, rejected)` for `bytes` on the Heze `topic`.
    fn heze_gossip(&mut self, bytes: &[u8], topic: GossipTopic) -> (usize, usize) {
        let msg = self.heze_msg(bytes, topic);
        self.tile.on_gossip(msg, &mut self.adapter.producers);
        self.tile.flush_votes(&mut self.adapter.producers);
        gossip_verdicts(&mut self.adapter)
    }
}

/// A signed block of F-1 on a branch that left ours at least two blocks ago,
/// so its parent is unknown here.
fn heze_block_of_another_branch() -> Vec<u8> {
    let slot = F * SLOTS_PER_EPOCH - 1;
    let rig = rig(slot, false);
    let view = rig.tile.state.read_view(rig.tile.canonical_state_id());
    let proposer = lookahead_proposer(&view, slot).unwrap();
    let mut block = SynthBlock::heze(slot, SynthBid::new(&[])).parent_root([9; 32]).into_bytes();
    block[108..116].copy_from_slice(&proposer.to_le_bytes());
    let root = bls::compute_signing_root(
        &SignedBlockLayout::Heze.block_root(&block),
        &bls_domain(bls::DOMAIN_BEACON_PROPOSER, F - 1),
    );
    block[4..100].copy_from_slice(&test_signing::sign(sk_of(proposer), &root));
    block
}

/// The last Heze state still holds the BLS keys, so an Izar head parks the
/// block as a Heze head does, and still refuses a forged one.
#[test]
fn heze_block_of_another_branch_waits_for_its_parent() {
    let block = heze_block_of_another_branch();
    let mut forged = block.clone();
    forged[4..100].copy_from_slice(&test_signing::sign(0, &[0; 32]));
    for izar_head in [false, true] {
        let mut rig = rig(F * SLOTS_PER_EPOCH, izar_head);
        for source in [BlockSource::Gossip, BlockSource::Rpc] {
            assert!(
                matches!(
                    rig.tile.parse_and_verify_block(&block, source, false),
                    Err(PrecheckError::ParentMissing { .. })
                ),
                "izar_head {izar_head}"
            );
            assert!(matches!(
                rig.tile.parse_and_verify_block(&forged, source, false),
                Err(PrecheckError::InvalidSignature { .. })
            ));
        }
        assert_eq!(rig.heze_gossip(&block, GossipTopic::BeaconBlock).1, 0);
    }
}

#[test]
fn serving_a_heze_block_of_another_branch_is_no_offence() {
    let block = heze_block_of_another_branch();
    let mut rig = rig(F * SLOTS_PER_EPOCH, true);
    let read = tcache_write(&mut rig.rpc, &block);
    let pin = rig.tile.reader.acquire_in::<routes::PersistCaches>(read);
    rig.tile.handle_rpc_block(TEST_STREAM_ID, pin, false, &mut rig.adapter.producers);
    let mut offences = 0;
    rig.adapter.consume(|event: PeerEvent, _| {
        offences += usize::from(matches!(event, PeerEvent::RpcMisbehaviour { .. }));
    });
    assert_eq!(offences, 0);
}
