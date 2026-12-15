use std::{fs, ops::RangeInclusive, path::PathBuf, thread, time::Instant};

use lean_xmss::{LeanXmssExpandedSecretKey, LeanXmssPublicKey, PUB_KEY_SIZE, SIG_SIZE};
use silver_beacon_state::{ssz_hash::hash_tree_root_state, stf::EpochShuffling};
use silver_beacon_state_data::{
    B256, BeaconState, BeaconStateOwner, Checkpoint, SLOTS_PER_EPOCH, Slot, SpecConfig,
    bls::DOMAIN_BEACON_ATTESTER, hash_tree_root_block_header,
};
use silver_common::{
    ssz_hash::{
        compute_signing_root, domain_from_fork_data, hash_attestation_data,
        hash_tree_root_fork_data,
    },
    ssz_view::{ATTESTATION_DATA_SIZE, XMSSPubkey, XMSSSignature},
    xmss::attestation_leaf,
};
use silver_config::Network;

use super::{
    fixture::{PqFixture, SignedVote, SlotVotes},
    pq_state_ssz::PqStateSsz,
};

const _: () =
    assert!(PUB_KEY_SIZE == size_of::<XMSSPubkey>() && SIG_SIZE == size_of::<XMSSSignature>());

/// A synthetic fixture from a devnet's genesis: the registry repeated up to
/// `validators`, one committee per slot, and a key of its own for every member
/// of a replayed slot's committee. Other validators keep repeated genesis keys;
/// their votes are never sent.
pub struct SynthPlan {
    pub metadata: PathBuf,
    pub out: PathBuf,
    pub validators: usize,
    pub slots: RangeInclusive<Slot>,
    pub threads: usize,
}

/// One vote to sign: the member, the slot's signing root and the leaf.
struct Signer {
    validator: u32,
    signing_root: B256,
    leaf: u32,
}

impl SynthPlan {
    pub fn run(&self) -> Result<(), String> {
        let epoch = self.slots.start() / SLOTS_PER_EPOCH;
        if self.slots.end() / SLOTS_PER_EPOCH != epoch {
            return Err("replayed slots must share one epoch".into());
        }
        let config = self.one_committee_config()?;
        let spec = self.spec_of(&config)?;
        let genesis = fs::read(self.metadata.join("genesis.ssz")).map_err(|e| e.to_string())?;
        let mut state = PqStateSsz::new(genesis);
        state.grow(self.validators);

        // The anchor block covers the state root, so keys go in before signing.
        let members: Vec<u32> = Anchor::of(state.bytes(), &spec, &self.slots)
            .committees
            .into_iter()
            .flatten()
            .collect();
        let started = Instant::now();
        let pubkeys =
            parallel_map(&members, self.threads, |&validator| key(validator).1.to_bytes());
        for (&validator, pubkey) in members.iter().zip(&pubkeys) {
            state.set_pubkey(validator as usize, pubkey);
        }
        let anchor = Anchor::of(state.bytes(), &spec, &self.slots);
        let domain = domain_from_fork_data(
            DOMAIN_BEACON_ATTESTER,
            &hash_tree_root_fork_data(spec.fork_version_at(epoch), &anchor.genesis_validators_root),
        );
        let leaf = attestation_leaf(epoch).expect("an attestation leaf");
        let datas: Vec<_> = self.slots.clone().map(|slot| anchor.attestation_data(slot)).collect();
        let signers: Vec<_> = (datas.iter().zip(&anchor.committees))
            .flat_map(|(data, committee)| {
                let signing_root = compute_signing_root(&hash_attestation_data(data), &domain);
                committee.iter().map(move |&validator| Signer { validator, signing_root, leaf })
            })
            .collect();
        let signed = parallel_map(&signers, self.threads, Signer::sign);
        silver_log::info!(keys = signed.len(), secs = started.elapsed().as_secs(), "keys signed");
        anchor.check(&members, &signers, &signed)?;

        let mut signed = signed.into_iter();
        let slots: Vec<_> = (self.slots.clone().zip(datas).zip(&anchor.committees))
            .map(|((slot, data), committee)| SlotVotes {
                slot,
                data,
                votes: committee
                    .iter()
                    .map(|&validator| SignedVote { validator, signature: signed.next().unwrap() })
                    .collect(),
            })
            .collect();
        PqFixture::write(&self.out, &config, state.bytes(), &slots).map_err(|e| e.to_string())
    }

    fn one_committee_config(&self) -> Result<String, String> {
        const KEY: &str = "X_MAX_COMMITTEE_COUNT_PER_SLOT:";
        let path = self.metadata.join("config.yaml");
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let lines = text.lines().filter(|line| !line.starts_with(KEY));
        Ok(lines.chain([&*format!("{KEY} 1")]).collect::<Vec<_>>().join("\n") + "\n")
    }

    fn spec_of(&self, config: &str) -> Result<SpecConfig, String> {
        fs::create_dir_all(&self.out).map_err(|e| e.to_string())?;
        fs::write(self.out.join("config.yaml"), config).map_err(|e| e.to_string())?;
        Network::Devnet(self.out.clone()).spec().map_err(|e| e.to_string())
    }
}

/// One key per validator, the same on every run: real key generation takes
/// about 0.3 core-seconds, and its first signature 0.3 more.
fn key(validator: u32) -> (LeanXmssExpandedSecretKey, LeanXmssPublicKey) {
    let mut seed = [0x5a; lean_xmss::SECRET_KEY_LEN];
    seed[..4].copy_from_slice(&validator.to_le_bytes());
    lean_xmss::key_gen(&seed)
}

impl Signer {
    fn sign(&self) -> XMSSSignature {
        lean_xmss::sign(&key(self.validator).0, &self.signing_root, self.leaf).to_bytes()
    }
}

fn parallel_map<T: Sync, R: Send>(
    items: &[T],
    threads: usize,
    f: impl Fn(&T) -> R + Sync,
) -> Vec<R> {
    let mut out: Vec<Option<R>> = items.iter().map(|_| None).collect();
    let chunk = items.len().div_ceil(threads.max(1)).max(1);
    thread::scope(|scope| {
        for (items, out) in items.chunks(chunk).zip(out.chunks_mut(chunk)) {
            let f = &f;
            scope.spawn(move || items.iter().zip(out).for_each(|(item, out)| *out = Some(f(item))));
        }
    });
    out.into_iter().map(|done| done.expect("every item mapped")).collect()
}

/// What every vote of the replayed slots names, read off the anchor state as
/// the beacon tile reads it.
struct Anchor {
    genesis_validators_root: B256,
    block_root: B256,
    source: Checkpoint,
    epoch: u64,
    committees: Vec<Vec<u32>>,
    pubkeys: Vec<XMSSPubkey>,
}

impl Anchor {
    fn of(ssz: &[u8], spec: &SpecConfig, slots: &RangeInclusive<Slot>) -> Self {
        let state = BeaconState::from_checkpoint(ssz, spec, &[]).expect("decompose the fixture");
        let mut owner = BeaconStateOwner::new(state);
        let mut writer = owner.fresh_fork_writer();
        let view = writer.read();
        let mut header = view.slot.state().latest_block_header;
        if header.state_root == [0; 32] {
            header.state_root = hash_tree_root_state(&view);
        }
        let epoch = slots.start() / SLOTS_PER_EPOCH;
        let mut shuffled = Vec::new();
        let shuffling = EpochShuffling::from_state(&view, epoch, &mut shuffled);
        assert_eq!(shuffling.committees_per_slot, 1, "the spec must force one committee per slot");
        let committees: Vec<Vec<u32>> =
            slots.clone().map(|slot| shuffling.committee(slot, 0).to_vec()).collect();
        let pubkeys = committees
            .iter()
            .flatten()
            .map(|&validator| *view.validator_xmss_pubkey(validator as usize).unwrap())
            .collect();
        Self {
            genesis_validators_root: view.imm.genesis_validators_root,
            block_root: hash_tree_root_block_header(&header),
            source: view.epoch.state().current_justified_checkpoint,
            epoch,
            committees,
            pubkeys,
        }
    }

    /// Head is the anchor block, target the epoch's checkpoint: the anchor
    /// block too, since no block follows it.
    fn attestation_data(&self, slot: Slot) -> [u8; ATTESTATION_DATA_SIZE] {
        let mut data = [0; ATTESTATION_DATA_SIZE];
        data[..8].copy_from_slice(&slot.to_le_bytes());
        data[16..48].copy_from_slice(&self.block_root);
        data[48..56].copy_from_slice(&self.source.epoch.to_le_bytes());
        data[56..88].copy_from_slice(&self.source.root);
        data[88..96].copy_from_slice(&self.epoch.to_le_bytes());
        data[96..128].copy_from_slice(&self.block_root);
        data
    }

    /// Every member holds a key of its own, which verifies its signature.
    fn check(
        &self,
        members: &[u32],
        signers: &[Signer],
        signatures: &[XMSSSignature],
    ) -> Result<(), String> {
        if !self.committees.iter().flatten().eq(members) {
            return Err("setting keys moved the committees".into());
        }
        let mut distinct = self.pubkeys.clone();
        distinct.sort_unstable();
        distinct.dedup();
        if distinct.len() != members.len() {
            return Err(format!("{} distinct keys for {} voters", distinct.len(), members.len()));
        }
        for ((signer, signature), pubkey) in signers.iter().zip(signatures).zip(&self.pubkeys) {
            let leaf = signer.leaf.into();
            if !silver_crypto_simd::xmss::verify(pubkey, leaf, &signer.signing_root, signature) {
                return Err(format!("validator {} does not verify", signer.validator));
            }
        }
        Ok(())
    }
}
