mod leaf_guard;
mod load;
mod remote_cache;
mod source;
mod tile;
mod times;
mod vrf;

use std::{
    collections::VecDeque,
    fs,
    os::unix::fs::DirBuilderExt,
    panic::{self, AssertUnwindSafe},
    path::Path,
    time::{Duration, Instant},
};

use lean_vrf::VrfKey;
use lean_xmss::{PUB_KEY_SIZE, SIG_SIZE, sign};
use silver_common::{
    Error,
    ssz_view::{XMSS_PUBKEY_SIZE, XMSS_SIGNATURE_SIZE, XMSSPubkey, padded_signing_root},
    vc_spine::{KeyWork, SignAnswer, SignRequest, SigningReport},
};

pub use self::tile::SignerTile;
use self::{
    leaf_guard::LeafGuard, load::LoadedKey, remote_cache::RemoteCache, times::SigningTimes,
    vrf::VrfSource,
};
use crate::keys::ValidatorKey;

const _: () = assert!(PUB_KEY_SIZE == XMSS_PUBKEY_SIZE && SIG_SIZE == XMSS_SIGNATURE_SIZE);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Submitted {
    Queued,
    Refused,
    /// Another signer tile's key.
    NotOurs,
}

struct SigningKey {
    loaded: LoadedKey,
    guard: LeafGuard,
    vrf: Option<VrfKey>,
}

pub struct Signer {
    /// Sorted by pubkey.
    keys: Box<[SigningKey]>,
    /// Each with when it was queued.
    signs: VecDeque<(usize, SignRequest, Option<u32>, Instant)>,
    times: SigningTimes,
}

impl Signer {
    /// Expands every key (`load`). Each key's leaf record, expanded-key cache
    /// and VRF tree live in `data_dir`; a missing leaf record is created only
    /// if `init_leaf_records`. Without `vrf_source`, RANDAO reveals are
    /// refused.
    pub fn load(
        keys: &[ValidatorKey],
        data_dir: &Path,
        remote: Option<&RemoteCache>,
        vrf_source: Option<VrfSource>,
        init_leaf_records: bool,
    ) -> Result<Self, Error> {
        // It holds the leaf records, so only its owner may write to it.
        fs::DirBuilder::new().recursive(true).mode(0o700).create(data_dir)?;
        let mut loaded = keys
            .iter()
            .map(|key| LoadedKey::load(key, data_dir, remote).map(|loaded| (loaded, key)))
            .collect::<Result<Vec<_>, _>>()?;
        loaded.sort_unstable_by_key(|(key, _)| key.pubkey);
        if let Some(twice) = loaded.windows(2).find(|pair| pair[0].0.pubkey == pair[1].0.pubkey) {
            let pubkey = hex::encode(twice[0].0.pubkey);
            return Err(Error::ConfigError(format!("key 0x{pubkey} listed twice")));
        }
        let keys: Box<[SigningKey]> = loaded
            .into_iter()
            .map(|(loaded, key)| {
                let path = data_dir.join(format!("0x{}.leaves", hex::encode(loaded.pubkey)));
                let guard = LeafGuard::open(&path, init_leaf_records, loaded.xmss.leaf_indices())
                    .map_err(|error| {
                    Error::ConfigError(format!("leaf record {}: {error}", path.display()))
                })?;
                let vrf = vrf_source
                    .as_ref()
                    .and_then(|source| source.load(&loaded.pubkey, &key.vrf_seed, data_dir));
                Ok::<_, Error>(SigningKey { loaded, guard, vrf })
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { keys, signs: VecDeque::new(), times: SigningTimes::default() })
    }

    /// Sorted.
    pub fn pubkeys(&self) -> impl ExactSizeIterator<Item = &XMSSPubkey> {
        self.keys.iter().map(|key| &key.loaded.pubkey)
    }

    /// Queues the signature or VRF proof, or refuses it at once.
    pub fn submit(&mut self, request: &SignRequest) -> Submitted {
        let Ok(key) = self.keys.binary_search_by_key(&request.pubkey, |key| key.loaded.pubkey)
        else {
            return Submitted::NotOurs;
        };
        let leaf = match request.work {
            KeyWork::Sign { signing_root } => {
                let Some(leaf) = self.keys[key].guard.reserve(request, signing_root) else {
                    self.times.answered(request, false, Duration::ZERO, Duration::ZERO);
                    return Submitted::Refused;
                };
                Some(leaf)
            }
            KeyWork::VrfProof => None,
        };
        self.signs.push_back((key, *request, leaf, Instant::now()));
        self.times.queued(self.signs.len());
        Submitted::Queued
    }

    /// What it did in the slot that ended, once the wall clock reaches `slot`.
    pub fn slot_started(&mut self, slot: u64) -> Option<SigningReport> {
        let report = self.times.slot_started(slot)?;
        Some(SigningReport { keys: self.keys.len() as u32, ..report })
    }

    pub fn work(&mut self, answered: impl FnOnce(&SignRequest, SignAnswer)) -> bool {
        if let Some((key, request, leaf, queued)) = self.signs.pop_front() {
            let started = Instant::now();
            let answer = self.sign(key, &request, leaf);
            let ok = !matches!(answer, SignAnswer::Refused);
            self.times.answered(&request, ok, started - queued, started.elapsed());
            answered(&request, answer);
            return true;
        }
        false
    }

    fn sign(&mut self, key: usize, request: &SignRequest, leaf: Option<u32>) -> SignAnswer {
        let SigningKey { loaded, guard, vrf, .. } = &mut self.keys[key];
        match request.work {
            KeyWork::Sign { signing_root } => {
                let leaf_index = leaf.expect("signing requests reserve a leaf");
                let Some(signature) = survive_panic(leaf_index, || {
                    sign(&loaded.xmss, &padded_signing_root(&signing_root), leaf_index).to_bytes()
                }) else {
                    return SignAnswer::Refused;
                };
                match guard.sync() {
                    Ok(()) => SignAnswer::Signature(signature),
                    Err(error) => {
                        silver_log::error!(%error, leaf_index, "not signed: leaf record not synced");
                        SignAnswer::Refused
                    }
                }
            }
            KeyWork::VrfProof => {
                let slot = request.slot;
                match vrf.as_ref().and_then(|tree| vrf::proof(tree, slot)) {
                    Some(proof) => SignAnswer::VrfProof(proof),
                    None => {
                        silver_log::warn!(slot, "no RANDAO reveal");
                        SignAnswer::Refused
                    }
                }
            }
        }
    }
}

fn survive_panic<T>(leaf: u32, call: impl FnOnce() -> T) -> Option<T> {
    let caught = panic::catch_unwind(AssertUnwindSafe(call));
    caught.inspect_err(|_| silver_log::error!(leaf, "leanVM panicked")).ok()
}

#[cfg(test)]
mod tests {
    use std::{os::unix::fs::PermissionsExt, path::PathBuf};

    use lean_xmss::LeanXmssExpandedSecretKey;
    use silver_beacon_state_data::xmss::SignatureCheck;
    use silver_common::vc_spine::SignPurpose;

    use super::*;

    const SLOT: u64 = 65;

    /// A key as a keystore gives it: seeds only, its pubkey derived on load.
    pub fn key(seed: u8) -> ValidatorKey {
        ValidatorKey {
            privkey: Box::new([seed; 32]),
            vrf_seed: Box::new([0x22; 32]),
            pubkey: None,
            source: PathBuf::from(format!("{seed}.json")),
        }
    }

    fn signer(seeds: &[u8], data_dir: &Path) -> Signer {
        let keys: Vec<_> = seeds.iter().map(|&seed| key(seed)).collect();
        Signer::load(&keys, data_dir, None, None, true).unwrap()
    }

    fn request(pubkey: XMSSPubkey, signing_root: [u8; 32]) -> SignRequest {
        SignRequest {
            slot: SLOT,
            purpose: SignPurpose::Attestation { validator_index: 7, committee_index: 3 },
            pubkey,
            work: KeyWork::Sign { signing_root },
        }
    }

    /// Works until `count` answers are in.
    fn answers(signer: &mut Signer, count: usize) -> Vec<(SignRequest, SignAnswer)> {
        let mut answered = Vec::new();
        while answered.len() < count {
            assert!(signer.work(|request, answer| answered.push((*request, answer))), "idle");
        }
        answered
    }

    #[test]
    fn signatures_verify_under_the_beacon_nodes_verifier() {
        let dir = tempfile::tempdir().unwrap();
        let mut signer = signer(&[1, 2], dir.path());
        let pubkeys = signer.pubkeys().copied().collect::<Vec<_>>();
        for (pubkey, root) in pubkeys.into_iter().zip([[0x5a; 32], [0x5b; 32]]) {
            assert_eq!(signer.submit(&request(pubkey, root)), Submitted::Queued);
        }
        for (request, answer) in answers(&mut signer, 2) {
            let KeyWork::Sign { signing_root } = request.work else { unreachable!() };
            let SignAnswer::Signature(signature) = answer else { panic!("signed") };
            assert!(
                SignatureCheck { public_key: &request.pubkey, signing_root, signature: &signature }
                    .verify()
            );
        }
    }

    fn sign_block(signer: &mut Signer, pubkey: XMSSPubkey) -> u32 {
        use silver_common::{
            ssz_view::{BeaconBlockBodyPqView, SIGNED_PQ_FIXED},
            test_util::{SynthBid, SynthBlock},
        };
        let block = SynthBlock::pq(SLOT, SynthBid::new(&[]));
        let body_root = BeaconBlockBodyPqView::hash_tree_root(block.body());
        let domain = [9; 32];
        let mut bytes = block.into_bytes();
        let signing_root =
            SignatureCheck::block(&bytes, &pubkey, &body_root, &domain).unwrap().signing_root;
        let request = SignRequest { purpose: SignPurpose::Block, ..request(pubkey, signing_root) };
        assert_eq!(signer.submit(&request), Submitted::Queued);
        let SignAnswer::Signature(signature) = answers(signer, 1)[0].1 else {
            panic!("block signature")
        };
        bytes[4..SIGNED_PQ_FIXED].copy_from_slice(&signature);
        assert!(SignatureCheck::block(&bytes, &pubkey, &body_root, &domain).unwrap().verify());
        u32::from_le_bytes(signature[..4].try_into().unwrap())
    }

    #[test]
    fn woof_and_legacy_aggregates_conflict_in_the_same_slot() {
        use silver_beacon_state_data::bls::DOMAIN_AGGREGATE_AND_PROOF;
        use silver_chain_spec::SpecConfig;
        use silver_common::{
            ssz_hash_pq::{hash_tree_root_aggregate_and_proof, hash_tree_root_aggregate_header},
            ssz_view::ATTESTATION_PQ_FIXED,
            vc_spine::ServedAggregate,
        };

        use crate::signing::SigningDomains;

        let dir = tempfile::tempdir().unwrap();
        let mut signer = signer(&[1], dir.path());
        let pubkey = *signer.pubkeys().next().unwrap();

        let mut aggregate = vec![0; ATTESTATION_PQ_FIXED + 1];
        aggregate[..4].copy_from_slice(&(ATTESTATION_PQ_FIXED as u32).to_le_bytes());
        aggregate[4..12].copy_from_slice(&SLOT.to_le_bytes());
        aggregate[132] = 1;
        aggregate[ATTESTATION_PQ_FIXED] = 3;
        let proof = [0x12; 64];
        let header = hash_tree_root_aggregate_header(7, &aggregate, &[0x41; 32]);
        let legacy = hash_tree_root_aggregate_and_proof(7, &aggregate, &proof);
        assert_ne!(header, [0; 32]);
        assert_ne!(legacy, [0; 32]);
        let domains = SigningDomains::new(&SpecConfig::mainnet(), [0x8d; 32]);
        let header = domains.signing_root(DOMAIN_AGGREGATE_AND_PROOF, SLOT, &header);
        let legacy = domains.signing_root(DOMAIN_AGGREGATE_AND_PROOF, SLOT, &legacy);
        let aggregate_request = |root| SignRequest {
            purpose: SignPurpose::Aggregate {
                validator_index: 7,
                served: ServedAggregate { start: 0, end: 1 },
            },
            ..request(pubkey, root)
        };
        let sign_header = aggregate_request(header);
        assert_eq!(signer.submit(&sign_header), Submitted::Queued);
        assert_eq!(signer.submit(&aggregate_request(legacy)), Submitted::Refused);
        let (_, SignAnswer::Signature(signature)) = answers(&mut signer, 1).remove(0) else {
            panic!("header signed");
        };
        assert!(
            SignatureCheck { public_key: &pubkey, signing_root: header, signature: &signature }
                .verify()
        );
    }

    #[test]
    fn pr4_validator_signs_across_a_restart() {
        use crate::{
            config::SignerConfig,
            keys::{Shard, load_keys},
        };
        let dir = tempfile::tempdir().unwrap();
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pr4");
        let stem = fixture.join("7f975911eaca7091-1-validator");
        let metadata = fs::read(stem.with_extension("bin")).unwrap();
        let (pubkey, rest) = metadata.split_first_chunk::<XMSS_PUBKEY_SIZE>().unwrap();
        let registry = [(*pubkey, rest.try_into().unwrap())];
        let id = format!("0x{}", hex::encode(pubkey));
        let key_dir = dir.path().join("keys");
        fs::create_dir_all(key_dir.join(&id)).unwrap();
        fs::copy(
            fixture.join("voting-keystore.json"),
            key_dir.join(&id).join("voting-keystore.json"),
        )
        .unwrap();
        let secret = dir.path().join(&id);
        fs::write(&secret, "G1jbh8dgE0NXOccGsmjNSSL2bcjPJyCtr9o3QmzBspI=").unwrap();
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
        let keys = load_keys(
            &SignerConfig {
                deposit_chain_id: 1,
                keystores_dir: Some(key_dir),
                secrets_dir: Some(dir.path().into()),
                ..Default::default()
            },
            Shard::WHOLE,
        )
        .unwrap();
        let remote = RemoteCache::with_registry(
            stem.with_extension("xmss").to_str().unwrap(),
            [*pubkey].into_iter(),
        )
        .unwrap();
        let source =
            VrfSource::new(&registry, Some(stem.with_extension("vrf").display().to_string()))
                .unwrap();
        let mut signer =
            Signer::load(&keys, dir.path(), Some(&remote), Some(source), true).unwrap();
        assert!(signer.keys[0].vrf.is_some());
        assert_eq!(sign_block(&mut signer, *pubkey), 32257);
        assert_eq!(signer.submit(&request(*pubkey, [3; 32])), Submitted::Queued);
        signer.keys[0].guard.sync().unwrap();
        drop(signer);
        let mut signer = Signer::load(&keys, dir.path(), Some(&remote), None, false).unwrap();
        assert_eq!(sign_block(&mut signer, *pubkey), 32259);
    }

    #[test]
    fn block_signatures_verify_after_other_duties() {
        let dir = tempfile::tempdir().unwrap();
        let mut signer = signer(&[7], dir.path());
        let pubkey = *signer.pubkeys().next().unwrap();
        for _ in 0..17 {
            assert_eq!(signer.submit(&request(pubkey, [1; 32])), Submitted::Queued);
        }
        answers(&mut signer, 17);
        assert_eq!(sign_block(&mut signer, pubkey), 18);
    }

    #[test]
    fn a_reveal_verifies_under_the_spec_rule() {
        let dir = tempfile::tempdir().unwrap();
        let keys = [key(7)];
        let pubkey = LeanXmssExpandedSecretKey::pruned(&keys[0].privkey, 0..=1023)
            .unwrap()
            .public_key()
            .to_bytes();
        let tree = VrfKey::pruned(*keys[0].vrf_seed, 0..=1023).unwrap();
        let states_path = dir.path().join("keys.vrf");
        fs::write(&states_path, [tree.root().as_slice(), &tree.cache_to_bytes()].concat()).unwrap();
        fs::write(
            states_path.with_extension("json"),
            r#"{"leanvm":"0.24","xmss_leaves":"0:1023","vrf_slots":"0:1023"}"#,
        )
        .unwrap();
        fs::write(states_path.with_extension("bin"), [pubkey, tree.root()].concat()).unwrap();
        let registry = [(pubkey, tree.root())];
        let source =
            VrfSource::new(&registry, Some(states_path.to_str().unwrap().to_owned())).unwrap();
        let mut signer = Signer::load(&keys, dir.path(), None, Some(source), true).unwrap();
        let reveal = SignRequest {
            slot: SLOT,
            purpose: SignPurpose::Randao { validator_index: 7 },
            pubkey,
            work: KeyWork::VrfProof,
        };
        assert_eq!(signer.submit(&reveal), Submitted::Queued);
        let SignAnswer::VrfProof(proof) = answers(&mut signer, 1)[0].1 else { panic!("a proof") };
        assert!(SignatureCheck::is_valid_vrf_proof(&proof, SLOT, &tree.root()));
        assert!(!SignatureCheck::is_valid_vrf_proof(&proof, SLOT + 1, &tree.root()));
        assert!(dir.path().join(format!("0x{}.vrf", hex::encode(pubkey))).exists(), "cached");
        drop(signer);

        // A restart without the published state proves from the cache.
        fs::remove_file(&states_path).unwrap();
        let source = VrfSource::new(&registry, None).unwrap();
        let mut signer = Signer::load(&keys, dir.path(), None, Some(source), false).unwrap();
        assert_eq!(signer.submit(&SignRequest { slot: SLOT + 1, ..reveal }), Submitted::Queued);
        let SignAnswer::VrfProof(proof) = answers(&mut signer, 1)[0].1 else {
            panic!("a proof from the cache")
        };
        assert!(SignatureCheck::is_valid_vrf_proof(&proof, SLOT + 1, &tree.root()));
    }

    #[test]
    fn a_used_leaf_or_unknown_key_is_refused_at_once_and_a_reveal_without_a_source() {
        let dir = tempfile::tempdir().unwrap();
        let mut signer = signer(&[3], dir.path());
        let pubkey = *signer.pubkeys().next().unwrap();

        assert_eq!(signer.submit(&request(pubkey, [1; 32])), Submitted::Queued);
        assert_eq!(signer.submit(&request(pubkey, [2; 32])), Submitted::Refused, "another root");
        assert_eq!(signer.submit(&request([0xee; XMSS_PUBKEY_SIZE], [1; 32])), Submitted::NotOurs);
        let reveal = SignRequest { work: KeyWork::VrfProof, ..request(pubkey, [1; 32]) };
        assert_eq!(
            signer.submit(&reveal),
            Submitted::Queued,
            "refused later, for want of a source"
        );
        let answered = answers(&mut signer, 2);
        assert!(matches!(answered[1], (request, SignAnswer::Refused) if request == reveal));
    }

    #[test]
    fn a_panic_costs_its_answer_only() {
        assert_eq!(survive_panic(7, || 1), Some(1));
        assert_eq!(survive_panic(7, || -> u8 { panic!("inadmissible encoding") }), None);
    }

    #[test]
    fn a_wrong_stated_pubkey_or_a_key_listed_twice_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let load = |keys: &[ValidatorKey]| Signer::load(keys, dir.path(), None, None, true);
        let mut stated_wrongly = key(4);
        stated_wrongly.pubkey = Some([0xee; size_of::<XMSSPubkey>()]);
        assert!(matches!(load(&[stated_wrongly]), Err(Error::ConfigError(_))));
        assert!(matches!(load(&[key(5), key(5)]), Err(Error::ConfigError(_))));
    }

    #[test]
    fn a_missing_data_dir_is_created() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("a/b");
        Signer::load(&[key(8)], &data_dir, None, None, true).unwrap();
        let mode = fs::metadata(&data_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        assert_eq!(fs::read_dir(&data_dir).unwrap().count(), 2, "the key's cache and leaf record");
    }

    #[test]
    fn a_key_without_a_leaf_record_needs_init() {
        let dir = tempfile::tempdir().unwrap();
        let load = |init| Signer::load(&[key(6)], dir.path(), None, None, init);
        assert!(matches!(load(false), Err(Error::ConfigError(_))));
        assert!(load(true).is_ok());
        assert!(load(false).is_ok(), "its record now exists");
    }
}
