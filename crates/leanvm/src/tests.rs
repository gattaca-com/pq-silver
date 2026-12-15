//! The ignored proof and merge test takes its prover cores from
//! `LEANVM_TEST_CORES`, a comma-separated list of CPU IDs such as `0,1,2,3`.

use std::{
    collections::HashSet,
    time::{Duration, Instant},
};

use flux::{spine::SpineAdapter, tile::Tile};
use shimvm::{
    AggregateClaims, AggregateProof, Limits, ProveError,
    lean_sphincs::{self, LeanSphincsPublicKey},
    lean_xmss::{self, LeanXmssPublicKey},
};
use silver_beacon_state_data::{Slot, SpecConfig};
use silver_common::{
    Nanos, PqInput, PqProof, RefusalCode, SilverSpine, TCache, TCacheId, TCacheProducer,
    TCacheTable, TProducer, TReadMode, TargetKey,
    leanvm::{Claim, MAX_PROOF_CLAIMS, MAX_PROOFS, MAX_STARK_PROOF_SIZE, SignedClaim, claim},
    ssz_view::ProvedAttestationView,
    test_util::{ShmemDir, TestReader},
    ticker::SlotTicker,
};

use super::{
    Aggregation, LOG_INV_RATE, LeanVmTile, MergeInputs, MergePolicy, ProverConfig, check_limits,
    decode_claim, merge_proof, prove, refusal_code, start_prover,
};
use crate::pq_aggregation::test_util::{aggregate_inputs, attestation_in};

const SLOT: Slot = 40;
const RING: usize = 1 << 22;

struct Injector;
impl Tile<SilverSpine> for Injector {
    fn loop_body(&mut self, _: &mut SpineAdapter<SilverSpine>) {}
}

struct Rig {
    _base: ShmemDir,
    _spine: Box<SilverSpine>,
    tile: LeanVmTile,
    adapter: SpineAdapter<SilverSpine>,
    injector: SpineAdapter<SilverSpine>,
    inputs: TProducer,
    served: TestReader,
    ticker: SlotTicker,
}

impl Rig {
    /// No prover cores, and a frozen clock 1 s into `SLOT`.
    fn new(policy: MergePolicy) -> Self {
        let base = ShmemDir::new().unwrap();
        let mut spine = Box::new(SilverSpine::new_with_base_dir(base.path(), None));
        let inputs = TCache::producer(TCacheId::PqInput, RING);
        let output = TCache::producer(TCacheId::PqOutput, RING);
        let served =
            TestReader::single(output.cache_ref(), "test_served", TReadMode::Sliding).unwrap();
        let refs = [inputs.cache_ref(), output.cache_ref()];
        let spec = SpecConfig { pq_fork_epoch: 1, ..SpecConfig::mainnet() };
        let mut ticker = SlotTicker::new(0, &spec, Duration::from_secs(4));
        ticker.set_since_genesis_ms(SLOT * 12_000 + 1_000);
        let tcaches = TCacheTable::from_iter(refs);
        let config = ProverConfig::default();
        let mut tile = LeanVmTile::new(Vec::new(), config, tcaches, output, ticker.clone(), policy);
        let mut adapter = SpineAdapter::connect_tile(&tile, &mut *spine);
        tile.on_attach(&mut adapter);
        let mut injector = SpineAdapter::connect_tile(&Injector, &mut *spine);
        injector.consume(|_: PqProof, _| {});
        assert!(tile.try_init(&mut adapter));
        Self { _base: base, _spine: spine, tile, adapter, injector, inputs, served, ticker }
    }

    fn crank(&mut self) {
        self.inputs.loop_start();
        self.tile.loop_body(&mut self.adapter);
    }

    fn at(&mut self, time: Nanos) {
        self.ticker.set_since_genesis_ms(time.as_millis_u64());
        self.tile.set_ticker(self.ticker.clone());
    }

    fn proofs(&mut self) -> Vec<(TargetKey, Vec<u8>)> {
        let mut proofs = Vec::new();
        self.injector.consume(|proof: PqProof, _| proofs.push(proof));
        (proofs.into_iter())
            .map(|proof| {
                let pin = self.served.acquire(proof.read);
                (proof.target, pin.buffer().unwrap().0.to_vec())
            })
            .collect()
    }
}

#[test]
fn wait_sources_wakes_the_tile_for_the_next_pass() {
    let mut rig = Rig::new(MergePolicy::reserve_top_up());
    let fds = &mut Vec::new();
    assert!(rig.tile.wait_sources(fds).is_none(), "nothing to do");
    rig.tile.aggregator.on_prover_ready(true);
    assert!(rig.tile.wait_sources(fds).unwrap() <= Instant::now(), "a marked pass runs at once");
    rig.crank();
    assert!(rig.tile.wait_sources(fds).is_none());

    let output = &mut rig.tile.output.producer;
    for chunk in [4096, 16] {
        while output.write_with(chunk, |_| {}).is_some() {}
    }
    rig.injector.produce(PqInput::LocalProposal { slot: SLOT + 2, is_gloas: false });
    let attestation = attestation_in(SLOT, 0, 0..1);
    let inputs = aggregate_inputs(&mut rig.inputs, &attestation, &[0], &[1], [2; 32], b"child");
    inputs.into_iter().for_each(|input| rig.injector.produce(input));
    rig.crank();
    let hold = rig.tile.aggregator.next_pass().expect("the seed waits for room in PqOutput");
    let until_hold = Duration::from(hold - rig.ticker.since_genesis());
    let before = Instant::now();
    let wake = rig.tile.wait_sources(fds).unwrap();
    assert!(wake >= before + until_hold && wake <= Instant::now() + until_hold);
}

#[test]
fn without_a_prover_a_bare_block_proof_is_seeded_and_published() {
    let mut rig = Rig::new(MergePolicy::default());
    let block = SLOT + 2;
    rig.injector.produce(PqInput::LocalProposal { slot: block, is_gloas: false });
    let attestation = attestation_in(SLOT, 0, 0..1);
    let inputs = aggregate_inputs(&mut rig.inputs, &attestation, &[0], &[1], [2; 32], b"child");
    inputs.into_iter().for_each(|input| rig.injector.produce(input));
    rig.crank();
    let gate = rig.ticker.slot_start(block - 1) + Nanos::from_millis(3_999);
    rig.at(gate);
    rig.crank();
    let [(target, record)] = &rig.proofs()[..] else { panic!("one block proof") };
    assert_eq!(*target, TargetKey::BlockProof(block));
    assert_eq!(ProvedAttestationView::proof(record), b"child");
}

#[test]
fn signatures_of_a_merge_reach_lean_vm_unchanged() {
    let secret =
        lean_xmss::LeanXmssExpandedSecretKey::pruned(&[7; lean_xmss::SECRET_KEY_LEN], 7..=7)
            .unwrap();
    let key = secret.public_key();
    let message = [8; lean_xmss::MESSAGE_LEN];
    let signature = lean_xmss::sign(&secret, &message, 7);
    let claim = claim(&key.to_bytes(), &message);
    let bytes = signature.to_bytes();
    let inputs =
        MergeInputs { signatures: vec![(&claim, &bytes)], children: Vec::new(), log_inv_rate: 2 };
    let Ok(decoded) = Aggregation::decode(inputs, 1) else { panic!("decodes") };

    assert!(decoded.children.is_empty());
    let [(decoded_key, decoded_message, decoded_signature)] = decoded.signatures.as_slice() else {
        panic!("expected one signature");
    };
    assert_eq!((*decoded_key, *decoded_message), (key, message));
    assert_eq!(decoded_signature.to_bytes(), signature.to_bytes());
}

#[test]
fn a_merge_proves_at_its_own_rate() {
    for log_inv_rate in [1, 2, 3] {
        let inputs = MergeInputs { signatures: Vec::new(), children: Vec::new(), log_inv_rate };
        let Ok(decoded) = Aggregation::decode(inputs, 1) else { panic!("decodes") };
        assert_eq!(decoded.log_inv_rate, usize::from(log_inv_rate));
    }
}

#[test]
fn a_child_that_is_no_proof_is_refused() {
    let claims = [[7; size_of::<Claim>()]];
    let inputs = MergeInputs {
        signatures: Vec::new(),
        children: vec![(&claims[..], &b"p"[..])],
        log_inv_rate: 2,
    };
    assert!(matches!(Aggregation::decode(inputs, 1), Err(RefusalCode::InvalidChild)));
}

#[test]
fn a_proof_carries_its_claims_in_the_aggregators_encoding() {
    let key = LeanXmssPublicKey::from_bytes(&[1; lean_xmss::PUB_KEY_SIZE]);
    let claims = AggregateClaims {
        lean_xmss: vec![(key, [2; lean_xmss::MESSAGE_LEN])],
        ..AggregateClaims::default()
    };
    let proof = merge_proof(7, &claims, b"proof".to_vec()).unwrap();
    let mut claim = [1; size_of::<Claim>()];
    claim[lean_xmss::PUB_KEY_SIZE..].fill(2);
    assert_eq!(proof.claims, [claim]);
    assert_eq!(proof.proof, b"proof");
}

#[test]
fn output_the_aggregator_cannot_hold_is_refused() {
    let mut claims = AggregateClaims { da_commitment: Some([1; 32]), ..AggregateClaims::default() };
    let refused = |proved: Result<_, _>| assert!(matches!(proved, Err(RefusalCode::ProvingFailed)));
    refused(merge_proof(7, &claims, b"proof".to_vec()));
    claims.da_commitment = None;
    claims.lean_sphincs.push((
        LeanSphincsPublicKey::from_bytes(&[1; lean_sphincs::PUB_KEY_SIZE]),
        [2; lean_sphincs::MESSAGE_LEN],
    ));
    refused(merge_proof(7, &claims, b"proof".to_vec()));
    claims.lean_sphincs.clear();

    let key = LeanXmssPublicKey::from_bytes(&[1; lean_xmss::PUB_KEY_SIZE]);
    claims.lean_xmss = vec![(key, [2; lean_xmss::MESSAGE_LEN]); MAX_PROOF_CLAIMS + 1];
    refused(merge_proof(7, &claims, b"proof".to_vec()));
    claims.lean_xmss.truncate(1);
    refused(merge_proof(7, &claims, vec![0; MAX_STARK_PROOF_SIZE + 1]));
}

#[test]
fn limits_must_allow_the_rate_in_use() {
    let limits = |rates| Limits { leaf_cap: None, fan_in: MAX_PROOFS, rates };
    assert!(check_limits(&limits(LOG_INV_RATE..=LOG_INV_RATE)).is_ok());
    assert!(check_limits(&limits(1..=4)).is_ok());
    assert!(check_limits(&limits(1..=LOG_INV_RATE - 1)).is_err());
    assert!(check_limits(&limits(LOG_INV_RATE + 1..=4)).is_err());
}

#[test]
fn prover_errors_map_to_refusal_codes() {
    let cases = [
        (ProveError::InvalidInput("reason".into()), RefusalCode::InvalidInput),
        (ProveError::InvalidSignature, RefusalCode::InvalidSignature),
        (ProveError::InvalidChild, RefusalCode::InvalidChild),
        (ProveError::ProvingFailed, RefusalCode::ProvingFailed),
        (ProveError::OutOfMemory, RefusalCode::ProvingFailed),
        (ProveError::RateNotAllowed { rate: 3, allowed: 1..=2 }, RefusalCode::InvalidInput),
        (ProveError::NodeTooLarge { signatures: 9, children: 0 }, RefusalCode::InvalidInput),
    ];
    for (error, code) in cases {
        assert_eq!(refusal_code(error.clone()), code, "{error}");
    }
}

/// Whatever the machine, one CPU per physical core, none sharing a core with
/// `taken`.
#[test]
fn physical_cores_take_one_thread_per_untaken_core() {
    let all = super::physical_cores([]);
    assert!(!all.is_empty());
    let allowed = flux::core_affinity::get_core_ids().unwrap();
    let physical: HashSet<_> = allowed.iter().map(|core| super::first_sibling(core.id)).collect();
    assert_eq!(all.len(), physical.len());

    let taken = allowed.iter().map(|core| core.id).max().unwrap();
    let rest = super::physical_cores([taken]);
    let expected: Vec<_> = all
        .into_iter()
        .filter(|&cpu| super::first_sibling(cpu) != super::first_sibling(taken))
        .collect();
    assert_eq!(rest, expected);
}

fn test_cores() -> Vec<usize> {
    let cores = std::env::var("LEANVM_TEST_CORES").expect("LEANVM_TEST_CORES, e.g. 0,1,2,3");
    cores.split(',').map(|core| core.trim().parse().unwrap()).collect()
}

fn aggregate_claims(claims: &[Claim]) -> AggregateClaims {
    let lean_xmss = claims.iter().map(decode_claim).collect();
    AggregateClaims { lean_xmss, ..AggregateClaims::default() }
}

/// Four keys sign one message; the prover proves two of them, then merges
/// that proof with the other two. Each proof verifies against its claims,
/// and not against one claim short.
#[test]
#[ignore = "proves with the real prover: set LEANVM_TEST_CORES"]
fn the_prover_proves_and_merges() {
    let message = [7; lean_xmss::MESSAGE_LEN];
    let signed: Vec<_> = (0..4u8)
        .map(|k| {
            let secret_key = lean_xmss::LeanXmssExpandedSecretKey::pruned(
                &[k; lean_xmss::SECRET_KEY_LEN],
                7..=7,
            )
            .unwrap();
            let public_key = secret_key.public_key();
            let signature = lean_xmss::sign(&secret_key, &message, 7);
            (claim(&public_key.to_bytes(), &message), signature.to_bytes())
        })
        .collect();
    let signatures = |range: std::ops::Range<usize>| {
        signed[range].iter().map(|(claim, signature)| (claim, signature)).collect()
    };
    let mut prover = start_prover(ProverConfig::default(), &test_cores());

    let inputs =
        MergeInputs { signatures: signatures(0..2), children: Vec::new(), log_inv_rate: 2 };
    let first = prove(&mut prover, 1, inputs).expect("a proof");
    assert_eq!(first.claims.len(), 2);

    let children = vec![(&first.claims[..], &first.proof[..])];
    let inputs = MergeInputs { signatures: signatures(2..4), children, log_inv_rate: 2 };
    let merged = prove(&mut prover, 2, inputs).expect("a merge proof");
    assert_eq!(merged.claims.len(), 4);

    eprintln!("leaf proof {} bytes, merge proof {} bytes", first.proof.len(), merged.proof.len());
    for proved in [first, merged] {
        let proof = AggregateProof::from_bytes(&proved.proof).expect("a proof");
        let mut claims = aggregate_claims(&proved.claims);
        assert!(proof.verify(&claims));
        claims.lean_xmss[0].1[0] ^= 1;
        assert!(!proof.verify(&claims), "changed message");
        claims.lean_xmss[0].1[0] ^= 1;
        let mut fewer = claims;
        fewer.lean_xmss.pop();
        assert!(!proof.verify(&fewer), "a claim short");
    }
}

#[test]
#[ignore = "run from gen_proved_block.py with LEANVM_TEST_CORES"]
fn generate_block_proof() {
    use std::{env, fs, path::PathBuf};

    let dir = PathBuf::from(env::var_os("LEANVM_FIXTURE_DIR").unwrap());
    let bytes = fs::read(dir.join("signatures")).unwrap();
    let (records, []) = bytes.as_chunks::<{ size_of::<SignedClaim>() }>() else {
        panic!("partial signed claim")
    };
    let signatures = records
        .iter()
        .map(|record| {
            let (claim, signature) = record.split_first_chunk().unwrap();
            (claim, signature.as_array().unwrap())
        })
        .collect();
    let inputs = MergeInputs { signatures, children: Vec::new(), log_inv_rate: LOG_INV_RATE as u8 };
    let mut prover = start_prover(ProverConfig::default(), &test_cores());
    let proved = prove(&mut prover, 1, inputs).unwrap();
    let proof = AggregateProof::from_bytes(&proved.proof).unwrap();
    assert!(proof.verify(&aggregate_claims(&proved.claims)));
    fs::write(dir.join("proof"), proved.proof).unwrap();
}
