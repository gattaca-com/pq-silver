//! The leanVM tile aggregates post-quantum votes and proofs. `beacon_state`
//! verifies them and forwards each one the aggregator wants through
//! `pq_inputs`. Each pass proves one merge in this thread and writes its
//! proof to `PqOutput`, announced by a `PqProof`.
//!
//! Stored inputs stay pinned in `PqInput` and `PqOutput`; nothing copies
//! their signatures or proofs until a merge reads them.
//!
//! On Linux, pool workers inherit the prover's CPU mask, which includes
//! the tile's core. For each proof the shim requests that mask for the
//! tile thread, then attempts to restore its previous mask.

mod pq_aggregation;
#[cfg(test)]
mod tests;

use std::{
    collections::HashSet,
    os::fd::RawFd,
    time::{Duration, Instant},
};

use flux::{
    spine::{FluxSpine, SpineAdapter},
    tile::Tile,
};
use flux_profiler::timed;
pub use pq_aggregation::MergePolicy;
use pq_aggregation::{MergeInputs, MergeProof, PqAggregator, ProofOutput};
pub use shimvm::Config as ProverConfig;
use shimvm::{
    AggregateClaims, AggregateProof, Limits, Node, ProveError,
    lean_xmss::{self, LeanXmssPublicKey, LeanXmssSignature},
};
use silver_common::{
    PqInput, RefusalCode, SilverSpine, TCacheError, TCacheId, TCacheProducer, TCacheReader,
    TCacheTable, TProducer, TReadMode, TileId,
    leanvm::{
        Claim, MAX_PROOF_CLAIMS, MAX_PROOFS, MAX_SIGNATURES, MAX_STARK_PROOF_SIZE,
        SIGNED_CLAIM_SIZE, XMSS_SIGNATURE_SIZE,
    },
    ticker::SlotTicker,
};

type Producers = <SilverSpine as FluxSpine>::Producers;

/// Rate used by the final proof.
pub const LOG_INV_RATE: usize = 2;

const _: () = {
    assert!(
        SIGNED_CLAIM_SIZE == lean_xmss::PUB_KEY_SIZE + lean_xmss::MESSAGE_LEN + lean_xmss::SIG_SIZE
    );
    assert!(XMSS_SIGNATURE_SIZE == lean_xmss::SIG_SIZE);
    assert!(MAX_PROOFS <= shimvm::MAX_RECURSIONS);
};

pub struct LeanVmTile {
    prover: Prover,
    ticker: SlotTicker,
    /// `PqOutput`.
    producer: TProducer,
    aggregator: PqAggregator,
    /// Last: the aggregator's pins point into it.
    reader: TCacheReader,
}

enum Prover {
    /// No cores: the aggregator stores inputs and seeds block proofs, but
    /// never merges.
    Off,
    /// The tile's core first.
    Cold(Vec<usize>, ProverConfig),
    Warm(shimvm::Prover),
}

impl Tile<SilverSpine> for LeanVmTile {
    /// Before any tile runs, so an input cannot precede the subscription.
    fn on_attach(&mut self, adapter: &mut SpineAdapter<SilverSpine>) {
        adapter.subscribe_broadcast::<PqInput>();
    }

    fn try_init(&mut self, _adapter: &mut SpineAdapter<SilverSpine>) -> bool {
        self.open_tcaches().expect("tcache wiring");
        self.start_prover();
        true
    }

    fn loop_body(&mut self, adapter: &mut SpineAdapter<SilverSpine>) {
        self.producer.loop_start();
        // The previous pass drained `pq_inputs`.
        self.reader.free();
        let Self { prover, ticker, producer, aggregator, reader } = self;
        adapter.consume(|input: PqInput, producers| {
            aggregator.on_input(input, reader, ticker, producers)
        });
        let mut output = ProofOutput::new(producer, reader);
        let merged = aggregator.merge_next(
            ticker,
            &mut output,
            &mut adapter.producers,
            |merge_id, inputs| match prover {
                Prover::Warm(prover) => prove(prover, merge_id, inputs),
                Prover::Off | Prover::Cold(..) => {
                    silver_log::error!(merge_id, "merge drafted without a prover");
                    Err(RefusalCode::ProvingFailed)
                }
            },
        );
        if merged {
            adapter.mark_work();
        }
    }

    fn wait_sources(&mut self, _fds: &mut Vec<RawFd>) -> Option<Instant> {
        let wake = self.aggregator.next_pass()?;
        Some(Instant::now() + Duration::from(wake.saturating_sub(self.ticker.since_genesis())))
    }
}

impl LeanVmTile {
    /// `cores`: the tile's own core first, which the caller pins the tile
    /// to, then the prover's other cores. Empty for no prover.
    pub fn new(
        cores: Vec<usize>,
        prover_config: ProverConfig,
        tcaches: TCacheTable,
        producer: TProducer,
        ticker: SlotTicker,
        policy: MergePolicy,
    ) -> Self {
        Self {
            prover: if cores.is_empty() { Prover::Off } else { Prover::Cold(cores, prover_config) },
            ticker,
            producer,
            aggregator: PqAggregator::default().with_merge_policy(policy),
            reader: TCacheReader::new(tcaches),
        }
    }

    /// A replay fixes its genesis only once the prover is warm.
    pub fn set_ticker(&mut self, ticker: SlotTicker) {
        self.ticker = ticker;
    }

    /// Pins the calling thread to the tile's core, so call it on the thread
    /// that runs the tile; `try_init` does unless it ran before.
    pub fn start_prover(&mut self) {
        if let Prover::Cold(cores, config) = &mut self.prover {
            let prover = start_prover(std::mem::take(config), cores);
            self.aggregator.on_prover_ready(prover.limits().rates.contains(&1));
            self.prover = Prover::Warm(prover);
            silver_log::info!("leanvm prover ready");
        }
    }

    pub fn open_tcaches(&mut self) -> Result<(), TCacheError> {
        let reader = &mut self.reader;
        reader.open(TCacheId::PqInput, "leanvm_pq_input", TReadMode::Sliding)?;
        reader.declare(TCacheId::PqInput, &[TileId::BeaconState]);
        reader.open(TCacheId::PqOutput, "leanvm_pq_output", TReadMode::Sliding)?;
        let input_capacity = reader.table().get(TCacheId::PqInput)?.capacity();
        self.aggregator.bound_pins_to(input_capacity);
        Ok(())
    }
}

/// The cores the prover may use: one hardware thread per physical core this
/// process may run on, in CPU order, minus the physical cores of `taken`.
/// The prover gains nothing from a second thread on a core, and one beside
/// a tile slows that tile.
pub fn physical_cores(taken: impl IntoIterator<Item = usize>) -> Vec<usize> {
    let mut allowed = flux::core_affinity::get_core_ids().unwrap_or_default();
    allowed.sort_unstable_by_key(|core| core.id);
    let mut seen: HashSet<_> = taken.into_iter().map(first_sibling).collect();
    allowed.into_iter().map(|core| core.id).filter(|&cpu| seen.insert(first_sibling(cpu))).collect()
}

/// The lowest CPU sharing `cpu`'s physical core, `cpu` itself when the
/// topology is unreadable.
fn first_sibling(cpu: usize) -> usize {
    let path = format!("/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list");
    let Ok(list) = std::fs::read_to_string(path) else { return cpu };
    // A list such as `1,17` or `0-1`: its first number is its lowest.
    let first = list.trim().split([',', '-']).next().and_then(|n| n.parse().ok());
    first.unwrap_or(cpu)
}

fn prove(
    prover: &mut shimvm::Prover,
    merge_id: u64,
    inputs: MergeInputs<'_>,
) -> Result<MergeProof, RefusalCode> {
    let (claims, proof) = Aggregation::decode(inputs, merge_id)?.prove(prover, merge_id)?;
    merge_proof(merge_id, &claims, proof)
}

/// Refuses a proof the aggregator could not hold.
fn merge_proof(
    merge_id: u64,
    claims: &AggregateClaims,
    proof: Vec<u8>,
) -> Result<MergeProof, RefusalCode> {
    let count = claims.lean_xmss.len();
    if claims.num_signature_claims() != count ||
        claims.da_commitment.is_some() ||
        count > MAX_PROOF_CLAIMS ||
        proof.len() > MAX_STARK_PROOF_SIZE
    {
        silver_log::error!(
            merge_id,
            claims = count,
            proof = proof.len(),
            "leanvm output exceeds what the aggregator holds"
        );
        return Err(RefusalCode::ProvingFailed);
    }
    let claims = claims.lean_xmss.iter().map(|(key, message)| encode_claim(key, message)).collect();
    Ok(MergeProof { claims, proof })
}

/// The final aggregate proof needs `LOG_INV_RATE`. Smaller size limits still
/// allow the tile to prove requests that fit.
#[timed]
fn start_prover(config: ProverConfig, cores: &[usize]) -> shimvm::Prover {
    let prover = shimvm::Prover::new(config, cores)
        .unwrap_or_else(|error| panic!("the leanvm prover did not start: {error}"));
    let implementation = prover.implementation();
    let limits = prover.limits();
    silver_log::info!(
        ?cores,
        prover = implementation.prover,
        tier = %implementation.tier,
        cpu_features = ?implementation.cpu_features,
        build_features = ?implementation.build_features,
        version = implementation.version,
        leanvm = implementation.leanvm,
        ?limits,
        "leanvm prover started"
    );
    if let Err(reason) = check_limits(limits) {
        panic!("{reason}");
    }
    if limits.fan_in < MAX_PROOFS {
        silver_log::warn!(fan_in = limits.fan_in, MAX_PROOFS, "leanvm fan-in below MAX_PROOFS");
    }
    if limits.leaf_cap.is_some_and(|cap| cap < MAX_SIGNATURES) {
        silver_log::warn!(
            leaf_cap = ?limits.leaf_cap,
            MAX_SIGNATURES,
            "leanvm leaf cap below MAX_SIGNATURES"
        );
    }
    prover
}

fn check_limits(limits: &Limits) -> Result<(), String> {
    if limits.rates.contains(&LOG_INV_RATE) {
        Ok(())
    } else {
        Err(format!("the leanvm prover allows rates {:?}, not {LOG_INV_RATE}", limits.rates))
    }
}

struct Aggregation {
    children: Vec<(AggregateClaims, AggregateProof)>,
    signatures: Vec<(LeanXmssPublicKey, lean_xmss::Message, LeanXmssSignature)>,
    log_inv_rate: usize,
}

impl Aggregation {
    /// leanVM refuses a rate outside `1..=4` as invalid input.
    fn decode(inputs: MergeInputs<'_>, merge_id: u64) -> Result<Self, RefusalCode> {
        let children = inputs
            .children
            .iter()
            .enumerate()
            .map(|(index, (claims, proof))| {
                let proof = AggregateProof::from_bytes(proof).ok_or_else(|| {
                    silver_log::warn!(
                        merge_id,
                        child = index,
                        "leanvm child proof does not decode"
                    );
                    RefusalCode::InvalidChild
                })?;
                let lean_xmss = claims.iter().map(decode_claim).collect();
                Ok((AggregateClaims { lean_xmss, ..AggregateClaims::default() }, proof))
            })
            .collect::<Result<_, _>>()?;
        let signatures = inputs
            .signatures
            .iter()
            .map(|(claim, signature)| {
                let (key, message) = decode_claim(claim);
                (key, message, LeanXmssSignature::from_bytes(signature))
            })
            .collect();
        Ok(Self { children, signatures, log_inv_rate: usize::from(inputs.log_inv_rate) })
    }

    #[timed]
    fn prove(
        self,
        prover: &mut shimvm::Prover,
        merge_id: u64,
    ) -> Result<(AggregateClaims, Vec<u8>), RefusalCode> {
        let (children, signatures) = (self.children.len(), self.signatures.len());
        let rate = self.log_inv_rate;
        let node =
            Node { lean_xmss: self.signatures, lean_sphincs: vec![], children: self.children };
        let Some(result) = prover.prove(vec![node], rate).into_iter().next() else {
            silver_log::error!(merge_id, "leanvm returned no result for the node");
            return Err(RefusalCode::ProvingFailed);
        };
        match result {
            Ok((claims, proof)) => {
                silver_log::info!(merge_id, children, signatures, rate, "leanvm proven");
                Ok((claims, proof.to_bytes()))
            }
            Err(error) => {
                silver_log::warn!(
                    merge_id, children, signatures, rate, %error, "leanvm refused"
                );
                Err(refusal_code(error))
            }
        }
    }
}

fn encode_claim(key: &LeanXmssPublicKey, message: &lean_xmss::Message) -> Claim {
    let mut claim = [0; size_of::<Claim>()];
    let (pubkey, target_message) = claim.split_at_mut(lean_xmss::PUB_KEY_SIZE);
    pubkey.copy_from_slice(&key.to_bytes());
    target_message.copy_from_slice(message);
    claim
}

fn decode_claim(claim: &Claim) -> (LeanXmssPublicKey, lean_xmss::Message) {
    let (key, message) = claim.split_first_chunk().unwrap();
    (LeanXmssPublicKey::from_bytes(key), *message.as_array().unwrap())
}

fn refusal_code(error: ProveError) -> RefusalCode {
    match error {
        ProveError::InvalidInput(_) |
        ProveError::RateNotAllowed { .. } |
        ProveError::NodeTooLarge { .. } => RefusalCode::InvalidInput,
        ProveError::InvalidSignature => RefusalCode::InvalidSignature,
        ProveError::InvalidChild => RefusalCode::InvalidChild,
        ProveError::ProvingFailed | ProveError::OutOfMemory => RefusalCode::ProvingFailed,
    }
}
