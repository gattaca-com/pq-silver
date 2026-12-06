//! The leanVM tile proves aggregates in this process. `beacon_state`
//! verifies proofs where they arrive.
//!
//! [`LeanVmTile`] consumes `LeanVmReq` messages from the spine and answers
//! each with a `LeanVmResp`. The request tcache holds signed claims and child
//! proofs. The response tcache holds the proven claims and proof bytes.
//! `LeanVmReady` announces the prover before its first answer.
//!
//! The tile thread runs as worker 0 during a proof. Requests that arrive
//! while it proves wait for the next tile loop.
//!
//! On Linux, pool workers inherit the prover's CPU mask, which includes
//! the tile's core. For each proof the shim requests that mask for the
//! tile thread, then attempts to restore its previous mask.

#[cfg(test)]
mod tests;

use std::collections::{HashSet, VecDeque};

use flux::{spine::SpineAdapter, tile::Tile};
use flux_profiler::timed;
pub use shimvm::Config as ProverConfig;
use shimvm::{
    AggregateClaims, AggregateProof, Limits, Node, ProveError,
    lean_xmss::{self, LeanXmssPublicKey, LeanXmssSignature},
};
use silver_common::{
    IngestionTime, LeanVmReady, LeanVmReq, LeanVmResp, PqMeasurement, RefusalCode, SilverSpine,
    TCacheError, TCacheId, TCacheProducer, TCacheReader, TCacheTable, TProducer, TReadMode,
    leanvm::{
        Claim, MAX_PROOF_CLAIMS, MAX_PROOFS, MAX_SIGNATURES, MAX_STARK_PROOF_SIZE, ProofBody,
        ProofLen, RequestBody, SIGNED_CLAIM_SIZE, XMSS_SIGNATURE_SIZE,
    },
};

/// Aggregates taken off the spine and waiting for the prover. `beacon_state`
/// keeps one in flight, so a full queue means it lost track; past it each
/// request is answered with `NoAnswer`.
const MAX_QUEUED_AGGREGATES: usize = 16;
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
    reader: TCacheReader,
    producer: TProducer,
    aggregates: VecDeque<(u64, Aggregation)>,
    answers: Vec<LeanVmResp>,
}

enum Prover {
    /// No cores: every request is answered with `NoAnswer`.
    Off,
    /// The tile's core first.
    Cold(Vec<usize>, ProverConfig),
    Warm(shimvm::Prover),
    /// Exercises request intake without starting the process-wide prover.
    /// Queued requests get `NoAnswer`.
    #[cfg(test)]
    WarmWithoutHandle,
}

impl Prover {
    fn is_warm(&self) -> bool {
        match self {
            Self::Off | Self::Cold(..) => false,
            Self::Warm(_) => true,
            #[cfg(test)]
            Self::WarmWithoutHandle => true,
        }
    }
}

impl Tile<SilverSpine> for LeanVmTile {
    /// Before any tile runs, so a request cannot precede the subscription.
    fn on_attach(&mut self, adapter: &mut SpineAdapter<SilverSpine>) {
        adapter.subscribe_broadcast::<LeanVmReq>();
    }

    /// Announces the prover before the first loop, so a reader sees it ready
    /// before its first answer.
    fn try_init(&mut self, adapter: &mut SpineAdapter<SilverSpine>) -> bool {
        self.open_tcaches().expect("tcache wiring");
        self.start_prover();
        if let Prover::Warm(prover) = &self.prover {
            adapter.set_ingestion_time(IngestionTime::now());
            adapter.produce(LeanVmReady { allows_rate_1: prover.limits().rates.contains(&1) });
        }
        true
    }

    fn loop_body(&mut self, adapter: &mut SpineAdapter<SilverSpine>) {
        self.producer.loop_start();
        self.intake(adapter);
        if let Some((request_id, aggregation)) = self.aggregates.pop_front() {
            let proven = match &mut self.prover {
                Prover::Warm(prover) => {
                    let started = IngestionTime::now();
                    let proved = aggregation.prove(prover, request_id);
                    let finished = IngestionTime::now();
                    adapter.produce(PqMeasurement::Proved { request_id, started, finished });
                    proved.map_err(|reason| LeanVmResp::Refused { request_id, reason })
                }
                Prover::Off | Prover::Cold(..) => Err(unproven(request_id)),
                #[cfg(test)]
                Prover::WarmWithoutHandle => Err(unproven(request_id)),
            };
            let response = match proven {
                Ok((claims, proof)) => self.write_proven(request_id, &claims, &proof),
                Err(response) => response,
            };
            self.answers.push(response);
            adapter.mark_work();
        }
        self.publish(adapter);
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
    ) -> Self {
        Self {
            prover: if cores.is_empty() { Prover::Off } else { Prover::Cold(cores, prover_config) },
            reader: TCacheReader::new(tcaches),
            producer,
            aggregates: VecDeque::with_capacity(MAX_QUEUED_AGGREGATES),
            answers: Vec::new(),
        }
    }

    /// Pins the calling thread to the tile's core, so call it on the thread
    /// that runs the tile; `try_init` does unless it ran before.
    pub fn start_prover(&mut self) {
        if let Prover::Cold(cores, config) = &mut self.prover {
            let prover = start_prover(std::mem::take(config), cores);
            self.prover = Prover::Warm(prover);
            silver_log::info!("leanvm prover ready");
        }
    }

    pub fn open_tcaches(&mut self) -> Result<(), TCacheError> {
        self.reader.open(
            TCacheId::BeaconStateHandoff,
            "leanvm_beacon_state_handoff",
            TReadMode::Sliding,
        )
    }

    fn intake(&mut self, adapter: &mut SpineAdapter<SilverSpine>) {
        // The previous pass drained the queue.
        self.reader.free();
        let Self { prover, reader, aggregates, answers, .. } = self;
        adapter.consume(|req: LeanVmReq, _| {
            let request_id = req.request_id;
            let result = if !prover.is_warm() {
                Err(LeanVmResp::NoAnswer { request_id })
            } else if aggregates.len() == MAX_QUEUED_AGGREGATES {
                silver_log::warn!(request_id, "leanvm aggregate queue full");
                Err(LeanVmResp::NoAnswer { request_id })
            } else {
                read_request(reader, req)
            };
            match result {
                Ok(aggregation) => aggregates.push_back((request_id, aggregation)),
                Err(response) => answers.push(response),
            }
        });
    }

    fn write_proven(
        &mut self,
        request_id: u64,
        claims: &AggregateClaims,
        proof: &[u8],
    ) -> LeanVmResp {
        let count = claims.lean_xmss.len();
        if claims.num_signature_claims() != count ||
            claims.da_commitment.is_some() ||
            count > MAX_PROOF_CLAIMS ||
            proof.len() > MAX_STARK_PROOF_SIZE
        {
            silver_log::error!(
                request_id,
                claims = count,
                proof = proof.len(),
                "leanvm output exceeds response format"
            );
            return LeanVmResp::Refused { request_id, reason: RefusalCode::ProvingFailed };
        }
        let len = ProofLen { claims: count as u32, proof: proof.len() as u32 };
        let body = self.producer.write_with(len.bytes(), |out| {
            let claims = claims.lean_xmss.iter().map(|(key, message)| {
                let mut claim = [0; size_of::<Claim>()];
                let (pubkey, target_message) = claim.split_at_mut(lean_xmss::PUB_KEY_SIZE);
                pubkey.copy_from_slice(&key.to_bytes());
                target_message.copy_from_slice(message);
                claim
            });
            ProofBody::write(out, claims, proof);
        });
        match body {
            Some(body) => {
                LeanVmResp::Proven { request_id, claims: len.claims, proof: len.proof, body }
            }
            None => {
                silver_log::error!(request_id, "leanvm tcache full; response dropped");
                LeanVmResp::NoAnswer { request_id }
            }
        }
    }

    fn publish(&mut self, adapter: &mut SpineAdapter<SilverSpine>) {
        for resp in self.answers.drain(..) {
            adapter.produce(resp);
        }
    }
}

/// The cores the prover may use: one hardware thread per physical core this
/// process may run on, from CPU `first` on, in order. A core whose sibling
/// thread lies below `first` is left out: a tile or the logger already runs
/// there. The prover gains nothing from a second thread on a core.
pub fn physical_cores(first: usize) -> Vec<usize> {
    let mut allowed = flux::core_affinity::get_core_ids().unwrap_or_default();
    allowed.sort_unstable_by_key(|core| core.id);
    let mut seen = HashSet::new();
    allowed
        .into_iter()
        .map(|core| core.id)
        .filter(|&cpu| {
            let sibling = first_sibling(cpu);
            sibling >= first && seen.insert(sibling)
        })
        .collect()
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

fn read_request(reader: &mut TCacheReader, req: LeanVmReq) -> Result<Aggregation, LeanVmResp> {
    let request_id = req.request_id;
    let refuse = |reason| LeanVmResp::Refused { request_id, reason };
    let malformed = |reason| {
        silver_log::warn!(request_id, ?reason, "leanvm request refused");
        refuse(RefusalCode::Malformed)
    };
    req.body_len().map_err(malformed)?;
    if req.signatures == 0 && req.proofs == 0 {
        silver_log::warn!(request_id, "leanvm request has no inputs");
        return Err(refuse(RefusalCode::InvalidInput));
    }
    let no_answer = LeanVmResp::NoAnswer { request_id };
    if !reader.is_open(req.body.id()) {
        silver_log::error!(request_id, "leanvm request outside the opened tcaches");
        return Err(no_answer);
    }
    let acquired = reader.acquire(req.body);
    let Ok((body, _)) = acquired.buffer() else {
        silver_log::warn!(request_id, "leanvm request lapped in the tcache");
        return Err(no_answer);
    };
    let aggregation = req
        .split(body)
        .map_err(malformed)
        .and_then(|body| Aggregation::decode(body, request_id, req.log_inv_rate).map_err(refuse));
    if acquired.revalidate().is_err() {
        silver_log::warn!(request_id, "leanvm request lapped in the tcache");
        return Err(no_answer);
    }
    aggregation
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

fn unproven(request_id: u64) -> LeanVmResp {
    silver_log::error!(request_id, "leanvm aggregate queued without a prover");
    LeanVmResp::NoAnswer { request_id }
}

struct Aggregation {
    children: Vec<(AggregateClaims, AggregateProof)>,
    signatures: Vec<(LeanXmssPublicKey, lean_xmss::Message, LeanXmssSignature)>,
    log_inv_rate: usize,
}

impl Aggregation {
    /// leanVM refuses a rate outside `1..=4` as invalid input.
    fn decode(
        body: RequestBody<'_>,
        request_id: u64,
        log_inv_rate: u8,
    ) -> Result<Self, RefusalCode> {
        let children = body
            .children()
            .iter()
            .enumerate()
            .map(|(index, child)| {
                let proof = AggregateProof::from_bytes(child.proof()).ok_or_else(|| {
                    silver_log::warn!(
                        request_id,
                        child = index,
                        "leanvm child proof does not decode"
                    );
                    RefusalCode::InvalidChild
                })?;
                let lean_xmss = child.claims().iter().map(decode_claim).collect();
                Ok((AggregateClaims { lean_xmss, ..AggregateClaims::default() }, proof))
            })
            .collect::<Result<_, _>>()?;
        let signatures = body
            .signatures
            .iter()
            .map(|signed| {
                let (claim, signature) = signed.split_first_chunk().unwrap();
                let (key, message) = decode_claim(claim);
                (key, message, LeanXmssSignature::from_bytes(signature.as_array().unwrap()))
            })
            .collect();
        Ok(Self { children, signatures, log_inv_rate: usize::from(log_inv_rate) })
    }

    #[timed]
    fn prove(
        self,
        prover: &mut shimvm::Prover,
        request_id: u64,
    ) -> Result<(AggregateClaims, Vec<u8>), RefusalCode> {
        let (children, signatures) = (self.children.len(), self.signatures.len());
        let rate = self.log_inv_rate;
        let node =
            Node { lean_xmss: self.signatures, lean_sphincs: vec![], children: self.children };
        let Some(result) = prover.prove(vec![node], rate).into_iter().next() else {
            silver_log::error!(request_id, "leanvm returned no result for the node");
            return Err(RefusalCode::ProvingFailed);
        };
        match result {
            Ok((claims, proof)) => {
                silver_log::info!(request_id, children, signatures, rate, "leanvm proven");
                Ok((claims, proof.to_bytes()))
            }
            Err(error) => {
                silver_log::warn!(
                    request_id, children, signatures, rate, %error, "leanvm refused"
                );
                Err(refusal_code(error))
            }
        }
    }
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
