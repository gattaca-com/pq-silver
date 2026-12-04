//! Replays PQ votes through the real beacon tile and leanVM prover, with a
//! mocked controller and API tile. Each distribution supplies a vote count and
//! its arrival curves. The replay measures the final slot after warming up on
//! preceding slots and reads the proof at the configured aggregate deadline.

use std::{
    ffi::{c_int, c_long},
    fs::{self, File},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{Arc, mpsc},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use clap::{Parser, ValueEnum};
use flux::{
    tile::{TileConfig, attach_tile, tile_runner},
    utils::ThreadNiceness,
};
use mimalloc::MiMalloc;
use silver_beacon_state::{BeaconStateTile, tile::pq_aggregation::MergePolicy};
use silver_beacon_state_data::{CheckpointState, SLOTS_PER_EPOCH};
use silver_common::{
    Nanos, SilverSpine, TCache, TCacheId, TCacheProducer, TCacheTable,
    test_util::ShmemDir,
    ticker::{BASIS_POINTS, ReplayClock, SlotTicker, attestation_due_bps},
};
use silver_config::{EngineConfig, SyncingConfig};
use silver_e2e::pq_replay::{
    ApiRead, ApiStandIn, Distribution, DueVote, GossipWriter, MockedPqTile, PqFixture, Report,
    RunSetup, SlotStarts, VoteBuilder,
};
use silver_leanvm::{LeanVmTile, ProverConfig};

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

/// As silver's `main`: mimalloc would return memory idle for 10 ms to the OS,
/// and each leanVM proof would fault its working set back in.
fn keep_freed_memory() {
    // `mi_option_purge_delay` in mimalloc v2; libmimalloc-sys has no constant.
    const PURGE_DELAY: c_int = 15;
    unsafe extern "C" {
        fn mi_option_set(option: c_int, value: c_long);
    }
    // SAFETY: mimalloc is linked as the global allocator, and the option exists.
    unsafe { mi_option_set(PURGE_DELAY, -1) };
}

const BEACON_STATE_TCACHE_SIZE: usize = 1 << 25;
const LEANVM_TCACHE_SIZE: usize = 1 << 24;
/// Two mainnet slots of votes, so the ring never laps a vote in a batch.
const GOSSIP_TCACHE_SIZE: usize = 1 << 26;
/// Lets the tiles start before the first replayed slot does.
const START_MARGIN: Duration = Duration::from_millis(500);

const PQ_DATA: &str = "crates/e2e/data/pq";

#[derive(Clone, Copy, ValueEnum)]
enum Strategy {
    /// Let the first batch grow while there is still time to prove it
    /// and add as many votes again before the deadline.
    PredictMergeTime,
    /// Predict when more votes will arrive. Before each merge, decide
    /// whether proving now or waiting will cover more votes by the deadline.
    PredictDistribution,
    /// Start proving with the first vote. When the prover is free,
    /// merge waiting votes into the proof if time allows.
    Greedy,
    /// Collect votes for one proof. Start it as late as the estimated
    /// proving time allows. Votes arriving after it starts are left out.
    OneShot,
}

impl Strategy {
    fn policy(self) -> MergePolicy {
        match self {
            Self::PredictMergeTime => MergePolicy::reserve_top_up(),
            Self::PredictDistribution => MergePolicy::rolling(),
            Self::Greedy => MergePolicy::default(),
            Self::OneShot => MergePolicy::one_shot(),
        }
    }
}

#[derive(Parser)]
#[command(
    about = "Replay PQ votes through the beacon tile and leanVM to measure how many a proof covers by the deadline"
)]
struct Args {
    /// Vote count per slot and arrival times. Choose mainnet-late, early-tight,
    /// early-wide, two-waves, late-tight, late-wide, or @FILE.
    #[arg(long, value_name = "NAME|@FILE", default_value = "mainnet-late")]
    distribution: String,
    /// Aggregate proof deadline and read time in milliseconds from slot start
    #[arg(long, value_name = "MS", default_value_t = 7200)]
    deadline: u64,
    /// Aggregate proof strategy
    #[arg(long, value_enum, default_value = "predict-merge-time")]
    strategy: Strategy,
    /// Number of physical cores to use for leanVM
    #[arg(long, value_name = "N", default_value = "1")]
    leanvm_cores: NonZeroUsize,
}

fn distribution_path(name: &str) -> PathBuf {
    if let Some(path) = name.strip_prefix('@') {
        PathBuf::from(path)
    } else {
        Path::new(PQ_DATA).join("arrivals").join(format!("{name}.curve"))
    }
}

fn main() -> ExitCode {
    keep_freed_memory();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .try_init()
        .ok();
    match run(Args::parse()) {
        Ok(summary) => {
            print!("{summary}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Args) -> Result<String, String> {
    let Args { distribution, deadline, strategy, leanvm_cores } = args;
    let path = distribution_path(&distribution);
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let Distribution { votes: vote_count, curves } =
        text.parse().map_err(|e| format!("{}: {e}", path.display()))?;
    let vote_count = vote_count.get();
    let fixture = PqFixture::load(&Path::new(PQ_DATA).join("fixture"))?;
    let slot_ms = fixture.spec.slot_duration_ms();
    if !(1..=slot_ms).contains(&deadline) {
        return Err(format!("--deadline must be between 1 and {slot_ms} ms"));
    }
    let available = fixture.slots.len();
    let slot_count = if curves.len() == 1 { available } else { curves.len() };
    if slot_count == 0 || slot_count > available {
        return Err(format!("distribution requires {slot_count} slots, fixture has {available}"));
    }
    let slots: Vec<_> =
        fixture.slots[available - slot_count..].iter().map(|votes| votes.slot).collect();
    let first_slot = slots[0];
    let spec = Arc::new(fixture.spec);
    let builder = VoteBuilder::new(fixture.slots);
    for &slot in &slots {
        let committee_len = builder.committee_len(slot).expect("a fixture slot");
        if vote_count > committee_len {
            return Err(format!(
                "slot {slot}: {vote_count} votes for a committee of {committee_len}"
            ));
        }
    }

    let mut cores = silver_leanvm::physical_cores(0);
    let count = leanvm_cores.get();
    if count > cores.len() {
        return Err(format!(
            "--leanvm-cores requests {count} physical cores, {} available",
            cores.len()
        ));
    }
    // Give each tile a separate core when possible. On smaller hosts the
    // beacon and mock tiles can share a core.
    let node_core = if cores.len() > count { cores.remove(0) } else { cores[0] };
    let mock_core = cores.get(count).copied().unwrap_or(node_core);
    cores.truncate(count);

    let gossip = TCache::producer(TCacheId::ControlProcessing, GOSSIP_TCACHE_SIZE);
    let boundary = TCache::producer(TCacheId::BoundaryProcessing, 1 << 20);
    let handoff = TCache::producer(TCacheId::BeaconStateHandoff, BEACON_STATE_TCACHE_SIZE);
    let leanvm = TCache::producer(TCacheId::LeanVmProcessing, LEANVM_TCACHE_SIZE);
    let tcaches = TCacheTable::from_iter([
        gossip.cache_ref(),
        boundary.cache_ref(),
        handoff.cache_ref(),
        leanvm.cache_ref(),
        TCache::producer(TCacheId::NetworkProcessing, 1 << 16).cache_ref(),
        TCache::producer(TCacheId::StorageDelivery, 1 << 16).cache_ref(),
        TCache::producer(TCacheId::ControlSlot, 1 << 16).cache_ref(),
    ]);

    let setup = RunSetup::new(
        option_env!("PQ_REPLAY_LEANVM_VERSION").map(str::to_owned),
        cores.clone(),
        node_core,
        mock_core,
        strategy.to_possible_value().expect("named replay strategy").get_name(),
    );
    let leanvm_config = TileConfig::new(cores[0], Some(ThreadNiceness::Highest));
    let mut leanvm_tile = LeanVmTile::new(cores, ProverConfig::default(), tcaches, leanvm);
    let warm_up_start = Instant::now();
    leanvm_tile.start_prover();
    let warm_up_took = warm_up_start.elapsed();

    let slot_secs = spec.slot_duration_ms() / 1000;
    let ready = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let first_start_secs = (ready + START_MARGIN).as_millis().div_ceil(1000) as u64;
    let genesis = first_start_secs - first_slot * slot_secs;
    let mut ticker = SlotTicker::new(genesis, &spec, Duration::from_secs(4));
    let replay_clock = Arc::new(ReplayClock::default());
    ticker.set_replay_clock(replay_clock.clone());
    ticker.set_replay_aggregate_deadline_ms(deadline);
    let mut votes = Vec::new();
    for (&slot, curve) in slots.iter().zip(curves.iter().cycle()) {
        let start = ticker.slot_start(slot);
        votes.extend(curve.offsets_ms(vote_count).enumerate().map(|(position, ms)| DueVote {
            at: start + Nanos::from_millis(ms),
            slot,
            position,
        }));
    }
    let reads = slots
        .iter()
        .map(|&slot| ApiRead {
            at: ticker.pq_aggregate_due(slot, 0),
            slot,
            data_root: builder.data_root(slot),
        })
        .collect();

    let checkpoint = CheckpointState::trusted(&fixture.state, &spec, &[]);
    let genesis_validators_root = checkpoint.state().immutable.genesis_validators_root;
    let fork_digest = spec.fork_digest_at(first_slot / SLOTS_PER_EPOCH, &genesis_validators_root);
    let beacon_state = BeaconStateTile::new(
        ticker.clone(),
        spec.clone(),
        &SyncingConfig::default(),
        tcaches,
        handoff,
        false,
        checkpoint,
        None,
        EngineConfig::default().get_payload_timeout(),
    )
    .with_merge_policy(strategy.policy());

    let (outcome, result) = mpsc::channel();
    let slot = Nanos::from_millis(spec.slot_duration_ms());
    let gloas = first_slot / SLOTS_PER_EPOCH >= spec.gloas_fork_epoch;
    let slot_starts = SlotStarts {
        genesis: Nanos::from_secs(genesis),
        slot,
        attestation_due: slot * attestation_due_bps(gloas) / BASIS_POINTS,
    };
    fs::create_dir_all("target").map_err(|e| format!("target: {e}"))?;
    let out =
        PathBuf::from(format!("target/pq_replay-{first_start_secs}-{}.log", std::process::id()));
    let log = File::create_new(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    let mocked = MockedPqTile::new(
        ticker,
        votes,
        builder,
        GossipWriter::new(gossip, fork_digest),
        ApiStandIn::new(boundary, &slots, &[0], reads),
        Report::new(log, slot_starts, vote_count),
        replay_clock.clone(),
        slot_count - 1,
        outcome,
    );
    eprintln!(
        "pq_replay: leanVM warmed up in {warm_up_took:.1?}, genesis {genesis}, slots {slots:?}, \
         {vote_count} votes per slot, deadline {deadline} ms, log {}",
        out.display()
    );

    let shmem = ShmemDir::new().map_err(|e| e.to_string())?;
    let spine = SilverSpine::new_with_base_dir(shmem.path(), None);
    spine.start(None, None, |scoped| {
        // The allocator keeps the warm-up's memory per thread, so the thread
        // that warmed the prover up runs its tile.
        let run_leanvm = tile_runner(leanvm_tile, scoped, leanvm_config);
        attach_tile(
            beacon_state,
            scoped,
            TileConfig::new(node_core, Some(ThreadNiceness::Highest)),
        );
        attach_tile(mocked, scoped, TileConfig::background(Some(mock_core), None));
        run_leanvm();
    });
    let summary = result.recv().map_err(|_| "the replay ended without a report".to_owned())??;
    Ok(format!(
        "{}skipped  {:.3}s of idle replay time\n{summary}",
        setup.render(),
        replay_clock.skipped().as_secs()
    ))
}
