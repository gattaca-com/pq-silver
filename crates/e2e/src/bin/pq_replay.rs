//! Replays PQ votes through the real beacon tile and leanVM prover, with a
//! mocked controller and API tile. The last `--slots` fixture slots each get
//! `--votes` votes, timed by the `--arrivals` curve. All but the last warm up;
//! the last is measured. The replay ends once its reads are answered and no
//! merge is in flight. `--help` lists the flags. Build the fixture with
//! `pq_fixtures synth`; it sets the committee size.

use std::{
    collections::HashMap,
    env,
    ffi::{c_int, c_long},
    fs::File,
    path::PathBuf,
    process::ExitCode,
    sync::{Arc, mpsc},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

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
    ticker::{BASIS_POINTS, SlotTicker, attestation_due_bps},
};
use silver_config::{EngineConfig, SyncingConfig};
use silver_e2e::pq_replay::{
    ApiRead, ApiStandIn, ArrivalCurve, DueVote, GossipWriter, MockedPqTile, PqFixture, Report,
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
const USAGE: &str = "\
pq_replay --fixture DIR --arrivals T_MS:PERCENT,.. [--flag value]..

  --fixture DIR         fixture from `pq_fixtures synth`
  --arrivals CURVE      ms:percent points, or @FILE with one curve for all slots or one per slot
  --votes N             votes per slot                                  [1548]
  --slots N             fixture slots to replay, 1 to the fixture's     [2]
  --positions P,..      local aggregator positions in the committee     [3]
  --reads MS,..         when the API reads the proof, ms into the slot  [7200,9000]
  --policy POLICY       merge policy, below                             [devnet]
  --leanvm-cores N      cores the prover uses                           [7]
  --node-core N         beacon tile's CPU; leanVM takes the next ones   [0]
  --mock-core N         replay tile's CPU                               [8]
  --leanvm-version TEXT leanVM tag for the report's header
  --base-dir DIR        spine directory                                 [a temporary one]
  --out FILE            event log                                       [pq_replay.log]

POLICY is PRESET[,key=value].. :
  devnet                split:100,fit=105,size=per-second
  one-shot              hold one rate-2 aggregate merge to its latest start; blocks use devnet
  rule                  forecast a chain of rate-2 aggregate merges; blocks use devnet
  greedy                merge from the first vote, every vote that fits
  split:P               hold the first merge until it and a top-up of P% of its votes just fit
  start=vote|split:P
  fit=P                 a merge must end by the read with its plan scaled to P%
  size=fill|per-second  per-second stops a merge under a trace step when that proves more votes per second
  rate=1@MU|2           rate 1 for consumed merges from 2^MU trace words, or none; the last merge is always rate 2
  close=P               rate 1 only while a rate-2 top-up of P% of its votes fits after it
  growth=P|none         a multi-input merge's plan at most P% of the longest round trip;
                        a held start's merge is not limited

Environment: LEANVM_TIER picks leanVM's CPU build (x86v4 has no GFNI); RUST_LOG sets logging.
`just pq-aggregator` passes --fixture, --arrivals, --positions 0, --reads 7200,
--leanvm-cores 1 and --out target/pq_replay.log; flags after them win.
";

/// Lets the tiles start before the first replayed slot does.
const START_MARGIN: Duration = Duration::from_millis(500);

struct Args {
    flags: HashMap<String, String>,
}

impl Args {
    fn parse() -> Result<Self, String> {
        let argv: Vec<String> = env::args().skip(1).collect();
        let pairs = argv.chunks(2).map(|pair| match pair {
            [flag, value] if flag.starts_with("--") => Ok((flag[2..].to_owned(), value.clone())),
            _ => Err(format!("expected `--flag value`, got {pair:?}")),
        });
        Ok(Self { flags: pairs.collect::<Result<_, _>>()? })
    }

    fn get<T: std::str::FromStr>(&self, flag: &str, default: Option<T>) -> Result<T, String> {
        match self.flags.get(flag) {
            Some(value) => value.parse().map_err(|_| format!("--{flag}: cannot parse {value}")),
            None => default.ok_or(format!("--{flag} is required")),
        }
    }

    fn list(&self, flag: &str, default: &str) -> Result<Vec<u64>, String> {
        let value = self.flags.get(flag).map_or(default, String::as_str);
        value.split(',').map(|item| item.parse().map_err(|_| format!("--{flag}: {item}"))).collect()
    }

    fn policy(&self) -> Result<MergePolicy, String> {
        let Some(value) = self.flags.get("policy") else { return Ok(MergePolicy::devnet()) };
        value.parse().map_err(|error| format!("--policy: {error}"))
    }
}

fn main() -> ExitCode {
    keep_freed_memory();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .try_init()
        .ok();
    match run() {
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

fn run() -> Result<String, String> {
    if env::args().any(|arg| arg == "--help" || arg == "-h") {
        return Ok(USAGE.to_owned());
    }
    let args = Args::parse()?;
    let fixture = PqFixture::load(&args.get::<PathBuf>("fixture", None)?)?;
    let arrivals = args.flags.get("arrivals").ok_or("--arrivals is required")?;
    let file;
    let points = if let Some(path) = arrivals.strip_prefix('@') {
        file =
            std::fs::read_to_string(path).map_err(|error| format!("--arrivals {path}: {error}"))?;
        file.trim()
    } else {
        arrivals.as_str()
    };
    let vote_count = args.get("votes", Some(1548))?;
    let slot_count: usize = args.get("slots", Some(2))?;
    let positions = args.list("positions", "3")?;
    let reads_ms = args.list("reads", "7200,9000")?;
    let policy = args.policy()?;
    let leanvm_count = args.get("leanvm-cores", Some(7))?;
    let node_core = args.get("node-core", Some(0))?;
    let mock_core = args.get("mock-core", Some(8))?;
    let out: PathBuf = args.get("out", Some(PathBuf::from("pq_replay.log")))?;

    let available = fixture.slots.len();
    if !(1..=available).contains(&slot_count) {
        return Err(format!("--slots: 1 to {available}, got {slot_count}"));
    }
    let curves = points
        .lines()
        .enumerate()
        .map(|(line, points)| {
            points
                .trim()
                .parse::<ArrivalCurve>()
                .map_err(|error| format!("--arrivals line {}: {error}", line + 1))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if curves.len() != 1 && curves.len() != slot_count {
        return Err(format!("--arrivals expects 1 or {slot_count} curves, got {}", curves.len()));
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

    let mut leanvm_cores = silver_leanvm::physical_cores(node_core + 1);
    leanvm_cores.retain(|&core| core != mock_core);
    leanvm_cores.truncate(leanvm_count);
    let setup = RunSetup::new(
        args.flags.get("leanvm-version").cloned(),
        leanvm_cores.clone(),
        node_core,
        mock_core,
        &policy,
    );
    let leanvm_config = TileConfig::new(leanvm_cores[0], Some(ThreadNiceness::Highest));
    let mut leanvm_tile =
        LeanVmTile::new(leanvm_cores.clone(), ProverConfig::default(), tcaches, leanvm);
    let warm_up_start = Instant::now();
    leanvm_tile.start_prover();
    let warm_up_took = warm_up_start.elapsed();

    let slot_secs = spec.slot_duration_ms() / 1000;
    let ready = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let first_start_secs = (ready + START_MARGIN).as_millis().div_ceil(1000) as u64;
    let genesis = first_start_secs - first_slot * slot_secs;
    let ticker = SlotTicker::new(genesis, &spec, Duration::from_secs(4));
    let mut votes = Vec::new();
    for (&slot, curve) in slots.iter().zip(curves.iter().cycle()) {
        let start = ticker.slot_start(slot);
        votes.extend(curve.offsets_ms(vote_count).enumerate().map(|(position, ms)| DueVote {
            at: start + Nanos::from_millis(ms),
            slot,
            position,
        }));
    }
    let reads = (slots.iter())
        .flat_map(|&slot| {
            let (start, data_root) = (ticker.slot_start(slot), builder.data_root(slot));
            reads_ms.iter().map(move |&ms| ApiRead {
                at: start + Nanos::from_millis(ms),
                slot,
                data_root,
            })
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
    .with_merge_policy(policy);

    let (outcome, result) = mpsc::channel();
    let slot = Nanos::from_millis(spec.slot_duration_ms());
    let gloas = first_slot / SLOTS_PER_EPOCH >= spec.gloas_fork_epoch;
    let slot_starts = SlotStarts {
        genesis: Nanos::from_secs(genesis),
        slot,
        attestation_due: slot * attestation_due_bps(gloas) / BASIS_POINTS,
    };
    let log = File::create(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    let mocked = MockedPqTile::new(
        ticker,
        votes,
        builder,
        GossipWriter::new(gossip, fork_digest),
        ApiStandIn::new(boundary, &slots, &positions, reads),
        Report::new(log, slot_starts),
        slot_count - 1,
        outcome,
    );
    eprintln!(
        "pq_replay: leanVM warmed up in {warm_up_took:.1?}, genesis {genesis}, slots {slots:?}, \
         positions {positions:?}, reads {reads_ms:?} ms, log {}",
        out.display()
    );

    let base_dir = match args.flags.get("base-dir") {
        Some(dir) => (PathBuf::from(dir), None),
        None => {
            let shmem = ShmemDir::new().map_err(|e| e.to_string())?;
            (shmem.path().to_owned(), Some(shmem))
        }
    };
    let spine = SilverSpine::new_with_base_dir(&base_dir.0, None);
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
    Ok(setup.render() + &summary)
}
