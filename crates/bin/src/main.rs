use std::{
    error::Error,
    ffi::{c_int, c_long},
    io,
    path::Path,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use clap::Parser;
use flux::{
    tile::{TileConfig, attach_tile},
    utils::{ThreadNiceness, directories::shmem_dir_queues},
};
use mimalloc::MiMalloc;
use quinn_proto::{Endpoint, EndpointConfig};
use silver_application_boundary::{ApplicationBoundaryTile, OtelEnvironment};
use silver_beacon_state::{BeaconStateTile, SlotTicker, ValidatorCustody};
use silver_beacon_state_data::SLOTS_PER_EPOCH;
use silver_columns::tile::DataColumnsTile;
#[cfg(feature = "alloc-profile")]
use silver_common::metrics::CountingAllocator;
use silver_common::{
    APP_NAME, ClientVersion, GossipTopic, Keypair, MAX_BLOBS_PER_BLOCK, MAX_CLUSTER_MESSAGE_BYTES,
    PeerId, PersistedCustody, ProtoIdentify, RPC_COLUMNS_BYTES, SilverSpine, TCache, TCacheId,
    TCacheProducer, TCacheTable,
    cell_store::{CellStoreConfig, GOSSIP_DELIVERY_RETENTION},
    column_util::data_column_sidecar_len,
    leanvm::MAX_STARK_PROOF_SIZE,
    profiler::enable_profiler,
    set_attestation_subnets_pq,
    ssz_view::NUMBER_OF_COLUMNS,
    tracing::initialise_tracing_log_in_background,
    typed,
};
use silver_config::Genesis;
use silver_control::{Controller, sync_engine::SyncEngine};
use silver_discovery::{DiscV5, Discovery};
use silver_gossip::GossipHandler;
use silver_httpcore::Bind;
use silver_leanvm::{LeanVmTile, ProverConfig};
use silver_network::{
    BacklogMarks, ClusterNodes, Context, InboundLimits, NetworkTile, P2p, TolerantCubicConfig, WaggleTopics,
};
use silver_peer::PeerManager;
use silver_storage::{latest_local_checkpoint, tile::StorageTile};

use crate::{
    args::Args,
    checkpoint::BootCheckpoint,
    cluster::ClusterStartup,
    layout::{BackgroundCore, CpuSet, Tiles},
};

mod args;
mod checkpoint;
mod cluster;
mod cluster_admin;
mod layout;

#[cfg(not(feature = "alloc-profile"))]
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[cfg(feature = "alloc-profile")]
#[global_allocator]
static GLOBAL: CountingAllocator<MiMalloc> = CountingAllocator(MiMalloc);

/// By default mimalloc returns memory idle for 10 ms to the OS. Each leanVM
/// proof then faults its working set back in, which dominated merge time.
/// leanVM's own bindings keep freed memory the same way, through jemalloc.
fn keep_freed_memory() {
    // `mi_option_purge_delay` in mimalloc v2; libmimalloc-sys has no constant.
    const PURGE_DELAY: c_int = 15;
    unsafe extern "C" {
        fn mi_option_set(option: c_int, value: c_long);
    }
    // SAFETY: mimalloc is linked as the global allocator, and the option exists.
    unsafe { mi_option_set(PURGE_DELAY, -1) };
}

/// Normal Raft protocol messages only.
const CLUSTER_MESSAGE_TCACHE_SIZE: usize = 1 << 22;

/// By-root request payloads: one root list per request.
const CONTROL_RPC_TCACHE_SIZE: usize = 1 << 20;

/// Attester shufflings, one `u32` per active validator: three epochs of a
/// two-million-validator set, so the two the validator API serves never wait
/// on the one being written.
const BEACON_STATE_TCACHE_SIZE: usize = 1 << 25;
/// Proofs the leanVM tile serves, each at most one STARK proof and its
/// attestations, from the oldest live target's to the newest.
const PQ_OUTPUT_TCACHE_SIZE: usize = 1 << 27;
const _: () = assert!(PQ_OUTPUT_TCACHE_SIZE >= 64 * MAX_STARK_PROOF_SIZE);
/// Every column of a full block is about 6 MiB.
const PROPOSED_COLUMNS_TCACHE_SIZE: usize = 1 << 24;
const _: () = assert!(
    PROPOSED_COLUMNS_TCACHE_SIZE >=
        2 * NUMBER_OF_COLUMNS * data_column_sidecar_len(MAX_BLOBS_PER_BLOCK),
    "two held proposals must fit without wrapping"
);

/// The commit stays first: telemetry reads the first field as the commit.
const BUILD_INFO: &str = concat!(env!("SILVER_BUILD_COMMIT"), " · ", env!("SILVER_RELEASE_TAG"));

const CLIENT_VERSION: ClientVersion = ClientVersion::silver(env!("SILVER_BUILD_COMMIT"));

fn publish_build_info() -> io::Result<()> {
    let dir = shmem_dir_queues(APP_NAME);
    std::fs::create_dir_all(&dir)?;
    let started = humantime::format_rfc3339_seconds(SystemTime::now());
    std::fs::write(dir.join("build-info"), format!("{BUILD_INFO} · {started}"))
}

fn main() -> Result<(), Box<dyn Error>> {
    keep_freed_memory();
    let mut args = Args::parse();
    if let Some(command) = args.command.take() {
        if let Err(error) = command.run() {
            eprintln!("silver: {error}");
            std::process::exit(1);
        }
        return Ok(());
    }

    let mut config = args.config()?;
    #[cfg(feature = "seacast")]
    if config.seacast.woof && config.seacast.woof_coded && config.seacast_aggregates() {
        return Err("signed WOOF requires plain chunks: set [seacast] woof_coded = false".into());
    }
    let prover_config = prover_config(config.take_prover())?;
    let cpu_set = CpuSet::of_process()?;
    let tile_cores = cpu_set.tile_cores(config.tile_cores());
    cpu_set.check(tile_cores.iter().copied().chain(config.background_core()))?;
    let background = BackgroundCore::new(tile_cores, config.background_core());
    silver_log::set_background_core(background.core, background.shares_tiles);

    let build_info_log = format!("silver build info: {BUILD_INFO}");
    let _tracing = initialise_tracing_log_in_background(
        "silver",
        10,
        None,
        false,
        true,
        Some(&build_info_log),
    );
    if let Err(e) = silver_log::counts::enable(APP_NAME) {
        silver_log::error!(%e, "log counts disabled");
    }
    silver_log::debug!("start");
    silver_log::info!(?tile_cores, ?background, ?cpu_set, "cores");
    config.log_warnings();

    // `#[timed]` is inert until a process opts in.
    enable_profiler(APP_NAME);

    silver_log::info!("loaded config: {config:#?}");
    #[cfg(not(feature = "metrics"))]
    if config.metrics.enabled {
        return Err("metrics.enabled requires building silver with --features metrics".into());
    }
    let chain_config = config.chain()?;
    chain_config.require_pq_from_genesis()?;
    chain_config.require_committee_count_in_range()?;
    chain_config.require_committee_counts_valid()?;
    chain_config.require_subnet_count_in_range()?;
    set_attestation_subnets_pq(chain_config.spec.attestation_subnet_count_pq as usize);
    chain_config.claim_data_dir_preset()?;
    chain_config.claim_data_dir_committee_counts(
        latest_local_checkpoint(&chain_config.data_dir).is_some(),
    )?;
    if config.pbs().is_some() {
        return Err("PQ has no PBS: remove the [pbs] table and --pbs-endpoint".into());
    }
    let io_worker_cores: &'static [usize] = Box::leak(Box::new([background.core]));

    let boot_checkpoint = BootCheckpoint::load(&chain_config)
        .inspect_err(|e| silver_log::error!(%e, "no boot checkpoint"))?;
    let booting_from_local_checkpoint = !boot_checkpoint.is_empty();
    silver_log::info!("boot state loaded: {booting_from_local_checkpoint}");

    let genesis = Genesis::from_state(boot_checkpoint.ssz())?;

    let wall_epoch = chain_config.wall_epoch(&genesis);
    let fork_digest = chain_config.fork_digest(&genesis)?;
    silver_log::info!("loaded config with fork digest: {}", hex::encode(fork_digest));

    publish_build_info()?;
    chain_config.node_chain(&genesis).publish()?;

    // TCaches
    let network_ingress_producer =
        TCache::producer(TCacheId::NetworkIngress, config.incoming_gossip_tcache_size());
    let control_processing_producer =
        TCache::producer(TCacheId::ControlProcessing, config.incoming_gossip_ssz_tcache_size());
    let control_gossip_producer =
        TCache::producer(TCacheId::ControlGossip, config.outgoing_gossip_tcache_size());
    let network_processing_producer =
        TCache::producer(TCacheId::NetworkProcessing, config.incoming_rpc_tcache_size());
    let rpc_columns_producer = TCache::producer(TCacheId::RpcColumns, RPC_COLUMNS_BYTES);
    let boundary_processing_producer = TCache::producer(
        TCacheId::BoundaryProcessing,
        config.engine_config().incoming_engine_resp_tcache_size,
    );
    let cluster_cache_bytes = if config.cluster_config().is_some() {
        4 * MAX_CLUSTER_MESSAGE_BYTES
    } else {
        CLUSTER_MESSAGE_TCACHE_SIZE
    };
    let cluster_inbound_producer = TCache::producer(TCacheId::ClusterInbound, cluster_cache_bytes);
    let cluster_outbound_producer =
        TCache::producer(TCacheId::ClusterOutbound, cluster_cache_bytes);
    let control_rpc_producer = TCache::producer(TCacheId::ControlRpc, CONTROL_RPC_TCACHE_SIZE);
    let storage_delivery_producer =
        TCache::producer(TCacheId::StorageDelivery, config.outgoing_rpc_tcache_size());
    let beacon_state_handoff_producer =
        TCache::producer(TCacheId::BeaconStateHandoff, BEACON_STATE_TCACHE_SIZE);
    let proposed_columns_producer =
        TCache::producer(TCacheId::ProposedColumns, PROPOSED_COLUMNS_TCACHE_SIZE);
    let pq_input_producer = TCache::producer(TCacheId::PqInput, config.pq_input_tcache_size());
    let pq_output_producer = TCache::producer(TCacheId::PqOutput, PQ_OUTPUT_TCACHE_SIZE);

    // Tiles.
    let keypair = Keypair::load_or_create(Path::new(&chain_config.data_dir))?;
    let enr_fork_id = chain_config.spec.enr_fork_id(wall_epoch, fork_digest);
    let persisted_custody = PersistedCustody::new(Path::new(&chain_config.data_dir));
    let custody_group_count =
        persisted_custody.load()?.map_or(0, |raised| raised.custody_group_count);
    let custody_group_count = custody_group_count.max(config.custody_group_count());
    let mut local_enr = config.enr(&keypair, enr_fork_id, custody_group_count)?;

    let spec = Arc::new(chain_config.spec.clone());
    let ticker = SlotTicker::new(genesis.unix_secs, &spec, chain_config.playload_lookahead());

    // Long-lived subnets: advertised from boot (peer retention exempts us
    // from excess-peer pruning); the gossip subscriptions themselves
    // activate once Following — see `Controller::long_lived_pending`.
    let boot_wall_slot = ticker.current_slot();
    let boot_epoch = boot_wall_slot / SLOTS_PER_EPOCH;
    let attnet_count = config.attestation_subnet_count();
    let subnets =
        local_enr.node_id().attestation_subnets(spec.fork_at(boot_epoch), boot_epoch, attnet_count);
    let boot_format = spec.fork_at(boot_epoch);
    let mut gossip_topics = config.gossip_topics()?;
    let woof_aggregates =
        cfg!(feature = "seacast") && config.seacast_aggregates() && config.seacast.woof;
    // EIP-8529 announces every aggregate a node holds; a covered one ignored
    // or held back would not be. So under the WOOF preset the check is off
    // unless set.
    let woof_preset = woof_aggregates && config.seacast.policy.is_woof();
    let aggregate_coverage_check = config.aggregate_coverage_check().unwrap_or(!woof_preset);
    // Bodies of a segmented kind come as segments, where the boot fork has the
    // segment topics.
    #[cfg(feature = "seacast")]
    if config.seacast_segments_only() &&
        GossipTopic::BeaconAggregateAndProofSegment.supports_format(boot_format)
    {
        let (aggregates, payloads) = (config.seacast_aggregates(), config.seacast_payloads());
        gossip_topics.retain(|&topic| {
            (topic != GossipTopic::ExecutionPayload || !payloads) &&
                (topic != GossipTopic::BeaconAggregateAndProof || !aggregates)
        });
    }
    if woof_aggregates {
        gossip_topics.retain(|topic| {
            !matches!(
                topic,
                GossipTopic::BeaconAggregateAndProof | GossipTopic::BeaconAggregateAndProofSegment
            )
        });
    }
    let mut configured_attnets = 0u64;
    let mut long_lived_syncnets = config.sync_committee_subnets().long_lived();
    // Configured subnet topics subscribe at boot, so duties never leave them.
    for topic in &gossip_topics {
        match *topic {
            GossipTopic::BeaconAttestation(subnet) => configured_attnets |= 1 << subnet,
            GossipTopic::SyncCommittee(subnet) => long_lived_syncnets |= 1 << subnet,
            _ => {}
        }
    }
    let long_lived_attnets = u64::from_le_bytes(subnets) | configured_attnets;
    let advertised = long_lived_attnets & silver_common::attestation_subnet_mask(boot_format);
    local_enr.set_attnets(advertised.to_le_bytes(), keypair.secret_key())?;
    local_enr.set_syncnets(
        if boot_format == silver_common::ForkName::Pq { 0 } else { long_lived_syncnets },
        keypair.secret_key(),
    )?;
    silver_log::info!(enr = local_enr.to_base64(), "local ENR on startup");

    // Cluster configuration
    let data_dir = Path::new(&chain_config.data_dir);
    let cluster_startup = match config.cluster_config() {
        Some(cluster) => Some(ClusterStartup::new(cluster, &local_enr, data_dir)?),
        None => {
            ClusterStartup::warn_unused_journal(data_dir);
            None
        }
    };

    let discv5_addr = config.discovery_bind_addr().expect("no discovery port");
    let p2p_addr = config.p2p_bind_addr().expect("no p2p port");
    let mut discv5 =
        DiscV5::new(config.discovery_config(), *keypair.secret_key(), local_enr, fork_digest);

    let trusted_peers = config.trusted_peers().to_vec();
    let trusted_peer_ips = trusted_peers
        .iter()
        .filter_map(|peer| {
            Some((PeerId::from_secp256k1_pubkey(&peer.enr.public_key().serialize()), peer.ip()?))
        })
        .collect();

    let congestion = TolerantCubicConfig::new(
        config.congestion_delay_rounds(),
        config.congestion_delay_scale(),
        config.congestion_delay_common(),
    );
    let backlog_marks =
        BacklogMarks { high: config.gossip_backlog_high(), low: config.gossip_backlog_low() };
    let server_config = silver_network::create_server_config(&keypair, &congestion)?;
    let p2p_endpoint = P2p::new(
        keypair,
        Endpoint::new(
            Arc::new(EndpointConfig::default()),
            Some(Arc::new(server_config)),
            false,
            None,
        ),
        config.max_connections(),
        trusted_peer_ips,
        InboundLimits {
            gossip_bytes_per_second: config.gossip_max_bytes_per_second(),
            streams_per_second: config.max_inbound_streams_per_second(),
        },
        congestion,
        backlog_marks,
    );
    let identify = config.identify(&keypair)?;

    let now = Instant::now();

    for enr in &chain_config.bootstrap_enrs {
        discv5.add_enr(enr, now);
    }

    let das_custody_groups = local_enr.node_id().custody_groups(custody_group_count as u8);
    for i in 0..128 {
        if das_custody_groups & (1 << i) != 0 {
            gossip_topics.push(GossipTopic::DataColumnSidecar(i));
        }
    }

    let partial_columns = config.partial_columns();

    let cell_config = CellStoreConfig::new(spec.clone(), u128::MAX, GOSSIP_DELIVERY_RETENTION)
        .map_err(|error| format!("cell store configuration: {error:?}"))?;
    let control_slot_producer =
        TCache::producer(TCacheId::ControlSlot, cell_config.cache_capacity());
    let (cell_slot, cell_slot_start) = ticker.current_slot_start();

    // Every tile opens the consumers it reads through in `try_init`.
    let tcaches = TCacheTable::from_iter([
        network_ingress_producer.cache_ref(),
        control_processing_producer.cache_ref(),
        control_gossip_producer.cache_ref(),
        network_processing_producer.cache_ref(),
        rpc_columns_producer.cache_ref(),
        boundary_processing_producer.cache_ref(),
        cluster_inbound_producer.cache_ref(),
        cluster_outbound_producer.cache_ref(),
        control_rpc_producer.cache_ref(),
        storage_delivery_producer.cache_ref(),
        beacon_state_handoff_producer.cache_ref(),
        control_slot_producer.cache_ref(),
        proposed_columns_producer.cache_ref(),
        pq_input_producer.cache_ref(),
        pq_output_producer.cache_ref(),
    ]);

    let p2p_context = Context {
        gossip_producer: network_ingress_producer,
        rpc_producer: network_processing_producer,
        rpc_columns_producer,
        identify: Some(ProtoIdentify::from((&identify, &keypair))),
        cluster_nodes: config.cluster_config().map(|_| ClusterNodes::default()),
        cluster_inbound_producer,
        evict_ingress: None,
        partial_columns: partial_columns.supports_sending(),
        reader: typed::Reader::new(tcaches),
        waggle: WaggleTopics::new(woof_aggregates),
    };
    p2p_context.assert_ingress_capacity();
    let network_tile = NetworkTile::new(discv5_addr, discv5, p2p_addr, p2p_endpoint, p2p_context)?;

    #[cfg_attr(not(feature = "seacast"), expect(unused_mut))]
    let mut gossip_handler = GossipHandler::new(
        tcaches,
        control_processing_producer,
        pq_input_producer,
        control_gossip_producer,
        Some(silver_common::GossipDomain::new(fork_digest, spec.fork_at_slot(boot_wall_slot))),
        Duration::from_millis(spec.slot_duration_ms()),
    )?;
    #[cfg(feature = "seacast")]
    gossip_handler.set_seacast_payload_only(config.seacast_payload_only());
    #[cfg(feature = "seacast")]
    gossip_handler.set_seacast_segments_only(config.seacast_segments_only());
    #[cfg(feature = "seacast")]
    gossip_handler.set_seacast_aggregates(config.seacast_aggregates());
    #[cfg(feature = "seacast")]
    gossip_handler.set_seacast_payloads(config.seacast_payloads());
    #[cfg(feature = "seacast")]
    {
        // The exporter looks for new counter files once an epoch: make this
        // one before it first looks.
        if let Err(error) = silver_gossip::SeacastCounters::init() {
            silver_log::warn!(%error, "seacast counters");
        }
        let s = config.seacast;
        gossip_handler.set_seacast_tuning(silver_gossip::SeacastTuning {
            policy: s.policy,
            r: s.r,
            r_fast: s.r_fast,
            slow_push_pct: s.slow_push_pct,
            fast_push_pct: s.fast_push_pct,
            slow_offer_pct: s.slow_offer_pct,
            slow_ask_pct: s.slow_ask_pct,
            offer_peers: s.offer_peers,
            link_slow_for: Duration::from_millis(s.link_slow_ms),
            uplink_bps: f64::from(s.uplink_mbps) * 1e6,
            fast_uplink_bps: f64::from(s.fast_uplink_mbps) * 1e6,
            stripe_uplink_bps: f64::from(s.stripe_uplink_mbps) * 1e6,
            waggle_control_stream: s.waggle_control_stream,
            woof: s.woof,
            woof_coded: s.woof_coded,
            retention_slots: s.retention_slots,
            aggregate_coverage_check,
        });
    }

    let mut control_tile = Controller::new(
        PeerManager::new(
            keypair.peer_id(),
            trusted_peers,
            gossip_topics,
            config.peer_score_params(),
            config.syncing_config(),
            fork_digest,
            local_enr.into(),
            das_custody_groups,
        ),
        gossip_handler,
        control_rpc_producer,
        tcaches,
        cluster_outbound_producer,
        cluster_startup.as_ref().map(|cluster| cluster.config.clone()),
        SyncEngine::new(
            config.syncing_config(),
            booting_from_local_checkpoint,
            das_custody_groups,
            spec.clone(),
        ),
        spec.clone(),
        long_lived_attnets,
        long_lived_syncnets,
    )?;
    control_tile.set_attestation_subnet_assignment(
        local_enr.node_id(),
        attnet_count,
        configured_attnets,
    );
    control_tile = control_tile
        .with_io_worker_cores(io_worker_cores)
        .with_data_columns_cache(
            cell_config.clone(),
            das_custody_groups,
            control_slot_producer,
            cell_slot,
            cell_slot_start,
            partial_columns,
        )
        .map_err(|error| format!("cell store construction: {error:?}"))?;

    let checkpoint = boot_checkpoint.decompose(&chain_config.spec);
    control_tile
        .set_gossip_clock(ticker.clone(), &checkpoint.state().immutable.genesis_validators_root);
    let leanvm_ticker = ticker.clone();
    let mut beacon_state_tile = BeaconStateTile::new(
        ticker,
        spec.clone(),
        &config.syncing_config(),
        tcaches,
        beacon_state_handoff_producer,
        !config.disable_weak_subjectivity_check(),
        checkpoint,
        config.suggested_fee_recipient(),
        config.engine_config().get_payload_timeout(),
        ValidatorCustody::new(local_enr.node_id(), custody_group_count),
        config.surround_epochs(),
    );
    beacon_state_tile.set_aggregate_coverage_check(aggregate_coverage_check);
    let state_reader = beacon_state_tile.reader();

    let storage_tile = StorageTile::new(
        tcaches,
        storage_delivery_producer,
        state_reader,
        das_custody_groups,
        spec.clone(),
        chain_config.data_dir.clone(),
        booting_from_local_checkpoint,
        io_worker_cores,
    )?
    .with_retention(config.retention())
    .with_genesis_block(
        genesis,
        (beacon_state_tile.head_state_slot() == 0).then(|| beacon_state_tile.head_block_root()),
        || match beacon_state_tile.signed_genesis_block()? {
            Some(block) => Ok(Some(block)),
            None => BootCheckpoint::genesis_block(&chain_config),
        },
    )?;

    let state_reader = beacon_state_tile.reader();
    let data_columns_tile = DataColumnsTile::new(
        tcaches,
        state_reader,
        das_custody_groups,
        spec.clone(),
        SlotTicker::new(genesis.unix_secs, &spec, chain_config.playload_lookahead()),
        proposed_columns_producer,
    )
    .with_data_columns_cache(cell_config, das_custody_groups, cell_slot, cell_slot_start)
    .map_err(|error| format!("cell store construction: {error:?}"))?;

    let beacon_api_binds =
        config.beacon_api_bind().iter().map(String::as_str).map(Bind::parse).collect::<Vec<_>>();
    let application_boundary_tile = ApplicationBoundaryTile::new(
        &beacon_api_binds,
        config.beacon_api_allowed_hosts(),
        config.beacon_api_max_connections(),
        config.beacon_api_idle_timeout(),
        &keypair,
        local_enr,
        &identify,
        &spec,
        beacon_state_tile.reader(),
        config.engine_config(),
        config.pbs(),
        config.builder_bid_timeout(),
        tcaches,
        boundary_processing_producer,
        CLIENT_VERSION,
    );

    #[cfg(feature = "metrics")]
    let application_boundary_tile = {
        let mut tile = application_boundary_tile;
        if config.metrics.enabled {
            let addr = tile.listen_metrics(config.metrics.bind, shmem_dir_queues(APP_NAME))?;
            silver_log::info!(%addr, "Prometheus metrics listening");
        }
        tile
    };

    let mut leanvm_cores =
        silver_leanvm::physical_cores(tile_cores.iter().copied().chain([background.core]));
    if let Some(count) = config.leanvm_cores() {
        if count > leanvm_cores.len() {
            let free = leanvm_cores.len();
            silver_log::warn!(count, free, "leanvm_cores asks for more cores than are free");
        }
        leanvm_cores.truncate(count);
    }
    if leanvm_cores.is_empty() {
        silver_log::warn!("no leanVM prover: no free cores, or leanvm_cores = 0");
    } else {
        silver_log::info!(?leanvm_cores, "leanVM prover cores");
    }
    // Without a prover the tile only stores inputs and seeds block proofs,
    // unpinned.
    let leanvm_tile_config = match leanvm_cores.first() {
        Some(&core) => TileConfig::new(core, Some(ThreadNiceness::Highest)),
        None => TileConfig::background(None, Some(flux::timing::Duration::from_millis(1))),
    };
    let mut application_boundary_tile = application_boundary_tile;
    if !config.telemetry.events.is_empty() {
        application_boundary_tile.export_telemetry(
            &config,
            &OtelEnvironment::read()?,
            env!("SILVER_BUILD_COMMIT"),
            leanvm_cores.len(),
            &spec,
            beacon_state_tile.reader(),
        )?;
    }
    let leanvm_tile = LeanVmTile::new(
        leanvm_cores,
        prover_config,
        tcaches,
        pq_output_producer,
        leanvm_ticker,
        config.pq_aggregator_strategy.into(),
    );

    let tiles = Tiles {
        network: network_tile,
        control: control_tile,
        beacon_state: beacon_state_tile,
        data_columns: data_columns_tile,
        storage: storage_tile,
        api: application_boundary_tile,
    };
    SilverSpine::new(None).start(None, None, |spine| {
        // First, so it subscribes to `pq_inputs` before the beacon state tile
        // sends its first round of validator keys.
        attach_tile(leanvm_tile, spine, leanvm_tile_config);
        tiles.attach(tile_cores, spine);
        // `start` pinned this thread to the CPU set's last core. Moved only
        // now: tile threads inherit its scheduling policy.
        silver_log::boot_in_background();
    });

    Ok(())
}

fn prover_config(table: toml::Table) -> Result<ProverConfig, String> {
    table.try_into().map_err(|error: toml::de::Error| {
        format!("[prover] config: {}", error.to_string().trim_end())
    })
}

#[cfg(test)]
mod tests {
    use super::prover_config;

    #[test]
    fn prover_table_parses_or_names_itself() {
        assert!(prover_config(toml::Table::new()).is_ok());
        let Err(error) = prover_config("unknown = 1".parse().unwrap()) else {
            panic!("an unknown field was accepted");
        };
        assert!(error.starts_with("[prover] config: "), "{error}");
        assert!(error.contains("unknown"), "{error}");
        assert!(!error.ends_with('\n'), "{error:?}");
    }
}
