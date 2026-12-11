# Silver

[![Release](https://img.shields.io/github/v/release/gattaca-com/silver?include_prereleases)](https://github.com/gattaca-com/silver/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A high-performance Ethereum consensus client.

Silver runs Fulu and Gloas. Prebuilt binaries are linux-x86_64 only.

Storage uses io_uring on Linux 5.15 or newer. Where io_uring is unavailable or
blocked, it falls back to a thread pool.

## Quick start (mainnet)

Silver works with any execution client (EL) that supports the engine API. This
example runs [ethrex](https://github.com/lambdaclass/ethrex) next to it:

```bash
curl -L https://github.com/gattaca-com/silver/releases/latest/download/silver-linux-x86_64 -o silver
curl -L https://github.com/lambdaclass/ethrex/releases/latest/download/ethrex-linux-x86_64 -o ethrex
chmod +x silver ethrex

openssl rand -hex 32 > jwt.hex

nohup ./ethrex --network mainnet --authrpc.jwtsecret jwt.hex > ethrex.log 2>&1 &
nohup ./silver --execution-endpoint http://localhost:8551 --jwt-secret jwt.hex > silver.out 2>&1 &
```

Open UDP ports 31133 (discovery) and 31123 (QUIC peers) to the internet. The
first start takes a few minutes to download a recent state.

An EL on another machine works too: point `--execution-endpoint` at its engine
API URL and give both the same JWT secret file.

To run it under systemd, with telemetry, see [running as a service](docs/running.md).

## Check it works

[Silver Surfer](crates/surfer/README.md) is a live dashboard for the node,
shipped in each release. Run it on the same machine:

```bash
curl -L https://github.com/gattaca-com/silver/releases/latest/download/silver_surfer-linux-x86_64 -o silver_surfer
chmod +x silver_surfer && ./silver_surfer
```

Or ask the beacon API on port 5051:

```bash
curl -s localhost:5051/eth/v1/node/syncing     # synced: "sync_distance":"0", "is_syncing":false
curl -s localhost:5051/eth/v1/node/peer_count  # "connected" well above zero
```

Logs go to `/tmp/logs/silver.<date>`.

### Verify the download

Each release file has a `.sha256` and a build attestation:

```bash
curl -sL https://github.com/gattaca-com/silver/releases/latest/download/silver-linux-x86_64.sha256 \
  | sed 's/silver-linux-x86_64/silver/' | sha256sum -c
gh attestation verify silver --repo gattaca-com/silver   # proves Silver's CI built it
```

## Networks

### hoodi or sepolia

```bash
./silver --network hoodi --execution-endpoint http://localhost:8551 --jwt-secret jwt.hex
```

The name brings the network's spec, bootnodes and checkpoint providers. Its
data lives in `~/.local/silver/<network>`.

### Devnet

On `pq-devnet-2-waggle-announce-pull`, default builds include SEACAST and metrics. Dissemination policy defaults to `woof_pull_only` (`[seacast] policy = "woof_pull_only"`, with `woof`, `seacast`, and `pull_only` available). With `woof_pull_only`, the source pushes chunks at publication. Other nodes announce the chunks they hold and serve them on request. PQ aggregates use WOOF with 64 plain chunks on the EIP-8529 Waggle topic `/eth2/{fork_digest}/beacon_aggregate_and_proof/ssz_snappy`. Set `woof = false` under `[seacast]` to use legacy SEACAST aggregate frames on the segment topic. Aggregate coverage checking is on by default, including for `woof` and `woof_pull_only`. Beacon State skips an incoming aggregate when one it already validated for the same vote and committee covers all its attesters. The gossip handler also uses coverage to rank and hold back redundant aggregates. Set `aggregate_coverage_check = false` to turn off coverage checking for received aggregates.

The validator gets the unsigned WOOF header with `aggregate_format=woof` and `aggregator_index` on `GET /eth/v2/validator/aggregate_attestation`. It returns the signed header and preparation ID to `POST /silver/v1/validator/aggregate_headers`. The proof stays on the beacon node. If the votes are already covered, the POST returns success after checking the header signature and sends no chunks. The validator retries transient failures with the same signed header and preparation ID during the duty slot. Use the matching Silver validator client with WOOF enabled. For a legacy node, run the validator client with `--woof=false`. Signed WOOF requires plain chunks, so leave `woof_coded` off.

Point `--network` at the devnet's published metadata directory:

```bash
./silver --network /path/to/<devnet>/metadata --execution-endpoint http://localhost:8551 --jwt-secret jwt.hex
```

Silver reads only these files from it:

| File | Use |
|---|---|
| `config.yaml` | The spec. Missing keys default to mainnet values. |
| `genesis.ssz` | The boot state until a checkpoint is persisted, then the chain's identity. Required. |
| `bootstrap_nodes.yaml` | The bootnodes, as a list of ENRs. Optional. |

Its data lives in a `~/.local/silver/devnet-<root>-<genesis time>` subdirectory.
Silver logs the path at startup.

## Flags

`silver --help` lists every flag, and `silver --version` prints the version.
Flags override the config file. The common ones are:

- `--network <name or dir>`
- `--config <path>`
- `--execution-endpoint <url>`
- `--jwt-secret <path>`

## Config file

Pass it with `--config <path>`. Every key is optional. Missing keys default to
mainnet values. An `[engine_config]` table, if present, needs both of its keys below. Unknown keys are ignored, so check spelling. A malformed config
stops Silver at startup.

```toml
network = "mainnet"
data_storage_dir = "/var/lib/silver"

[engine_config]
execution_endpoint = "http://127.0.0.1:8551"
jwt_secret = "/etc/silver/jwt.hex"
```

A supernode custodies every data column and joins every attestation subnet.
On mainnet it averages about 100 Mbit/s each way, but bursts reach about
500 Mbit/s. Its data directory holds about 400 GB:

```toml
data_column_custody_group_count = 128  # default 8
attestation_subnet_count = 64          # default 2
```

`data_column_custody_group_count` is a lower bound.
Validators attached through `prepare_beacon_proposer` raise custody to one group per 32 ETH of effective balance.
The count never falls, and is kept across restarts in `custody_group_count` in the data directory.
Data directory size grows with the count: 4096 ETH or more attached means custodying all 128 groups.

Incoming gossip is limited per connection. Set the sustained rate in bytes per second:

```toml
gossip_max_bytes_per_second = 50_000_000  # default 50 MB/s; must be positive
```

The allowance covers encoded gossip frames, including their length prefixes, before decompression.
Its burst capacity is the larger of one second's allowance and the maximum frame size plus its prefix.
Exceeding the allowance closes the connection, logs a warning, and increments `network.GossipRateLimitDisconnect`.
Each breach reports a `Fatal` misbehaviour to the peer manager, which bans the peer.

Inbound stream opens are limited per connection, with a burst of one second's allowance:

```toml
max_inbound_streams_per_second = 50  # default 50; must be positive
```

A stream over the limit is reset at accept with application error code 3.
Each reset increments `network.InboundStreamRateLimited` and reports a `LowTolerance` misbehaviour to the peer manager.

Silver's six tiles run on the cores in `tile_cores`. The number of cores picks how they share threads:

```toml
tile_cores = [0]     # optional; each core listed once, within the process's CPU set
background_core = 1  # optional; default is the core that runs Storage
```

Unset, `tile_cores` is the first core of the process's CPU set, as `taskset` or a container's cpuset gives it.
In a pod pinned to CPUs 1, 2, 5 and 6 it is `[1]`.

| Cores | Threads, one per core |
|---|---|
| 6 or more | one per tile; extra cores stay unused |
| 5 | BeaconState; Network; DataColumns; Controller; Storage + ApplicationBoundary |
| 4 | BeaconState; Network; DataColumns; Controller + Storage + ApplicationBoundary |
| 3 | BeaconState + Storage; DataColumns; Network + Controller + ApplicationBoundary |
| 2 | BeaconState + Storage; Network + Controller + DataColumns + ApplicationBoundary |
| 1 | all six |

The default is one core: all six tiles share one thread, which leaves the most cores to the leanVM prover.

Tiles on one thread take turns, so one long turn delays the rest.
On one core, a request can wait out an epoch transition, about 250 ms on mainnet.
[Tile layout](docs/tile-layout.md) gives the reason for each split.

Threads that are not tiles (logging, DNS lookups, disk I/O workers) run on `background_core`.
Unset, they share Storage's core, so they use no core outside `tile_cores`; `tile_cores = [3]` runs everything on core 3.
On a core that runs tiles they run only while those tiles sleep, except disk I/O workers.
The leanVM prover takes every physical core of the CPU set that `tile_cores` and `background_core` leave free.
It skips the sibling hyperthreads of those cores. `leanvm_cores` caps how many it takes.

### PQ aggregation

Set the strategy at the top level of the node’s TOML file, before any table headers.
The names match the replay’s `--strategy` option.

```toml
pq_aggregator_strategy = "predict-merge-time"  # default
```

`predict-merge-time` budgets time for a second merge. `predict-distribution` also forecasts
incoming votes. `greedy` starts with the first vote, and `one-shot` collects votes for a
single committee proof. For block proofs, `predict-distribution` and `one-shot` use
the `predict-merge-time` rules to merge incoming aggregates.

### Overriding a network's defaults

These `[chain_config]` keys replace the network's own values:

| Key | Replaces |
|---|---|
| `bootstrap_enrs` | the bootnodes |
| `checkpoint_sync_urls` | the checkpoint providers, or a devnet's `genesis.ssz` |
| `checkpoint_file` | the boot state, read on every start |

## Prometheus metrics

Official builds include the `metrics` Cargo feature. For a local build, use `cargo build --release -p silver --features metrics`.
Enable collection in the node configuration:

```toml
[metrics]
enabled = true
bind = "127.0.0.1:5054"
```

Scrape the dedicated listener with `curl http://127.0.0.1:5054/metrics`. Collection is disabled by default.
The application boundary tile publishes snapshots every second.
It looks for new metric sources once per epoch, so a source created by a tile appears within an epoch. Flux timer histograms count samples observed since the collector attached.
For example, `histogram_quantile(0.99, sum by (le, source) (rate(silver_timer_duration_seconds_bucket{channel="processing"}[5m])))` gives processing p99 by source.

| Metric | Type | Value |
|---|---|---|
| `beacon_head_slot` | Gauge | Canonical head slot from local Status. Can decrease after a reorg. |
| `beacon_clock_time_slot`, `slotclock_present_slot` | Gauge | Wall-clock slot computed from genesis and the network's slot duration. |
| `beacon_finalized_epoch` | Gauge | Finalized checkpoint epoch in the canonical head state. |
| `beacon_current_justified_epoch` | Gauge | Current justified checkpoint epoch in the canonical head state. |
| `beacon_peer_count`, `libp2p_peers` | Gauge | Number of distinct connected peers. |
| `beacon_reorgs_total` | Counter | Number of chain reorganizations detected by fork choice. |
| `beacon_current_active_validators` | Gauge | Number of validators active in the canonical head state's epoch, including slashed validators until their exit epoch. |

Use `beacon_clock_time_slot - beacon_head_slot` for the head's distance from the clock in slots. Skipped slots also contribute to that distance.

## PQ measurement events

Silver exports three families of the [PQ measurement spec](https://github.com/ethDreamer/pq-measurement-spec) (`eth.telemetry/0.6`) over OTLP gRPC:

| Selector | Exported |
| --- | --- |
| `pq` | `pq.context`, aggregate receipt, processing and publication, and the `pq.operation_*` events, as logs. |
| `cl` | `eth.cl.context`, and `eth.cl.object_publication`, `eth.cl.object_processed` and `eth.cl.object_stage` for signed blocks, as logs. |
| `bandwidth` | `eth.cl.traffic_context` as a log. No `eth.cl.gossip.*` counter is exported. |

Enable the export with `--telemetry-events=pq,cl,bandwidth`, or in the node configuration:

```toml
[telemetry]
events = ["pq", "cl", "bandwidth"]
endpoint = "http://xatu-sentry:4317"
```

`--telemetry-endpoint` overrides the endpoint, which is plain HTTP/2: TLS is not supported.
`OTEL_RESOURCE_ATTRIBUTES` must set `eth.node.id`, for example `OTEL_RESOURCE_ATTRIBUTES=eth.node.id=node-1`. It can also set `service.name`, which defaults to `silver`.
The exporter-health counters are served as `silver_events_total{group="pq_measurement"}` on the Prometheus listener.

Each family exports only what matches the specification exactly. Its context event declares every other hook unavailable, with the reason and the source location.

The `pq` family:

| Event | Exported |
| --- | --- |
| `pq.aggregate_received` | The first complete delivery to validation, once per GossipSub message ID or native WOOF aggregate ID in a 64-slot window. |
| `pq.aggregate_processed` | The first validation of a GossipSub aggregate: its verdict, validation finish, proof verification time, decoded vote and closure. `submitted`, `started` and `usable` are `not_exposed`; `admission` is `unknown`. |
| `pq.aggregate_publication` | Invocation of GossipSub fan-out or WOOF origin admission. The WOOF result records admission, suppression or failure. Handoff, local failures before invocation and `origin_dispatch` are outside this coverage. |
| `pq.operation_admitted`, `pq.operation_completed` | Each prover call, with its backend start and finish. A refused call has neither. |
| `pq.duty_scheduled`, `pq.duty_completed` | Not emitted: no hook reads the proposal schedule, the collection close or the selection. |

`pq.context` gives the reasons in `hooks` and `aggregate_transports`. For WOOF, the receipt is stamped after reassembly. Reconstruction readiness, incomplete receipt and piece progress are `not_exposed`. The table below describes the GossipSub hooks:

| Hook | Declared | Reason |
| --- | --- | --- |
| `receipt` | available | As the control tile passes the message to the beacon state tile. Decompression and deduplication come before. Network deliveries only. |
| `incomplete_receive` | not applicable | A gossiped aggregate is delivered whole or not at all. |
| `validation_start` | unavailable | The one clock read precedes the fork, slot-window and duplicate gates, and follows the acceptance rules of `precheck_pq_gossip`. |
| `validation_finish` | available | After proof verification for an accepted aggregate, else after the handler returns. |
| `usable` | unavailable | No clock is read where a proof enters the pool block production reads. `pool_outcome` reports the store of a merge input; a block packs the proof only after a later merge. |
| `publish` | available | Invocation only. The fan-out returns nothing, may reach no peer and reports no recipient count. Its acceptance is `origin_admission`. |
| `publish.origin_dispatch` | unavailable | A peer's outbound queue accepts the frame on the network tile, which is not passed the gossip ID. |
| `backend_start`, `backend_finish` | available | Around one prover call. The interval includes proof serialization. |
| `caller_scope` | unavailable | The aggregator reads no clock around the prover request. |

`pq.duty` on an operation names the duty its proof target serves. No duty record resolves it.

The `bandwidth` family declares every descriptor direction `not_exposed` in `eth.cl.traffic_context`:

| Direction | Reason |
| --- | --- |
| Receive | The count skips a publish entry without a data field. A frame over the peer's byte rate is dropped undecoded. |
| Transmit | The count parses each queued frame again for its payload length. A frame whose buffer slot is reused under that read is queued uncounted. |

The execution payload envelope descriptor is `not_applicable` when the fork schedule has no Gloas fork.

The `cl` family, for blocks, and for the receipt and publication of envelopes:

| Event | Blocks | Envelopes |
| --- | --- | --- |
| `eth.cl.object_publication` | The handoff of a local submission, then its fan-out (`accepted` at stage `network`), local refusal or suppression. Otherwise it expires with result `unknown`. | As for blocks. An ignored envelope is `failed` with reason `other`: that includes one parked for its unseen block, which is never sent. |
| `eth.cl.object_received` | The first delivery of a gossiped block to validation, once per gossip ID in a 64-slot window. | As for blocks. |
| `eth.cl.object_processed` | The first validation of a gossiped or locally submitted block. | Not emitted. |
| `eth.cl.object_stage` | `import` successes, and failures of relayed blocks. | Not emitted. |

Every other hook is declared in `eth.cl.context`, with its source location:

| Hook | Blocks | Envelopes | Reason |
| --- | --- | --- | --- |
| `handoff` | `available` | `available` | Read before the submission is copied and framed. |
| `network_result` | `available` | `available` | The fan-out returns nothing, may reach no peer and reports no recipient count. |
| `receipt` | `available` | `available` | Gossip deliveries only, after decompression and deduplication. |
| `decode` | `not_applicable` | `not_applicable` | Validation reads the SSZ in place. |
| `validation` | `available` | `not_exposed` | Blocks: the first validation only. Envelopes: one ignore covers a spec ignore and parking for an unseen block, and the later validation of a parked envelope has no hook. |
| `import` | `available` | `not_exposed` | Blocks: success once fork choice holds the block, before the head recompute. Failures of relayed blocks only, as `error/other`. A held block dropped before import has no `cancelled` result. |
| `payload_available` | `not_applicable` | `not_exposed` | Finalized sync skips the check, and a dropped wait has no hook. |
| `execution_validation` | `not_applicable` | `not_exposed` | The engine tile reports an engine error as `SYNCING`. |

Deferred retries, RPC and replay processing have no `eth.cl.object_processed`, nor do blocks received while syncing.
A block relayed on its gossip checks is `accepted` at the relay, so a later state transition reject is not reported as `rejected`.
Every publication has role `api_submission`: no duty record is exported for an `originator` to reference.
A block relayed on its gossip checks finishes validation `accepted` at the relay.
Its later state transition reject is an `import` stage, not a processing reject.
An unrelayed accepted block has `validation_finished` `not_exposed`: the clock is read after the fork choice insert.

## Docker and Kubernetes

Release images are available as GitHub packages:

```bash
docker pull ghcr.io/gattaca-com/silver:latest
```

`latest` follows the newest release. Pin a release tag, such as `v0.1.0-alpha.17`, to stay on one version.

Images contain the same Linux amd64 `silver` and `silver_surfer` binaries attached to the corresponding release.
Recent Docker releases block io_uring in their default seccomp profile. Silver then falls back to a thread pool for
disk I/O. To keep io_uring, use a profile that allows `io_uring_setup`, `io_uring_enter` and `io_uring_register`.
Each release links to its image tag and digest. Set `LOG_STDOUT=1` and `RUST_LOG` to configure container logs.

The image runs as UID 65532. Bind-mounted data directories must be writable by that UID, or by the user selected with `--user`.

Open Surfer inside a running Silver container:

```bash
docker exec -it <container> silver_surfer
```

For Kubernetes, install the [Helm chart](charts/silver/README.md):

```bash
helm upgrade --install silver oci://ghcr.io/gattaca-com/charts/silver \
  --devel --values silver-values.yaml
```

Releases are pre-releases, so Helm needs `--devel` to pick the newest one. Use `--version` to pin one instead.

The chart guide explains the required execution endpoint, JWT Secret, storage, and UDP networking.
Maintainers can find package setup and release instructions in [publishing](docs/publishing.md).

## Build from source

Requires Rust (pinned in `rust-toolchain.toml`) and `clang`.

```bash
cargo build --profile release-prod --locked --bin silver
```

Development commands live in the `justfile`.

## License

Silver is licensed under the [MIT licence](LICENSE), with one exception.
[`crates/crypto_simd/proof/lean/`](crates/crypto_simd/proof/lean/) and everything
under it are dedicated to the public domain under
[CC0 1.0](crates/crypto_simd/proof/lean/LICENSE).
