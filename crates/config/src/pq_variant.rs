use std::{fs, io, path::Path};

use serde::Deserialize;
use silver_common::{ATTESTATION_SUBNETS_PQ, Error, ssz_view::MAX_COMMITTEES_PER_SLOT_PQ};

use crate::{ChainConfig, Config, SeacastPolicy, default_usize};

impl ChainConfig {
    /// `CommitteeBits` has `MAX_COMMITTEES_PER_SLOT_PQ` bits.
    pub fn require_committee_count_in_range(&self) -> Result<(), Error> {
        let configured = self.spec.pq.x_max_committee_count_per_slot;
        if !(1..=MAX_COMMITTEES_PER_SLOT_PQ as u64).contains(&configured) {
            return Err(Error::ConfigError(format!(
                "{} sets X_MAX_COMMITTEE_COUNT_PER_SLOT {configured}; it must be within \
                 1..={MAX_COMMITTEES_PER_SLOT_PQ}",
                self.spec.network_name(),
            )));
        }
        Ok(())
    }

    pub fn require_committee_counts_valid(&self) -> Result<(), Error> {
        let Some(count) = self.spec.invalid_committee_count() else {
            return Ok(());
        };
        Err(Error::ConfigError(format!(
            "{} sets X_COMMITTEE_COUNTS {:?}; {count} must be a power of two, at most \
             X_MAX_COMMITTEE_COUNT_PER_SLOT {}, and listed once",
            self.spec.network_name(),
            self.spec.pq.x_committee_counts,
            self.spec.pq.x_max_committee_count_per_slot,
        )))
    }

    /// Subnet prefixes take `log2` of the count, and the attnets a node tracks
    /// per aggregator fit 16 subnets.
    pub fn require_subnet_count_in_range(&self) -> Result<(), Error> {
        let configured = self.spec.pq.attestation_subnet_count_pq;
        if !configured.is_power_of_two() || configured > ATTESTATION_SUBNETS_PQ as u64 {
            return Err(Error::ConfigError(format!(
                "{} sets ATTESTATION_SUBNET_COUNT_PQ {configured}; it must be a power of two, at \
                 most {ATTESTATION_SUBNETS_PQ}",
                self.spec.network_name(),
            )));
        }
        Ok(())
    }

    /// Binds `data_dir` to `X_COMMITTEE_COUNTS`. A state persisted under
    /// another list holds committees this one does not give. No marker: the
    /// list was empty.
    pub fn claim_data_dir_committee_counts(&self, holds_state: bool) -> Result<(), Error> {
        let dir = Path::new(&self.data_dir);
        let marker = dir.join("committee_counts");
        let configured = format!("{:?}", self.spec.pq.x_committee_counts);
        let found = match fs::read_to_string(&marker) {
            Ok(found) => found,
            Err(e) if e.kind() == io::ErrorKind::NotFound => "[]".into(),
            Err(e) => return Err(e.into()),
        };
        if found == configured {
            return Ok(());
        }
        if holds_state {
            return Err(Error::ConfigError(format!(
                "{} holds states of X_COMMITTEE_COUNTS {found}, but {} sets {configured}",
                dir.display(),
                self.spec.network_name(),
            )));
        }
        fs::create_dir_all(dir)?;
        Ok(fs::write(marker, configured)?)
    }
}



#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum PqAggregatorStrategy {
    /// Let the first batch grow while there is still time to prove it
    /// and add as many votes again before the deadline.
    #[default]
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

/// SEACAST's push degrees and its bounds on slow links. Read by a build with
/// the `seacast` feature only.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SeacastConfig {
    /// Dissemination policy (`woof`, `woof_pull_only`, `seacast`, or
    /// `pull_only`). Defaults to `woof_pull_only`, with source pushes only.
    pub policy: SeacastPolicy,
    /// Peers a chunk is pushed to (`R`) under `seacast` / `pull_only`.
    pub r: usize,
    /// Peers on links not slow a chunk is pushed to, at most (`R_FAST`).
    pub r_fast: usize,
    /// A peer on a slow link is pushed up to this share of a coded group's
    /// chunks, in percent, counting what it is known to hold; 100 is no bound.
    pub slow_push_pct: u8,
    /// As `slow_push_pct`, of a peer on a link that is not slow. At 50 it is
    /// pushed the chunks it needs to decode, and the rest of a group go to
    /// the peers not yet full, the slow links' among them.
    pub fast_push_pct: u8,
    /// A peer on a slow link is offered up to this share of a coded
    /// group's chunks, in percent, counting what it is known to hold.
    pub slow_offer_pct: u8,
    /// A slow link is asked for chunks of a coded group until the node holds
    /// or has asked for this share of them, in percent.
    pub slow_ask_pct: u8,
    /// The most peers a chunk is offered to as it is forwarded, and a group
    /// as it is published.
    pub offer_peers: usize,
    /// A link is slow from its gossip falling behind until it has caught up
    /// and this long has passed since it last fell behind, in milliseconds.
    pub link_slow_ms: u64,
    /// The node's uplink, in Mbit/s (`UPLINK`): sizes the node-wide send
    /// window, and from `fast_uplink_mbps` the node pushes to `R_FAST`
    /// ([c17]) and from `stripe_uplink_mbps` a source stripes over every link
    /// ([c13]).
    pub uplink_mbps: u32,
    /// The uplink from which a node is of the fast class ([c17]), in Mbit/s.
    pub fast_uplink_mbps: u32,
    /// The uplink from which a source stripes ([c13]), in Mbit/s.
    pub stripe_uplink_mbps: u32,
    /// Legacy SEACAST messages without pieces use a separate Waggle control
    /// topic (the urgent lane in `seacast-bindings.md` §3). By default they
    /// use the chunk topic. WOOF uses one topic for all aggregate messages.
    pub waggle_control_stream: bool,
    /// An aggregate travels in the messages of EIP-8529 (WOOF): its
    /// `AggregateID`, its header with the first chunk to a peer, its proof in
    /// 64 chunks, HAVE and WANT as a `ProofChunkMetadata`. A peer's stream of
    /// the topic is its JOIN and its GRAFT. Off: in SEACAST's own frames.
    /// Every node of a network runs the same.
    pub woof: bool,
    /// The experimental coded mode is unavailable with signed WOOF.
    /// Leave off to use the draft EIP's 64 plain slices.
    pub woof_coded: bool,
    /// Whole slots a group is kept after its own; where any, it is kept past
    /// the last by the gossip clock disparity. Unset, the default: none, and
    /// for an aggregate under a WOOF policy the EIP's tracking window, two
    /// slots.
    pub retention_slots: Option<u64>,
}

impl Default for SeacastConfig {
    fn default() -> Self {
        Self {
            policy: SeacastPolicy::WoofPullOnly,
            r: 2,
            r_fast: 6,
            slow_push_pct: 100,
            fast_push_pct: 100,
            slow_offer_pct: 50,
            slow_ask_pct: 50,
            offer_peers: usize::MAX,
            // Two slots: a mark set in one slot's burst holds at the next.
            link_slow_ms: 24_000,
            uplink_mbps: 50,
            fast_uplink_mbps: 500,
            stripe_uplink_mbps: 1000,
            waggle_control_stream: false,
            woof: true,
            woof_coded: false,
            retention_slots: None,
        }
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct NodeOptions {
    /// Decompressed PQ votes and aggregates. The PQ aggregator pins up to
    /// half of it; the rest takes the gossip that arrives during a proof.
    #[serde(default = "default_usize::<268435456>")] // 1 << 28
    pq_input_tcache_size: usize,
    /// Off: an aggregate is not ignored for having no vote beyond those of
    /// one aggregate seen, which the gossip rules ask, and SEACAST holds no
    /// aggregate back for the votes of another. A source still does not
    /// publish its own aggregate whose votes one it holds has. The first-seen
    /// rule by aggregator and epoch stays. Defaults to on for all policies.
    #[serde(default)]
    aggregate_coverage_check: Option<bool>,
    /// How many cores the leanVM prover uses: the first physical cores that
    /// `tile_cores` and `background_core` leave free. Unset: all of them.
    /// 0: no prover.
    #[serde(default)]
    pub(super) leanvm_cores: Option<usize>,
    /// The prover defines which settings `[prover]` accepts.
    #[serde(default)]
    prover: toml::Table,
}
impl Config {
    /// `None` when unset, for all of them.
    pub fn leanvm_cores(&self) -> Option<usize> {
        self.pq.leanvm_cores
    }

    /// Take the table before logging the config to keep prover settings
    /// out of the startup log.
    pub fn take_prover(&mut self) -> toml::Table {
        std::mem::take(&mut self.pq.prover)
    }

    pub fn pq_input_tcache_size(&self) -> usize {
        self.pq.pq_input_tcache_size
    }

    pub fn aggregate_coverage_check(&self) -> Option<bool> {
        self.pq.aggregate_coverage_check
    }
}
