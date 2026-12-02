use std::{
    env,
    fmt::{Debug, Display},
    fs,
};

/// What sets leanVM's prove time in this run, read before the warm-up loads
/// the box.
pub struct RunSetup {
    /// leanVM's tag and git rev, as the `pq-aggregator` recipe reads them
    /// from `Cargo.lock`.
    leanvm: Option<String>,
    leanvm_cores: Vec<usize>,
    node_core: usize,
    mock_core: usize,
    rate: String,
    policy: String,
    tier: String,
    tier_from_env: bool,
    cpu: String,
    load: String,
}

impl RunSetup {
    pub fn new(
        leanvm: Option<String>,
        leanvm_cores: Vec<usize>,
        node_core: usize,
        mock_core: usize,
        rate: &impl Display,
        policy: &impl Debug,
    ) -> Self {
        let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
        let cpu = (cpuinfo.lines())
            .find_map(|line| line.strip_prefix("model name")?.split_once(':'))
            .map_or("unknown".into(), |(_, name)| name.trim().to_owned());
        let loadavg = fs::read_to_string("/proc/loadavg").unwrap_or_default();
        let load = loadavg.split_whitespace().take(3).collect::<Vec<_>>().join(" ");
        Self {
            leanvm,
            leanvm_cores,
            node_core,
            mock_core,
            rate: rate.to_string(),
            policy: format!("{policy:?}"),
            tier: format!("{:?}", experimental_dispatch::tier()),
            tier_from_env: env::var("LEANVM_TIER").is_ok_and(|tier| !tier.is_empty()),
            cpu,
            load,
        }
    }

    pub fn render(&self) -> String {
        let version = self.leanvm.as_deref().unwrap_or("version unknown");
        let chosen = if self.tier_from_env { "LEANVM_TIER" } else { "fastest detected" };
        let cores = &self.leanvm_cores;
        format!(
            "leanVM   {version}, tier {} ({chosen}): {}\n\
             cores    leanVM {} on {}, beacon tile on CPU {}, replay tile on CPU {}\n\
             proofs   log_inv_rate per merge, rate={}: consumed@mu/last\n\
             cpu      {}, load {} at start\n\
             policy   {}\n",
            self.tier,
            instruction_sets(&self.tier),
            count(cores.len(), "core"),
            cpus(cores),
            self.node_core,
            self.mock_core,
            self.rate,
            self.cpu,
            self.load,
            self.policy,
        )
    }
}

fn count(n: usize, noun: &str) -> String {
    if n == 1 { format!("1 {noun}") } else { format!("{n} {noun}s") }
}

/// `CPU 1`, `CPUs 1-7`, or `CPUs 1, 3`.
fn cpus(list: &[usize]) -> String {
    match list {
        [] => "no CPU".into(),
        [one] => format!("CPU {one}"),
        [first, .., last] if last - first + 1 == list.len() => format!("CPUs {first}-{last}"),
        _ => {
            let names: Vec<_> = list.iter().map(usize::to_string).collect();
            format!("CPUs {}", names.join(", "))
        }
    }
}

/// leanVM's tier names, `crates/experimental_tiers` at `bindings-v0.19.2`.
fn instruction_sets(tier: &str) -> &'static str {
    match tier {
        "x86v4gfni" => "AVX-512, GFNI, VPCLMULQDQ",
        "x86v4" => "AVX-512, no GFNI",
        "x86v3gfni" => "AVX2, GFNI, VPCLMULQDQ",
        "x86v3clmul" => "AVX2, VPCLMULQDQ, no GFNI",
        "x86avx2" => "AVX2, no GFNI",
        "armsha3" => "AES, SHA3",
        "armaes" => "AES",
        "base" => "the build target's own",
        _ => "unknown tier",
    }
}
