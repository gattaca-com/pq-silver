//! Builds the `pq_replay` fixture from a PQ devnet's metadata directory.
//!
//! ```text
//! pq_fixtures synth --metadata DIR --out DIR [--validators 50000]
//!                   [--slots 1..5] [--threads N]
//! ```
//!
//! Committees hold `validators / 32` members: the fixture's spec forces one
//! committee per slot.

use std::{env, path::PathBuf, process::ExitCode, thread};

use silver_e2e::pq_replay::SynthPlan;

fn plan() -> Result<SynthPlan, String> {
    let argv: Vec<String> = env::args().skip(1).collect();
    let Some(("synth", flags)) =
        argv.split_first().map(|(command, flags)| (command.as_str(), flags))
    else {
        return Err("usage: pq_fixtures synth --metadata DIR --out DIR [--validators N] \
                    [--slots A..B] [--threads N]"
            .into());
    };
    let mut plan = SynthPlan {
        metadata: PathBuf::new(),
        out: PathBuf::new(),
        validators: 50_000,
        slots: 1..=5,
        threads: thread::available_parallelism().map_or(1, usize::from),
    };
    for pair in flags.chunks(2) {
        let [flag, value] = pair else {
            return Err(format!("{flag:?} needs a value", flag = pair[0]))
        };
        let number = || value.parse::<usize>().map_err(|_| format!("{flag}: {value}"));
        match flag.as_str() {
            "--metadata" => plan.metadata = value.into(),
            "--out" => plan.out = value.into(),
            "--validators" => plan.validators = number()?,
            "--threads" => plan.threads = number()?,
            "--slots" => {
                let (first, last) =
                    value.split_once("..").ok_or(format!("--slots A..B, got {value}"))?;
                let slot = |s: &str| s.parse::<u64>().map_err(|_| format!("--slots: {s}"));
                plan.slots = slot(first)?..=slot(last)?;
            }
            _ => return Err(format!("unknown flag {flag}")),
        }
    }
    if plan.metadata.as_os_str().is_empty() || plan.out.as_os_str().is_empty() {
        return Err("--metadata and --out are required".into());
    }
    Ok(plan)
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new("info"))
        .try_init()
        .ok();
    match plan().and_then(|plan| plan.run()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
