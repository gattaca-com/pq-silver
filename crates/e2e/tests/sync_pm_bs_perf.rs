//! Perf-regression harness over `crates/e2e/data/perf` fixtures.
//! Run: `just perf-local` (see `docs/perf-regression-test.md`).

use std::path::PathBuf;

use mimalloc::MiMalloc;
#[cfg(feature = "alloc-profile")]
use silver_common::metrics::CountingAllocator;
use silver_e2e::perf::run_perf_pipeline;

#[cfg(not(feature = "alloc-profile"))]
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[cfg(feature = "alloc-profile")]
#[global_allocator]
static GLOBAL: CountingAllocator<MiMalloc> = CountingAllocator(MiMalloc);

#[test]
#[ignore = "perf harness — run explicitly with `cargo test ... -- --ignored --nocapture`"]
fn sync_pm_bs_perf() {
    // Silence the per-block `silver_log::info!` in BS — those skew p99 by
    // formatting on every block-apply.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_test_writer()
        .try_init();

    let output_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target");

    let report = run_perf_pipeline(output_dir).expect("perf pipeline");

    if let Err(e) = report.check_thresholds() {
        panic!("perf regression: {e}");
    }
}

#[test]
#[ignore = "run with just perf-local"]
fn pq_committee_perf() {
    use std::time::Instant;

    use silver_beacon_state_data::xmss::SignatureCheck;
    use silver_e2e::pq_replay::synth::key;

    let signing_root = [0x53; 32];
    let votes = (0..32)
        .map(|validator| {
            let secret = key(validator);
            (secret.public_key(), secret.sign(&signing_root, 31))
        })
        .collect::<Vec<_>>();
    let mut valid = [false; 32];
    let started = Instant::now();
    for _ in 0..128 {
        SignatureCheck::verify_batch(
            votes.iter().map(|(public_key, signature)| SignatureCheck {
                public_key,
                signing_root,
                signature,
            }),
            &mut valid,
        );
        assert!(valid.iter().all(|&ok| ok));
    }
    println!("PQ votes per second {:.0}", 4096.0 / started.elapsed().as_secs_f64());
}
