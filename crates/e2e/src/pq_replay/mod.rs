//! `pq_replay`: PQ votes timed by an [`ArrivalCurve`], fed to the real beacon
//! tile and leanVM prover by [`MockedPqTile`].

mod api_stand_in;
mod arrivals;
mod fixture;
mod gossip_writer;
mod pq_state_ssz;
mod report;
mod synth;
mod tile;
mod vote_builder;

pub use api_stand_in::{ApiRead, ApiStandIn};
pub use arrivals::{ArrivalCurve, Distribution};
pub use fixture::PqFixture;
pub use gossip_writer::GossipWriter;
pub use report::{Report, RunSetup, SlotStarts};
pub use synth::SynthPlan;
pub use tile::{DueVote, MockedPqTile};
pub use vote_builder::VoteBuilder;

/// The synthetic fixture forces one committee per slot.
const COMMITTEES_PER_SLOT: u64 = 1;
