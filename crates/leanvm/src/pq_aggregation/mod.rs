//! Post-quantum aggregation for local aggregator duties and block proposals.
//!
//! `ProofSources` stores verified votes and aggregates.
//! `ProofTargets` holds the proofs each duty or proposal needs.
//! The target with the earliest deadline goes first.
//! The planner sizes each merge using the learnt merge cost.
//! [`PqAggregator`] proves one merge per pass, on the leanVM tile's thread.

mod aggregator;
mod attestation_root;
mod bits;
mod claims;
mod cost_model;
mod deadline_tracker;
mod merge_planner;
mod pq_storage;
mod proof_record;
mod proof_sources;
mod proof_store;
mod proof_targets;
mod proved;
mod prover_client;
mod running_proof;
mod segments;
mod slot_aggregates;
mod slot_votes;
mod stats;
#[cfg(test)]
pub(super) mod test_util;
#[cfg(test)]
mod tests;
mod validator_tables;

pub use aggregator::PqAggregator;
use claims::{Claim, VerifiedVote, claim};
pub use merge_planner::{MergeInputs, MergePolicy};
pub(crate) use proof_record::ProofOutput;
pub use prover_client::MergeProof;
