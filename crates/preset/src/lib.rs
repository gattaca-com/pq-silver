#[cfg(not(feature = "minimal"))]
mod mainnet;
#[cfg(feature = "minimal")]
mod minimal;

#[cfg(not(feature = "minimal"))]
pub use mainnet::*;
#[cfg(feature = "minimal")]
pub use minimal::*;

pub mod pq_variant;
pub use pq_variant::{
    MAX_ATTESTER_SLASHING_SIZE_PQ, MAX_COMMITTEES_PER_SLOT_PQ,
    MAX_SIGNED_AGGREGATE_AND_PROOF_SIZE_PQ, MAX_SIGNED_AGGREGATE_HEADER_SIZE_PQ,
};
