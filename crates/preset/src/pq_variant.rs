pub const MAX_COMMITTEES_PER_SLOT_PQ: usize = if cfg!(feature = "minimal") { 4 } else { 16 };
pub const ATTESTATION_SUBNETS_PQ: usize = 16;
pub const PQ_FORK_VERSION: [u8; 4] = [0xe0, 0, 0, 0];
pub const MINIMAL_PQ_FORK_VERSION: [u8; 4] = [0xe0, 0, 0, 1];
pub const SUBNETS_PER_NODE_PQ: usize = 1;
pub const MAX_SIGNED_AGGREGATE_AND_PROOF_SIZE_PQ: usize =
    if cfg!(feature = "minimal") { 1_052_018 } else { 1_055_091 };
pub const MAX_SIGNED_AGGREGATE_HEADER_SIZE_PQ: usize =
    if cfg!(feature = "minimal") { 3_470 } else { 6_543 };
pub const MAX_ATTESTER_SLASHING_SIZE_PQ: usize =
    if cfg!(feature = "minimal") { 2_228_504 } else { 2_621_720 };
