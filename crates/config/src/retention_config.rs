use serde::{Deserialize, Serialize};

use super::default_u64;

/// How much finalized history storage keeps and backfills, in epochs behind
/// the finalized slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub struct RetentionConfig {
    /// Blocks and envelopes. Unset takes the chain's
    /// `MIN_EPOCHS_FOR_BLOCK_REQUESTS`, which changes at Gloas.
    #[serde(default)]
    pub block_epochs: Option<u64>,
    #[serde(default = "default_u64::<4096>")]
    pub column_epochs: u64,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self { block_epochs: None, column_epochs: 4096 }
    }
}
