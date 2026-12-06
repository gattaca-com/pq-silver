use serde::{Deserialize, Serialize};

/// How much finalized history storage keeps and backfills, in epochs behind
/// the finalized slot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct RetentionConfig {
    /// Blocks and envelopes. Unset takes the chain's
    /// `MIN_EPOCHS_FOR_BLOCK_REQUESTS`, which changes at Gloas.
    #[serde(default)]
    pub block_epochs: Option<u64>,
    /// Unset takes the chain's `MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS`.
    #[serde(default)]
    pub column_epochs: Option<u64>,
}
