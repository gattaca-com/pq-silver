use silver_common::ssz_view::XMSSPubkey;

const VALIDATOR: usize = 32 + 32 + 32 + 8 + 1 + 4 * 8;
/// Validators, balances, both participations, inactivity scores.
const PER_VALIDATOR: [usize; 5] = [VALIDATOR, 8, 1, 1, 8];
const OFFSETS: usize = 18;
/// The registry lists sit between these offsets, in field order.
const FIRST_LIST: usize = 2;
const AFTER_LISTS: usize = FIRST_LIST + PER_VALIDATOR.len();
const PTC_WINDOW: usize = 3 * 32 * 512 * 8;

/// A PQ `BeaconState`'s SSZ, edited in place.
pub struct PqStateSsz {
    bytes: Vec<u8>,
    positions: [usize; OFFSETS],
}

impl PqStateSsz {
    pub fn new(bytes: Vec<u8>) -> Self {
        let positions = offset_positions();
        let state = Self { bytes, positions };
        assert_eq!(positions[OFFSETS - 3], state.offset(0) - 12, "not a PQ state's layout");
        assert!(
            (1..OFFSETS).all(|i| state.offset(i - 1) <= state.offset(i)),
            "offsets out of order"
        );
        state
    }

    pub fn validator_count(&self) -> usize {
        let validators = self.offset(FIRST_LIST + 1) - self.offset(FIRST_LIST);
        assert!(validators.is_multiple_of(VALIDATOR));
        validators / VALIDATOR
    }

    /// Repeats the registry's entries, in every per-validator list, up to
    /// `count`.
    pub fn grow(&mut self, count: usize) {
        let n = self.validator_count();
        assert!(count >= n);
        let mut lists = Vec::new();
        let mut list_offsets = [0; PER_VALIDATOR.len()];
        for (k, size) in PER_VALIDATOR.into_iter().enumerate() {
            let list = &self.bytes[self.offset(FIRST_LIST + k)..self.offset(FIRST_LIST + k + 1)];
            assert_eq!(list.len(), n * size, "per-validator list {k} out of step");
            list_offsets[k] = self.offset(FIRST_LIST) + lists.len();
            lists.extend(list.chunks_exact(size).cycle().take(count).flatten());
        }
        let (start, end) = (self.offset(FIRST_LIST), self.offset(AFTER_LISTS));
        let delta = lists.len() - (end - start);
        self.bytes.splice(start..end, lists);
        for (k, offset) in list_offsets.into_iter().enumerate() {
            self.set_offset(FIRST_LIST + k, offset);
        }
        for i in AFTER_LISTS..OFFSETS {
            self.set_offset(i, self.offset(i) + delta);
        }
    }

    pub fn set_pubkey(&mut self, validator: usize, pubkey: &XMSSPubkey) {
        assert!(validator < self.validator_count());
        let at = self.offset(FIRST_LIST) + validator * VALIDATOR;
        self.bytes[at..at + pubkey.len()].copy_from_slice(pubkey);
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn offset(&self, i: usize) -> usize {
        let at = self.positions[i];
        u32::from_le_bytes(self.bytes[at..at + 4].try_into().unwrap()) as usize
    }

    fn set_offset(&mut self, i: usize, value: usize) {
        let at = self.positions[i];
        self.bytes[at..at + 4].copy_from_slice(&u32::try_from(value).unwrap().to_le_bytes());
    }
}

/// Positions of the variable-field offsets in the fixed part: Gloas's fields
/// without the two sync committees, then three PQ lists.
fn offset_positions() -> [usize; OFFSETS] {
    const ROOTS: usize = 8192 * 32;
    const CHECKPOINT: usize = 8 + 32;
    let mut positions = [0; OFFSETS];
    let mut at = 8 + 32 + 8 + 16 + 112 + 2 * ROOTS;
    let mut next = |i: usize, skip: usize| {
        positions[i] = at;
        at += 4 + skip;
    };
    next(0, 72); // historical_roots, eth1_data
    next(1, 8); // eth1_data_votes, eth1_deposit_index
    next(2, 0); // validators
    next(3, 65536 * 32 + 8192 * 8); // balances, randao_mixes, slashings
    next(4, 0); // previous_epoch_participation
    next(5, 1 + 3 * CHECKPOINT); // current_epoch_participation, justification
    next(6, 32 + 2 * 8); // inactivity_scores, latest_block_hash, withdrawal cursors
    next(7, 6 * 8); // historical_summaries, deposit and churn fields
    next(8, 0); // pending_deposits
    next(9, 0); // pending_partial_withdrawals
    next(10, 2 * 32 * 8); // pending_consolidations, proposer_lookahead
    next(11, 8 + 8192 / 8 + 64 * 52); // builders, builder cursor, availability, payments
    next(12, 0); // builder_pending_withdrawals
    next(13, 0); // latest_execution_payload_bid
    next(14, PTC_WINDOW); // payload_expected_withdrawals, ptc_window
    next(15, 0); // validator_preregistrations
    next(16, 0); // builder_preregistrations
    next(17, 0); // aggregation_committee_window
    positions
}
