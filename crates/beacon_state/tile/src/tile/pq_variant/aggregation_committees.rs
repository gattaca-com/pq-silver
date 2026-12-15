use flux_profiler::timed;
use silver_beacon_state_data::{
    AGGREGATORS_PER_COMMITTEE, AggregationCommittee, BeaconState, Epoch, EpochWriteView, Immutable,
    MIN_SEED_LOOKAHEAD, RandaoMixesView, SLOTS_PER_EPOCH, StateWriterView, ValidatorsView,
    bls::DOMAIN_SELECTION_PROOF,
};

use crate::{
    shuffling::Seed,
    stf::{EpochShuffling, balance_weighted_draws},
};

/// Spec `process_aggregation_committee_window`. `lookahead` is
/// [`EpochShuffling::lookahead`] from `current_epoch`.
#[timed]
pub fn process_aggregation_committee_window(
    view: &StateWriterView,
    epoch: &mut EpochWriteView,
    current_epoch: Epoch,
    lookahead: &EpochShuffling<'_>,
) {
    let target_epoch = current_epoch + MIN_SEED_LOOKAHEAD + 1;
    append_epoch(
        &view.validators.reader(),
        &view.randao_mixes.reader(),
        epoch,
        target_epoch,
        lookahead,
    );
}

fn append_epoch(
    validators: &ValidatorsView,
    randao: &RandaoMixesView,
    epoch: &mut EpochWriteView,
    target_epoch: Epoch,
    shuffling: &EpochShuffling,
) {
    let seed = Seed::from_randao(randao, target_epoch, DOMAIN_SELECTION_PROOF);
    let start = target_epoch * SLOTS_PER_EPOCH;
    epoch.rotate_aggregation_committee_window(shuffling.committees_per_slot, |slot, index| {
        let slot = start + slot as u64;
        let committee_seed = seed.mixed_with(&[slot, index as u64]);
        aggregation_committee(validators, shuffling.committee(slot, index), &committee_seed)
    });
}

/// Start with an empty previous epoch, then fill the current and lookahead
/// epochs.
fn initialize(
    validators: &ValidatorsView,
    randao: &RandaoMixesView,
    imm: &Immutable,
    current: Epoch,
    epoch: &mut EpochWriteView,
) {
    let mut active = Vec::new();
    for target in current..=current + MIN_SEED_LOOKAHEAD {
        let shuffling = EpochShuffling::from_views(
            validators,
            randao,
            target,
            imm.committee_count(target),
            Some(epoch.reader().pq_tail()),
            &mut active,
        );
        append_epoch(validators, randao, epoch, target, &shuffling);
    }
}

pub(super) fn initialize_tail(view: &mut StateWriterView, epoch: &mut EpochWriteView) {
    initialize(
        &view.validators.reader(),
        &view.randao_mixes.reader(),
        view.imm,
        view.slot.state().slot / SLOTS_PER_EPOCH,
        epoch,
    );
}

pub(super) fn initialize_genesis(state: &mut BeaconState) {
    // A checkpoint already carries its authenticated window.
    if state.epoch.finalized_view().aggregation_committee_window() != &Default::default() {
        return;
    }
    let mut epoch = state.epoch.roll_fresh();
    initialize(
        &state.validators.roll_fresh().reader(),
        &state.randao_mixes.roll_fresh().reader(),
        &state.immutable,
        0,
        &mut epoch,
    );
    let winner = epoch.commit();
    state.epoch.finalize(winner, &[winner]);
}

/// Spec `compute_aggregation_committee`: members drawn by effective balance,
/// without replacement. Each draw samples the members not yet drawn, in
/// committee order, by stepping over the drawn members' positions.
fn aggregation_committee(
    validators: &ValidatorsView,
    members: &[u32],
    seed: &Seed,
) -> AggregationCommittee {
    let mut committee = AggregationCommittee::default();
    let mut drawn_positions = [0usize; AGGREGATORS_PER_COMMITTEE];
    let mut drawn = 0;
    while !committee.is_full() && drawn < members.len() {
        let draw_seed = seed.mixed_with(&[drawn as u64]);
        let position = draw_untaken(validators, members, &drawn_positions[..drawn], &draw_seed);
        committee.push(u64::from(members[position]));

        drawn_positions[drawn] = position;
        drawn += 1;
        drawn_positions[..drawn].sort_unstable();
    }
    committee
}

fn draw_untaken(
    validators: &ValidatorsView,
    members: &[u32],
    taken: &[usize],
    seed: &Seed,
) -> usize {
    debug_assert!(taken.is_sorted());
    let position_of =
        |k: usize| taken.iter().fold(k, |position, &t| position + usize::from(t <= position));
    let remaining = members.len() - taken.len();
    let mut draws =
        balance_weighted_draws(validators, remaining, |k| members[position_of(k)], seed);
    position_of(draws.next().expect("the draws never end"))
}

#[cfg(test)]
mod tests {
    use blst::min_pk::PublicKey;
    use silver_beacon_state_data::{FinalizedValidators, HashFormat, ValidatorsGroup, Withdrawals};

    use super::*;

    #[cfg(feature = "ef_tests")]
    #[test]
    fn genesis_window_matches_the_pyspec() {
        use silver_beacon_state_data::SpecConfig;
        let bytes = snap::Decoder::new()
            .decompress_vec(include_bytes!("../../../tests/fixtures/pq/genesis.ssz_snappy"))
            .unwrap();
        let spec = SpecConfig {
            gloas_fork_epoch: 0,
            heze_fork_epoch: 0,
            pq_fork_epoch: 0,
            ..SpecConfig::reference()
        };
        let mut state = BeaconState::from_checkpoint(&bytes, &spec, &[]).unwrap();
        let expected = state.epoch.finalized_view().aggregation_committee_window().hash_root();
        let mut epoch = state.epoch.roll_fresh();
        *epoch.pq_tail_mut() = Default::default();
        let winner = epoch.commit();
        state.epoch.finalize(winner, &[winner]);
        initialize_genesis(&mut state);
        assert_eq!(
            state.epoch.finalized_view().aggregation_committee_window().hash_root(),
            expected
        );
    }

    /// The spec's loop as written: draw from the candidates left, then drop
    /// the drawn one.
    fn by_the_spec(validators: &ValidatorsView, members: &[u32], seed: &Seed) -> Vec<u64> {
        let mut candidates = members.to_vec();
        let mut aggregators = Vec::new();
        while aggregators.len() < AGGREGATORS_PER_COMMITTEE && !candidates.is_empty() {
            let draw_seed = seed.mixed_with(&[aggregators.len() as u64]);
            let k =
                balance_weighted_draws(validators, candidates.len(), |k| candidates[k], &draw_seed)
                    .next()
                    .unwrap();
            aggregators.push(u64::from(candidates.remove(k)));
        }
        aggregators
    }

    /// Low balances make draws reject often, so later draws walk past the
    /// positions of earlier ones.
    #[test]
    fn draws_without_replacement_as_the_spec_does() {
        let mut group = ValidatorsGroup::new(
            FinalizedValidators::try_new(&[], None).unwrap(),
            HashFormat::Fixed,
        );
        let mut validators = group.roll_fresh();
        for i in 0..64u64 {
            let index =
                validators.append([i as u8; 48], PublicKey::default(), Withdrawals::default());
            validators.set_effective_balance(index, (1 + i % 7) * 1_000_000_000);
        }
        let validators = validators.reader();

        for (size, salt) in [(1, 0), (2, 1), (5, 2), (17, 3), (64, 4)] {
            let members: Vec<u32> = (0..size).map(|i| (i * 37 + salt) % 64).collect();
            let seed = Seed::new(&[salt as u8; 32], 9, DOMAIN_SELECTION_PROOF);
            assert_eq!(
                aggregation_committee(&validators, &members, &seed).as_slice(),
                by_the_spec(&validators, &members, &seed),
                "committee of {size}",
            );
        }
    }
}
