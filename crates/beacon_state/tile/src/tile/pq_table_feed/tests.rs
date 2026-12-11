use super::*;

const KEYS: u32 = PQ_KEYS_PER_MESSAGE as u32;

#[test]
fn the_first_round_sends_the_whole_registry() {
    let mut cycle = KeyCycle::default();

    let ranges: Vec<_> = cycle.ranges(5_000).collect();

    assert_eq!(ranges.len(), 5_000usize.div_ceil(PQ_KEYS_PER_MESSAGE));
    assert_eq!(ranges.first(), Some(&(0..KEYS)));
    assert!(ranges.windows(2).all(|pair| pair[0].end == pair[1].start), "contiguous");
    assert_eq!(ranges.last().map(|range| range.end), Some(5_000));
}

#[test]
fn later_rounds_cycle_a_slots_share_and_take_in_new_validators() {
    let mut cycle = KeyCycle::default();
    cycle.ranges(5_000).for_each(drop);

    let next: Vec<_> = cycle.ranges(5_000).collect();
    assert_eq!(next.len(), KEY_MESSAGES_PER_SLOT as usize);
    assert_eq!(next[0], 0..KEYS, "the cycle restarts after the registry end");

    let rounds = 5_000u32.div_ceil(KEYS * KEY_MESSAGES_PER_SLOT) - 1;
    let wrapped: Vec<_> =
        (0..rounds).flat_map(|_| cycle.ranges(5_100).collect::<Vec<_>>()).collect();
    assert!(wrapped.iter().any(|range| range.contains(&5_050)), "a new validator is sent");
}

#[test]
fn an_empty_registry_sends_nothing_and_waits_for_its_first_round() {
    let mut cycle = KeyCycle::default();
    assert_eq!(cycle.ranges(0).count(), 0);

    assert_eq!(cycle.ranges(5_000).count(), 5_000usize.div_ceil(PQ_KEYS_PER_MESSAGE));
}
