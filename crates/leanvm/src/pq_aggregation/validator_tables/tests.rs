use super::*;

const SLOT: Slot = 40;

fn key(validator: u32) -> B256 {
    [validator as u8; 32]
}

/// Committee 3 of `SLOT`: validator `100 + i` at position `i`, with keys.
fn tables() -> ValidatorTables {
    let mut tables = ValidatorTables::default();
    let validators: Vec<u32> = (100..110).collect();
    tables.add_committee(SLOT, 3, 0, &validators[..5]);
    tables.add_committee(SLOT, 3, 5, &validators[5..]);
    let keys: Vec<_> = (0..110).map(key).collect();
    tables.add_keys(0, &keys);
    tables
}

#[test]
fn positions_resolve_into_validators_and_keys() {
    let tables = tables();

    let validators = tables.validators(SLOT, 3, [1, 7].into_iter()).unwrap();

    assert_eq!(validators, [101, 107]);
    assert_eq!(tables.with_keys(validators).unwrap(), [(101, key(101)), (107, key(107))]);
}

#[test]
fn a_hole_in_a_committee_or_a_key_resolves_nothing() {
    let mut tables = ValidatorTables::default();
    tables.add_committee(SLOT, 3, 0, &[100, 101]);
    tables.add_committee(SLOT, 3, 4, &[104]);
    tables.add_keys(100, &[key(100)]);

    assert_eq!(tables.validators(SLOT, 3, [0, 1].into_iter()), Some(vec![100, 101]));
    assert_eq!(tables.validators(SLOT, 3, [0, 2].into_iter()), None, "a gap in the committee");
    assert_eq!(tables.validators(SLOT, 3, [5].into_iter()), None, "past the committee");
    assert_eq!(tables.validators(SLOT, 2, [0].into_iter()), None, "another committee");
    assert_eq!(tables.with_keys(vec![100, 101]), None, "a key not sent");
}

#[test]
fn a_resend_fills_a_hole() {
    let mut tables = ValidatorTables::default();
    tables.add_committee(SLOT, 3, 2, &[102]);
    assert_eq!(tables.validators(SLOT, 3, [0, 2].into_iter()), None);

    tables.add_committee(SLOT, 3, 0, &[100, 101, 102]);
    tables.add_keys(100, &[key(100)]);

    assert_eq!(tables.validators(SLOT, 3, [0, 2].into_iter()), Some(vec![100, 102]));
    assert_eq!(tables.with_keys(vec![100]), Some(vec![(100, key(100))]));
}

#[test]
fn committees_below_the_floor_are_dropped() {
    let mut tables = tables();
    tables.add_committee(SLOT + 1, 0, 0, &[7]);

    tables.prune_before(SLOT + 1);

    assert_eq!(tables.validators(SLOT, 3, [0].into_iter()), None);
    assert_eq!(tables.validators(SLOT + 1, 0, [0].into_iter()), Some(vec![7]));
    tables.add_committee(SLOT, 3, 0, &[100]);
    assert_eq!(tables.validators(SLOT, 3, [0].into_iter()), None, "a late range is refused");
    assert_eq!(tables.with_keys(vec![100]), Some(vec![(100, key(100))]), "keys stay");
}

#[test]
fn set_positions_skip_the_bitlist_delimiter() {
    let bits = [0b1010_0101, 0b0000_0010];

    assert_eq!(set_positions(&bits, 9).collect::<Vec<_>>(), [0, 2, 5, 7]);
}
