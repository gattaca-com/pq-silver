use super::*;

const SLOT: Slot = 40;
const SHUFFLING: u64 = 7;

fn at(slot: Slot, committee: u16) -> CommitteeKey {
    CommitteeKey { slot, shuffling: SHUFFLING, committee }
}

fn key(validator: u32) -> XMSSPubkey {
    [validator as u8; size_of::<XMSSPubkey>()]
}

/// Committee 3 of `SLOT`: validator `100 + i` at position `i`, with keys.
fn tables() -> ValidatorTables {
    let mut tables = ValidatorTables::default();
    let validators: Vec<u32> = (100..110).collect();
    tables.add_committee(at(SLOT, 3), 0, &validators[..5]);
    tables.add_committee(at(SLOT, 3), 5, &validators[5..]);
    let keys: Vec<_> = (0..110).map(key).collect();
    tables.add_keys(0, &keys);
    tables
}

#[test]
fn positions_resolve_into_validators_and_claims() {
    let tables = tables();
    let message = [9; size_of::<SigningRoot>()];

    let validators = tables.validators(at(SLOT, 3), [1, 7].into_iter()).unwrap();

    assert_eq!(validators, [101, 107]);
    let expected = [claim(&key(101), &message), claim(&key(107), &message)];
    assert_eq!(tables.claims(&validators, &message).unwrap(), expected);
}

#[test]
fn a_hole_in_a_committee_or_a_key_resolves_nothing() {
    let mut tables = ValidatorTables::default();
    tables.add_committee(at(SLOT, 3), 0, &[100, 101]);
    tables.add_committee(at(SLOT, 3), 4, &[104]);
    tables.add_keys(100, &[key(100)]);

    assert_eq!(tables.validators(at(SLOT, 3), [0, 1].into_iter()), Some(vec![100, 101]));
    assert_eq!(tables.validators(at(SLOT, 3), [0, 2].into_iter()), None, "a gap");
    assert_eq!(tables.validators(at(SLOT, 3), [5].into_iter()), None, "past the committee");
    assert_eq!(tables.validators(at(SLOT, 2), [0].into_iter()), None, "another committee");
    assert_eq!(tables.claims(&[100, 101], &[0; size_of::<SigningRoot>()]), None, "a key not sent");
}

#[test]
fn each_shuffling_of_a_committee_resolves_on_its_own() {
    let mut tables = tables();
    let reorged = CommitteeKey { shuffling: SHUFFLING + 1, ..at(SLOT, 3) };
    tables.add_committee(reorged, 0, &[200, 201]);

    assert_eq!(tables.validators(at(SLOT, 3), [0, 1].into_iter()), Some(vec![100, 101]));
    assert_eq!(tables.validators(reorged, [0, 1].into_iter()), Some(vec![200, 201]));
    assert_eq!(tables.validators(reorged, [2].into_iter()), None, "no fill from another");
    let unknown = CommitteeKey { shuffling: SHUFFLING + 2, ..at(SLOT, 3) };
    assert_eq!(tables.validators(unknown, [0].into_iter()), None, "a shuffling not sent");
}

#[test]
fn a_resend_fills_a_hole() {
    let mut tables = ValidatorTables::default();
    tables.add_committee(at(SLOT, 3), 2, &[102]);
    assert_eq!(tables.validators(at(SLOT, 3), [0, 2].into_iter()), None);

    tables.add_committee(at(SLOT, 3), 0, &[100, 101, 102]);
    tables.add_keys(100, &[key(100)]);

    assert_eq!(tables.validators(at(SLOT, 3), [0, 2].into_iter()), Some(vec![100, 102]));
    assert!(tables.claims(&[100], &[0; size_of::<SigningRoot>()]).is_some());
}

#[test]
fn committees_below_the_floor_are_dropped() {
    let mut tables = tables();
    tables.add_committee(at(SLOT + 1, 0), 0, &[7]);

    tables.prune_before(SLOT + 1);

    assert_eq!(tables.validators(at(SLOT, 3), [0].into_iter()), None);
    assert_eq!(tables.validators(at(SLOT + 1, 0), [0].into_iter()), Some(vec![7]));
    tables.add_committee(at(SLOT, 3), 0, &[100]);
    assert_eq!(tables.validators(at(SLOT, 3), [0].into_iter()), None, "a late range is refused");
    assert!(tables.claims(&[100], &[0; size_of::<SigningRoot>()]).is_some(), "keys stay");
}

#[test]
fn set_positions_read_the_least_significant_bit_first() {
    let bits = [0b1010_0101, 0b0000_0010];

    assert_eq!(set_positions(&bits).collect::<Vec<_>>(), [0, 2, 5, 7, 9]);
}
