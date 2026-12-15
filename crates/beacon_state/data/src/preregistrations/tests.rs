use silver_ssz::ssz_view::XMSS_PUBKEY_SIZE;

use super::{
    BuilderPreregistration, ListView, ListWriter, Preregistration, Preregistrations,
    PreregistrationsGroup, PreregistrationsId, ValidatorPreregistration,
};
use crate::{merkle::hash_list, progressive::ProgressiveHasher};

fn builder(seed: u8) -> BuilderPreregistration {
    keyed(u32::from(seed), u64::from(seed))
}

fn keyed(key: u32, expiry_epoch: u64) -> BuilderPreregistration {
    let mut pubkey = [0; XMSS_PUBKEY_SIZE];
    pubkey[..4].copy_from_slice(&key.to_le_bytes());
    pubkey[XMSS_PUBKEY_SIZE - 1] = 1;
    BuilderPreregistration {
        pubkey,
        withdrawal_credentials: *pubkey.first_chunk().unwrap(),
        expiry_epoch,
    }
}

fn base_of(records: &[BuilderPreregistration]) -> Preregistrations {
    let mut ssz = Vec::new();
    records.iter().for_each(|record| record.write_ssz(&mut ssz).unwrap());
    Preregistrations::from_ssz(&[], &ssz).unwrap()
}

fn base() -> Preregistrations {
    base_of(&[builder(1)])
}

fn builders(g: &PreregistrationsGroup, id: PreregistrationsId) -> Vec<BuilderPreregistration> {
    g.view(id).builders.iter().collect()
}

/// The cached root against a full rehash of the effective list.
fn assert_root_is_fresh(list: ListView<'_, BuilderPreregistration>) {
    let rehashed = hash_list(ProgressiveHasher::new(), list.iter().map(|r| r.hash_tree_root()));
    assert_eq!(list.hash_root(), rehashed);
}

fn roll(
    g: &mut PreregistrationsGroup,
    parent: PreregistrationsId,
    edit: impl FnOnce(&mut ListWriter<'_, '_, BuilderPreregistration>),
) -> PreregistrationsId {
    let mut wv = g.roll_from(parent);
    edit(&mut wv.builders());
    wv.commit()
}

fn consume(w: &mut ListWriter<'_, '_, BuilderPreregistration>, record: BuilderPreregistration) {
    assert!(w.admit_deposit(&record.pubkey, |binding| *binding == record));
}

#[test]
fn writes_do_not_leak_into_the_parent_or_the_base() {
    let mut g = PreregistrationsGroup::new(base());
    let parent = g.roll_fresh().commit();
    let appended = roll(&mut g, parent, |w| w.push(builder(2)));
    let renewed = BuilderPreregistration { expiry_epoch: 9, ..builder(1) };
    let readmitted = roll(&mut g, appended, |w| {
        consume(w, builder(1));
        w.admit(renewed);
    });
    let removed = roll(&mut g, readmitted, |w| consume(w, builder(2)));

    assert_eq!(builders(&g, parent), [builder(1)]);
    assert_eq!(builders(&g, appended), [builder(1), builder(2)]);
    assert_eq!(builders(&g, readmitted), [builder(2), renewed]);
    assert_eq!(builders(&g, removed), [renewed]);
    assert_eq!(g.finalized().builders.as_slice(), [builder(1)]);
    for id in [parent, appended, readmitted, removed] {
        assert_root_is_fresh(g.view(id).builders);
    }
}

/// Survivors rebase whatever they did to the winner's records: kept,
/// readmitted, removed, or followed by their own.
#[test]
fn finalize_promotes_the_winner_and_rebases_survivors() {
    let mut g = PreregistrationsGroup::new(base_of(&[builder(1), builder(2), builder(3)]));
    let root = g.roll_fresh().commit();
    let winner = roll(&mut g, root, |w| {
        consume(w, builder(2));
        w.push(builder(4));
        w.push(builder(5));
    });
    let appender = roll(&mut g, winner, |w| w.push(builder(6)));
    let renewed = BuilderPreregistration { expiry_epoch: 90, ..builder(5) };
    let editor = roll(&mut g, winner, |w| {
        consume(w, builder(4));
        consume(w, builder(5));
        w.admit(renewed);
        consume(w, builder(1));
        w.push(builder(7));
    });

    let fresh = g.finalize(winner, &[winner, appender, editor]);

    let promoted = [builder(1), builder(3), builder(4), builder(5)];
    assert_eq!(g.finalized().builders.as_slice(), promoted);
    assert_eq!(builders(&g, fresh[0]), promoted);
    assert_eq!(builders(&g, fresh[1]), [&promoted[..], &[builder(6)]].concat());
    assert_eq!(builders(&g, fresh[2]), [builder(3), renewed, builder(7)]);
    for &id in &fresh {
        assert_root_is_fresh(g.view(id).builders);
    }

    // The index follows the compaction: a later key is found and removed.
    let child = roll(&mut g, fresh[2], |w| consume(w, builder(7)));
    assert_eq!(builders(&g, child), [builder(3), renewed]);
    assert_root_is_fresh(g.view(child).builders);
}

#[test]
fn decode_rejects_a_partial_record() {
    let mut ssz = Vec::new();
    builder(1).write_ssz(&mut ssz).unwrap();
    ssz.pop();
    assert!(Preregistrations::from_ssz(&[], &ssz).is_err());
}

#[test]
fn admission_skips_a_bound_key() {
    let mut g = PreregistrationsGroup::new(base());
    let parent = g.roll_fresh().commit();
    let renewed = BuilderPreregistration { expiry_epoch: 9, ..builder(1) };

    let admitted = roll(&mut g, parent, |w| {
        w.admit(renewed);
        w.admit(builder(2));
    });

    assert_eq!(builders(&g, admitted), [builder(1), builder(2)]);
    assert_root_is_fresh(g.view(admitted).builders);
}

#[test]
fn expiry_releases_each_key_at_its_own_payload_epoch() {
    let mut g = PreregistrationsGroup::new(base());
    let mut view = g.roll_fresh();
    let validator = ValidatorPreregistration {
        pubkey: builder(1).pubkey,
        expiry_epoch: 2,
        ..Default::default()
    };
    view.validators().admit(validator);
    view.expire(1);
    view.builders().admit(keyed(1, 3));
    view.validators().admit(ValidatorPreregistration { expiry_epoch: 3, ..validator });
    let first = view.commit();
    assert_eq!(builders(&g, first), [keyed(1, 3)]);
    assert!(g.view(first).validators.iter().eq([validator]));

    let mut view = g.roll_from(first);
    view.expire(2);
    let second = view.commit();
    assert!(g.view(second).validators.is_empty());
    assert_eq!(builders(&g, second), [keyed(1, 3)]);
    assert_root_is_fresh(g.view(second).builders);
}

#[test]
fn matching_deposit_consumes_a_binding() {
    let mut g = PreregistrationsGroup::new(base());
    let parent = g.roll_fresh().commit();
    let with_two = roll(&mut g, parent, |w| w.push(builder(2)));
    let matches = |seed: u8| {
        move |binding: &BuilderPreregistration| binding.withdrawal_credentials[0] == seed
    };

    let mut outcomes = Vec::new();
    let consumed = roll(&mut g, with_two, |w| {
        outcomes.push(w.admit_deposit(&builder(1).pubkey, matches(9)));
        outcomes.push(w.admit_deposit(&builder(1).pubkey, matches(1)));
        outcomes.push(w.admit_deposit(&builder(2).pubkey, matches(9)));
        outcomes.push(w.admit_deposit(&builder(7).pubkey, matches(9)));
    });

    assert_eq!(outcomes, [false, true, false, true]);
    assert_eq!(builders(&g, consumed), [builder(2)]);
    assert_root_is_fresh(g.view(consumed).builders);
}

#[test]
fn retain_drops_records_wherever_they_live() {
    let mut g = PreregistrationsGroup::new(base_of(&[builder(1), builder(2), builder(3)]));
    let parent = g.roll_fresh().commit();
    let edited = roll(&mut g, parent, |w| {
        consume(w, builder(2));
        w.admit(keyed(2, 50));
        w.push(builder(4));
        w.push(keyed(5, 60));
    });
    let swept = roll(&mut g, edited, |w| w.retain(|record| record.expiry_epoch > 3));

    assert_eq!(builders(&g, swept), [keyed(2, 50), builder(4), keyed(5, 60)]);
    assert_root_is_fresh(g.view(swept).builders);
}

/// A xorshift stream, so the model test replays the same edits.
struct Draws(u64);

impl Draws {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound as u64) as usize
    }
}

fn edit_both(
    w: &mut ListWriter<'_, '_, BuilderPreregistration>,
    model: &mut Vec<BuilderPreregistration>,
    draws: &mut Draws,
    next_key: &mut u32,
) {
    match draws.below(4) {
        0 => {
            let record = keyed(*next_key, 1 + draws.below(9) as u64);
            *next_key += 1;
            w.push(record);
            model.push(record);
        }
        1 if !model.is_empty() => {
            let record = model.remove(draws.below(model.len()));
            let renewed = BuilderPreregistration { expiry_epoch: 99, ..record };
            consume(w, record);
            w.admit(renewed);
            model.push(renewed);
        }
        2 if !model.is_empty() => {
            let record = model.remove(draws.below(model.len()));
            consume(w, record);
        }
        _ => {
            let cutoff = draws.below(9) as u64;
            w.retain(|record| record.expiry_epoch > cutoff);
            model.retain(|record| record.expiry_epoch > cutoff);
        }
    }
}

/// Random edits on two sibling forks. Every few steps one fork's head is
/// finalized together with a descendant that edits further, so the rebase
/// meets the winner's records kept, readmitted, removed and appended to.
#[test]
fn matches_a_vec_model_across_forks_and_finalization() {
    let mut draws = Draws(0x9e37_79b9_7f4a_7c15);
    let mut next_key = 1000;
    let initial: Vec<_> = (0..40).map(|key| keyed(key, 1 + u64::from(key % 7))).collect();
    let mut g = PreregistrationsGroup::new(base_of(&initial));
    let root = g.roll_fresh().commit();
    let mut forks = [(root, initial.clone()), (root, initial)];

    for step in 0..300 {
        let side = draws.below(2);
        let (parent, mut model) = forks[side].clone();
        let id = roll(&mut g, parent, |w| edit_both(w, &mut model, &mut draws, &mut next_key));
        forks[side] = (id, model);

        if step % 5 == 4 {
            let (winner, winner_model) = forks[side].clone();
            let mut child_model = winner_model.clone();
            let child = roll(&mut g, winner, |w| {
                for _ in 0..3 {
                    edit_both(w, &mut child_model, &mut draws, &mut next_key);
                }
            });
            let fresh = g.finalize(winner, &[winner, child]);
            assert_eq!(g.finalized().builders.as_slice(), winner_model, "step {step}");
            forks = [(fresh[0], winner_model), (fresh[1], child_model)];
        }

        for (id, model) in &forks {
            assert_eq!(&builders(&g, *id), model, "step {step}");
            assert_root_is_fresh(g.view(*id).builders);
        }
    }
}
