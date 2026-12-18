use rand::{Rng, SeedableRng, rngs::StdRng};
use silver_ssz::{
    merkle::hash_list,
    progressive::ProgressiveHasher,
    ssz_view::{BUILDER_PQ_DATA_SIZE, VALIDATOR_PQ_DATA_SIZE, XMSS_PUBKEY_SIZE},
};

use super::{
    BuilderPqRegistration, PqRegistration, Registry, RegistryGroup, ValidatorPqRegistration,
    XmssPubkey,
};
use crate::{B256, ring::Id};

type Group = RegistryGroup<ValidatorPqRegistration>;

const NOBODY: u64 = u64::MAX;

fn hex_b32(hex: &str) -> B256 {
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

fn naive_root<R: PqRegistration>(list: &[R]) -> B256 {
    hash_list(ProgressiveHasher::new(), list.iter().map(R::leaf))
}

fn ssz<R: PqRegistration>(list: &[R]) -> Vec<u8> {
    let mut out = Vec::new();
    list.iter().for_each(|registration| registration.write_ssz(&mut out).unwrap());
    out
}

fn xmss_pubkey(id: u16) -> XmssPubkey {
    let mut pubkey = [0xa5; XMSS_PUBKEY_SIZE];
    pubkey[..2].copy_from_slice(&id.to_le_bytes());
    pubkey
}

fn registration(validator_index: u64, pubkey: u16) -> ValidatorPqRegistration {
    let mut pq_data = [validator_index as u8; VALIDATOR_PQ_DATA_SIZE];
    pq_data[..XMSS_PUBKEY_SIZE].copy_from_slice(&xmss_pubkey(pubkey));
    ValidatorPqRegistration::own(validator_index, pq_data, pubkey)
}

/// The pinned `4aa9b2e5d` record plus `target_index` and `sweep_threshold`
/// of consensus-specs `master` Heze, without its `slot`. Roots from the
/// `eth-ssz-specs` 0.2.0 library the pyspec uses.
#[test]
fn heze_reference_roots() {
    let mut validators: Vec<_> = (0..2u8)
        .map(|i| {
            let mut pq_data = [0x60 + i; VALIDATOR_PQ_DATA_SIZE];
            pq_data[..XMSS_PUBKEY_SIZE].fill(0x50 + i);
            ValidatorPqRegistration::own(7 + u64::from(i), pq_data, 0x0102 * u16::from(i + 1))
        })
        .collect();
    validators.push(ValidatorPqRegistration::consolidation(9, 7));
    assert_eq!(
        validators[0].leaf(),
        hex_b32("788a1c6ef74684551261b60f1dea2d98077317cd0203a40f9668ae3325fcc486"),
    );
    assert_eq!(
        validators[2].leaf(),
        hex_b32("e15db71c1ed872a5369510aa4fe9d45b5fa55b795926b3fce98c5cef52e2031c"),
    );
    let encoded = ssz(&validators);
    assert_eq!(encoded.len(), 3 * ValidatorPqRegistration::SSZ_SIZE);
    let decoded: Vec<_> = encoded
        .chunks_exact(ValidatorPqRegistration::SSZ_SIZE)
        .map(ValidatorPqRegistration::read_ssz)
        .collect();
    assert_eq!(decoded, validators);
    let mut group = Group::new(Registry::from_ssz(&encoded).unwrap());
    let id = group.roll_fresh().commit();
    assert_eq!(
        group.view(id).hash_root(),
        hex_b32("b3ae581e327688c2c9d3e2e4967ca3e3ebe575b0a210bb61e14b7f4fca524dd1"),
    );

    let builders: Vec<_> = (0..2u8)
        .map(|i| BuilderPqRegistration {
            builder_pubkey: [0x71 + i; 48],
            pq_data: [0x72 + i; BUILDER_PQ_DATA_SIZE],
        })
        .collect();
    assert_eq!(
        builders[0].leaf(),
        hex_b32("73544b493b25f835be3877adc42c501327955e68e0df2ce83d2b3dc7462c6151"),
    );
    let mut group = RegistryGroup::<BuilderPqRegistration>::new(Registry::default());
    let mut fork = group.roll_fresh();
    assert_eq!(
        fork.hashed_reader().hash_root(),
        hex_b32("f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b"),
    );
    builders.iter().for_each(|builder| fork.register(*builder));
    let id = fork.commit();
    assert_eq!(
        group.view(id).hash_root(),
        hex_b32("88b04d55418d034edd9b64398e3d03dea9c8a774edb6b3e30bd8eabdfc02c317"),
    );
}

#[test]
fn overwrite_keeps_position_and_removal_moves_the_last_in() {
    let mut group = Group::new(Registry::default());
    let mut fork = group.roll_fresh();
    (0..4).for_each(|i| fork.register(registration(i, i as u16)));
    assert!(fork.is_xmss_pubkey_taken(&xmss_pubkey(2), &NOBODY));
    assert!(!fork.is_xmss_pubkey_taken(&xmss_pubkey(2), &2));

    fork.register(registration(1, 9));
    assert!(!fork.is_xmss_pubkey_taken(&xmss_pubkey(1), &NOBODY));
    fork.remove(&2);
    assert!(!fork.is_xmss_pubkey_taken(&xmss_pubkey(2), &NOBODY));
    fork.remove(&2);
    fork.remove(&77);

    let expected = [registration(0, 0), registration(1, 9), registration(3, 3)];
    let id = fork.commit();
    let view = group.view(id);
    assert_eq!(view.iter().collect::<Vec<_>>(), expected);
    assert_eq!(view.hash_root(), naive_root(&expected));
}

#[test]
fn consolidations_hold_no_public_key() {
    let mut group = Group::new(Registry::default());
    let mut fork = group.roll_fresh();
    fork.register(registration(0, 1));
    fork.register(registration(1, 2));
    fork.register(ValidatorPqRegistration::consolidation(2, 0));
    fork.register(ValidatorPqRegistration::consolidation(3, 0));
    assert_eq!(fork.len(), 4, "two consolidations with zero data coexist");

    fork.register(ValidatorPqRegistration::consolidation(1, 0));
    assert!(!fork.is_xmss_pubkey_taken(&xmss_pubkey(2), &NOBODY), "consolidating frees the key");
    assert!(fork.get(&1).is_some_and(|held| !held.is_for_itself()));
    let first = fork.commit();

    let [first] = group.finalize(first, &[first])[..] else { panic!("one survivor") };
    let mut fork = group.roll_from(first);
    assert!(!fork.is_xmss_pubkey_taken(&xmss_pubkey(2), &NOBODY));
    fork.register(registration(3, 2));
    assert!(fork.is_xmss_pubkey_taken(&xmss_pubkey(2), &NOBODY), "a registration claims its key");
    let expected = [
        registration(0, 1),
        ValidatorPqRegistration::consolidation(1, 0),
        ValidatorPqRegistration::consolidation(2, 0),
        registration(3, 2),
    ];
    let second = fork.commit();
    assert_eq!(group.view(second).iter().collect::<Vec<_>>(), expected);
    assert_eq!(group.view(second).hash_root(), naive_root(&expected));
}

/// A builder that withdrew and deposited again registers under the same key:
/// it takes a new position at the tail, in the slot the removal emptied.
#[test]
fn removed_key_registers_again_at_the_tail() {
    let mut group = Group::new(Registry::default());
    let mut fork = group.roll_fresh();
    (0..3).for_each(|i| fork.register(registration(i, i as u16)));
    fork.remove(&0);
    fork.register(registration(0, 7));
    let first = fork.commit();

    let expected = [registration(2, 2), registration(1, 1), registration(0, 7)];
    assert_eq!(group.view(first).iter().collect::<Vec<_>>(), expected);

    let [first] = group.finalize(first, &[first])[..] else { panic!("one survivor") };
    let mut fork = group.roll_from(first);
    assert!(fork.is_xmss_pubkey_taken(&xmss_pubkey(7), &NOBODY));
    fork.register(registration(0, 8));
    let second = fork.commit();
    let expected = [registration(2, 2), registration(1, 1), registration(0, 8)];
    assert_eq!(group.view(second).iter().collect::<Vec<_>>(), expected);
    assert_eq!(group.view(second).hash_root(), naive_root(&expected));
}

/// `base 0 <- D1 (a) <- D2 (b) <- D3 (a)`: after finalizing `D1` then `D2`,
/// `D3` must still read `a`, the value it set.
#[test]
fn reverted_overwrite_survives_two_finalizations() {
    let mut group = Group::new(Registry::from_ssz(&ssz(&[registration(5, 0)])).unwrap());
    let genesis = group.roll_fresh().commit();
    let mut ids = Vec::new();
    let mut parent = genesis;
    for pubkey in [1, 2, 1] {
        let mut fork = group.roll_from(parent);
        fork.register(registration(5, pubkey));
        parent = fork.commit();
        ids.push(parent);
    }

    let mut ids = group.finalize(ids[0], &ids);
    ids = group.finalize(ids[1], &ids[1..]);
    assert_eq!(group.view(ids[1]).iter().collect::<Vec<_>>(), [registration(5, 1)]);
    assert_eq!(group.view(ids[1]).hash_root(), naive_root(&[registration(5, 1)]));

    let mut fork = group.roll_from(ids[1]);
    assert!(fork.is_xmss_pubkey_taken(&xmss_pubkey(1), &NOBODY));
    assert!(!fork.is_xmss_pubkey_taken(&xmss_pubkey(2), &NOBODY));
}

struct Fork {
    id: Id<Group>,
    parent: Option<usize>,
    list: Vec<ValidatorPqRegistration>,
}

/// The spec's `process_validator_pq_registration_request` tail and
/// `remove_validator_pq_registration`, over a plain list.
fn apply_to_model(list: &mut Vec<ValidatorPqRegistration>, op: Op) {
    match op {
        Op::Register(new) => {
            let taken = |held: &ValidatorPqRegistration| {
                held.validator_index != new.validator_index &&
                    new.xmss_pubkey().is_some() &&
                    held.xmss_pubkey() == new.xmss_pubkey()
            };
            if list.iter().any(taken) {
                return;
            }
            match list.iter_mut().find(|held| held.validator_index == new.validator_index) {
                Some(held) => *held = new,
                None => list.push(new),
            }
        }
        Op::Remove(validator_index) => {
            if let Some(at) = list.iter().position(|held| held.validator_index == validator_index) {
                list.swap_remove(at);
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Op {
    Register(ValidatorPqRegistration),
    Remove(u64),
}

/// Random forks, uncommitted rolls and finalizations against the list model:
/// every live fork must read the model's list, root and public keys.
#[test]
fn forks_match_the_list_model_across_finalizations() {
    const VALIDATORS: u64 = 40;
    const PUBKEYS: u16 = 60;

    for seed in 0..20 {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut group = Group::new(Registry::default());
        let mut forks = vec![Fork { id: group.roll_fresh().commit(), parent: None, list: vec![] }];

        for round in 0..120 {
            let parent = rng.gen_range(0..forks.len());
            let mut list = forks[parent].list.clone();
            let mut fork = group.roll_from(forks[parent].id);
            for _ in 0..rng.gen_range(0..6) {
                let validator_index = rng.gen_range(0..VALIDATORS);
                let op = if rng.gen_bool(0.6) {
                    Op::Register(registration(validator_index, rng.gen_range(0..PUBKEYS)))
                } else if rng.gen_bool(0.4) {
                    let target_index =
                        (validator_index + rng.gen_range(1..VALIDATORS)) % VALIDATORS;
                    Op::Register(ValidatorPqRegistration::consolidation(
                        validator_index,
                        target_index,
                    ))
                } else {
                    Op::Remove(validator_index)
                };
                match op {
                    Op::Register(new) => fork.register(new),
                    Op::Remove(validator_index) => fork.remove(&validator_index),
                }
                apply_to_model(&mut list, op);
            }
            if rng.gen_bool(0.15) {
                drop(fork);
            } else {
                forks.push(Fork { id: fork.commit(), parent: Some(parent), list });
            }

            if round % 15 == 14 {
                let winner = rng.gen_range(0..forks.len());
                let descends = |mut at: usize| loop {
                    if at == winner {
                        return true;
                    }
                    match forks[at].parent {
                        Some(parent) => at = parent,
                        None => return false,
                    }
                };
                let survivors: Vec<usize> = (0..forks.len()).filter(|&at| descends(at)).collect();
                let ids: Vec<_> = survivors.iter().map(|&at| forks[at].id).collect();
                let fresh = group.finalize(forks[winner].id, &ids);
                forks = survivors
                    .iter()
                    .zip(fresh)
                    .map(|(&at, id)| Fork {
                        id,
                        parent: forks[at]
                            .parent
                            .filter(|_| at != winner)
                            .map(|parent| survivors.iter().position(|&s| s == parent).unwrap()),
                        list: forks[at].list.clone(),
                    })
                    .collect();
            }

            for fork in &forks {
                let view = group.view(fork.id);
                assert_eq!(view.iter().collect::<Vec<_>>(), fork.list, "seed {seed} round {round}");
                assert_eq!(view.len(), fork.list.len());
                assert_eq!(view.hash_root(), naive_root(&fork.list), "seed {seed} round {round}");
            }
            let probe = &forks[rng.gen_range(0..forks.len())];
            let mut writer = group.roll_from(probe.id);
            for pubkey in 0..PUBKEYS {
                assert_eq!(
                    writer.is_xmss_pubkey_taken(&xmss_pubkey(pubkey), &NOBODY),
                    probe.list.iter().any(|held| held.xmss_pubkey() == Some(&xmss_pubkey(pubkey))),
                    "seed {seed} round {round} pubkey {pubkey}",
                );
            }
        }

        let base = group.with_finalized_locked(|base| {
            let mut out = Vec::new();
            base.write_ssz(&mut out).unwrap();
            assert_eq!(out.len(), base.ssz_len());
            out
        });
        let root = forks.iter().find(|fork| fork.parent.is_none()).unwrap();
        assert_eq!(base, ssz(&root.list), "seed {seed}");
    }
}
