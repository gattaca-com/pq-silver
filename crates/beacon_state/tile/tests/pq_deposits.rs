//! Legacy deposits on a PQ genesis (`fixtures/pq`), ahead of the spec vectors.

#[path = "support/loaded_state.rs"]
mod loaded_state;

use std::path::Path;

use loaded_state::{LoadedState, load_state};
use silver_beacon_state::stf;
use silver_beacon_state_data::{BLSPubkey, PendingDeposit, SpecConfig, Withdrawals, pq::KeyScheme};

const GENESIS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/pq/genesis.ssz_snappy");
const GWEI_PER_ETH: u64 = 1_000_000_000;

/// A BLS key: its first 16 bytes are not zero, so a PQ registry reads it as
/// legacy.
const BLS_PUBKEY: BLSPubkey = [0x42; 48];

fn pq_config() -> SpecConfig {
    SpecConfig {
        gloas_fork_epoch: 0,
        eip8483_fork_epoch: 0,
        pq_fork_epoch: 0,
        ..SpecConfig::reference()
    }
}

fn credentials(prefix: u8, address_byte: u8) -> Withdrawals {
    let mut credentials = [0; 32];
    credentials[0] = prefix;
    credentials[12..].fill(address_byte);
    Withdrawals(credentials)
}

fn pending_deposit(
    pubkey: BLSPubkey,
    withdrawal_credentials: Withdrawals,
    amount: u64,
) -> PendingDeposit {
    PendingDeposit { pubkey, withdrawal_credentials, amount, signature: [0; 96], slot: 0 }
}

/// Queue the deposits and run the pending deposits step of the epoch
/// transition.
fn process_pending_deposits(state: &mut LoadedState, deposits: &[PendingDeposit]) {
    let sid = state.state_id;
    let (mut view, epoch, _) = state.view();
    for deposit in deposits {
        view.pending.deposits.push(*deposit);
    }
    let mut epoch_w = epoch.roll_inheriting(sid.epoch_idx);
    stf::process_pending_deposits(&pq_config(), &mut view, &mut epoch_w, &mut Vec::new());
    state.state_id = view.commit(Some(epoch_w.commit()), sid.longtail_idx);
}

/// The SSZ form of a builder deposit request.
fn builder_deposit_request(pubkey: &BLSPubkey, credentials: &Withdrawals, amount: u64) -> Vec<u8> {
    let mut request = Vec::with_capacity(48 + 32 + 8 + 96);
    request.extend_from_slice(pubkey);
    request.extend_from_slice(&credentials.0);
    request.extend_from_slice(&amount.to_le_bytes());
    request.extend_from_slice(&[0; 96]);
    request
}

#[test]
fn legacy_deposit_does_not_top_up_validator_with_other_credentials() {
    let mut state = load_state(Path::new(GENESIS));
    let derived = KeyScheme::Xmss.deposit_pubkey(&BLS_PUBKEY);
    let attacker = credentials(Withdrawals::ETH1_ADDRESS_PREFIX, 0x77);
    let victim = credentials(Withdrawals::ETH1_ADDRESS_PREFIX, 0x66);
    let regular = pending_deposit(derived, attacker, GWEI_PER_ETH);
    let legacy = pending_deposit(BLS_PUBKEY, victim, 32 * GWEI_PER_ETH);

    process_pending_deposits(&mut state, &[regular, legacy]);

    let (view, _, _) = state.view();
    let index = view.validators.find_by_pubkey(&derived).expect("the regular deposit adds it");
    assert_eq!(*view.validators.credentials(index as usize), attacker);
    assert_eq!(
        view.balances.get(index as usize),
        regular.amount,
        "the legacy deposit is discarded"
    );
    assert_eq!(view.pending.deposits.reader().len(), 0);
}

#[test]
fn legacy_deposit_tops_up_validator_with_same_credentials() {
    let mut state = load_state(Path::new(GENESIS));
    let derived = KeyScheme::Xmss.deposit_pubkey(&BLS_PUBKEY);
    let owner = credentials(Withdrawals::ETH1_ADDRESS_PREFIX, 0x66);
    let regular = pending_deposit(derived, owner, GWEI_PER_ETH);
    let legacy = pending_deposit(BLS_PUBKEY, owner, 32 * GWEI_PER_ETH);

    process_pending_deposits(&mut state, &[regular, legacy]);

    let (view, _, _) = state.view();
    let index = view.validators.find_by_pubkey(&derived).expect("the regular deposit adds it");
    assert_eq!(view.balances.get(index as usize), regular.amount + legacy.amount);
}

#[test]
fn legacy_deposit_consumes_churn() {
    let mut state = load_state(Path::new(GENESIS));
    let validator_count = state.view().0.validators.count();
    // Far above the activation churn of a 64-validator genesis.
    let legacy = pending_deposit(
        BLS_PUBKEY,
        credentials(Withdrawals::ETH1_ADDRESS_PREFIX, 0x66),
        10_000 * GWEI_PER_ETH,
    );

    process_pending_deposits(&mut state, &[legacy]);

    let (view, _, _) = state.view();
    assert_eq!(view.validators.count(), validator_count, "the deposit waits for churn");
    assert_eq!(view.pending.deposits.reader().len(), 1);
}

#[test]
fn legacy_builder_deposit_does_not_top_up_builder_with_other_address() {
    let mut state = load_state(Path::new(GENESIS));
    let cfg = pq_config();
    let derived = KeyScheme::Xmss.deposit_pubkey(&BLS_PUBKEY);
    let attacker = credentials(Withdrawals::BUILDER_PREFIX, 0x77);
    let victim = credentials(Withdrawals::BUILDER_PREFIX, 0x66);
    let regular = builder_deposit_request(&derived, &attacker, GWEI_PER_ETH);
    let legacy = builder_deposit_request(&BLS_PUBKEY, &victim, GWEI_PER_ETH);

    let (mut view, _, _) = state.view();
    stf::process_builder_deposit_request(&mut view, &cfg, &regular);
    let builder_count = view.builders.len();
    stf::process_builder_deposit_request(&mut view, &cfg, &legacy);

    assert_eq!(view.builders.len(), builder_count);
    let index =
        view.builders.reader().find_by_pubkey(&derived).expect("the regular deposit adds it");
    let builder = view.builders.reader().get(index).unwrap();
    assert_eq!(builder.execution_address, *attacker.execution_address());
    assert_eq!(builder.balance, GWEI_PER_ETH, "the legacy deposit is discarded");
}

#[test]
fn legacy_builder_deposit_tops_up_builder_with_same_address() {
    let mut state = load_state(Path::new(GENESIS));
    let cfg = pq_config();
    let derived = KeyScheme::Xmss.deposit_pubkey(&BLS_PUBKEY);
    let owner = credentials(Withdrawals::BUILDER_PREFIX, 0x66);
    let regular = builder_deposit_request(&derived, &owner, GWEI_PER_ETH);
    let legacy = builder_deposit_request(&BLS_PUBKEY, &owner, GWEI_PER_ETH);

    let (mut view, _, _) = state.view();
    stf::process_builder_deposit_request(&mut view, &cfg, &regular);
    stf::process_builder_deposit_request(&mut view, &cfg, &legacy);

    let index =
        view.builders.reader().find_by_pubkey(&derived).expect("the regular deposit adds it");
    assert_eq!(view.builders.reader().get(index).unwrap().balance, 2 * GWEI_PER_ETH);
}
