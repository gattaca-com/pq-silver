//! Deposits with BLS withdrawal credentials on a PQ genesis (`fixtures/pq`).

#[path = "support/loaded_state.rs"]
mod loaded_state;

use std::path::Path;

use loaded_state::{LoadedState, load_state};
use silver_beacon_state::stf;
use silver_beacon_state_data::{BLSPubkey, PendingDeposit, SpecConfig, Withdrawals};

const GENESIS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/pq/genesis.ssz_snappy");
const GWEI_PER_ETH: u64 = 1_000_000_000;

fn pq_config() -> SpecConfig {
    SpecConfig {
        gloas_fork_epoch: 0,
        eip8483_fork_epoch: 0,
        pq_fork_epoch: 0,
        ..SpecConfig::reference()
    }
}

fn bls_credentials() -> Withdrawals {
    let mut credentials = [0x33; 32];
    credentials[0] = Withdrawals::BLS_PREFIX;
    Withdrawals(credentials)
}

fn pending_deposit(pubkey: BLSPubkey, amount: u64) -> PendingDeposit {
    PendingDeposit {
        pubkey,
        withdrawal_credentials: bls_credentials(),
        amount,
        signature: [0; 96],
        slot: 0,
    }
}

/// Queue the deposit and run the pending deposits step of the epoch transition.
fn process_pending_deposit(state: &mut LoadedState, deposit: PendingDeposit) {
    let sid = state.state_id;
    let (mut view, epoch, _) = state.view();
    view.pending.deposits.push(deposit);
    let mut epoch_w = epoch.roll_inheriting(sid.epoch_idx);
    stf::process_pending_deposits(&pq_config(), &mut view, &mut epoch_w, &mut Vec::new());
    state.state_id = view.commit(Some(epoch_w.commit()), sid.longtail_idx);
}

#[test]
fn new_validator_with_bls_credentials_is_not_created() {
    let mut state = load_state(Path::new(GENESIS));
    let validator_count = state.view().0.validators.count();
    // An XMSS key in its 48-byte deposit form: 16 zero bytes, then the key.
    let mut fresh = [0; 48];
    fresh[16..].fill(0x5a);

    process_pending_deposit(&mut state, pending_deposit(fresh, 32 * GWEI_PER_ETH));

    let (view, _, _) = state.view();
    assert_eq!(view.validators.count(), validator_count);
    assert_eq!(view.pending.deposits.reader().len(), 0, "the deposit leaves the queue");
}

#[test]
fn new_legacy_validator_with_bls_credentials_is_not_created() {
    let mut state = load_state(Path::new(GENESIS));
    let validator_count = state.view().0.validators.count();

    // A BLS key: its first 16 bytes are not zero.
    process_pending_deposit(&mut state, pending_deposit([0x42; 48], 32 * GWEI_PER_ETH));

    let (view, _, _) = state.view();
    assert_eq!(view.validators.count(), validator_count);
    assert_eq!(view.pending.deposits.reader().len(), 0, "the deposit leaves the queue");
}

#[test]
fn top_up_with_bls_credentials_adds_the_balance() {
    let mut state = load_state(Path::new(GENESIS));
    let (pubkey, balance) = {
        let (view, _, _) = state.view();
        (*view.validators.pubkey(0), view.balances.get(0))
    };

    process_pending_deposit(&mut state, pending_deposit(pubkey, GWEI_PER_ETH));

    let (view, _, _) = state.view();
    assert_eq!(view.balances.get(0), balance + GWEI_PER_ETH);
}
