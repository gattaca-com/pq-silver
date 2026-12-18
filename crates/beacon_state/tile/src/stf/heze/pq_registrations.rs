use silver_beacon_state_data::{
    BuilderPqRegistration, FAR_FUTURE_EPOCH, StateWriterView, ValidatorPqRegistration,
};
use silver_common::ssz_view::{
    BUILDER_PQ_REGISTRATION_REQUEST_SIZE, BuilderPqRegistrationRequestView, VALIDATOR_PQ_DATA_SIZE,
    VALIDATOR_PQ_REGISTRATION_REQUEST_SIZE, ValidatorPqRegistrationRequestView,
};

use crate::stf::validator::is_active;

pub fn process_validator_pq_registration_requests(view: &mut StateWriterView, data: &[u8]) {
    for request in data.as_chunks::<VALIDATOR_PQ_REGISTRATION_REQUEST_SIZE>().0 {
        process_validator_pq_registration_request(view, request);
    }
}

fn process_validator_pq_registration_request(
    view: &mut StateWriterView,
    request: &[u8; VALIDATOR_PQ_REGISTRATION_REQUEST_SIZE],
) {
    let pubkey = ValidatorPqRegistrationRequestView::validator_pubkey(request);
    let Some(validator_index) = view.validators.find_by_pubkey(pubkey) else {
        return;
    };
    if view.validators.exit_epoch(validator_index as usize) != FAR_FUTURE_EPOCH {
        return;
    }
    let credentials = *view.validators.credentials(validator_index as usize);
    if !credentials.has_execution_credential() {
        return;
    }
    if credentials.execution_address() !=
        ValidatorPqRegistrationRequestView::source_address(request)
    {
        return;
    }

    let validator_index = u64::from(validator_index);
    let pq_data = ValidatorPqRegistrationRequestView::pq_data(request);
    let sweep_threshold = ValidatorPqRegistrationRequestView::sweep_threshold(request);
    let registration = if pq_data[..32] != [0; 32] {
        Some(ValidatorPqRegistration::own(validator_index, *pq_data, sweep_threshold))
    } else {
        accepted_consolidation(view, validator_index, pq_data, sweep_threshold)
    };
    if let Some(registration) = registration {
        view.pq_registrations.validators.register(registration);
    }
}

/// The last 48 bytes of `pq_data` name the target by its BLS public key.
fn accepted_consolidation(
    view: &mut StateWriterView,
    validator_index: u64,
    pq_data: &[u8; VALIDATOR_PQ_DATA_SIZE],
    sweep_threshold: u16,
) -> Option<ValidatorPqRegistration> {
    let target_index = view.validators.find_by_pubkey(pq_data.last_chunk()?)?;
    let accepted = u64::from(target_index) != validator_index &&
        sweep_threshold == 0 &&
        is_active(&view.validators.reader(), target_index, view.slot.reader().current_epoch()) &&
        view.pq_registrations
            .validators
            .get(&u64::from(target_index))
            .is_some_and(|target| target.is_for_itself());
    accepted.then(|| ValidatorPqRegistration::consolidation(validator_index, target_index.into()))
}

pub fn process_builder_pq_registration_requests(view: &mut StateWriterView, data: &[u8]) {
    for request in data.as_chunks::<BUILDER_PQ_REGISTRATION_REQUEST_SIZE>().0 {
        process_builder_pq_registration_request(view, request);
    }
}

fn process_builder_pq_registration_request(
    view: &mut StateWriterView,
    request: &[u8; BUILDER_PQ_REGISTRATION_REQUEST_SIZE],
) {
    let builder_pubkey = *BuilderPqRegistrationRequestView::builder_pubkey(request);
    let builders = view.builders.reader();
    let Some(builder) =
        builders.find_by_pubkey(&builder_pubkey).and_then(|index| builders.get(index))
    else {
        return;
    };
    if builder.withdrawable_epoch != FAR_FUTURE_EPOCH {
        return;
    }
    if builder.execution_address != *BuilderPqRegistrationRequestView::source_address(request) {
        return;
    }

    view.pq_registrations.builders.register(BuilderPqRegistration {
        builder_pubkey,
        pq_data: *BuilderPqRegistrationRequestView::pq_data(request),
    });
}

#[cfg(test)]
mod tests {
    use silver_beacon_state_data::{
        Builder, EpochStateFinalized, SpecConfig, ValSeed, Withdrawals,
    };
    use silver_ssz::ssz_view::XMSS_PUBKEY_SIZE;

    use super::*;
    use crate::{
        stf::{gloas::process_builder_exit_request, validator::initiate_validator_exit},
        test_state::TestState,
    };

    const ADDRESS: [u8; 20] = [0xAA; 20];

    fn credentials(prefix: u8) -> Withdrawals {
        let mut credentials = Withdrawals::eth1(&ADDRESS);
        credentials.0[0] = prefix;
        credentials
    }

    fn request(source: [u8; 20], pubkey: u8, pq_data: [u8; 80], sweep_threshold: u16) -> Vec<u8> {
        [&source[..], &[pubkey; 48], &pq_data, &sweep_threshold.to_le_bytes()].concat()
    }

    fn pq_data(xmss: u8, vrf: u8) -> [u8; 80] {
        std::array::from_fn(|i| if i < XMSS_PUBKEY_SIZE { xmss } else { vrf })
    }

    fn validator_request(source: [u8; 20], pubkey: u8, xmss: u8, vrf: u8) -> Vec<u8> {
        request(source, pubkey, pq_data(xmss, vrf), 0)
    }

    fn consolidation_pq_data(target_pubkey: u8) -> [u8; 80] {
        std::array::from_fn(|i| if i < 32 { 0 } else { target_pubkey })
    }

    fn consolidation_request(pubkey: u8, target_pubkey: u8, sweep_threshold: u16) -> Vec<u8> {
        request(ADDRESS, pubkey, consolidation_pq_data(target_pubkey), sweep_threshold)
    }

    fn builder_request(source: [u8; 20], pubkey: u8, xmss: u8) -> Vec<u8> {
        [&source[..], &[pubkey; 48], &[xmss; XMSS_PUBKEY_SIZE]].concat()
    }

    fn registered(view: &StateWriterView) -> Vec<(u64, u8, u8)> {
        let registrations = view.pq_registrations.validators.reader().iter();
        registrations.map(|r| (r.validator_index, r.pq_data[0], r.pq_data[71])).collect()
    }

    #[test]
    fn validator_registration_follows_the_request_rules() {
        let seed = |pubkey, withdrawal_credentials, exit_epoch| ValSeed {
            pubkey: [pubkey; 48],
            withdrawal_credentials,
            exit_epoch,
            ..ValSeed::default()
        };
        let mut state = TestState::new(EpochStateFinalized::default(), &[
            seed(1, credentials(Withdrawals::COMPOUNDING_PREFIX), FAR_FUTURE_EPOCH),
            seed(2, credentials(Withdrawals::BLS_PREFIX), FAR_FUTURE_EPOCH),
            seed(3, credentials(Withdrawals::COMPOUNDING_PREFIX), 5),
            seed(4, credentials(Withdrawals::COMPOUNDING_PREFIX), FAR_FUTURE_EPOCH),
            seed(5, credentials(Withdrawals::ETH1_ADDRESS_PREFIX), FAR_FUTURE_EPOCH),
        ]);
        let (mut view, ..) = state.view();
        let apply = |view: &mut StateWriterView, request: Vec<u8>| {
            process_validator_pq_registration_requests(view, &request);
            registered(view)
        };

        assert_eq!(apply(&mut view, validator_request(ADDRESS, 9, 10, 0)), [], "unknown pubkey");
        assert_eq!(apply(&mut view, validator_request(ADDRESS, 2, 10, 0)), [], "bls credentials");
        assert_eq!(apply(&mut view, validator_request(ADDRESS, 3, 10, 0)), [], "exiting");
        assert_eq!(apply(&mut view, validator_request([0xBB; 20], 1, 10, 0)), [], "wrong source");

        assert_eq!(apply(&mut view, validator_request(ADDRESS, 1, 10, 0)), [(0, 10, 0)]);
        assert_eq!(
            apply(&mut view, validator_request(ADDRESS, 4, 10, 7)),
            [(0, 10, 0)],
            "key taken"
        );
        assert_eq!(
            apply(&mut view, validator_request(ADDRESS, 1, 10, 7)),
            [(0, 10, 7)],
            "own key, new second half"
        );
        assert_eq!(apply(&mut view, validator_request(ADDRESS, 4, 11, 0)), [
            (0, 10, 7),
            (3, 11, 0)
        ]);
        assert_eq!(
            apply(&mut view, validator_request(ADDRESS, 1, 12, 7)),
            [(0, 12, 7), (3, 11, 0)],
            "overwrites in place"
        );
        assert_eq!(
            apply(&mut view, validator_request(ADDRESS, 4, 10, 0)),
            [(0, 12, 7), (3, 10, 0)],
            "a replaced key is free again"
        );

        assert_eq!(
            apply(&mut view, validator_request(ADDRESS, 5, 13, 0)),
            [(0, 12, 7), (3, 10, 0), (4, 13, 0)],
            "eth1 credentials"
        );

        initiate_validator_exit(&SpecConfig::mainnet(), &mut view, 0, 0);
        assert_eq!(registered(&view), [(4, 13, 0), (3, 10, 0)], "the last takes the exited slot");
    }

    #[test]
    fn reregistration_keeps_the_last_key_and_threshold() {
        let mut state = TestState::new(EpochStateFinalized::default(), &[ValSeed {
            pubkey: [1; 48],
            withdrawal_credentials: credentials(Withdrawals::COMPOUNDING_PREFIX),
            ..ValSeed::default()
        }]);
        let (mut view, ..) = state.view();
        process_validator_pq_registration_requests(
            &mut view,
            &[request(ADDRESS, 1, pq_data(10, 0), 2_048), request(ADDRESS, 1, pq_data(11, 1), 64)]
                .concat(),
        );
        let registrations = view.pq_registrations.validators.reader().iter();
        assert!(registrations.eq([ValidatorPqRegistration::own(0, pq_data(11, 1), 64)]));
    }

    #[test]
    fn consolidation_follows_the_request_rules() {
        let seed = |pubkey, activation_epoch| ValSeed {
            pubkey: [pubkey; 48],
            withdrawal_credentials: credentials(Withdrawals::COMPOUNDING_PREFIX),
            activation_epoch,
            ..ValSeed::default()
        };
        let mut state = TestState::new(EpochStateFinalized::default(), &[
            seed(1, 0),
            seed(2, 0),
            seed(3, 0),
            seed(4, FAR_FUTURE_EPOCH),
            seed(5, 0),
            seed(6, 0),
        ]);
        let (mut view, ..) = state.view();
        let apply = |view: &mut StateWriterView, request: Vec<u8>| {
            process_validator_pq_registration_requests(view, &request);
            view.pq_registrations.validators.reader().iter().collect::<Vec<_>>()
        };
        let own = |validator_index, xmss| {
            ValidatorPqRegistration::own(validator_index, pq_data(xmss, 0), 0)
        };
        let consolidation = ValidatorPqRegistration::consolidation;

        apply(&mut view, validator_request(ADDRESS, 1, 10, 0));
        apply(&mut view, validator_request(ADDRESS, 4, 13, 0));
        let registered = [own(0, 10), own(3, 13)];
        assert_eq!(apply(&mut view, consolidation_request(2, 9, 0)), registered, "unknown target");
        assert_eq!(apply(&mut view, consolidation_request(2, 3, 0)), registered, "unregistered");
        assert_eq!(apply(&mut view, consolidation_request(2, 4, 0)), registered, "inactive target");
        assert_eq!(apply(&mut view, consolidation_request(1, 1, 0)), registered, "into itself");
        assert_eq!(apply(&mut view, consolidation_request(2, 1, 32)), registered, "threshold");
        let wrong_source = request([0xBB; 20], 2, consolidation_pq_data(1), 0);
        assert_eq!(apply(&mut view, wrong_source), registered, "wrong source");

        assert_eq!(apply(&mut view, consolidation_request(2, 1, 0)), [
            own(0, 10),
            own(3, 13),
            consolidation(1, 0),
        ]);
        assert_eq!(
            apply(&mut view, consolidation_request(5, 1, 0)),
            [own(0, 10), own(3, 13), consolidation(1, 0), consolidation(4, 0)],
            "two consolidations hold no key"
        );
        assert_eq!(
            apply(&mut view, validator_request(ADDRESS, 5, 14, 0)),
            [own(0, 10), own(3, 13), consolidation(1, 0), own(4, 14)],
            "a registration replaces a consolidation"
        );
        assert_eq!(
            apply(&mut view, consolidation_request(1, 5, 0)),
            [consolidation(0, 4), own(3, 13), consolidation(1, 0), own(4, 14)],
            "the target consolidates on: the consolidation into it stays"
        );
        assert_eq!(
            apply(&mut view, consolidation_request(3, 1, 0)),
            [consolidation(0, 4), own(3, 13), consolidation(1, 0), own(4, 14)],
            "the target holds no registration for itself"
        );
        assert_eq!(
            apply(&mut view, validator_request(ADDRESS, 3, 10, 0)),
            [consolidation(0, 4), own(3, 13), consolidation(1, 0), own(4, 14), own(2, 10)],
            "a key freed by a consolidation"
        );

        apply(&mut view, validator_request(ADDRESS, 6, 15, 0));
        initiate_validator_exit(&SpecConfig::mainnet(), &mut view, 5, 0);
        let registered =
            [consolidation(0, 4), own(3, 13), consolidation(1, 0), own(4, 14), own(2, 10)];
        assert_eq!(apply(&mut view, consolidation_request(3, 6, 0)), registered, "exiting target");

        initiate_validator_exit(&SpecConfig::mainnet(), &mut view, 1, 0);
        assert_eq!(
            apply(&mut view, Vec::new()),
            [consolidation(0, 4), own(3, 13), own(2, 10), own(4, 14)],
            "an exiting source loses its consolidation"
        );
    }

    #[test]
    fn builder_registration_follows_the_request_rules() {
        let mut state = TestState::new(EpochStateFinalized::default(), &[]);
        let (mut view, ..) = state.view();
        let builder = |pubkey, withdrawable_epoch| Builder {
            pubkey: [pubkey; 48],
            execution_address: ADDRESS,
            withdrawable_epoch,
            ..Builder::default()
        };
        view.builders.push(builder(1, FAR_FUTURE_EPOCH));
        view.builders.push(builder(2, 5));
        view.builders.push(builder(3, FAR_FUTURE_EPOCH));
        let registered = |view: &StateWriterView| -> Vec<_> {
            let registrations = view.pq_registrations.builders.reader().iter();
            registrations.map(|r| (r.builder_pubkey[0], r.pq_data[0])).collect()
        };
        let apply = |view: &mut StateWriterView, request: Vec<u8>| {
            process_builder_pq_registration_requests(view, &request);
            registered(view)
        };

        assert_eq!(apply(&mut view, builder_request(ADDRESS, 9, 10)), [], "unknown pubkey");
        assert_eq!(apply(&mut view, builder_request(ADDRESS, 2, 10)), [], "exiting");
        assert_eq!(apply(&mut view, builder_request([0xBB; 20], 1, 10)), [], "wrong source");

        assert_eq!(apply(&mut view, builder_request(ADDRESS, 1, 10)), [(1, 10)]);
        assert_eq!(apply(&mut view, builder_request(ADDRESS, 3, 10)), [(1, 10)], "key taken");
        assert_eq!(apply(&mut view, builder_request(ADDRESS, 3, 11)), [(1, 10), (3, 11)]);
        assert_eq!(apply(&mut view, builder_request(ADDRESS, 1, 12)), [(1, 12), (3, 11)]);

        let exit = [&ADDRESS[..], &[1; 48]].concat();
        process_builder_exit_request(&mut view, &SpecConfig::mainnet(), 1, &exit);
        assert_eq!(registered(&view), [(3, 11)]);
    }
}
