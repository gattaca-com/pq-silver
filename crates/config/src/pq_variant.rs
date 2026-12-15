use std::{fs, io, path::Path};

use silver_common::{ATTESTATION_SUBNETS_PQ, Error, ssz_view::MAX_COMMITTEES_PER_SLOT_PQ};

use crate::ChainConfig;

impl ChainConfig {
    /// `CommitteeBits` has `MAX_COMMITTEES_PER_SLOT_PQ` bits.
    pub fn require_committee_count_in_range(&self) -> Result<(), Error> {
        let configured = self.spec.pq.x_max_committee_count_per_slot;
        if !(1..=MAX_COMMITTEES_PER_SLOT_PQ as u64).contains(&configured) {
            return Err(Error::ConfigError(format!(
                "{} sets X_MAX_COMMITTEE_COUNT_PER_SLOT {configured}; it must be within \
                 1..={MAX_COMMITTEES_PER_SLOT_PQ}",
                self.spec.network_name(),
            )));
        }
        Ok(())
    }

    pub fn require_committee_counts_valid(&self) -> Result<(), Error> {
        let Some(count) = self.spec.invalid_committee_count() else {
            return Ok(());
        };
        Err(Error::ConfigError(format!(
            "{} sets X_COMMITTEE_COUNTS {:?}; {count} must be a power of two, at most \
             X_MAX_COMMITTEE_COUNT_PER_SLOT {}, and listed once",
            self.spec.network_name(),
            self.spec.pq.x_committee_counts,
            self.spec.pq.x_max_committee_count_per_slot,
        )))
    }

    /// Subnet prefixes take `log2` of the count, and the attnets a node tracks
    /// per aggregator fit 16 subnets.
    pub fn require_subnet_count_in_range(&self) -> Result<(), Error> {
        let configured = self.spec.pq.attestation_subnet_count_pq;
        if !configured.is_power_of_two() || configured > ATTESTATION_SUBNETS_PQ as u64 {
            return Err(Error::ConfigError(format!(
                "{} sets ATTESTATION_SUBNET_COUNT_PQ {configured}; it must be a power of two, at \
                 most {ATTESTATION_SUBNETS_PQ}",
                self.spec.network_name(),
            )));
        }
        Ok(())
    }

    /// Binds `data_dir` to `X_COMMITTEE_COUNTS`. A state persisted under
    /// another list holds committees this one does not give. No marker: the
    /// list was empty.
    pub fn claim_data_dir_committee_counts(&self, holds_state: bool) -> Result<(), Error> {
        let dir = Path::new(&self.data_dir);
        let marker = dir.join("committee_counts");
        let configured = format!("{:?}", self.spec.pq.x_committee_counts);
        let found = match fs::read_to_string(&marker) {
            Ok(found) => found,
            Err(e) if e.kind() == io::ErrorKind::NotFound => "[]".into(),
            Err(e) => return Err(e.into()),
        };
        if found == configured {
            return Ok(());
        }
        if holds_state {
            return Err(Error::ConfigError(format!(
                "{} holds states of X_COMMITTEE_COUNTS {found}, but {} sets {configured}",
                dir.display(),
                self.spec.network_name(),
            )));
        }
        fs::create_dir_all(dir)?;
        Ok(fs::write(marker, configured)?)
    }
}
