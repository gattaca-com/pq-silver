use std::{fs, os::unix::fs::PermissionsExt, path::Path};

use silver_common::Error;
use zeroize::Zeroizing;

use crate::keys::{
    ValidatorKey,
    account_seed::{ValidatorAccounts, mnemonic_seed, validator_path},
};

/// The keys of `accounts` of the mnemonic in `file`, with no passphrase, on
/// chain `chain_id`. A file others can read is refused.
pub fn load(
    file: &Path,
    chain_id: u64,
    accounts: impl Iterator<Item = u32>,
) -> Result<Vec<ValidatorKey>, Error> {
    let refused = |why: String| Error::ConfigError(format!("mnemonic {}: {why}", file.display()));
    let mode = fs::metadata(file)?.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(refused(format!("mode {:o} lets others read it", mode & 0o777)));
    }
    let text = Zeroizing::new(fs::read_to_string(file)?);
    let seed = mnemonic_seed(&text, "");
    let validators = ValidatorAccounts::new(&*seed, chain_id).map_err(refused)?;
    let keys = accounts.map(|account| {
        let source = format!("{}#{}", file.display(), validator_path(chain_id, account));
        validators.account_seed(account).into_key(None, source.into())
    });
    Ok(keys.collect())
}

#[cfg(test)]
mod tests {
    use std::fs::Permissions;

    use super::*;
    use crate::keys::Shard;

    /// ethereum-package's default, whose accounts are pq-devnet-2's check
    /// values on chain ID 3151908.
    const MNEMONIC: &str = "giant issue aisle success illegal bike spike question tent bar rely \
                            arctic volcano long crawl hungry vocal artwork sniff fantasy very lucky \
                            have athlete";

    #[test]
    fn loads_a_shards_accounts_of_a_private_mnemonic() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("mnemonic");
        fs::write(&file, format!("  {}\n", MNEMONIC.replace(' ', "\n"))).unwrap();
        fs::set_permissions(&file, Permissions::from_mode(0o600)).unwrap();

        let shard = Shard { index: 1, count: 2 };
        let keys = load(&file, 3_151_908, shard.accounts(0..3)).unwrap();
        assert_eq!(keys.len(), 1, "account 1 only");
        assert_eq!(
            hex::encode(*keys[0].privkey),
            "b6903608efa51df64db66792d6000d31fc2d5b95e1f7ed53a8dc203bc1838cb1"
        );
        assert!(keys[0].source.to_string_lossy().ends_with("#m/5326/3600/3151908/0/1"));

        fs::set_permissions(&file, Permissions::from_mode(0o640)).unwrap();
        assert!(matches!(load(&file, 3_151_908, 0..1), Err(Error::ConfigError(_))));
    }
}
