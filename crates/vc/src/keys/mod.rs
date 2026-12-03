mod account_seed;
mod json;
mod keystore;
mod mnemonic;

use std::{
    fs,
    ops::Range,
    path::{Path, PathBuf},
};

use hmac::{Mac, digest::KeyInit};
use silver_common::{Error, ssz_view::XMSSPubkey};
use zeroize::Zeroize;

pub use self::account_seed::HARDENED_OFFSET;

/// NFKD lengthens UTF-8 text at most 11-fold: U+FDFA's 3 bytes become 33.
/// A secret normalised into this much room is never reallocated, which would
/// free a copy without zeroing it.
const NFKD_MAX_GROWTH: usize = 33 / 3;
use crate::config::SignerConfig;

/// One validator's secrets, named as `specs/_features/pq/validator.md` names
/// them: the XMSS `privkey` seed and the `vrf_seed`.
/// The seeds are boxed so moving a key leaves no copy of them behind.
pub struct ValidatorKey {
    pub privkey: Box<[u8; 32]>,
    pub vrf_seed: Box<[u8; 32]>,
    /// Stated by a JSON key file. A keystore's is derived as its key loads.
    pub pubkey: Option<XMSSPubkey>,
    /// Where it was read from.
    pub source: PathBuf,
}

impl Drop for ValidatorKey {
    fn drop(&mut self) {
        self.privkey.zeroize();
        self.vrf_seed.zeroize();
    }
}

/// One of `count` signer tiles. Each takes every `count`-th file of a key
/// directory, in name order, so no key is read or decrypted twice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shard {
    pub index: usize,
    pub count: usize,
}

impl Shard {
    #[cfg(test)]
    pub const WHOLE: Self = Self { index: 0, count: 1 };

    fn accounts(self, accounts: Range<u32>) -> impl Iterator<Item = u32> {
        accounts.skip(self.index).step_by(self.count)
    }

    /// The entries of `dir` this shard reads, in name order.
    fn entries(self, dir: &Path) -> Result<impl Iterator<Item = PathBuf>, Error> {
        let mut paths = fs::read_dir(dir)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<Result<Vec<_>, _>>()?;
        paths.sort_unstable();
        Ok(paths.into_iter().skip(self.index).step_by(self.count))
    }
}

/// This shard's keys of the configured sources: JSON key files, ERC-8519
/// keystores, a mnemonic's accounts, or any of them together.
pub fn load_keys(config: &SignerConfig, shard: Shard) -> Result<Vec<ValidatorKey>, Error> {
    let mut keys = Vec::new();
    if let Some(dir) = &config.keys_dir {
        keys.extend(json::load(shard.entries(dir)?)?);
    }
    if let Some(dir) = &config.keystores_dir {
        let secrets = config.secrets_dir.as_deref().expect("clap requires it with keystores");
        keys.extend(keystore::load(shard.entries(dir)?, secrets, config.deposit_chain_id)?);
    }
    if let Some(file) = &config.mnemonic_file {
        let accounts = shard.accounts(config.accounts.clone());
        keys.extend(mnemonic::load(file, config.deposit_chain_id, accounts)?);
    }
    Ok(keys)
}

/// RFC 8018 PBKDF2 with the HMAC `M`, filling `out`.
fn pbkdf2<M: Mac + KeyInit + Clone>(password: &[u8], salt: &[u8], rounds: u32, out: &mut [u8]) {
    assert!(rounds > 0, "PBKDF2 with no rounds");
    let prf = <M as KeyInit>::new_from_slice(password).expect("HMAC takes any key length");
    for (block, chunk) in (1u32..).zip(out.chunks_mut(M::output_size())) {
        let mut u = prf
            .clone()
            .chain_update(salt)
            .chain_update(block.to_be_bytes())
            .finalize()
            .into_bytes();
        let mut sum = u.clone();
        for _ in 1..rounds {
            u = prf.clone().chain_update(&u).finalize().into_bytes();
            sum.iter_mut().zip(&u).for_each(|(sum, u)| *sum ^= u);
        }
        chunk.copy_from_slice(&sum[..chunk.len()]);
        u.as_mut_slice().zeroize();
        sum.as_mut_slice().zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shards_split_a_directory_without_overlap() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["e", "a", "c", "b", "d"] {
            fs::write(dir.path().join(name), "").unwrap();
        }
        let shard = |index| {
            let entries = Shard { index, count: 2 }.entries(dir.path()).unwrap();
            entries.map(|path| path.file_name().unwrap().to_owned()).collect::<Vec<_>>()
        };
        assert_eq!(shard(0), ["a", "c", "e"]);
        assert_eq!(shard(1), ["b", "d"]);
        assert_eq!(Shard::WHOLE.entries(dir.path()).unwrap().count(), 5);
    }
}
