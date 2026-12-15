use std::{fs, path::Path};

use lean_xmss::{LeanXmssExpandedSecretKey, LeanXmssPublicKey, internals::key_values};
use silver_common::{Error, ssz_view::XMSSPubkey};
use zeroize::Zeroize;

use super::remote_cache::RemoteCache;
use crate::keys::ValidatorKey;

pub struct LoadedKey {
    pub pubkey: XMSSPubkey,
    pub xmss: LeanXmssExpandedSecretKey,
    pub vrf_seed: Box<[u8; 32]>,
}

impl LoadedKey {
    pub fn load(
        key: &ValidatorKey,
        data_dir: &Path,
        remote: Option<&RemoteCache>,
    ) -> Result<Self, Error> {
        let leaves = remote.map_or(0..=1023, |source| source.leaves.clone());
        let (parameter, mut prf) = key_values(&key.privkey, &leaves);
        prf.zeroize();
        let path = data_dir.join(format!("0x{}.xmss", hex::encode(parameter)));
        let decode = |pubkey: &XMSSPubkey, bytes: &[u8]| {
            LeanXmssExpandedSecretKey::from_cache_bytes(
                &key.privkey,
                &LeanXmssPublicKey::from_bytes(pubkey),
                bytes,
            )
            .filter(|key| key.leaf_indices() == leaves)
        };
        let local = fs::read(&path).ok().and_then(|record| {
            let (pubkey, bytes) = record.split_first_chunk()?;
            decode(pubkey, bytes)
        });
        let xmss = if let Some(xmss) = local {
            xmss
        } else {
            let cached = remote
                .and_then(|source| source.fetch(&parameter))
                .and_then(|(pk, bytes)| decode(&pk, &bytes));
            let expanded = match cached {
                Some(xmss) => xmss,
                None if leaves == (0..=u32::MAX) => {
                    return Err(Error::ConfigError("a full XMSS key requires its cache".into()))
                }
                None => LeanXmssExpandedSecretKey::pruned(&key.privkey, leaves)
                    .expect("nonempty leaf range"),
            };
            let mut bytes = expanded.public_key().to_bytes().to_vec();
            bytes.extend_from_slice(&expanded.cache_to_bytes());
            if let Err(error) = fs::write(&path, bytes) {
                silver_log::warn!(%error, path=%path.display(),"expanded key not cached");
            }
            expanded
        };
        let pubkey = xmss.public_key().to_bytes();
        if key.pubkey.is_some_and(|stated| stated != pubkey) {
            return Err(Error::ConfigError(format!(
                "key file {}: privkey does not derive pubkey",
                key.source.display()
            )));
        }
        Ok(Self { pubkey, xmss, vrf_seed: key.vrf_seed.clone() })
    }
}
