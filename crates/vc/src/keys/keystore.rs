use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use aes::{
    Aes256,
    cipher::{KeyIvInit, StreamCipher},
};
use hmac::Hmac;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use silver_common::{Error, ssz_view::XMSSPubkey};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::keys::{
    NFKD_MAX_GROWTH, ValidatorKey,
    account_seed::{AccountSeed, check_validator_path},
    pbkdf2,
};

const LIGHTHOUSE_KEYSTORE: &str = "voting-keystore.json";
const VERSION: u32 = 5;
const SCHEME: &str = "leanxmss";

/// Every ERC-8519 keystore of `entries`, either `*.json` or the Lighthouse
/// layout `<0xpubkey>/voting-keystore.json`, each opened with the password in
/// `secrets/<0xpubkey>`. A keystore whose path is not a validator account on
/// `chain_id` is refused; an empty path is unknown, and accepted.
pub fn load(
    entries: impl Iterator<Item = PathBuf>,
    secrets: &Path,
    chain_id: u64,
) -> Result<Vec<ValidatorKey>, Error> {
    let mut keys = Vec::new();
    let mut readable_passwords = 0;
    for path in entries {
        let keystore = match path.is_dir() {
            true => path.join(LIGHTHOUSE_KEYSTORE),
            false if path.extension().is_some_and(|extension| extension == "json") => path,
            false => continue,
        };
        if !keystore.is_file() {
            continue;
        }
        let (key, readable) = open(&keystore, secrets, chain_id)
            .map_err(|why| Error::ConfigError(format!("keystore {}: {why}", keystore.display())))?;
        readable_passwords += usize::from(readable);
        keys.push(key);
    }
    if readable_passwords > 0 {
        silver_log::warn!(
            readable_passwords,
            dir = %secrets.display(),
            "keystore passwords others can read"
        );
    }
    Ok(keys)
}

#[derive(Deserialize)]
struct Keystore {
    crypto: Crypto,
    scheme: String,
    pubkey: String,
    path: String,
    version: u32,
}

#[derive(Deserialize)]
struct Crypto {
    kdf: Module<KdfParams>,
    checksum: Module<serde::de::IgnoredAny>,
    cipher: Module<CipherParams>,
}

#[derive(Deserialize)]
struct Module<P> {
    function: String,
    params: P,
    message: String,
}

#[derive(Deserialize)]
struct KdfParams {
    dklen: usize,
    #[serde(default)]
    c: u32,
    #[serde(default)]
    prf: String,
    salt: String,
}

#[derive(Deserialize)]
struct CipherParams {
    iv: String,
}

/// The key, and whether others can read its password file.
fn open(
    keystore_path: &Path,
    secrets: &Path,
    chain_id: u64,
) -> Result<(ValidatorKey, bool), String> {
    let text = fs::read(keystore_path).map_err(|e| e.to_string())?;
    let keystore: Keystore = serde_json::from_slice(&text).map_err(|e| e.to_string())?;
    match keystore.version {
        VERSION => {}
        4 => return Err("version 4 is a BLS keystore; leanXMSS keys need ERC-8519's 5".into()),
        version => return Err(format!("version {version}, expected {VERSION}")),
    }
    if keystore.scheme != SCHEME {
        return Err(format!("scheme {:?}, expected {SCHEME:?}", keystore.scheme));
    }
    if !keystore.path.is_empty() {
        check_validator_path(&keystore.path, chain_id)?;
    }
    let pubkey_hex = keystore.pubkey.trim_start_matches("0x");
    let mut pubkey = [0; size_of::<XMSSPubkey>()];
    hex::decode_to_slice(pubkey_hex, &mut pubkey).map_err(|_| "invalid hex pubkey or length")?;

    let candidates = [secrets.join(format!("0x{pubkey_hex}")), secrets.join(pubkey_hex)];
    let password_path = candidates
        .iter()
        .find(|path| path.is_file())
        .ok_or_else(|| format!("no password for 0x{pubkey_hex} in {}", secrets.display()))?;
    let password = Zeroizing::new(fs::read_to_string(password_path).map_err(|e| e.to_string())?);
    let mode = fs::metadata(password_path).map_err(|e| e.to_string())?.permissions().mode();
    let account_seed = decrypt(&keystore.crypto, &normalised(&password))?;
    let key = AccountSeed::new(account_seed).into_key(Some(pubkey), keystore_path.to_owned());
    Ok((key, mode & 0o077 != 0))
}

/// EIP-2335's password processing: NFKD, then without the C0, C1 and Delete
/// control codes.
fn normalised(password: &str) -> Zeroizing<Vec<u8>> {
    let control = |c: &char| matches!(*c as u32, 0x00..=0x1f | 0x7f..=0x9f);
    let mut bytes = Zeroizing::new(Vec::with_capacity(password.len() * NFKD_MAX_GROWTH));
    let mut utf8 = [0; 4];
    for c in password.nfkd().filter(|c| !control(c)) {
        bytes.extend_from_slice(c.encode_utf8(&mut utf8).as_bytes());
    }
    bytes
}

/// ERC-8519: a 64-byte decryption key whose first half is the AES-256 key
/// and whose second half verifies the password.
fn decrypt(crypto: &Crypto, password: &[u8]) -> Result<Zeroizing<[u8; 32]>, String> {
    let Crypto { kdf, checksum, cipher } = crypto;
    if kdf.function != "pbkdf2" || kdf.params.prf != "hmac-sha256" || kdf.params.dklen != 64 {
        return Err(format!("kdf {} is not pbkdf2 with hmac-sha256 to 64 bytes", kdf.function));
    }
    if kdf.params.c == 0 {
        return Err("pbkdf2 with no rounds".into());
    }
    if checksum.function != "sha256" || cipher.function != "aes-256-ctr" {
        return Err(format!(
            "{} and {} are not sha256 and aes-256-ctr",
            checksum.function, cipher.function
        ));
    }
    let hex = |field: &str, text: &str| {
        hex::decode(text.trim_start_matches("0x")).map_err(|_| format!("{field} is not hex"))
    };
    let salt = hex("salt", &kdf.params.salt)?;
    let iv: [u8; 16] =
        hex("iv", &cipher.params.iv)?.try_into().map_err(|_| "iv is not 16 bytes")?;
    let expected = hex("checksum", &checksum.message)?;
    let mut secret = Zeroizing::new(
        <[u8; 32]>::try_from(hex("cipher message", &cipher.message)?)
            .map_err(|_| "secret is not 32 bytes")?,
    );

    let mut key = Zeroizing::new([0; 64]);
    pbkdf2::<Hmac<Sha256>>(password, &salt, kdf.params.c, &mut *key);
    let sum = Sha256::new().chain_update(&key[32..]).chain_update(*secret).finalize();
    if sum[..] != expected[..] {
        return Err("wrong password: checksum mismatch".into());
    }
    let key: &[u8; 32] = key[..32].try_into().expect("32 bytes");
    ctr::Ctr128BE::<Aes256>::new(key.into(), &iv.into()).apply_keystream(&mut *secret);
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Shard;

    /// ERC-8519's PBKDF2 vector with a pruned public key for the account seed
    /// of ERC-8517's test case 0. Its password, `𝔱𝔢𝔰𝔱𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡🔑`, is
    /// `testpassword🔑` once NFKD-normalised.
    const VECTOR: &str = r#"{
        "crypto": {
            "kdf": {"function": "pbkdf2", "params": {"dklen": 64, "c": 262144, "prf": "hmac-sha256",
                "salt": "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"}, "message": ""},
            "checksum": {"function": "sha256", "params": {},
                "message": "a205b2c54f55e442302f1b9757abdb17e218c19ec0c507c15bcaea08022c0168"},
            "cipher": {"function": "aes-256-ctr", "params": {"iv": "264daa3f303d7259501c93d997d84fe6"},
                "message": "8e4864769eed6c16d233a8f0a3ae8b273d0369f9acc79a562d171ab1b132e1b8"}
        },
        "description": "This is a test keystore that uses PBKDF2 to secure the secret.",
        "scheme": "leanxmss",
        "pubkey": "a3f79ec069c269776269be5e112b5683c2666bd07664afb9924d11ae0a785d1953583240bc028b12",
        "path": "m/5326/3600/1/0/0",
        "uuid": "3e1f7a92-6c4d-4b8e-b5a1-9d2c0f6e7b34",
        "version": 5
    }"#;
    const ACCOUNT_SEED: &str = "78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1";
    const XMSS_SEED: &str = "aa81fb7ad2abaadad451a643181480e0c96b3edbfd71a09aea5fe5032072227e";
    const PUBKEY: &str =
        "0xa3f79ec069c269776269be5e112b5683c2666bd07664afb9924d11ae0a785d1953583240bc028b12";
    const MAINNET: u64 = 1;

    #[test]
    fn decrypts_the_erc_8519_pbkdf2_vector() {
        let keystore: Keystore = serde_json::from_str(VECTOR).unwrap();
        let secret = decrypt(&keystore.crypto, "testpassword🔑".as_bytes()).unwrap();
        assert_eq!(hex::encode(*secret), ACCOUNT_SEED);
        let as_written = normalised("𝔱𝔢𝔰𝔱𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡🔑");
        assert_eq!(hex::encode(*decrypt(&keystore.crypto, &as_written).unwrap()), ACCOUNT_SEED);
        assert!(decrypt(&keystore.crypto, b"wrong").unwrap_err().contains("checksum"));

        let no_rounds: Keystore =
            serde_json::from_str(&VECTOR.replace(r#""c": 262144, "#, "")).unwrap();
        assert!(
            decrypt(&no_rounds.crypto, "testpassword🔑".as_bytes()).unwrap_err().contains("rounds")
        );
    }

    #[test]
    fn normalises_the_password_as_eip_2335_asks() {
        assert_eq!(*normalised("pass\x7fword\u{85}\n"), b"password");
        let composed = "caf\u{e9}";
        assert_eq!(*normalised(composed), "cafe\u{301}".as_bytes(), "NFKD decomposes");
        assert_eq!(*normalised("\u{fb01}"), b"fi", "and folds compatibility forms");
    }

    struct Dirs {
        _root: tempfile::TempDir,
        keys: PathBuf,
        secrets: PathBuf,
    }

    /// The vector, edited by `edit`, in the Lighthouse layout.
    fn keystore_dirs(edit: impl FnOnce(String) -> String) -> Dirs {
        let root = tempfile::tempdir().unwrap();
        let (keys, secrets) = (root.path().join("keys"), root.path().join("secrets"));
        fs::create_dir_all(keys.join(PUBKEY)).unwrap();
        fs::create_dir_all(&secrets).unwrap();
        fs::write(keys.join(PUBKEY).join(LIGHTHOUSE_KEYSTORE), edit(VECTOR.into())).unwrap();
        fs::write(secrets.join(PUBKEY), "testpassword🔑\n").unwrap();
        Dirs { _root: root, keys, secrets }
    }

    fn load_dirs(dirs: &Dirs, chain_id: u64) -> Result<Vec<ValidatorKey>, Error> {
        load(Shard::WHOLE.entries(&dirs.keys).unwrap(), &dirs.secrets, chain_id)
    }

    #[test]
    fn loads_the_lighthouse_layout_and_expands_the_account_seed() {
        let dirs = keystore_dirs(|text| text);
        let loaded = load_dirs(&dirs, MAINNET).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(hex::encode(*loaded[0].privkey), XMSS_SEED);
        assert_eq!(loaded[0].pubkey.map(hex::encode), Some(PUBKEY[2..].to_owned()));

        fs::write(dirs.secrets.join(PUBKEY), "wrong").unwrap();
        assert!(matches!(load_dirs(&dirs, MAINNET), Err(Error::ConfigError(_))));
    }

    #[test]
    fn refuses_another_network_role_or_format() {
        let refusal = |dirs: Dirs, chain_id| match load_dirs(&dirs, chain_id) {
            Err(Error::ConfigError(why)) => why,
            _ => panic!("loaded"),
        };
        assert!(refusal(keystore_dirs(|text| text), 560048).contains("not a validator account"));
        let builder = keystore_dirs(|text| text.replace("m/5326/3600/1/0/0", "m/5326/3600/1/1/0"));
        assert!(refusal(builder, MAINNET).contains("not a validator account"));
        let bls = keystore_dirs(|text| text.replace(r#""version": 5"#, r#""version": 4"#));
        assert!(refusal(bls, MAINNET).contains("BLS keystore"));
        let scheme = keystore_dirs(|text| text.replace(r#""leanxmss""#, r#""sphincs""#));
        assert!(refusal(scheme, MAINNET).contains("scheme"));

        let unknown_path = keystore_dirs(|text| text.replace("m/5326/3600/1/0/0", ""));
        assert_eq!(load_dirs(&unknown_path, 560048).unwrap().len(), 1, "an empty path is unknown");
    }
}
