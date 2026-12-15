//! ERC-8517: a validator's post-quantum seeds, derived from a mnemonic down
//! the hardened path `m/5326/3600/<chain_id>/<role>/<account>`.

use std::path::PathBuf;

use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha512};
use silver_common::ssz_view::XMSSPubkey;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

use crate::keys::{NFKD_MAX_GROWTH, ValidatorKey, pbkdf2};

const MASTER_KEY_DOMAIN: &[u8] = b"Ethereum PQ seed";
const PQ_PURPOSE: u32 = 5326;
const COIN_TYPE: u32 = 3600;
pub const HARDENED_OFFSET: u32 = 1 << 31;
const ROLE_VALIDATOR: u32 = 0;
const XMSS_SEED_INFO: &[u8] = b"leanXMSS key";
const VRF_SEED_INFO: &[u8] = b"VRF key";
const BIP39_ROUNDS: u32 = 2048;

/// The BIP-39 seed of `mnemonic`, its words NFKD-normalised and joined by
/// single spaces. The words are not checked against the BIP-39 list.
pub fn mnemonic_seed(mnemonic: &str, passphrase: &str) -> Zeroizing<[u8; 64]> {
    let mut password = Zeroizing::new(String::with_capacity(mnemonic.len() * NFKD_MAX_GROWTH));
    for word in mnemonic.split_whitespace() {
        if !password.is_empty() {
            password.push(' ');
        }
        password.extend(word.nfkd());
    }
    let salt = Zeroizing::new(format!("mnemonic{passphrase}").nfkd().collect::<String>());
    let mut seed = Zeroizing::new([0; 64]);
    pbkdf2::<Hmac<Sha512>>(password.as_bytes(), salt.as_bytes(), BIP39_ROUNDS, &mut *seed);
    seed
}

/// A node of the tree: its key, then its chain code.
struct SeedNode([u8; 64]);

impl SeedNode {
    fn master(seed: &[u8]) -> Result<Self, String> {
        if !(16..=64).contains(&seed.len()) {
            return Err(format!("seed of {} bytes, not 16 to 64", seed.len()));
        }
        Ok(Self::hmac(MASTER_KEY_DOMAIN, &[seed]))
    }

    fn child(&self, index: u32) -> Self {
        assert!(index < HARDENED_OFFSET, "ERC-8517 index {index} not below 2^31");
        let hardened = (index + HARDENED_OFFSET).to_be_bytes();
        Self::hmac(self.chain_code(), &[&[0], self.key(), &hardened])
    }

    fn hmac(key: &[u8], message: &[&[u8]]) -> Self {
        let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC takes any key length");
        message.iter().for_each(|part| mac.update(part));
        let mut node = Self([0; 64]);
        node.0.copy_from_slice(&mac.finalize().into_bytes());
        node
    }

    fn key(&self) -> &[u8; 32] {
        self.0[..32].try_into().expect("32 bytes")
    }

    fn chain_code(&self) -> &[u8; 32] {
        self.0[32..].try_into().expect("32 bytes")
    }
}

impl Drop for SeedNode {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// The node `m/5326/3600/<chain_id>/0`, whose children are the validator
/// accounts of one network.
pub struct ValidatorAccounts(SeedNode);

impl ValidatorAccounts {
    pub fn new(seed: &[u8], chain_id: u64) -> Result<Self, String> {
        let chain_id = network_index(chain_id)?;
        let mut node = SeedNode::master(seed)?;
        for index in [PQ_PURPOSE, COIN_TYPE, chain_id, ROLE_VALIDATOR] {
            node = node.child(index);
        }
        Ok(Self(node))
    }

    pub fn account_seed(&self, account: u32) -> AccountSeed {
        AccountSeed(Zeroizing::new(*self.0.child(account).key()))
    }
}

fn network_index(chain_id: u64) -> Result<u32, String> {
    u32::try_from(chain_id)
        .ok()
        .filter(|&id| (1..HARDENED_OFFSET).contains(&id))
        .ok_or_else(|| format!("chain ID {chain_id} not in [1, 2^31)"))
}

pub fn validator_path(chain_id: u64, account: u32) -> String {
    format!("m/{PQ_PURPOSE}/{COIN_TYPE}/{chain_id}/{ROLE_VALIDATOR}/{account}")
}

/// Refuses `path` unless it is a validator account on `chain_id`.
pub fn check_validator_path(path: &str, chain_id: u64) -> Result<(), String> {
    let account = path.rsplit_once('/').and_then(|(_, account)| account.parse().ok());
    match account {
        Some(account) if account < HARDENED_OFFSET && path == validator_path(chain_id, account) => {
            Ok(())
        }
        _ => Err(format!("path {path} is not a validator account on chain ID {chain_id}")),
    }
}

/// One validator's ERC-8517 account seed, from which its leanXMSS and VRF
/// seeds expand.
pub struct AccountSeed(Zeroizing<[u8; 32]>);

impl AccountSeed {
    pub fn new(seed: Zeroizing<[u8; 32]>) -> Self {
        Self(seed)
    }

    /// `pubkey` is stated by the key's source, and checked as the key loads.
    pub fn into_key(self, pubkey: Option<XMSSPubkey>, source: PathBuf) -> ValidatorKey {
        let mut key = ValidatorKey {
            privkey: Box::new([0; 32]),
            vrf_seed: Box::new([0; 32]),
            pubkey,
            source,
        };
        self.expand(XMSS_SEED_INFO, &mut key.privkey);
        self.expand(VRF_SEED_INFO, &mut key.vrf_seed);
        key
    }

    /// RFC 5869 HKDF-Expand with SHA-256 to 32 bytes, which is its first
    /// block alone.
    fn expand(&self, info: &[u8], out: &mut [u8; 32]) {
        let mac = Hmac::<Sha256>::new_from_slice(&*self.0).expect("HMAC takes any key length");
        out.copy_from_slice(&mac.chain_update(info).chain_update([1]).finalize().into_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABANDON: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                           abandon abandon about";
    const MAINNET: u64 = 1;
    const HOODI: u64 = 560048;

    fn hex32(text: &str) -> [u8; 32] {
        hex::decode(text).unwrap().try_into().unwrap()
    }

    fn seeds(key: &ValidatorKey) -> (String, String) {
        (hex::encode(*key.privkey), hex::encode(*key.vrf_seed))
    }

    /// Account seed, leanXMSS seed and VRF seed.
    fn assert_account(accounts: &ValidatorAccounts, account: u32, expected: [&str; 3]) {
        let seed = accounts.account_seed(account);
        assert_eq!(hex::encode(*seed.0), expected[0], "account seed of {account}");
        let key = seed.into_key(None, PathBuf::new());
        assert_eq!(seeds(&key), (expected[1].to_owned(), expected[2].to_owned()));
    }

    #[test]
    fn derives_the_erc_8517_test_vectors() {
        let seed = mnemonic_seed(ABANDON, "TREZOR");
        assert_eq!(
            hex::encode(*seed),
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
        );
        let master = SeedNode::master(&*seed).unwrap();
        assert_eq!(
            (master.key(), master.chain_code()),
            (
                &hex32("677bd6e9a2326115c3ab6bba3b781135e055220703b4049b3a68f3b44e3bc6ce"),
                &hex32("608452b43eb5cffb4c40cad053235bd7daae1dcab03c53ccdfea69a7e92982ce")
            )
        );

        let mainnet = ValidatorAccounts::new(&*seed, MAINNET).unwrap();
        assert_account(&mainnet, 0, [
            "78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1",
            "aa81fb7ad2abaadad451a643181480e0c96b3edbfd71a09aea5fe5032072227e",
            "e5048c4e07939596458c5b78ce63143c8ba44d228254ab5d8e8325349d740b42",
        ]);
        assert_account(&mainnet, 1, [
            "6f2f82f43e691d722ec3b2c3c6acd4e27e171089c32147e5b9287d18be9c34c1",
            "635f163bd9e56ed4bfd6728a222848d9b165dc239f14addaa92f0831549555bb",
            "8d3511f06d95a8e1a6ec04693bb5ad23c6315981472872529f70ef95795f528b",
        ]);
        let hoodi = ValidatorAccounts::new(&*seed, HOODI).unwrap();
        assert_account(&hoodi, 0, [
            "0c605f1757ec93579bd21b36fc405485831805b12c83f7192a6d8e2e2288f029",
            "0e3230b57757ab5f11b934431ddf1e487ef36d66bbd334b00aec0e70f95345ea",
            "170aed89e7a5927d5d51f4879f26c35f20fc09fdc4d921bae4e9decd336b8e53",
        ]);

        // Test case 2, the builder of mainnet account 0, which has no VRF seed.
        let mut builder = SeedNode::master(&*seed).unwrap();
        for index in [PQ_PURPOSE, COIN_TYPE, 1, 1, 0] {
            builder = builder.child(index);
        }
        let builder = AccountSeed(Zeroizing::new(*builder.key()));
        assert_eq!(
            hex::encode(*builder.0),
            "c7e588290de2bacb01c12a2fdab2e5cb7d92d3eaa0ca7dd4964cc5dadc0004c6"
        );
        let builder = builder.into_key(None, PathBuf::new());
        assert_eq!(
            hex::encode(*builder.privkey),
            "00d635c0a0c0ff0790158dde24c629ccfdf0e91ee5d3d871fc902a470b68c203"
        );
    }

    #[test]
    fn derives_the_largest_chain_id_and_account() {
        let seed = hex::decode("3141592653589793238462643383279502884197169399375105820974944592")
            .unwrap();
        let master = SeedNode::master(&seed).unwrap();
        assert_eq!(
            (master.key(), master.chain_code()),
            (
                &hex32("4c6871abf495324e1cc4cf7822d24dcfca7e268cd86fb81c79447a3bfe33d433"),
                &hex32("3f1a9d39e9ecb890cc8f41786055e60eef457d02d00c3f330379057556eb5965")
            )
        );
        let largest = ValidatorAccounts::new(&seed, u64::from(HARDENED_OFFSET - 1)).unwrap();
        assert_account(&largest, HARDENED_OFFSET - 1, [
            "467efb6bfc0ee03abf8895395464b3b44600de04dd19d1454ca105ddccc3d0c6",
            "3379ba16de185155bdb07f291453a6bd7892c2ec2bd18ee4133d849a38b29ca6",
            "44c79c2244df1d8e6b4b30393e223681ed1e6f60c8d74640a63dcd7841b49ca6",
        ]);
    }

    /// pq-devnet-2's check values: ethereum-package's default mnemonic on
    /// chain ID 3151908.
    #[test]
    fn derives_the_pq_devnet_2_check_values() {
        let mnemonic = "giant issue aisle success illegal bike spike question tent bar rely arctic \
                        volcano long crawl hungry vocal artwork sniff fantasy very lucky have athlete";
        let seed = mnemonic_seed(mnemonic, "");
        let devnet = ValidatorAccounts::new(&*seed, 3_151_908).unwrap();
        assert_account(&devnet, 0, [
            "55fbb215782cdb01ef92bcbdea7b437a5515b505513175c63c89155c75204f8e",
            "b4d657dc50d99079133fae51fcc31fad26ec6b0c015fa5935996a3cebe3f92ce",
            "8f08bcd86f555c7254b14cb2f9b35afaea02a09eb79e7c60b59d11ec9f5ca9fa",
        ]);
        assert_account(&devnet, 1, [
            "fd3783c0cad0af04cbca453c255fae510bb581569e125798d321be01fb45de13",
            "b6903608efa51df64db66792d6000d31fc2d5b95e1f7ed53a8dc203bc1838cb1",
            "7982f43ebd688c15a05996ac701abbf8968821a2753ec5d66f30b68971d2292d",
        ]);
    }

    #[test]
    fn builds_pruned_leanxmss_pubkeys() {
        use lean_xmss::LeanXmssExpandedSecretKey;
        for (xmss_seed, pubkey) in [
            (
                "b4d657dc50d99079133fae51fcc31fad26ec6b0c015fa5935996a3cebe3f92ce",
                "1ec756502fed1fa533081cddda5c931a5da8b22d64ac57c1f3abe6847911fc71ead5d05643e06a2c",
            ),
            (
                "b6903608efa51df64db66792d6000d31fc2d5b95e1f7ed53a8dc203bc1838cb1",
                "8f9e86e210eed161a14f69510a748089edadabed47b6db6cee0ad99f9f0b7f1ce73c74de85c6e86d",
            ),
            (
                "aa81fb7ad2abaadad451a643181480e0c96b3edbfd71a09aea5fe5032072227e",
                "a3f79ec069c269776269be5e112b5683c2666bd07664afb9924d11ae0a785d1953583240bc028b12",
            ),
        ] {
            let built = LeanXmssExpandedSecretKey::pruned(&hex32(xmss_seed), 0..=1023)
                .unwrap()
                .public_key();
            assert_eq!(hex::encode(built.to_bytes()), pubkey, "of {xmss_seed}");
        }
    }

    #[test]
    fn refuses_what_erc_8517_refuses() {
        assert!(SeedNode::master(&[0; 15]).is_err());
        assert!(SeedNode::master(&[0; 65]).is_err());
        assert!(SeedNode::master(&[0; 16]).is_ok());
        for chain_id in [0, u64::from(HARDENED_OFFSET), u64::MAX] {
            assert!(ValidatorAccounts::new(&[0; 32], chain_id).is_err(), "chain ID {chain_id}");
        }
    }

    #[test]
    #[should_panic(expected = "not below 2^31")]
    fn refuses_an_account_past_the_hardened_range() {
        ValidatorAccounts::new(&[0; 32], MAINNET).unwrap().account_seed(HARDENED_OFFSET);
    }

    #[test]
    fn checks_a_path_is_a_validator_on_the_network() {
        assert!(check_validator_path("m/5326/3600/1/0/7", MAINNET).is_ok());
        assert_eq!(validator_path(MAINNET, 7), "m/5326/3600/1/0/7");
        for path in [
            "m/5326/3600/1/1/7",
            "m/5326/3600/2/0/7",
            "m/5326/3600/1/0/07",
            "m/5326/3600/1/0/+7",
            "m/5326/3600/1/0/2147483648",
            "m/12381/3600/7/0/0",
            "m/5326/3600/1/0",
        ] {
            assert!(check_validator_path(path, MAINNET).is_err(), "{path}");
        }
    }
}
