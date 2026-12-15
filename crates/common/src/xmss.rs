use lean_xmss::{LeanXmssPublicKey, LeanXmssSignature, verify};

use crate::ssz_view::{SigningRoot, XMSSPubkey, XMSSSignature};

#[test]
fn consensus_spec_known_answer() {
    let vector: serde_json::Value =
        serde_json::from_str(include_str!("../tests/fixtures/xmss_kat.json")).unwrap();
    let decode = |name: &str| hex::decode(vector[name].as_str().unwrap()).unwrap();
    let mut pk: XMSSPubkey = decode("pubkey").try_into().unwrap();
    let mut message: SigningRoot = decode("message").try_into().unwrap();
    let mut signature: XMSSSignature = decode("signature").try_into().unwrap();
    let valid = |pk: &XMSSPubkey, message: &SigningRoot, sig: &XMSSSignature| {
        verify(&LeanXmssPublicKey::from_bytes(pk), message, &LeanXmssSignature::from_bytes(sig))
    };
    assert_eq!(
        u64::from(LeanXmssSignature::from_bytes(&signature).leaf_index()),
        vector["leaf_index"].as_u64().unwrap()
    );
    assert!(valid(&pk, &message, &signature));
    pk[0] ^= 1;
    assert!(!valid(&pk, &message, &signature));
    pk[0] ^= 1;
    message[0] ^= 1;
    assert!(!valid(&pk, &message, &signature));
    message[0] ^= 1;
    for index in [0, signature.len() - 1] {
        signature[index] ^= 1;
        assert!(!valid(&pk, &message, &signature));
        signature[index] ^= 1;
    }
}
