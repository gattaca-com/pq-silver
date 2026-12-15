#[cfg(test)]
mod tests {
    #[test]
    fn consensus_spec_known_answer() {
        use silver_crypto_simd::xmss::verify;

        use crate::ssz_view::{XMSS_PUBKEY_SIZE, XMSSPubkey, XMSSSignature};

        let vector: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/xmss_kat.json")).unwrap();
        let decode = |name: &str| hex::decode(vector[name].as_str().unwrap()).unwrap();
        let pk: XMSSPubkey = decode("pubkey").try_into().unwrap();
        let mut message: [u8; 32] = decode("message").try_into().unwrap();
        let mut signature: XMSSSignature = decode("signature").try_into().unwrap();
        let leaf = vector["leaf_index"].as_u64().unwrap();
        assert!(verify(&pk, leaf, &message, &signature));
        assert!(!verify(&pk, leaf + 1, &message, &signature));
        assert!(!verify(&[0; XMSS_PUBKEY_SIZE], leaf, &message, &signature));
        message[0] ^= 1;
        assert!(!verify(&pk, leaf, &message, &signature));
        message[0] ^= 1;
        *signature.last_mut().unwrap() ^= 1;
        assert!(!verify(&pk, leaf, &message, &signature));
    }
}
