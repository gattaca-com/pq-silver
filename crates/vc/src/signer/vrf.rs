use std::{
    collections::{HashMap, HashSet},
    fs,
    path::Path,
};

use lean_vrf::VrfKey;
use silver_beacon_state_data::{pq_builder_keys, pq_validator_keys};
use silver_common::ssz_view::{VRF_NODE_SIZE, VRFNode, VRFProof, XMSS_PUBKEY_SIZE, XMSSPubkey};

use super::{remote_cache::indices, source::Source};

pub fn genesis_registry(genesis_state: &Path) -> Result<Vec<(XMSSPubkey, VRFNode)>, String> {
    let state = fs::read(genesis_state).map_err(|e| format!("{}: {e}", genesis_state.display()))?;
    let keys = pq_validator_keys(&state).map_err(|e| format!("genesis registry: {e}"))?;
    let builders = pq_builder_keys(&state).map_err(|e| format!("genesis builders: {e}"))?;
    let builders = builders.collect::<HashSet<_>>();
    keys.map(|(pubkey, root)| {
        if builders.contains(pubkey) {
            return Err(format!(
                "validator key 0x{} also belongs to a builder",
                hex::encode(pubkey)
            ));
        }
        Ok((*pubkey, *root))
    })
    .collect()
}

pub struct VrfSource {
    roots: HashMap<XMSSPubkey, VRFNode>,
    cache: Option<Source>,
    offsets: HashMap<VRFNode, usize>,
    record_size: usize,
}

impl VrfSource {
    pub fn new(registry: &[(XMSSPubkey, VRFNode)], url: Option<String>) -> Result<Self, String> {
        let mut source = Self {
            roots: registry.iter().copied().collect(),
            cache: None,
            offsets: HashMap::new(),
            record_size: 0,
        };
        if let Some(url) = url {
            let slots = indices(&url, ".vrf")?;
            let count = u64::from(*slots.end()) - u64::from(*slots.start()) + 1;
            let level = count.next_power_of_two().ilog2().div_ceil(2);
            let nodes = (slots.end() >> level) - (slots.start() >> level) + 1;
            source.record_size = VRF_NODE_SIZE * (1 + nodes as usize) + 8;
            let stem = url.strip_suffix(".vrf").unwrap();
            let metadata = Source::parse(&format!("{stem}.bin")).read(None, 1 << 26)?;
            let (records, []) = metadata.as_chunks::<{ XMSS_PUBKEY_SIZE + VRF_NODE_SIZE }>() else {
                return Err("partial key record".into())
            };
            for (index, record) in records.iter().enumerate() {
                let root = *record.last_chunk().unwrap();
                source.offsets.insert(root, index * source.record_size);
            }
            source.cache = Some(Source::parse(&url));
        }
        Ok(source)
    }

    pub fn load(&self, pubkey: &XMSSPubkey, seed: &[u8; 32], data_dir: &Path) -> Option<VrfKey> {
        let root = self.roots.get(pubkey)?;
        let path = data_dir.join(format!("0x{}.vrf", hex::encode(pubkey)));
        if let Ok(bytes) = fs::read(&path) &&
            let Some(key) = VrfKey::from_cache_bytes(*seed, root, &bytes)
        {
            return Some(key)
        }
        let start = *self.offsets.get(root)?;
        let bytes = self
            .cache
            .as_ref()?
            .read(Some(start..start + self.record_size), self.record_size)
            .ok()?;
        let bytes = bytes.strip_prefix(root)?;
        let key = VrfKey::from_cache_bytes(*seed, root, bytes)?;
        if let Err(error) = fs::write(&path, bytes) {
            silver_log::warn!(%error,path=%path.display(),"VRF key not cached");
        }
        Some(key)
    }
}

pub fn proof(tree: &VrfKey, slot: u64) -> Option<VRFProof> {
    let nodes = tree.proof(slot.try_into().ok()?)?;
    Some(nodes.as_flattened().try_into().expect("one secret and a Merkle branch"))
}
