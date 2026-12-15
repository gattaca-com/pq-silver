use std::{
    collections::{HashMap, HashSet},
    ops::RangeInclusive,
};

use lean_xmss::internals::{N, PublicParam};
use serde::Deserialize;
use silver_common::ssz_view::{VRF_NODE_SIZE, XMSS_PUBKEY_SIZE, XMSSPubkey};

use super::source::Source;

const METADATA_RECORD_LEN: usize = XMSS_PUBKEY_SIZE + VRF_NODE_SIZE;

#[derive(Deserialize)]
struct Manifest {
    leanvm: String,
    xmss_leaves: String,
    vrf_slots: Option<String>,
}

pub fn indices(url: &str, extension: &str) -> Result<RangeInclusive<u32>, String> {
    let stem = url.strip_suffix(extension).ok_or_else(|| format!("expected {extension} cache"))?;
    let bytes = Source::parse(&format!("{stem}.json")).read(None, 4096)?;
    let manifest: Manifest = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    if manifest.leanvm != "0.24" {
        return Err("expected leanVM 0.24 cache".into());
    }
    let range = if extension == ".xmss" {
        manifest.xmss_leaves
    } else {
        manifest.vrf_slots.ok_or("missing VRF slots")?
    };
    if range == "full" {
        return Ok(0..=u32::MAX);
    }
    let (first, last) = range.split_once(':').ok_or("expected first:last")?;
    let first = first.parse().map_err(|_| "invalid first index")?;
    let last = last.parse().map_err(|_| "invalid last index")?;
    if first > last {
        return Err("empty key range".into());
    }
    Ok(first..=last)
}

pub struct RemoteCache {
    source: Source,
    by_parameter: HashMap<PublicParam, (usize, XMSSPubkey)>,
    pub leaves: RangeInclusive<u32>,
}

impl RemoteCache {
    pub fn with_registry(
        url: &str,
        registry: impl Iterator<Item = XMSSPubkey>,
    ) -> Result<Self, String> {
        let leaves = indices(url, ".xmss")?;
        let stem = url.strip_suffix(".xmss").unwrap();
        let metadata = Source::parse(&format!("{stem}.bin")).read(None, 1 << 26)?;
        let (records, []) = metadata.as_chunks::<METADATA_RECORD_LEN>() else {
            return Err("partial key record".into())
        };
        let registered: HashSet<_> = registry.collect();
        let mut by_parameter = HashMap::new();
        for (index, record) in records.iter().enumerate() {
            let pubkey: XMSSPubkey = *record.first_chunk().unwrap();
            if registered.contains(&pubkey) &&
                by_parameter.insert(*pubkey.last_chunk().unwrap(), (index, pubkey)).is_some()
            {
                return Err("duplicate XMSS parameter".into());
            }
        }
        Ok(Self { source: Source::parse(url), by_parameter, leaves })
    }

    pub fn fetch(&self, parameter: &PublicParam) -> Option<(XMSSPubkey, Vec<u8>)> {
        let &(index, pubkey) = self.by_parameter.get(parameter)?;
        // leanVM caches the nodes ten levels above the leaves.
        let nodes = self.leaves.end() / 1024 - self.leaves.start() / 1024 + 1;
        let size = 8 + N * nodes as usize;
        let start = index.checked_mul(size)?;
        let bytes = self
            .source
            .read(Some(start..start.checked_add(size)?), size)
            .inspect_err(|error| silver_log::warn!(error, "remote expanded key unavailable"))
            .ok()?;
        Some((pubkey, bytes))
    }
}
