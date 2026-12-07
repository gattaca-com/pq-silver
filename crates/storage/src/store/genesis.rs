use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

use silver_common::{SignedBlockLayout, merkle::B256, ssz_view::SignedBeaconBlockPqView};
use silver_config::Genesis;

/// Kept outside the prunable block groups. An explicit data directory can
/// outlive a devnet, so key it by the same genesis identity as boot.
pub(super) struct GenesisBlock {
    pub(super) root: B256,
    pub(super) path: PathBuf,
}

impl GenesisBlock {
    pub(super) fn prepare(
        dir: &Path,
        genesis: Genesis,
        anchor: Option<B256>,
        build: impl FnOnce() -> io::Result<Option<Vec<u8>>>,
    ) -> io::Result<Option<Self>> {
        let path = dir.join(format!(
            "genesis_block_{}_{}.ssz",
            genesis.unix_secs,
            hex::encode(genesis.validators_root)
        ));
        let (ssz, new) = match fs::read(&path) {
            Ok(bytes) => (bytes, false),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let Some(bytes) = build()? else { return Ok(None) };
                (bytes, true)
            }
            Err(e) => return Err(e),
        };
        let layout = SignedBlockLayout::Pq;
        if !SignedBeaconBlockPqView::check_size(&ssz) ||
            layout.slot(&ssz) != 0 ||
            layout.proposer_index(&ssz) != 0 ||
            layout.parent_root(&ssz) != [0; 32] ||
            SignedBeaconBlockPqView::signature(&ssz).iter().any(|b| *b != 0) ||
            !layout.check_canonical(&ssz)
        {
            return Err(io::Error::other(format!(
                "invalid signed PQ genesis block at {}",
                path.display()
            )));
        }
        let root = layout.block_root(&ssz);
        if anchor.is_some_and(|expected| expected != root) {
            return Err(io::Error::other("stored genesis block differs from boot anchor"));
        }
        if new {
            let tmp = path.with_extension(format!("{}.partial", std::process::id()));
            let mut file = OpenOptions::new().create(true).truncate(true).write(true).open(&tmp)?;
            file.write_all(&ssz)?;
            file.sync_all()?;
            fs::rename(tmp, &path)?;
            File::open(dir)?.sync_all()?;
        }
        Ok(Some(Self { root, path }))
    }
}
