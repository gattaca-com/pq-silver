use std::{
    fs::{File, OpenOptions},
    io::{self, Read},
    os::unix::fs::{FileExt, OpenOptionsExt},
    path::Path,
};

use silver_common::{
    SLOTS_PER_EPOCH,
    vc_spine::{SignKind, SignRequest},
};
use silver_log::error;

const ENTRY_LEN: usize = 8 + 8 + 32;
const RECORD_LEN: usize = SignKind::COUNT * ENTRY_LEN;

#[derive(Clone, Copy, Default)]
struct Signed {
    next: u64,
    duty: u64,
    root: [u8; 32],
}

pub struct LeafGuard {
    file: File,
    last: [Signed; SignKind::COUNT],
}

impl LeafGuard {
    pub fn open(path: &Path, create: bool) -> io::Result<Self> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(create)
            .truncate(false)
            .mode(0o600)
            .open(path)?;
        file.try_lock()?;
        let mut bytes = [0; RECORD_LEN];
        match file.metadata()?.len() {
            0 if create => {
                file.write_all_at(&bytes, 0)?;
                file.sync_all()?;
                if let Some(parent) = path.parent() {
                    File::open(parent)?.sync_all()?;
                }
            }
            len if len == RECORD_LEN as u64 => file.read_exact(&mut bytes)?,
            len => return Err(io::Error::other(format!("unsupported leaf record of {len} bytes"))),
        }
        let last = std::array::from_fn(|i| {
            let entry = &bytes[i * ENTRY_LEN..][..ENTRY_LEN];
            Signed {
                next: u64::from_le_bytes(entry[..8].try_into().unwrap()),
                duty: u64::from_le_bytes(entry[8..16].try_into().unwrap()),
                root: entry[16..].try_into().unwrap(),
            }
        });
        Ok(Self { file, last })
    }

    pub fn next(&self) -> Option<u32> {
        u32::try_from(self.last.iter().map(|entry| entry.next).max()?).ok()
    }

    pub fn reserve(&mut self, request: &SignRequest, root: [u8; 32]) -> Option<u32> {
        let kind = request.purpose.kind();
        let duty = if kind == SignKind::Attestation {
            request.slot / SLOTS_PER_EPOCH
        } else {
            request.slot
        };
        let leaf = self.next()?;
        let last = &mut self.last[kind as usize];
        if last.next != 0 && (duty < last.duty || (duty == last.duty && root != last.root)) {
            error!(duty, ?kind, "refused conflicting or older signing duty");
            return None;
        }
        let next = u64::from(leaf) + 1;
        let mut entry = [0; ENTRY_LEN];
        entry[..8].copy_from_slice(&next.to_le_bytes());
        entry[8..16].copy_from_slice(&duty.to_le_bytes());
        entry[16..].copy_from_slice(&root);
        if let Err(error) = self.file.write_all_at(&entry, (kind as usize * ENTRY_LEN) as u64) {
            error!(%error, leaf, "leaf record write failed");
            return None;
        }
        *last = Signed { next, duty, root };
        Some(leaf)
    }

    pub fn sync(&self) -> io::Result<()> {
        self.file.sync_data()
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use silver_common::{
        ssz_view::XMSS_PUBKEY_SIZE,
        vc_spine::{KeyWork, SignPurpose},
    };

    use super::*;

    #[test]
    fn duties_and_retries_share_a_counter_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.leaves");
        let mut guard = LeafGuard::open(&path, true).unwrap();
        assert!(LeafGuard::open(&path, false).is_err());
        let mut request = SignRequest {
            slot: 20,
            purpose: SignPurpose::Block,
            pubkey: [0; XMSS_PUBKEY_SIZE],
            work: KeyWork::Sign { signing_root: [1; 32] },
        };
        assert_eq!(guard.reserve(&request, [1; 32]), Some(0));
        request.purpose = SignPurpose::Envelope;
        assert_eq!(guard.reserve(&request, [1; 32]), Some(1));
        guard.sync().unwrap();
        drop(guard);
        let mut guard = LeafGuard::open(&path, false).unwrap();
        request.purpose = SignPurpose::Block;
        assert_eq!(guard.reserve(&request, [2; 32]), None);
        assert_eq!(guard.reserve(&request, [1; 32]), Some(2));
        request.slot -= 1;
        assert_eq!(guard.reserve(&request, [1; 32]), None);
    }

    #[test]
    fn unknown_record_formats_and_exhausted_keys_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.leaves");
        fs::write(&path, [0; 7]).unwrap();
        assert!(LeafGuard::open(&path, true).is_err());
        let mut bytes = [0; RECORD_LEN];
        bytes[..8].copy_from_slice(&(u64::from(u32::MAX) + 1).to_le_bytes());
        fs::write(&path, bytes).unwrap();
        assert!(LeafGuard::open(&path, false).unwrap().next().is_none());
    }
}
