use std::{
    fs::{File, OpenOptions},
    io::{self, Read},
    ops::RangeInclusive,
    os::unix::fs::{FileExt, OpenOptionsExt},
    path::Path,
};

use sha2::{Digest, Sha256};
use silver_common::{
    SLOTS_PER_EPOCH,
    vc_spine::{SignKind, SignRequest},
};
use silver_log::error;

const DATA_LEN: usize = 8 + 8 + 32;
const ENTRY_LEN: usize = DATA_LEN + 32;
const RECORD_LEN: usize = SignKind::COUNT * ENTRY_LEN;

#[derive(Clone, Copy, Default)]
struct Signed {
    next: u64,
    duty: u64,
    root: [u8; 32],
}

pub struct LeafGuard {
    file: File,
    leaves: RangeInclusive<u32>,
    last: [Signed; SignKind::COUNT],
}

impl LeafGuard {
    pub fn open(path: &Path, create: bool, leaves: RangeInclusive<u32>) -> io::Result<Self> {
        let mut options = OpenOptions::new();
        options.read(true).write(true).mode(0o600);
        let (mut file, fresh) = if create {
            match options.create_new(true).open(path) {
                Ok(file) => (file, true),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                    (options.create_new(false).open(path)?, false)
                }
                Err(err) => return Err(err),
            }
        } else {
            (options.open(path)?, false)
        };
        file.try_lock()?;
        let mut bytes = [0; RECORD_LEN];
        match file.metadata()?.len() {
            0 if fresh => {
                for entry in bytes.as_chunks_mut::<ENTRY_LEN>().0 {
                    let (data, checksum) = entry.split_at_mut(DATA_LEN);
                    checksum.copy_from_slice(&Sha256::digest(data));
                }
                file.write_all_at(&bytes, 0)?;
                file.sync_all()?;
                if let Some(parent) = path.parent() {
                    File::open(parent)?.sync_all()?;
                }
            }
            len if len == RECORD_LEN as u64 => file.read_exact(&mut bytes)?,
            len => return Err(io::Error::other(format!("unsupported leaf record of {len} bytes"))),
        }
        for entry in bytes.as_chunks::<ENTRY_LEN>().0 {
            let (data, checksum) = entry.split_at(DATA_LEN);
            if Sha256::digest(data)[..] != *checksum {
                return Err(io::Error::other("corrupt leaf record"));
            }
        }
        let last = std::array::from_fn(|i| {
            let entry = &bytes[i * ENTRY_LEN..][..ENTRY_LEN];
            Signed {
                next: u64::from_le_bytes(entry[..8].try_into().unwrap()),
                duty: u64::from_le_bytes(entry[8..16].try_into().unwrap()),
                root: entry[16..DATA_LEN].try_into().unwrap(),
            }
        });
        Ok(Self { file, last, leaves })
    }

    pub fn next(&self) -> Option<u32> {
        // A registration proof may already have consumed the first leaf.
        let first = self.leaves.start().checked_add(1)?;
        let next = u32::try_from(self.last.iter().map(|entry| entry.next).max()?).ok()?.max(first);
        self.leaves.contains(&next).then_some(next)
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
        entry[16..DATA_LEN].copy_from_slice(&root);
        let (data, checksum) = entry.split_at_mut(DATA_LEN);
        checksum.copy_from_slice(&Sha256::digest(data));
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
        let mut guard = LeafGuard::open(&path, true, 32256..=32259).unwrap();
        assert!(LeafGuard::open(&path, false, 32256..=32259).is_err());
        let mut request = SignRequest {
            slot: 20,
            purpose: SignPurpose::Block,
            pubkey: [0; XMSS_PUBKEY_SIZE],
            work: KeyWork::Sign { signing_root: [1; 32] },
        };
        assert_eq!(guard.reserve(&request, [1; 32]), Some(32257));
        request.purpose = SignPurpose::Envelope;
        assert_eq!(guard.reserve(&request, [1; 32]), Some(32258));
        guard.sync().unwrap();
        drop(guard);
        let mut guard = LeafGuard::open(&path, false, 32256..=32259).unwrap();
        request.purpose = SignPurpose::Block;
        assert_eq!(guard.reserve(&request, [2; 32]), None);
        assert_eq!(guard.reserve(&request, [1; 32]), Some(32259));
        assert_eq!(guard.next(), None);
        guard.sync().unwrap();
        drop(guard);
        let mut guard = LeafGuard::open(&path, false, 32256..=33279).unwrap();
        assert_eq!(guard.next(), Some(32260));
        request.slot -= 1;
        assert_eq!(guard.reserve(&request, [1; 32]), None);
    }

    #[test]
    fn unknown_record_formats_and_exhausted_keys_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.leaves");
        fs::write(&path, [0; 7]).unwrap();
        assert!(LeafGuard::open(&path, true, 32256..=32259).is_err());
        fs::write(&path, []).unwrap();
        assert!(LeafGuard::open(&path, true, 0..=1023).is_err());
        fs::remove_file(&path).unwrap();
        let mut guard = LeafGuard::open(&path, true, u32::MAX - 1..=u32::MAX).unwrap();
        let request = SignRequest {
            slot: 1,
            purpose: SignPurpose::Block,
            pubkey: [0; XMSS_PUBKEY_SIZE],
            work: KeyWork::Sign { signing_root: [1; 32] },
        };
        assert_eq!(guard.reserve(&request, [1; 32]), Some(u32::MAX));
        guard.sync().unwrap();
        drop(guard);
        assert_eq!(LeafGuard::open(&path, false, 0..=u32::MAX).unwrap().next(), None);
        let mut bytes = fs::read(&path).unwrap();
        bytes[0] ^= 1;
        fs::write(&path, bytes).unwrap();
        assert!(LeafGuard::open(&path, true, 0..=1023).is_err());
    }
}
