use std::{
    fs::{File, OpenOptions},
    io::Read,
    os::unix::fs::{FileExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use silver_common::{
    Error,
    xmss::{SlotDuty, attestation_leaf},
};

/// Attestations share one class; each of a slot's eight leaves has its own.
const CLASSES: usize = 1 + 8;
const ENTRY_LEN: usize = size_of::<u32>() + 32;
/// The entries, then the source epoch of the last attestation.
const SOURCE_AT: usize = CLASSES * ENTRY_LEN;
const RECORD_LEN: usize = SOURCE_AT + size_of::<u64>();

/// The last leaf a class signed at and the root it signed there. Leaf 0 is
/// reserved, so no class ever signs at it: it marks an empty entry.
#[derive(Clone, Copy, Default)]
struct Signed {
    leaf: u32,
    root: [u8; 32],
}

/// A key's last signed leaf in each class, and its last attestation's source.
#[derive(Clone, Copy)]
struct Record {
    signed: [Signed; CLASSES],
    source: u64,
}

/// Refuses to sign two roots at one leaf, which would expose that leaf and
/// let anyone forge at it. Within a class, leaves only ascend, so the last
/// one signed is the whole record.
///
/// An attestation's leaf is its target epoch, so targets only ascend too.
/// Its source must not descend, and must not pass its target.
/// A new vote then neither surrounds an earlier one nor is surrounded by it.
/// This is stricter than the minimal conditions of EIP-3076, which compare
/// with the lowest source and target.
pub struct LeafGuard {
    records: Vec<Record>,
}

impl LeafGuard {
    /// Opens each key's record, creating a missing one only if `create`: a
    /// record lost while its key signed elsewhere would let a leaf sign twice.
    /// It must move with the key.
    pub fn open(
        paths: impl IntoIterator<Item = PathBuf>,
        create: bool,
    ) -> Result<(Self, Vec<File>), Error> {
        let mut records = Vec::new();
        let mut files = Vec::new();
        for path in paths {
            if !create && !path.exists() {
                return Err(Error::ConfigError(format!(
                    "no leaf record {}: pass --init-leaf-records only for keys that never signed with another record",
                    path.display()
                )));
            }
            let (record, file) = open_record(&path)
                .map_err(|e| Error::ConfigError(format!("leaf record {}: {e}", path.display())))?;
            records.push(record);
            files.push(file);
        }
        Ok((Self { records }, files))
    }

    /// Records a new leaf in `file`, unsynced: the signer syncs it before the
    /// signature leaves the process. Re-signing the recorded root is allowed,
    /// since signing is deterministic.
    /// An attestation leaf needs the vote's `source` epoch.
    pub fn admit(
        &mut self,
        key: usize,
        leaf: u32,
        source: Option<u64>,
        root: &[u8; 32],
        file: &File,
    ) -> bool {
        let Some(class) = class_of(leaf) else {
            silver_log::error!(leaf, "not signed: leaf outside the duty ranges");
            return false;
        };
        let record = &mut self.records[key];
        let last = record.signed[class];
        if leaf < last.leaf {
            // A duty asked again after a restart, its leaf already passed.
            silver_log::warn!(leaf, last = last.leaf, "not signed: leaf below the last signed");
            return false;
        }
        if leaf == last.leaf && *root != last.root {
            silver_log::error!(leaf, "not signed: leaf already signed another root");
            return false;
        }
        if leaf == last.leaf {
            return true;
        }
        if class == ATTESTATIONS {
            let Some(source) = source else {
                silver_log::error!(leaf, "not signed: attestation without a source epoch");
                return false;
            };
            let target = attestation_epoch(leaf);
            if source > target {
                silver_log::error!(leaf, source, target, "not signed: source after the target");
                return false;
            }
            if source < record.source {
                // The vote would surround the last one signed.
                silver_log::error!(
                    leaf,
                    source,
                    last = record.source,
                    "not signed: source below the last signed"
                );
                return false;
            }
            // Written before the leaf: a source raised alone only refuses more.
            if let Err(error) = file.write_all_at(&source.to_le_bytes(), SOURCE_AT as u64) {
                silver_log::error!(%error, leaf, "not signed: leaf record not written");
                return false;
            }
            record.source = source;
        }
        let mut entry = [0; ENTRY_LEN];
        entry[..4].copy_from_slice(&leaf.to_le_bytes());
        entry[4..].copy_from_slice(root);
        if let Err(error) = file.write_all_at(&entry, (class * ENTRY_LEN) as u64) {
            silver_log::error!(%error, leaf, "not signed: leaf record not written");
            return false;
        }
        record.signed[class] = Signed { leaf, root: *root };
        true
    }
}

/// The class of attestation leaves.
const ATTESTATIONS: usize = 0;

/// `None` for a reserved or builder-bid leaf: a bid leaf counted as an
/// attestation would raise its class past every epoch's leaf.
fn class_of(leaf: u32) -> Option<usize> {
    let first_slot_leaf = SlotDuty::BeaconProposer.leaf(0).expect("slot 0 has leaves");
    let attestation_leaves = attestation_leaf(0).expect("epoch 0 has a leaf")..=
        attestation_leaf((1 << 29) - 1).expect("the last epoch with a leaf");
    match leaf.checked_sub(first_slot_leaf) {
        Some(offset) => Some(1 + (offset % 8) as usize),
        None => attestation_leaves.contains(&leaf).then_some(ATTESTATIONS),
    }
}

/// The target epoch of an attestation leaf.
fn attestation_epoch(leaf: u32) -> u64 {
    u64::from(leaf - attestation_leaf(0).expect("epoch 0 has a leaf"))
}

fn open_record(path: &Path) -> std::io::Result<(Record, File)> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)?;
    let mut bytes = [0; RECORD_LEN];
    let len = file.metadata()?.len();
    match len {
        0 => {
            file.write_all_at(&bytes, 0)?;
            file.sync_all()?;
        }
        len if len == RECORD_LEN as u64 => file.read_exact(&mut bytes)?,
        len if len == SOURCE_AT as u64 => file.read_exact(&mut bytes[..SOURCE_AT])?,
        len => {
            let why = format!("{len} bytes, expected {RECORD_LEN}");
            return Err(std::io::Error::other(why));
        }
    }
    let signed: [Signed; CLASSES] = std::array::from_fn(|class| {
        let entry = &bytes[class * ENTRY_LEN..][..ENTRY_LEN];
        Signed {
            leaf: u32::from_le_bytes(entry[..4].try_into().expect("4 bytes")),
            root: entry[4..].try_into().expect("32 bytes"),
        }
    });
    let mut source = u64::from_le_bytes(bytes[SOURCE_AT..].try_into().expect("8 bytes"));
    if len == SOURCE_AT as u64 {
        // A record from before sources were kept.
        // Each earlier vote's source is assumed at most its target, unchecked
        // then, so at most the last target.
        // A new vote whose source is at least that target surrounds none.
        source = match signed[ATTESTATIONS].leaf {
            0 => 0,
            last if class_of(last) == Some(ATTESTATIONS) => attestation_epoch(last),
            last => return Err(std::io::Error::other(format!("attestation entry at leaf {last}"))),
        };
        file.write_all_at(&source.to_le_bytes(), SOURCE_AT as u64)?;
        file.sync_all()?;
    }
    Ok((Record { signed, source }, file))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guard(dir: &Path) -> (LeafGuard, Vec<File>) {
        LeafGuard::open([dir.join("a.leaves")], true).unwrap()
    }

    #[test]
    fn a_leaf_signs_one_root_and_leaves_only_ascend() {
        let dir = tempfile::tempdir().unwrap();
        let (mut guard, files) = guard(dir.path());
        let attestation = attestation_leaf(10).unwrap();
        assert!(guard.admit(0, attestation, Some(0), &[1; 32], &files[0]));
        assert!(guard.admit(0, attestation, Some(0), &[1; 32], &files[0]), "the same root again");
        assert!(!guard.admit(0, attestation, Some(0), &[2; 32], &files[0]), "another root");
        assert!(!guard.admit(0, attestation_leaf(9).unwrap(), Some(0), &[3; 32], &files[0]));
        assert!(guard.admit(0, attestation_leaf(11).unwrap(), Some(0), &[4; 32], &files[0]));
    }

    #[test]
    fn each_slot_duty_has_its_own_class() {
        let dir = tempfile::tempdir().unwrap();
        let (mut guard, files) = guard(dir.path());
        let block = SlotDuty::BeaconProposer.leaf(100).unwrap();
        let aggregate = SlotDuty::AggregateAndProof.leaf(99).unwrap();
        assert!(guard.admit(0, block, None, &[1; 32], &files[0]));
        assert!(
            guard.admit(0, aggregate, None, &[2; 32], &files[0]),
            "an older slot, another duty"
        );
        assert!(guard.admit(0, attestation_leaf(1).unwrap(), Some(0), &[3; 32], &files[0]));
        assert!(!guard.admit(
            0,
            SlotDuty::BeaconProposer.leaf(99).unwrap(),
            None,
            &[4; 32],
            &files[0]
        ));
        assert!(!guard.admit(0, 5, None, &[5; 32], &files[0]), "a reserved leaf");
        let bid = attestation_leaf((1 << 29) - 1).unwrap() + 1;
        assert!(!guard.admit(0, bid, None, &[6; 32], &files[0]), "a builder-bid leaf");
        assert!(guard.admit(0, attestation_leaf(2).unwrap(), Some(0), &[7; 32], &files[0]));
    }

    #[test]
    fn the_record_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let leaf = SlotDuty::ProposerPreferences.leaf(70).unwrap();
        {
            let (mut guard, files) = guard(dir.path());
            assert!(guard.admit(0, leaf, None, &[1; 32], &files[0]));
        }
        let (mut guard, files) = guard(dir.path());
        assert!(!guard.admit(0, leaf, None, &[2; 32], &files[0]));
        assert!(guard.admit(0, leaf, None, &[1; 32], &files[0]));
        assert_eq!(files[0].metadata().unwrap().len(), RECORD_LEN as u64);

        std::fs::write(dir.path().join("b.leaves"), [0; 7]).unwrap();
        assert!(LeafGuard::open([dir.path().join("b.leaves")], true).is_err());
        assert!(LeafGuard::open([dir.path().join("c.leaves")], false).is_err(), "not created");
    }

    #[test]
    fn a_vote_neither_surrounds_nor_is_surrounded() {
        let dir = tempfile::tempdir().unwrap();
        let vote = |guard: &mut LeafGuard, files: &[File], source, target, root| {
            guard.admit(0, attestation_leaf(target).unwrap(), source, &[root; 32], &files[0])
        };
        {
            let (mut guard, files) = guard(dir.path());
            assert!(vote(&mut guard, &files, Some(5), 10, 1));
            assert!(!vote(&mut guard, &files, Some(4), 11, 2), "surrounds 5 -> 10");
            assert!(!vote(&mut guard, &files, Some(6), 9, 3), "surrounded by 5 -> 10");
            assert!(!vote(&mut guard, &files, Some(12), 11, 4), "source after the target");
            assert!(!vote(&mut guard, &files, None, 11, 5), "no source");
            assert!(vote(&mut guard, &files, Some(5), 11, 6));
            assert!(vote(&mut guard, &files, Some(7), 12, 7));
            assert!(!vote(&mut guard, &files, Some(6), 13, 8), "surrounds 7 -> 12");
            assert!(vote(&mut guard, &files, Some(13), 13, 9), "source at the target");
        }
        let (mut guard, files) = guard(dir.path());
        assert!(!vote(&mut guard, &files, Some(12), 14, 10), "surrounds 13 -> 13 after a restart");
        assert!(vote(&mut guard, &files, Some(13), 14, 11));
    }

    #[test]
    fn a_record_without_a_source_takes_its_last_target() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.leaves");
        let mut old = [0; SOURCE_AT];
        old[..4].copy_from_slice(&attestation_leaf(10).unwrap().to_le_bytes());
        std::fs::write(&path, old).unwrap();
        let (mut guard, files) = LeafGuard::open([path.clone()], false).unwrap();
        assert_eq!(files[0].metadata().unwrap().len(), RECORD_LEN as u64);
        let leaf = attestation_leaf(11).unwrap();
        assert!(!guard.admit(0, leaf, Some(9), &[1; 32], &files[0]), "might surround");
        assert!(guard.admit(0, leaf, Some(10), &[1; 32], &files[0]));

        std::fs::write(&path, [0; SOURCE_AT]).unwrap();
        let (mut guard, files) = LeafGuard::open([path.clone()], false).unwrap();
        assert!(guard.admit(0, attestation_leaf(1).unwrap(), Some(0), &[1; 32], &files[0]));
        drop(files);

        old[..4].copy_from_slice(&5u32.to_le_bytes());
        std::fs::write(&path, old).unwrap();
        assert!(LeafGuard::open([path], false).is_err(), "a reserved leaf as the last vote");
    }
}
