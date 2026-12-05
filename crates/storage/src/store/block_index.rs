use std::{
    io::{Error, ErrorKind, Read, Write},
    path::Path,
};

use fxhash::FxHashMap;
use silver_beacon_state_data::SpecConfig;
use silver_common::merkle::B256;

use crate::store::{
    SLOTS_PER_DIR,
    backfill::BlockFacts,
    io::{open_file_read, open_file_write},
};

const RECORD_LEN: usize = 32 + 8;
const FILE_NAME: &str = "block_index.bin";
const TMP_NAME: &str = "block_index.bin.tmp";

const _: () = assert!(SLOTS_PER_DIR <= 128, "a group's block files are kept in one u128");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Record {
    pub(super) block_root: B256,
    pub(super) slot: u64,
}

impl Record {
    fn encode(&self) -> [u8; RECORD_LEN] {
        let mut bytes = [0u8; RECORD_LEN];
        bytes[..32].copy_from_slice(&self.block_root);
        bytes[32..].copy_from_slice(&self.slot.to_le_bytes());
        bytes
    }

    fn decode(bytes: &[u8; RECORD_LEN]) -> Self {
        Self {
            block_root: bytes[..32].try_into().expect("32 of RECORD_LEN"),
            slot: u64::from_le_bytes(bytes[32..].try_into().expect("8 of RECORD_LEN")),
        }
    }
}

/// Written in one call: a torn append misaligns every fixed-width record after
/// it when the write is retried.
pub(super) fn append(dir: &Path, record: Record) -> Result<(), Error> {
    open_file_write(dir.join(FILE_NAME), true)?.write_all(&record.encode())
}

#[cfg(test)]
pub(super) fn load_dir(dir: &Path, sink: &mut impl FnMut(Record)) -> Result<(), Error> {
    let mut file = match open_file_read(dir.join(FILE_NAME)) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let mut bytes = [0u8; RECORD_LEN];
    while file.read_exact(&mut bytes).is_ok() {
        sink(Record::decode(&bytes));
    }
    Ok(())
}

/// The first slot of a group directory, from its name.
fn group_first_slot(dir: &Path) -> Option<u64> {
    let first = dir.file_name()?.to_str()?.parse::<u64>().ok()?;
    (first % SLOTS_PER_DIR == 0).then_some(first)
}

/// The slots of a group with a block file, as bits from `first`.
fn block_files(dir: &Path, first: u64) -> Result<u128, Error> {
    let mut files = 0u128;
    for entry in std::fs::read_dir(dir)? {
        let name = entry?.file_name();
        let slot =
            name.to_str().and_then(|name| name.strip_suffix("_block.ssz")?.parse::<u64>().ok());
        if let Some(offset) =
            slot.map(|slot| slot.wrapping_sub(first)).filter(|&o| o < SLOTS_PER_DIR)
        {
            files |= 1u128 << offset;
        }
    }
    Ok(files)
}

/// The records of the group directory `dir`, whose first slot is `first`.
/// An index file that is missing, torn, or disagrees with the block files is
/// rebuilt from them: a torn append misaligns every record after it, and a
/// misaligned record's slot is bytes of a root.
fn load_group(dir: &Path, first: u64, spec: &SpecConfig) -> Result<Vec<Record>, Error> {
    let files = block_files(dir, first)?;
    let mut bytes = Vec::new();
    let present = match open_file_read(dir.join(FILE_NAME)) {
        Ok(mut file) => file.read_to_end(&mut bytes).map(|_| true)?,
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    let mut records = Vec::with_capacity(bytes.len() / RECORD_LEN);
    let mut indexed = 0u128;
    let mut sound = bytes.len() % RECORD_LEN == 0;
    for record in bytes.as_chunks::<RECORD_LEN>().0 {
        let record = Record::decode(record);
        let offset = record.slot.wrapping_sub(first);
        if offset >= SLOTS_PER_DIR || files >> offset & 1 == 0 {
            sound = false;
            break;
        }
        indexed |= 1u128 << offset;
        records.push(record);
    }
    if sound && indexed == files {
        return Ok(records);
    }

    records.clear();
    let mut out = Vec::with_capacity(files.count_ones() as usize * RECORD_LEN);
    for offset in (0..SLOTS_PER_DIR).filter(|&offset| files >> offset & 1 == 1) {
        let slot = first + offset;
        let block = std::fs::read(dir.join(format!("{slot}_block.ssz")))?;
        match BlockFacts::of(&block, spec) {
            Some(facts) if facts.slot == slot => {
                let record = Record { block_root: facts.block_root, slot };
                out.extend_from_slice(&record.encode());
                records.push(record);
            }
            // Not held: coverage sees the hole and backfill writes it again.
            _ => silver_log::warn!(slot, "block file unreadable; left out of the index"),
        }
    }
    let tmp = dir.join(TMP_NAME);
    open_file_write(&tmp, false)?.write_all(&out)?;
    std::fs::rename(&tmp, dir.join(FILE_NAME))?;
    silver_log::warn!(
        group = first,
        present,
        index_bytes = bytes.len(),
        files = files.count_ones(),
        indexed = records.len(),
        "block index rebuilt from the block files"
    );
    Ok(records)
}

/// Finalized block files by slot. The root map cannot answer by slot.
#[derive(Default)]
struct Held(Vec<u64>);

impl Held {
    fn has(&self, slot: u64) -> bool {
        self.0.get((slot / 64) as usize).is_some_and(|word| word >> (slot % 64) & 1 == 1)
    }

    fn set(&mut self, slot: u64) {
        let word = (slot / 64) as usize;
        if word >= self.0.len() {
            self.0.resize(word + 1, 0);
        }
        self.0[word] |= 1u64 << (slot % 64);
    }

    fn clear_below(&mut self, slot: u64) {
        let word = (slot / 64) as usize;
        let whole = word.min(self.0.len());
        self.0[..whole].fill(0);
        if let Some(partial) = self.0.get_mut(word) {
            *partial &= u64::MAX << (slot % 64);
        }
    }

    fn bits(&self, start: u64) -> u32 {
        let word = (start / 64) as usize;
        let shift = start % 64;
        let low = self.0.get(word).copied().unwrap_or(0) >> shift;
        let high = match shift > 32 {
            true => self.0.get(word + 1).copied().unwrap_or(0) << (64 - shift),
            false => 0,
        };
        (low | high) as u32
    }

    fn descending(&self) -> impl Iterator<Item = u64> + '_ {
        self.0.iter().enumerate().rev().filter(|(_, word)| **word != 0).flat_map(|(i, word)| {
            let word = *word;
            (0..64)
                .rev()
                .filter(move |bit| word >> bit & 1 == 1)
                .map(move |bit| i as u64 * 64 + bit)
        })
    }

    fn next_above(&self, slot: u64) -> Option<u64> {
        let mut word = (slot / 64) as usize;
        let mut bits = *self.0.get(word)? & !(u64::MAX >> (63 - slot % 64));
        loop {
            if bits != 0 {
                return Some(word as u64 * 64 + bits.trailing_zeros() as u64);
            }
            word += 1;
            bits = *self.0.get(word)?;
        }
    }
}

/// The finalized blocks: root → slot, and which slots have a file. A root is
/// indexed when its promotion is queued and held once its file is down, so a
/// root indexed at a slot not held is a block that finalized but was never
/// written.
pub(super) struct BlockIndex {
    by_root: FxHashMap<B256, u64>,
    by_slot: FxHashMap<u64, B256>,
    held: Held,
    floor: u64,
}

impl Default for BlockIndex {
    fn default() -> Self {
        Self {
            by_root: FxHashMap::default(),
            by_slot: FxHashMap::default(),
            held: Held::default(),
            floor: u64::MAX,
        }
    }
}

impl BlockIndex {
    pub(super) fn load(blocks_dir: &Path, spec: &SpecConfig) -> Result<Self, Error> {
        let mut index = Self::default();
        for group in std::fs::read_dir(blocks_dir)? {
            let dir = group?.path();
            let Some(first) = group_first_slot(&dir) else { continue };
            for record in load_group(&dir, first, spec)? {
                index.hold(record.block_root, record.slot);
            }
        }
        Ok(index)
    }

    pub(super) fn index(&mut self, root: B256, slot: u64) {
        self.by_root.insert(root, slot);
        self.by_slot.insert(slot, root);
        self.floor = self.floor.min(slot);
    }

    pub(super) fn hold(&mut self, root: B256, slot: u64) {
        self.index(root, slot);
        self.held.set(slot);
    }

    /// The file is down: its record goes into `dir`'s index file, then the
    /// slot is held.
    pub(super) fn landed(&mut self, dir: &Path, root: B256, slot: u64) -> Result<(), Error> {
        append(dir, Record { block_root: root, slot })?;
        self.hold(root, slot);
        Ok(())
    }

    pub(super) fn slot_of(&self, root: &B256) -> Option<u64> {
        self.by_root.get(root).copied()
    }

    pub(super) fn contains(&self, root: &B256) -> bool {
        self.by_root.contains_key(root)
    }

    pub(super) fn holds(&self, slot: u64) -> bool {
        self.held.has(slot)
    }

    pub(super) fn drop_below(&mut self, first_retained: u64) {
        for slot in self.floor..first_retained {
            if let Some(root) = self.by_slot.remove(&slot) {
                self.by_root.remove(&root);
            }
        }
        self.held.clear_below(first_retained);
        self.floor = self.floor.max(first_retained);
    }

    pub(super) fn root_at(&self, slot: u64) -> Option<B256> {
        self.held.has(slot).then(|| self.by_slot.get(&slot).copied()).flatten()
    }

    /// The block at `slot` is `root`, and its file is down.
    pub(super) fn written(&self, root: &B256, slot: u64) -> bool {
        self.slot_of(root) == Some(slot) && self.held.has(slot)
    }

    /// The slot of a block that finalized but whose file never landed.
    pub(super) fn unwritten(&self, root: &B256) -> Option<u64> {
        self.slot_of(root).filter(|&slot| !self.held.has(slot))
    }

    /// The 32 slots from `start` with a block file, as bits.
    pub(super) fn held_bits(&self, start: u64) -> u32 {
        self.held.bits(start)
    }

    pub(super) fn held_descending(&self) -> impl Iterator<Item = u64> + '_ {
        self.held.descending()
    }

    pub(super) fn next_held_above(&self, slot: u64) -> Option<u64> {
        self.held.next_above(slot)
    }

    pub(super) fn slots(&self) -> impl Iterator<Item = u64> + '_ {
        self.by_root.values().copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(dir: &Path) -> Vec<Record> {
        let mut records = Vec::new();
        load_dir(dir, &mut |record| records.push(record)).unwrap();
        records
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir()
            .join(format!("silver_block_index_{name}_{}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn records_round_trip_through_the_file() {
        let dir = scratch("round_trip");
        assert!(load(&dir).is_empty());
        let written =
            [Record { block_root: [1; 32], slot: 40 }, Record { block_root: [2; 32], slot: 44 }];
        for record in written {
            append(&dir, record).unwrap();
        }

        assert_eq!(load(&dir), written);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn indexed_root_is_unwritten_until_held() {
        let mut index = BlockIndex::default();
        index.index([1; 32], 40);
        assert_eq!(index.unwritten(&[1; 32]), Some(40));
        assert!(!index.holds(40));

        index.hold([1; 32], 40);
        assert_eq!(index.unwritten(&[1; 32]), None);
        assert!(index.holds(40));
        assert_eq!(index.unwritten(&[2; 32]), None, "never indexed");
    }

    #[test]
    fn dropped_slots_are_forgotten_in_every_view() {
        let mut index = BlockIndex::default();
        for (byte, slot) in [(1u8, 100u64), (2, 200), (3, 300)] {
            index.hold([byte; 32], slot);
        }
        index.index([4; 32], 150);
        assert_eq!(index.root_at(150), None, "indexed but not held");

        index.drop_below(256);
        for (root, slot) in [([1; 32], 100), ([2; 32], 200), ([4; 32], 150)] {
            assert_eq!(index.slot_of(&root), None, "slot {slot}");
            assert_eq!(index.root_at(slot), None, "slot {slot}");
            assert!(!index.holds(slot), "slot {slot}");
        }
        assert_eq!(index.slot_of(&[3; 32]), Some(300));
        assert_eq!(index.root_at(300), Some([3; 32]));
        assert!(index.holds(300));
        assert_eq!(index.held_descending().collect::<Vec<_>>(), vec![300]);
        assert_eq!(index.next_held_above(0), Some(300));

        index.hold([5; 32], 260);
        index.drop_below(300);
        assert_eq!(index.slot_of(&[5; 32]), None, "swept from the previous boundary");
        assert_eq!(index.slot_of(&[3; 32]), Some(300));
    }

    #[test]
    fn window_bits_span_words() {
        let mut held = Held::default();
        for slot in [100, 127, 128, 131, 190] {
            held.set(slot);
        }
        let bits = held.bits(100);
        for slot in 100..132 {
            assert_eq!(bits >> (slot - 100) & 1 == 1, held.has(slot), "slot {slot}");
        }
        assert_eq!(held.bits(160), 1 << 30, "190 alone, from the last word");
        assert_eq!(held.bits(192), 0, "past the map");
    }

    /// A group directory with block files at `slots`, and their records.
    fn group_with_blocks(name: &str, slots: &[u64]) -> (std::path::PathBuf, Vec<Record>) {
        let spec = crate::store::test_spec(u64::MAX);
        let dir = scratch(name).join("128");
        std::fs::create_dir_all(&dir).unwrap();
        let records = slots
            .iter()
            .map(|&slot| {
                let block = crate::store::backfill::fixtures::block_bytes(slot, [0x11; 32]);
                std::fs::write(dir.join(format!("{slot}_block.ssz")), &block).unwrap();
                let root = BlockFacts::of(&block, &spec).unwrap().block_root;
                Record { block_root: root, slot }
            })
            .collect();
        (dir, records)
    }

    #[test]
    fn a_torn_index_is_rebuilt_from_the_block_files() {
        let (dir, records) = group_with_blocks("torn", &[130, 131]);
        append(&dir, records[0]).unwrap();
        open_file_write(dir.join(FILE_NAME), true).unwrap().write_all(&[0xAB; 7]).unwrap();
        append(&dir, records[1]).unwrap();

        let spec = crate::store::test_spec(u64::MAX);
        assert_eq!(load_group(&dir, 128, &spec).unwrap(), records);
        assert_eq!(load(&dir), records, "the file was rewritten whole");
        assert!(!dir.join(TMP_NAME).exists());
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn a_missing_index_is_rebuilt_and_a_sound_one_is_kept() {
        let (dir, records) = group_with_blocks("missing", &[128, 200, 255]);
        let spec = crate::store::test_spec(u64::MAX);
        assert_eq!(load_group(&dir, 128, &spec).unwrap(), records);
        assert_eq!(load(&dir), records);

        // A sound index is read as it is, in its own order.
        std::fs::remove_file(dir.join(FILE_NAME)).unwrap();
        for record in records.iter().rev() {
            append(&dir, *record).unwrap();
        }
        let reversed = records.iter().rev().copied().collect::<Vec<_>>();
        assert_eq!(load_group(&dir, 128, &spec).unwrap(), reversed);
        assert_eq!(load(&dir), reversed);
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn a_record_outside_its_group_is_never_held() {
        let (dir, records) = group_with_blocks("outside", &[130]);
        append(&dir, records[0]).unwrap();
        append(&dir, Record { block_root: [9; 32], slot: 0x6fd6_6aaf_40ea_bf40 }).unwrap();

        let index =
            BlockIndex::load(dir.parent().unwrap(), &crate::store::test_spec(u64::MAX)).unwrap();
        assert_eq!(index.held_descending().collect::<Vec<_>>(), vec![130]);
        assert_eq!(load(&dir), records);
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }
}
