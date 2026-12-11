//! Where a group's chunks are kept: one open reservation of the store's
//! tcache per group, written in place.
//!
//! ```text
//!   data     K segments of `segment_size`, end to end: the segmented body
//!   parity   N - K segments, laid out the same way
//!   heads    N frame heads (fixed part and proof), `head_len` each
//!   leaves   N leaf digests
//! ```
//!
//! A chunk is stored only once its proof holds, so an index has one writer.
//! Level 2 computes what is missing into its place
//! (`seacast_codec::complete_in_place`), after which `data` is the body as it
//! was segmented.

use std::{ptr::NonNull, slice};

use seacast_codec::{
    BufferPool, ChunkBytes, MerkleTree, SegmentDescriptor, complete_in_place, rs_complete_in_place,
    sha256,
};
use seacast_core::{
    Bytes32, ChunkBuffer, ChunkId, ChunkMsg, GroupId, PreallocVec, Shape, TypeCodec, TypeId,
    ValidationResult,
};
use seacast_gossipsub::{CONTEXT_BYTES, Layout, PayloadCodec, topic_group};
use silver_common::{
    AcquiredRead, TCache, TCacheId, TCacheProducer, TProducer, TReservation,
    ssz_view::{AttestationDataView, AttestationPqView, SignedAggregateHeaderPqView},
};

use super::{
    CLAIM_BYTES, Claim, MAX_PEERS, Meta, VOTES_AT, claim_of, covers,
    woof::{self, AggregateId, ChunkTree, Chunking, Header},
};

/// A coded group has at most 256 chunks, an uncoded one this many.
const MAX_N: usize = seacast_codec::MAX_PLAIN_CHUNKS;
const NO_ASSEMBLY: u16 = u16::MAX;
/// Senders of a group that are kept for the log.
const SENDERS: usize = 8;
/// Writes kept of a group that is held; the rest are left to its offers.
const DEFERRED: usize = 1024;
/// Aggregates known by their ids alone, from what peers told of them.
const TOLD_IDS: usize = 1024;

/// Of the group a buffer is of: the block its chunks name, the chunks taken
/// from peers and the first peers they came from.
pub(super) struct Origin<'a> {
    pub slot: u64,
    pub block: &'a [u8],
    pub descriptor: &'a SegmentDescriptor,
    pub received: u16,
    pub peers: &'a [u16],
}

/// A chunk's frame, or a body, where it lies. A chunk of an assembly is cut
/// at its data: the head is in `heads`, the data in `data` or `parity`.
///
/// The pointers are into the store's tcache, which outlives the node. What
/// they point at is the chunk's only until its assembly is freed:
/// [`Store::live`] tells, and nothing is written to a peer without asking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Buf {
    head: NonNull<u8>,
    data: NonNull<u8>,
    head_len: u32,
    data_len: u32,
    assembly: u16,
    index: u16,
    generation: u32,
}

// SAFETY: the bytes are in a tcache ring the store owns, and the store moves
// with the handles: the node, its catalog and the store are one tile's.
unsafe impl Send for Buf {}

impl Buf {
    pub(super) const EMPTY: Self = Self {
        head: NonNull::dangling(),
        data: NonNull::dangling(),
        head_len: 0,
        data_len: 0,
        assembly: NO_ASSEMBLY,
        index: 0,
        generation: 0,
    };

    /// A whole frame in the caller's scratch, for the checks before it is
    /// stored. Not to be kept.
    pub(super) fn scratch(frame: &[u8]) -> Self {
        Self { head: NonNull::from(frame).cast(), head_len: frame.len() as u32, ..Self::EMPTY }
    }

    pub(super) fn index(&self) -> usize {
        self.index as usize
    }
}

impl ChunkBuffer for Buf {
    #[inline]
    fn len(&self) -> usize {
        (self.head_len + self.data_len) as usize
    }
}

impl ChunkBytes for Buf {
    #[inline]
    fn as_bytes(&self) -> &[u8] {
        // SAFETY: see `Buf`.
        unsafe { slice::from_raw_parts(self.head.as_ptr(), self.head_len as usize) }
    }

    #[inline]
    fn tail(&self) -> &[u8] {
        // SAFETY: see `Buf`.
        unsafe { slice::from_raw_parts(self.data.as_ptr(), self.data_len as usize) }
    }
}

struct Assembly {
    /// Never committed: it holds the bytes, and no other tile reads them.
    _reservation: TReservation,
    base: NonNull<u8>,
    key: Bytes32,
    slot: u64,
    /// `slot | beacon_block_root` of the first chunk. The key binds the slot,
    /// not the block root: every chunk kept names this block, and so do the
    /// chunks rebuilt.
    context: [u8; CONTEXT_BYTES],
    layout: Layout,
    /// What ranks the group: of its claim, or nothing.
    claim: Claim,
    /// The claim as it travels beside a chunk, and the peers that have it.
    meta: Option<Meta>,
    told: [u64; MAX_PEERS / 64],
    /// Not forwarded: no chunk of it is written to a peer, and it is not
    /// offered. The node has its chunks all the same, and asks for the rest.
    held: bool,
    /// Level 2 ran. Failed, the group is held; passed, it is unless one that
    /// passed before has its votes.
    settled: bool,
    /// Level 1 passed. Until then the claim is its sender's word: the group
    /// is not ranked, and so neither demotes another nor is promoted.
    authentic: bool,
    d: SegmentDescriptor,
    head_len: usize,
    have: [u64; MAX_N / 64],
    /// Chunks taken from peers, and the first peers they came from.
    received: u16,
    from: [u16; SENDERS],
    senders: u8,
    /// Chunk messages of the group read off the wire, copies of a chunk held
    /// among them, and their bytes as sent (compressed).
    copies: u32,
    wire_bytes: u32,
    woof: Option<Woof>,
}

/// What the assembly of an aggregate in EIP-8529's messages has more. Its
/// frames' heads are `ProofChunk`s' and its descriptor is made up: 64 places
/// of one length, the root its header commits. The header is kept after the
/// leaves.
struct Woof {
    id: AggregateId,
    chunking: Chunking,
    header_len: usize,
    /// The peer whose header is kept, until its connection closes: the
    /// header's signature is its word alone. `None`: ours, or that peer left.
    supplier: Option<u16>,
    /// A second header of the aggregate, of another signature, kept after
    /// the first while that waits for its word, and the peer it came from,
    /// if still connected.
    alternate: Option<Option<u16>>,
    /// Plain, the chunks' lengths: each is in a place of the longest.
    lens: [u16; woof::CHUNKS],
}

// SAFETY: `base` is the reservation's buffer, which moves with it.
unsafe impl Send for Assembly {}

impl Assembly {
    fn n(&self) -> usize {
        self.d.n() as usize
    }

    fn size(&self) -> usize {
        self.d.segment_size as usize
    }

    fn has(&self, index: usize) -> bool {
        self.have[index / 64] >> (index % 64) & 1 == 1
    }

    fn held_count(&self) -> u32 {
        self.have.iter().map(|w| w.count_ones()).sum()
    }

    /// For the logs: the first 8 bytes of the group key, as other clients print
    /// them.
    fn key8(&self) -> u64 {
        u64::from_be_bytes(self.key[..8].try_into().unwrap_or_default())
    }

    /// Logs the assembly's chunk counts and first senders.
    fn log(&self, what: &'static str) {
        silver_log::info!(
            group = %format_args!("{:016x}", self.key8()),
            slot = self.slot,
            layout = ?self.layout,
            have = self.held_count(),
            k = self.d.k(),
            n = self.d.n(),
            body = self.d.total_length,
            segment = self.d.segment_size,
            received = self.received,
            copies = self.copies,
            wire_bytes = self.wire_bytes,
            from = ?&self.from[..self.senders as usize],
            held = self.held,
            settled = self.settled,
            "{what}"
        );
    }

    fn data_len(&self, index: usize) -> usize {
        if let Some(w) = self.woof.as_ref().filter(|w| w.chunking == Chunking::Plain) {
            return w.lens[index] as usize;
        }
        match index < self.d.k() as usize {
            true => self.d.segment_length(index as u32),
            false => self.size(),
        }
    }

    fn heads_at(&self) -> usize {
        self.n() * self.size()
    }

    fn leaves_at(&self) -> usize {
        self.heads_at() + self.n() * self.head_len
    }

    fn header_at(&self) -> usize {
        self.leaves_at() + self.n() * 32
    }

    fn len(&self) -> usize {
        // The header, and room for its alternate.
        self.header_at() + self.woof.as_ref().map_or(0, |w| 2 * w.header_len)
    }

    /// The proof of a complete aggregate in EIP-8529's messages, in its
    /// parts: plain, the chunks; coded, what the data segments hold.
    fn proof(&self) -> Option<impl Iterator<Item = &[u8]>> {
        let w = self.woof.as_ref()?;
        let (size, k) = (self.size(), w.chunking.k());
        let coded = match w.chunking {
            Chunking::Plain => None,
            Chunking::Coded => Some(woof::coded_proof(self.bytes(0, k * size))?),
        };
        let chunks = (0..k).filter(move |_| coded.is_none());
        Some(coded.into_iter().chain(chunks.map(move |i| self.bytes(i * size, self.data_len(i)))))
    }

    /// SAFETY of the three below: the ranges are within the reservation, and
    /// the store hands out no reference that outlives its own borrow.
    fn bytes(&self, at: usize, len: usize) -> &[u8] {
        debug_assert!(at + len <= self.len());
        unsafe { slice::from_raw_parts(self.base.as_ptr().add(at), len) }
    }

    fn bytes_mut(&mut self, at: usize, len: usize) -> &mut [u8] {
        debug_assert!(at + len <= self.len());
        unsafe { slice::from_raw_parts_mut(self.base.as_ptr().add(at), len) }
    }

    fn at(&self, at: usize) -> NonNull<u8> {
        unsafe { self.base.add(at) }
    }

    fn head(&self, index: usize) -> &[u8] {
        self.bytes(self.heads_at() + index * self.head_len, self.head_len)
    }

    fn votes(&self) -> u32 {
        self.claim[VOTES_AT..].iter().map(|bits| bits.count_ones()).sum()
    }

    /// An aggregate of the slot and committee of `claim`. One with no vote is
    /// not ranked.
    fn ranks_with(&self, claim: &Claim) -> bool {
        self.claim[..VOTES_AT] == claim[..VOTES_AT] && self.votes() > 0
    }

    /// The one group of its slot and committee that is forwarded before its
    /// level 2.
    fn primary(&self) -> bool {
        !self.held && !self.settled
    }

    fn passed(&self) -> bool {
        self.settled && !self.held
    }
}

struct Slot {
    assembly: Option<Assembly>,
    /// Counts the assemblies the slot has held: a handle of an earlier one is
    /// not live.
    generation: u32,
    ids: Box<[ChunkId; MAX_N]>,
    /// The writes of chunks held back, as peer and index: made once the
    /// group is let go.
    deferred: Vec<(u16, u16)>,
    /// A chunk's message as written for a peer, pinned for the next.
    wire: Vec<Option<AcquiredRead>>,
    /// By peer, the `have` told to it of an aggregate in EIP-8529's
    /// messages: a peer rejects a `have` without a chunk an earlier one had.
    announced: Vec<u64>,
    /// By peer, what it did of such an aggregate: the `have` it told last,
    /// and the chunks it sent.
    heard: Vec<(u64, u64)>,
    /// By peer, the chunks of such an aggregate it requested.
    asked: Vec<u64>,
}

pub(super) struct Store {
    producer: TProducer,
    slots: Vec<Slot>,
    /// Groups of one slot assembled at once.
    per_slot: usize,
    /// The bodies are aggregates whose contexts carry their votes: of those
    /// of one slot and committee, one is forwarded before its level 2.
    ranked: bool,
    /// The keys of the assemblies freed last, oldest overwritten first. A
    /// chunk of one is late: it opens no assembly, which would take a share
    /// of the slot it came in.
    freed: Box<[Bytes32]>,
    freed_at: usize,
    /// The ids of aggregates peers told of, newest last written: an ask of a
    /// group with no assembly needs its id.
    told_ids: Vec<AggregateId>,
    told_at: usize,
}

#[cfg(test)]
impl Drop for Store {
    fn drop(&mut self) {
        self.slots.clear();
        unsafe { self.producer.reclaim() };
    }
}

impl Store {
    /// Room for the groups of `slots` slots: those a group is held in, and
    /// one more, as an assembly is freed at the first clock reading past its
    /// last.
    pub(super) fn new(
        cache: TCacheId,
        bytes: usize,
        per_slot: usize,
        slots: usize,
        ranked: bool,
    ) -> Self {
        let slots = (0..slots * per_slot)
            .map(|_| Slot {
                assembly: None,
                generation: 0,
                ids: Box::new([[0; 59]; MAX_N]),
                deferred: Vec::with_capacity(DEFERRED),
                wire: (0..MAX_N).map(|_| None).collect(),
                announced: vec![0; MAX_PEERS],
                heard: vec![(0, 0); MAX_PEERS],
                asked: vec![0; MAX_PEERS],
            })
            .collect();
        Self {
            producer: TCache::producer(cache, bytes),
            slots,
            per_slot,
            ranked,
            freed: vec![[0; 32]; 4 * per_slot].into_boxed_slice(),
            freed_at: 0,
            told_ids: Vec::with_capacity(TOLD_IDS),
            told_at: 0,
        }
    }

    pub(super) fn loop_start(&mut self) {
        self.producer.loop_start();
    }

    pub(super) fn find(&self, key: &Bytes32) -> Option<usize> {
        self.slots.iter().position(|s| s.assembly.as_ref().is_some_and(|a| a.key == *key))
    }

    /// An assembly for the group `key` of `slot`, whose chunks carry
    /// `context`. `None`: the group was freed lately, no slot is free, the
    /// slot has its share, or the tcache has no room.
    pub(super) fn open(
        &mut self,
        key: &Bytes32,
        slot: u64,
        layout: Layout,
        context: &[u8; CONTEXT_BYTES],
        meta: Option<&Meta>,
        d: &SegmentDescriptor,
    ) -> Option<usize> {
        let head_len = layout.fixed() + 32 * d.proof_len();
        let claim = meta.map_or([0; CLAIM_BYTES], claim_of);
        self.open_at(key, slot, layout, context, claim, meta, d, head_len, None)
    }

    /// An assembly for an aggregate in EIP-8529's messages, whose header is
    /// `header`, read as `read`, and whose chunks are in places of `size`
    /// bytes. `None` as `open`.
    pub(super) fn open_woof(
        &mut self,
        slot: u64,
        chunking: Chunking,
        header: &[u8],
        read: &Header<'_>,
        claim: Claim,
        size: usize,
    ) -> Option<usize> {
        let id = read.id();
        let d = SegmentDescriptor {
            version: 1 + (chunking == Chunking::Coded) as u8,
            count: woof::CHUNKS as u32,
            segment_size: size as u32,
            total_length: (chunking.k() * size) as u64,
            root: read.proof_chunks_root,
            ..SegmentDescriptor::default()
        };
        let w = Woof {
            id,
            chunking,
            header_len: header.len(),
            supplier: None,
            alternate: None,
            lens: [0; woof::CHUNKS],
        };
        let (layout, context) = (Layout::Attached, [0; CONTEXT_BYTES]);
        let (key, head_len) = (id.header_root, woof::HEAD_BYTES);
        let at = self.open_at(&key, slot, layout, &context, claim, None, &d, head_len, Some(w))?;
        let a = self.assembly_mut(at)?;
        let header_at = a.header_at();
        a.bytes_mut(header_at, header.len()).copy_from_slice(header);
        a.held = true;
        Some(at)
    }

    #[allow(clippy::too_many_arguments)]
    fn open_at(
        &mut self,
        key: &Bytes32,
        slot: u64,
        layout: Layout,
        context: &[u8; CONTEXT_BYTES],
        claim: Claim,
        meta: Option<&Meta>,
        d: &SegmentDescriptor,
        head_len: usize,
        woof: Option<Woof>,
    ) -> Option<usize> {
        if self.freed.contains(key) {
            return None;
        }
        let key8 = u64::from_be_bytes(key[..8].try_into().unwrap_or_default());
        let of_slot = |s: &&Slot| s.assembly.as_ref().is_some_and(|a| a.slot == slot);
        if self.slots.iter().filter(of_slot).count() >= self.per_slot {
            silver_log::warn!(group = %format_args!("{key8:016x}"), slot, per_slot = self.per_slot, "seacast assembly refused: slot has its share");
            return None;
        }
        let Some(free) = self.slots.iter().position(|s| s.assembly.is_none()) else {
            silver_log::warn!(group = %format_args!("{key8:016x}"), slot, "seacast assembly refused: no free assembly");
            return None;
        };
        let (n, k, size) = (d.n() as usize, d.k() as usize, d.segment_size as usize);
        let len = n * (size + head_len + 32) + woof.as_ref().map_or(0, |w| 2 * w.header_len);
        let Some(reservation) = self.producer.reserve(len, false) else {
            silver_log::warn!(group = %format_args!("{key8:016x}"), slot, len, "seacast assembly refused: no tcache room");
            return None;
        };
        let base = NonNull::from(reservation.buffer().ok()?.get_mut(..len)?).cast();
        let mut assembly = Assembly {
            _reservation: reservation,
            base,
            key: *key,
            slot,
            context: *context,
            layout,
            claim,
            meta: meta.copied(),
            told: [0; MAX_PEERS / 64],
            held: false,
            settled: false,
            authentic: woof.is_none(),
            d: *d,
            head_len,
            have: [0; MAX_N / 64],
            received: 0,
            from: [0; SENDERS],
            senders: 0,
            copies: 0,
            wire_bytes: 0,
            woof,
        };
        // The last data segment is coded padded with zeros.
        assembly.bytes_mut((k - 1) * size, size).fill(0);
        assembly.log("seacast group opened");
        let slot = &mut self.slots[free];
        slot.generation = slot.generation.wrapping_add(1);
        slot.assembly = Some(assembly);
        slot.announced.fill(0);
        slot.heard.fill((0, 0));
        slot.asked.fill(0);
        Some(free)
    }

    fn assembly(&self, at: usize) -> Option<&Assembly> {
        self.slots.get(at)?.assembly.as_ref()
    }

    /// The handle of the chunk at `index`, if it is there.
    pub(super) fn chunk(&self, at: usize, index: usize) -> Option<Buf> {
        let a = self.assembly(at).filter(|a| index < a.n() && a.has(index))?;
        Some(Buf {
            head: a.at(a.heads_at() + index * a.head_len),
            data: a.at(index * a.size()),
            head_len: a.head_len as u32,
            data_len: a.data_len(index) as u32,
            assembly: at as u16,
            index: index as u16,
            generation: self.slots[at].generation,
        })
    }

    /// The descriptor the assembly was opened with, which its chunks carry.
    pub(super) fn descriptor(&self, at: usize) -> Option<&SegmentDescriptor> {
        self.assembly(at).map(|a| &a.d)
    }

    pub(super) fn context(&self, at: usize) -> Option<&[u8; CONTEXT_BYTES]> {
        self.assembly(at).map(|a| &a.context)
    }

    pub(super) fn id(&self, at: usize, index: usize) -> &ChunkId {
        &self.slots[at].ids[index]
    }

    /// The lowest index that is there.
    pub(super) fn first(&self, at: usize) -> Option<usize> {
        let a = self.assembly(at)?;
        (0..a.n()).find(|&index| a.has(index))
    }

    pub(super) fn head(&self, at: usize, index: usize) -> Option<&[u8]> {
        self.assembly(at).filter(|a| index < a.n() && a.has(index)).map(|a| a.head(index))
    }

    /// Stores a proved chunk in its place. The caller checked the frame
    /// against the assembly's descriptor, so the lengths are the layout's.
    pub(super) fn put(
        &mut self,
        at: usize,
        index: usize,
        head: &[u8],
        data: &[u8],
        leaf: &Bytes32,
        id: &ChunkId,
    ) -> Option<Buf> {
        let slot = self.slots.get_mut(at)?;
        let a = slot.assembly.as_mut()?;
        // Plain, a chunk of an aggregate in EIP-8529's messages has the
        // length it came with, which level 2 checks.
        let size = a.size();
        if let Some(w) = a.woof.as_mut().filter(|w| w.chunking == Chunking::Plain) &&
            index < woof::CHUNKS &&
            data.len() <= size
        {
            w.lens[index] = data.len() as u16;
        }
        if index >= a.n() || head.len() != a.head_len || data.len() != a.data_len(index) {
            return None;
        }
        let (size, heads_at, leaves_at) = (a.size(), a.heads_at(), a.leaves_at());
        a.bytes_mut(index * size, data.len()).copy_from_slice(data);
        a.bytes_mut(heads_at + index * head.len(), head.len()).copy_from_slice(head);
        a.bytes_mut(leaves_at + index * 32, 32).copy_from_slice(leaf);
        a.have[index / 64] |= 1 << (index % 64);
        slot.ids[index] = *id;
        self.chunk(at, index)
    }

    /// A chunk message of the assembly `at` was read, `wire_len` bytes as
    /// sent: counted whether its chunk is new or a copy of one held.
    pub(super) fn note_copy(&mut self, at: usize, wire_len: usize) {
        if let Some(a) = self.assembly_mut(at) {
            a.copies += 1;
            a.wire_bytes += wire_len as u32;
        }
    }

    /// A chunk of the assembly `at` came from `peer`.
    pub(super) fn note_sender(&mut self, at: usize, peer: usize) {
        let Some(a) = self.slots.get_mut(at).and_then(|s| s.assembly.as_mut()) else {
            return;
        };
        a.received += 1;
        let known = &a.from[..a.senders as usize];
        if !known.contains(&(peer as u16)) && known.len() < SENDERS {
            a.from[known.len()] = peer as u16;
            a.senders += 1;
        }
    }

    fn ranked(&self, claim: &Claim) -> impl Iterator<Item = (usize, &Assembly)> {
        self.alike(claim).filter(move |_| self.ranked)
    }

    /// The authentic groups of the slot and committee of `claim`, ranked or
    /// not.
    fn alike(&self, claim: &Claim) -> impl Iterator<Item = (usize, &Assembly)> {
        let held = self.slots.iter().enumerate();
        let assemblies = held.filter_map(|(at, slot)| Some((at, slot.assembly.as_ref()?)));
        assemblies.filter(move |(_, a)| a.authentic && a.ranks_with(claim))
    }

    fn assembly_mut(&mut self, at: usize) -> Option<&mut Assembly> {
        self.slots.get_mut(at)?.assembly.as_mut()
    }

    /// Ranks the assembly `at`, of a group from a peer that passed level 1.
    /// It is forwarded if its votes are a strict superset of those of the
    /// group forwarded so far, which is then held, or if there is none and
    /// no group that passed level 2 has its votes. Otherwise it is held.
    pub(super) fn rank(&mut self, at: usize) {
        let ranked = self.ranked;
        let Some(new) = self.assembly_mut(at).map(|a| {
            a.authentic = true;
            // Unranked, every group that passed level 1 is forwarded.
            a.held &= ranked;
            a.claim
        }) else {
            return;
        };
        if self.ranked(&new).all(|(ranked, _)| ranked != at) {
            return;
        }
        let others = || self.ranked(&new).filter(|&(other, _)| other != at);
        let primary = others().find(|(_, a)| a.primary()).map(|(at, a)| (at, a.claim));
        let covering = || others().find(|(_, a)| a.passed() && covers(&a.claim, &new));
        let (held, demoted, by) = match primary {
            Some((primary, of)) if covers(&new, &of) && new != of => {
                (false, Some(primary), Some(primary))
            }
            Some((primary, _)) => (true, None, Some(primary)),
            None => match covering() {
                Some((by, _)) => (true, None, Some(by)),
                None => (false, None, None),
            },
        };
        if let Some(a) = demoted.and_then(|demoted| self.assembly_mut(demoted)) {
            a.held = true;
        }
        if let Some(a) = self.assembly_mut(at) {
            a.held = held;
        }
        match (held, demoted, by) {
            (true, _, Some(by)) if primary.is_some() => {
                self.log_hold(at, by, "not a strict superset of the forwarded")
            }
            (true, _, Some(by)) => self.log_hold(at, by, "covered by a decoded"),
            (false, Some(demoted), _) => self.log_hold(demoted, at, "demoted by a strict superset"),
            _ => {}
        }
    }

    /// Diagnostics: the group at `at` is held, not forwarded, for `reason`,
    /// weighed against the group at `by`.
    fn log_hold(&self, at: usize, by: usize, reason: &'static str) {
        let (Some(a), Some(b)) = (self.assembly(at), self.assembly(by)) else {
            return;
        };
        silver_log::info!(
            group = %format_args!("{:016x}", a.key8()),
            slot = a.slot,
            votes = a.votes(),
            settled = a.settled,
            by = %format_args!("{:016x}", b.key8()),
            by_votes = b.votes(),
            by_settled = b.settled,
            by_held = b.held,
            reason = ?reason,
            "seacast group held"
        );
    }

    /// Whether a group that passed level 2 has every vote of `claim`. WOOF
    /// publications also match the attestation data of the covering header.
    /// A source skips its own aggregate so covered whether or not the store
    /// ranks what it relays.
    pub(super) fn covered(&self, claim: &Claim, data: Option<AttestationDataView<'_>>) -> bool {
        self.alike(claim).any(|(_, a)| {
            a.passed() &&
                covers(&a.claim, claim) &&
                data.is_none_or(|data| {
                    a.woof.as_ref().is_some_and(|w| {
                        let header = a.bytes(a.header_at(), w.header_len);
                        let aggregate = SignedAggregateHeaderPqView::aggregate(header);
                        AttestationPqView::data(aggregate).as_bytes() == data.as_bytes()
                    })
                })
        })
    }

    /// Of the group `key`: the chunks taken from peers, the chunk messages
    /// read, and their bytes as sent.
    #[cfg(test)]
    pub(super) fn counts(&self, key: &Bytes32) -> Option<(u16, u32, u32)> {
        let a = self.find(key).and_then(|at| self.assembly(at))?;
        Some((a.received, a.copies, a.wire_bytes))
    }

    /// Whether the group `key` is held. `None`: no assembly of it.
    pub(super) fn held(&self, key: &Bytes32) -> Option<bool> {
        self.find(key).and_then(|at| self.assembly(at)).map(|a| a.held)
    }

    /// Level 2 of the assembly `at` ran. Passed, the group is forwarded
    /// unless one that passed before has its votes. `seen` names in the log
    /// one that did not pass as its votes were known.
    pub(super) fn settle(&mut self, at: usize, passed: bool, seen: bool) {
        let Some(of) = self.assembly(at).map(|a| a.claim) else {
            return;
        };
        let covering = |&(other, by): &(usize, &Assembly)| {
            other != at && by.passed() && covers(&by.claim, &of)
        };
        let by = self.ranked(&of).find(covering).map(|(by, _)| by);
        let held = !passed || by.is_some();
        if let Some(by) = by.filter(|_| passed) {
            self.log_hold(at, by, "covered by a decoded at level 2");
        }
        if let Some(a) = self.assembly_mut(at) {
            (a.settled, a.held) = (true, held);
            a.log(match (passed, seen) {
                (true, _) => "seacast group decoded",
                (false, true) => "seacast group seen",
                (false, false) => "seacast group failed level 2",
            });
        }
        if held {
            self.slots[at].deferred.clear();
        }
    }

    /// The assembly `at` is of a body of ours: level 2 holds by
    /// construction, and its chunks go out whatever its votes.
    pub(super) fn settle_ours(&mut self, at: usize) {
        if let Some(a) = self.assembly_mut(at) {
            (a.settled, a.held, a.authentic) = (true, false, true);
        }
    }

    /// Where no group of the slot and committee of the assembly `at` is
    /// forwarded before its level 2, the held one with the most votes is,
    /// unless a group that passed has its votes. Returns its key.
    pub(super) fn promote(&mut self, at: usize) -> Option<Bytes32> {
        let like = self.assembly(at).map(|a| a.claim)?;
        if self.ranked(&like).any(|(_, a)| a.primary()) {
            return None;
        }
        let covered = |a: &Assembly| {
            self.ranked(&like).any(|(_, by)| by.passed() && covers(&by.claim, &a.claim))
        };
        let waiting = self.ranked(&like).filter(|(_, a)| a.held && !a.settled && !covered(a));
        let next = waiting.max_by_key(|(_, a)| a.votes()).map(|(next, _)| next);
        let a = self.assembly_mut(next?)?;
        a.held = false;
        a.log("seacast group promoted");
        Some(a.key)
    }

    /// The write of the held chunk `buf` to `peer` is put off.
    pub(super) fn defer(&mut self, buf: &Buf, peer: usize) {
        let slot = &mut self.slots[buf.assembly as usize];
        if slot.assembly.as_ref().is_some_and(|a| !a.settled) && slot.deferred.len() < DEFERRED {
            slot.deferred.push((peer as u16, buf.index));
        }
    }

    /// A write put off of a group no longer held: the peer and the chunk.
    pub(super) fn pop_deferred(&mut self) -> Option<(usize, Buf)> {
        let due = |s: &Slot| !s.deferred.is_empty() && s.assembly.as_ref().is_some_and(|a| !a.held);
        let at = self.slots.iter().position(due)?;
        let (peer, index) = self.slots[at].deferred.pop()?;
        Some((peer as usize, self.chunk(at, index as usize)?))
    }

    pub(super) fn origin(&self, buf: &Buf) -> Option<Origin<'_>> {
        let a = self.assembly(buf.assembly as usize)?;
        Some(Origin {
            slot: a.slot,
            block: &a.context[8..],
            descriptor: &a.d,
            received: a.received,
            peers: &a.from[..a.senders as usize],
        })
    }

    /// The slot the chunks of `buf`'s group name, as their frames carry it.
    pub(super) fn named_slot(&self, buf: &Buf) -> Option<&[u8]> {
        self.assembly(buf.assembly as usize).map(|a| &a.context[..8])
    }

    /// Whether `buf` is of an assembly that is still held.
    pub(super) fn live(&self, buf: &Buf) -> bool {
        self.slots
            .get(buf.assembly as usize)
            .is_some_and(|s| s.assembly.is_some() && s.generation == buf.generation)
    }

    /// `peer` has the claim of the assembly `at`: it sent a chunk of the
    /// group, or holds one.
    pub(super) fn note_told(&mut self, at: usize, peer: usize) {
        if let Some(a) = self.assembly_mut(at) &&
            let Some(word) = a.told.get_mut(peer / 64)
        {
            *word |= 1 << (peer % 64);
        }
    }

    /// The claim to send with the chunk `buf` to `peer`: that of an aggregate
    /// whose claim the peer is not known to have. The peer then is.
    pub(super) fn claim_for(&mut self, buf: &Buf, peer: usize) -> Option<&Meta> {
        let a = self.assembly_mut(buf.assembly as usize)?;
        let word = a.told.get_mut(peer / 64)?;
        let told = *word >> (peer % 64) & 1 == 1;
        *word |= 1 << (peer % 64);
        a.meta.as_ref().filter(|_| !told)
    }

    /// The id of the assembly `at`, of an aggregate in EIP-8529's messages.
    pub(super) fn woof_id(&self, at: usize) -> Option<AggregateId> {
        self.assembly(at)?.woof.as_ref().map(|w| w.id)
    }

    /// The root the chunks of the assembly `at` are proved to, and the
    /// length of a chunk's place.
    pub(super) fn woof_root(&self, at: usize) -> Option<(Bytes32, usize)> {
        self.assembly(at).filter(|a| a.woof.is_some()).map(|a| (a.d.root, a.size()))
    }

    /// A peer told of the aggregate `id`, which has no assembly.
    pub(super) fn note_id(&mut self, id: AggregateId) {
        if self.told_ids.iter().any(|told| told.header_root == id.header_root) {
            return;
        }
        match self.told_ids.len() < TOLD_IDS {
            true => self.told_ids.push(id),
            false => self.told_ids[self.told_at] = id,
        }
        self.told_at = (self.told_at + 1) % TOLD_IDS;
    }

    /// The id of the aggregate whose header's root is `key`: its assembly's,
    /// or as a peer told it.
    pub(super) fn id_of(&self, key: &Bytes32) -> Option<AggregateId> {
        let held = self.find(key).and_then(|at| self.woof_id(at));
        held.or_else(|| self.told_ids.iter().find(|id| id.header_root == *key).copied())
    }

    /// Adds `bits` to the `have` told to `peer` of the assembly `at`, and
    /// returns all of it.
    pub(super) fn announce(&mut self, at: usize, peer: usize, bits: u64) -> u64 {
        let Some(told) = self.slots.get_mut(at).and_then(|s| s.announced.get_mut(peer)) else {
            return 0;
        };
        *told |= bits;
        *told
    }

    /// `peer` sent chunk `index` of the assembly `at`. `false`: it sent that
    /// chunk before, which EIP-8529 rejects.
    pub(super) fn note_sent(&mut self, at: usize, peer: usize, index: usize) -> bool {
        let Some(heard) = self.slots.get_mut(at).and_then(|s| s.heard.get_mut(peer)) else {
            return true;
        };
        let bit = 1u64 << (index % woof::CHUNKS);
        let first = heard.1 & bit == 0;
        heard.1 |= bit;
        first
    }

    /// `peer` wrote a `ProofChunkMetadata` about the assembly `at`. `false`:
    /// EIP-8529 rejects it, as its `have` is without a chunk an earlier one
    /// had, or its `request` names a chunk the peer sent. A `request` of a
    /// chunk in the peer's `have` is the node's to refuse.
    pub(super) fn note_metadata(
        &mut self,
        at: usize,
        peer: usize,
        have: u64,
        request: u64,
    ) -> bool {
        let Some(heard) = self.slots.get_mut(at).and_then(|s| s.heard.get_mut(peer)) else {
            return true;
        };
        if heard.0 & !have != 0 || request & heard.1 != 0 {
            return false;
        }
        heard.0 = have;
        if let Some(asked) = self.slots[at].asked.get_mut(peer) {
            *asked |= request;
        }
        true
    }

    /// Whether `peer` requested the chunk `buf` in EIP-8529's messages.
    pub(super) fn asked(&self, buf: &Buf, peer: usize) -> bool {
        let asked = self.slots.get(buf.assembly as usize).and_then(|s| s.asked.get(peer));
        asked.is_some_and(|asked| asked >> (buf.index() % woof::CHUNKS) & 1 != 0)
    }

    /// Whether a `have` of the group `key` was told to `peer`.
    pub(super) fn announced(&self, key: &Bytes32, peer: usize) -> bool {
        let told = self.find(key).and_then(|at| self.slots[at].announced.get(peer));
        told.is_some_and(|&told| told != 0)
    }

    /// The connection of `peer` closed: what is kept of it by assembly goes,
    /// as its id may be another's next.
    pub(super) fn peer_gone(&mut self, peer: usize) {
        for slot in &mut self.slots {
            if let Some(told) = slot.announced.get_mut(peer) {
                *told = 0;
            }
            if let Some(heard) = slot.heard.get_mut(peer) {
                *heard = (0, 0);
            }
            if let Some(asked) = slot.asked.get_mut(peer) {
                *asked = 0;
            }
            let Some(a) = &mut slot.assembly else {
                continue;
            };
            if let Some(word) = a.told.get_mut(peer / 64) {
                *word &= !(1 << (peer % 64));
            }
            if let Some(w) = a.woof.as_mut().filter(|w| w.supplier == Some(peer as u16)) {
                w.supplier = None;
            }
            if let Some(w) = a.woof.as_mut().filter(|w| w.alternate == Some(Some(peer as u16))) {
                w.alternate = Some(None);
            }
        }
    }

    /// The `SignedAggregateHeader` of the group `key`, as it came.
    pub(super) fn header_of(&self, key: &Bytes32) -> Option<&[u8]> {
        let a = self.assembly(self.find(key)?)?;
        Some(a.bytes(a.header_at(), a.woof.as_ref()?.header_len))
    }

    /// The header of the assembly `at` came from `peer`.
    pub(super) fn note_supplier(&mut self, at: usize, peer: usize) {
        if let Some(w) = self.assembly_mut(at).and_then(|a| a.woof.as_mut()) {
            w.supplier = Some(peer as u16);
        }
    }

    /// The peer the header of the group `key` came from, if still connected.
    pub(super) fn supplier(&self, key: &Bytes32) -> Option<usize> {
        let a = self.find(key).and_then(|at| self.assembly(at))?;
        a.woof.as_ref()?.supplier.map(usize::from)
    }

    /// Keeps `header`, which came from `peer` with a chunk that holds to the
    /// root, as the alternate of the assembly `at`: one, of the length of
    /// the header held and not its bytes, from a peer other than that one's,
    /// and `valid`, which is asked last.
    pub(super) fn note_alternate(
        &mut self,
        at: usize,
        peer: usize,
        header: &[u8],
        valid: impl FnOnce() -> bool,
    ) {
        let Some(a) = self.assembly_mut(at) else {
            return;
        };
        let (header_at, len) = (a.header_at(), header.len());
        let free = |w: &&Woof| {
            w.alternate.is_none() && w.header_len == len && w.supplier != Some(peer as u16)
        };
        if a.woof.as_ref().filter(free).is_none() || a.bytes(header_at, len) == header || !valid() {
            return;
        }
        a.bytes_mut(header_at + len, len).copy_from_slice(header);
        if let Some(w) = a.woof.as_mut() {
            w.alternate = Some(Some(peer as u16));
        }
    }

    /// The alternate header of the group `key` takes the place of its
    /// header, with the peer it came from. `false`: it has none.
    pub(super) fn promote_alternate(&mut self, key: &Bytes32) -> bool {
        let Some(a) = self.find(key).and_then(|at| self.assembly_mut(at)) else {
            return false;
        };
        let header_at = a.header_at();
        let Some((len, supplier)) =
            a.woof.as_mut().and_then(|w| Some((w.header_len, w.alternate.take()?)))
        else {
            return false;
        };
        a.bytes_mut(header_at, 2 * len).copy_within(len.., 0);
        if let Some(w) = a.woof.as_mut() {
            w.supplier = supplier;
        }
        true
    }

    /// Called after SEACAST has released the unadmitted group's pending chunks.
    pub(super) fn discard_woof_header(&mut self, key: &Bytes32) {
        if let Some(at) = self.find(key) {
            let slot = &mut self.slots[at];
            slot.assembly = None;
            slot.deferred.clear();
            slot.wire.iter_mut().for_each(|read| *read = None);
        }
    }

    pub(super) fn replace_woof_header(&mut self, at: usize, signed: &[u8]) -> Option<()> {
        let a = self.assembly_mut(at)?;
        let w = a.woof.as_mut()?;
        if w.header_len != signed.len() {
            return None;
        }
        (w.supplier, w.alternate) = (None, None);
        a.bytes_mut(a.header_at(), signed.len()).copy_from_slice(signed);
        Some(())
    }

    /// The header to send with the chunk `buf` to `peer`: that of an
    /// aggregate in EIP-8529's messages whose header the peer is not known
    /// to hold. The peer then is.
    pub(super) fn header_for(&mut self, buf: &Buf, peer: usize) -> Option<&[u8]> {
        let a = self.assembly_mut(buf.assembly as usize)?;
        let word = a.told.get_mut(peer / 64)?;
        let told = *word >> (peer % 64) & 1 == 1;
        *word |= 1 << (peer % 64);
        let len = a.woof.as_ref().filter(|_| !told)?.header_len;
        Some(a.bytes(a.header_at(), len))
    }

    /// Identity and length of the internal WOOF body.
    pub(super) fn woof_body(&self, buf: &Buf) -> Option<(AggregateId, usize)> {
        let a = self.assembly(buf.assembly as usize)?;
        let woof = a.woof.as_ref()?;
        Some((woof.id, 4 + woof.header_len + a.proof()?.map(<[u8]>::len).sum::<usize>()))
    }

    pub(super) fn write_woof_body(&self, buf: &Buf, out: &mut [u8]) -> Option<()> {
        let a = self.assembly(buf.assembly as usize)?;
        let len = a.woof.as_ref()?.header_len;
        out.get_mut(..4)?.copy_from_slice(&(len as u32).to_le_bytes());
        out.get_mut(4..4 + len)?.copy_from_slice(a.bytes(a.header_at(), len));
        let mut at = 4 + len;
        for part in a.proof()? {
            out.get_mut(at..at + part.len())?.copy_from_slice(part);
            at += part.len();
        }
        (at == out.len()).then_some(())
    }

    /// The layout of the frames of `buf`'s group.
    /// The group key of `buf`'s assembly.
    pub(super) fn key(&self, buf: &Buf) -> Option<Bytes32> {
        self.assembly(buf.assembly as usize).map(|a| a.key)
    }

    pub(super) fn layout(&self, buf: &Buf) -> Option<Layout> {
        self.assembly(buf.assembly as usize).map(|a| a.layout)
    }

    /// Whether `buf` is of a group that is not forwarded.
    pub(super) fn withheld(&self, buf: &Buf) -> bool {
        self.assembly(buf.assembly as usize).is_some_and(|a| a.held)
    }

    /// The pinned message of a live chunk.
    pub(super) fn wire(&mut self, buf: &Buf) -> &mut Option<AcquiredRead> {
        &mut self.slots[buf.assembly as usize].wire[buf.index()]
    }

    /// Whether the group `key` had an assembly that was freed lately.
    pub(super) fn ended(&self, key: &Bytes32) -> bool {
        self.freed.contains(key)
    }

    /// Frees the assemblies of the slots before `wall_slot`, the first whose
    /// groups are kept (`Host::first_kept`).
    pub(super) fn expire(&mut self, wall_slot: u64) {
        let (freed, freed_at) = (&mut self.freed, &mut self.freed_at);
        let mut released = false;
        for slot in &mut self.slots {
            if let Some(a) = slot.assembly.as_ref().filter(|a| a.slot < wall_slot) {
                freed[*freed_at] = a.key;
                *freed_at = (*freed_at + 1) % freed.len();
                // Not settled, level 2 never ended: too few chunks, no decode
                // asked for, or no verdict on the body. Either way the line
                // has the group's last counts, of the copies read after its
                // decode too.
                a.log(match a.settled {
                    true => "seacast group freed",
                    false => "seacast group freed undecoded",
                });
                slot.assembly = None;
                slot.deferred.clear();
                slot.wire.iter_mut().for_each(|read| *read = None);
                released = true;
            }
        }
        if released {
            self.producer.reclaim_space();
        }
    }

    fn leaf(&self, at: usize, index: usize) -> Option<Bytes32> {
        let a = self.assembly(at).filter(|a| index < a.n() && a.has(index))?;
        a.bytes(a.leaves_at() + index * 32, 32).try_into().ok()
    }

    /// Level 2 in place: every chunk not there is computed, and the tree over
    /// all of them has the committed root. `None`: the group is inconsistent.
    fn complete(&mut self, at: usize) -> Option<MerkleTree> {
        let a = self.slots.get_mut(at)?.assembly.as_mut()?;
        let (d, n, k, size) = (a.d, a.n(), a.d.k() as usize, a.size());
        let have = a.have;
        let leaves_at = a.leaves_at();
        // SAFETY: three disjoint ranges of the reservation.
        let total = usize::try_from(d.total_length).ok()?;
        let (data, parity, leaves) = unsafe {
            let base = a.base.as_ptr();
            (
                slice::from_raw_parts_mut(base, k * size),
                slice::from_raw_parts_mut(base.add(k * size), (n - k) * size),
                slice::from_raw_parts(base.add(leaves_at), n * 32),
            )
        };
        let (leaves, []) = leaves.as_chunks::<32>() else {
            return None;
        };
        let tree =
            complete_in_place(&d, data, parity, |i| have[i / 64] >> (i % 64) & 1 == 1, leaves)?;
        // The pad of the last data segment is zero whichever chunks it was
        // computed from (`seacast-lite.md` §3, level 2).
        data.get(total..)?.iter().all(|&b| b == 0).then_some(tree)
    }

    /// Level 2 of an aggregate in EIP-8529's messages, in place. Plain,
    /// every chunk is there with the length the proof's gives it. Coded,
    /// every chunk not there is computed, the tree over all of them has the
    /// committed root, and the data segments hold a proof. `None`: the group
    /// is inconsistent, or not whole.
    fn complete_woof(&mut self, at: usize) -> Option<ChunkTree> {
        let a = self.slots.get_mut(at)?.assembly.as_mut()?;
        let w = a.woof.as_ref()?;
        let (n, k, size, have) = (a.n(), w.chunking.k(), a.size(), a.have[0]);
        if w.chunking == Chunking::Plain {
            let total: usize = w.lens.iter().map(|&len| len as usize).sum();
            let whole =
                have == u64::MAX && (0..n).all(|i| w.lens[i] as usize == woof::plain_len(total, i));
            if !whole {
                return None;
            }
        } else {
            // SAFETY: two disjoint ranges of the reservation.
            let (data, parity) = unsafe {
                let base = a.base.as_ptr();
                (
                    slice::from_raw_parts_mut(base, k * size),
                    slice::from_raw_parts_mut(base.add(k * size), (n - k) * size),
                )
            };
            rs_complete_in_place(k, n, data, parity, |i| have >> i & 1 == 1)?;
            woof::coded_proof(data)?;
        }
        let leaves_at = a.leaves_at();
        let leaf = |i: usize| match have >> i & 1 == 1 {
            true => a.bytes(leaves_at + i * 32, 32).try_into().unwrap_or_default(),
            false => sha256(a.bytes(i * size, size)),
        };
        let tree = ChunkTree::of(&std::array::from_fn(leaf));
        (tree.root() == a.d.root).then_some(tree)
    }

    /// The segmented body of a complete assembly. Its `index` is the
    /// descriptor's `encoding`.
    fn body(&self, at: usize) -> Option<Buf> {
        let a = self.assembly(at)?;
        // An aggregate in EIP-8529's messages has no body in one place: it
        // is written where it goes (`write_woof_body`).
        let len = if a.woof.is_some() { 0 } else { a.d.total_length };
        Some(Buf {
            head: a.base,
            head_len: u32::try_from(len).ok()?,
            index: a.d.encoding as u16,
            assembly: at as u16,
            generation: self.slots[at].generation,
            ..Buf::EMPTY
        })
    }
}

/// The pool of the codec the store's codec is built over. That codec makes no
/// chunk: the store builds and rebuilds them in place.
pub(super) struct NoPool;

impl BufferPool<Buf> for NoPool {
    fn alloc_from_slice(&mut self, _data: &[u8]) -> Buf {
        Buf::EMPTY
    }
}

/// The payload's codec over the store. Level 1 is the binding's, run before a
/// chunk is stored; level 2 is the store's.
pub(super) struct StoreCodec {
    pub(super) inner: PayloadCodec<NoPool, Buf>,
    pub(super) store: Store,
    /// The type of the topic's groups, as `inner` has it.
    pub(super) object_type: TypeId,
    /// The type's bodies are aggregates in EIP-8529's messages, cut so.
    pub(super) woof: Option<Chunking>,
}

impl StoreCodec {
    /// The chunk at `index` of the assembly `at`, as the node holds it.
    pub(super) fn chunk_msg(
        &self,
        at: usize,
        index: usize,
        leaf: Bytes32,
    ) -> Option<ChunkMsg<Buf>> {
        let a = self.store.assembly(at)?;
        Some(ChunkMsg {
            group: topic_group(self.object_type, a.key),
            index: index as u32,
            cached_id: *self.store.id(at, index),
            frame: self.store.chunk(at, index)?,
            memo: leaf,
            wire_len: 0,
        })
    }

    /// Every chunk of the complete assembly of `key`, as level 2 left them.
    pub(super) fn chunks(&self, key: &Bytes32, out: &mut PreallocVec<ChunkMsg<Buf>>) -> Option<()> {
        let at = self.store.find(key)?;
        for index in 0..self.store.descriptor(at)?.n() as usize {
            out.push(self.chunk_msg(at, index, self.store.leaf(at, index)?)?);
        }
        Some(())
    }
}

impl StoreCodec {
    /// Level 2 of the assembly `at`, of an aggregate in EIP-8529's
    /// messages: a chunk computed gets its frame's head and its id.
    fn decode_woof(
        &mut self,
        at: usize,
        group: &GroupId,
        out_rebuilt: &mut PreallocVec<ChunkMsg<Buf>>,
    ) -> Option<Buf> {
        let had = self.store.assembly(at)?.have[0];
        let tree = self.store.complete_woof(at)?;
        for index in 0..woof::CHUNKS {
            if had >> index & 1 == 0 {
                let head = tree.head(index);
                let slot = &mut self.store.slots[at];
                let a = slot.assembly.as_mut()?;
                let (size, heads_at, leaves_at) = (a.size(), a.heads_at(), a.leaves_at());
                slot.ids[index] =
                    self.inner.chunk_id(group, index as u32, &head, a.bytes(index * size, size));
                a.bytes_mut(heads_at + index * head.len(), head.len()).copy_from_slice(&head);
                a.bytes_mut(leaves_at + index * 32, 32).copy_from_slice(&tree.leaf(index));
                a.have[0] |= 1 << index;
            }
            out_rebuilt.push(self.chunk_msg(at, index, tree.leaf(index))?);
        }
        self.store.body(at)
    }
}

impl TypeCodec<Buf> for StoreCodec {
    fn shape(&self, chunk: &ChunkMsg<Buf>) -> Option<Shape> {
        match self.woof {
            Some(chunking) => Some(Shape { n: woof::CHUNKS as u32, k: chunking.k() as u32 }),
            None => self.inner.shape(chunk),
        }
    }

    /// A `ProofChunk` was read and proved before it was stored.
    fn check(&self, chunk: &ChunkMsg<Buf>) -> bool {
        match self.woof {
            Some(_) => chunk.frame.as_bytes().first().is_some_and(|&i| i as u32 == chunk.index),
            None => self.inner.check(chunk),
        }
    }

    /// A chunk is stored once its proof holds.
    fn check_proof(&mut self, _chunk: &ChunkMsg<Buf>) -> ValidationResult {
        ValidationResult::Accept
    }

    /// An aggregate in EIP-8529's messages has its header's root as its key.
    fn header_id(&self, chunk: &ChunkMsg<Buf>) -> Bytes32 {
        match self.woof {
            Some(_) => chunk.group.key,
            None => self.inner.header_id(chunk),
        }
    }

    fn context<'a>(&self, chunk: &'a ChunkMsg<Buf>) -> &'a [u8] {
        match self.woof {
            Some(_) => &[],
            None => self.inner.context(chunk),
        }
    }

    /// The object returned is the segmented body, as it lies in the assembly.
    fn decode(
        &mut self,
        group: &GroupId,
        _available: &[ChunkMsg<Buf>],
        _shape: &Shape,
        out_rebuilt: &mut PreallocVec<ChunkMsg<Buf>>,
    ) -> Option<Buf> {
        let at = self.store.find(&group.key)?;
        if self.woof.is_some() {
            return self.decode_woof(at, group, out_rebuilt);
        }
        let (d, had, key, context, layout) = {
            let a = self.store.assembly(at)?;
            (a.d, a.have, a.key, a.context, a.layout)
        };
        let context = &context[..layout.context_len()];
        let tree = self.store.complete(at)?;
        for index in 0..d.n() as usize {
            if had[index / 64] >> (index % 64) & 1 == 0 {
                let head = layout.build(context, &key, &d, index as u32, &tree.proof(index), &[]);
                let (data, len) = {
                    let a = self.store.assembly(at)?;
                    (a.at(index * a.size()), a.data_len(index))
                };
                // SAFETY: the segment just computed, within the reservation.
                let data = unsafe { slice::from_raw_parts(data.as_ptr(), len) };
                let id = self.inner.chunk_id(group, index as u32, &head, data);
                // The head is all that is written: the data is in its place.
                let slot = &mut self.store.slots[at];
                let a = slot.assembly.as_mut()?;
                let (heads_at, leaves_at) = (a.heads_at(), a.leaves_at());
                a.bytes_mut(heads_at + index * head.len(), head.len()).copy_from_slice(&head);
                a.bytes_mut(leaves_at + index * 32, 32).copy_from_slice(&tree.leaf(index));
                a.have[index / 64] |= 1 << (index % 64);
                slot.ids[index] = id;
            }
            out_rebuilt.push(self.chunk_msg(at, index, tree.leaf(index))?);
        }
        self.store.body(at)
    }

    fn wire_size(&self, chunk: &ChunkMsg<Buf>, first_of_group: bool) -> usize {
        match self.woof {
            Some(_) => seacast_codec::chunk_wire_size(chunk),
            None => self.inner.wire_size(chunk, first_of_group),
        }
    }
}
