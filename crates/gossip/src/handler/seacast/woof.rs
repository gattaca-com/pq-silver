//! An aggregate in the messages of EIP-8529: its `AggregateID`, its
//! `SignedAggregateHeader`, a chunk of its proof as an `AggregatePiece`, and
//! the tree a chunk's branch is of. The HAVE and the WANT are the binding's
//! (`seacast-woof`).
//!
//! A chunk's frame, as the store and the node hold it, is its `ProofChunk`:
//!
//! ```text
//!   index    uint8
//!   offset   uint32, = 197
//!   branch   6 hashes, the leaf's sibling first
//!   chunk    the rest
//! ```
//!
//! Plain, the chunks are the EIP's: the proof in 64 slices, the last with
//! bytes shorter and those after it empty. Coded, they are 32 segments of
//! `length (uint32) | proof`, the last padded with zeros, and 32 of
//! Reed-Solomon parity, all one length: any 32 give the proof. The messages
//! are the same; the EIP has no coding.

use seacast_codec::{Sha256, rs_parity_rows, sha256};
use seacast_core::Bytes32;
use silver_common::{
    merkle::{merkleize, uint64_chunk},
    ssz_view::{
        AttestationPqView, MAX_STARK_PROOF_SIZE, SIGNED_AGG_HEADER_PQ_MAX, SIGNED_PQ_FIXED,
        SignedAggregateAndProofPqView, SignedAggregateHeaderPqView, XMSS_SIGNATURE_SIZE,
    },
};

pub(super) const CHUNKS: usize = 64;
/// `MIN_ATTESTATION_INCLUSION_DELAY_PQ`: an aggregate is tracked through the
/// slot of the first block that can include it.
pub(super) const TRACKED_SLOTS: u64 = 2;
const DEPTH: usize = 6;
/// The data segments of a coded aggregate.
const CODED_K: usize = CHUNKS / 2;
/// `MAX_SIGNED_AGGREGATE_HEADER_SIZE`.
pub(super) const MAX_HEADER: usize = SIGNED_AGG_HEADER_PQ_MAX;
pub(super) const ID_BYTES: usize = 8 + 8 + 32;
const BRANCH_BYTES: usize = 32 * DEPTH;
/// The fixed part of `ProofChunk`: a frame's head.
pub(super) const HEAD_BYTES: usize = 1 + 4 + BRANCH_BYTES;
/// The fixed part of `AggregatePiece`: the offsets of its two fields.
const PIECE_FIXED: usize = 4 + 4;
/// The fixed part of `AggregateHeader`: aggregator index, the offset of
/// `aggregate`, `proof_chunks_root`.
const HEADER_FIXED: usize = 8 + 4 + 32;
/// The fixed part of `AggregateAndProof`: aggregator index, two offsets.
const MESSAGE_FIXED: usize = 8 + 4 + 4;

/// How a proof is cut into its 64 chunks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chunking {
    /// The EIP's: every chunk is needed.
    Plain,
    /// Reed-Solomon at rate 1/2.
    Coded,
}

impl Chunking {
    pub(super) const fn k(self) -> usize {
        match self {
            Self::Plain => CHUNKS,
            Self::Coded => CODED_K,
        }
    }

    /// A chunk at its longest.
    pub(super) const fn max_chunk(self) -> usize {
        match self {
            Self::Plain => MAX_STARK_PROOF_SIZE / CHUNKS,
            Self::Coded => coded_size(MAX_STARK_PROOF_SIZE),
        }
    }

    /// `max_piece_length`.
    pub(super) const fn max_piece(self) -> usize {
        PIECE_FIXED + 4 + MAX_HEADER + HEAD_BYTES + self.max_chunk()
    }
}

/// The length of a coded proof's segments.
pub(super) const fn coded_size(proof: usize) -> usize {
    (4 + proof).div_ceil(CODED_K)
}

/// The length `compute_proof_chunks` gives chunk `index` of a proof of
/// `total` bytes.
pub(super) const fn plain_len(total: usize, index: usize) -> usize {
    let size = total.div_ceil(CHUNKS);
    let start = index * size;
    if start >= total {
        0
    } else if total - start < size {
        total - start
    } else {
        size
    }
}

/// Chunk `index` of `proof`, plain.
pub(super) fn plain_chunk(proof: &[u8], index: usize) -> &[u8] {
    let start = (index * proof.len().div_ceil(CHUNKS)).min(proof.len());
    &proof[start..start + plain_len(proof.len(), index)]
}

/// The 64 segments of `proof`, coded, end to end: `out` is cleared first.
pub(super) fn coded_segments(proof: &[u8], out: &mut Vec<u8>) {
    let size = coded_size(proof.len());
    out.clear();
    out.extend_from_slice(&(proof.len() as u32).to_le_bytes());
    out.extend_from_slice(proof);
    out.resize(CHUNKS * size, 0);
    let (data, parity) = out.split_at_mut(CODED_K * size);
    let srcs: Vec<&[u8]> = data.chunks_exact(size).collect();
    let rows: Vec<usize> = (CODED_K..CHUNKS).collect();
    let mut dsts: Vec<&mut [u8]> = parity.chunks_exact_mut(size).collect();
    rs_parity_rows(&srcs, CHUNKS, &rows, &mut dsts);
}

/// The proof in the data segments of a coded aggregate. `None`: the length
/// they open with is not one that gives segments of theirs, or the pad is
/// not zero.
pub(super) fn coded_proof(data: &[u8]) -> Option<&[u8]> {
    let len = u32::from_le_bytes(data.get(..4)?.try_into().ok()?) as usize;
    let size = data.len() / CODED_K;
    if len > MAX_STARK_PROOF_SIZE || coded_size(len) != size {
        return None;
    }
    let (proof, pad) = data[4..].split_at_checked(len)?;
    pad.iter().all(|&b| b == 0).then_some(proof)
}

fn pair(left: &[u8], right: &[u8]) -> Bytes32 {
    let mut h = Sha256::new();
    h.update(left);
    h.update(right);
    h.finalize()
}

/// The tree over an aggregate's chunks: node 1 is `proof_chunks_root`, node
/// `64 + i` the SHA-256 of chunk `i` (`hash_tree_root` of a `Vector[Bytes32,
/// 64]`).
pub(super) struct ChunkTree {
    nodes: [Bytes32; 2 * CHUNKS],
}

impl ChunkTree {
    pub(super) fn of(leaves: &[Bytes32; CHUNKS]) -> Self {
        let mut nodes = [[0u8; 32]; 2 * CHUNKS];
        nodes[CHUNKS..].copy_from_slice(leaves);
        for i in (1..CHUNKS).rev() {
            nodes[i] = pair(&nodes[2 * i], &nodes[2 * i + 1]);
        }
        Self { nodes }
    }

    pub(super) fn root(&self) -> Bytes32 {
        self.nodes[1]
    }

    pub(super) fn leaf(&self, index: usize) -> Bytes32 {
        self.nodes[CHUNKS + index]
    }

    /// The head of chunk `index`'s frame: its index, the offset of its
    /// bytes, and its `chunk_inclusion_proof`.
    pub(super) fn head(&self, index: usize) -> [u8; HEAD_BYTES] {
        let mut out = [0u8; HEAD_BYTES];
        out[0] = index as u8;
        out[1..5].copy_from_slice(&(HEAD_BYTES as u32).to_le_bytes());
        let mut at = CHUNKS + index;
        for sibling in out[5..].as_chunks_mut::<32>().0 {
            *sibling = self.nodes[at ^ 1];
            at >>= 1;
        }
        out
    }
}

/// A `ProofChunk` read.
pub(super) struct ProofChunk<'a> {
    pub(super) index: usize,
    /// The frame's head, which the branch is in.
    pub(super) head: &'a [u8; HEAD_BYTES],
    pub(super) chunk: &'a [u8],
}

impl ProofChunk<'_> {
    /// `verify_proof_chunk_inclusion_proof`: the hash of the chunk, if its
    /// branch leads from it to `root`.
    pub(super) fn leaf(&self, root: &Bytes32) -> Option<Bytes32> {
        let leaf = sha256(self.chunk);
        let mut value = leaf;
        for (level, sibling) in self.head[5..].as_chunks::<32>().0.iter().enumerate() {
            value = match self.index >> level & 1 {
                0 => pair(&value, sibling),
                _ => pair(sibling, &value),
            };
        }
        (value == *root).then_some(leaf)
    }
}

fn u32_at(bytes: &[u8], at: usize) -> Option<usize> {
    let b: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(b) as usize)
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    let b: [u8; 8] = bytes.get(at..at + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(b))
}

/// Reads an `AggregatePiece`: the `SignedAggregateHeader` its sender added,
/// or nothing, and its `ProofChunk`. `None`: malformed, a header list of
/// more than one, or a chunk over `max_chunk`.
pub(super) fn read_piece(bytes: &[u8], max_chunk: usize) -> Option<(&[u8], ProofChunk<'_>)> {
    let (list_at, chunk_at) = (u32_at(bytes, 0)?, u32_at(bytes, 4)?);
    if list_at != PIECE_FIXED {
        return None;
    }
    let header = match bytes.get(list_at..chunk_at)? {
        [] => &[][..],
        // A list of one element of variable size: its offset, then it.
        [4, 0, 0, 0, header @ ..] if !header.is_empty() && header.len() <= MAX_HEADER => header,
        _ => return None,
    };
    let (head, chunk) = bytes[chunk_at..].split_first_chunk::<HEAD_BYTES>()?;
    let index = head[0] as usize;
    if u32_at(head, 1) != Some(HEAD_BYTES) || chunk.len() > max_chunk || index >= CHUNKS {
        return None;
    }
    Some((header, ProofChunk { index, head, chunk }))
}

/// Appends the `AggregatePiece` of a chunk, its frame's `head` and its
/// bytes, with `header` if it is not empty.
pub(super) fn write_piece(header: &[u8], head: &[u8], chunk: &[u8], out: &mut Vec<u8>) {
    let list = if header.is_empty() { 0 } else { 4 + header.len() };
    out.extend_from_slice(&(PIECE_FIXED as u32).to_le_bytes());
    out.extend_from_slice(&((PIECE_FIXED + list) as u32).to_le_bytes());
    if !header.is_empty() {
        out.extend_from_slice(&4u32.to_le_bytes());
        out.extend_from_slice(header);
    }
    out.extend_from_slice(head);
    out.extend_from_slice(chunk);
}

/// `AggregateID`, a message's `objectID`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct AggregateId {
    pub(super) slot: u64,
    pub(super) aggregator_index: u64,
    /// `hash_tree_root` of the `AggregateHeader`: the group's key.
    pub(super) header_root: Bytes32,
}

/// As the `woof` log target names it: `slot/aggregator_index/root`, the root
/// by its first 8 bytes, which is a group's name in the other logs.
impl std::fmt::Display for AggregateId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let root = u64::from_be_bytes(self.header_root[..8].try_into().unwrap_or_default());
        write!(f, "{}/{}/{root:016x}", self.slot, self.aggregator_index)
    }
}

impl AggregateId {
    pub(super) fn to_bytes(self) -> [u8; ID_BYTES] {
        let mut out = [0u8; ID_BYTES];
        out[..8].copy_from_slice(&self.slot.to_le_bytes());
        out[8..16].copy_from_slice(&self.aggregator_index.to_le_bytes());
        out[16..].copy_from_slice(&self.header_root);
        out
    }

    pub(super) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; ID_BYTES] = bytes.try_into().ok()?;
        Some(Self {
            slot: u64_at(bytes, 0)?,
            aggregator_index: u64_at(bytes, 8)?,
            header_root: bytes[16..].try_into().ok()?,
        })
    }
}

/// A `SignedAggregateHeader` read.
pub(super) struct Header<'a> {
    pub(super) signature: &'a [u8; XMSS_SIGNATURE_SIZE],
    pub(super) aggregator_index: u64,
    pub(super) proof_chunks_root: Bytes32,
    /// The SSZ of the `Attestation`, canonical.
    pub(super) aggregate: &'a [u8],
}

impl<'a> Header<'a> {
    /// Reads the SSZ of a `SignedAggregateHeader`. Its signature is not
    /// verified.
    pub(super) fn read(bytes: &'a [u8]) -> Option<Self> {
        use SignedAggregateHeaderPqView as View;
        View::check_size(bytes).then(|| Self {
            signature: View::signature(bytes),
            aggregator_index: View::aggregator_index(bytes),
            proof_chunks_root: *View::proof_chunks_root(bytes),
            aggregate: View::aggregate(bytes),
        })
    }

    /// The header's `AggregateID`: the slot its attestation is of, its
    /// aggregator, and the root of its `AggregateHeader`.
    pub(super) fn id(&self) -> AggregateId {
        AggregateId {
            slot: AttestationPqView::data(self.aggregate).slot(),
            aggregator_index: self.aggregator_index,
            header_root: merkleize(&[
                uint64_chunk(self.aggregator_index),
                AttestationPqView::hash_tree_root(self.aggregate),
                self.proof_chunks_root,
            ]),
        }
    }

    /// The length of the `SignedAggregateAndProof` of this header and a
    /// proof of `proof` bytes.
    pub(super) fn whole_len(&self, proof: usize) -> usize {
        SIGNED_PQ_FIXED + MESSAGE_FIXED + self.aggregate.len() + proof
    }

    /// Writes the `SignedAggregateAndProof` of this header up to its proof,
    /// which is the rest of `out`, and returns where the proof starts.
    pub(super) fn write_whole(&self, out: &mut [u8]) -> usize {
        let proof_at = MESSAGE_FIXED + self.aggregate.len();
        out[..4].copy_from_slice(&(SIGNED_PQ_FIXED as u32).to_le_bytes());
        out[4..SIGNED_PQ_FIXED].copy_from_slice(self.signature);
        let message = &mut out[SIGNED_PQ_FIXED..];
        message[..8].copy_from_slice(&self.aggregator_index.to_le_bytes());
        message[8..12].copy_from_slice(&(MESSAGE_FIXED as u32).to_le_bytes());
        message[12..16].copy_from_slice(&(proof_at as u32).to_le_bytes());
        message[MESSAGE_FIXED..proof_at].copy_from_slice(self.aggregate);
        SIGNED_PQ_FIXED + proof_at
    }
}

/// Appends the `SignedAggregateHeader` of the `SignedAggregateAndProof`
/// `ssz`, whose chunks have the root `root`. The signature is the
/// aggregate's own, over its `AggregateAndProof`: the EIP's is over the
/// `AggregateHeader`, which no tile signs yet.
pub(super) fn write_header(ssz: &[u8], root: &Bytes32, out: &mut Vec<u8>) {
    out.extend_from_slice(&(SIGNED_PQ_FIXED as u32).to_le_bytes());
    out.extend_from_slice(SignedAggregateAndProofPqView::signature(ssz));
    out.extend_from_slice(&SignedAggregateAndProofPqView::aggregator_index(ssz).to_le_bytes());
    out.extend_from_slice(&(HEADER_FIXED as u32).to_le_bytes());
    out.extend_from_slice(root);
    out.extend_from_slice(SignedAggregateAndProofPqView::aggregate(ssz));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 + i / 251) as u8).collect()
    }

    fn plain_tree(proof: &[u8]) -> ChunkTree {
        ChunkTree::of(&std::array::from_fn(|i| sha256(plain_chunk(proof, i))))
    }

    /// The EIP's sizes: an id of 48 bytes, a chunk of at most 16 384, a piece
    /// of at most 23 276.
    #[test]
    fn the_sizes_are_the_eips() {
        assert_eq!(ID_BYTES, 48);
        assert_eq!(Chunking::Plain.max_chunk(), 16_384);
        assert_eq!(Chunking::Plain.max_piece(), 23_276);
        assert_eq!((Chunking::Plain.k(), Chunking::Coded.k()), (64, 32));
    }

    /// The chunks are `ceil(len / 64)` bytes until the proof ends, then
    /// empty, and together they are the proof.
    #[test]
    fn plain_chunks_cover_the_proof() {
        for len in [0, 1, 63, 64, 65, 100, 4096, 300_000, 1 << 20] {
            let proof = bytes(len);
            let joined: Vec<u8> =
                (0..CHUNKS).flat_map(|i| plain_chunk(&proof, i)).copied().collect();
            assert_eq!(joined, proof);
            assert!((0..CHUNKS).all(|i| plain_chunk(&proof, i).len() == plain_len(len, i)));
        }
        assert_eq!((plain_len(100, 49), plain_len(100, 50)), (2, 0));
        assert_eq!((plain_len(65, 31), plain_len(65, 32), plain_len(65, 33)), (2, 1, 0));
    }

    /// The root against values computed apart from this code (Python's
    /// `hashlib`, pairwise over the 64 leaves).
    #[test]
    fn the_root_is_the_hash_tree_root_of_the_leaves() {
        for (len, root) in [
            (0, "35603b6278eb5d320c99eeb68354d448493e1ab9857cb0bddb9f7fa72250a3a8"),
            (100, "fec91ff59477649fd439113123869b5b1e52d3f54dcfd5a068f01eb6123fae15"),
            (300_000, "608e7c9fcc32203e8be37d3a0b185f69f08c3a1c0fe6f895f4564c1f0396c071"),
        ] {
            assert_eq!(hex::encode(plain_tree(&bytes(len)).root()), root);
        }
    }

    /// A chunk in a piece, with and without a header, reads back, and its
    /// branch leads to the root; another index, chunk or root does not.
    #[test]
    fn a_piece_to_the_byte_and_its_branch() {
        let proof = bytes(5000);
        let tree = plain_tree(&proof);
        let (head, chunk) = (tree.head(9), plain_chunk(&proof, 9));
        let mut piece = Vec::new();
        write_piece(&[], &head, chunk, &mut piece);
        assert_eq!(&piece[..13], &[8, 0, 0, 0, 8, 0, 0, 0, 9, 197, 0, 0, 0]);
        assert_eq!(&piece[8 + HEAD_BYTES..], chunk);
        let (header, read) = read_piece(&piece, 16_384).unwrap();
        assert!(header.is_empty());
        assert_eq!((read.index, read.head, read.chunk), (9, &head, chunk));
        assert_eq!(read.leaf(&tree.root()), Some(tree.leaf(9)));
        assert_eq!(read.leaf(&[0; 32]), None);
        assert!(ProofChunk { index: 8, ..read }.leaf(&tree.root()).is_none());
        assert!(ProofChunk { chunk: &chunk[1..], ..read }.leaf(&tree.root()).is_none());
        assert!(read_piece(&piece, chunk.len() - 1).is_none());
        assert!(read_piece(&piece[..piece.len() - chunk.len() - 1], 16_384).is_none());

        piece.clear();
        write_piece(b"header", &head, chunk, &mut piece);
        assert_eq!(&piece[..12], &[8, 0, 0, 0, 18, 0, 0, 0, 4, 0, 0, 0]);
        assert_eq!(read_piece(&piece, 16_384).unwrap().0, b"header");
        // A list of two elements opens with the offset 8.
        piece[8] = 8;
        assert!(read_piece(&piece, 16_384).is_none());
    }

    /// Any 32 of a coded proof's 64 segments give the proof.
    #[test]
    fn a_coded_proof_is_rebuilt_from_half() {
        for len in [0, 1, 28, 29, 5000, 300_000] {
            let proof = bytes(len);
            let mut segments = Vec::new();
            coded_segments(&proof, &mut segments);
            let size = coded_size(len);
            assert_eq!(segments.len(), CHUNKS * size);
            let (data, parity) = segments.split_at_mut(CODED_K * size);
            assert_eq!(coded_proof(data), Some(&proof[..]));
            // The even data segments are lost.
            let have = |i: usize| i >= CODED_K || i % 2 == 1;
            for lost in data.chunks_exact_mut(size).step_by(2) {
                lost.fill(0xee);
            }
            seacast_codec::rs_complete_in_place(CODED_K, CHUNKS, data, parity, have).unwrap();
            assert_eq!(coded_proof(data), Some(&proof[..]));
        }
        // A length that is not the segments', and a pad that is not zero.
        let mut segments = Vec::new();
        coded_segments(&bytes(100), &mut segments);
        let data = &mut segments[..CODED_K * coded_size(100)];
        data[data.len() - 1] = 1;
        assert_eq!(coded_proof(data), None);
        data[0] = 0;
        assert_eq!(coded_proof(data), None);
    }
}
