//! The legacy XMSS signature authenticates the SSZ ByteList root of the proof.
//! An offer carries a signed header with its proof length and unmixed tree
//! root. A piece carries its index, six subtree siblings, and the proof bytes.
use buffa::{
    bytes::BufMut,
    encoding::{Tag, WireType, encode_varint, varint_len},
    types::{encode_bytes, encode_string, string_encoded_len},
};
use silver_common::{
    GossipDomain, GossipTopic, MessageId, Nanos, P2pStreamId, TCacheProducer, TCacheRead,
    TProducer,
    merkle::{B256, bitlist_len, hash_concat, merkleize_bytes, mix_in_length},
    ssz_hash_pq::hash_tree_root_aggregate_and_proof_with_proof_root,
    ssz_view::{
        AGGREGATE_AND_PROOF_PQ_FIXED, AGGREGATE_HEADER_PQ_FIXED, AttestationPqView,
        MAX_STARK_PROOF_SIZE, SIGNED_AGG_HEADER_PQ_MAX, SIGNED_PQ_FIXED,
        SignedAggregateAndProofPqView as Full, SignedAggregateHeaderPqView as SignedHeader,
    },
};

pub const AGGREGATE_PIECE_BYTES: usize = 16 * 1024;
const PARTS: usize = MAX_STARK_PROOF_SIZE / AGGREGATE_PIECE_BYTES;
const DEPTH: usize = PARTS.ilog2() as usize;
const HEADER_TAG: u8 = u8::MAX;
const PIECE_FIXED: usize = 1 + DEPTH * 32;
const HEADER_FIXED: usize = 1 + 4 + 32;
const MAX_HEADER_BYTES: usize = HEADER_FIXED + SIGNED_AGG_HEADER_PQ_MAX;
pub(crate) const MAX_PARTIAL_BYTES: usize =
    if MAX_HEADER_BYTES > PIECE_FIXED + AGGREGATE_PIECE_BYTES {
        MAX_HEADER_BYTES
    } else {
        PIECE_FIXED + AGGREGATE_PIECE_BYTES
    };
const GROUP_BYTES: usize = 1 + 8 + 32;
const VERSION: u8 = 1;
pub const AGGREGATE_TOPIC: GossipTopic = GossipTopic::BeaconAggregateAndProof;
const _: () = assert!(PARTS == u64::BITS as usize && MAX_STARK_PROOF_SIZE.is_power_of_two());

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct AggregateGroup {
    pub slot: u64,
    pub root: B256,
}

impl AggregateGroup {
    pub(crate) fn read(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; GROUP_BYTES] = bytes.try_into().ok()?;
        (bytes[0] == VERSION).then(|| Self {
            slot: u64::from_le_bytes(bytes[1..9].try_into().unwrap()),
            root: bytes[9..].try_into().unwrap(),
        })
    }

    fn bytes(self) -> [u8; GROUP_BYTES] {
        let mut bytes = [VERSION; GROUP_BYTES];
        bytes[1..9].copy_from_slice(&self.slot.to_le_bytes());
        bytes[9..].copy_from_slice(&self.root);
        bytes
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AggregateParts {
    pub have: u64,
    pub want: u64,
    pub full: Option<MessageId>,
}

impl AggregateParts {
    pub(crate) fn read(bytes: &[u8]) -> Option<Self> {
        let (masks, id) = bytes.split_first_chunk::<16>()?;
        let have = u64::from_le_bytes(masks[..8].try_into().unwrap());
        let want = u64::from_le_bytes(masks[8..].try_into().unwrap());
        let full = if id.is_empty() { None } else { Some(MessageId { id: id.try_into().ok()? }) };
        (have & want == 0).then_some(Self { have, want, full })
    }
}

pub struct PartialAggregateReceived {
    pub stream_id: P2pStreamId,
    pub received: Nanos,
    pub domain: GossipDomain,
    pub group: AggregateGroup,
    pub parts: Option<AggregateParts>,
    pub piece: Option<TCacheRead>,
}

pub struct AggregateHeader<'a> {
    pub signed: &'a [u8],
    pub proof_len: usize,
    proof_root: B256,
}

impl<'a> AggregateHeader<'a> {
    pub fn read(bytes: &'a [u8], group: AggregateGroup) -> Option<Self> {
        let (fixed, signed) = bytes.split_first_chunk::<HEADER_FIXED>()?;
        let proof_len = u32::from_le_bytes(fixed[1..5].try_into().unwrap()) as usize;
        let proof_root = fixed[5..].try_into().unwrap();
        if fixed[0] != HEADER_TAG ||
            !(1..=MAX_STARK_PROOF_SIZE).contains(&proof_len) ||
            !SignedHeader::check_size(signed)
        {
            return None;
        }
        let aggregate = SignedHeader::aggregate(signed);
        let mixed = mix_in_length(&proof_root, proof_len);
        if group.slot != AttestationPqView::data(aggregate).slot() ||
            mixed != *SignedHeader::proof_chunks_root(signed) ||
            group.root !=
                hash_tree_root_aggregate_and_proof_with_proof_root(
                    SignedHeader::aggregator_index(signed),
                    aggregate,
                    &mixed,
                )
        {
            return None;
        }
        Some(Self { signed, proof_len, proof_root })
    }

    pub fn all(&self) -> u64 {
        u64::MAX >> (PARTS - self.proof_len.div_ceil(AGGREGATE_PIECE_BYTES))
    }

    pub fn assemble(&self, proof: &[u8]) -> Vec<u8> {
        debug_assert_eq!(proof.len(), self.proof_len);
        let aggregate = SignedHeader::aggregate(self.signed);
        let mut full = Vec::with_capacity(
            SIGNED_PQ_FIXED + AGGREGATE_AND_PROOF_PQ_FIXED + aggregate.len() + proof.len(),
        );
        full.extend_from_slice(&self.signed[..SIGNED_PQ_FIXED + 8]);
        full.extend_from_slice(&(AGGREGATE_AND_PROOF_PQ_FIXED as u32).to_le_bytes());
        full.extend_from_slice(
            &((AGGREGATE_AND_PROOF_PQ_FIXED + aggregate.len()) as u32).to_le_bytes(),
        );
        full.extend_from_slice(aggregate);
        full.extend_from_slice(proof);
        full
    }
}

pub struct AggregatePiece<'a> {
    pub index: usize,
    pub data: &'a [u8],
    branch: &'a [B256; DEPTH],
}

impl<'a> AggregatePiece<'a> {
    pub fn read(bytes: &'a [u8]) -> Option<Self> {
        let (fixed, data) = bytes.split_first_chunk::<PIECE_FIXED>()?;
        let index = fixed[0] as usize;
        if index >= PARTS || data.is_empty() || data.len() > AGGREGATE_PIECE_BYTES {
            return None;
        }
        Some(Self { index, data, branch: fixed[1..].as_chunks::<32>().0.try_into().unwrap() })
    }

    pub fn verify(&self, header: &AggregateHeader<'_>) -> bool {
        let start = self.index * AGGREGATE_PIECE_BYTES;
        let len = header.proof_len.saturating_sub(start).min(AGGREGATE_PIECE_BYTES);
        if len != self.data.len() {
            return false;
        }
        let mut node = merkleize_bytes(self.data, AGGREGATE_PIECE_BYTES / 32);
        for (depth, sibling) in self.branch.iter().enumerate() {
            node = if self.index & (1 << depth) == 0 {
                hash_concat(&node, sibling)
            } else {
                hash_concat(sibling, &node)
            };
        }
        node == header.proof_root
    }
}

pub struct AggregatePartsSource {
    pub group: AggregateGroup,
    header: Vec<u8>,
    proof: Vec<u8>,
    tree: [B256; 2 * PARTS],
}

impl AggregatePartsSource {
    pub fn new(full: &[u8]) -> Option<Self> {
        if !Full::check_size(full) || Full::proof(full).is_empty() {
            return None;
        }
        let proof = Full::proof(full);
        let aggregate = Full::aggregate(full);
        let mut tree = [[0; 32]; 2 * PARTS];
        let mut pieces = proof.chunks(AGGREGATE_PIECE_BYTES);
        for leaf in &mut tree[PARTS..] {
            *leaf = merkleize_bytes(pieces.next().unwrap_or_default(), AGGREGATE_PIECE_BYTES / 32);
        }
        for i in (1..PARTS).rev() {
            tree[i] = hash_concat(&tree[i * 2], &tree[i * 2 + 1]);
        }
        let mixed = mix_in_length(&tree[1], proof.len());
        let root = hash_tree_root_aggregate_and_proof_with_proof_root(
            Full::aggregator_index(full),
            aggregate,
            &mixed,
        );
        let group = AggregateGroup { slot: Full::agg_data(full).slot(), root };
        let mut header = Vec::with_capacity(
            HEADER_FIXED + SIGNED_PQ_FIXED + AGGREGATE_HEADER_PQ_FIXED + aggregate.len(),
        );
        header.push(HEADER_TAG);
        header.extend_from_slice(&(proof.len() as u32).to_le_bytes());
        header.extend_from_slice(&tree[1]);
        header.extend_from_slice(&full[..SIGNED_PQ_FIXED + 8]);
        header.extend_from_slice(&(AGGREGATE_HEADER_PQ_FIXED as u32).to_le_bytes());
        header.extend_from_slice(&mixed);
        header.extend_from_slice(aggregate);
        Some(Self { group, header, proof: proof.to_vec(), tree })
    }

    pub fn all(&self) -> u64 {
        u64::MAX >> (PARTS - self.proof.len().div_ceil(AGGREGATE_PIECE_BYTES))
    }

    pub fn header(&self) -> &[u8] {
        &self.header
    }

    pub fn covers(&self, offered: &AggregateHeader<'_>) -> bool {
        let held = SignedHeader::aggregate(&self.header[HEADER_FIXED..]);
        let offered = SignedHeader::aggregate(offered.signed);
        let held_bits = AttestationPqView::aggregation_bits(held);
        let offered_bits = AttestationPqView::aggregation_bits(offered);
        AttestationPqView::committee_bits(held) == AttestationPqView::committee_bits(offered) &&
            AttestationPqView::data(held).as_bytes() ==
                AttestationPqView::data(offered).as_bytes() &&
            bitlist_len(held_bits) == bitlist_len(offered_bits) &&
            offered_bits.iter().zip(held_bits).all(|(offered, held)| offered & !held == 0)
    }

    pub fn piece(&self, index: usize) -> Vec<u8> {
        let start = index * AGGREGATE_PIECE_BYTES;
        let data = &self.proof[start..(start + AGGREGATE_PIECE_BYTES).min(self.proof.len())];
        let mut piece = Vec::with_capacity(PIECE_FIXED + data.len());
        piece.push(index as u8);
        let mut node = PARTS + index;
        for _ in 0..DEPTH {
            piece.extend_from_slice(&self.tree[node ^ 1]);
            node >>= 1;
        }
        piece.extend_from_slice(data);
        piece
    }
}

pub fn write_aggregate_partial(
    producer: &mut TProducer,
    domain: GossipDomain,
    group: AggregateGroup,
    parts: AggregateParts,
    piece: Option<&[u8]>,
) -> Option<TCacheRead> {
    let topic = AGGREGATE_TOPIC.to_wire(&hex::encode(domain.digest()));
    let group = group.bytes();
    let mut metadata = [0; 36];
    metadata[..8].copy_from_slice(&parts.have.to_le_bytes());
    metadata[8..16].copy_from_slice(&parts.want.to_le_bytes());
    let metadata = if let Some(full) = parts.full {
        metadata[16..].copy_from_slice(&full.id);
        &metadata[..]
    } else {
        &metadata[..16]
    };
    let bytes_len = |bytes: &[u8]| 1 + varint_len(bytes.len() as u64) + bytes.len();
    let extension_len = 1 +
        string_encoded_len(&topic) +
        bytes_len(&group) +
        bytes_len(metadata) +
        piece.map_or(0, bytes_len);
    let rpc_len = 1 + varint_len(extension_len as u64) + extension_len;
    producer.write_with(varint_len(rpc_len as u64) + rpc_len, |mut out| {
        encode_varint(rpc_len as u64, &mut out);
        Tag::new(10, WireType::LengthDelimited).encode(&mut out);
        encode_varint(extension_len as u64, &mut out);
        out.put_u8(0x0a);
        encode_string(&topic, &mut out);
        out.put_u8(0x12);
        encode_bytes(&group, &mut out);
        if let Some(piece) = piece {
            out.put_u8(0x1a);
            encode_bytes(piece, &mut out);
        }
        out.put_u8(0x22);
        encode_bytes(metadata, &mut out);
    })
}

#[cfg(test)]
mod tests {
    use buffa::MessageView;
    use silver_common::{
        ForkName, TCache, TCacheId, TCacheReader, TReadMode, decode_varint, msg_id_valid_snappy,
        ssz_view::{ATTESTATION_PQ_FIXED, SIGNED_AGG_PROOF_PQ_MIN},
    };

    use super::*;
    use crate::generated::RPCView;

    fn aggregate(proof_len: usize) -> Vec<u8> {
        let mut full = vec![0; SIGNED_AGG_PROOF_PQ_MIN + proof_len];
        let prefix = SIGNED_PQ_FIXED + AGGREGATE_AND_PROOF_PQ_FIXED;
        full[..4].copy_from_slice(&(SIGNED_PQ_FIXED as u32).to_le_bytes());
        full[4..SIGNED_PQ_FIXED].fill(0x56);
        let message = &mut full[SIGNED_PQ_FIXED..prefix];
        message[..8].copy_from_slice(&13u64.to_le_bytes());
        message[8..12].copy_from_slice(&(AGGREGATE_AND_PROOF_PQ_FIXED as u32).to_le_bytes());
        message[12..]
            .copy_from_slice(&((SIGNED_AGG_PROOF_PQ_MIN - SIGNED_PQ_FIXED) as u32).to_le_bytes());
        let attestation = &mut full[prefix..SIGNED_AGG_PROOF_PQ_MIN];
        attestation[..4].copy_from_slice(&(ATTESTATION_PQ_FIXED as u32).to_le_bytes());
        attestation[4..12].copy_from_slice(&42u64.to_le_bytes());
        attestation[132] = 1;
        attestation[ATTESTATION_PQ_FIXED] = 3;
        for (i, value) in full[SIGNED_AGG_PROOF_PQ_MIN..].iter_mut().enumerate() {
            *value = (i / 17) as u8;
        }
        full
    }

    #[test]
    fn authenticated_pieces_recreate_the_legacy_object() {
        let topic = AGGREGATE_TOPIC.to_wire("00000000");
        for len in [
            1,
            31,
            32,
            33,
            AGGREGATE_PIECE_BYTES - 1,
            AGGREGATE_PIECE_BYTES,
            AGGREGATE_PIECE_BYTES + 17,
            MAX_STARK_PROOF_SIZE,
        ] {
            let full = aggregate(len);
            let source = AggregatePartsSource::new(&full).unwrap();
            assert_eq!(source.group, AggregateGroup { root: Full::message_root(&full), slot: 42 });
            assert!(AggregatePiece::read(source.header()).is_none());
            let header = AggregateHeader::read(source.header(), source.group).unwrap();
            assert_eq!(SignedHeader::signature(header.signed), Full::signature(&full));
            assert_eq!(header.all(), source.all());
            let mut proof = Vec::new();
            for index in 0..len.div_ceil(AGGREGATE_PIECE_BYTES) {
                let mut bytes = source.piece(index);
                let piece = AggregatePiece::read(&bytes).unwrap();
                assert!(piece.verify(&header));
                proof.extend_from_slice(piece.data);
                bytes[1] ^= 1;
                assert!(!AggregatePiece::read(&bytes).unwrap().verify(&header));
            }
            let rebuilt = header.assemble(&proof);
            assert_eq!(rebuilt, full);
            assert_eq!(msg_id_valid_snappy(&topic, &rebuilt), msg_id_valid_snappy(&topic, &full));
            let mut invalid = source.header().to_vec();
            invalid[1] ^= 1;
            assert!(AggregateHeader::read(&invalid, source.group).is_none());
        }
    }

    #[test]
    fn coverage_matches_vote_and_committee_and_requires_a_superset() {
        let mut full = aggregate(20);
        let bits = SIGNED_AGG_PROOF_PQ_MIN - 1;
        full[bits] = 0b1_0101;
        let held = AggregatePartsSource::new(&full).unwrap();
        let attestation = SIGNED_PQ_FIXED + AGGREGATE_AND_PROOF_PQ_FIXED;
        for (bitlist, committee, vote, covered) in [
            (0b1_0101, 1, 0, true),
            (0b1_0001, 1, 0, true),
            (0b1_0011, 1, 0, false),
            (0b1_0001, 2, 0, false),
            (0b1_0001, 1, 1, false),
            (0b00101, 1, 0, false),
        ] {
            full[bits] = bitlist;
            full[attestation + 132] = committee;
            full[attestation + 12] = vote;
            let source = AggregatePartsSource::new(&full).unwrap();
            let offered = AggregateHeader::read(source.header(), source.group).unwrap();
            assert_eq!(held.covers(&offered), covered, "{bitlist:b}, {committee}, {vote}");
        }
    }

    #[test]
    fn metadata_and_pieces_use_the_standard_partial_envelope() {
        let domain = GossipDomain::new([4; 4], ForkName::Pq);
        let source = AggregatePartsSource::new(&aggregate(71)).unwrap();
        let mut producer = TCache::producer(TCacheId::ControlGossip, 1 << 16);
        let mut reader =
            TCacheReader::single(producer.cache_ref(), "", TReadMode::Sliding).unwrap();
        let parts = AggregateParts { have: 1, want: 2, full: Some(MessageId { id: [0x5a; 20] }) };
        let bytes = source.piece(0);
        for piece in [None, Some(source.header()), Some(bytes.as_slice())] {
            let read =
                write_aggregate_partial(&mut producer, domain, source.group, parts, piece).unwrap();
            let frame = reader.acquire(read);
            let frame = frame.buffer().unwrap().0;
            let (len, prefix) = decode_varint(frame, 0).unwrap();
            assert_eq!(len as usize, frame.len() - prefix);
            let view = RPCView::decode_view(&frame[prefix..]).unwrap();
            let partial = view.partial.as_option().unwrap();
            assert_eq!(partial.topic_id, Some(AGGREGATE_TOPIC.to_wire("04040404").as_bytes()));
            assert_eq!(AggregateGroup::read(partial.group_id.unwrap()), Some(source.group));
            assert_eq!(AggregateParts::read(partial.parts_metadata.unwrap()), Some(parts));
            assert_eq!(partial.partial_message, piece);
        }
    }
}
