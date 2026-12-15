use silver_preset::{
    MAX_ATTESTER_SLASHING_SIZE_PQ, MAX_SIGNED_AGGREGATE_AND_PROOF_SIZE_PQ,
    MAX_SIGNED_AGGREGATE_HEADER_SIZE_PQ,
};

use super::{
    COMMITTEE_BITS_SIZE_PQ, MAX_ATTESTING_INDICES_PQ, MAX_COMMITTEES_PER_SLOT_PQ,
    MAX_STARK_PROOF_SIZE,
};
use crate::{
    merkle::bitlist_len,
    ssz_view::{
        ATTESTATION_DATA_SIZE, AttestationDataView, MAX_VALIDATORS_PER_COMMITTEE, SIGNED_PQ_FIXED,
        XMSSSignature, bitlist_ok, bitvector_ok, bitvector_word, fixed_list_ok, offsets_ok,
        variable_field,
    },
};
#[inline]
fn offset(buf: &[u8], at: usize) -> usize {
    u32::from_le_bytes(*buf[at..].first_chunk().expect("checked SSZ offset")) as usize
}

// -- Attestation (block-body element, aggregate) -----------------------
//
// Variable, fixed part 134B on mainnet. `signature` is gone.
//   [0..4)     offset: aggregation_bits (== 134)
//   [4..132)   data (AttestationData 128B)
//   [132..134) committee_bits (Bitvector[MAX_COMMITTEES_PER_SLOT_PQ])
//   [134..)    aggregation_bits (Bitlist)

pub const ATTESTATION_PQ_FIXED: usize = 4 + ATTESTATION_DATA_SIZE + COMMITTEE_BITS_SIZE_PQ;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct AttestationPqView;

impl AttestationPqView {
    #[inline]
    pub fn data(buf: &[u8]) -> AttestationDataView<'_> {
        AttestationDataView::new(buf[4..].first_chunk().expect("checked SSZ field"))
    }
    #[inline]
    pub fn committee_bits(buf: &[u8]) -> &[u8; COMMITTEE_BITS_SIZE_PQ] {
        buf[132..].first_chunk().expect("checked SSZ field")
    }
    #[inline]
    pub fn aggregation_bits(buf: &[u8]) -> &[u8] {
        &buf[ATTESTATION_PQ_FIXED..]
    }

    pub fn check_canonical(buf: &[u8]) -> bool {
        buf.len() >= ATTESTATION_PQ_FIXED &&
            offset(buf, 0) == ATTESTATION_PQ_FIXED &&
            bitvector_ok(Self::committee_bits(buf), MAX_COMMITTEES_PER_SLOT_PQ) &&
            bitlist_ok(&buf[ATTESTATION_PQ_FIXED..], MAX_ATTESTING_INDICES_PQ)
    }

    /// The committee index and set positions of an attestation of one
    /// committee. `None` unless `buf` is canonical, names exactly one
    /// committee and has at most `MAX_VALIDATORS_PER_COMMITTEE` positions.
    pub fn one_committee_positions(
        buf: &[u8],
    ) -> Option<(usize, impl Iterator<Item = usize> + '_)> {
        if !Self::check_canonical(buf) {
            return None;
        }
        let committees = bitvector_word(Self::committee_bits(buf));
        let bits = Self::aggregation_bits(buf);
        let len = bitlist_len(bits);
        if committees.count_ones() != 1 || len > MAX_VALIDATORS_PER_COMMITTEE {
            return None;
        }
        let positions = (0..len).filter(move |&p| bits[p / 8] >> (p % 8) & 1 == 1);
        Some((committees.trailing_zeros() as usize, positions))
    }

    /// The size of an attestation of one committee. `None` if the committee
    /// or its size is out of range.
    pub fn one_committee_len(committee_index: usize, committee_len: usize) -> Option<usize> {
        (committee_index < MAX_COMMITTEES_PER_SLOT_PQ &&
            committee_len <= MAX_VALIDATORS_PER_COMMITTEE)
            .then_some(ATTESTATION_PQ_FIXED + committee_len / 8 + 1)
    }

    /// An attestation of one committee into `out`, of
    /// [`Self::one_committee_len`] bytes: `positions` are indices into the
    /// committee. False if a position is out of range.
    pub fn write_one_committee(
        out: &mut [u8],
        data: &[u8; ATTESTATION_DATA_SIZE],
        committee_index: usize,
        committee_len: usize,
        positions: impl IntoIterator<Item = usize>,
    ) -> bool {
        debug_assert_eq!(Some(out.len()), Self::one_committee_len(committee_index, committee_len));
        out.fill(0);
        out[..4].copy_from_slice(&(ATTESTATION_PQ_FIXED as u32).to_le_bytes());
        out[4..4 + ATTESTATION_DATA_SIZE].copy_from_slice(data);
        out[4 + ATTESTATION_DATA_SIZE + committee_index / 8] |= 1 << (committee_index % 8);
        let bits = &mut out[ATTESTATION_PQ_FIXED..];
        for position in positions {
            if position >= committee_len {
                return false;
            }
            bits[position / 8] |= 1 << (position % 8);
        }
        bits[committee_len / 8] |= 1 << (committee_len % 8);
        true
    }

    /// [`Self::write_one_committee`] into a new buffer.
    pub fn encode_one_committee(
        data: &[u8; ATTESTATION_DATA_SIZE],
        committee_index: usize,
        committee_len: usize,
        positions: impl IntoIterator<Item = usize>,
    ) -> Option<Vec<u8>> {
        let mut out = vec![0; Self::one_committee_len(committee_index, committee_len)?];
        Self::write_one_committee(&mut out, data, committee_index, committee_len, positions)
            .then_some(out)
    }

    /// An attestation of several committees: each is its index and its votes
    /// as a `Bitlist`. `None` unless the indices ascend and are in range.
    pub fn encode_committees<'a>(
        data: &[u8; ATTESTATION_DATA_SIZE],
        committees: impl IntoIterator<Item = (usize, &'a [u8])>,
    ) -> Option<Vec<u8>> {
        let mut out = vec![0; ATTESTATION_PQ_FIXED];
        out[..4].copy_from_slice(&(ATTESTATION_PQ_FIXED as u32).to_le_bytes());
        out[4..4 + ATTESTATION_DATA_SIZE].copy_from_slice(data);
        let (mut next_index, mut len) = (0, 0);
        for (index, votes) in committees {
            if index < next_index || index >= MAX_COMMITTEES_PER_SLOT_PQ {
                return None;
            }
            next_index = index + 1;
            out[4 + ATTESTATION_DATA_SIZE + index / 8] |= 1 << (index % 8);
            let committee_len = bitlist_len(votes);
            out.resize(ATTESTATION_PQ_FIXED + (len + committee_len) / 8 + 1, 0);
            for position in (0..committee_len).filter(|p| votes[p / 8] >> (p % 8) & 1 == 1) {
                let at = len + position;
                out[ATTESTATION_PQ_FIXED + at / 8] |= 1 << (at % 8);
            }
            len += committee_len;
        }
        if next_index == 0 {
            return None;
        }
        out[ATTESTATION_PQ_FIXED + len / 8] |= 1 << (len % 8);
        Some(out)
    }
}

// -- ProvedAttestation: an aggregate with its proof -------------------
//
// Not a spec container; what an aggregator signs over, less its index.
//   [0..4)  offset: attestation (== 8)
//   [4..8)  offset: proof
//   [8..)   attestation | proof

pub struct ProvedAttestationView;

impl ProvedAttestationView {
    pub const FIXED: usize = 4 + 4;

    /// A block's attestations as one SSZ list, the `attestation` a block
    /// proof carries.
    pub fn encode_attestation_list(attestations: &[Vec<u8>]) -> Vec<u8> {
        let mut list = Vec::new();
        let mut at = 4 * attestations.len();
        for attestation in attestations {
            list.extend_from_slice(&(at as u32).to_le_bytes());
            at += attestation.len();
        }
        attestations.iter().for_each(|attestation| list.extend_from_slice(attestation));
        list
    }

    pub fn len(attestation: &[u8], proof: &[u8]) -> usize {
        Self::FIXED + attestation.len() + proof.len()
    }

    /// `out` is `len(attestation, proof)` bytes.
    pub fn write(out: &mut [u8], attestation: &[u8], proof: &[u8]) {
        let proof_at = Self::FIXED + attestation.len();
        out[..4].copy_from_slice(&(Self::FIXED as u32).to_le_bytes());
        out[4..8].copy_from_slice(&(proof_at as u32).to_le_bytes());
        out[Self::FIXED..proof_at].copy_from_slice(attestation);
        out[proof_at..].copy_from_slice(proof);
    }

    #[inline]
    pub fn attestation(buf: &[u8]) -> &[u8] {
        &buf[Self::FIXED..offset(buf, 4)]
    }

    #[inline]
    pub fn proof(buf: &[u8]) -> &[u8] {
        &buf[offset(buf, 4)..]
    }
}

// -- IndexedAttestation (inside AttesterSlashing) ---------------------
//
// Variable, fixed part 136B. `proof` takes `signature`'s place.
//   [0..4)     offset: attesting_indices (== 136)
//   [4..132)   data (AttestationData 128B)
//   [132..136) offset: proof
//   [136..)    attesting_indices (8B each) | proof

pub const INDEXED_ATTESTATION_PQ_FIXED: usize = 4 + ATTESTATION_DATA_SIZE + 4;
pub const INDEXED_ATTESTATION_PQ_MAX: usize =
    INDEXED_ATTESTATION_PQ_FIXED + MAX_ATTESTING_INDICES_PQ * 8 + MAX_STARK_PROOF_SIZE;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct IndexedAttestationPqView;

impl IndexedAttestationPqView {
    /// Encode both variable fields around the fixed attestation data.
    pub fn write(
        out: &mut [u8],
        data: AttestationDataView,
        signers: impl ExactSizeIterator<Item = u64>,
        proof: &[u8],
    ) {
        let proof_at = INDEXED_ATTESTATION_PQ_FIXED + 8 * signers.len();
        debug_assert_eq!(out.len(), proof_at + proof.len());
        out[..4].copy_from_slice(&(INDEXED_ATTESTATION_PQ_FIXED as u32).to_le_bytes());
        out[4..INDEXED_ATTESTATION_PQ_FIXED - 4].copy_from_slice(data.as_bytes());
        out[INDEXED_ATTESTATION_PQ_FIXED - 4..INDEXED_ATTESTATION_PQ_FIXED]
            .copy_from_slice(&(proof_at as u32).to_le_bytes());
        let indices = out[INDEXED_ATTESTATION_PQ_FIXED..proof_at].as_chunks_mut::<8>().0;
        for (index, signer) in indices.iter_mut().zip(signers) {
            *index = signer.to_le_bytes();
        }
        out[proof_at..].copy_from_slice(proof);
    }

    const VARIABLE_OFFSETS: [usize; 2] = [0, 132];

    #[inline]
    pub fn data(buf: &[u8]) -> AttestationDataView<'_> {
        AttestationDataView::new(buf[4..].first_chunk().expect("checked SSZ field"))
    }
    #[inline]
    pub fn attesting_indices(buf: &[u8]) -> &[u8] {
        variable_field(buf, &Self::VARIABLE_OFFSETS, 0)
    }
    #[inline]
    pub fn proof(buf: &[u8]) -> &[u8] {
        variable_field(buf, &Self::VARIABLE_OFFSETS, 1)
    }

    pub fn check_size(buf: &[u8]) -> bool {
        if buf.len() < INDEXED_ATTESTATION_PQ_FIXED ||
            buf.len() > INDEXED_ATTESTATION_PQ_MAX ||
            !offsets_ok(buf, &Self::VARIABLE_OFFSETS, INDEXED_ATTESTATION_PQ_FIXED)
        {
            return false;
        }
        fixed_list_ok(Self::attesting_indices(buf), 8, MAX_ATTESTING_INDICES_PQ) &&
            Self::proof(buf).len() <= MAX_STARK_PROOF_SIZE
    }
}

// -- AttesterSlashing (attester_slashing) -----------------------------
//
// Variable. Two PQ IndexedAttestations.
//   [0..4)  offset: attestation_1 (== 8)
//   [4..8)  offset: attestation_2

pub const ATTESTER_SLASHING_PQ_MIN: usize = 8 + 2 * INDEXED_ATTESTATION_PQ_FIXED;
pub const ATTESTER_SLASHING_PQ_MAX: usize = 8 + 2 * INDEXED_ATTESTATION_PQ_MAX;
const _: () = assert!(ATTESTER_SLASHING_PQ_MAX == MAX_ATTESTER_SLASHING_SIZE_PQ);

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct AttesterSlashingPqView;

impl AttesterSlashingPqView {
    const VARIABLE_OFFSETS: [usize; 2] = [0, 4];

    #[inline]
    pub fn attestation_1(buf: &[u8]) -> &[u8] {
        variable_field(buf, &Self::VARIABLE_OFFSETS, 0)
    }
    #[inline]
    pub fn attestation_2(buf: &[u8]) -> &[u8] {
        variable_field(buf, &Self::VARIABLE_OFFSETS, 1)
    }

    pub fn check_size(buf: &[u8]) -> bool {
        buf.len() >= ATTESTER_SLASHING_PQ_MIN &&
            buf.len() <= ATTESTER_SLASHING_PQ_MAX &&
            offsets_ok(buf, &Self::VARIABLE_OFFSETS, 8) &&
            IndexedAttestationPqView::check_size(Self::attestation_1(buf)) &&
            IndexedAttestationPqView::check_size(Self::attestation_2(buf))
    }
}

// -- SignedAggregateAndProof (beacon_aggregate_and_proof) -------------
//
// AggregateAndProof gains a trailing variable `proof`, so the aggregate's
// end is read from the proof offset.
//   [0..4)       offset: message (== 2408)
//   [4..2408)    signature
//   [2408..2416) aggregator_index
//   [2416..2420) offset: aggregate (relative to message, == 16)
//   [2420..2424) offset: proof (relative to message)
//   [2424..)     aggregate | proof

const AGGREGATE_AND_PROOF_PQ_FIXED: usize = 8 + 4 + 4;
const AGGREGATE_PQ_START: usize = SIGNED_PQ_FIXED + AGGREGATE_AND_PROOF_PQ_FIXED;

const AGGREGATION_BITS_START: usize = AGGREGATE_PQ_START + ATTESTATION_PQ_FIXED;
// Even an empty bitlist has a delimiter byte.
pub const SIGNED_AGG_PROOF_PQ_MIN: usize = AGGREGATION_BITS_START + 1;
pub const SIGNED_AGG_PROOF_PQ_MAX: usize =
    SIGNED_AGG_PROOF_PQ_MIN + MAX_ATTESTING_INDICES_PQ / 8 + MAX_STARK_PROOF_SIZE;
const _: () = assert!(SIGNED_AGG_PROOF_PQ_MAX == MAX_SIGNED_AGGREGATE_AND_PROOF_SIZE_PQ);

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct SignedAggregateAndProofPqView;

impl SignedAggregateAndProofPqView {
    #[inline]
    pub fn signature(buf: &[u8]) -> &XMSSSignature {
        buf[4..].first_chunk().expect("checked SSZ field")
    }
    /// Serialized `AggregateAndProof`.
    #[inline]
    pub fn message(buf: &[u8]) -> &[u8] {
        &buf[SIGNED_PQ_FIXED..]
    }
    #[inline]
    pub fn aggregator_index(buf: &[u8]) -> u64 {
        u64::from_le_bytes(*buf[SIGNED_PQ_FIXED..].first_chunk().expect("checked SSZ field"))
    }
    /// Serialized `Attestation`.
    #[inline]
    pub fn aggregate(buf: &[u8]) -> &[u8] {
        &buf[AGGREGATE_PQ_START..Self::proof_start(buf)]
    }
    #[inline]
    pub fn agg_data(buf: &[u8]) -> AttestationDataView<'_> {
        AttestationDataView::new(
            buf[AGGREGATE_PQ_START + 4..].first_chunk().expect("checked SSZ field"),
        )
    }
    #[inline]
    pub fn agg_committee_bits(buf: &[u8]) -> &[u8; COMMITTEE_BITS_SIZE_PQ] {
        buf[AGGREGATE_PQ_START + 132..].first_chunk().expect("checked SSZ field")
    }
    #[inline]
    pub fn agg_aggregation_bits(buf: &[u8]) -> &[u8] {
        &buf[AGGREGATION_BITS_START..Self::proof_start(buf)]
    }
    #[inline]
    pub fn proof(buf: &[u8]) -> &[u8] {
        &buf[Self::proof_start(buf)..]
    }

    #[inline]
    fn proof_start(buf: &[u8]) -> usize {
        SIGNED_PQ_FIXED + offset(buf, SIGNED_PQ_FIXED + 12)
    }

    /// Pins every offset the accessors hardcode and checks the aggregate is
    /// canonical.
    pub fn check_size(buf: &[u8]) -> bool {
        if buf.len() < SIGNED_AGG_PROOF_PQ_MIN ||
            buf.len() > SIGNED_AGG_PROOF_PQ_MAX ||
            offset(buf, 0) != SIGNED_PQ_FIXED ||
            offset(buf, SIGNED_PQ_FIXED + 8) != AGGREGATE_AND_PROOF_PQ_FIXED
        {
            return false;
        }
        let proof_start = Self::proof_start(buf);
        proof_start >= AGGREGATE_PQ_START &&
            proof_start <= buf.len() &&
            buf.len() - proof_start <= MAX_STARK_PROOF_SIZE &&
            AttestationPqView::check_canonical(&buf[AGGREGATE_PQ_START..proof_start])
    }
}

// -- SignedAggregateHeader (EIP-8529) --------------------------------
//
//   [0..4)       offset: message (== 2408)
//   [4..2408)    signature
//   [2408..2416) aggregator_index
//   [2416..2420) offset: aggregate (== 44)
//   [2420..2452) proof_chunks_root
//   [2452..)     aggregate (Attestation)

/// The fixed part of `AggregateHeader`: aggregator index, the offset of
/// `aggregate`, `proof_chunks_root`.
pub const AGGREGATE_HEADER_PQ_FIXED: usize = 8 + 4 + 32;
const HEADER_AGGREGATE_PQ_START: usize = SIGNED_PQ_FIXED + AGGREGATE_HEADER_PQ_FIXED;
pub const SIGNED_AGG_HEADER_PQ_MIN: usize = HEADER_AGGREGATE_PQ_START + ATTESTATION_PQ_FIXED + 1;
pub const SIGNED_AGG_HEADER_PQ_MAX: usize = SIGNED_AGG_HEADER_PQ_MIN + MAX_ATTESTING_INDICES_PQ / 8;
const _: () = assert!(SIGNED_AGG_HEADER_PQ_MAX == MAX_SIGNED_AGGREGATE_HEADER_SIZE_PQ);

/// An `AggregateAndProof` with the root of its proof's chunks in place of
/// the proof.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct SignedAggregateHeaderPqView;

impl SignedAggregateHeaderPqView {
    #[inline]
    pub fn signature(buf: &[u8]) -> &XMSSSignature {
        buf[4..].first_chunk().expect("checked SSZ field")
    }
    #[inline]
    pub fn aggregator_index(buf: &[u8]) -> u64 {
        u64::from_le_bytes(*buf[SIGNED_PQ_FIXED..].first_chunk().expect("checked SSZ field"))
    }
    #[inline]
    pub fn proof_chunks_root(buf: &[u8]) -> &[u8; 32] {
        buf[SIGNED_PQ_FIXED + 12..].first_chunk().expect("checked SSZ field")
    }
    /// Serialized `Attestation`.
    #[inline]
    pub fn aggregate(buf: &[u8]) -> &[u8] {
        &buf[HEADER_AGGREGATE_PQ_START..]
    }

    /// Pins every offset the accessors hardcode and checks the aggregate is
    /// canonical.
    pub fn check_size(buf: &[u8]) -> bool {
        buf.len() >= SIGNED_AGG_HEADER_PQ_MIN &&
            buf.len() <= SIGNED_AGG_HEADER_PQ_MAX &&
            offset(buf, 0) == SIGNED_PQ_FIXED &&
            offset(buf, SIGNED_PQ_FIXED + 8) == AGGREGATE_HEADER_PQ_FIXED &&
            AttestationPqView::check_canonical(&buf[HEADER_AGGREGATE_PQ_START..])
    }
}

// -- A WOOF aggregate, as SEACAST hands it on ------------------------
//
//   [0..4)      header length `n`
//   [4..4+n)    SignedAggregateHeader
//   [4+n..)     proof

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct WoofAggregatePqView;

impl WoofAggregatePqView {
    /// The header and the proof. `None` if the header length overruns `buf`.
    pub fn split(buf: &[u8]) -> Option<(&[u8], &[u8])> {
        let (len, body) = buf.split_first_chunk::<4>()?;
        body.split_at_checked(u32::from_le_bytes(*len) as usize)
    }
}
