use silver_beacon_state_data::AGGREGATORS_PER_COMMITTEE;
use silver_common::{
    AcquiredRange,
    leanvm::{MAX_PROOFS, ProofLen},
    ssz_view::MAX_COMMITTEES_PER_SLOT_PQ,
};

use super::{claims::Claim, cost_model::ChildProof, proof_sources::SOURCE_SLOTS};

pub(super) const MAX_AGGREGATE_PROOFS: usize = 256;
pub(super) const MAX_BLOCK_PROOFS: usize = 8;
// A block merge that picks aggregates has a running proof, leaving at most
// MAX_PROOFS - 1 orphaned picks and one new buffer during settlement.
const MAX_BUFFERS: usize = SOURCE_SLOTS * MAX_COMMITTEES_PER_SLOT_PQ * AGGREGATORS_PER_COMMITTEE +
    MAX_AGGREGATE_PROOFS +
    MAX_BLOCK_PROOFS +
    MAX_PROOFS;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct ProofId(u16);

#[derive(Default)]
struct Buffer {
    /// The proof's claims, then the member tail of a stored aggregate.
    bytes: Box<[u8]>,
    len: ProofLen,
    /// The proof bytes, in `PqInput` for a stored aggregate and in
    /// `PqOutput` for a proof this node made.
    proof: Option<AcquiredRange>,
    refs: u8,
    /// The proof's shape as the merge that made it planned it.
    made: Option<ChildProof>,
}

impl Buffer {
    fn claim_bytes(&self) -> usize {
        self.len.claims as usize * size_of::<Claim>()
    }
}

pub(super) struct ProofStore {
    buffers: Box<[Buffer]>,
}

impl Default for ProofStore {
    fn default() -> Self {
        Self { buffers: std::iter::repeat_with(Buffer::default).take(MAX_BUFFERS).collect() }
    }
}

impl ProofStore {
    /// The returned bytes take the claims, then a member tail of `tail_len`.
    pub(super) fn take(
        &mut self,
        len: ProofLen,
        tail_len: usize,
        proof: AcquiredRange,
    ) -> (ProofId, &mut [u8]) {
        debug_assert_eq!(proof.len(), len.proof as usize);
        let required = len.claims as usize * size_of::<Claim>() + tail_len;
        let index = self
            .buffers
            .iter()
            .enumerate()
            .filter(|(_, buffer)| buffer.refs == 0)
            .min_by_key(|(_, buffer)| (buffer.bytes.len() < required, buffer.bytes.len()))
            .map(|(index, _)| index)
            .expect("proof store has a free buffer");
        let buffer = &mut self.buffers[index];
        if buffer.bytes.len() < required {
            buffer.bytes = vec![0; required.next_power_of_two().max(4 * 1024)].into_boxed_slice();
        }
        buffer.len = len;
        buffer.proof = Some(proof);
        buffer.refs = 1;
        buffer.made = None;
        (ProofId(index as u16), &mut buffer.bytes[..required])
    }

    /// Reuses the buffer of `current` when no one else holds it.
    pub(super) fn replace_response(
        &mut self,
        current: Option<ProofId>,
        claims: &[Claim],
        proof: AcquiredRange,
    ) -> ProofId {
        let len = ProofLen { claims: claims.len() as u32, proof: proof.len() as u32 };
        let claims = claims.as_flattened();
        if let Some(id) = current {
            let buffer = &mut self.buffers[usize::from(id.0)];
            if buffer.refs == 1 && buffer.bytes.len() >= claims.len() {
                buffer.bytes[..claims.len()].copy_from_slice(claims);
                buffer.len = len;
                buffer.proof = Some(proof);
                buffer.made = None;
                return id;
            }
            self.release(id);
        }
        let (id, target) = self.take(len, 0, proof);
        target.copy_from_slice(claims);
        id
    }

    pub(super) fn release(&mut self, id: ProofId) {
        let buffer = &mut self.buffers[usize::from(id.0)];
        assert!(buffer.refs > 0);
        buffer.refs -= 1;
        if buffer.refs == 0 {
            buffer.proof = None;
        }
    }

    pub(super) fn share(&mut self, id: ProofId) {
        let buffer = &mut self.buffers[usize::from(id.0)];
        assert!(buffer.refs > 0);
        buffer.refs += 1;
    }

    fn buffer(&self, id: ProofId) -> &Buffer {
        let buffer = &self.buffers[usize::from(id.0)];
        assert!(buffer.refs > 0);
        buffer
    }

    pub(super) fn claims(&self, id: ProofId) -> &[Claim] {
        let buffer = self.buffer(id);
        buffer.bytes[..buffer.claim_bytes()].as_chunks().0
    }

    /// `None` once the ring reused the proof's bytes.
    pub(super) fn proof(&self, id: ProofId) -> Option<&[u8]> {
        let buffer = self.buffer(id);
        let proof = buffer.proof.as_ref()?.as_ref();
        (proof.len() == buffer.len.proof as usize).then_some(proof)
    }

    pub(super) fn len(&self, id: ProofId) -> ProofLen {
        self.buffer(id).len
    }

    pub(super) fn record_made(&mut self, id: ProofId, made: ChildProof) {
        let buffer = &mut self.buffers[usize::from(id.0)];
        assert!(buffer.refs > 0);
        buffer.made = Some(made);
    }

    /// A proof this node did not make is read from its size.
    pub(super) fn child(&self, id: ProofId) -> ChildProof {
        let buffer = self.buffer(id);
        buffer.made.unwrap_or_else(|| ChildProof::of(buffer.len))
    }

    pub(super) fn tail(&self, id: ProofId, len: usize) -> &[u8] {
        let buffer = self.buffer(id);
        let start = buffer.claim_bytes();
        &buffer.bytes[start..start + len]
    }
}

#[cfg(test)]
mod tests;
