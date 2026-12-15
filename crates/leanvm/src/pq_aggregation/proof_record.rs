use silver_common::{
    AcquiredRange, TCacheProducer, TCacheRead, TProducer, TargetKey, routes,
    ssz_view::{AttestationPqView, ProvedAttestationView},
    typed,
};

use super::{
    claims::Committee,
    proved::on_chain_attestations,
    running_proof::{ProvedGroup, ProvedGroups, groups_of},
};

/// A proof as `PqOutput` serves it: two offsets, a head, then the proof. An
/// aggregate proof's head is its one-committee attestation, the
/// `ProvedAttestation` a validator reads. A block proof's head is the
/// block body's attestation list.
pub(super) struct ProofRecord {
    pub head: Vec<u8>,
}

impl ProofRecord {
    /// `None` for an aggregate proof of more than one committee.
    pub(super) fn of(key: &TargetKey, groups: &ProvedGroups) -> Option<Self> {
        match key {
            TargetKey::AggregateProof(_) => Self::aggregate(groups),
            TargetKey::BlockProof(_) => Some(Self::block(groups_of(groups))),
        }
    }

    /// `None` for groups of more than one committee, or one out of range.
    fn aggregate(groups: &ProvedGroups) -> Option<Self> {
        let mut groups = groups_of(groups);
        let (Some(group), None) = (groups.next(), groups.next()) else { return None };
        let Committee { data, index } = &group.committee;
        let head = AttestationPqView::encode_one_committee(
            data,
            *index,
            group.committee_len,
            group.positions.iter(),
        )?;
        Some(Self { head })
    }

    pub(super) fn block<'a>(groups: impl Iterator<Item = &'a ProvedGroup> + Clone) -> Self {
        Self {
            head: ProvedAttestationView::encode_attestation_list(&on_chain_attestations(groups)),
        }
    }
}

/// `PqOutput`, written by this tile and pinned through its own reader.
pub(crate) struct ProofOutput {
    pub(crate) producer: TProducer,
    /// The length of the last record `PqOutput` had no room for, until it
    /// has room.
    refused: Option<usize>,
}

impl ProofOutput {
    pub(crate) fn new(producer: TProducer) -> Self {
        Self { producer, refused: None }
    }

    /// The record's read, and a pin of its proof bytes. `None` when
    /// `PqOutput` has no room, or laps the record before it is pinned.
    pub(super) fn publish(
        &mut self,
        reader: &mut typed::Reader<routes::LeanVm>,
        record: &ProofRecord,
        proof: &[u8],
    ) -> Option<(TCacheRead, AcquiredRange)> {
        let head = &record.head;
        let len = ProvedAttestationView::len(head, proof);
        let Some(read) =
            self.producer.write_with(len, |out| ProvedAttestationView::write(out, head, proof))
        else {
            silver_log::error!(len, "PqOutput full; proof not served");
            self.refused = Some(len);
            return None;
        };
        let pinned = reader
            .acquire_strict_in::<routes::PqOutput>(read)
            .map(typed::Pin::into_inner)
            .and_then(|pin| {
                pin.with_range(len - proof.len(), proof.len()).map(|range| (read, range))
            });
        if pinned.is_none() {
            silver_log::error!(seq = read.seq(), "PqOutput lapped a proof before it was pinned");
        }
        pinned
    }

    /// Whether the last record `PqOutput` refused still does not fit.
    /// Probes with a reservation it aborts.
    pub(super) fn lacks_room(&mut self) -> bool {
        let Some(len) = self.refused else { return false };
        let Some(reservation) = self.producer.reserve(len, false) else { return true };
        self.producer.abort(reservation);
        self.refused = None;
        false
    }
}
