use crate::{
    ssz_hash_gloas::{ExecutionRequestsView, RequestCountOutOfBounds, gloas_body_canonical},
    ssz_view::{
        BEACON_BLOCK_BODY_FIXED, BEACON_BLOCK_BODY_HEZE_FIXED, BEACON_BLOCK_BODY_PQ_FIXED,
        BYTES_PER_KZG_COMMITMENT, BeaconBlockBodyFuluView, BeaconBlockBodyHezeView,
        BeaconBlockBodyPqView, DEPOSIT_SIZE, ETH1_DATA_SIZE, EXECUTION_PAYLOAD_FIXED,
        EXECUTION_PAYLOAD_HEADER_FIXED, ExecutionPayloadBidView, MAX_ATTESTATIONS_ELECTRA,
        MAX_ATTESTER_SLASHINGS_ELECTRA, MAX_BLOB_COMMITMENTS_PER_BLOCK,
        MAX_BLS_TO_EXECUTION_CHANGES, MAX_PAYLOAD_ATTESTATIONS, MAX_PROPOSER_SLASHINGS,
        MAX_VOLUNTARY_EXITS, PAYLOAD_ATTESTATION_SIZE, PROPOSER_SLASHING_SIZE,
        SIGNED_BLS_CHANGE_SIZE, SIGNED_VOLUNTARY_EXIT_SIZE, SYNC_AGGREGATE_SIZE,
        SignedExecutionPayloadBidPqView, SignedExecutionPayloadBidView, fixed_list_ok,
        variable_list_len,
    },
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationKind {
    ProposerSlashings,
    AttesterSlashings,
    Attestations,
    Deposits,
    VoluntaryExits,
    BlsToExecutionChanges,
    PayloadAttestations,
}

impl OperationKind {
    pub(crate) fn check_count(self, count: usize, max: usize) -> Result<(), BlockBodyError> {
        if count > max {
            Err(BlockBodyError::OperationCountOutOfBounds { op: self, count, max })
        } else {
            Ok(())
        }
    }
}

impl core::fmt::Display for OperationKind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = match self {
            Self::ProposerSlashings => "proposer_slashings",
            Self::AttesterSlashings => "attester_slashings",
            Self::Attestations => "attestations",
            Self::Deposits => "deposits",
            Self::VoluntaryExits => "voluntary_exits",
            Self::BlsToExecutionChanges => "bls_to_execution_changes",
            Self::PayloadAttestations => "payload_attestations",
        };
        f.write_str(s)
    }
}

#[derive(Clone, Copy, Debug, thiserror::Error)]
pub enum BlockBodyError {
    #[error("block body too short: len={len} min={min}")]
    BodyTooShort { len: usize, min: usize },
    #[error("execution payload too short: len={len} min={min}")]
    PayloadTooShort { len: usize, min: usize },
    #[error("execution payload header too short: len={len} min={min}")]
    PayloadHeaderTooShort { len: usize, min: usize },
    #[error("{op} count {count} exceeds max {max}")]
    OperationCountOutOfBounds { op: OperationKind, count: usize, max: usize },
    #[error("parent {kind} request count {count} exceeds max {max}")]
    RequestCountOutOfBounds { kind: &'static str, count: usize, max: usize },
    #[error(
        "body offset malformed: {field} off={off} body_len={body_len} \
         (next_field_off={next_off:?})"
    )]
    BodyOffsetOutOfRange {
        field: &'static str,
        off: usize,
        next_off: Option<usize>,
        body_len: usize,
    },
    #[error("{fork:?} body is not canonical SSZ (len {len})")]
    NotCanonical { fork: BodyFork, len: usize },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyFork {
    Fulu,
    FuluBlinded,
    Gloas,
    Pq,
    Heze,
}

impl BodyFork {
    #[inline]
    pub fn since_gloas(self) -> bool {
        matches!(self, Self::Gloas | Self::Pq | Self::Heze)
    }

    pub fn check_canonical(self, body: &[u8]) -> bool {
        match self {
            Self::Fulu | Self::FuluBlinded => BeaconBlockBodyFuluView::check_canonical(body),
            Self::Gloas | Self::Heze => gloas_body_canonical(body, self),
            Self::Pq => BeaconBlockBodyPqView::check_canonical(body),
        }
    }

    fn fixed_len(self) -> usize {
        match self {
            Self::Heze => BEACON_BLOCK_BODY_HEZE_FIXED,
            Self::Pq => BEACON_BLOCK_BODY_PQ_FIXED,
            Self::Fulu | Self::FuluBlinded | Self::Gloas => BEACON_BLOCK_BODY_FIXED,
        }
    }

    /// Every variable field, in serialization order.
    fn variable_fields(self) -> &'static [VariableField] {
        match self {
            Self::Fulu => &FULU_FIELDS,
            Self::FuluBlinded => &FULU_BLINDED_FIELDS,
            Self::Gloas => &GLOAS_FIELDS,
            Self::Pq => &PQ_FIELDS,
            Self::Heze => &HEZE_FIELDS,
        }
    }
}

/// `slot` indexes [`BodyOffsets`]' fields; `offset_at` is where the fixed part
/// holds the field's offset.
struct VariableField {
    name: &'static str,
    slot: usize,
    offset_at: usize,
}

const fn field(name: &'static str, slot: usize, offset_at: usize) -> VariableField {
    VariableField { name, slot, offset_at }
}

const PROOF_SLOT: usize = 9;
const FIELD_SLOTS: usize = PROOF_SLOT + 1;

const FULU_AT: [usize; 9] = BeaconBlockBodyFuluView::VARIABLE_OFFSETS;
const HEZE_AT: [usize; 8] = BeaconBlockBodyHezeView::VARIABLE_OFFSETS;
const PQ_AT: [usize; 7] = BeaconBlockBodyPqView::VARIABLE_OFFSETS;

const FULU_FIELDS: [VariableField; 9] = [
    field("proposer_slashings", 0, FULU_AT[0]),
    field("attester_slashings", 1, FULU_AT[1]),
    field("attestations", 2, FULU_AT[2]),
    field("deposits", 3, FULU_AT[3]),
    field("voluntary_exits", 4, FULU_AT[4]),
    field("execution_payload", 5, FULU_AT[5]),
    field("bls_to_execution_changes", 6, FULU_AT[6]),
    field("blob_kzg_commitments", 7, FULU_AT[7]),
    field("execution_requests", 8, FULU_AT[8]),
];

const FULU_BLINDED_FIELDS: [VariableField; 9] = {
    let mut fields = FULU_FIELDS;
    fields[5].name = "execution_payload_header";
    fields
};

const GLOAS_FIELDS: [VariableField; 9] = [
    field("proposer_slashings", 0, FULU_AT[0]),
    field("attester_slashings", 1, FULU_AT[1]),
    field("attestations", 2, FULU_AT[2]),
    field("deposits", 3, FULU_AT[3]),
    field("voluntary_exits", 4, FULU_AT[4]),
    field("bls_to_execution_changes", 5, FULU_AT[5]),
    field("signed_execution_payload_bid", 6, FULU_AT[6]),
    field("payload_attestations", 7, FULU_AT[7]),
    field("parent_execution_requests", 8, FULU_AT[8]),
];

/// PQ drops `voluntary_exits`, `bls_to_execution_changes` and
/// `payload_attestations`, so slots 4, 5 and 7 stay empty.
const PQ_FIELDS: [VariableField; 7] = [
    field("proposer_slashings", 0, PQ_AT[0]),
    field("attester_slashings", 1, PQ_AT[1]),
    field("attestations", 2, PQ_AT[2]),
    field("deposits", 3, PQ_AT[3]),
    field("signed_execution_payload_bid", 6, PQ_AT[4]),
    field("parent_execution_requests", 8, PQ_AT[5]),
    field("proof", PROOF_SLOT, PQ_AT[6]),
];

/// EIP-8015 drops `deposits`, so slot 3 stays empty.
const HEZE_FIELDS: [VariableField; 8] = [
    field("proposer_slashings", 0, HEZE_AT[0]),
    field("attester_slashings", 1, HEZE_AT[1]),
    field("attestations", 2, HEZE_AT[2]),
    field("voluntary_exits", 4, HEZE_AT[3]),
    field("bls_to_execution_changes", 5, HEZE_AT[4]),
    field("signed_execution_payload_bid", 6, HEZE_AT[5]),
    field("payload_attestations", 7, HEZE_AT[6]),
    field("parent_execution_requests", 8, HEZE_AT[7]),
];

impl From<RequestCountOutOfBounds> for BlockBodyError {
    fn from(e: RequestCountOutOfBounds) -> Self {
        Self::RequestCountOutOfBounds { kind: e.kind, count: e.count, max: e.max }
    }
}

/// Payload bytes with the fixed prefix present, so every `ExecutionPayloadView`
/// accessor is in bounds.
#[derive(Clone, Copy)]
pub struct Payload<'a>(&'a [u8]);

impl<'a> Payload<'a> {
    pub fn new(bytes: &'a [u8]) -> Result<Self, BlockBodyError> {
        if bytes.len() < EXECUTION_PAYLOAD_FIXED {
            return Err(BlockBodyError::PayloadTooShort {
                len: bytes.len(),
                min: EXECUTION_PAYLOAD_FIXED,
            });
        }
        Ok(Self(bytes))
    }

    #[inline]
    pub fn bytes(self) -> &'a [u8] {
        self.0
    }
}

/// A body's fixed part and variable fields, which need not share one buffer:
/// a proposer assembles its body from the pieces it holds.
#[derive(Clone, Copy)]
pub struct BodyOffsets<'a> {
    fork: BodyFork,
    fixed: &'a [u8],
    /// `None` for a field whose offsets do not bound a slice of the body, or
    /// that the fork does not have.
    fields: [Option<&'a [u8]>; FIELD_SLOTS],
    len: usize,
    serialized: Option<&'a [u8]>,
}

impl<'a> BodyOffsets<'a> {
    pub fn new(body: &'a [u8], fork: BodyFork) -> Result<Self, BlockBodyError> {
        let fixed_len = fork.fixed_len();
        if body.len() < fixed_len {
            return Err(BlockBodyError::BodyTooShort { len: body.len(), min: fixed_len });
        }
        let fixed = &body[..fixed_len];
        let variable = fork.variable_fields();
        let mut fields = [None; FIELD_SLOTS];
        for (i, field) in variable.iter().enumerate() {
            let start = read_offset(fixed, field.offset_at);
            let end =
                variable.get(i + 1).map_or(body.len(), |next| read_offset(fixed, next.offset_at));
            let in_bounds = fixed_len <= start && start <= end && end <= body.len();
            fields[field.slot] = in_bounds.then(|| &body[start..end]);
        }
        let offsets = Self { fork, fixed, fields, len: body.len(), serialized: Some(body) };
        offsets.check_execution_field()?;
        Ok(offsets)
    }

    /// A Fulu body from its fixed part and each variable field in
    /// serialization order.
    pub(crate) fn from_parts(
        fixed: &'a [u8],
        fields: [&'a [u8]; 9],
        fork: BodyFork,
    ) -> Result<Self, BlockBodyError> {
        assert_eq!(fixed.len(), BEACON_BLOCK_BODY_FIXED, "the fixed part is exactly fixed-size");
        assert!(!fork.since_gloas(), "a post-Gloas body is parsed whole");
        let len = BEACON_BLOCK_BODY_FIXED + fields.iter().map(|field| field.len()).sum::<usize>();
        let fields = std::array::from_fn(|slot| fields.get(slot).copied());
        let offsets = Self { fork, fixed, fields, len, serialized: None };
        offsets.check_execution_field()?;
        Ok(offsets)
    }

    /// Bounds every fixed-offset accessor of field 5's view.
    fn check_execution_field(&self) -> Result<(), BlockBodyError> {
        match self.fork {
            BodyFork::Fulu => Payload::new(self.execution_field()).map(|_| ()),
            BodyFork::FuluBlinded => {
                let len = self.execution_field().len();
                if len < EXECUTION_PAYLOAD_HEADER_FIXED {
                    return Err(BlockBodyError::PayloadHeaderTooShort {
                        len,
                        min: EXECUTION_PAYLOAD_HEADER_FIXED,
                    });
                }
                Ok(())
            }
            BodyFork::Gloas | BodyFork::Pq | BodyFork::Heze => Ok(()),
        }
    }

    pub fn validated(body: &'a [u8], fork: BodyFork) -> Result<Self, BlockBodyError> {
        let offsets = Self::new(body, fork)?;
        offsets.validate()?;
        Ok(offsets)
    }

    #[inline]
    pub fn fork(&self) -> BodyFork {
        self.fork
    }

    /// `randao_reveal`, `eth1_data`, `graffiti`, the offsets and, before PQ,
    /// `sync_aggregate`.
    #[inline]
    pub fn fixed(&self) -> &'a [u8] {
        self.fixed
    }

    #[inline]
    pub fn randao_reveal(&self) -> &'a [u8; 96] {
        debug_assert_ne!(self.fork, BodyFork::Pq, "a PQ randao reveal is a VRF proof");
        BeaconBlockBodyFuluView::randao_reveal(self.fixed)
    }

    /// `None` from Heze (EIP-8015).
    #[inline]
    pub fn eth1_data(&self) -> Option<&'a [u8; ETH1_DATA_SIZE]> {
        match self.fork {
            BodyFork::Heze => None,
            BodyFork::Pq => Some(BeaconBlockBodyPqView::eth1_data(self.fixed)),
            BodyFork::Fulu | BodyFork::FuluBlinded | BodyFork::Gloas => {
                Some(BeaconBlockBodyFuluView::eth1_data(self.fixed))
            }
        }
    }

    #[inline]
    pub fn graffiti(&self) -> &'a [u8; 32] {
        match self.fork {
            BodyFork::Heze => BeaconBlockBodyHezeView::graffiti(self.fixed),
            BodyFork::Pq => BeaconBlockBodyPqView::graffiti(self.fixed),
            _ => BeaconBlockBodyFuluView::graffiti(self.fixed),
        }
    }

    /// The body as one buffer, when it was parsed from one.
    #[inline]
    pub fn serialized(&self) -> Option<&'a [u8]> {
        self.serialized
    }

    #[inline]
    pub fn ssz_len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn proposer_slashings(&self) -> Option<&'a [u8]> {
        self.fields[0]
    }
    #[inline]
    pub fn attester_slashings(&self) -> Option<&'a [u8]> {
        self.fields[1]
    }
    #[inline]
    pub fn attestations(&self) -> Option<&'a [u8]> {
        self.fields[2]
    }
    #[inline]
    pub fn deposits(&self) -> Option<&'a [u8]> {
        self.fields[3]
    }
    #[inline]
    pub fn voluntary_exits(&self) -> Option<&'a [u8]> {
        self.fields[4]
    }
    #[inline]
    pub fn bls_changes(&self) -> Option<&'a [u8]> {
        match self.fork {
            BodyFork::Fulu | BodyFork::FuluBlinded => self.fields[6],
            BodyFork::Gloas | BodyFork::Pq | BodyFork::Heze => self.fields[5],
        }
    }
    /// `None` from PQ, whose body drops it.
    #[inline]
    pub fn sync_aggregate(&self) -> Option<&'a [u8; SYNC_AGGREGATE_SIZE]> {
        match self.fork {
            BodyFork::Pq => None,
            BodyFork::Heze => Some(BeaconBlockBodyHezeView::sync_aggregate(self.fixed)),
            BodyFork::Fulu | BodyFork::FuluBlinded | BodyFork::Gloas => {
                Some(BeaconBlockBodyFuluView::sync_aggregate(self.fixed))
            }
        }
    }

    #[inline]
    pub fn payload(&self) -> Payload<'a> {
        debug_assert_eq!(self.fork, BodyFork::Fulu);
        Payload(self.execution_field())
    }

    #[inline]
    pub fn payload_header(&self) -> &'a [u8] {
        debug_assert_eq!(self.fork, BodyFork::FuluBlinded);
        self.execution_field()
    }

    fn execution_field(&self) -> &'a [u8] {
        debug_assert!(matches!(self.fork, BodyFork::Fulu | BodyFork::FuluBlinded));
        self.fields[5].unwrap_or(&[])
    }

    #[inline]
    pub fn blob_commitments_fulu(&self) -> &'a [u8] {
        debug_assert!(matches!(self.fork, BodyFork::Fulu | BodyFork::FuluBlinded));
        self.fields[7].unwrap_or(&[])
    }

    #[inline]
    pub fn execution_requests(&self) -> &'a [u8] {
        debug_assert!(matches!(self.fork, BodyFork::Fulu | BodyFork::FuluBlinded));
        self.fields[8].unwrap_or(&[])
    }

    #[inline]
    pub fn signed_bid(&self) -> Option<&'a [u8]> {
        self.fields[6]
    }

    /// The bid message, when every accessor of its view is in bounds.
    pub fn bid(&self) -> Option<&'a [u8]> {
        let signed_bid = self.signed_bid()?;
        let bid = match self.fork {
            BodyFork::Pq => SignedExecutionPayloadBidPqView::check_size(signed_bid)
                .then(|| SignedExecutionPayloadBidPqView::message(signed_bid)),
            _ => SignedExecutionPayloadBidView::check_size(signed_bid)
                .then(|| SignedExecutionPayloadBidView::message(signed_bid)),
        };
        bid.filter(|bid| ExecutionPayloadBidView::check_size(bid))
    }

    pub fn blob_commitments(&self) -> Option<&'a [u8]> {
        let commitments = if self.fork.since_gloas() {
            ExecutionPayloadBidView::blob_kzg_commitments(self.bid()?)
        } else {
            self.fields[7]?
        };
        fixed_list_ok(commitments, BYTES_PER_KZG_COMMITMENT, MAX_BLOB_COMMITMENTS_PER_BLOCK)
            .then_some(commitments)
    }

    pub fn has_blob_commitments(&self) -> bool {
        if self.fork.since_gloas() {
            self.bid()
                .is_some_and(|bid| !ExecutionPayloadBidView::blob_kzg_commitments(bid).is_empty())
        } else {
            !self.blob_commitments_fulu().is_empty()
        }
    }
    #[inline]
    pub fn payload_attestations(&self) -> Option<&'a [u8]> {
        self.fields[7]
    }

    #[inline]
    pub fn parent_execution_requests(&self) -> &'a [u8] {
        self.fields[8].unwrap_or(&[])
    }

    #[inline]
    pub fn proof(&self) -> &'a [u8] {
        self.fields[PROOF_SLOT].unwrap_or(&[])
    }

    /// The first offset ends the fixed part; none decreases or passes the end.
    pub(crate) fn offsets_canonical(&self) -> bool {
        let mut prev = self.fixed.len();
        self.fork.variable_fields().iter().enumerate().all(|(i, field)| {
            let off = read_offset(self.fixed, field.offset_at);
            let canonical = (i > 0 || off == prev) && prev <= off && off <= self.len;
            prev = off;
            canonical
        })
    }

    /// Offset-table (in-bounds + monotone) and operation-count validation. The
    /// structural and shared-cap checks run for every pre-PQ fork; Gloas and
    /// Heze additionally cap payload attestations. A PQ body is checked whole,
    /// down to its operations' layouts and the proof's size limit.
    pub fn validate(&self) -> Result<(), BlockBodyError> {
        if self.fork == BodyFork::Pq {
            let body = self.serialized.expect("a PQ body is parsed whole");
            if !self.fork.check_canonical(body) {
                return Err(BlockBodyError::NotCanonical { fork: self.fork, len: body.len() });
            }
            return BeaconBlockBodyPqView::check_operation_limits(body);
        }

        let body_len = self.len;
        let variable = self.fork.variable_fields();
        for (i, field) in variable.iter().enumerate() {
            let off = read_offset(self.fixed, field.offset_at);
            let next_off = variable.get(i + 1).map(|next| read_offset(self.fixed, next.offset_at));
            if off > body_len || next_off.is_some_and(|n| n < off) {
                return Err(BlockBodyError::BodyOffsetOutOfRange {
                    field: field.name,
                    off,
                    next_off,
                    body_len,
                });
            }
        }

        let fixed_count = |s: Option<&[u8]>, elem: usize| s.map_or(0, |s| s.len() / elem);
        let var_count = |s: Option<&[u8]>| s.map_or(0, variable_list_len);

        OperationKind::ProposerSlashings.check_count(
            fixed_count(self.proposer_slashings(), PROPOSER_SLASHING_SIZE),
            MAX_PROPOSER_SLASHINGS,
        )?;
        OperationKind::AttesterSlashings
            .check_count(var_count(self.attester_slashings()), MAX_ATTESTER_SLASHINGS_ELECTRA)?;
        OperationKind::Attestations
            .check_count(var_count(self.attestations()), MAX_ATTESTATIONS_ELECTRA)?;
        OperationKind::VoluntaryExits.check_count(
            fixed_count(self.voluntary_exits(), SIGNED_VOLUNTARY_EXIT_SIZE),
            MAX_VOLUNTARY_EXITS,
        )?;
        OperationKind::BlsToExecutionChanges.check_count(
            fixed_count(self.bls_changes(), SIGNED_BLS_CHANGE_SIZE),
            MAX_BLS_TO_EXECUTION_CHANGES,
        )?;

        if self.fork.since_gloas() {
            // Fulu leaves deposits to the state transition, not to gossip.
            self.check_no_deposits()?;
            OperationKind::PayloadAttestations.check_count(
                fixed_count(self.payload_attestations(), PAYLOAD_ATTESTATION_SIZE),
                MAX_PAYLOAD_ATTESTATIONS,
            )?;
            ExecutionRequestsView::check_counts(self.parent_execution_requests())?;
        }

        Ok(())
    }

    pub fn check_no_deposits(&self) -> Result<(), BlockBodyError> {
        match self.deposits() {
            Some(deposits) if !deposits.is_empty() => {
                Err(BlockBodyError::OperationCountOutOfBounds {
                    op: OperationKind::Deposits,
                    count: (deposits.len() / DEPOSIT_SIZE).max(1),
                    max: 0,
                })
            }
            _ => Ok(()),
        }
    }
}

#[inline]
fn read_offset(fixed: &[u8], at: usize) -> usize {
    u32::from_le_bytes(fixed[at..at + 4].try_into().expect("4 bytes")) as usize
}
