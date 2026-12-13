# Partial PQ aggregate gossip

Both forms use the PQ GossipSub topic `/eth2/{fork_digest_hex}/beacon_aggregate_and_proof/ssz_snappy`. A full publication carries the existing Snappy-compressed SSZ `SignedAggregateAndProof`. A partial exchange carries a signed header and transfers the STARK proof in requested chunks.

## Negotiation

Partial exchange requires `/meshsub/1.3.0`, `ControlExtensions.partial_messages = true` in the first RPC on the stream, and subscription capabilities on the exact topic and fork digest. `requests_partial` implies `supports_sending_partial`. A new subscription replaces the previous flags.

Silver’s `partial_aggregates` setting selects `off` (full gossip only), `send_only` (serve chunks), or `enabled` (serve and request chunks, the default). A sender that can serve an aggregate sends a header offer to eligible peers requesting partials. It uses full gossip for peers that do not request them and when it cannot serve the chunks. [GossipSub schema](../crates/gossip/src/protobuf/gossipsub.proto) · [Recipient selection](../crates/peer/src/manager/promises.rs)

## Wire format

Each length-prefixed GossipSub RPC carries at most one `PartialMessagesExtension` in field 10. Its `topic_id` is the UTF-8 wire topic. The remaining fields carry uncompressed bytes. Multibyte integers are little-endian.

| Field | Layout |
|---|---|
| `group_id` | `version:u8 ‖ slot:u64 ‖ message_root:Bytes32`. The version is `0x01`. The root is the SSZ hash-tree-root of the unsigned `AggregateAndProof` message. |
| `parts_metadata` | `have:u64 ‖ want:u64 ‖ full_id?:Bytes20`. Bit *i* marks proof chunk *i*. The masks must be disjoint. The optional ID is the standard GossipSub ID of the full publication. |
| `partial_message`, header | `0xff ‖ proof_length:u32 ‖ proof_tree_root:Bytes32 ‖ SignedAggregateHeader`. The proof tree root is the root before the SSZ length mix-in. |
| `partial_message`, chunk | `index:u8 ‖ siblings:Bytes32[6] ‖ proof_bytes`. Siblings are ordered from the chunk subtree up to the proof tree root. |

`SignedAggregateHeader` is the SSZ container `{message, signature: XMSSSignature}` with message `{aggregator_index: uint64, aggregate: Attestation, proof_chunks_root: Bytes32}`. The `aggregate` is the entire PQ attestation, including `AttestationData`, `committee_bits` and `aggregation_bits`. One committee bit selects the committee. The aggregation bitlist identifies participating positions within that committee. The existing 2,404-byte XMSS signature signs the same root because `proof_chunks_root` equals the SSZ `ByteList` root of the full proof. [Wire encoding](../crates/gossip/src/partial/aggregate.rs) · [SSZ layouts](../crates/ssz/src/ssz_view/pq.rs)

## Chunking and validation

1. Split the proof bytes into consecutive 16 KiB chunks. The proof length is 1 byte to 1 MiB, so at most 64 chunks are sent. The last chunk carries only its remaining bytes. Merkleize each chunk as 512 32-byte leaves, zero-padding short and absent chunks. Merkleize the 64 subtree roots into `proof_tree_root`. Use SHA-256 at each node. Compute `proof_chunks_root = SHA256(proof_tree_root ‖ proof_length:u256)` to mix in the actual byte length.
2. On an offer, check the canonical header, proof length, proof commitment, and group slot and root. Beacon State checks the slot, target epoch, attested block, committee and participants, aggregator selection, and the XMSS signature using the aggregate-and-proof domain and duty leaf. It can skip a header early if that aggregator was already accepted for the target epoch, or if one verified aggregate for the same slot, committee and `AttestationData` already covers all offered participants. Coverage across several aggregates keeps the offer eligible for verification. An accepted header is required before requesting any chunks or the full fallback.
3. Accept a chunk only from the peer currently asked for that index. Check its exact expected length, Merkleize its bytes and verify its six siblings against the header’s proof tree root. The low-to-high index bits give the path from the subtree to the root. Store verified bytes at `index × 16 KiB`. A newly accepted full aggregate can satisfy or supersede an outstanding fetch.
4. Once all chunks are present, rebuild the original `SignedAggregateAndProof`. The common full gossip path computes the same ID, deduplicates the message, and applies normal aggregate validation, including verifying the STARK proof against the participants’ attestation statements. Only an accepted full object can seed a new set of offers. [Header and full validation](../crates/beacon_state/tile/src/tile/gossip.rs) · [Fetch and reassembly](../crates/control/src/partial_aggregates.rs)

## Exchange

An offer advertises the available chunks and the full ID. Requests carry `have` and `want` without a payload. Silver retries missing chunks after 250 ms. If the fetch is still incomplete 750 ms after the first offer and the header passed validation, Silver can send a standard `IWANT` for the full publication. Partial offers and fetches are kept for the current and previous slots.

```mermaid
sequenceDiagram
    participant S as Serving peer
    participant R as Receiving peer
    participant B as Receiver Beacon State
    S->>R: Offer (have, full ID, signed header)
    R->>B: Check header and participant coverage
    alt Invalid or already covered
        B-->>R: Skip this offer
    else Accepted header
        B-->>R: Fetch proof
        R->>S: Request missing chunks (have, want)
        loop Requested chunks
            S-->>R: Index, Merkle branch, bytes
            R->>R: Verify and store chunk
        end
        alt Proof complete
            R->>R: Rebuild SignedAggregateAndProof
        else Incomplete after the fallback delay
            R->>S: IWANT (full ID)
            S-->>R: Full SignedAggregateAndProof
        end
        R->>B: Full aggregate for gossip validation, including STARK
    end
```

Aggregates and data columns share the Partial Messages extension and subscription negotiation. Control assembles aggregate proof chunks in `PartialAggregates`, while data-column cells go through `PartialExchange` and `CellIngress`. [Control wiring](../crates/control/src/tile.rs)
