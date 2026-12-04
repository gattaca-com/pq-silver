# PQ replay arrival curves

Each curve gives milliseconds after slot start and the cumulative percentage of votes received. Use `just pq-aggregator --votes 1500 --arrivals @crates/e2e/data/pq/arrivals/missed-wide.curve` from the repository root. The normal recipe uses the historical mainnet curve with 1,548 votes.

| File | Source and intended load |
| --- | --- |
| `mainnet.curve` | Original Teku observations for mainnet slot 15560256 |
| `early.curve` | PQ devnet 1, Lighthouse, slot 49414 committee 1 |
| `steady.curve` | PQ devnet 1, gossip, slot 49425 committee 0 |
| `two-waves.curve` | Lighthouse, slot 46801 committee 0. Scaling 146 early and ten post-deadline votes gives 1,404 and 96 votes |
| `transition.curve` | Five consecutive Lighthouse committee 0 schedules, slots 49438–49442. Use `--slots 5` |
| `missed-narrow.curve` | Lighthouse arrivals on confirmed missed slots, relative to the 3 s attestation deadline |
| `missed-wide.curve` | Gossip arrivals for the same individual votes on the same missed slots |

The missed-slot curves pool first-seen timings for 27,272 matched individual votes across 147 slots in PQ devnet 1 slots 42144–49343. Canonical parent links confirm the missed proposals. Both observers saw the same signer and attestation data on the preceding canonical head. Both timestamps fell within the slot at or after its 3 s deadline. Each vote has equal weight. The observers are `ethpandaops/devnets/pq-devnet-1-lighthouse-geth-observe-1` and `ethpandaops/devnets-v2/xatu-tysm-pq-devnet-1-001` in the Xatu beacon API attestation and gossipsub beacon attestation tables respectively.

Scaling to 1,500 votes preserves the empirical arrival shape. The replay measures how each planner handles that load. It cannot infer how those networks would propagate a tenfold increase in traffic.

A one-line file repeats its curve in each slot. A multi-line file supplies one curve per replayed slot, in chronological order. Each slot receives the number of votes requested by `--votes`. The transition fixture preserves the observed order across the epoch boundary.
