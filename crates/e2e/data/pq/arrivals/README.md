# PQ replay arrival curves

Run a distribution by name from the repository root:

```sh
just pq-aggregator --arrivals late-tight --deadline 7200 --policy one-shot --leanvm-cores 2
```

The defaults are `mainnet-late`, a 7,200 ms deadline, `reserve-top-up` policy and one prover core. The deadline measures milliseconds from slot start and controls both the planner and the proof read for aggregator position 0. CPU placement and the event log path are reported for each run.

| File | Source and intended load |
| --- | --- |
| `mainnet-late.curve` | Original Teku observations for mainnet slot 15560256 |
| `early-tight.curve` | PQ devnet 1, Lighthouse, slot 49414 committee 1 |
| `early-wide.curve` | PQ devnet 1, gossip, slot 49425 committee 0 |
| `two-waves.curve` | Lighthouse, slot 46801 committee 0. Scaling 146 early and ten post-deadline votes gives 1,404 and 96 votes |
| `late-tight.curve` | Lighthouse arrivals on confirmed missed slots, relative to the 3 s attestation deadline |
| `late-wide.curve` | Gossip arrivals for the same individual votes on the same missed slots |

The missed-slot curves pool first-seen timings for 27,272 matched individual votes across 147 slots in PQ devnet 1 slots 42144–49343. Canonical parent links confirm the missed proposals. Both observers saw the same signer and attestation data on the preceding canonical head. Both timestamps fell within the slot at or after its 3 s deadline. Each vote has equal weight. The observers are `ethpandaops/devnets/pq-devnet-1-lighthouse-geth-observe-1` and `ethpandaops/devnets-v2/xatu-tysm-pq-devnet-1-001` in the Xatu beacon API attestation and gossipsub beacon attestation tables respectively.

Scaling to 1,500 votes preserves the empirical arrival shape. The replay measures how each planner handles that load. It cannot infer how those networks would propagate a tenfold increase in traffic.

The [five-slot transition sequence](../sequences/transition.curve) replays consecutive Lighthouse committee 0 schedules from slots 49438–49442. Run it with `--arrivals @crates/e2e/data/pq/sequences/transition.curve`.

## Custom distributions

Use `--arrivals @path/to/file.curve`. The first line gives the number of votes per slot. Each following line contains a curve of ascending `milliseconds:percent` points, from 0 to 100 percent.

```text
votes=1500
500:0,1000:80,3200:100
```

A single curve repeats across the bundled fixture’s five slots. Multiple curves replay in order, one per trailing fixture slot. Only the final slot is printed in detail, and the event log covers every slot. To migrate an older percentile-only curve, prepend its original `votes=N` total.

| Policy | Aggregate scheduling |
|---|---|
| `reserve-top-up` (default) | Hold the first batch until it leaves just enough time for an equally large top-up. Later merges can use rate 1 when a closing merge still fits. |
| `rolling` | Forecast arrivals from observed votes, compare starting now with waiting, and replan a chain of rate-2 proofs. |
| `eager` | Start at the first vote and add waiting votes whenever the prover becomes free. |
| `one-shot` (baseline) | Wait until the latest planned start, then make one rate-2 proof. |
