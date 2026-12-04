# PQ replay arrival curves

Run a distribution by name from the repository root:

```sh
just pq-aggregator --distribution late-tight --deadline 7200 --strategy one-shot --leanvm-cores 2
```

The defaults are `mainnet-late`, a 7,200 ms deadline, `predict-merge-time` strategy and one prover core. The deadline measures milliseconds from slot start and controls both the planner and the proof read for aggregator position 0. CPU placement and the event log path are reported for each run.

The warm-up slots and the measured slot use the same logical 12-second clock. After a read, the replay skips idle time up to the next vote or read once outstanding proofs and queued votes have finished. Slot transitions and later votes still run at their scheduled replay times. The summary shows the wall time skipped, and event log timestamps include that offset.

The distribution sets the number of scheduled votes per slot. The beacon state fixture supplies their signers and signatures. Its 50,000 validators form one committee per slot across a 32-slot epoch, so each committee has 1,562 or 1,563 members. For `two-waves`, the replay sends 1,500 votes. Coverage at the deadline is the number of votes in the returned proof divided by the distribution's total, so a proof containing all 1,500 scores 100%.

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

The [five-slot transition sequence](../sequences/transition.curve) replays consecutive Lighthouse committee 0 schedules from slots 49438–49442. Run it with `--distribution @crates/e2e/data/pq/sequences/transition.curve`.

## Custom distributions

Use `--distribution @path/to/file.curve`. The first line gives the number of votes per slot. Each following line contains a curve of ascending `milliseconds:percent` points, from 0 to 100 percent.

```text
votes=1500
500:0,1000:80,3200:100
```

A single curve repeats across the bundled fixture’s five slots. Multiple curves replay in order, one per trailing fixture slot. Only the final slot is printed in detail, and the event log covers every slot. To migrate an older percentile-only curve, prepend its original `votes=N` total.

## Replay strategies

At the deadline, the replay reads the latest completed proof and counts the votes it contains. A merge adds a batch of votes to the proof.

| Strategy | How it chooses when to prove | Example from replay |
|---|---|---|
| `predict-merge-time` (default) | Estimates how long proving takes. With 400 votes waiting, it asks whether it has time to prove those 400 and add 400 more. If there is time to spare, it waits for a larger first batch and checks again. | On `early-tight`, it served 1,492 of 1,500 votes. |
| `predict-distribution` | Uses observed vote arrival times to estimate how many more votes are likely to arrive. Before each merge, it compares proving now with waiting for a larger batch and chooses the plan expected to cover more votes by the deadline. Every merge produces a rate-2 proof. | On `mainnet-late`, it had the highest median across warm slots at 1,384.5 votes. |
| `greedy` | Starts proving as soon as the first vote arrives. As the prover becomes free, it adds waiting votes in batches that fit before the deadline. | On `late-tight`, it served 1,107 votes, the most in that slot. |
| `one-shot` (baseline) | Collects votes for a single rate-2 proof. It starts as late as its proving-time estimate allows. Votes arriving after that point miss the proof. | On `two-waves`, its single merge captured the 1,404-vote first wave. The remaining 96 votes arrived later. |

All examples use a 7.2 s deadline on one host. The devnet examples use two prover cores and one slot per distribution in a five-slot sequence. The `mainnet-late` median covers four warm slots on three cores.
