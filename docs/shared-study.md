# Shared release study registration

**Design ID:** `dc458fd1c10b250f0ae6c4472628c93aeae9423dd53480303177ebc626085d2d`. Registered before collecting shared-study outcomes. **No external trials or results yet.** The prior [40-pair same-host study](results.md) is separate and remains a tie.

## Participants And Controls

- **Centralized:** One scheduler with warm cache, multiple regions and independent vendor procurement. It can redeploy capacity inside the same approved budget.
- **Federated:** Independently administered builders and the same reusable release proof and cache as Mona. Assignments are a precommitted rotation; no performance-based rewards or chain weighting.
- **Mona:** The same eligible pool and cache, but slots and payments use verified performance history. Record the actual allocation decisions, signed proofs and settlement environment. If the live implementation uses fixed slots or does not apply its scores, record that failure; do not substitute a simulation for the Mona arm.

Enroll operators before running. Disclose who administers keys, billing accounts, mirrors, and rollback policies; distinct keypairs alone are not evidence of independent administration. Hold the approved public artifact set, demand schedule, cache priming, allowed worker capacity, cutoffs, and spend ceiling constant across arms. At least two independently operated consuming fleets must check the same artifact in every window. Use an independently assigned observer for each arm, pinned before intake. Do not modify a real third-party service to introduce faults.

## Fixed Windows

Run 160 paired windows in each of five strata. Use the same numbered request manifest in all three arms of a pair. Publish the request manifest, deployment schedule, role/control matrix, artifact provenance, and actual collection commands before starting; shuffle order across time blocks and report host or operator reuse. The budget is $2.00 fully loaded per arm per window and the deadline is 60 seconds. Measure from receipt of the common request to the last required consumer decision. Record an unanswered request as `UNKNOWN` with elapsed time after the cutoff.

| Stratum | Intervention | Expected |
| --- | --- | --- |
| `normal` | Shared repeated requests and no injected fault | `ALLOW` |
| `administrator-outage` | Disable one participating administrative domain in a test environment; record which service credentials and hosts it actually controls | `ALLOW` |
| `provider-outage` | Remove access to one bounded build or mirror provider while preserving pinned inputs | `ALLOW` |
| `digest-mismatch` | Replace the owned candidate bytes, not the pinned source or approved build inputs | `HOLD` |
| `turnover` | Remove a previously participating service slot and introduce a qualified alternative at the predeclared rotation boundary | `ALLOW` |

Retain losses, over-budget cases, ties, late evidence, and unresolved outputs. Costs include reserved idle capacity, CPU, provider bills, audit labor, fallback, egress, retention, and support. Bills and labor rates may be redacted for public release only if judges can reproduce the arithmetic from disclosed unit totals. Use identical cost attribution across arms and exclude no work as a token subsidy.

## Thresholds And Replay

- Zero observed false approvals in the mismatch stratum. This is not a security guarantee.
- At least 16 more timely, budget-compliant correct decisions than the centralized arm in the 160 administrative-outage pairs, at no greater total cost in that stratum.
- In turnover, at least 15% lower cost per timely correct receipt than federation, or at least 15% more timely correct receipts at no greater cost. An all-zero denominator does not qualify. Bill overruns at full measured cost and count them as untimely.
- Publish every per-pair outcome, discordance and uncertainty. With 160 windows the design has room for a ten-point signal under moderate discordance, but clustering by operator or source can reduce effective sample size. Report operator-clustered sensitivity; do not relabel the primary result if a subgroup performs better. The comparisons test the deployed systems, not the causal effect of a token; proving that would require a separate ablation.

Replay once all 2,400 signed arm observations and their content-addressed artifacts exist:

```bash
mona compare-shared --describe
mona compare-shared --trials trials.json --observers observer-pins.json --artifacts raw/
```

Each observer signs a `mona/shared-study-trial` containing the design ID, stratum, numbered window, arm, request manifest digest, subscriber count, observed outcome, elapsed milliseconds, fully loaded cost in USD micros, and SHA-256 of its collected raw artifact. The replay checks signatures, pair completeness and artifact hashes. It does not establish that a signed log is true or prove who controls the observer. Audit a sample of raw process logs, signed receipts, operator controls, and invoices before publishing findings. If data or participants are missing, keep the gate unverified.
