# Mona: Shared Release Assurance

**Status:** Proposed on December 7, 2026. Shared witness/notary collection, receipt replay, the opt-in promotion and recall checks, and offline capacity accounting are implemented. Local tests exercise their trust boundaries; they do not establish independent operations, testnet application of the new scores, or paid demand.

**Pitch:** Publish one independently rebuilt Python release; every subscribing validator can verify the same receipt before deploying it. Revoke bad bytes once; every subscriber sees which of its pinned deployments is affected and which previously approved target is still safe to deploy under its policy.

## What has to change

Today Mona is a competent single-fleet guard with a subnet attached. Its [matched fault study](results.md) tied **35/40** in both arms, every pair tied, and its [last proven on-chain application](../evidence/chain.md#automated-validator-commitment) used a single validator and legacy scoring. The [v2 stress simulation](incentive-mechanism.md#reproduce-the-model) found a profitable coalition when two groups matched a bad reference and the honest witness was absent. Do not sell the tie, conditional challenge, or a finalized weight row as evidence that a subnet is better.

The new unit of value is **a verified artifact another operator does not have to rebuild**, plus cross-fleet recall and access to replacement build capacity when an administrative domain goes offline. The first customers are release maintainers and operators of Python Bittensor validator fleets. Ship for public, pinned pure-Python wheels first. Do not market matching bytes as proof that source code is safe or that an entire dependency closure has been reproduced.

Independent rebuilds and admission-time attestation checks already exist: see [rebuilderd](https://github.com/kpcyrd/rebuilderd) and [Sigstore Policy Controller](https://docs.sigstore.dev/policy-controller/overview/). Mona's differentiated claim is narrower: **a shared, revocable release receipt backed by independently operated capacity, with live consensus rewarding delivered coverage rather than repeated attestations.** Each half needs its own evidence. A shared receipt does not by itself need a blockchain.

## Product changes

1. **Shared Release Passport.** Derive a domain-separated build key from pinned project identity, source digest, recipe hash, dependency-input hashes, target and toolchain/runner identity. Bind the candidate separately to the publisher's signed intent and the receipt. Coalesce eligible requests for the same build key. A receipt for covered artifact hashes can be reused by any subscribing fleet whose local policy accepts its groups, provenance, freshness and revocation checkpoint. Recheck the staged bytes and local hash-locked dependency plan on every deployment; unverified dependencies get no implied coverage. Neither cache hits, retries nor new subscribers earn another build reward. A toolchain mismatch is a typed refusal, not evidence of dishonesty.
2. **Remove the authoritative reference.** Reserve five separately administered build seats for a new qualifying receipt; require three timely, exact matching results and verify the publisher opening against that digest. The reference builder can be one of those seats, never an extra vote. Freeze the roster, windows and candidate commitment before dispatch; one seat per verified administrative control domain, not per hotkey. Two colluding groups alone cannot authorize a false digest, assuming uncompromised keys and honest builders reproducing the pinned recipe. Quorum with a different digest is `HOLD`; no quorum or missing evidence is `UNKNOWN`. A provable transcript inconsistency can quarantine a receipt; one dissenting digest alone cannot veto an otherwise valid quorum. Independent adjudication can close or replace a bad receipt, never override a failed quorum. Source that builds identically but is malicious remains out of scope.
3. **Put the proof in the release path.** Add a GitHub Actions release check with shadow mode first, then optional required-check policy restricted to its expected check source. It shows why the candidate was allowed, blocked, or unknown and links to a downloadable proof. The same verifier runs immediately before existing PM2 promotion, preventing a release check from authorizing different bytes. Extend signed Fleet Recall into a monotonic status feed with polling and a push hint. On stale status or conflicting checkpoints, block new promotions and leave the current process alone. Report `affected`, `clear` or `unknown` from signed inventory as today; show a prior target only if its exact bytes and live policy still pass. Operators approve rollback; no blind downgrade.
4. **Pay for coverage, not the easiest jobs.** Preallocate paid jobs and deadline tiers before dispatch. Rotate reserved seats among eligible administrative domains; a reserve runs only after the predeclared cutoff. A missed assigned job counts against service reliability. Do not pay a latency race on identical output; pay for valid, timely, distinct capacity and make demonstrated reliability earn future assignments. Allow prospective builders to qualify with controlled audits before they take paid slots. Cap spend per publisher and rate-limit open intake: no self-generated workload can mint coverage credit.

### The hard parts, explicitly

- **Cold vs. warm:** For publisher-integrated jobs, freeze commitments before candidate disclosure, preserving the existing seal. A public wheel can already be known: treat a warm receipt as delivery of previously earned evidence, never proof that someone rebuilt a public digest. Fresh paid audits have independently selected owned inputs and expected outputs committed before dispatch, then revealed for validator replay. Separate audit and live denominators; report predictability and shared-infrastructure limits. A signed digest is not a proof of CPU cycles or of organizational independence.
- **Shared feed trust:** Content-address the public transcript and sign a monotonic checkpoint containing its parent revision. For this pilot, use three of four enrolled application notaries for a checkpoint; honest notaries must never sign competing successors or a history that does not extend their last checkpoint. Quorum intersection with one faulty notary leaves an honest overlap. Replaying signed receipts and checking bytes remain mandatory. Those notaries are an application policy, not a count of Subtensor permits. With stalled notaries or unavailable logs, no fresh allowance. Do not ship a custom blockchain.
- **Reproducibility:** Start from the shipped build runner, existing wheel diagnostics, and pinned identity. Run the same clean build on four separately provisioned environments and record runtime, kernel, architecture, locale, build-path, ZIP and wheel digests. Capture two outside administrators, not four aliases for one team. Compare a new mismatch at the ZIP-member level. Keep the original unexplained wheel discrepancy labeled unknown unless that wheel is supplied and examined.

## Make Bittensor earn its place

The operator gate works from signed, replayable evidence on release time. Bittensor settles relative miner contribution at epoch time. **Yuma does not authorize installs or tell whether a wheel is safe.** The signed journal checkpoint, reserved seats, audit outcomes and integer scoring version must be fixed before validator submission. Validators replay the same checkpoint; they do not accept a trusted score supplied by an API.

Start with a simple, falsifiable scoring rule. For a group, `live` and `audit` are the fraction of its assigned live and audit points delivered correctly and by deadline; missed work is zero. Denominators are frozen in the assignment ledger. Initially use unit points, publish assignments and results, and weight the two fractions 80:20. Compute a reliability factor between 0.8 and 1.0 from the previous 16 eligible assigned-job outcomes, including misses; qualification provides the first real audit history. The score is `floor(1_000_000 * reliability * (0.8 * live + 0.2 * audit))`, computed with integer arithmetic. Only groups with a current correct live contribution receive a weight. Both fractions need nonzero denominators for a scored epoch; if work volume or the resulting row cannot meet the runtime requirements, record it and do not submit substitute weights. Freeze parameters and the token-independent service budget before evaluation. If skipping work is more profitable under measured audit and payout assumptions, change the design and retest; do not label it incentive-compatible on simulation alone.

**Live acceptance on NetUID 677:** First read effective permits, active stake, current runtime, epoch/tempo, minimum/maximum weights, weight version, rate limit and commit-reveal setup from finalized state. A read-only spot check at finalized block `8604698` (`d677b3633e91e5f7f57cb4fa5f1ff0638de60f01aa2987fe19a0174445923e59`) returned only UID `0` with a permit. Enroll enough witnesses and three permitted validators for two agreeing validators plus one separately controlled experimental deviator. Predetermine the honest active stake needed for the runtime's actual consensus threshold and use only testnet accounts assigned to this experiment. First reproduce the existing v2 score on chain, then run the same acceptance for the revamp's new scoring version. Validators replay the shared checkpoint; the observer verifies finalized commitments and applied rows, then captures a subsequent epoch's consensus cap and miner incentives. Compare an all-honest control with a deviating row overrating one test miner, holding target mapping, eligibility and starting conditions fixed or accounting for differences. Publish runtime version, block/extrinsic hashes, applied rows, active stake, cap and observed incentive; a `WeightsSet` event alone is not clipping evidence. The [official Subtensor epoch implementation](https://github.com/RaoFoundation/subtensor/blob/3efc1d78cd9f64f8e27a40cada82669295782f5f/pallets/subtensor/src/epoch/run_epoch.rs#L379) distinguishes stake-weighted clipping from the incentive calculation. Bootstrap permits and witness capacity before expanding product scope. Localnet is useful for rehearsal but must remain labeled as such.

**Decisive comparison:** Pre-register before trial collection. Use the same release corpus, request stream, artifact cache, resource and cash budgets, recruiter pool eligibility, and deadlines in three arms: (A) a well-run centralized service with warm cache, diverse regions and independent vendor procurement, (B) federated operators sharing receipts with static assignment and no token weights, and (C) Mona with the same federation and auditable, reliability-based assignment/rewards. Include normal operation, correlated administrator outage, provider outage, digest mismatch, and supply turnover. Measure paired clean approvals by deadline, unsafe approvals, independent reserved/provided capacity, failover lag, and total assurance cost; report normal and fault strata, every tie and loss, and uncertainty. Preserve the existing negative result as a separate study.

Candidate success criteria to freeze **before** data: at least 80 paired release windows with repeated artifact requests from multiple fleets; no observed false approvals and no safety regression against either baseline; at least a 10-point timely-clean-approval gain over A on the predeclared administrative-outage stratum at equal cost; and at least 15% lower cost per timely valid receipt than B, or 15% more timely valid receipts at equal cost, under predeclared slot turnover. Power the comparison against the minimum effect before fixing the final sample size. The C-vs-B test evaluates the reward/assignment system as a package, not the causal effect of a token. Only claim the narrower result unless a further ablation holding scoring and assignment constant actually isolates Yuma-mediated settlement. If B matches C, the right answer is a federated release product and a lower Track 1 ballot.

## Distribution and costs

- **Sell to a fleet, distribute through a publisher.** Recruit one willing maintainer of a validator tool and two unrelated validator fleets already scheduling upgrades for it. Publish a real pilot release with a reusable receipt; both fleets run the same check in shadow mode and consent to a redacted case study. Reduce onboarding to a pinned sample workflow, one local policy and a non-blocking check. Track time to first successful verified deploy, return for a second real release, and time-to-identify affected versions in a recall drill. The point is repeat use, not installs or stars.
- **Charge for an operational result.** Keep local verification free. Offer a prepaid fleet assurance plan for a release quota, defined evidence retention, recall delivery and reserved capacity; pay builders per eligible covered job and reserve SLA. Meter labor, cloud invoices, reserved idle compute, audit/fallback overhead, signing, bytes retained, network egress and support. Model contribution margin with **zero token revenue** and include sensitivity to cache reuse and lower traffic. Price discovery is a customer conversation, not a token model. Gate a high economics score on actual metered cost, positive realized pilot contribution margin at the price paid, and a credible repeat-use sensitivity case.
- **Prove the intended scaling property.** Sweep 1, 3, 10 and 25 fleets consuming the same build keys. Log cold witness executions, cache verification latency, required revalidations, cost per protected deploy and emitted recall latency. Reused evidence should not create new paid build jobs in a stable policy window. Distinct recipes, architectures or toolchains are separate work, and correlated expiry or revocation can cause a cold surge. Bound queues, job size and per-publisher work; leave OCI, another dashboard, a new token, and probabilistic safety claims out of this sprint.

## Conditional ballot

| Criterion | Previous | Target | Evidence that would earn the increase |
| --- | ---: | ---: | --- |
| Incentive design | 18/30 | 28/30 | Bad reference plus two colluders cannot authorize; audit and assignment payoffs tested against skipping, copying and capture; reproducible challenge and epoch receipts |
| Technical execution | 22/25 | 24/25 | Two fleets verify one proof, altered bytes block, signed recall identifies exact deployments, and a clean replay plus finalized v2/Yuma evidence backs the demo |
| Market relevance | 10/15 | 12/15 | Outside fleets use it on real releases; measure time and duplicate build work saved, not incidents hypothetically prevented |
| Bittensor fit | 6/10 | 9/10 | Verified independent validators applying the new score, minority overrating clipped under the stated conditions, and reward/assignment value beyond federation |
| Scaling and economics | 5/10 | 9/10 | Equal-budget comparison win, reuse under load, itemized paid pilot margin without TAO revenue |
| Go-to-market | 4/10 | 9/10 | Two unrelated fleets repeat, one actually pays, and a maintainer can distribute enrollment through its release workflow |
| **Total** | **65/100** | **91/100** | **Conditional judge's ballot, not a prediction or a claimed score** |

## Build order and decision points

1. **First 72 hours:** Produce the bounded, read-only permit/epoch preflight; get commitments for outside validators, builders and pilot fleets. Write the comparison design before data collection. Do not buy time by silently changing chain parameters. Resolve license and submission requirements separately.
2. **First deliverable:** In `src/mona_subnet/`, add a new receipt and assignment schema, deterministic replay and the multi-domain quorum; in `src/mona/`, add cached receipt verification and a release check. Preserve legacy observations. Test distinct-group accounting, valid cross-fleet reuse, changed staged bytes, stale status, forks, missing evidence, crash recovery and repeat-safe payouts.
3. **Judge's demo:** One outside publisher, one sealed release, two distinct fleets, one paid verification job and reusable proof. Show an altered candidate rejected and a live recall, then replay the on-chain scoring experiment. Give judges a deterministic local reproduction and separate dated external evidence. No video footage of pending transactions presented as success.
4. **Go/no-go:** If permits or independent participants do not land, run the local acceptance and publish the exact missing resources. If the matched study ties again, keep the shared guard and kill the unsupported subnet-advantage claim. If repeat paid demand does not land, keep GTM below 9. None of these gaps can be made up by a nicer interface.

## Implementation checklist

Each slice gets a separate, reviewed commit. The legacy install gate and historical chain replay must keep passing throughout. No new assurance appears in the README until its evidence can be replayed.

Use the [external acceptance handoff](acceptance-handoff.md) to enroll operators and collect evidence for the live and commercial gates independently of the local demo.

The [pilot booking flow](pilot-booking.md) turns signed fleet demand into a capped capacity plan. Witnesses can opt in to that exact plan before building; payment, live validator agreement, and measured economics remain separate evidence gates.

| Order | Deliverable | Acceptance gate |
| --- | --- | --- |
| 1 | Portable receipt: new intent type, trusted policy, build key, replay of the closed commit/reveal transcript, three-of-five witnesses, three-of-four transcript notaries, and a read-only `mona receipt verify` | Same proof verifies in two separately configured process invocations given the same trust roots. Wrong bytes fail; missing groups are unknown; wrong build inputs, cloned keys, a modified transcript and stale receipts cannot become a match. No promotion or payment. |
| 2 | Driver and release integration: record the new intent in the existing crash-safe journal, issue attestations only from independently verified local journals, and add a pinned shadow CI recipe | Real isolated builds and WAL-safe restart tests; each notary can replay before signing; a single journal or publisher cannot generate three valid signatures. |
| 3 | Shared status and recall: signed versioned checkpoints, persistent per-fleet high-water mark, revocation and equivocation handling, then opt-in deploy integration | Unavailable or stale status cannot allow a new deploy; conflicting histories fail closed, both fleets see revocation, and an unrelated deployment continues untouched. |
| 4 | Chain verification: bounded read-only preflight, complete eligibility/parameter capture, and a multi-validator receipt and epoch verifier | Preflight reports present permits and missing resources without a wallet. Replay legacy, apply v2, then demonstrate the revamp row and actual clipping when three permitted testnet validators are available. |
| 5 | Assignments, capacity, audit and payment ledger | Frozen budgets and deterministic scoring; duplicate requests produce no double payment; missed slots count; compare to static assignment and preserve all adverse payoffs. |
| 6 | External proof and submission | Commit the study design before collection, run all three arms, confirm two repeat fleets and one paid pilot, then submit only the replayable claims. |

The live preflight and recruitment are critical-path work, not reasons to delay the local verifier. Make no new commitments, stake changes or subnet writes while preflight is blocked. Keep the wider ecosystem scope out of submission until a Python-wheel release has been covered end to end.

## Offline receipt workflow

`mona receipt --policy policy.json` uses a locally provisioned, canonical `SharedPolicy` with five distinct build groups, four notary keys, the publisher key, the subnet instance and the policy age limit. The policy is an input, never accepted from the publisher's receipt. The operator also pins the expected build key independently from the intended source, recipe, build inputs, toolchain and wheel target. A receipt may be shared; authorization and revocation state may not be inferred from it.

Given a signed shared intent and a closed journal, prepare the portable transcript. Each notary repeats the replay against its own journal and signs on its own machine; use its already provisioned application key outside the repository, not a wallet key. The offline commands do not replicate intake; use the shared intake workflow to collect separately. Three copies of one collector's journal are not independently observed evidence.

```bash
mona receipt --policy policy.json prepare --intent intent.json --journal local.sqlite3 > transcript.json
mona receipt --policy policy.json attest --intent intent.json --journal replica.sqlite3 \
  --issuer notary-a --key "$MONA_NOTARY_KEY_FILE" > notary-a.json
mona receipt --policy policy.json assemble --transcript transcript.json --build-key "$MONA_BUILD_KEY" \
  --attestation notary-a.json --attestation notary-b.json --attestation notary-c.json > receipt.json
mona receipt --policy policy.json verify --receipt receipt.json --build-key "$MONA_BUILD_KEY" \
  --wheel "$STAGED_WHEEL"
```

`verify` checks the three-of-four signed transcript, publisher opening, in-window witness commitments, signed build evidence, and candidate SHA-256. It exits `0` for `MATCH`, `10` for `MISMATCH`, `11` for `UNKNOWN`, or `2` for invalid, expired or untrusted input. Offline `MATCH` covers one wheel's bytes, not dependency safety, status freshness, or authorization to deploy.

### Shared neurons

- Provision a read-only `SharedPolicy` pin file on every host. Put a copy of the approved `core.json`, signed shared `intent.json`, `build.json`, and the hashed `source/` into `INBOX/<intent-envelope-id>/`. Only copy signed `candidate.json` to the validator inbox after commit close. Do not prepublish the artifact or its digest for a paid cold build.
- Each notary runs `mona-validator --shared-policy policy.json --notary notary-a --inbox INBOX --state STATE --port 8787` with a different signer and independent state. The listener is loopback-only. For remote builders, provision HTTPS reverse proxies and keep signer directories outside the checkout. Do not pass `--submit-testnet` to claim shared scoring is live.
- Each witness runs `mona-witness --shared-policy policy.json --endpoint https://notary-a.example --endpoint https://notary-b.example --endpoint https://notary-c.example --inbox INBOX --state STATE --seat seat-a`. It builds in the isolated runner and spools one sealed opening. Its delivery markers are per endpoint, so retrying one notary does not create another build or new nonce. Set the existing `MONA_SIGNER_DIR` to the operator-provisioned directory containing only role keys.
- Each notary verifies its own closed journal. It normalizes verified receipt timestamps to phase boundaries so seconds of network skew do not alter an otherwise identical transcript. The signed portable transcript does **not** report observed wall-clock receipt times; these remain in the local SQLite journal. The full independently received message sets must agree for three declarations to assemble. Inconsistent delivery can therefore result in no certified proof, not a relaxed quorum.
- `MONA_TEST_SHARED_REAL=1 pytest -q tests/test_shared_receipts.py` exercises three isolated builds, three local HTTP journal replicas with different receive clocks, restart replay, status and scoring. These processes share one host and are not evidence of independent administrative control.

### Shared Status And Promotion

Status is a short-lived, cumulative SHA-256 denylist certified by three of four notaries. `mona receipt --policy policy.json status-attest --checkpoint next.json --state notary.sqlite3 --issuer notary-a --key "$MONA_NOTARY_KEY_FILE"` signs a new checkpoint. Pass `--history current.json` after revision 1. `status-assemble` takes the same optional history and three `--declaration FILE` arguments. Distribute the resulting complete canonical JSON atomically. This pilot bounds the complete chain and denylist at 256 entries each: rotate to a newly enrolled policy in a controlled cutover before capacity is reached, never delete an entry to fit.

Enable the additional guard in an existing operator profile:

```toml
[shared_release]
policy = "shared-policy.json"
receipt = "shared-receipt.json"
status = "shared-status.json"
build_key = "<independently pinned build key>"
```

`mona check` is read-only; `mona upgrade --promote` persists the verified status high-water mark and rechecks the exact staged plan before switching. Missing status, expiry, rollback, and same-or-later conflicting history cannot authorize a promotion. A certified fork encountered on a write persists a refusal across restarts. Shared status joins signed Fleet Recall inventories; it never rewrites the running process. The legacy publisher, dependency and adapter policies still apply: the new layer adds a gate, not a bypass. Feed delivery and approval of a previous rollback target remain operator actions.

### Capacity Replay

`mona capacity --policy POLICY --plan PLAN --plan-id PLAN_ID --proofs PROOFS --proofs-id PROOFS_ID --epoch EPOCH` replays a pinned capacity plan and a pinned set of verified receipts. A job reserves five contracted slots within the per-epoch budget and publisher quota. Exact build keys and intent IDs cannot be duplicated, late or missing submissions do not earn service credit, and audit credit requires the committed expected output. Stable payable IDs are for invoice deduplication. The replay makes no payment and does not submit weights; live routing, contract pricing and proof-feed completeness still require external validation. The published score is an integer, weighted by live and audit accuracy at 80:20, scaled by the previous 16 delivered/assigned results. A lack of current live success, audit assignments, or past outcomes produces zero, not synthetic history.

## Testnet preflight

Run from the repository root using the environment with the `chain` extra installed:

```bash
timeout 45s env PYTHONPATH=src python scripts/audit_testnet.py --preflight
```

This checks one finalized state, prints JSON, and never opens a wallet or submits a transaction. Exit `2` means missing prerequisites or an invalid read; `0` only means the minimum role counts and current commit configuration are present. It does not establish stake distribution, group independence, weight application, or Yuma clipping. Run it again after registration and verify active stake and target assignments before writing any experiment weights.

After a testnet experiment, capture one finalized epoch with `--epoch-block BLOCK_HASH`, or compare the control and deviation with `--contrast-epochs CONTROL_HASH DEVIATION_HASH --deviator-uid UID --target-uid UID`. Run either option with the same timeout. The contrast requires the same runtime, hotkey mapping, active stake and honest weight rows; it reports whether the observed changes are consistent with clipping, not final acceptance. Keep the commitment and application receipts and the operator-control evidence alongside these snapshots.
