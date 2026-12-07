# Allocation and acceptance replay

Use the [enrollment handoff](acceptance-handoff.md) before any outside pilot or testnet write. These tools replay evidence; they do not enroll operators, collect payments, or certify organizational independence.

## Matched Allocation

Keep the same policy, exact future capacity plan, five groups, commit windows, and budget in both arms. Use an earlier epoch's pinned plan and proofs for history. `performance` ranks live jobs by the prior replayed capacity score, with static rotation breaking ties. `static` rotates groups by epoch and plan position without using the scores. Audit ordering stays static in both arms. The first three groups may launch at the round start; the other two launch after the same predetermined delay. All five slots remain reserved: delayed workers are not skipped, and this is not a market or a payment system.

```bash
mona allocation --policy policy.json \
  --plan history-plan.json --plan-id "$HISTORY_PLAN_ID" \
  --proofs history-proofs.json --proofs-id "$HISTORY_PROOFS_ID" --epoch "$HISTORY_EPOCH" \
  --target capacity-plan.json --target-id "$TARGET_PLAN_ID" --reserve-delay 10 \
  --mode performance > ranking.json
jq -cjS '.allocation' ranking.json > allocation.json
```

Independently replay and pin the allocation ID. Add `--allocation allocation.json --allocation-id "$ALLOCATION_ID"` to `mona-witness` alongside the [capacity-plan pin](pilot-booking.md#sign-and-replay). Witnesses reject nonprior history and a delay that would reach or exceed the signed commit cutoff. Run a separate control with `--mode static` under the same timing and budget.

For a local timing model, replace `--mode performance` with `--trace timing.json`. Supply one held-out record per live target intent: `intent_id`, `commit_window_ms`, and five `workers` entries (`group`, `elapsed_ms` from launch to commitment, and `matched`, whether this worker subsequently demonstrated matching bytes). The replay varies only launch order, counts a quorum when at least three matching workers commit before close, and preserves both wins and losses. A trace assumes worker times do not change with concurrency; it does not simulate notary outages, prove correctness, or establish an economic advantage. Keep `TIMING_MODEL_ONLY` results separate from the [pre-registered field study](shared-study.md).

## Finalized Validator Agreement

After independently replaying the approved capacity score and collecting the authorized finalized applications, use the same pinned plan, proofs and epoch from that run:

```bash
mona capacity --policy policy.json --plan capacity-plan.json --plan-id "$TARGET_PLAN_ID" \
  --proofs proofs.json --proofs-id "$TARGET_PROOFS_ID" --epoch "$TARGET_EPOCH" \
  --miners miners.json --validators validator-hotkeys.json --agreement applications.json
```

The validator file is an independently reviewed JSON array of hotkeys. The applications array contains one `submission` (the validator's canonical `submission.json` object), `inclusion_block`, and `application_block` per validator. Use bare lowercase block hashes from `.inclusion.block` and `.application.block` in the captured `application.json`. The read-only command is restricted to public testnet NetUID `677`. It requires two or more allowlisted distinct validators in one finalized application block, reconstructs each exact row from the score, verifies each successful commitment extrinsic, and checks reveal, attribution and permit at application. The on-chain row does not contain the receipt ID; keep each operator's input replay for evidence that they actually used that receipt. Matching rows do not establish independent control, active-stake economics, or clipping. Keep the [epoch contrast](revamp.md#testnet-preflight) separate.

## Paid Pilot Evidence

Agree terms before the pilot; pin `policy_id`, `deal_id`, sorted `fleets` (two `issuer`/`public_key` pins), a separate `reviewer` pin, a `payer` fleet alias, `fee_usd_micros`, `starts_at`, and `closes_at` in canonical `terms.json`. Use `mona pilot terms-id --terms terms.json` to derive the value both fleets use in their signed records. Do not wait for the second release to sign the first run.

- For each real release, `mona pilot pin-release --policy policy.json --receipt RELEASE.json` emits the receipt ID and exact build key. Approve the two distinct releases separately; retain the `releases.json` pin array and the matching `receipts.json` array. Preserve the buyer's and fleets' original operator records, not just this replay.
- Each fleet signs one run per release with `mona pilot sign --kind run --document RUN.json --issuer FLEET --key "$MONA_FLEET_SIGNER"`. The document contains `terms_id`, `receipt_id`, `wheel_digest`, `run_id` (a digest of the original run record), integer `observed_at` and `elapsed_ms`, `mode` (`shadow`, `staging`, or `production`), and `outcome` (`ALLOW`, `HOLD`, or `UNKNOWN`). Do not treat a retry as a second release.
- After close, an independent reviewer checks the real order, invoice, settlement, refunds and costs, and signs with `mona pilot sign --kind finance --document FINANCE.json --issuer REVIEWER --key "$MONA_REVIEWER_SIGNER"`. The document contains `terms_id`, `reviewed_at`, SHA-256 references `order_id`, `invoice_id`, and `settlement_id`, `settled_usd_micros`, `refunded_usd_micros`, and `costs`. Provide a `category`, `usd_micros`, and `record_id` for each in order: `audit_signing`, `compute`, `egress_retention`, `reserved_capacity`, `support`. Include evidence for zero categories, avoid double counting, and exclude TAO rewards from revenue. Keep raw billing records private unless the buyer approves publication.

```bash
mona pilot replay --policy policy.json --terms terms.json --terms-id "$PILOT_TERMS_ID" \
  --releases releases.json --receipts receipts.json --runs signed-runs.json --finance signed-finance.json
```

Pass signed fleet envelopes as a canonical JSON array; inputs are compact sorted JSON with no trailing newline. The replay binds `ALLOW` to fresh matching bytes and requires a complete two-fleet/two-release matrix plus reviewed net settlement of the agreed fee for `paid_repeat_attested`. Read the result fields, not just the command's exit code. The output reconciles net revenue, fully loaded costs and contribution; it verifies signatures, not accounting source documents, real identity, or actual fund movement. An invoice alone is not settlement and two releases are not a renewal.
