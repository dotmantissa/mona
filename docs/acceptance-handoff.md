# Mona external acceptance handoff

The shared demo is a same-host rehearsal. Agent accounts, distinct keys under one administrator, testnet rewards, and self-funded payments cannot close the external gates. Collect and review the following evidence before changing any submission claim.

Use the [replay runbook](acceptance-replay.md) to pin launch orders, verify multiple finalized rows, and reconcile signed pilot records after collection.

## Independent operators

1. Enroll a consenting outside publisher, five independently administered build seats, four separately administered application notaries, and two independent consuming fleets. Before the comparative study, also pin one separately assigned observer per arm. Use the [shared intake runbook](revamp.md#shared-neurons) and the [study controls](shared-study.md#participants-and-controls).
2. Ask each participant for only public enrollment data: role and seat, public key, signed proof of possession, intake endpoint or testnet hotkey if applicable, and permission to publish an agreed redacted record. Record who can administer or recover each key, host, CI account, mirror, billing account, and deployment or rollback decision. Check the declaration against operator-provided evidence. Disclose shared control rather than counting it twice.
3. Each participant provisions its own signer on its own host. Builders pin separate participant and workflow keys. Notaries keep separate intake and status journals. Each fleet pins the same canonical shared policy and approved build key independently; it retains its existing release and promotion policies. Exchange public pins, never private keys or wallet recovery material.
4. Start with one consented shadow round. Retain build evidence, each notary's original timestamped intake, the 3-of-5 witness and 3-of-4 notary receipt, both operators' decision records, and their signed inventories where deployed. Verify the same receipt in both fleets. For an authorized staging drill, issue a signed status update and verify recall and rollback refusal. Label shadow checks and staging results separately from production enforcement.

## Live multi-validator acceptance

Use testnet only. Run a bounded read-only preflight before asking anyone to sign a transaction:

```bash
timeout 45s env PYTHONPATH=src python scripts/audit_testnet.py --preflight
```

The [December 7, 2026 preflight](../evidence/shared-preflight-677.json) exited `2` at finalized block `8604935`: only UID `0` had a permit, and two nonvalidator UIDs were present. Rerun after enrollment; the saved snapshot is not a substitute for a fresh permit check.

- Require three permitted validator hotkeys, five eligible nonvalidator witness hotkeys, and the approved target mapping on finalized NetUID 677. Registration alone is not a permit. Verify active stake, runtime settings, the actual consensus threshold, and the two honest validators' share before accepting a control/deviation plan. Keep chain keys with the participating operators.
- Freeze the shared policy, capacity plan and proofs, epoch, hotkey mapping, and expected rows before any submission. Each validator independently replays `mona capacity` and adds `--validator` and `--miners` for a read-only proposal. Compare receipt IDs, epoch, and expected weights. Preserve the proposals and the reviewed [testnet scope](revamp.md#make-bittensor-earn-its-place).
- Run legacy v2 acceptance and then shared capacity weights under the agreed scope. For capacity, `--submit-state` is an explicit testnet write opt-in with separate state per validator; use only operator-approved signers and reuse the state when reconciling. Record commitment and finalized application hashes and verify the exact row with `--proposal` and `--block`. A successful submission or one finalized row is not multi-validator acceptance.
- Preserve finalized control and deviation snapshots with the [epoch contrast procedure](revamp.md#testnet-preflight). Keep the hotkey mapping, active stake, runtime, and honest rows comparable. Save the observed consensus, miner incentive, and validator trust, including negative results. Report agreement and evidence consistent with clipping as separate claims.

## Paid adoption

- Offer one willing maintainer and two unrelated fleets a shadow pilot on their next two already scheduled supported Python releases. Agree deliverables, retention, support, exit terms, and a nonzero fee with at least one buying fleet. Keep enforcement opt-in. Record onboarding effort, verification time, and how long the staging recall takes.
- Link a customer-approved order, invoice, and settled payment from the unrelated buyer by a stable deal ID. Reconcile refunds and exclude project-funded payments and token rewards. Payment without delivery shows prepayment, not adoption.
- For each fleet, retain operator-controlled records for both distinct releases: release tag or commit, wheel digest, run ID and timestamp, Mona receipt and decision, deployment mode, and operator acknowledgment. A retry or drill is not another release. Two releases under one order are repeat use, not a renewal.
- Have a reviewer reconcile the original records. Publish only consented, redacted evidence. Keep cost evidence alongside revenue before claiming a positive margin. Keep the [three-arm study](shared-study.md) separate from the pilot: neither a paid pilot nor a same-host rehearsal establishes a network advantage.

If an external gate stays open, the submission can still describe the local rehearsal and historical testnet receipts precisely. Do not claim independent operation, live multi-validator acceptance, paid adoption, or an award score without supporting evidence.
