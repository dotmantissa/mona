# Demand-backed pilot booking

Offer a maintainer and two unrelated validator fleets **one shared release check on each of their next two already scheduled releases**. Deliver a portable receipt, record both fleets' shadow decisions, and rehearse a consented staging recall. Use [external enrollment](acceptance-handoff.md#independent-operators) for custody and the [operator CI check](operator.md#ci-release-check) for deployment. Nothing in the booking CLI purchases work, collects a payment, promotes a service, or submits weights.

## Before opening a booking

- Pin the shared policy and a separate roster of fleet Ed25519 public keys (`fleet-pins.json` is an array of `{"issuer":"fleet-a","public_key":"<64 lowercase hex characters>"}` objects). Fleet and protocol keys must not overlap. Public key separation is not evidence of separate administrators.
- Give fleets the exact quote and cutoff. A live quote uses the capacity `Assignment` fields: `build_key`, `intent_id`, `publisher`, `epoch`, `deadline`, `kind: "live"`, `unit_price`, and `audit_commitment: ""`. `deadline` is the signed intent's reveal close. Fix the currency or accounting unit out of band; `unit_price` is the price in that unit per witness slot. Reserve five slots, not five jobs. Book before the release round starts; keep the candidate opening embargoed.
- Agree the per-epoch budget and publisher quota. Use a trusted intake process to freeze the admitted requests by the cutoff; signed demand binds the cutoff but does not itself prove when a signature arrived. Pin one reviewed plan for the participating policy and epochs. The planner does not maintain a global spending ledger across separate invocations.
- Separately agree any paid order with the buyer, including the fee, deliverables, support, retention, and exit terms. The pilot order and settled payment are separate evidence from the cryptographic booking; buyer demand is not revenue.

## Sign and replay

The publisher uses its previously sealed intent, not the opening, to prepare the exact quote:

```bash
mona booking --policy policy.json --cutoff "$CUTOFF" quote \
  --intent intent.json --epoch "$EPOCH" --unit-price "$UNIT_PRICE" > release-quote.json
```

Each fleet reviews the exact quote and signs before cutoff on its own machine. The signing key path must point to a private, owner-only file on that machine. Share only the resulting signed demand.

```bash
mona booking --policy policy.json --cutoff "$CUTOFF" sign \
  --quote release-quote.json --fleet fleet-a --key "$MONA_FLEET_SIGNER" > fleet-a-demand.json
```

After cutoff, freeze the received envelopes as a canonical JSON array and generate the booking report. All protocol inputs use canonical JSON, compact and without a trailing newline. The budget and quota variables are operator-approved integers.

```bash
jq -csjS '.' fleet-a-demand.json fleet-b-demand.json > requests.json
mona booking --policy policy.json --cutoff "$CUTOFF" plan \
  --quotes quotes.json --fleets fleet-pins.json --requests requests.json \
  --epoch-budget "$EPOCH_BUDGET" --publisher-quota "$PUBLISHER_QUOTA" > booking.json
jq -cejS '.plan // error("nothing booked")' booking.json > capacity-plan.json
```

`quotes.json` is the reviewed array of live quotes and any explicitly authorized audit assignments. Audit reservations take priority and must fit the same limits; the remaining jobs are considered by epoch, deadline, then build key. Live jobs without signed demand are not reserved. One exact quote with multiple approving fleets reserves capacity once. A replayed envelope does not count again. Inspect all decisions, including budget or quota holds. Review the `input_id` and `plan_id` independently before distributing the plan and pin.

Add `--capacity-plan capacity-plan.json --capacity-plan-id "$APPROVED_PLAN_ID"` to each participating `mona-witness` shared-neuron command. The optional guard refuses a release outside the exact plan before building. Operators restart with a newly approved pin to switch plans. Run [capacity replay](revamp.md#capacity-replay) on the signed build evidence when the epoch closes; a `BOOKED` decision alone proves no build was delivered. Continue to the [live acceptance procedure](acceptance-handoff.md#live-multi-validator-acceptance) only with the required operators and permits.

## Pilot evidence and economics

- Preserve the admitted requests, pins, quotes, booking report, capacity score and payout IDs, each fleet's actual release outcomes, and the signed recall exercise. Publish only consented records. Track onboarding effort, verification time, and recall time; report shadow decisions separately from production enforcement.
- `coalesced_requests` and `duplicate_reservation_units` compare booked demand with reserving a separate full job per request. They are **not measured savings over a centralized cache or federation**; both alternatives can coalesce. Track actual cold builds and cash costs separately: reserved idle slots, compute, signer and audit labor, support, egress, and retention. Subtract actual costs from settled customer revenue, excluding TAO incentives, before claiming contribution margin.
- The local regression covers 1, 3, 10 and 25 approvals for the same quote. At a fixture price of 10 units per slot, each case reserved 50 units. The real-build rehearsal (`MONA_TEST_SHARED_REAL=1 pytest -q tests/test_shared_receipts.py`) tests 25 local approvals, one booked job, three witness builds, and three journal replicas. It is not evidence of 25 external users, measured unit costs, or a network advantage. Use the [frozen three-arm design](shared-study.md) for the last claim.
