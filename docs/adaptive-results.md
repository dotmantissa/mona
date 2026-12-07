# Adaptive federation: matched engineering drill

**Result: 2/2 pairs tied.** This same-host check tests whether an adaptive federation can reproduce Mona's replacement and release decisions. It does not measure deadline delivery, independent administration, economic advantage, or paid adoption.

| Case | Mona shadow | Adaptive federation shadow | Reserved capacity per arm |
| --- | --- | --- | ---: |
| Signed incumbent withdrawal with a fixture standby | Both consumer checks matched | Both consumer checks matched | 50 units |
| Sealed candidate digest differs from the rebuilt wheel | Both consumer checks rejected | Both consumer checks rejected | 50 units |

Both arms start each pair with the same signed window, exact intent, build inputs, roster, prior fixture ranking, plan, and application quorum. Each arm performs three separate Bubblewrap builds in fresh workspaces per pair (12 builds total), replays its own closed journal, and emits the same transcript as its matched arm. The off-chain control additionally verifies identical approvals over the capacity receipt from three distinct enrolled notaries. Duplicate signers and approvals reused against a changed receipt are refused. It authorizes a simulated payable list, not a transfer. Mona replays its capacity ledger; it neither sends weights nor pays real rewards in this drill. The protocol uses a fixture clock, and capacity units are not dollars.

```bash
MONA_TEST_SHARED_REAL=1 MONA_ADAPTIVE_CAPTURE=/tmp/mona-adaptive.json \
  pytest -q tests/test_shared_receipts.py -k matched_adaptive
```

The [captured run](../evidence/adaptive-shadow.json) records both pairs. Fixture keys and timestamps change on rerun; compare statuses, counts and equality within each pair, not the literal transcript IDs across runs. The [field comparison](bittensor-advantage.md#how-to-prove-it) requires separately controlled suppliers, measured costs, and a matched alternative reward mechanism. The [historical study registration](shared-study.md) is unchanged.
