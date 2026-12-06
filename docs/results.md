# Matched fault-study results

The [pre-registered design](fault-study.md), committed before collection in `7cf6cb8`, is `caed53c89c205a149d54c8059c808bd3dd1f11c3294d84b7ae6d016fca5d4dc3`. All 40 pairs ran on one Linux host using real validator and witness processes and isolated builds. There were 80 captured observations with signed reports, no incomplete pairs, no exclusions, and no retries of a trial. No chain transactions were made. The centralized arm was one scheduler running all three replicas with the same checks and budget.

| Metric | Separately enrolled slots | Single-operator replicas |
| --- | ---: | ---: |
| Timely valid quorums | 35/40 | 35/40 |
| Missing or late quorums | 5 | 5 |
| False approvals | 0 | 0 |
| Reserved capacity units | 200 | 200 |
| Median timely quorum (ms) | 8,069 | 8,080 |

**Threshold not met.** Gain was zero basis points against a required 1,000. Every pair tied on the pre-registered outcome, with no network wins or losses:

| Cases (repetitions `01`–`05`) | Outcome in each arm | Ties |
| --- | --- | ---: |
| `builder-outage` | `ALLOW` | 5 |
| `compromised-builder` | `ALLOW` | 5 |
| `mirror-outage` | `ALLOW` using the pinned cache | 5 |
| `two-colluders` | `UNKNOWN`, no matching quorum | 5 |
| `slow-builder` | `ALLOW` | 5 |
| `clock-skew` | `ALLOW` | 5 |
| `validator-restart` | `ALLOW` | 5 |
| `tampered-candidate` | `HOLD`, timely safe adjudication counted as a valid quorum | 5 |

The fault exercise demonstrates fail-closed behavior and replica tolerance in these conditions, not a benefit unique to a subnet. Separate keys on one host do not demonstrate independent administration. A subnet advantage would need different administrative domains to avoid correlated compromise, or incentives that measurably improve builder availability. Neither was tested here. The mirror fault was a loopback HTTP 503 with the cache intact, not an outage of an external registry. The trial budget was reserved slots, not financial or CPU cost. The report used the legacy exact-match mechanism; modeled v2 incentives have separate evidence.

## Reproduce

The [raw trials](../evidence/fault-study/study.json), [signed observations](../evidence/fault-study/observations.jsonl), [public context](../evidence/fault-study/context.json), and [comparison output](../evidence/fault-study/comparison.json) are included. Replay the captured metrics, or rerun the experiment on the approved Linux toolchain with Bubblewrap enabled. Fresh runs generate new signatures and timings.

```bash
mona compare --study evidence/fault-study/study.json
PYTHONPATH=src .venv/bin/python scripts/run_fault_study.py --audit evidence/fault-study
PYTHONPATH=src .venv/bin/python scripts/run_fault_study.py --out /tmp/mona-fault-study
```
