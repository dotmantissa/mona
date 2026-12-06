# Matched fault study: pre-registration

Design ID: `caed53c89c205a149d54c8059c808bd3dd1f11c3294d84b7ae6d016fca5d4dc3`. The [canonical Design](../evidence/fault-study-design.json) fixes 40 paired cases: five repetitions per class, interleaved in the listed order and rotating the affected builder. This is a descriptive single-host experiment, not a powered estimate of production reliability.

Both arms assign the same three worker slots, require two exact rebuilds, and run the same real Mona validator, signed witness protocol, and isolated build recipe. In the network arm the three slots represent separately enrolled groups; in the centralized arm one operator's scheduler runs the same three replicas and verifies the same evidence. Both use the same local publisher, source, reference procedure, and host. Fault reach is identical in both arms; this is a steelmanned single-host baseline. It does not model cross-domain isolation, public network latencies, stake, or the probability of common-control failures. A tie is not evidence of a network benefit.

| Fault | Injection applied to both arms |
| --- | --- |
| Builder outage | Stop the selected builder before the round; let the other two run. |
| Compromised builder | The selected process attests a real alternate owned fixture build as if it were the requested build. |
| Mirror outage | Selected builder's first loopback mirror request receives HTTP 503; the scheduler stages the same hash-pinned cached source in both arms. |
| Two colluders | Selected builder and next builder in rotation both attest the same alternate wheel; reference and third builder remain honest. |
| Slow builder | Publish the selected builder's job only after commit-close. |
| Clock skew | Offset the selected witness clock by +10 seconds, leaving the validator clock unchanged. |
| Validator restart | Kill the validator with `SIGKILL` after a commit is on disk and restart from the same state. |
| Tampered candidate | Publisher seals and opens an alternate candidate with the same version, while committed source and reference remain canonical. |

## Outcomes and budget

- Use a fresh reference build per arm. Budget: five reserved slots per arm (three builder slots, one reference, one validator). These are equal capacity units, not measurements of money, CPU seconds, or token spend. Operator enrollment is pre-provisioned, not measured.
- Match by case and input hash. The candidate's expected approved digest is the canonical wheel for all classes except tampering, for which no approval is valid. No first-run exclusions, retuning, or dropped losses.
- Measure elapsed wall-clock time between the round's scheduled opening and observation of its finalized report. A timely valid quorum must be observed by 8,500 ms, have at least two matching groups, and approve exactly the expected digest (empty for the tamper cases). A no-quorum outcome has `quorum_ms = 0`.
- Pass only with all five supported pairs per class, zero false approvals in the network arm, and at least a 1,000 basis-point absolute gain in timely valid quorum rate across supported pairs at the same budget. Report every case, including losses, ties, invalid approvals, and missing reports, with the signed report ID or explicit failure receipt. Latency is descriptive and is not a tiebreaker.
