# Track 1 submission

## Pitch

**Mona** checks a Python release before a validator operator installs it. The publisher seals the candidate; enrolled witness groups rebuild from the pinned source before they can learn the candidate digest. Mona checks their signed evidence against a reference and verifies the exact staged artifacts against a Release Passport. If there is a mismatch or insufficient evidence, deployment does not proceed. Operators can opt into PM2 promotion and use signed inventory snapshots to locate affected releases after a revocation.

The first intended users are operators running Python validator fleets with a repeatable pure-Python release artifact and a reviewable build recipe. A proposed route to market is a shadow-mode pilot in an operator's release CI, followed by opt-in promotion and fleet inventory; adoption and willingness to pay are **unverified**. A proposed revenue source is an operator-paid guard and signed-evidence retention service. It is not funded by current customers, and no emission return or unit economics are claimed.

A subnet could maintain replacement build capacity across independent operators without each fleet contracting a new verifier. Three centralized replicas matched every one of 40 paired outcomes on one host, so the current evidence doesn't establish that advantage. The [proposed standby design](bittensor-advantage.md) puts Mona against an adaptive federation that can also replace and reward builders, not just against static rotation. Throughput and cross-host operating costs are not measured.

## Demo and reproduction

[Watch Mona Demo](https://youtu.be/GhTcZHUXeG8) for the exact rebuild, the `ALLOW`, `HOLD` and `UNKNOWN` decisions, local PM2 promotion, and signed Fleet Recall. Run `make demo` to reproduce the local checks; the [manifest](../demo/evidence/manifest.json) maps the captured output to its commands and hashes.

The testnet segment shows identical score-derived weights applied for two project-operated validators on Bittensor NetUID `677` at [finalized block `8,608,870`](../evidence/chain.md#two-validator-capacity-agreement). In the same-host studies, Mona and the [centralized scheduler](results.md) each reached a timely valid quorum in 35/40 trials, and [adaptive federation](adaptive-results.md) tied both cases. The gate works locally; the testnet agreement does not establish a network or cost advantage.

## Rubric map

| Track 1 criterion | Reviewable evidence | What it does not establish |
| --- | --- | --- |
| Incentive mechanism (30%) | [Equations, strategy model, challenge rule](incentive-mechanism.md); [baseline](../evidence/incentives-baseline.json) and [stress](../evidence/incentives-stress.json) | Universal equilibrium, collusion immunity, or v2 emission results |
| Technical execution (25%) | [Finalized two-validator replay](../evidence/chain.md#two-validator-capacity-agreement), [local daemon rounds](../evidence/neuron-local.jsonl), [PM2 and recall demo](../demo/evidence/manifest.json) | A continuously hosted service or mainnet safety |
| Market relevance (15%) | [Operator setup](operator.md) and signed release/recall exercise | Customer or paid pilot validation |
| Bittensor fit (10%) | [Project-operated testnet agreement](../evidence/chain.md#two-validator-capacity-agreement) and [Yuma mapping](incentive-mechanism.md#yuma-and-operating-economics) | Independent operation, Yuma clipping, or economic advantage |
| Scalability and economics (10%) | [Matched study budget](fault-study.md#outcomes-and-budget), bounded worker, proposed operator-paid retention | Costs in dollars, throughput at scale, or sustainable emissions |
| Go-to-market (10%) | Shadow-mode onboarding and [CI recipe](operator.md#ci-release-check) | Distribution, conversion, or adoption |

## Submission checklist

- [x] Project overview and Track 1 (Build a Subnet): Mona, Python release admission and recall.
- [x] Public source repository: `dotmantissa/mona`; [setup](../README.md#install-and-test) and [technical evidence](../README.md#verified-claims).
- [ ] Publish the maintainer-approved open-source license; the public repository does not currently include one.
- [x] Working prototype: `make demo`; [captured artifacts](../demo/evidence/manifest.json).
- [x] Testnet deployment: Bittensor public testnet, NetUID `677`; use the [finalized two-validator application](../evidence/chain.md#two-validator-capacity-agreement), not a pending commit.
- [x] Written pitch and [prior work disclosure](../README.md#public-testnet).
- [x] Demo and pitch video: published and linked in [Demo and reproduction](#demo-and-reproduction).
- [ ] Submit the above on HackQuest. This repository does not attest a submitted form.

## Limits

- The [independent replacement rollout](acceptance-handoff.md#live-multi-validator-acceptance) needs separately controlled roles and a new finalized replay. The project-operated testnet agreement does not satisfy that gate. Legacy v2 and a separate clipping diagnostic are not submission gates.
- The [adaptive federation drill](adaptive-results.md) tied both pairs. Same-host demonstrations do not establish independent control, sustainable token economics or operator demand. The release gate does not replace source review. There is no claimed four-host milestone.

## Final verification

At `97be9f1`, a fresh clone and a second fresh clone in a Bubblewrap namespace used CPython 3.12.12, hash-locked Python wheels, and locked PM2 7.1.4. Both completed the README install, all 89 tests with zero skips, doctor, the byte rebuild proof, and `make demo`. The namespace reused the host kernel and system libraries; it is not independent-host evidence. The first clone also reproduced both `mona simulate` receipts and the `mona compare` output, and verified all 80 study captures. The two historical testnet applications were re-audited read-only against the public endpoint. See the [finalized record](../evidence/final-chain-677.json).
