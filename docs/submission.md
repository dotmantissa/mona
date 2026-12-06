# Track 1 submission

## Pitch

**Mona** checks a Python release before a validator operator installs it. The publisher seals the candidate; enrolled witness groups rebuild from the pinned source before they can learn the candidate digest. Mona checks their signed evidence against a reference and verifies the exact staged artifacts against a Release Passport. If there is a mismatch or insufficient evidence, deployment does not proceed. Operators can opt into PM2 promotion and use signed inventory snapshots to locate affected releases after a revocation. Run `make demo` to see the two local services and the three recall classifications.

The first intended users are operators running Python validator fleets with a repeatable pure-Python release artifact and a reviewable build recipe. A proposed route to market is a shadow-mode pilot in an operator's release CI, followed by opt-in promotion and fleet inventory; adoption and willingness to pay are **unverified**. A proposed revenue source is an operator-paid guard and signed-evidence retention service. It is not funded by current customers, and no emission return or unit economics are claimed.

A subnet could coordinate independent builders not governed by one operator and reward correctness, speed, and reliability. The existing centralized scheduler comparison is the relevant control: three equivalent replicas matched every one of 40 paired outcomes on one host. A centralized deployment is a reasonable choice under that failure model. Repeat the study across independent administrative domains before claiming a subnet advantage. The current packaging scope bounds per-release work, but throughput and cross-host operating costs are not measured.

## Rubric map

| Track 1 criterion | Reviewable evidence | What it does not establish |
| --- | --- | --- |
| Incentive mechanism (30%) | [Equations, strategy model, challenge rule](incentive-mechanism.md); [baseline](../evidence/incentives-baseline.json) and [stress](../evidence/incentives-stress.json) | Universal equilibrium, collusion immunity, or v2 emission results |
| Technical execution (25%) | [Live single-validator receipt](../evidence/chain.md#automated-validator-commitment), [local daemon rounds](../evidence/neuron-local.jsonl), [PM2 and recall demo](../demo/evidence/manifest.json) | A continuously hosted service or mainnet safety |
| Market relevance (15%) | [Operator setup](operator.md) and signed release/recall exercise | Customer or paid pilot validation |
| Bittensor fit (10%) | Testnet weight application and [Yuma mapping](incentive-mechanism.md#yuma-and-operating-economics) | Multiple validator agreement or independent operation |
| Scalability and economics (10%) | [Matched study budget](fault-study.md#outcomes-and-budget), bounded worker, proposed operator-paid retention | Costs in dollars, throughput at scale, or sustainable emissions |
| Go-to-market (10%) | Shadow-mode onboarding and [CI recipe](operator.md#ci-release-check) | Distribution, conversion, or adoption |

## Submission checklist

- [x] Project overview and Track 1 (Build a Subnet): Mona, Python release admission and recall.
- [x] Public source repository: `dotmantissa/mona`; [setup](../README.md#install-and-test) and [technical evidence](../README.md#verified-claims).
- [ ] Publish the maintainer-approved open-source license; the public repository does not currently include one.
- [x] Working prototype: `make demo`; [captured artifacts](../demo/evidence/manifest.json).
- [x] Testnet deployment: Bittensor public testnet, NetUID `677`; use the [finalized application receipt](../evidence/chain.md#automated-validator-commitment), not a pending commit.
- [x] Written pitch and [prior work disclosure](../README.md#public-testnet).
- [ ] Demo video URL: **not published**. Record and link a walkthrough using the demo manifest and finalized receipt.
- [ ] Submit the above on HackQuest. This repository does not attest a submitted form.

## Limits

- Only one validator had a permit in the [finalized prerequisite snapshot](../evidence/validator-permits-677.json). Add one permitted validator to demonstrate agreement; add two to test a distinct deviator while preserving both witnesses. The current evidence cannot establish Yuma clipping.
- The original divergent wheel and an independently provisioned four-host (or container) matrix are needed for the [cross-host reproducibility claim](../evidence/rebuild-toolchain.md).
- Same-host demonstrations do not prove the absence of candidate-side vulnerabilities, independent controls, sustainable token economics, or operator demand. A rebuild match alone must not replace source review.

## Final verification

At `97be9f1`, a fresh clone and a second fresh clone in a Bubblewrap namespace used CPython 3.12.12, hash-locked Python wheels, and locked PM2 7.1.4. Both completed the README install, all 89 tests with zero skips, doctor, the byte rebuild proof, and `make demo`. The namespace reused the host kernel and system libraries; it is not independent-host evidence. The first clone also reproduced both `mona simulate` receipts and the `mona compare` output, and verified all 80 study captures. The two historical testnet applications were re-audited read-only against the public endpoint. See the [finalized record](../evidence/final-chain-677.json).
