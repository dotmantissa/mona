# Mona

Mona is a release gate for Python services, designed for Bittensor validator operators. It binds an authorized publisher's sealed release intent to the exact staged wheel and requires two eligible witness groups to reproduce those bytes against a separate reference build. `ALLOW` authorizes one install plan; `HOLD` and `UNKNOWN` do not promote. Optional PM2 promotion confirms the running release, and Fleet Recall finds installations matching signed revocations. Reproducibility is evidence about the build, not proof that the source is safe.

**2026 Bittensor Global Hackathon · Track 1 (Build a Subnet):** [Watch Mona Demo](https://youtu.be/GhTcZHUXeG8) · [Submission and evidence](docs/submission.md)

## Verified claims

| Claim | Evidence | Reproduction | Status |
| --- | --- | --- | --- |
| NetUID 677 registered and activated; the project-operated validator applied both witness weights | [Chain audit](evidence/chain.md) | `python scripts/audit_testnet.py` with the finalized hashes in the audit | VERIFIED |
| Packaged SDK loop committed at 8,600,719; both weights finalized at 8,600,944 and were confirmed by read-only replay | [SDK receipt](evidence/neuron-testnet-677.json) | `python scripts/audit_testnet.py --neuron-commit evidence/neuron-testnet-677.json --application-block 60e2c516225cd06c33e12461c4b2706e31fb048d73e4a567d549744d2acd1201` | VERIFIED |
| Two project-operated validators applied identical score-derived rows in the same finalized testnet block | [Agreement bundle](evidence/capacity-agreement-677.json) | [Read-only replay](evidence/chain.md#two-validator-capacity-agreement) | VERIFIED (public testnet) |
| Twenty same-host daemon rounds and four `SIGKILL` recoveries matched expected results | [Round captures](evidence/neuron-local.jsonl) | `PYTHONPATH=src python scripts/accept_neurons.py --out /tmp/mona-neurons` | VERIFIED |
| Strict endorsement and applied-row gates reject missing or mismatched approvals | [Operator runbook](docs/operator.md#report-authorization) | `pytest -q tests/test_authorization.py tests/test_operator.py` | VERIFIED (local) |
| PM2 activation, safe refusals, revocation and three-way recall match the demo's assertions | [Demo manifest](demo/evidence/manifest.json) | `make demo` | VERIFIED (local) |
| One portable release receipt authorizes two PM2 promotions; a signed status update flags both for recall and a stale checkpoint cannot restore approval | [Shared demo manifest](demo/shared-evidence/manifest.json) | `make demo-shared` | VERIFIED (same host) |
| Byte-identical same-host rebuild and explicit toolchain mismatch refusal | [ZIP comparison](evidence/rebuild-toolchain.md) | `python examples/rebuild-proof/prove.py --zip-fingerprint` and `pytest -q tests/test_doctor.py` | VERIFIED (local) |
| Both arms achieved 35/40 timely valid quorums, zero false approvals, and tied every matched fault case | [Results](docs/results.md) | `mona compare --study evidence/fault-study/study.json` | VERIFIED (local) |
| Honest is the best tested unilateral response at baseline; modeled collusion can be profitable in the stress case | [Incentive model](docs/incentive-mechanism.md) | `mona simulate --seed 677 --rounds 500` and `mona simulate --seed 64 --rounds 100 --false-allow-bonus 1000000` | VERIFIED (simulation) |
| Mona and adaptive federation matched on standby replacement and digest mismatch, with equal reserved capacity | [Matched drill](docs/adaptive-results.md) | `MONA_TEST_SHARED_REAL=1 pytest -q tests/test_shared_receipts.py -k matched_adaptive` | VERIFIED (same host, no economic conclusion) |

## How it works

```mermaid
flowchart LR
    P[Publisher: sealed intent and candidate] --> V[Validator: signed journal and scoring]
    W[Witness groups: rebuild, commit, reveal] --> V
    R[Reference and optional arbiter] --> V
    V --> C[Testnet: SDK commit and finalized application]
    V --> G[Operator gate: report, policy, passport, revocations]
    C -. optional applied-row approval .-> G
    G --> H[Hash-locked stage and PM2 promotion]
    H --> F[Signed inventory and Fleet Recall]
```

1. The publisher signs a release intent that pins the source bundle, build recipe, toolchain, wheel target, roster, policy and round deadlines. The candidate digest stays sealed until commitments close.
2. The verifier timestamps commitments and reveals in SQLite. After reveals close, it checks signed workflow evidence against a separate reference rebuild and awards at most one credit per group. A signed candidate can fail the gate while its witnesses still earn credit.
3. The operator checks the signed policy, Release Passport, quorum and revocations, then verifies every wheel and the exact dependency closure. Mona stages into a separate virtual environment with offline, hash-checked installation. Promotion requires an explicit flag and a fresh check before the release pointer switches.
4. An activation receipt requires PM2 process and health confirmation for the selected release. Signed inventory snapshots let Fleet Recall identify current and past observations without exposing local paths. Recall blocks subsequent guarded installations of revoked artifacts; it does not stop running processes.

## Install and test

Supported verifier target: **CPython 3.12.12, Linux x86-64, glibc ≥ 2.34**. Use Node.js/npm for the PM2 test and Bubblewrap (`/usr/bin/bwrap` with unprivileged user namespaces) for the demo. The installer supports pure-Python wheels with a closed dependency graph; source distributions, editable installs, extras, and dependency markers are not accepted.

```bash
base_python=$(realpath "$(command -v python3.12)")
"$base_python" -V  # must print Python 3.12.12
"$base_python" -m venv .venv
.venv/bin/python -m pip --isolated install --only-binary=:all: --require-hashes -r requirements-dev.txt
.venv/bin/python -m pip --isolated install --no-build-isolation --no-deps .
npm ci --prefix demo --ignore-scripts
export MONA_TEST_PM2="$PWD/demo/node_modules/pm2/bin/pm2"
.venv/bin/python -m pytest -q
.venv/bin/mona doctor --pm2 "$MONA_TEST_PM2"
.venv/bin/python examples/rebuild-proof/prove.py
make demo
```

`make demo` builds owned fixtures in Bubblewrap, promotes two through real PM2 processes on loopback, then exercises tamper, missing witness, cloned group, revocation and fleet recall cases. It writes the actual CLI outputs and a command/hash manifest to `demo/evidence/`. It needs no wallet, does not broadcast, and stops only its own temporary PM2 daemon. Outcomes are deterministic; timestamps, receipt IDs, process IDs, and timings change on fresh runs.

`make demo-shared` runs the opt-in shared gate on two locally configured PM2 services and writes replay evidence to `demo/shared-evidence/`. The [shared release runbook](docs/revamp.md#shared-status-and-promotion) covers receipt and status trust, and the [three-arm study design](docs/shared-study.md) defines how to test the network advantage. Same-host processes and distinct development keys do not establish independent operators, live rewards, or paid adoption.

Use the [pilot booking runbook](docs/pilot-booking.md) to turn fleet-signed demand into a budgeted build plan and run a shadow pilot. The CLI books capacity; it does not charge fleets or pay builders.

The [acceptance replay runbook](docs/acceptance-replay.md) covers matched launch-order testing, finalized validator agreement, and signed pilot evidence. The local tests do not establish that those external gates have passed.

The [shadow handoff](docs/bittensor-advantage.md#replay-the-shadow-handoff) replays one signed standby replacement. The [same-host engineering drill](docs/adaptive-results.md) used real isolated builds: Mona and adaptive federation both returned `MATCH` after standby replacement and `MISMATCH` for the candidate digest mismatch. The [field comparison](docs/bittensor-advantage.md#how-to-prove-it) with independent operators and real rewards remains unmeasured; the local drill does not establish a network advantage.

## Operator Commands

```bash
mona check --profile ops.toml --lock mona.lock.json
mona upgrade --profile ops.toml --lock mona.lock.json --dry-run
mona upgrade --profile ops.toml --lock mona.lock.json --promote
mona doctor --profile ops.toml --lock mona.lock.json
mona revocations --profile ops.toml import --feed revocations.json
mona inventory --profile ops.toml export --key receipt-key > inventory/validator-a.json
mona recall --profile ops.toml --inventory inventory --csv
```

`check` and `upgrade` return `0` on `ALLOW`, `10` on `HOLD`, `11` on `UNKNOWN`, and `2` on invalid input or a local error. See the [operator runbook](docs/operator.md) for profile fields, signed inputs, [CI integration](docs/operator.md#ci-release-check), and a [reproducible walkthrough](docs/operator.md#acceptance-walkthrough).

Run `mona doctor --pm2 /absolute/path/to/pm2` for a read-only runtime preflight without release inputs. Add `--profile` and `--lock` together to check the approved build identity and staged `btcli` providers; add `--build-spec` to check the round's source epoch instead of the fixture default. See [the wheel ZIP comparison](evidence/rebuild-toolchain.md) for what was and was not reproduced.

## Trust and Validation

- `LOCAL_PIN` uses explicitly enrolled publisher, operator, witness, workflow and validator keys. With the optional chain client, `CHAIN_VERIFIED` also requires a fresh finalized subnet registration and owner-signed policy binding at the configured RPC. The RPC is trusted for finalized state; this is not a light client.
- The optional registry verifier checks cached PyPI attestations against a separately pinned GitHub publisher identity. A missing required proof does not become an allow.
- `mona weights` proposes equal weights in legacy rounds and score-derived weights in versioned incentive rounds. Observation reconstructs the proposal from the signed report and original finalized block, then checks application events and the exact weight row at a later finalized block. **Neither command signs or submits transactions.** The [strict report modes](docs/operator.md#report-authorization) require additional endorsements or applied rows. Matching weight rows do not verify Yuma clipping.
- `mona-witness` and `mona-validator` run the signed protocol over loopback by default. The [same-host acceptance run](evidence/neuron-local.jsonl) matched all 20 expected release decisions with real isolated builds and four process restarts after `SIGKILL`. The validator has an opt-in SDK path for public testnet submission. This local acceptance run made no chain writes.

## Public Testnet

Mona's subnet is registered and activated on **Bittensor public testnet, NetUID `677`**. Registration finalized at block `8,600,175` and [activation at block `8,600,179`](https://polkadot.js.org/apps/?rpc=wss%3A%2F%2Ftest.finney.opentensor.ai%3A443#/explorer/query/0xe81143896b3e50883cf70c312d2b205cd2ea2a4202f4a5e5c74faaf1383dd7d7).

See the [read-only testnet audit](evidence/chain.md) for canonical block and extrinsic hashes, runtime parameters, and a command that reproduces the findings without a wallet.

- **Owned acceptance:** Two project-operated witnesses (UIDs `1` and `2`) reproduced the staged wheel in a same-host round. Validator UID `0` [committed the report-derived weights at block `8,600,309`](https://polkadot.js.org/apps/?rpc=wss%3A%2F%2Ftest.finney.opentensor.ai%3A443#/explorer/query/0x0a5824ed2614a09a3cfcfed8b55daf8c03109942892b0ccf5499209bf0109a8b). The chain [revealed and applied both weights at block `8,600,584`](https://polkadot.js.org/apps/?rpc=wss%3A%2F%2Ftest.finney.opentensor.ai%3A443#/explorer/query/0xf0987218093ad938fa81a24d6493cc8a845448a380d4680971e5ab0d76c07a29); `mona weights observe` verified both finalized events and the exact row. This run was not an unattended neuron deployment.
- **Automated validator:** A separate owned round using the packaged neurons finalized the SDK commitment at `8,600,719`. The chain revealed and applied both weights at `8,600,944`; the [read-only audit](evidence/chain.md#automated-validator-commitment) replays `mona weights observe` with the original signed report and checks attribution to this commitment.
- **Two-validator capacity agreement:** Project-operated validators `0` and `7` both committed the same capacity-derived row at `8,608,539`. The chain automatically revealed and applied the exact row `[(2, 65535), (3, 52428), (4, 52428), (6, 65535)]` for each validator at finalized block `8,608,870`. The [chain audit](evidence/chain.md#two-validator-capacity-agreement) gives the exact rows, block hashes, and wallet-free replay.

## Field Acceptance

- **Independent rollout:** The live testnet agreement verifies application, not independent control. Independent standby replacement and validator acceptance still need separately controlled roles. [Volunteer as an operator or pilot fleet](https://github.com/dotmantissa/mona/issues/new?template=bittensor-operator.yml) or see the [enrollment procedure](docs/acceptance-handoff.md#live-multi-validator-acceptance).
- **Network advantage:** No measured advantage in the [centralized comparison](docs/results.md) or the [adaptive-federation engineering drill](docs/adaptive-results.md). The economic comparison still needs matched outside operators, measured costs, and comparable real rewards.
- **Adoption:** A repeat paid pilot with independent Python fleets is the next commercial gate. Local promotion and recall demonstrations are not customer use.

Operator code lives in `src/mona`; protocol, scoring, chain reads and comparison code live in `src/mona_subnet`. See the [submission and rubric map](docs/submission.md), [design and verification gates](docs/implementation-plan.md), and [owned wheel fixture](examples/rebuild-proof/README.md).

**Prior work disclosure:** Mona was formerly called Tripwire. Earlier release-security research and planning are background, not presented as hackathon implementation. The public Mona history, starting at `bf4ed70`, records the wheel fixture, signed rebuild protocol, operator gate and recall, neurons, testnet integration, incentive model, and the experiments shipped for this entry. Third-party dependencies and Bittensor are not project-built work.
