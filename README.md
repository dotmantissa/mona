# Mona

Mona is a release gate for Python services, designed for Bittensor validator operators. It verifies that the exact staged wheel was signed by an authorized publisher and reproduced by two eligible witness groups. An `ALLOW` applies to one install plan, not to a package name or version. A rebuild match is evidence of reproducibility, not proof that the source is safe.

## How it works

1. The publisher signs a release intent that pins the source bundle, build recipe, toolchain, wheel target, roster, policy and round deadlines. The candidate digest stays sealed until commitments close.
2. The verifier timestamps commitments and reveals in SQLite. After reveals close, it checks signed workflow evidence against a separate reference rebuild and awards at most one credit per group. A signed candidate can fail the gate while its witnesses still earn credit.
3. The operator checks the signed policy, Release Passport, quorum and revocations, then verifies every wheel and the exact dependency closure. Mona stages into a separate virtual environment with offline, hash-checked installation. Promotion requires an explicit flag and a fresh check before the release pointer switches.
4. An activation receipt requires PM2 process and health confirmation for the selected release. Signed inventory snapshots let Fleet Recall identify current and past observations without exposing local paths. Recall blocks subsequent guarded installations of revoked artifacts; it does not stop running processes.

## Install and test

Supported verifier target: **CPython 3.12.12, Linux x86-64, glibc ≥ 2.34**. Use Node.js/npm for the PM2 test and Bubblewrap (`/usr/bin/bwrap` with unprivileged user namespaces) for the demo. The installer supports pure-Python wheels with a closed dependency graph; source distributions, editable installs, extras, and dependency markers are not accepted.

```bash
base_python=$(realpath "$(command -v python3.12)")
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
- `mona weights` proposes equal weights in legacy rounds and score-derived weights in versioned incentive rounds. Observation reconstructs the proposal from the signed report and original finalized block, then checks application events and the exact weight row at a later finalized block. **Neither command signs or submits transactions.** The [strict report modes](docs/operator.md#report-authorization) require additional endorsements or applied rows; multiple-validator Yuma acceptance is not verified.
- `mona-witness` and `mona-validator` run the signed protocol over loopback by default. The [same-host acceptance run](evidence/neuron-local.jsonl) matched all 20 expected release decisions with real isolated builds and four process restarts after `SIGKILL`. The validator has an opt-in SDK path for public testnet submission. This local acceptance run made no chain writes.
- Versioned incentive rounds add [timeliness, reliability and reference challenges](docs/incentive-mechanism.md). `mona simulate` runs signed synthetic rounds; the incentive redesign has not been demonstrated on testnet.

## Public Testnet

Mona's subnet is registered and activated on **Bittensor public testnet, NetUID `677`**. Registration finalized at block `8,600,175` and [activation at block `8,600,179`](https://polkadot.js.org/apps/?rpc=wss%3A%2F%2Ftest.finney.opentensor.ai%3A443#/explorer/query/0xe81143896b3e50883cf70c312d2b205cd2ea2a4202f4a5e5c74faaf1383dd7d7).

See the [read-only testnet audit](evidence/chain.md) for canonical block and extrinsic hashes, runtime parameters, and a command that reproduces the findings without a wallet.

- **Owned acceptance:** Two project-operated witnesses (UIDs `1` and `2`) reproduced the staged wheel in a same-host round. Validator UID `0` [committed the report-derived weights at block `8,600,309`](https://polkadot.js.org/apps/?rpc=wss%3A%2F%2Ftest.finney.opentensor.ai%3A443#/explorer/query/0x0a5824ed2614a09a3cfcfed8b55daf8c03109942892b0ccf5499209bf0109a8b). The chain [revealed and applied both weights at block `8,600,584`](https://polkadot.js.org/apps/?rpc=wss%3A%2F%2Ftest.finney.opentensor.ai%3A443#/explorer/query/0xf0987218093ad938fa81a24d6493cc8a845448a380d4680971e5ab0d76c07a29); `mona weights observe` verified both finalized events and the exact row. This run was not an unattended neuron deployment.
- **Automated validator:** A separate owned round using the packaged neurons finalized the SDK commitment at `8,600,719`. The chain revealed and applied both weights at `8,600,944`; the [read-only audit](evidence/chain.md#automated-validator-commitment) replays `mona weights observe` with the original signed report and checks attribution to this commitment.
- **Not established:** Independently administered witnesses, a production release pilot, or a benefit over centralized scheduling. The matched same-host comparison produced `10/12` timely qualifying quorums in each arm, with zero false approvals in either arm.

Operator code lives in `src/mona`; protocol, scoring, chain reads and comparison code live in `src/mona_subnet`. See [design and verification gates](docs/implementation-plan.md) and the [owned wheel fixture](examples/rebuild-proof/README.md).
