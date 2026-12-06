# Mona

Mona is a release gate for Python services, designed for Bittensor validator operators. It verifies that the exact staged wheel was signed by an authorized publisher and reproduced by two eligible witness groups. An `ALLOW` applies to one install plan, not to a package name or version. A rebuild match is evidence of reproducibility, not proof that the source is safe.

## How it works

1. The publisher signs a release intent that pins the source bundle, build recipe, toolchain, wheel target, roster, policy and round deadlines. The candidate digest stays sealed until commitments close.
2. The verifier timestamps commitments and reveals in SQLite. After reveals close, it checks signed workflow evidence against a separate reference rebuild and awards at most one credit per group. A signed candidate can fail the gate while its witnesses still earn credit.
3. The operator checks the signed policy, Release Passport, quorum and revocations, then verifies every wheel and the exact dependency closure. Mona stages into a separate virtual environment with offline, hash-checked installation. Promotion requires an explicit flag and a fresh check before the release pointer switches.
4. An activation receipt requires PM2 process and health confirmation for the selected release. Signed inventory snapshots let Fleet Recall identify current and past observations without exposing local paths. Recall blocks subsequent guarded installations of revoked artifacts; it does not stop running processes.

## Install and test

Supported verifier target: **CPython 3.12.12, Linux x86-64, glibc ≥ 2.34**. The installer supports pure-Python wheels with a closed dependency graph; source distributions, editable installs, extras, and dependency markers are not accepted.

```bash
base_python=$(realpath "$(command -v python3.12)")
"$base_python" -m venv .venv
.venv/bin/python -m pip --isolated install --only-binary=:all: --require-hashes -r requirements-dev.txt
.venv/bin/python -m pip --isolated install --no-build-isolation --no-deps .
.venv/bin/python -m pytest -q
.venv/bin/mona --help
```

The suite rebuilds an owned wheel and a different artifact with the same version. The operator tests promote a matching wheel, hold the alternate without changing a second service’s PID or release pointer, reconcile an interrupted activation, and reject a revoked artifact despite the previous allow. The [PM2 smoke test](docs/operator.md#pm2-smoke-test) is optional.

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

`check` and `upgrade` return `0` on `ALLOW`, `10` on `HOLD`, `11` on `UNKNOWN`, and `2` on invalid input or a local error. See the [operator runbook](docs/operator.md) for profile fields, signed inputs, PM2 setup, and recovery.

## Trust and Validation

- `LOCAL_PIN` uses explicitly enrolled publisher, operator, witness, workflow and validator keys. With the optional chain client, `CHAIN_VERIFIED` also requires a fresh finalized subnet registration and owner-signed policy binding at the configured RPC. The RPC is trusted for finalized state; this is not a light client.
- The optional registry verifier checks cached PyPI attestations against a separately pinned GitHub publisher identity. A missing required proof does not become an allow.
- `mona weights` proposes equal weights for qualifying groups and compares them with later finalized storage. **It does not sign or submit chain transactions.** This repository does not include evidence of a live NetUID, independently operated witnesses, or an advantage over a matched centralized control. The [subnet runbook](docs/subnet.md) describes how to collect that evidence.

Operator code lives in `src/mona`; protocol, scoring, chain reads and comparison code live in `src/mona_subnet`. See [design and verification gates](docs/implementation-plan.md) and the [owned wheel fixture](examples/rebuild-proof/README.md).
