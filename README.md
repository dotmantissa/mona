# Mona

Mona is a release-admission project for Bittensor operators. It checks whether rebuild witnesses reproduced the **exact bytes** of a staged Python wheel. A publisher signature and a package version are not substitutes for a matching artifact digest.

**Current scope: Phase 1, local only.** The implemented protocol uses an owned benign fixture, generated Ed25519 keys and an injected verifier clock. It does not install wheels, restart services, verify real publisher identities, contact Bittensor, or establish builder independence.

## Run the acceptance suite

Use CPython 3.12.12 on Linux x86-64 with glibc 2.34 or newer:

```bash
base_python=$(realpath "$(command -v python3.12)")
"$base_python" -m venv .venv
.venv/bin/python -m pip --isolated install --only-binary=:all: --require-hashes -r requirements-phase1.txt
.venv/bin/python -m pytest -q
```

The suite rebuilds the owned wheel twice, builds a same-version alternate, and checks the exact digests used by the signed protocol tests. It neither installs nor runs the resulting wheels. To inspect just the hashes, run `.venv/bin/python examples/rebuild-proof/prove.py`.

| Local scenario | Candidate verdict | Credit |
| --- | --- | --- |
| Candidate matches the reference and two qualifying groups | `ALLOW` for the exact test plan | One per matching group |
| Signed alternate differs from the same quorum | `HOLD` | Unchanged |
| No quorum, reference dispute, or stale report | `UNKNOWN` | No new eligibility from stale or disputed evidence |
| Active digest revocation despite a previously allowed report | `HOLD` | Not a scoring input |

## Protocol boundaries

- The signed `ReleaseIntent` pins a subnet instance, publisher and policy version, roster, immutable build inputs, wheel target, and deadlines. The publisher opens a sealed candidate after commitments freeze. The candidate and witness commitment domains differ; wire messages are versioned, strict canonical JSON and use Ed25519 signatures over DSSE pre-authentication encoding.
- `RoundJournal` is a single-round, trusted local SQLite log. It records the verifier clock and atomically freezes the commit set. Receipts exactly at commit-close cannot create new commits; reveals require the freeze and are rejected at reveal-close. The clock is monotonic across successful and rejected timed operations, including after reopening the journal.
- `score` adjudicates only closed snapshots. At most one result per assigned administrative group can qualify. Conflicting in-window submissions disqualify the group, and conflicting authorized references leave the round unresolved. Witness credit depends on agreement with the separately signed reference, not agreement with the publisher.
- `decide` verifies a signed report against the exact intent and the caller's already-evaluated install plan. It checks the current revocation view first and limits an allow to the earliest relevant expiry. An allow is a fixture verdict, not an installation approval for a real operator.

`FixtureTrust` pins trusted keys and includes an explicit candidate-embargo input. It does **not** enforce the embargo, discover real administrative groups, verify registry provenance, or authenticate a production receipt log. Use only local trusted inputs. Do not reuse the fixture trust adapter as a deployed trust policy.

## Next phase

The [implementation plan](MONA-IMPLEMENTATION-PLAN.md) defines the staged Upgrade Guard, Release Passport, receipts and Fleet Recall. Independent workers, live testnet weights, and a fair centralized-scheduler comparison are separate, unproven milestones. See [Release Witnesses](MONA-RELEASE-WITNESSES.md) for their acceptance criteria.
