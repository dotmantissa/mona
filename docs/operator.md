# Operator Runbook

## Trust Inputs

Run Mona in a trusted Python environment with `pip` available. Use an unprivileged account and a private state directory; keep the input configuration and approved public keys outside the candidate publisher’s control. The reference deployment uses local files for delivery. Populate the wheelhouse with the exact staged publisher wheel and the already-resolved registry wheels; Mona does not resolve dependencies or fetch wheel URLs.

The lock is canonical JSON for `InstallPlan` in `src/mona/models.py`. Generate it using `canonical(asdict(plan))`; do not hand-edit or reformat signed messages. Artifacts are sorted by normalized package name, one per selected package, including the application. Generate `adapter_digest` using `Deployment.id` from the exact deployment configuration (paths are absolute after profile resolution). Set `entrypoint` to the module that will be launched with `python -I -m`.

The following profile shows the fields, not deployable keys or demo credentials:

```toml
id = "validator-fleet"
state = "state/mona.sqlite"
wheelhouse = "incoming"
inventory_max_age = 3600
sdk_major = 11

[deployment]
alias = "validator-a"
role = "validator"
root = "/absolute/private/service-state"
pm2 = "/absolute/path/to/pm2"
process = "validator-a"
health_port = 17001

[authority]
issuer = "operator"
key = "<32-byte Ed25519 public key in lowercase hex>"

[round]
core = "trust/release-core.json"
roster = "trust/roster.json"
candidate_embargoed = true

[keys]
publisher = "<publisher public key>"
# Add the enrolled participant, workflow, reference and validator keys from the roster.

[documents]
intent = "release/intent.json"
policy = "trust/policy.json"
passport = "release/passport.json"
report = "release/quorum.json"
revocations = "trust/revocations.json"

[fleet.validator-a]
issuer = "validator-a-receipt"
key = "<node receipt public key>"
```

Issue the documents in order. The operator key signs `PublisherPolicy`; its signed envelope ID and version go into `ReleaseCore`. The publisher commits to the candidate in `ReleaseIntent`, then signs `ReleasePassport` binding the intent, policy, complete plan and exact candidate digest. The reference and witnesses produce the quorum; the enrolled validator signs `QuorumReport`. Use the versioned Ed25519 `sign` and `Envelope.to_bytes()` API from `mona_subnet.wire`. The operator must verify candidate custody and set `candidate_embargoed` only if no enrolled witness could access the candidate before commit-close.

Bootstrap revocations with a signed, unexpired `RevocationBundle` version `1`, which may be empty. Apply each successive version in sequence; never replace the journal with a lower-version snapshot. Expiration blocks new promotions, but does not erase known revocations. A fresh, authorized later release must explicitly reverse a revocation by ID. A registry yank is not a security recall; represent it through upstream dependency policy, not an invented revocation.

To require native dependency provenance, install `mona-release-guard[registry]` in the trusted environment and pin the registry `pypi`, repository, workflow filename, and optional environment in `DependencyPolicy`. Put the corresponding PEP 740 provenance JSON at the path in `[attestations]`, keyed by normalized package name. Mona verifies the publish attestation offline with the pinned identity and exact artifact digest; it does not implicitly trust the publisher listed by a provenance bundle.

## Report Authorization

Without `[report_authorization]`, the enrolled round validator is the sole report signer. For 2-of-3, enroll two additional public keys and require a report and an exact-report endorsement from any two of the three configured validators:

```toml
[report_authorization]
mode = "endorsements"
threshold = 2
proofs = ["release/validator-b.json", "release/validator-c.json"]

[report_authorization.validators]
validator-b = "<32-byte Ed25519 public key in lowercase hex>"
validator-c = "<32-byte Ed25519 public key in lowercase hex>"
```

Each signer gets a copy of the closed SQLite journal and the pinned intent, roster, and report. Run `mona endorse --profile ops.toml --journal journal.sqlite3 --issuer validator-b --key "$MONA_VALIDATOR_B_KEY" > validator-b.json` on that validator's host. The key file stays outside the repository and must be owned by the caller with owner-only permissions. The CLI opens the journal read-only, replays at the report's signed evaluation time, and signs only an exact match. Enroll keys under separate control: replay verifies signatures and scoring, but does not independently attest the ingress clock or that the journal contains all submitted messages. Missing signatures yield `UNKNOWN`; present invalid signatures or proof of another report yield `HOLD`. An authorized result carries `VALIDATOR_QUORUM`.

If the original report signer is unavailable, an enrolled signer can replay the same finalized journal and produce the report with `mona endorse --profile ops.toml --journal journal.sqlite3 --issuer validator-b --key "$MONA_VALIDATOR_B_KEY" --issue-at "$EVALUATED_AT" > alternate-report.json`. Point `documents.report` at that report and regenerate endorsements for its exact signed ID; do not carry over proofs from another report envelope. The author counts toward the threshold but cannot endorse its own report.

Alternatively set `mode = "chain-weights"`, `threshold = 2` or higher, `validators` to an array of enrolled validator hotkeys, `seats` to a mapping of seat IDs to witness hotkeys, and `proofs` to the application approval files. Supply the `[chain]` owner-policy config from the [subnet runbook](subnet.md). For a proposal using historical incentive scores, set `history` to the canonical signed-archive JSON that generated the proposal. Each validator runs `mona endorse --profile ops.toml --journal journal.sqlite3 --proposal proposal.json --block "$APPLICATION_BLOCK_HASH" > validator-b.json` with its own `MONA_BT_WALLET`, `MONA_BT_HOTKEY` and `MONA_BT_WALLET_DIR`. The command uses only the testnet hotkey, does not broadcast, and signs after both journal replay and finalized application checks. The gate requires distinct permitted signers, verifies all report-bound applications, and checks for matching rows and unchanged UIDs on the fresh finalized head. This result carries `CHAIN_WEIGHTS`, distinct from `CHAIN_VERIFIED` (which only attests the owner-policy binding). Matching applied rows are not proof of Yuma incentives or independent operation.

Choose a signed release, report, and policy validity window that accounts for commit-reveal and finality. If the evidence expires first, the chain approval mode remains closed even when an historical audit later proves the row was applied.

## Stage and Promote

1. Register the service in PM2 using the absolute `mona` executable with `launch --root /absolute/private/service-state`, one forked instance, and operator-owned environment settings. An absent `current` pointer prevents startup until the first successful promotion attempt. Do not run a second updater for the same deployment.
2. Implement the loopback `/health` endpoint. It must return HTTP 200 with `{"release":"<MONA_RELEASE_ID>","pid":1234}` from the running instance. Mona also matches the release ID in the registered process’s environment. Run in shadow mode first and inspect `mona check` results.
3. Use `upgrade --promote` only after opting in. Anything other than `ALLOW` before activation leaves the pointer and process alone. If the activation itself fails after switching, Mona reports `ACTIVATION_UNCONFIRMED`; it does not assert that the prior service still runs.
4. After a crash, run `mona reconcile --profile ops.toml`. If PM2 and the health endpoint prove the selected release, Mona records the observed activation. If an interruption preceded the switch and the prior release is still proven active, it records the attempt as failed. Otherwise, investigate the PM2 process, pointer, and journal; never bypass fresh policy validation to recover to an older wheel.

The launcher does not sandbox application code. Give the running service only the access it needs; the demo’s PM2 account and local stage are not a security boundary against a malicious process under that same UID. An automatic PM2 restart of an already-active pointer is not a new authorization and is outside Fleet Recall’s guarded install path.

## CI Release Check

On a trusted runner, install a pinned build of Mona and provide the operator-owned profile, lock, and signed documents. Run the same read-only check that the updater uses:

```bash
mona check --profile /trusted/ops.toml --lock /trusted/mona.lock.json
```

Make the corresponding check required in your repository ruleset. Only `ALLOW` exits `0`; do not ignore nonzero exits. Do not run the check using a candidate-controlled workflow, trust configuration, or Mona installation. Give the checker read-only access to the staged wheelhouse; it does not need a deployment wallet or PM2 access. Run `upgrade --promote` separately so evidence is verified again against the exact staged bytes and current revocations.

## Fleet Recall

Export only for explicitly enrolled aliases. The node signing key is 32 bytes in lowercase hex, in an owner-only regular file. Keep it outside the repository. Deliver signed snapshots under `ALIAS.json` on the aggregator. `recall` uses the last accepted revocation journal; run `revocations import` to refresh it. JSON includes feed freshness; `--csv` exports observations. `--notify` prints a human-readable alert to stderr at most once per revocation and receipt in that journal. Unknown aliases, stale evidence, or unavailable current observations cannot prove a negative.

## PM2 Smoke Test

Set `MONA_TEST_PM2` to the absolute path of a trusted PM2 executable and run:

```bash
MONA_TEST_PM2=/absolute/path/to/pm2 .venv/bin/python -m pytest -q tests/test_operator.py
```

The test creates a temporary PM2 home and owned process, checks the actual PID and release on loopback, and stops the temporary daemon. It does not touch your existing PM2 instance.

## Acceptance Walkthrough

[Watch Mona Demo](https://youtu.be/GhTcZHUXeG8) for an overview of the gate and Fleet Recall. The steps here reproduce the operator checks locally.

Run `python -m pytest -v tests/test_operator.py` in the [locked test environment](../README.md#install-and-test). Add `MONA_TEST_PM2` as above to exercise PM2 itself. The run shows the signed `mona check` exit codes, exact matching-wheel promotion, a same-version mismatch held without restarting its peer, and signed recall of a formerly allowed release. Test identities are owned fixtures, not an independent pilot. For public chain evidence and its scope, see [Public Testnet](../README.md#public-testnet).
