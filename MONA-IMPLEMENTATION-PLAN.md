# Mona implementation plan

**Goal:** Ship a release gate that a Bittensor operator can put in front of a real Python validator update. Before promotion, require independent rebuilds that match the exact candidate wheel from authorized source. Leave the running service untouched when an update is held. If the artifact is later revoked, identify where it was observed and block its redeployment. Rebuild witnesses supply evidence; the operator retains deployment and revocation authority.

**Status, December 6, 2026:** Build specification plus an isolated benign wheel fixture. No deployed Mona application. See [the ecosystem roadmap](MONA-ROADMAP.md) for source-backed gaps and alternatives. Assume one developer, one opt-in deployment integration, Linux x86-64 and Python 3.12 for the first supported target. Reconfirm target compatibility with the pilot operator before locking it. Do not assume a pilot, publisher authorization, test TAO, or production access already exists.

**Implementation update:** Phase 1 is implemented as a local, fixture-only protocol. See [the README](README.md) for the acceptance suite and limits. Phase 2 operator enforcement and subsequent live milestones remain unverified.

## 0. Start here in the next session

1. Read the local recovery checklist (`TASKS.md`, if present) and this plan. Use [Release Witnesses](MONA-RELEASE-WITNESSES.md) for the rationale and judging comparison. **Do not implement the original public-alert scoring design.** Advisories remain inputs to local policy and recall, not a miner reward mechanism.
2. Rerun [the exact-wheel fixture](examples/rebuild-proof/README.md). The recorded working interpreter is `.mona-research/rebuild/canonical-env/bin/python`; if it is unavailable, follow the fixture README. Retain the matching source-build digests and different same-version alternate digest as test inputs. The result proves reproducibility on one host, not independent administration, a signed protocol, a working guard, or testnet scoring.
3. Implement **Phase 1 only** from the [execution sequence](#8-execution-sequence): typed intent, commitments/reveals, witness verification and deterministic decision/scoring tests. Use an explicit fixture trust adapter and injected clock. PM2, wallet setup, external operator access, testnet writes and deployment are not prerequisites for this local slice.

## 1. Scope and definition of done

| Scope | Deliverable | Release gate |
| --- | --- | --- |
| **P0: Upgrade Guard** | CLI, required GitHub check, one PM2-managed Python service adapter, exact-wheel staging | A benign supported update starts the expected version; a held candidate neither enters the install path nor stops the existing service. CI and the updater use the same policy engine. |
| **P0: Fleet Recall** | Local receipts, signed revocation ingestion, operator-side aggregation, JSON/CSV and opt-in notification | A recall identifies the affected deployment, distinguishes unknown inventory, and invalidates a cached approval before redeployment. |
| **P0: Release Passport** | One real publisher policy, signed staged-candidate provenance, one verified Bittensor Testnet identity binding | Checks authorized publisher, artifact digest and live subnet instance separately. A manually pinned publisher policy is still usable, but never displayed as chain-verified. Verify native registry attestations where required for already published dependencies. |
| **P1: `mona doctor`** | Read-only compatibility preflight for supported Python deployments | Explains a documented CLI ownership collision or wrong SDK major before promotion; does not import candidate code. |
| **Track 1: rebuild witnesses** | One reproducible build target, commit/reveal, scored witnesses, real testnet NetUID and observed weights | The gate requires a matching candidate and rebuild quorum. A missing quorum holds the update as unknown; a verifiable mismatch is held. Scoring is demonstrated on testnet, independent of the publisher candidate's digest. |

Out of scope: npm, OCI/WUD, source distributions, arbitrary Git/editable installs, runtime file attestation, a hosted fleet control plane, automatic key handling, automatic incident shutdowns, MCP, mainnet and payment rails. The first wrapper replaces an existing update path only for a cooperating operator. The Data Universe updater is an integration model, not a drop-in wheel producer or a claimed deployment.

## 2. Architecture and trust boundaries

```text
Publisher/registry metadata ──→ policy and attestation verifier ─┐
Rebuild witness quorum ───────→ witness evidence verifier ────────┤
Signed policy + revocations ───→ trusted metadata cache ──────────┤
Local lock + platform + role ──→ decision engine ←────────────────┘
                                     ├─→ GitHub check / CLI
                                     └─→ staged install → promotion → local receipt
                                                           local receipts + revocations → recall
```

- **Local control:** The operator owns trust roots, supported components, deployment adapters and final promotion policy. A node does not need a wallet, an open control port, or a live chain connection to read existing inventory or continue running. A chain-backed decision requires an adequately fresh verified binding; a timeout does not turn that decision into an allow. An explicitly local-only policy stays labeled local-only.
- **Install boundary:** Run Mona in a separate trusted environment under an unprivileged deployment account. It verifies approved files and invokes only predefined commands. It never runs miner-supplied code, accepts a shell command from a release manifest, or imports packages just to inspect them. Authorized application code runs only at deliberate activation, under the existing service account and isolation policy.
- **Key separation:** Release publishers, operator policy/revocation authorities, node receipt signers and Bittensor validator hotkeys are separate roles. Keep subnet coldkeys out of Mona's runtime, CI, receipts and test logs. Subnet miners cannot issue revocations. A valid signature proves the signer and the signed bytes, not that those bytes are safe.
- **Failure policy:** `ALLOW` is the only deployable result. `HOLD` means a known policy violation or revocation; `UNKNOWN` means missing, stale or contradictory information. Both prevent a new install; neither automatically stops a running process. A manual approval for an explicitly allowed review reason must be scoped to an exact digest, expiration and reason. It cannot bypass digest or signature failures, explicit revocation, an unauthorized publisher, or the mandatory witness quorum for a witness-required profile.
- **Storage:** Local SQLite for deployment state, decisions, revocation observations and append-only receipt records; a filesystem content-addressed cache for wheel files and accepted signed documents. Use schema migrations and atomic writes. Treat receipt data as observation by a configured local agent, not evidence from an uncompromisable monitor.

**Proposed repository layout and stack:** `src/mona/{models,policy,registry,attest,trust,guard,receipts,recall,doctor,cli}`; `src/mona_subnet/{protocol,miner,validator,scoring,chain}`; `tests/{unit,integration,fixtures,e2e}`; `examples/pm2/`; `docs/runbooks/`. Use a `pyproject.toml` Python CLI, strict typed schemas, trusted `packaging` for wheel and version metadata, SQLite, pytest, and pinned release-verification libraries. Isolate the Bittensor SDK dependencies in the subnet process. Pin the dependency versions and GitHub Actions revisions as part of scaffolding; don't rely on whatever is newest at install time.

## 3. Shared contracts and CLI

All signed objects have a schema version, type-specific context, issuer/key ID and unambiguous serialized bytes. Use existing signing and attestation formats/libraries; verify signed bytes before use, reject ambiguous JSON and unknown required fields, and use lowercase SHA-256 identifiers. Store an exact manifest digest instead of making serialization of Python objects part of the trust protocol.

| Object | Required data and invariant |
| --- | --- |
| `Artifact` and `InstallPlan` | Registry + normalized package name, exact version, filename, SHA-256, platform target and dependency-closure lock digest. One artifact per selected package; hash the complete plan, including the application entrypoint and adapter configuration identity. |
| `PublisherPolicy` and `ReleasePassport` | Profile ID/version/expiry, component, approved publisher identity, provenance requirement, supported runtime matrix, release digests and metadata, optional chain binding. Shared dependencies use their own publisher policy rather than inheriting the subnet app's publisher. |
| `SubnetBinding` | Genesis hash, NetUID, registration identity, observed owner, finalized block hash/height, and owner-authorized active policy pointer/root digest. Distinguish `LOCAL_PIN` from `CHAIN_VERIFIED`. |
| `Decision` | Plan digest, `ALLOW` / `HOLD` / `UNKNOWN`, stable reason codes, evaluated policy and revocation versions, evidence IDs, evaluation time, expiration and issuer. An old decision does not authorize a different plan or override a newer revocation. |
| `InstallReceipt` | Deployment alias, role, plan and artifact digests, previous active receipt, observed time, and operation status. Store staging and activation separately; only a successful activation observed by the adapter counts as an active install. Imported version-only receipts are explicitly less certain. |
| `Revocation` | Scoped ID, sequence/bundle version, issuer, issued time, target exact digest or explicit version/range, reason, evidence reference, and applicable policy scope. Authorized revocations do not silently disappear on document expiry; unrevoking requires an explicit authorized update. Yanks and advisories preserve their actual semantics and precision. |
| `ReleaseIntent` | Unique round ID, full subnet instance, publisher/policy version, source revision **and** source bundle digest, recipe digest, immutable input/toolchain identifiers, wheel target, group roster/version, commit and reveal deadlines, and sealed candidate commitment. Publisher authorization covers the whole intent. |
| `WitnessSeat`, `WitnessCommit`, and `WitnessReveal` | Preapproved group, participant identity and allowed build-workflow signer; signed commitment, durable receipt time, and opening with the exact rebuild digest, nonce and validated build-evidence reference. Qualification is one result per eligible administrative group, not one per account. |
| `ReferenceResult` and `QuorumReport` | Authorized verifier, intent, matching independent reference digest or dispute status, eligible groups, accepted/rejected evidence IDs and reasons, quorum count, evaluation time and expiry. Keep candidate equality separate from witness score, and link the same report to the local decision, install receipt and testnet evidence record. |

| Operator command (proposed) | Behavior |
| --- | --- |
| `mona check --lock mona.lock.json --profile ops.toml --json` | Evaluate a candidate without installation. Exit `0` on allow, `10` on hold, `11` on unknown, `2` on invalid input/local error. CI blocks on any nonzero; never evaluates secrets in a workflow that executes untrusted PR code. |
| `mona upgrade --deployment validator-a --lock mona.lock.json` | Re-evaluate, stage, preflight and promote through the configured adapter. Require explicit opt-in to promotion. Provide a no-mutation dry-run. |
| `mona recall --feed ./trusted-feed --inventory ./receipts --json` | Refresh verified revocations, match known observations and report unknowns. Notification deduplication key is revocation plus affected receipt. |
| `mona inventory export --deployment validator-a` | Export a signed, redacted inventory snapshot for local fleet aggregation; omit private addresses, local paths, wallet details and secrets. |
| `mona doctor --deployment validator-a` | Report desired vs. observed Python/SDK/CLI compatibility and next remediation step without changing the environment. |

## 4. Implement the operator path

### A. Upgrade Guard and receipts

1. Define a restricted, generated `mona.lock.json` for one Linux/Python target. Reject unhashed entries, duplicate/conflicting pins, source distributions, arbitrary pip directives, editable installs, and unsupported markers or targets. Resolve the normal dependency lock in trusted CI, not on the validator. Check the wheel metadata and selected dependency closure with a trusted inspector; no unapproved dependencies may be resolved by the stage step.
2. Put exact artifacts into a private, content-addressed wheelhouse with size/timeout limits. The first app wheel comes from the cooperating publisher's staged release channel, not from an already-public index. Keep the candidate private through the commitment cutoff; the guard may evaluate released candidate bytes only after the commitments are frozen. Use signed, digest-bound publisher evidence for that staged wheel. Locked public dependencies use the configured registry; verify PEP 740 bundle signatures and allowed publisher identity where the dependency policy requires them. Verify actual hashes on fetch and again when staging. Missing required evidence returns unknown; a demonstrated mismatch holds the candidate.
3. Stage into a new release directory using a trusted installer and an isolated, offline, wheel-only install with hash checking against a requirements file generated by Mona. The exact closure is already resolved; no dependency resolution from the network is allowed. Inspect environment metadata from Mona's interpreter, not by starting the candidate or its staged interpreter before activation. The [pip secure install](https://pip.pypa.io/en/stable/topics/secure-installs/) and [PyPI attestation consumer](https://docs.pypi.org/attestations/consuming-attestations/) docs define the upstream capabilities to test.
4. Serialize operations per deployment. Record a durable promotion intent and prior release, refresh applicable policy/revocations, then re-check the plan, staged artifacts and decision TTL immediately before switching. Allow requests to be retried idempotently. A new revocation after any final check remains possible; inventory and recall handle that residual window.
5. Promote via a managed release pointer and a fixed [PM2 launcher](https://pm2.keymetrics.io/docs/usage/application-declaration/) that resolves the release on each start. Test that the restarted process is actually the chosen release and passes an operator-defined health check. Journal `STAGED → PROMOTING → ACTIVE` or `FAILED`; on interruption reconcile the pointer, process and journal instead of marking success from a pointer alone. Recovery to a prior release is allowed only if it still passes current policy and is operationally compatible; otherwise require an operator decision. Never restart or change the pointer on a policy hold.

**First vertical slice:** Two copies of an owned benign service. A valid pinned wheel with a matching witness report updates `validator-a`. For `validator-b`, use a separate round with a correctly signed, hash-locked, benign alternate wheel at the same version and a valid quorum for the authorized source. That candidate passes the lock and publisher checks but fails rebuild equality. Verify `HOLD`, an unchanged release pointer, and no restart. A corrupted wheel failing its lock hash is a separate test, not evidence of witness utility. This is a local acceptance test, not the first external deployment.

### B. Fleet Recall

1. Write receipts as part of the same journal as promotion; record the hash-based install observation even if activation fails, but do not call it an active deployment. Maintain a distinct latest active observation and installation history. No inferred inventory for unmanaged processes.
2. Subscribe first to one operator-authorized revocation bundle. Use an established signed metadata client such as [TUF](https://theupdateframework.io/security/) for distributing versioned policy and revocation targets with expiration/rollback defenses. Persist the accepted version floor and the identifiers of active revocations. Unavailable or stale metadata blocks fresh promotions where required; an older cache cannot erase an accepted recall. Only a verified, higher-version authorized reversal can close an active revocation.
3. Match the strongest supported selector: digest first, otherwise exact normalized registry/package/version or an explicit bounded range. Emit `OBSERVED_AFFECTED`, `NO_MATCH_IN_OBSERVATIONS` or `UNKNOWN`. Report current/previous installation separately. Stale, incomplete or version-only inventory cannot prove absence of an artifact-level match. Aggregate signed snapshots centrally for the demo only from opted-in test instances; customer storage and transport can remain local in v1.
4. Reuse the revocation check both before promotion and when evaluating a cached allow. Emit a single human-readable alert per matched receipt/revocation, plus JSON/CSV, and support an opt-in notification sink. Do not modify service state or wallet state as a recall side effect.

**Acceptance:** Recall the benign artifact on `validator-a`; its prior installation is reported and a cached approval cannot reinstall it. `validator-b` is unaffected in observed inventory; a third alias without a receipt is unknown. Exercise an ordinary yank separately from an authorized security recall.

### C. Release Passports

1. Implement a single local pinned profile and verify real signed publisher evidence for one staged wheel against its digest and allowed identity. Do not require a public PyPI attestation for an unpublished wheel. Put the publisher policy outside the candidate release's control. Distinguish publisher proof, subnet-specific release authority, rebuild agreement and safety/compatibility evaluation.
2. Add a read-only subnet resolver that checks the expected genesis, active registration and current owner at the same finalized block. Implement the registration/owner fields against the pinned runtime and testnet: validate presence, not storage defaults. Re-check a cached binding on a bounded schedule. Test missing, stale, wrong-network, owner-change and registration-change cases.
3. Agree one testnet authorization path: the testnet owner publishes the exact digest or pinned trust-root digest for a narrowly scoped policy via an owner-controlled identity field or equivalent signed owner statement. Verify the binding before marking it chain-verified. A mutable repo URL is never authorization. The operator node only reads chain state; the builder handles owner actions only after separate authorization. See [identity fields](https://www.bittensor.com/docs/tx/set-subnet-identity) and [runtime storage](https://www.bittensor.com/code/raw/pallets/subtensor/src/lib.rs).
4. Treat alias, owner or trust-root changes as explicit updates rather than silently trusting the replacement. Test receipt scope against registration reuse and testnet/mainnet confusion. If the owner-controlled path is not ready, keep the gate functional with `LOCAL_PIN` and label the missing integration in the demo.

### D. `mona doctor`

Read staged package metadata, wheel records, Python target and the maintainer's support matrix without importing the packages. Flag duplicate `btcli` providers and an SDK major outside the configured range. Start with fixtures for the old CLI/v11 conflict in the [Bittensor migration guide](https://www.bittensor.com/docs/migration), a stale v10 constraint under a v11 profile, and a valid v10 deployment under a v10 profile. Expose deliberate compatibility overrides separately from security policy. If schedule slips, ship the first two deterministic checks and defer richer health probes; the promotion and recall paths stay mandatory.

## 5. Implement the Bittensor rebuild-witness subnet

Use one publisher-approved pure-Python package and pinned build recipe. Miners produce matching builds on separately administered workers; they do not submit alerts. The guard requires **two qualifying groups from a three-group pilot pool**, in addition to ordinary policy checks. A reference builder adjudicates results but does not count as a witness seat. The first local slice uses an owned benign wheel and test-only actors; neither separate directories nor different keys prove operational independence.

### A. Commit, reveal, then verify

1. **Freeze.** Preapprove the publisher, source bundle, recipe, target, build inputs and roster. Sign the intent and freeze it before accepting witness commits. Use type- and version-specific canonical encoding for signing and commitment hashes. Bind the publisher commitment to the intent core identifier (which excludes commitments and signatures), candidate digest and fresh secret nonce. Bind witnesses to the full signed intent identifier, seat/group, output digest and their own fresh secret nonce. Use separate commitment domains and no ambiguous concatenation; reject noncanonical or duplicate fields. The commit contains neither plaintext digest nor nonce.
2. **Commit.** Accept a signed witness commitment only from its assigned eligible seat before the commit cutoff, using the verifier's durably recorded receipt time, not the sender's clock. After freezing commits, retain the receipt set. Replay of an identical message is idempotent; conflicting accepted submissions from one group disqualify that group for the round. Blind rounds are invalid if candidate bytes were already public or available to the participating witnesses before cutoff.
3. **Reveal.** Once commits are frozen, accept openings at or after commit-close and strictly before reveal-close, using verifier receipt time for both boundaries. Verify the publisher opening and each witness opening against its own commitment, identity, intent and applicable signed evidence. Run only the approved build recipe for reviewed source with pinned tools on independently administered, bounded workers with no production secrets; do not execute the candidate wheel to evaluate it. Replay from another round, expired evidence, late or early reveals and untrusted workflow assertions never count. One group may contribute no more than one qualifying result.
4. **Adjudicate.** Verify the separately rebuilt reference for the same authorized inputs. A qualifying witness matches the reference, not merely the publisher candidate. Missing or conflicting trusted reference evidence leaves the round unresolved. Assign one equal credit per valid assigned group matching the reference, even when the publisher candidate is held. Incomplete, mismatching, duplicate or unverified work earns no extra credit. Store reason codes and evidence IDs; never substitute old weights or a default score when no eligible result meets the chain rules.

### B. Connect the outcome to the operator

| Evidence and policy | Gate result |
| --- | --- |
| Normal publisher and artifact policy pass; a fresh reference and at least two qualifying groups agree; opened candidate digest equals that result; no active revocation applies | `ALLOW` for this exact install plan until its earliest governing expiry. |
| Normal policy would allow the signed candidate, but a fresh verified quorum from the reference disagrees with the candidate; or a known hard policy violation applies | `HOLD`, no staging/promotion or restart. Keep credit for valid witnesses that correctly reproduced the source. |
| Missing/expired quorum, missing/disputed reference, unsupported build, or insufficient trusted evidence, and no known hard violation | `UNKNOWN`, no staging/promotion or restart. Explain what must be obtained to retry. |
| A newer authorized revocation applies, including with a fresh-looking cached allow | `HOLD`. Recall uses local install observations and never automatically stops a running service. |

Bind the signed report to the matching intent, publisher policy, wheel target and exact app digest in the install plan. Record the report and witness IDs with the install receipt. Validate expiry and revocation on consumption and immediately before promotion. Bittensor weights are incentive evidence, not a deployment authorization, proof of distinct admins, or a safety verdict. A missed round leaves the old process intact, and a fresh policy-valid cached decision is never broadened to another intent, artifact or subnet instance.

### C. Take the same contract to testnet

Confirm genesis, funding, registration, validator permit/stake, positive-weight minimums and weight commit/reveal behavior before choosing actual participants. Do not infer those requirements from the product's two-of-three quorum. Use the [Bittensor weight interface](https://www.bittensor.com/docs/tx/set-weights) and retain intent, reveals, eligibility, raw scores, transaction/event, observed finalized weights and decision evidence IDs. Publisher/witness commitments are application-layer commitments, distinct from on-chain weight submission. Use the existing scorer rather than a demo-only scoring path. A devnet or same-host fixture is not testnet or independence proof.

**Judge and buyer metrics:** Compare with a centralized scheduler using the same independent builders, trust threshold, deadlines and budget, plus comparable existing rebuild feeds where they cover the same release stage. Report eligible coverage, valid quorums within deadline, incorrect approvals, unknowns, operator enrollment burden and cost per valid quorum including reference builds. Do not report an uptime advantage obtained by giving only Mona backup builders. If the strongest practical control ties, keep the operator product and don't claim a Track 1 benefit.

## 6. Verification matrix

| Layer | Required checks | Evidence to retain |
| --- | --- | --- |
| Unit | Lock canonicalization and closure, rejected unsupported source/target, digest mismatch, stale/foreign signatures, spoofed publisher identity, revocation matching and explicit reversal, schema compatibility, deterministic scoring and duplicate handling | CI report and versioned benign fixtures |
| Local integration | Two controlled service instances; clean promotion; no restart/switch on hold; retries and concurrent operations; interrupted promotion reconciliation; cached allow invalidated; offline/expired trust behavior; stale/unknown inventory; wrong or stale chain binding; no secret fields in exports or logs | Install/promotion journal, status snapshots, receipt and alert IDs, redacted inventory |
| Production-shaped staging | Opt-in Python update path with existing ungated updater disabled for the controlled service; run a staging recall and prove a second deployment remains unaffected. `mona doctor` catches documented incompatible setups without running candidate code | Operator runbook, runtime logs, p50/p95 decision/staging latency, documented bypass and unsupported paths |
| Subnet local/testnet | Frozen repeatable scoring; exact rebuild/mismatch, invalid or late reveal, duplicate group, missing quorum, conflicting references; registered participants with permit and minimum-weight checks; real weights and exact gate effect | Live NetUID, finalized blocks/events and weight observations, signed round/quorum report, gate decision referencing evidence IDs |
| Submission | Clean-machine setup, demo, pitch, scoped buyer assumptions, limits, tests and evidence links | Public repo and demo artifact; no keys, wallet files or private operator data |

Use only owned or authorized deployment environments, real benign registry metadata, and inert fixtures for malformed inputs and recalls. Before first enforcement on a real operator's staging system, require successful full local tests, a rollback/recovery rehearsal, a prior release that still passes policy, and an explicit opt-in. The initial pilot is shadow-only until those checks are witnessed. No production rollout implied by demo completion.

## 7. Schedule, cuts and first pull requests

Dates are Lagos time. HackQuest's December 6 proposal and December 22 working-prototype checkpoints close at **16:59 Lagos**; final submission closes **January 12, 2027 at 16:59 Lagos** (15:59 UTC / 23:59 UTC+8). See the [official schedule and Track 1 requirements](https://www.hackquest.io/hackathons/2026-Bittensor-Global-Hackathon?tab=schedule). No checkpoint receipt or deployment is assumed.

| Target | Work and exit criterion |
| --- | --- |
| **Dec 6–11** | Prove the exact-byte fixture, settle the release intent and witness verifier, and confirm an opt-in publisher and supported target. Start the CLI and local hold path. In parallel, resolve independent builder enrollment, reachable testnet, test TAO and current funding/permit constraints. |
| **Dec 12–16** | Add activation receipts, local inventory and irreversible-on-stale recall behavior. Pass the two-node recall and unknown node test. Implement a local pinned Release Passport with actual verification of a benign supported artifact. |
| **Dec 17–22** | Complete rebuild witness rounds, obtain authorized testnet registration and show a real build→score→weight→gate path. Connect receipt/recall to CI. Run the first fair scheduler comparison and deliver the checkpoint with integration status honestly labeled; localnet is not a Track 1 substitute. |
| **Dec 23–Jan 3** | Buffer, not a dependency for core delivery. If available, collect shadow decisions, finalize owner-approved policy binding, rehearse recovery and close integration failures. |
| **Jan 4–8** | Freeze supported track slice. Validate `mona doctor`, pin release dependencies, execute complete clean-machine and live testnet rehearsal, obtain written pilot feedback if possible. Publish comparison data and report any missing baseline evidence. |
| **Jan 9–11** | Prepare public setup docs, demo and short pitch. Record the verified NetUID and weight path. Submit early and keep January 12 for contingency only. |

**PR sequence:** (1) verified wheel fixture plus typed release intent/commit/reveal and one-credit-per-group verifier → (2) guard and hash-locked staging → (3) promotion, receipts and recall → (4) enrolled builders, reference build setup and testnet adapter → (5) one real Release Passport binding, controlled comparison and demo. Start testnet funding and builder/operator onboarding alongside PR 1. Defer `doctor` if these gates aren't met.

**If time runs short:** cut richer compatibility checks, hosted fleet sync, multi-operator integrations and second-validator hardening before cutting two-node recall, exact digest enforcement, signed authorization, or the live NetUID and accepted weight proof. Cut polish before recovery tests. Do not describe an unimplemented or untested integration as working. Keep blockers, operation IDs, successful verification and the exact next step in `TASKS.md`.

## 8. Execution sequence

| Phase | First deliverable | Do not advance until |
| --- | --- | --- |
| **1. Local protocol and scorer** | Add `src/mona_subnet/protocol.py` and `src/mona_subnet/scoring.py` (or equivalently scoped modules) with typed messages, commitment/reveal validation, deterministic credit and a pure verdict function. Use the fixture without building operator automation. | Tests below pass reproducibly; fixture trust is explicitly separated from live trust. |
| **2. Guard, Passport and Recall** | Connect the report to one staged Python install path. Approve one real publisher binding, promote one known benign matching wheel, hold the alternate on a different node without a restart, and retain active receipts for authorized recall. | An expired or mismatching report prevents promotion; recall reports unknown inventory and invalidates cached approvals; recovery and no-restart assertions pass. |
| **3. Independent workers and testnet** | Enroll consenting builders and a separate reference verifier, validate build receipts, run the same scorer on the actual NetUID and observe accepted weights linked to the exact verdict. | The witnessed testnet loop is recorded. No claims of independent administration based on test identities or multiple processes on one host. |
| **4. Evidence and submission** | Compare outcomes with the same-pool centralized scheduler under a predeclared deadline/budget; package the upgrade, hold and recall walkthrough, testnet evidence and deployment runbook. | Product and Track 1 benefits are described separately; unsupported builds, unknowns and missing comparative evidence are disclosed. Add the narrow `mona doctor` checks only after the core works. |

**Phase 1 acceptance cases:** matching candidate + two eligible source matches permits the test plan; signed alternate + the same good witnesses holds while both witnesses score; one witness or conflicting references yields unknown; a repeated or cloned group cannot complete the quorum. Assert that a commit exactly at commit-close is late, a reveal at commit-close is eligible only after the commit set freezes, and a reveal exactly at reveal-close is late. Reject conflicting or early reveals, cross-round replay, unknown seat, bad signature/opening, mismatched source/recipe, and stale report. Exercise hard revocation precedence over cached allow at the verdict boundary. Use local test keys that never leave the fixture; no registrations, contact, spending or deployment in Phase 1.

**Resume note:** If the branch or workspace has changed, reconcile with `TASKS.md` before starting. If the local wheel proof still passes and there is no implementation, the next concrete edit is the typed `ReleaseIntent` and commitment/reveal verifier—not a dashboard, background scanner, or testnet wrapper.
