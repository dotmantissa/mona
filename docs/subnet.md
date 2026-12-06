# Subnet Runbook

## Witnesses

Enroll three assigned administrative groups with one qualifying result each, a separate reference verifier, and an authorized validator report signer. Distinct keys do not establish independence. The packaged witness uses Bubblewrap without network access, applies CPU, memory, file-size and wall-time limits, and only packages static pure-Python source. It rejects build hooks, dynamic metadata, unlisted source paths and toolchain drift before using Hatchling. It does not import candidate modules or install the resulting wheel. Use a dedicated non-root account and a trusted build environment; this is not a general-purpose package builder.

The workflow signs `BuildEvidence` using its enrolled role. `commit_build` verifies exact output bytes against that evidence and durably spools the signed reveal before returning a commitment. It uses a fresh secret nonce for each work item. `reveal_build` releases that opening only inside the reveal window; the verifier must also freeze its durable commit set before accepting it. Use `RoundJournal`, `score`, and the enrolled validator key to process and sign the final report.

### Run Neurons

On Linux with Bubblewrap and user namespaces enabled, install Mona as in the [quickstart](../README.md#install-and-test). Use separate inbox, state and signer directories for each process. `MONA_SIGNER_DIR` points to an existing external directory of owner-only Ed25519 signing files named for the local protocol issuers. These are not Bittensor wallets. Both daemons read only the signing roles they use and require the keys to match the pinned roster.

```bash
mona-validator --inbox validator/inbox --state validator/state --port 8787
mona-witness --inbox alpha/inbox --state alpha/state --seat alpha --endpoint http://127.0.0.1:8787
```

Atomically rename each approved inbox directory to the signed intent's envelope ID. Both roles require canonical `core.json`, `roster.json`, and `keys.json`. `keys.json` maps issuer names to raw 32-byte Ed25519 public keys in hex. The witness also needs canonical `build.json` (`BuildSpec`) and the corresponding read-only `source/` files. The validator needs the signed `intent.json` and accepts signed `candidate.json`, `reference.json`, and `reference-evidence.json` from its local trusted inbox only after freezing commitments. The separate reference rebuild and publisher approval are not delegated to the eligible witnesses. Keep rounds non-overlapping and keep host clocks synchronized. After a restart, reuse the original state and inbox; do not delete a witness spool or validator journal.

Incentive rounds enroll two additional arbiter keys in the roster and use a versioned intent. The witness automatically challenges a differing published reference using its spooled opening. Run a separate arbiter workflow and deliver its signed `arbitration.json` and `arbitration-evidence.json` before the reveal deadline. Preserve submission `history.json` for `mona weights observe --history`. See the [scoring and trust assumptions](incentive-mechanism.md).

The pinned Bittensor SDK 11.3.8 supplies weight and axon operations, not the legacy axon/dendrite classes. Mona carries its existing signed envelopes over bounded HTTP requests. The listener binds loopback; for remote delivery, put it behind TLS and restrict it to enrolled operators. Publish the proxy's IP and port with `btcli misc axon set --network test --netuid 677 --ip PROXY_IP --port 443` using the enrolled testnet hotkey. The SDK's axon `--tls` option uses a neuron certificate, not the proxy's X.509 certificate. Configure witnesses with the corresponding `https://` endpoint. Axon advertisement does not start a listener or distribute trust material. Cross-host delivery and peer discovery from the axon record are not verified.

To reproduce the same-host process acceptance, run from the repository root with Hatchling installed from the hash-locked [build requirements](../examples/rebuild-proof/build-requirements.txt):

```bash
.venv/bin/python scripts/accept_neurons.py --out /tmp/mona-neuron-acceptance
```

The script builds real wheels, drives the packaged loops and the release decision, and kills and restarts the validator and one witness during rounds 1 and 11. The [captured 20-round outcomes](../evidence/neuron-local.jsonl) include four each of honest, tampered, missing, late and cloned-group cases. All 20 matched the expected decisions. The test used one host, in-memory test signers, and no chain writes; it does not demonstrate administrative independence.

## Owner Binding and Weights

Install the optional `mona-release-guard[chain]` dependencies in a separate trusted environment for chain reads. Add these fields to the operator profile:

```toml
[chain]
url = "wss://your-reviewed-testnet-rpc"
owner = "<expected SS58 owner account>"
statement = "trust/owner-policy.json"
max_age = 60

[weights]
validator = "<enrolled validator hotkey>"

[weights.seats]
seat-a = "<witness hotkey>"
seat-b = "<witness hotkey>"
seat-c = "<witness hotkey>"
```

Pin the authorized genesis hash and derive the registration ID with `framed_hash("subnet-registration", [genesis, netuid, registration_height])`. The owner signs `OwnerPolicy.payload()` with the expected SR25519 account and delivers canonical `SignedOwnerPolicy`. That statement binds the exact policy ID to the registration. A fresh finalized read must agree on genesis, active registration, and current owner; identity lookups check storage presence, while weight parameters can use defaults decoded from the finalized runtime metadata. Omitting `[chain]` leaves the operator deliberately in `LOCAL_PIN` mode.

```bash
mona weights --profile ops.toml propose > proposal.json
mona weights --profile ops.toml observe --proposal proposal.json
mona weights --profile ops.toml observe --proposal proposal.json --block FINALIZED_APPLICATION_BLOCK_HASH
```

The proposal records its finalized source block, UID/hotkey mappings, weight version and mode, expiry, and exact intent/report links. The CLI reconstructs it from that block and the original signed release documents before checking application, so the RPC must retain historical state and the profile must preserve the original seat mappings and `max_age`. Proposal expiry limits when to submit, not when the chain may reveal. The observer requires a subsequent block with a matching `WeightsSet` and timelocked reveal or successful direct extrinsic, and verifies the exact stored row in that block. A commitment can advance `LastUpdate` without applying weights. Neither `mona weights` command opens a wallet or broadcasts.

To opt in to broadcasting, install `mona-release-guard[validator]` and run `mona-validator --submit-testnet` with the usual inbox, state, and port flags. Set `MONA_BT_WALLET`, `MONA_BT_HOTKEY`, and `MONA_BT_WALLET_DIR` to an existing named testnet wallet, its enrolled hotkey, and its external wallet root. The validator opens only the hotkey, not the coldkey. Each chain-enabled round must contain canonical `chain.json`: `{"seats":[["alpha","<alpha SS58>"],["bravo","<bravo SS58>"]],"validator":"<validator SS58>"}`. Use only one writer per validator hotkey. Use the receipt's `proposal` and the same round documents and chain `max_age = 180` to replay `mona weights observe`.

The daemon uses the pinned public testnet genesis and endpoint and signs mechanism 0 weights through the official SDK. It checks the finalized UID, permit, version, limits, rate, and epoch; the SDK selects plaintext or v4 timelocked submission from live chain state. It does not invent or repeat old weights, does not submit a new row while a prior transaction is ambiguous, and does not change subnet parameters. Before broadcasting, it persists the signed extrinsic's hash in `submission.json`. It records canonical inclusion in `inclusion.json` and writes `application.json` only after the finalized events and exact stored row match. An ambiguous send must be reconciled by hash; do not delete the record and blindly retry.

## Matched Comparison

Freeze `Design` and its cases before enrollment. Give the strongest centralized scheduler the same builders, assignment limit, deadline, build/reference inputs, and budget as the network. Keep ordinary runs distinct from fault drills. Record the referenced evidence for both `Trial` entries per case with the same input fingerprint and authorized candidate truth.

```bash
mona compare --study study.json
```

The report separates unsupported cases, timely qualifying quorums, false approvals, enrollment time, and costs including independent reference and validation. A tie does not demonstrate a network benefit. Local fixtures check the evaluator; they are not collected comparison results.
