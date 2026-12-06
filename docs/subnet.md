# Subnet Runbook

## Witnesses

Enroll three assigned administrative groups with one qualifying result each, a separate reference verifier, and an authorized validator report signer. Distinct keys do not establish independence. Run approved source and recipe builds on separately controlled workers with pinned inputs, bounded runtime and no production secrets. The build runner and its isolation are deployment responsibilities; Mona never accepts a shell command from an intent or executes a candidate wheel on a witness.

The workflow signs `BuildEvidence` using its enrolled role. `commit_build` verifies exact output bytes against that evidence and durably spools the signed reveal before returning a commitment. It uses a fresh secret nonce for each work item. `reveal_build` releases that opening only inside the reveal window; the verifier must also freeze its durable commit set before accepting it. Use `RoundJournal`, `score`, and the enrolled validator key to process and sign the final report.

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

The proposal records its finalized source block, UID/hotkey mappings, weight version and mode, expiry, and exact intent/report links. The CLI reconstructs it from that block and the original signed release documents before checking application, so the RPC must retain historical state and the profile must preserve the original seat mappings and `max_age`. Proposal expiry limits when to submit, not when the chain may reveal. The observer requires a subsequent block with a matching `WeightsSet` and timelocked reveal or successful direct extrinsic, and verifies the exact stored row in that block. A commitment can advance `LastUpdate` without applying weights. Save the submission extrinsic, finalized events, and observation together; a matching applied row does not by itself identify the original commitment. Neither command opens a wallet or broadcasts. A permitted testnet validator must submit through the official Bittensor interface with the applicable mode.

## Matched Comparison

Freeze `Design` and its cases before enrollment. Give the strongest centralized scheduler the same builders, assignment limit, deadline, build/reference inputs, and budget as the network. Keep ordinary runs distinct from fault drills. Record the referenced evidence for both `Trial` entries per case with the same input fingerprint and authorized candidate truth.

```bash
mona compare --study study.json
```

The report separates unsupported cases, timely qualifying quorums, false approvals, enrollment time, and costs including independent reference and validation. A tie does not demonstrate a network benefit. Local fixtures check the evaluator; they are not collected comparison results.
