# NetUID 677 Chain Evidence

This is a **public Bittensor testnet** audit for Mona. Publisher, witness, reference, and validator roles were project-operated. The [two-validator agreement](#two-validator-capacity-agreement) establishes finalized weight application, not independent control, Yuma clipping, or a production deployment. The verifier trusts the testnet RPC for finalized state; it is not a light client.

The historical [validator permit snapshot](validator-permits-677.json) is from finalized block `8604444`. At that height, three UIDs were registered and only UID `0` was permitted. That check made no registration, stake, or hyperparameter changes.

Read-only verification on **December 6, 2026** repeated both historical application audits successfully. The [finalized snapshot](final-chain-677.json) at height `8604597` still showed the original three hotkeys, only UID `0` permitted, and the subnet active. Those checks did not submit new commitments.

## Reproduce

With [Mona installed](../README.md#install-and-test), install the chain extra and run the read-only audit from the repository root:

```bash
.venv/bin/python -m pip install '.[chain]'
.venv/bin/python scripts/audit_testnet.py --snapshot-height 8600586 \
  --application-block f0987218093ad938fa81a24d6493cc8a845448a380d4680971e5ab0d76c07a29
```

The [signed round and transaction anchors](testnet-677-round.json) are the audit inputs. The [finalized snapshot and CLI receipt](testnet-677.json) are the captured outputs. No wallet, signing, or hyperparameter changes are required. Historical queries need an RPC that retains state at the audited blocks. `--application-block` verifies an explicit later finalized block through the same `mona weights observe` command used by operators.

## Finalized Records

| Check | Finalized Height | Evidence |
|---|---:|---|
| Registration | 8,600,175 | Successful `register_network_with_identity`, `NetworkAdded(677, 1)`, registration storage. |
| Activation | 8,600,179 | Successful `start_call`, `FirstEmissionBlockNumberSet(677, 8600180)`, active subtoken. |
| Project-operated witness registrations | 8,600,292 and 8,600,296 | Successful `register_limit`, `NeuronRegistered` for UIDs 1 and 2. |
| Owner and identity | 8,600,586 | The stored owner agrees with the registration and activation signers; the owner hotkey is UID 0. Identity links to `dotmantissa/mona`. |
| Timelocked weight commit | 8,600,309 | Successful commit signed by UID 0's hotkey; the queue ciphertext hashes to the finalized `TimelockedWeightsCommitted` event. |
| Weight application | 8,600,584 | `WeightsSet(677, 0)` followed by `TimelockedWeightsRevealed`; the signed report's exact row was `[(1, 65535), (2, 65535)]`. The CLI exited `0`. As a negative control, it rejected the earlier commitment block with `WEIGHTS_APPLICATION_UNCONFIRMED`. |

The pinned [official Bittensor commit documentation](https://github.com/RaoFoundation/subtensor/blob/3efc1d78cd9f64f8e27a40cada82669295782f5f/docs/tx/commit-weights.mdx) specifies automatic reveal; there is no separate transaction to send. The [runtime](https://github.com/RaoFoundation/subtensor/blob/3efc1d78cd9f64f8e27a40cada82669295782f5f/pallets/subtensor/src/coinbase/reveal_commits.rs) requires the eligible reveal epoch and the named drand pulse. Snapshot parameters were tempo `360`, commit-reveal enabled at protocol version `4`, reveal delay `1` epoch, weight version key `0`, weight rate limit `100` blocks, stake threshold `0`, and validator permit `true`. The audited commit was queued for drand quicknet round `34581971`; the earliest pulse wall time is **2026-12-06 09:27:57 UTC / 10:27:57 Lagos**. It is not a finality estimate. The rate and permit did not prevent submission; no retry or parameter change was made.

The delay was the scheduled timelock, not a failed extrinsic. When the pulse became available to the runtime in epoch 2, the chain applied the row automatically. The original commitment has an extrinsic hash; the application events have no extrinsic index because they were emitted during block initialization. The audit checks that the validator's `LastUpdate` at both the parent and the application block still refers to the audited commitment.

## Automated Validator Commitment

The packaged validator completed a separate same-host round with two credits and submitted through Bittensor SDK 11.3.8. The [captured receipt](neuron-testnet-677.json) records the finalized commitment at block `8,600,719` (`ad0613c0515f39b94da15246a1e065539660042ffd992fd6a335cde5bc6e3887`), extrinsic `0xf98f2cc8d532096e11ec95a4bd6f7218697df3247306d957824e0dd47ed0e594`. The audit matched the ciphertext hash, drand round `34583411`, successful extrinsic, and runtime queue entry. No subnet parameters changed.

The chain emitted `WeightsSet(677, 0)` followed by `TimelockedWeightsRevealed` at block `8,600,944` (`60e2c516225cd06c33e12461c4b2706e31fb048d73e4a567d549744d2acd1201`), at **11:40:24 Lagos** on December 6, 2026. The monitor timed out after the host hibernated, so a read-only replay verified application after wake. `mona weights observe` exited `0` against the signed round and confirmed exactly `[(1, 65535), (2, 65535)]`. `LastUpdate` pointed to this commitment both before and at application. No transaction was resubmitted.

```bash
.venv/bin/python scripts/audit_testnet.py --neuron-commit evidence/neuron-testnet-677.json \
  --application-block 60e2c516225cd06c33e12461c4b2706e31fb048d73e4a567d549744d2acd1201
```

## Two-Validator Capacity Agreement

On **December 7, 2026**, two permitted project-operated validator hotkeys used the published Mona build `0a0335f3d0d403a673b8d5f53ba4f36a8b8a31b6` and the same shared-capacity receipt, `3095e866b5f83e5637d767970832f7094283c23585eeb195ad29fe34cacf80e5` (capacity epoch `2`). Both successful timelocked commitments finalized in block `8,608,539`, hash `27004638a9f61e19892a74d2e9e5c81a17c909cf1095061a9b51414e2d6bd377`, for drand round `34615113`. The runtime revealed and applied both rows automatically in [finalized block `8,608,870`](https://polkadot.js.org/apps/?rpc=wss%3A%2F%2Ftest.finney.opentensor.ai%3A443#/explorer/query/0x006503bde1b3654b021c5b090a7bc48324a92d820e37513442f9086ba292d147), hash `006503bde1b3654b021c5b090a7bc48324a92d820e37513442f9086ba292d147`.

| Validator UID | Commitment extrinsic hash | Finalized `(witness UID, weight)` row |
| --- | --- | --- |
| `0` | `d25148abd611c6d4d83da6895ff3d63e3f11f4380ad6c6124890d4de1a96bc5e` | `[(2, 65535), (3, 52428), (4, 52428), (6, 65535)]` |
| `7` | `56f9be4350f4cd3685c24119b27b71569e8c868511c286b7103cedf9aa322774` | `[(2, 65535), (3, 52428), (4, 52428), (6, 65535)]` |

The [public replay bundle](capacity-agreement-677.json) contains the pinned policy, plan, signed proofs, public hotkey mappings, submission records, and replay output. Replay recomputes the score and expected row, then checks both successful extrinsics, permits, reveal events, and exact rows attributed to those commitments at the same finalized block. This does not establish independent participation, clipping, paid adoption, or an advantage over adaptive federation.

The recorded replay used the installed verifier, an official testnet RPC, pinned runtime metadata, and a single finalized head. `CHAIN_HEAD_NOT_FRESH` or `CHAIN_READ_UNAVAILABLE` from the default CLI means that attempt did not complete verification; it is not an application result.

To reproduce from the repository root in Bash, install the [chain extra](#reproduce) and use `jq` to extract the canonical inputs. The command requires an RPC that retains the observed blocks and does not open a wallet or submit anything.

```bash
bundle=evidence/capacity-agreement-677.json
replay_dir=$(mktemp -d)
for field in policy plan proofs miners validators applications; do
  jq -cejS --arg field "$field" '.[$field]' "$bundle" > "$replay_dir/$field.json"
done
.venv/bin/mona capacity --policy "$replay_dir/policy.json" \
  --plan "$replay_dir/plan.json" --plan-id "$(jq -er .plan_id "$bundle")" \
  --proofs "$replay_dir/proofs.json" --proofs-id "$(jq -er .proofs_id "$bundle")" \
  --epoch "$(jq -er .capacity_epoch "$bundle")" \
  --miners "$replay_dir/miners.json" --validators "$replay_dir/validators.json" \
  --agreement "$replay_dir/applications.json" > "$replay_dir/result.json"
diff -u <(jq -eS '.result' "$bundle") <(jq -eS . "$replay_dir/result.json")
```
