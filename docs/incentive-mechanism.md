# Mona Incentive Mechanism

## Eligibility and timing

`IncentiveIntent` selects the versioned rules and carries a publisher-signed integer slot. It pins an `AdjudicatedRoster`, which adds separate arbiter and arbiter-workflow keys. A legacy intent still uses its existing equal-credit report format and weights. An incentive intent cannot be accepted with a legacy report or a legacy roster. Operators assign one monotonically increasing slot per feed before opening a round; a feed is the tuple of subnet instance, publisher, policy version, policy digest, and roster ID. A feed or roster change starts a new history. Do not run overlapping rounds or recycle slot numbers. The publisher assigns slots; the chain is not a canonical registry of application slots.

Only a valid, matching rebuild gets paid. Each administrative group gets one credit at most. Commitments are bound to the intent, seat, group, digest and random nonce. Candidate and reference disclosures happen after the commit set is frozen. Conflicting commitments for a single group disqualify that group. Distinct keys or UIDs alone do not establish distinct administration.

For an eligible group with verifier receipt time `t`, opening `f`, and cutoff `c`:

```text
speed(t) = floor(200 × (c - t) / (c - f)), f <= t < c
sample(group, slot) = 1000 + speed(t) + 100 × upheld_challenge
```

The clock is the verifier's journal clock, not a miner claim. Speed cannot earn points for an incorrect build and cannot contribute more than one fifth of a correct build's base. This measures timely service delivery, not raw CPU time; network proximity can help, and known earlier wheel bytes cannot prove fresh computation on their own.

## Reference disputes

After freeze, the validator publishes the signed provisional reference at `/reference`. A witness with a different verified build submits a signed `ReferenceChallenge` naming the provisional reference and its own already-journaled reveal. Both must belong to the same round. The challenged digest must have been sealed before freeze and proven by the original signed workflow; a new post-disclosure build claim cannot qualify. The candidate opening and signed reference workflow evidence remain local to the validator. Deliver the separate arbiter's signed rebuild as `arbitration.json` and `arbitration-evidence.json` in that same inbox.

- A fresh, nonconflicting arbiter result that agrees with the provisional reference dismisses divergent challenges. A result agreeing with a challenged digest instead replaces the provisional reference and awards the matching challenger `100` points above its ordinary sample. The arbiter does not occupy a witness seat.
- A same-digest or conflicting challenge from the same group, or a challenge the arbiter rejects, gets zero credit in the current round. That zero enters reliability history. Unsupported or forged challenges cannot penalize another seat.
- A divergent admissible challenge without a fresh, unambiguous ruling for the provisional or a challenged digest produces `REFERENCE_DISPUTED`: no `ALLOW`, no credits, no proposal. No arbitration is needed when no admissible divergent challenge is submitted.

## Reliability and chain weights

```text
history(g, s) = floor(sum for age=1..32 of sample(g, s-age) × (1/8) × (7/8)^(age-1))
strength(g, s) = sample(g, s) + floor(history(g, s) / 4), only if sample(g, s) > 0
weight(g, s) = round_half_up(65535 × strength(g, s) / max_group_strength)
```

Missed slots or missing groups have zero samples, not an invented baseline. Only stored signed intents and reports from the same feed enter history; conflicting slots or incompatible signers fail verification. Exact integer arithmetic makes the result deterministic given the same journal and complete archive. The daemon keeps the exact `history.json` used to submit; auditors can supply it with `mona weights observe --history`. The history accent is bounded, and only a current eligible group receives a positive weight. A missing current result never substitutes an old row or fabricated score. If the proposed row violates chain limits, refuse it rather than silently clipping it in the app. Omitting a legitimate archive entry remains a validator trust issue: the app signature proves integrity of supplied entries, not completeness of the feed.

## Yuma and operating economics

The weights describe relative, verified contribution. The [official Subtensor Yuma implementation](https://github.com/RaoFoundation/subtensor/blob/3efc1d78cd9f64f8e27a40cada82669295782f5f/pallets/subtensor/src/epoch/run_epoch.rs#L379) computes a stake-weighted consensus cap for each miner column, clips above-cap weights, and uses the resulting stake-weighted ranks for incentives. A common transcript helps honest validators converge; a minority validator overrating a miner cannot lift the cap when the remaining honest stake meets the threshold. Majority control, withholding, archive inconsistency, and false evidence correlated across domains are not solved by clipping. The model below illustrates clipping only; it does not reproduce bonds, dividends, active-stake filtering, or emission economics. The applied testnet row in the chain audit used the legacy mechanism, not incentives v2.

Proposed steady-state buyer: validator operators pay for guarded release admission and evidence retention. A pilot would bundle an operator fee for guard operation and verification with metered retained rounds or fixed retention tiers, and pay enrolled builders a per-round service fee. Compare total charges with CPU, independent arbitration, storage and incident-response costs before scaling. TAO emission is neither contracted service revenue nor a verified cost recovery mechanism. Demand, willingness to pay, and margins are unverified.

## Reproduce the model

```bash
mona simulate --seed 677 --rounds 500 --false-allow-bonus 10000
mona simulate --seed 64 --rounds 100 --false-allow-bonus 1000000
```

The first run draws 8% wrong provisional references, 3% arbiter outages, 15% tampered candidates and 3% late or missing arrivals per honest seat, independently on the same seeded draws for every strategy. Remaining receipt seconds are uniform integers 10–94. It scores signed synthetic transcripts through the same scorer and decision function. These probabilities are assumptions, not measured traffic. Each round allocates 10,000 modeled reward units in proportion to strengths (none with no eligible groups). Modeled per-group costs are 400 honest, 30 echo, 40 peer copy, 550 same-group Sybil, 240 collusion, 450 frivolous challenge, 80 late spam, and 150 wrong toolchain. The coalition splits its outside benefit from a false approval. The validator illustration pays at most 1,000 units for retained row weight and grants a deviator the proportional reward it diverts to its controlled target. None of these units are TAO.

In the [baseline run](../evidence/incentives-baseline.json), honest earns `2953.55` net units per group-round and is the best of the tested unilateral responses under those assumptions. Against honest 60% stake the modeled deviant earns `0` versus `1000` for staying honest; at 60% deviant stake it earns `11000`. The [stress run](../evidence/incentives-stress.json) selects a seed that exposes the compound failure: two colluding groups match a corrupt reference, the remaining honest witness is absent, and the publisher candidate is wrong. The uninvoked arbiter cannot help: one false approval gives collusion `4810` net modeled units per group-round, versus `2829.59` for honest play under the same draws. This is a known limit of conditional arbitration, not a measured attack rate. Wrong-output challenges can also reduce availability when the independent arbiter is offline. `pytest -q tests/test_incentives.py` includes regression tests for these limits and for each modeled deviation.
