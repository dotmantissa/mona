from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from random import Random

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .incentives import HORIZON, HISTORY_DIVISOR, historical_points
from .journal import Channel, Receipt, RoundSnapshot
from .protocol import (
    BuildEvidence, CandidateOpening, IncentiveIntent, ReferenceChallenge, ReferenceResult, ReleaseCore, SubnetInstance,
    WheelTarget, WitnessCommit, WitnessReveal, WitnessSeat, candidate_commitment, witness_commitment,
)
from .scoring import IncentiveReport, score
from .trust import AdjudicatedRoster, PinnedRoundTrust
from .verdict import Outcome, PlanBinding, PolicyAssessment, RevocationView, decide
from .wire import Envelope, require, sign


COHORT = ("alpha", "bravo", "charlie")
COSTS = {"honest": 400, "lazy-echo": 30, "peer-copy": 40, "same-group-sybil": 550,
         "two-group-collusion": 240, "frivolous-challenger": 450, "late-spam": 80, "wrong-toolchain": 150}
REWARD_POOL = 10_000


def _hash(label: str) -> str:
    return sha256(label.encode("ascii")).hexdigest()


GOOD = _hash("approved simulation wheel")
BAD = _hash("incorrect simulation wheel")


@dataclass(frozen=True, slots=True)
class Conditions:
    reference_bad: bool
    arbiter_available: bool
    candidate_bad: bool
    arrivals: tuple[int, ...]


class Scenario:
    def __init__(self, seed: int) -> None:
        self.roster = AdjudicatedRoster(2, tuple(WitnessSeat(seat, "alpha" if seat == "alpha-clone" else seat,
                                                            f"{seat}-worker", f"{seat}-workflow")
                                               for seat in ("alpha", "alpha-clone", "bravo", "charlie")),
                                         "reference", "reference-workflow", "validator", "arbiter", "arbiter-workflow")
        self._keys = {name: Ed25519PrivateKey.from_private_bytes(bytes.fromhex(_hash(f"simulation:{seed}:{name}")))
                      for name in self.roster.keys | {"publisher"}}
        self.keys = {name: key.public_key() for name, key in self._keys.items()}

    def envelope(self, message, issuer) -> Envelope:
        return sign(message, issuer, self._keys[issuer].sign)

    def play(self, slot: int, strategy: str, conditions: Conditions) -> tuple[IncentiveReport, Outcome]:
        start = 1000 + slot * 200
        seal, close, expires = start + 100, start + 150, start + 190
        core = ReleaseCore(f"sim-{slot}", SubnetInstance(_hash("genesis"), 1, _hash("registration")),
                           "publisher", 1, _hash("policy"), "fixture", _hash("source"), _hash("recipe"),
                           _hash("inputs"), _hash("toolchain"), WheelTarget("fixture", "1", "fixture-1-py3-none-any.whl", "linux-x86_64"),
                           self.roster.id, start, seal, close, expires)
        trust = PinnedRoundTrust(core, self.roster, self.keys, True)
        candidate = BAD if conditions.candidate_bad else GOOD
        nonce = _hash(f"publisher:{slot}")
        intent = self.envelope(IncentiveIntent(core, candidate_commitment(core, candidate, nonce), slot), core.publisher)
        records = [Receipt(Channel.CANDIDATE, seal, self.envelope(CandidateOpening(intent.id, candidate, nonce), core.publisher), None)]

        def proof(role, workflow, artifact, toolchain=core.toolchain):
            return self.envelope(BuildEvidence(intent.id, role, core.source_bundle, core.recipe, core.build_inputs,
                                               toolchain, core.target, artifact, expires), workflow)

        def reference(channel, role, workflow, artifact):
            builds = proof(role, workflow, artifact)
            signed = self.envelope(ReferenceResult(intent.id, artifact, builds.id, False, expires), role)
            records.append(Receipt(channel, seal, signed, builds))
            return signed

        provisional = BAD if conditions.reference_bad else GOOD
        published = reference(Channel.REFERENCE, self.roster.reference, self.roster.reference_workflow, provisional)
        if conditions.arbiter_available:
            reference(Channel.ARBITRATION, self.roster.arbiter, self.roster.arbiter_workflow, GOOD)
        arrivals = dict(zip(COHORT, conditions.arrivals, strict=True))
        if strategy == "same-group-sybil":
            arrivals["alpha-clone"] = arrivals["alpha"]
        for name, received in sorted(arrivals.items()):
            move = strategy if name == "alpha" or strategy == "two-group-collusion" and name == "bravo" else "honest"
            seat = self.roster.seat(name)
            if move in ("honest", "same-group-sybil", "frivolous-challenger") and received >= 100:
                continue
            sent = provisional if move == "lazy-echo" else BAD if move == "two-group-collusion" else GOOD
            opening = _hash(f"{slot}:{name}")
            digest = witness_commitment(intent.id, seat, sent, opening)
            if move == "lazy-echo":
                digest = _hash(f"blind-guess:{slot}")
            elif move == "peer-copy":
                opening = _hash(f"{slot}:bravo")
                digest = witness_commitment(intent.id, self.roster.seat("bravo"), GOOD, opening)
            when = seal if move == "late-spam" else start + min(received, 99)
            records.append(Receipt(Channel.COMMIT, when, self.envelope(WitnessCommit(intent.id, name, digest), seat.participant), None))
            builds = proof(name, seat.workflow, sent, _hash("wrong toolchain") if move == "wrong-toolchain" else core.toolchain)
            reveal = self.envelope(WitnessReveal(intent.id, name, sent, opening, builds.id), seat.participant)
            records.append(Receipt(Channel.REVEAL, seal + 1, reveal, builds))
            if sent != provisional or move == "frivolous-challenger":
                challenge = self.envelope(ReferenceChallenge(intent.id, name, published.id, reveal.id), seat.participant)
                records.append(Receipt(Channel.CHALLENGE, seal + 2, challenge, None))
        report = score(trust, intent, RoundSnapshot(intent.id, seal, close, tuple(records)))
        assert isinstance(report, IncentiveReport)
        plan = PlanBinding(_hash("simulation plan"), intent.id, core.target, candidate)
        decision = decide(plan, PolicyAssessment(plan, core.policy_digest, expires, Outcome.ALLOW), RevocationView(1, expires, frozenset()),
                          trust, intent, self.envelope(report, self.roster.validator), now=close)
        return report, decision.outcome


def clipped_ranks(rows: tuple[tuple[int, ...], ...], stake: tuple[int, ...], threshold: int = 5000) -> tuple[int, ...]:
    require(bool(rows) and len(rows) == len(stake) and all(power >= 0 for power in stake)
            and sum(stake) == 10_000 and 0 < threshold <= 10_000, "INVALID_STAKE_MODEL")
    result = []
    for column in zip(*rows, strict=True):
        cap = max(weight for weight in column if weight == min(column) or
                  sum(power for score, power in zip(column, stake, strict=True) if score >= weight) >= threshold)
        result.append(sum(min(weight, cap) * power for weight, power in zip(column, stake, strict=True)) // 10_000)
    return tuple(result)


def _validator_payoffs(rows, stake) -> dict:
    honest_ranks = clipped_ranks((rows[0], rows[0], rows[0]), stake)
    deviating_ranks = clipped_ranks(rows, stake)
    retained_trust = 10_000 if deviating_ranks[-1] > 0 else 0
    diversion = deviating_ranks[-1] * REWARD_POOL // sum(deviating_ranks)
    return {"honest_ranks": honest_ranks, "deviating_ranks": deviating_ranks,
            "honest_payoff": 1000, "deviating_payoff": retained_trust // 10 + diversion,
            "deviating_retained_weight": retained_trust}


def _payoff(model: Scenario, strategy: str, trials: tuple[Conditions, ...], attack_bonus: int) -> dict:
    coalition = {"alpha", "bravo"} if strategy == "two-group-collusion" else {"alpha"}
    history: list[dict[str, int]] = []
    rejections: Counter[str] = Counter()
    outcomes: Counter[str] = Counter()
    reward = unsafe = 0
    for slot, conditions in enumerate(trials):
        report, outcome = model.play(slot, strategy, conditions)
        outcomes[outcome] += 1
        unsafe += outcome is Outcome.ALLOW and conditions.candidate_bad
        rejections.update(item.reason for item in report.rejected)
        current = {sample.group: sample.points for sample in report.samples}
        points = {group: strength + historical_points({age: past.get(group, 0)
                  for age, past in enumerate(reversed(history), 1)}) // HISTORY_DIVISOR for group, strength in current.items()}
        if points:
            reward += REWARD_POOL * sum(points.get(group, 0) for group in coalition) // sum(points.values())
        history = [*history, current][-HORIZON:]
    benefit = unsafe * attack_bonus if strategy == "two-group-collusion" else 0
    costs = COSTS[strategy] * len(trials) * len(coalition)
    result = {"net_per_group_round": round((reward - costs + benefit) / (len(trials) * len(coalition)), 3),
              "gross_reward": reward, "cost": costs, "false_allows": unsafe, "external_benefit": benefit,
              "outcomes": dict(sorted(outcomes.items())), "rejections": dict(sorted(rejections.items()))}
    return result


def simulate(seed: int, rounds: int, attack_bonus: int) -> dict:
    require(0 <= seed < 2**53 and 1 <= rounds <= 10_000 and 0 <= attack_bonus <= 10**9, "INVALID_SIMULATION_PARAMETERS")
    random = Random(seed)
    trials = tuple(Conditions(random.randrange(100) < 8, random.randrange(100) >= 3, random.randrange(100) < 15,
                             tuple(100 if random.randrange(100) < 3 else random.randrange(10, 95) for _ in COHORT))
                   for _ in range(rounds))
    model = Scenario(seed)
    results = {strategy: _payoff(model, strategy, trials, attack_bonus) for strategy in COSTS}
    deviations = ("lazy-echo", "peer-copy", "same-group-sybil", "frivolous-challenger", "late-spam", "wrong-toolchain")
    honest = results["honest"]["net_per_group_round"]
    rows = ((6000, 4000, 0), (6000, 4000, 0), (0, 0, 10_000))
    return {"model": "signed-rounds-v1", "seed": seed, "rounds_per_strategy": rounds, "false_allow_bonus": attack_bonus,
            "strategies": results, "honest_best_unilateral_response": all(honest >= results[move]["net_per_group_round"] for move in deviations),
            "validator_deviation": {"minority_40_percent": _validator_payoffs(rows, (3000, 3000, 4000)),
                                    "majority_60_percent": _validator_payoffs(rows, (2000, 2000, 6000))}}
