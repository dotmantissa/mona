from __future__ import annotations

from dataclasses import dataclass, replace

from .protocol import IncentiveIntent, ReleaseCore
from .scoring import IncentiveReport, verify_report
from .trust import PinnedRoundTrust
from .wire import Envelope, require


HORIZON = 32
DECAY_NUMERATOR = 7
DECAY_DENOMINATOR = 8
HISTORY_DIVISOR = 4


@dataclass(frozen=True, slots=True)
class ArchivedRound:
    intent: Envelope
    report: Envelope


def feed_key(core: ReleaseCore) -> tuple:
    return core.subnet, core.publisher, core.policy_version, core.policy_digest, core.roster_id


def historical_points(prior: dict[int, int]) -> int:
    require(all(1 <= age <= HORIZON and points >= 0 for age, points in prior.items()), "INVALID_HISTORY_SAMPLE")
    combined = sum(points * DECAY_NUMERATOR ** (age - 1) * DECAY_DENOMINATOR ** (HORIZON - age)
                   for age, points in prior.items())
    return combined // DECAY_DENOMINATOR ** HORIZON


def verify_history(trust: PinnedRoundTrust, current: IncentiveIntent,
                   history: tuple[ArchivedRound, ...]) -> dict[int, IncentiveReport]:
    require(len(history) <= HORIZON, "INCENTIVE_HISTORY_TOO_LONG")
    previous: list[tuple[IncentiveIntent, IncentiveReport]] = []
    for entry in history:
        intent = trust.verify(entry.intent, IncentiveIntent, issuer=current.core.publisher)
        require(feed_key(intent.core) == feed_key(current.core), "FOREIGN_HISTORY_FEED")
        require(1 <= current.slot - intent.slot <= HORIZON and intent.core.reveal_close <= current.core.frozen_at,
                "HISTORY_SLOT_OUT_OF_RANGE")
        previous_trust = replace(trust, core=intent.core)
        report = verify_report(previous_trust, entry.intent, entry.report)
        require(isinstance(report, IncentiveReport) and intent.core.reveal_close <= report.evaluated_at
                and report.expires_at <= intent.core.expires_at and report.evaluated_at <= current.core.frozen_at,
                "HISTORY_REPORT_OUT_OF_WINDOW")
        for credit in report.credits:
            require(trust.roster.seat(credit.seat_id).group == credit.group, "HISTORY_GROUP_MISMATCH")
        previous.append((intent, report))
    previous.sort(key=lambda pair: pair[0].slot)
    for (earlier, _), (later, _) in zip(previous, previous[1:]):
        require(earlier.slot < later.slot and earlier.core.reveal_close <= later.core.frozen_at,
                "CONFLICTING_HISTORY_ROUNDS")
    return {intent.slot: report for intent, report in previous}


def incentive_points(trust: PinnedRoundTrust, current: IncentiveIntent, report: IncentiveReport,
                     history: tuple[ArchivedRound, ...]) -> dict[str, int]:
    previous = verify_history(trust, current, history)
    return {sample.group: sample.points + historical_points({
        current.slot - slot: next((past.points for past in outcome.samples if past.group == sample.group), 0)
        for slot, outcome in previous.items()
    }) // HISTORY_DIVISOR for sample in report.samples}
