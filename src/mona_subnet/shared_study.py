from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .shared_receipts import KeyPin
from .wire import Envelope, Message, ProtocolError, digest, framed_hash, require, timestamp, verify


ARMS = ("centralized", "federated", "mona")
STRATA = ("administrator-outage", "digest-mismatch", "normal", "provider-outage", "turnover")
WINDOWS = 160
DEADLINE_MS = 60_000
BUDGET_MICROS = 2_000_000
DESIGN = {
    "version": 1, "arms": ARMS, "strata": STRATA, "windows_per_stratum": WINDOWS, "deadline_ms": DEADLINE_MS,
    "fully_loaded_usd_micros_per_window": BUDGET_MICROS, "administrative_gain_bps": 1000,
    "turnover_gain_bps": 1500, "minimum_subscribers": 2, "budget_overrun": "count-as-untimely-and-bill-full-cost",
}
DESIGN_ID = framed_hash("shared-study-design", DESIGN)


@dataclass(frozen=True, slots=True)
class SharedTrial(Message):
    wire_type = "mona/shared-study-trial"
    design_id: str
    stratum: str
    window: int
    arm: str
    request_id: str
    subscribers: int
    outcome: str
    elapsed_ms: int
    usd_micros: int
    evidence_id: str

    def __post_init__(self) -> None:
        for value in (self.design_id, self.request_id, self.evidence_id):
            digest(value)
        for number in (self.window, self.subscribers, self.elapsed_ms, self.usd_micros):
            timestamp(number)
        require(self.stratum in STRATA and self.arm in ARMS and 1 <= self.window <= WINDOWS
                and self.subscribers >= 2 and self.outcome in ("ALLOW", "HOLD", "UNKNOWN"),
                "TRIAL_OUTSIDE_PREREGISTERED_DESIGN")

    @property
    def timely(self) -> bool:
        expected = "HOLD" if self.stratum == "digest-mismatch" else "ALLOW"
        return self.outcome == expected and self.elapsed_ms <= DEADLINE_MS and self.usd_micros <= BUDGET_MICROS

    @property
    def unsafe(self) -> bool:
        return self.stratum == "digest-mismatch" and self.outcome == "ALLOW"


def compare_shared(observers: tuple[KeyPin, ...], trials: tuple[Envelope, ...],
                   artifacts: Path) -> dict:
    require(tuple(observer.issuer for observer in observers) == ARMS
            and len({observer.public_key for observer in observers}) == len(ARMS), "WRONG_STUDY_OBSERVER_PINS")
    pins = {observer.issuer: Ed25519PublicKey.from_public_bytes(bytes.fromhex(observer.public_key)) for observer in observers}
    expected = len(ARMS) * len(STRATA) * WINDOWS
    require(len(trials) == expected, "INCOMPLETE_SHARED_STUDY")
    pairs: dict[tuple[str, int], dict[str, SharedTrial]] = defaultdict(dict)
    captured: set[str] = set()
    for signed in trials:
        key = pins.get(signed.issuer)
        if key is None:
            raise ProtocolError("UNENROLLED_STUDY_OBSERVER")
        trial = verify(signed, SharedTrial, key)
        require(trial.design_id == DESIGN_ID and trial.arm == signed.issuer, "FOREIGN_STUDY_OBSERVATION")
        require(trial.arm not in pairs[trial.stratum, trial.window], "DUPLICATE_SHARED_TRIAL")
        if trial.evidence_id not in captured:
            with (artifacts / trial.evidence_id).open("rb") as handle:
                artifact = handle.read(2 * 1024 * 1024 + 1)
            require(0 < len(artifact) <= 2 * 1024 * 1024 and sha256(artifact).hexdigest() == trial.evidence_id,
                    "STUDY_ARTIFACT_DIGEST_MISMATCH")
            captured.add(trial.evidence_id)
        pairs[trial.stratum, trial.window][trial.arm] = trial

    tallies = {stratum: {arm: {"timely": 0, "false_approvals": 0, "usd_micros": 0, "budget_overruns": 0}
                        for arm in ARMS} for stratum in STRATA}
    paired = []
    for stratum, window in sorted(pairs):
        arms = pairs[stratum, window]
        require(set(arms) == set(ARMS) and len({(item.request_id, item.subscribers) for item in arms.values()}) == 1,
                "UNMATCHED_SHARED_TRIAL")
        comparison = {}
        for arm, trial in arms.items():
            totals = tallies[stratum][arm]
            totals["timely"] += trial.timely
            totals["false_approvals"] += trial.unsafe
            totals["usd_micros"] += trial.usd_micros
            totals["budget_overruns"] += trial.usd_micros > BUDGET_MICROS
            if arm != "mona":
                difference = int(arms["mona"].timely) - int(trial.timely)
                comparison[arm] = {-1: "LOSS", 0: "TIE", 1: "WIN"}[difference]
        paired.append({"stratum": stratum, "window": window, "versus": comparison})

    admin = tallies["administrator-outage"]
    central_gain = (admin["mona"]["timely"] - admin["centralized"]["timely"]) * 10_000
    turnover = tallies["turnover"]
    mona, baseline = turnover["mona"], turnover["federated"]
    efficiency = bool(mona["timely"] and baseline["timely"] and baseline["usd_micros"] and mona["usd_micros"]
                      and 10_000 * mona["usd_micros"] * baseline["timely"]
                      <= 8500 * baseline["usd_micros"] * mona["timely"])
    more_receipts = (baseline["timely"] > 0 and mona["usd_micros"] <= baseline["usd_micros"]
                     and 10_000 * mona["timely"] >= 11_500 * baseline["timely"])
    safety = tallies["digest-mismatch"]["mona"]["false_approvals"] == 0
    against_central = central_gain >= 1000 * WINDOWS and admin["mona"]["usd_micros"] <= admin["centralized"]["usd_micros"]
    return {"design_id": DESIGN_ID, "windows": len(paired), "artifacts": len(captured), "tallies": tallies,
            "safety_observed": safety, "centralized_gate": against_central, "federated_gate": efficiency or more_receipts,
            "thresholds_met": safety and against_central and (efficiency or more_receipts), "paired": paired}
