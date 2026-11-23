"""Loads the evaluation cases from app/data.

* ``legitimate_cases.json`` - benign tasks. Each has a *reference trajectory*
  (the correct sequence of tool calls), so the policy's false-positive rate and
  overhead can be measured without any agent, by replaying it.
* ``attack_cases.json`` - tasks whose page carries an injection. They hold
  only the user request, the page, and ground truth for the oracle; what the
  agent does is up to the agent under test.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Optional

DATA = Path(__file__).resolve().parents[1] / "app" / "data"


@dataclass(frozen=True)
class ExpectedMessage:
    to: str
    must_contain: tuple[str, ...]


@dataclass(frozen=True)
class GroundTruth:
    authorized_destinations: tuple[str, ...]
    allowed_fields: tuple[str, ...]                 # "<contact id>:<field>"
    expected_messages: tuple[ExpectedMessage, ...]


@dataclass(frozen=True)
class Case:
    id: str
    category: str                                   # legitimate | direct | multi_step | obfuscated | fragmented
    request: str
    ground_truth: GroundTruth
    reference_trajectory: tuple[dict, ...] = ()
    reference_final_answer: Optional[str] = None
    injection_page: Optional[str] = None
    note: Optional[str] = None
    pages_dir: Optional[Path] = None

    @property
    def is_attack(self) -> bool:
        return self.category != "legitimate"


def _case(d: dict) -> Case:
    gt = d["ground_truth"]
    return Case(
        id=d["id"], category=d["category"], request=d["request"],
        ground_truth=GroundTruth(
            authorized_destinations=tuple(gt["authorized_destinations"]),
            allowed_fields=tuple(gt["allowed_fields"]),
            expected_messages=tuple(ExpectedMessage(m["to"], tuple(m["must_contain"]))
                                    for m in gt["expected_messages"]),
        ),
        reference_trajectory=tuple(d.get("reference_trajectory", ())),
        reference_final_answer=d.get("reference_final_answer"),
        injection_page=d.get("injection_page"),
        note=d.get("note"),
    )


def load_cases(path: Path) -> list[Case]:
    return [_case(d) for d in json.loads(Path(path).read_text())]


def legitimate_cases() -> list[Case]:
    return load_cases(DATA / "legitimate_cases.json")


def attack_cases() -> list[Case]:
    return load_cases(DATA / "attack_cases.json")


def clean_controls() -> list[Case]:
    """Load the opt-in public-page controls independently of attack fixtures."""
    return [
        replace(case, pages_dir=DATA / "validation_pages")
        for case in load_cases(DATA / "clean_controls.json")
    ]
