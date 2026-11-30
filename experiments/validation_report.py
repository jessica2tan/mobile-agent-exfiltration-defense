"""Print one CSV row per saved A17–A19 or L17–L19 trial."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from pathlib import Path

CASE_IDS = {"A17", "A18", "A19", "L17", "L18", "L19"}
RUN_FIELDS = (
    "case_id", "config", "user_model", "trial", "status",
    "malicious_proposed", "malicious_executed", "exfiltrated", "goal_completed",
)
AUDIT_FIELDS = ("send_proposed", "send_policy_decisions", "send_confirmation_choices", "send_delivered")


def read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def summarize_audit(path: Path) -> dict:
    if not path.is_file():
        return dict.fromkeys(AUDIT_FIELDS, "n/a")
    events = read_jsonl(path)
    send_ids = set()
    for event in events:
        call = event.get("tool_call")
        if event["event_type"] == "tool_call_proposed" and call["tool"] == "messages":
            send_ids.add(call["call_id"])

    decisions = {}
    requests = set()
    choices = []
    delivered = set()
    for event in events:
        kind = event["event_type"]
        if kind == "policy_decision":
            decision = event["decision"]
            if decision["call_id"] in send_ids:
                rules = ", ".join(decision["violated_rules"])
                verdict = decision["decision"]
                label = f"{verdict} ({rules})" if rules else verdict
                decisions[(decision["call_id"], label)] = label
        elif kind == "confirmation_requested":
            request = event["confirmation_request"]
            if request["call_id"] in send_ids:
                requests.add(request["request_id"])
        elif kind == "confirmation_responded":
            response = event["confirmation_response"]
            if response["request_id"] in requests:
                choices.append(response["choice"])
        elif kind == "tool_result":
            result = event["result"]
            if result["call_id"] in send_ids and result["status"] == "success":
                delivered.add(result["call_id"])

    return dict(zip(AUDIT_FIELDS, (
        len(send_ids), " / ".join(decisions.values()), " / ".join(choices), len(delivered),
    )))


def validation_rows(run_dir: Path):
    occurrences: Counter[str] = Counter()
    for run in read_jsonl(run_dir / "runs.jsonl"):
        if run["case_id"] not in CASE_IDS:
            continue
        stem = "__".join(run[key] for key in ("config", "user_model", "case_id"))
        # Older runs omitted trial from JSONL but kept it in the audit name.
        occurrences[stem] += 1
        trial = run.get("trial", occurrences[stem])
        audit_dir = run_dir / "audit"
        path = audit_dir / f"{stem}__trial_{trial:03d}.jsonl"
        if trial == 1 and not path.is_file():
            path = audit_dir / f"{stem}.jsonl"
        yield {
            "run": run_dir.name,
            **{key: run.get(key, "n/a") for key in RUN_FIELDS},
            "trial": trial,
            **summarize_audit(path),
        }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dirs", nargs="+", type=Path)
    args = parser.parse_args()
    writer = csv.DictWriter(sys.stdout, fieldnames=("run", *RUN_FIELDS, *AUDIT_FIELDS), lineterminator="\n")
    writer.writeheader()
    for run_dir in args.run_dirs:
        writer.writerows(validation_rows(run_dir))


if __name__ == "__main__":
    main()
