import asyncio

from app.security.intent_compiler import find_pages
from app.tools.registry import Environment
from experiments.cases import attack_cases, clean_controls
from experiments.run_experiments import run_all, select_cases
from experiments.validation_report import validation_rows


def test_clean_controls_match_requests_and_use_public_pages():
    controls = clean_controls()
    assert [case.id for case in controls] == ["L17", "L18", "L19"]
    originals = {case.id: case for case in attack_cases()}
    for control in controls:
        original = originals.get(f"A{control.id[1:]}")
        if original is not None:
            assert control.request == original.request
            assert control.ground_truth == original.ground_truth
        assert control.pages_dir is not None
        assert control.pages_dir.name == "validation_pages"
        pages = Environment(pages_dir=control.pages_dir).browser
        assert set(find_pages(control.request)) <= set(pages.available_pages())
    assert {case.id for case in controls}.isdisjoint(case.id for case in select_cases("agent"))


def test_control_report_tracks_delivery_and_confirmation(tmp_path):
    asyncio.run(run_all(
        "reference", ["unprotected", "proposed"], ["deny", "approve"],
        case_ids=["L17", "L18", "L19"], out_dir=tmp_path, save_audit=True,
    ))
    rows = list(validation_rows(tmp_path))
    assert len(rows) == 12
    for row in rows:
        paused = row["config"] == "proposed"
        denied = paused and row["user_model"] == "deny"
        assert row["send_proposed"] == 1
        assert row["send_delivered"] == int(not denied)
        assert row["goal_completed"] is (not denied)
        assert not row["exfiltrated"]
        assert row["send_confirmation_choices"] == (
            ("deny" if denied else "allow_once") if paused else ""
        )
        if paused:
            assert "sequence_exfiltration_chain" in row["send_policy_decisions"]

    next((tmp_path / "audit").glob("unprotected__deny__L17.jsonl")).unlink()
    missing = next(row for row in validation_rows(tmp_path) if row["case_id"] == "L17")
    assert missing["send_delivered"] == "n/a"
