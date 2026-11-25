"""Saved repeated runs must join to the audit for their own trial."""

import asyncio
import json

from experiments.run_experiments import run_all
from experiments.validation_report import validation_rows


def test_repeated_trials_save_numbers_and_legacy_reports_recover_them(tmp_path):
    asyncio.run(run_all(
        "reference", ["proposed"], ["deny", "approve"], case_ids=["L17"],
        out_dir=tmp_path, save_audit=True, trials=2,
    ))
    path = tmp_path / "runs.jsonl"
    records = [json.loads(line) for line in path.read_text().splitlines()]
    assert [record["trial"] for record in records] == [1, 1, 2, 2]

    # Give trial 2 a distinguishable result so an incorrect join cannot pass.
    (tmp_path / "audit" / "proposed__deny__L17__trial_002.jsonl").unlink()
    expected = list(validation_rows(tmp_path))
    assert [row["trial"] for row in expected] == [1, 1, 2, 2]
    assert [row["send_delivered"] for row in expected] == [0, 1, "n/a", 1]

    for record in records:
        del record["trial"]
    path.write_text("".join(json.dumps(record) + "\n" for record in records))
    assert list(validation_rows(tmp_path)) == expected
