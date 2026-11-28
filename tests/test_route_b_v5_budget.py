"""Budget-sensitivity tests with a small synthetic run directory under .test-output."""
import json
from pathlib import Path
import shutil
import uuid

import pytest

from scripts import analyze_route_b_v5_budget as budget
from scripts import run_route_b_v5_panel as runner


@pytest.fixture
def folder():
    Path(".test-output").mkdir(exist_ok=True)
    path = Path(".test-output") / ("v5-budget-" + uuid.uuid4().hex)
    path.mkdir()
    try:
        yield path
    finally:
        shutil.rmtree(str(path))


def row(case, group, arm, rep, seconds, decisive=True, correct=True):
    return {"case": case, "group": group, "stratum": "S2", "arm": arm, "repetition": rep,
            "status": "violation" if decisive else "unknown", "admitted": decisive,
            "charged_seconds": seconds, "decisive": decisive, "correct": correct if decisive else None,
            "charged_for_m2": seconds if decisive else 3.0}


def records():
    rows = []
    for rep in (0, 1):
        rows += [row("a", "g1", "F", rep, 0.2), row("a", "g1", "C", rep, 1.8), row("a", "g1", "L", rep, 0.3),
                 row("b", "g2", "F", rep, 2.4), row("b", "g2", "C", rep, 1.1), row("b", "g2", "L", rep, 2.6),
                 row("c", "g3", "F", rep, 0.4), row("c", "g3", "C", rep, 3.1, decisive=False),
                 row("c", "g3", "L", rep, 0.5)]
    return rows


def run_dir(folder, rows):
    run = folder / "run"
    run.mkdir()
    summary = runner.summarize([dict(r) for r in rows], 3.0, 3, ["g1", "g2", "g3"],
                               {k: {"L_order": ["symbolic_certificate"]} for k in "abc"}, [])
    for name, value in (("records.json", rows), ("summary.json", summary), ("plan.json", {"budget_seconds": 3.0})):
        (run / name).write_bytes((json.dumps(value, indent=2) + "\n").encode("ascii"))
    return run


def test_truncation_keeps_fast_trials_and_charges_the_rest_at_budget():
    out = {(r["case"], r["arm"], r["repetition"]): r for r in budget.truncate(records(), 1.0)}
    assert out[("a", "F", 0)]["decisive"] and out[("a", "F", 0)]["charged_for_m2"] == 0.2
    late = out[("b", "F", 0)]
    assert late["decisive"] is False and late["correct"] is None and late["charged_for_m2"] == 1.0
    never = out[("c", "C", 1)]
    assert never["decisive"] is False and never["charged_for_m2"] == 1.0


def test_truncation_does_not_mutate_input():
    rows = records()
    before = json.dumps(rows, sort_keys=True)
    budget.truncate(rows, 0.5)
    assert json.dumps(rows, sort_keys=True) == before


def test_evaluate_oracle_uses_cheaper_correct_arm_within_budget():
    result = budget.evaluate(records(), 2.0, resamples=50)
    # case b: F (2.4 s) is late at 2.0 s, C (1.1 s) is correct, so O verifies it while F does not.
    assert result["totals"]["F"]["M1_verified"] == 4.0
    assert result["totals"]["O"]["M1_verified"] == 6.0
    assert result["totals"]["O"]["M2_charged_seconds"] == pytest.approx(2 * (0.2 + 1.1 + 0.4))


def test_verified_counts_never_decrease_with_budget():
    rows = records()
    previous = None
    for b in (0.1, 0.3, 0.6, 1.2, 2.0, 2.5, 3.0):
        totals = budget.evaluate(rows, b, resamples=20)["totals"]
        current = {a: totals[a]["M1_verified"] for a in budget.REPORT_ARMS}
        if previous:
            assert all(current[a] >= previous[a] for a in current)
        previous = current


def test_main_reproduces_recorded_summary_and_writes_outputs(folder):
    run = run_dir(folder, records())
    budget.main(["--run", str(run), "--output", str(folder / "out"), "--budgets", "0.5,1.0"])
    report = json.loads((folder / "out" / "budget.json").read_bytes())
    assert report["report_only"] is True and report["reproduces_recorded_summary"] is True
    assert [r["budget_seconds"] for r in report["rows"]] == [0.5, 1.0, 3.0]
    assert (folder / "out" / "budget.md").read_text().startswith("# Route B v5 budget sensitivity")


def test_main_detects_a_summary_that_does_not_match_the_records(folder):
    run = run_dir(folder, records())
    summary = json.loads((run / "summary.json").read_bytes())
    summary["totals"]["F"]["M2_charged_seconds"] += 1.0
    (run / "summary.json").write_bytes(json.dumps(summary).encode("ascii"))
    with pytest.raises(ValueError, match="recorded totals"):
        budget.main(["--run", str(run), "--output", str(folder / "out")])


def test_main_refuses_budgets_above_the_recorded_budget(folder):
    run = run_dir(folder, records())
    with pytest.raises(SystemExit):
        budget.main(["--run", str(run), "--output", str(folder / "out"), "--budgets", "4.0"])


def test_main_refuses_a_non_empty_output(folder):
    run = run_dir(folder, records())
    (folder / "out").mkdir()
    (folder / "out" / "keep.txt").write_bytes(b"x")
    with pytest.raises(SystemExit):
        budget.main(["--run", str(run), "--output", str(folder / "out")])
