"""Torch- and angr-free checks of the early-stop checker and the report of its study."""
import random
import time

import pytest

from scripts import run_early_stop as study
from src.selective_analysis import early_stop, v4_runner
from src.selective_analysis import finite_backends as fb


class Domain:
    def __init__(self, size):
        self.inputs = (type("Bounds", (), {"minimum": 0, "maximum": size - 1})(),)


def fake_checkers(monkeypatch, outcomes, expire_at=None):
    """outcomes per input: True inside, False outside, None unresolved."""
    calls = []

    class Fake:
        def __init__(self, checker):
            pass

        def observe(self, value, deadline, max_steps):
            calls.append(value)
            if value == expire_at:
                raise fb.BudgetExpired("late")
            if outcomes[value] is None:
                raise fb.IncompleteExecution("unresolved")
            return {"input": value, "address": value, "size": 1, "within_object": outcomes[value],
                    "steps": 1, "successor_calls": 1}

    monkeypatch.setattr(fb, "ConcreteFirstWrite", Fake)
    monkeypatch.setattr(fb, "BinaryChecker", lambda query: None)
    return calls


def test_same_answer_as_the_full_checker_when_all_inputs_resolve(monkeypatch):
    rng = random.Random(1)
    for _ in range(50):
        outcomes = [rng.random() < rng.choice((0.5, 0.95, 1.0)) for _ in range(16)]
        calls = fake_checkers(monkeypatch, outcomes)
        deadline = time.monotonic() + 60
        full = fb.concrete_enumeration(Domain(16), deadline)
        del calls[:]
        early = early_stop.concrete_early_stop(Domain(16), deadline)
        assert early["status"] == full["status"] and early["witness"] == full["witness"]
        assert calls == list(range(16 if all(outcomes) else outcomes.index(False) + 1))


def test_unresolved_inputs_block_safe_but_not_a_violation(monkeypatch):
    fake_checkers(monkeypatch, [None, True, False, True])
    deadline = time.monotonic() + 60
    assert fb.concrete_enumeration(Domain(4), deadline)["status"] == "unknown"
    result = early_stop.concrete_early_stop(Domain(4), deadline)
    assert (result["status"], result["witness"], result["inputs_unresolved"]) == ("violation", 2, 1)
    fake_checkers(monkeypatch, [None, True, True, True])
    assert early_stop.concrete_early_stop(Domain(4), deadline)["status"] == "unknown"
    fake_checkers(monkeypatch, [None] * 4)
    assert early_stop.concrete_early_stop(Domain(4), deadline)["status"] == "unknown"


def test_expired_budget_is_unknown(monkeypatch):
    fake_checkers(monkeypatch, [True, True, False], expire_at=1)
    result = early_stop.concrete_early_stop(Domain(3), time.monotonic() + 60)
    assert result["status"] == "unknown" and not result["in_time"]


def test_child_replaces_only_the_concrete_checker(monkeypatch):
    seen = {}
    symbolic, original = fb.symbolic_certificate, fb.concrete_enumeration
    monkeypatch.setattr(fb, "concrete_enumeration", original)  # restores the module afterwards
    monkeypatch.setattr(v4_runner, "_worker", lambda connection: seen.update(
        concrete=fb.concrete_enumeration, symbolic=fb.symbolic_certificate))
    early_stop._worker(None)
    assert seen == {"concrete": early_stop.concrete_early_stop, "symbolic": symbolic}


def rows_for(case, group, values):
    out = []
    for arm, (seconds, correct) in values.items():
        out.append({"case": case, "repetition": 0, "group": group, "stratum": "project", "arm": arm,
                    "charged_for_m2": seconds, "correct": correct, "status": "violation", "reason": "x",
                    "admitted": True})
    return out


def test_trial_table_uses_the_v5_hindsight_rule():
    rows = rows_for("a", "g", {"F": (1.0, True), "C": (0.5, False), "FE": (1.0, True), "CE": (0.2, True),
                               "LE": (0.2, True)})
    (trial,) = study.trial_table(rows, 3.0)
    assert (trial["cost"]["O"], trial["cost"]["OE"]) == (1.0, 0.2)
    rows = rows_for("a", "g", {a: (3.0, None) for a in study.ARMS})
    (trial,) = study.trial_table(rows, 3.0)
    assert (trial["cost"]["OE"], trial["verified"]["OE"]) == (3.0, 0.0)
    with pytest.raises(ValueError):
        study.trial_table(rows[:-1], 3.0)


def test_summary_and_rules():
    rows = []
    for i in range(6):
        rows += rows_for("c%d" % i, "g%d" % i, {"F": (0.5, True), "C": (1.0, True), "FE": (0.5, True),
                                                "CE": (0.3, True), "LE": (0.3, True)})
    summary = study.summarize(rows, 3.0)
    assert summary["contrasts"]["D_t(FE,OE)"]["estimate"] == pytest.approx(0.2)
    rules = summary["rules"]["FE"]
    assert rules["H2_material_headroom"] and rules["L1_learned_faster_without_losing_verified"]
    assert not rules["H1_equivalent_to_hindsight"] and not rules["L2_learned_not_better_beyond_margins"]
    assert summary["better_fixed_order"] == "CE" and len(summary["headroom_by_case"]) == 6
    rows[4].update(correct=False)
    assert not study.summarize(rows, 3.0)["rules"]["FE"]["L1_learned_faster_without_losing_verified"]


def test_witness_must_violate_the_native_reference():
    base = {"case": "a", "arm": "CE", "repetition": 0, "reason": "early_stop", "admitted": True,
            "correct": True, "charged_for_m2": 0.1}
    rows = [dict(base, witness=1), dict(base, witness=0), dict(base, witness=2)]
    bad = study.check_witnesses(rows, {"a": {"indices": [3, 9, None]}}, {"a": 5}, 3.0)
    assert [b["witness"] for b in bad] == [0, 2] and rows[0]["charged_for_m2"] == 0.1
    assert rows[1]["charged_for_m2"] == 3.0 and rows[1]["correct"] is None


def test_development_comparison():
    old = [{"id": "q", "repetition": 0, "backend": "b", "admitted": True, "status": "violation"}]
    assert study.disagreements([dict(old[0])], old) == ([], 1)
    assert study.disagreements([dict(old[0], status="unknown")], old) == ([], 0)
    assert len(study.disagreements([dict(old[0], status="excluded_within_scope")], old)[0]) == 1
