"""Torch-, angr- and compiler-free checks of the compile-level study."""
import pytest

from scripts import build_compile_level_panel as build
from scripts import run_compile_levels as study


def test_only_the_level_changes():
    flags = ["-std=gnu11", "-O1", "-DX=1"]
    assert build.level_flags(flags, "O2") == ["-std=gnu11", "-O2", "-DX=1"]
    assert build.level_flags(flags, "O1") == flags
    for bad in (["-O0"], ["-O1", "-O2"], []):
        with pytest.raises(ValueError):
            build.level_flags(bad, "O2")


def rows_for(level, case, group, values):
    return [{"level": level, "case": case, "group": group, "repetition": 0, "arm": arm, "status": "x",
             "charged_for_m2": seconds, "correct": correct, "decisive": correct is not None, "reason": "r"}
            for arm, (seconds, correct) in values.items()]


def sample(fast_concrete):
    rows = []
    for level in study.LEVELS:
        concrete = 0.1 if level in fast_concrete else 1.0
        for i in range(5):
            rows += rows_for(level, "c%d" % i, "g%d" % i, {
                "FE": (0.5, True), "CE": (concrete, True), "BINSEC": (0.05, True)})
    return rows


def test_stable_and_unstable_levels():
    summary = study.summarize(sample(()), 3.0)
    assert summary["stable"] and summary["levels"]["O2"]["rules"]["H1_equivalent_to_hindsight"]
    assert summary["levels"]["O0"]["rules"]["A_BINSEC_faster_without_losing_verified"]
    summary = study.summarize(sample(("O0",)), 3.0)
    assert not summary["stable"] and summary["levels"]["O0"]["rules"]["H2_material_headroom"]
    assert summary["levels"]["O0"]["better_fixed_order"] == "CE"
    change = summary["common"]["headroom_minus_O1"]
    assert change["D_t(O0,O1)"]["estimate"] == pytest.approx(0.4)
    assert change["D_t(O2,O1)"]["estimate"] == pytest.approx(0.0)


def test_change_uses_queries_built_at_all_levels():
    rows = [r for r in sample(()) if not (r["level"] == "O2" and r["case"] == "c0")]
    summary = study.summarize(rows, 3.0)
    assert summary["common"]["trials"] == 4 and summary["levels"]["O0"]["trials_per_arm"] == 5


def test_incomplete_trial_is_an_error():
    with pytest.raises(ValueError):
        study.summarize(sample(())[:-1], 3.0)


def test_wrong_or_unconfirmed_arms_block_their_rules():
    rows = sample(())
    rows[2].update(correct=False)  # BINSEC at O0
    assert not study.summarize(rows, 3.0)["levels"]["O0"]["rules"]["A_BINSEC_faster_without_losing_verified"]
    bad = [{"case": "c0", "arm": "FE", "repetition": 0, "witness": 1, "level": "O2"}]
    levels = study.summarize(sample(()), 3.0, bad)["levels"]
    assert not levels["O2"]["rules"]["H1_equivalent_to_hindsight"]
    assert levels["O1"]["rules"]["H1_equivalent_to_hindsight"]
