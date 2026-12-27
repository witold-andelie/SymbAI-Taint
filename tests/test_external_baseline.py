"""Offline tests of the external baseline: parsing, unwinding ladder, scoring and reading rules."""
import json
import os
from pathlib import Path
import sys
import time

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts import prepare_external_cbmc as prepare
from scripts import run_external_baseline as run
from src.selective_analysis import external_tools as tools

SAMPLES = ROOT / "tests/cbmc_output"
CODES = {"safe": 0, "violation": 10, "unwinding": 10, "juliet": 10, "parse_error": 6}


def sample(name):
    return (SAMPLES / (name + ".txt")).read_text(encoding="utf-8")


@pytest.mark.parametrize("name,status,reason,witness", [
    ("safe", tools.SAFE, None, None), ("violation", tools.VIOLATION, None, 252),
    ("juliet", tools.VIOLATION, None, 128), ("unwinding", tools.UNKNOWN, "unwinding_incomplete", None),
    ("parse_error", tools.UNKNOWN, "parse_error", None)])
def test_recorded_outputs(name, status, reason, witness):
    verdict = tools.parse_cbmc(sample(name), "", CODES[name])
    assert (verdict["status"], verdict["reason"], verdict["witness"]) == (status, reason, witness)


def test_success_without_a_clean_exit_or_query_line_is_not_safe():
    assert tools.parse_cbmc(sample("safe"), "", 10)["status"] == tools.UNKNOWN
    assert tools.parse_cbmc("VERIFICATION SUCCESSFUL\n", "", 0)["reason"] == "no_verdict"
    assert tools.parse_cbmc(sample("safe"), "", -9)["reason"] == "tool_error"


STATE = "State 21 file a.i function %s line 9 thread 0\n----\n  x=%dull (0111)\n\n"


def test_safe_with_a_missing_body_is_unknown():
    verdict = tools.parse_cbmc(sample("safe"), "**** WARNING: no body for function helper\n", 0)
    assert (verdict["status"], verdict["reason"]) == (tools.UNKNOWN, "missing_body")


def test_witness_comes_from_the_query_trace_and_missing_bodies_are_reported():
    text = ("[cbmc_harness.assertion.1] line 9 query: FAILURE\n"
            "[f.unwind.0] line 3 unwinding assertion loop 0: FAILURE\n\n"
            "Trace for f.unwind.0:\n" + STATE % ("cbmc_harness", 200) +
            "Trace for cbmc_harness.assertion.1:\n" + STATE % ("cbmc_harness", 7)
            + STATE % ("probe_index", 9))
    verdict = tools.parse_cbmc(text, "**** WARNING: no body for function helper\n", 10)
    assert verdict["witness"] == 7 and verdict["warnings"] == ["helper"]


def test_incomplete_recursion_is_an_unwinding_limit():
    text = ("[cbmc_harness.assertion.1] line 7 query: SUCCESS\n"
            "[f.recursion] line 1 recursion unwinding assertion: %s\n")
    assert tools.parse_cbmc(text % "FAILURE", "", 10)["reason"] == "unwinding_incomplete"
    assert tools.parse_cbmc(text % "SUCCESS", "", 0)["status"] == tools.SAFE


def test_hindsight_choice_never_costs_more_than_either_arm():
    both_wrong = {"F": {"charged_for_m2": 0.4, "correct": False},
                  "CBMC": {"charged_for_m2": 0.1, "correct": False}}
    assert run.best_of(both_wrong, ("F", "CBMC")) == (0.1, 0.0)


def ladder(monkeypatch, replies, delay=0.0):
    calls = []

    def fake(command, seconds, cwd=None):
        calls.append(int(command[-1]))
        time.sleep(delay)
        return replies[len(calls) - 1]
    monkeypatch.setattr(tools, "run_process", fake)
    return calls


def test_ladder_continues_only_while_loops_are_not_unwound(monkeypatch):
    calls = ladder(monkeypatch, [(sample("unwinding"), "", 10), (sample("safe"), "", 0)])
    result = tools.CbmcTool("cbmc").run("a.i", 3)
    assert calls == [2, 9] and result["status"] == tools.SAFE and result["admitted"]
    calls = ladder(monkeypatch, [(sample("parse_error"), "", 6)])
    assert tools.CbmcTool("cbmc").run("a.i", 3)["reason"] == "parse_error" and calls == [2]
    calls = ladder(monkeypatch, [(sample("unwinding"), "", 10)] * 5)
    result = tools.CbmcTool("cbmc").run("a.i", 3)
    assert calls == [2, 9, 33, 65, 257] and result["reason"] == "unwinding_incomplete"


def test_late_and_timed_out_results_are_unknown(monkeypatch):
    ladder(monkeypatch, [(sample("violation"), "", 10)], delay=0.05)
    result = tools.CbmcTool("cbmc").run("a.i", 0.01)
    assert (result["status"], result["reason"], result["admitted"]) == (tools.UNKNOWN, "late_result", False)
    ladder(monkeypatch, [("", "", None)])
    assert tools.CbmcTool("cbmc").run("a.i", 3)["reason"] == "timeout"


@pytest.mark.skipif(os.name != "posix", reason="process groups")
def test_timeout_kills_child_processes(tmp_path):
    started = time.monotonic()
    _, _, code = tools.run_process(["sh", "-c", "sleep 30 & sleep 30"], 0.2)
    assert code is None and time.monotonic() - started < 5


def test_input_preparation(tmp_path):
    candidates = {"k": {"spec": {"id": "k"}}, "j": {"spec": {"id": "j", "capacity": 10}}}
    assert prepare.find_spec("k-cap7", candidates)[0] == "k"
    assert prepare.find_spec("j", candidates)[0] == "j"
    with pytest.raises(ValueError):
        prepare.find_spec("other-cap7", candidates)
    (tmp_path / "k-adapter.c").write_text("")
    (tmp_path / "k-cap7-adapter.c").write_text("")
    assert prepare.find_adapter("k-cap7", "k", {}, 7, tmp_path) == "k-cap7-adapter.c"
    assert prepare.find_adapter("k-cap65536", "k", {}, 65536, tmp_path) == "k-adapter.c"
    with pytest.raises(ValueError):
        prepare.find_adapter("k-cap8", "k", {}, 8, tmp_path)
    assert "(index < 7ULL," in prepare.harness("S2", 7)
    assert "(!native_visited || native_index < 7ULL," in prepare.harness("S1", 7)


def row(case, arm, seconds, status="excluded_within_scope", group="g", repetition=0, admitted=True):
    return {"case": case, "arm": arm, "group": group, "stratum": "S2", "repetition": repetition,
            "status": status, "admitted": admitted, "charged_seconds": seconds, "reason": None,
            "witness": None}


def test_scoring_and_hindsight_choice():
    references = {"a": {"outcome": "safe"}, "b": {"outcome": "safe"}}
    rows = [row("a", "F", 0.4), row("a", "C", 1.0), row("a", "CBMC", 0.1), row("a", "BINSEC", 0.6),
            row("b", "F", 0.5, group="h"), row("b", "C", 1.0, group="h"),
            row("b", "CBMC", 0.1, "violation", group="h"), row("b", "BINSEC", 0.2, group="h")]
    run.audit(rows, references, 3.0)
    summary = run.summarize(rows, 3.0)
    assert summary["totals"]["CBMC"] == {"verified": 1.0, "charged_seconds": 0.2}
    assert summary["totals"]["P_CBMC"] == {"verified": 2.0, "charged_seconds": pytest.approx(0.6)}
    assert summary["totals"]["P_BINSEC"] == {"verified": 2.0, "charged_seconds": pytest.approx(0.6)}
    cbmc, binsec = summary["comparisons"]["CBMC"], summary["comparisons"]["BINSEC"]
    assert cbmc["better_single_arm"] == "F" and binsec["better_single_arm"] == "BINSEC"
    assert [w["arm"] for w in summary["wrong_decisions"]] == ["CBMC"]
    assert not cbmc["rules"]["A_T_faster_without_losing_verified"]
    assert cbmc["exactly_one_verified"] == [{"case": "b", "repetition": 0, "verified": "F"}]
    assert cbmc["contrasts"]["D_t(F,CBMC)"]["estimate"] == pytest.approx((0.3 + 0.4) / 2)
    assert binsec["contrasts"]["D_t(F,BINSEC)"]["estimate"] == pytest.approx((-0.2 + 0.3) / 2)
    with pytest.raises(ValueError):
        run.trial_table(rows[:-1])


def test_unknown_and_late_trials_are_charged_at_the_budget():
    rows = [row("a", "F", 0.4), row("a", "C", 1.0), row("a", "CBMC", 0.2, "unknown"),
            row("a", "BINSEC", 0.2, admitted=False)]
    run.audit(rows, {"a": {"outcome": "safe"}}, 3.0)
    trial = run.trial_table(rows)[0]
    assert trial["cost"]["CBMC"] == trial["cost"]["BINSEC"] == 3.0
    assert trial["cost"]["P_CBMC"] == 0.4 and trial["verified"]["CBMC"] == 0.0


def interval(lower, upper):
    return {"estimate": (lower + upper) / 2, "lower90": lower, "upper90": upper}


def rules(t, v, room_t=(0, 0), room_v=(0, 0), wrong=()):
    return run.reading_rules({"D_t(F,CBMC)": interval(*t), "D_v(CBMC,F)": interval(*v),
                              "D_t(CBMC,P_CBMC)": interval(*room_t),
                              "D_v(P_CBMC,CBMC)": interval(*room_v)}, set(wrong), "CBMC", "CBMC")


def test_reading_rules_at_their_boundaries():
    faster = rules((0.1, 0.3), (-0.01, 0.01))
    assert faster["A_T_faster_without_losing_verified"] and not faster["B_T_not_better_beyond_margins"]
    assert not rules((0.0, 0.3), (-0.01, 0.01))["A_T_faster_without_losing_verified"]
    assert not rules((0.1, 0.3), (-0.02, 0.01))["A_T_faster_without_losing_verified"]
    assert not rules((0.1, 0.3), (-0.01, 0.01), wrong=["CBMC"])["A_T_faster_without_losing_verified"]
    slower = rules((-0.3, 0.04), (-0.05, 0.01))
    assert slower["B_T_not_better_beyond_margins"] and not slower["C_no_clear_order"]
    assert not rules((-0.3, 0.05), (-0.05, 0.01))["B_T_not_better_beyond_margins"]
    assert rules((-0.3, 0.3), (-0.05, 0.05))["C_no_clear_order"]
    both = rules((0.01, 0.04), (0.0, 0.0))
    assert both["A_T_faster_without_losing_verified"] and both["B_T_not_better_beyond_margins"]
    assert not both["selector_room_shown"]
    assert rules((0, 0), (0, 0), room_v=(0.03, 0.05))["selector_room_shown"]
    assert not rules((0, 0), (0, 0), room_t=(0.05, 0.2))["selector_room_shown"]


def test_bootstrap_resamples_groups_and_matches_the_v5_statistic():
    from scripts import run_route_b_v5_panel as v5
    trials = [{"case": str(i), "repetition": 0, "group": "g%d" % (i % 5), "stratum": "S2",
               "cost": {"F": i / 10, "O": i / 20, "L": 0.3, "C": 0, "T": 0, "P": 0},
               "verified": {"F": 1.0, "O": 1.0, "L": float(i % 2), "C": 0, "T": 0, "P": 0}}
              for i in range(12)]
    ours = run.bootstrap(trials, v5.CONTRASTS, resamples=200)
    theirs = v5.named(v5.bootstrap(v5.contrast_sums(trials), resamples=200))
    for name in theirs:
        assert ours[name] == pytest.approx(theirs[name])


def test_witnesses_are_checked_against_native_indices():
    references = {"a": {"indices": [0, 5, None], "outcome": "violation"}}
    rows = [dict(row("a", "BINSEC", 0.1, "violation"), witness=x) for x in (1, 0, 2, None, 9)]
    run.audit(rows, references, 3.0)
    bad = run.audit_witnesses(rows, references, {"a": 5}, 3.0)
    assert [(r["correct"], r["charged_for_m2"]) for r in rows] == [(True, 0.1)] + [(None, 3.0)] * 4
    assert [b["witness"] for b in bad] == [0, 2, None, 9] and rows[0]["witness_confirmed"]
    safe = [dict(row("a", "CBMC", 0.1, "violation"), witness=0)]
    references["a"]["outcome"] = "safe"
    run.audit(safe, references, 3.0)
    assert run.audit_witnesses(safe, references, {"a": 5}, 3.0)
    assert safe[0]["correct"] is False and safe[0]["charged_for_m2"] == 3.0


def test_session_check():
    recorded = {"F": {"M2_charged_seconds": 100.0}, "C": {"M2_charged_seconds": 500.0}}
    new = {"F": {"charged_seconds": 119.0}, "C": {"charged_seconds": 500.0}}
    assert run.session_check(new, recorded)["comparable"]
    new["F"]["charged_seconds"] = 79.0
    assert not run.session_check(new, recorded)["comparable"]


def test_freeze_detects_changes(tmp_path):
    panel, inputs = tmp_path / "panel", tmp_path / "inputs"
    panel.mkdir(), inputs.mkdir()
    (panel / "panel.json").write_text("{}")
    (inputs / "a.i").write_text("int x;")
    (inputs / "manifest.json").write_text(json.dumps(
        {"panel_sha256": run.file_hash(panel / "panel.json"), "cases": {}}))
    chosen, where = {"CBMC": tools.CbmcTool(sys.executable)}, {"CBMC": inputs}
    frozen = json.loads(json.dumps(run.freeze_record(chosen, where, panel)))
    run.verify_freeze(frozen, chosen, where, panel)
    with pytest.raises(ValueError, match="tools"):
        run.verify_freeze(frozen, {"CBMC": tools.CbmcTool(sys.executable, steps=(2,))}, where, panel)
    (inputs / "a.i").write_text("int y;")
    with pytest.raises(ValueError, match="tools"):
        run.verify_freeze(frozen, chosen, where, panel)
    (inputs / "a.i").write_text("int x;")
    (panel / "offline-references.json").write_text("{}")
    with pytest.raises(ValueError, match="panel_files"):
        run.verify_freeze(frozen, chosen, where, panel)


# ---------------- BINSEC

BINSEC_SAFE = """[sse:info] Empty path worklist: halting ...
[sse:info] SMT queries
             Satisfiability queries
               unknown        0
           Exploration
             completed/cut paths              2
             pending paths                    0
             discontinued paths               0
             failed assertions                0
"""
BINSEC_VIOLATION = """[sse:error]  Assertion failed @ 0x401021 (0x401021)
              --- Model ---
              # Variables
              x!1 : 0x00000000000000ff
""" + BINSEC_SAFE.replace("assertions                0", "assertions                1")


def test_binsec_verdicts():
    assert tools.parse_binsec(BINSEC_SAFE, "", 0)["status"] == tools.SAFE
    verdict = tools.parse_binsec(BINSEC_VIOLATION, "", 0)
    assert verdict["status"] == tools.VIOLATION and verdict["witness"] == 255
    for old, new in (("unknown        0", "unknown        1"), ("Empty path worklist", "Timeout"),
                     ("pending paths                    0", "pending paths                    4"),
                     ("discontinued paths               0", "discontinued paths               1"),
                     ("completed/cut paths              2", "completed/cut paths              0"),
                     ("assertions                0", "assertions                1")):
        assert tools.parse_binsec(BINSEC_SAFE.replace(old, new), "", 0)["status"] == tools.UNKNOWN
    warned = "[sse:warning] Jump could have led to invalid address; skipping\n" + BINSEC_SAFE
    assert tools.parse_binsec(warned, "", 0)["reason"] == "incomplete_exploration"
    assert tools.parse_binsec(BINSEC_SAFE, "[sse:fatal] stop", 0)["reason"] == "tool_error"
    assert tools.parse_binsec(BINSEC_SAFE, "", 2)["reason"] == "tool_error"


def test_recorded_depth_cut_is_not_safe():
    text = (ROOT / "tests/binsec_output/depth_cut.txt").read_text(encoding="utf-8")
    assert tools.parse_binsec(text, "", 0)["reason"] == "incomplete_exploration"
    note = "Threat to completeness :\n - some jump targets may have been omitted (-sse-jump-enum)\n"
    assert tools.parse_binsec(BINSEC_SAFE + note, "", 0)["status"] == tools.UNKNOWN


def elf(store, memory_size=64):
    import struct
    code = b"\x90" + store + b"\xc3"
    header = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01" + b"\0" * 9, 2, 62, 1, 0x401000, 64,
                         0, 0, 64, 56, 3, 0, 0, 0)
    rows = [(1, 4, 0, 0x400000, 0x400000, 4096, 4096, 4096),
            (1, 5, 4096, 0x401000, 0x401000, len(code), len(code), 4096),
            (1, 6, 8192, 0x402000, 0x402000, 0, memory_size, 4096)]
    return (header + b"".join(struct.pack("<IIQQQQQQ", *r) for r in rows)).ljust(4096, b"\0") + code


QUERY = {"entry_rva": 0x1000, "write_rva": 0x1001, "object_rva": 0x2000, "capacity": 7,
         "inputs": [{"register": "rdi", "minimum": 0, "maximum": 255}]}


@pytest.mark.parametrize("store,address", [
    ("c6040241", "rdx + rax + 0x0<64>"),              # mov byte [rdx+rax], 0x41
    ("c6048500204000" + "41", "(rax * 4<64>) + 0x402000<64>"),
    ("c605f80f000041", "0x402000<64>")])              # rip-relative
def test_binsec_script_states_the_query(store, address):
    script = tools.binsec_script(QUERY, elf(bytes.fromhex(store)))
    assert "at 0x401001 assert (%s) - 0x402000 <u 7\n" % address in script
    assert "@[0x402000, 64] from file" in script       # uninitialized data has its memory size
    assert "assume x <=u 255" in script and "0x400000," not in script
    with pytest.raises(ValueError):
        tools.binsec_script(dict(QUERY, inputs=[dict(QUERY["inputs"][0], minimum=1)]),
                            elf(bytes.fromhex(store)))
