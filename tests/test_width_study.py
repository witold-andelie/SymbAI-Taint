"""Rules, assembly and overlap check of Study 11 on hand-made data. No checker runs."""
import json
from pathlib import Path
import random
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True
from scripts import assemble_width_panels as assemble
from scripts import check_width_overlap as overlap

study = pytest.importorskip("scripts.run_width_study")


def rows_for(width, costs, groups=60, wrong=()):
    """``costs`` maps an arm to seconds, or to None if it decides nothing. Two queries per group, two repetitions."""
    out = []
    for g in range(groups):
        for case in ("g%02d-f-L1-cap1" % g, "g%02d-f-L1-cap2" % g):
            for repetition in (0, 1):
                for arm, seconds in costs.items():
                    bad = arm in wrong and g == 0
                    out.append({"width": width, "case": case, "group": "g%02d" % g, "arm": arm, "repetition": repetition, "reason": None,
                                "status": "violation", "correct": False if bad else True if seconds is not None else None,
                                "decisive": seconds is not None, "charged_for_m2": 3.0 if bad or seconds is None else seconds})
    return out


FAST8 = {"FU": .2, "CU": .05, "BINSEC": .1}
WIDE = {"FU": .5, "CU": 1.5, "FX": .3, "CX": 1.5, "BINSEC": .1}


def verdicts_for(costs8=FAST8, costs12=WIDE, costs14=WIDE, table_groups=3, start=1.0, change=None, **more):
    rows = rows_for("8", costs8, **more)
    for width, costs in (("12", costs12), ("14", costs14), ("16", costs14)):
        rows += rows_for(width, costs)
    for r in rows:
        if change:
            change(r)
    starts = [{"width": r["width"], "arm": r["arm"], "group": r["group"], "repetition": r["repetition"], "seconds": start}
              for r in rows if r["arm"] in study.ORDERS]
    summary = study.summarize(rows, study.STUDY_ARMS, 3.0, (), study.REFERENCES)
    same = study.bootstrap(list(study.trial_table([r for r in rows if r["width"] == "8"], study.STUDY_ARMS, 3.0)["8"].values()), [("t", "FU", "CU"), ("v", "CU", "FU")])
    return study.verdicts(summary, table_groups, same, study.with_starts(rows, starts, 3.0))


def test_the_rules_give_the_planned_answers():
    v = verdicts_for()
    a = v["answers"]
    assert a["Q1"] == {"2^8": "Q1 holds"} and a["Q3"] == {"2^14": "B(FX, FU) at 2^14"} and v["wide_panel_large_enough"]
    assert a["Q2a"]["2^14"] == "B(FU, CU) at 2^14, and B(CU, FU) at 2^8 on the same functions"
    # FU is the better order in every trial, so nothing is left over FU although CU, the reference, loses a second.
    assert v["headroom"]["2^12"]["CU"] == "relevant" and a["Q2b"]["2^12"] == "E over CU or over FU"
    assert a["Q4"]["2^14"] == "T for BINSEC against every order" and a["Repair against choice"]["2^12"] == "C+"
    assert a["Effect of the repair on the headroom"]["2^12"] == "H does not hold" and v["wrong_decisions"]["2^8"] == {}


def test_too_few_table_groups_leave_the_repair_open():
    assert verdicts_for(table_groups=2)["answers"]["Q3"]["2^14"] == "Fewer than three groups with a table function"


def test_a_wrong_decision_blocks_an_order_and_is_listed():
    v = verdicts_for(wrong=("CU",))
    assert v["answers"]["Q1"]["2^8"] == "Q1 does not hold" and v["better_order"]["2^8"]["FU, CU"] != "CU" and v["wrong_decisions"]["2^8"] == {"CU": 4}


def test_headroom_over_both_orders_and_over_one():
    def halves(r):  # at 2^12 each order is the fast one for half of the groups
        if r["width"] == "12" and r["arm"] in ("FU", "CU"):
            r["charged_for_m2"] = .2 if (int(r["group"][1:]) % 2 == 0) == (r["arm"] == "FU") else 1.2

    def few(r):  # FU is slower in three groups only, CU in all others
        if r["width"] == "12" and r["arm"] in ("FU", "CU"):
            r["charged_for_m2"] = .2 if (int(r["group"][1:]) < 3) == (r["arm"] == "CU") else 1.2

    v = verdicts_for(change=halves)
    assert v["answers"]["Q2b"]["2^12"] == "M over CU and FU"
    # FX needs .3 s and the perfect choice of FU and CU .2 s. FX is faster than CX in every trial, so nothing is left over FX.
    assert v["answers"]["Repair against choice"]["2^12"] == "C-" and v["answers"]["Effect of the repair on the headroom"]["2^12"] == "H holds"
    assert v["answers"]["In addition"]["M over FU and CU before the repair, H holds, and E over FX after it"] == ["2^12"]
    v = verdicts_for(change=few)
    assert v["answers"]["Q2b"]["2^12"] == "any other result" and v["headroom"]["2^12"] == {"FU": "not decided", "CU": "relevant", "FX": "within the margins", "CX": "relevant"}


def test_the_start_of_the_process_can_turn_the_comparison_with_the_tool():
    """The order needs .05 s and BINSEC .1 s per query; a start of .4 s for the two queries of a group turns this."""
    v = verdicts_for(start=.01)
    assert v["answers"]["Q4"]["2^8"] == "T for a reference order, in both versions"
    v = verdicts_for(start=.4)
    assert v["answers"]["Q4"]["2^8"] == "any other result" and v["against_BINSEC"]["2^8"]["CU"] == {"without starts": "CU", "with starts": "BINSEC"}


# ---- every combination of intervals gives one row per question

TIME = ((.06, .10), (.01, .04), (.01, .08), (-.02, .02), (-.02, .08), (-.04, -.01), (-.08, -.01), (-.10, -.06))
SHARE = ((.03, .05), (.0, .01), (.0, .03), (-.01, .01), (-.03, .01), (-.05, -.03))


def drawn(rng):
    interval = lambda kinds: dict(zip(("lower90", "upper90"), rng.choice(kinds)), estimate=0)
    stats, wrong, unconfirmed, starts = {}, {}, {}, {}
    likely = rng.random()  # some draws have many equal kinds, so that rows that need several of them are reached as well
    for w in study.WIDTHS:
        arms = study.STUDY_ARMS[w]
        columns = list(arms) + [best for best, pair in study.PAIRS.items() if set(pair) <= set(arms)]
        keys = study.contrasts(columns) + ([("t",) + study.LEFT] if w != "8" else [])
        kind = {"t": rng.choice(TIME), "v": rng.choice(SHARE)}
        one = lambda k: dict(zip(("lower90", "upper90"), kind[k]), estimate=0) if rng.random() < likely else interval(TIME if k == "t" else SHARE)
        stats[w] = {"D_%s(%s,%s)" % k: one(k[0]) for k in keys}
        starts[w] = {"D_%s(%s,%s)" % k: one(k[0]) for a in arms if a in study.ORDERS for k in (("t", a, "BINSEC"), ("v", "BINSEC", a))}
        wrong[w] = {a for a in arms if rng.random() < .1}
        unconfirmed[w] = {a for a in arms if rng.random() < .1}
    same = {"D_t(FU,CU)": interval(TIME), "D_v(CU,FU)": interval(SHARE)}
    return study.Results(stats, wrong, unconfirmed, same, starts, rng.choice((0, 2, 3, 10)))


def test_every_combination_gives_one_row_per_question_and_every_row_is_reached():
    rng, reached, further = random.Random(0), set(), set()
    for _ in range(20000):
        found = study.answers(drawn(rng))  # raises if no row or more than one row holds
        further |= {name for name, widths in found.pop("In addition").items() if widths}
        reached |= {(q, w, row) for q, by_width in found.items() for w, row in by_width.items()}
    assert reached == {(q, "2^" + w, name) for q, widths, rows in study.TABLE for w in widths for name, _ in rows}
    assert further == {name for name, _, _ in study.IN_ADDITION}


def test_no_statement_favors_an_arm_with_a_wrong_decision():
    rng = random.Random(1)
    for _ in range(3000):
        r = drawn(rng)
        for w in study.WIDTHS:
            for a in r.wrong[w]:
                assert not any(r.B(w, a, b) or r.T(w, a, b) for b in study.STUDY_ARMS[w] if b != a)
                assert a == "BINSEC" or not r.E(w, a)
            if "FX" in r.wrong[w]:
                assert not r.H(w) and not r.repair_gains_more(w)


def test_the_table_of_the_protocol_has_the_same_rows():
    """The conclusions stand only in the protocol. Its rows are those of the program, in the same order."""
    text = (study.ROOT / study.PINNED_CODE[-1]).read_text(encoding="utf-8").split("## What each result allows us to say")[1].split("\n## ")[0]
    rows = [tuple(x.strip() for x in line.strip().strip("|").split("|")) for line in text.splitlines() if line.startswith("|")][2:]
    assert all(len(r) == 3 and r[2] for r in rows)
    planned = [(q, name) for q, _, conditions in study.TABLE for name, _ in conditions] + [("In addition", name) for name, _, _ in study.IN_ADDITION]
    assert [r[:2] for r in rows] == planned


def test_a_difference_can_be_read_in_both_directions():
    stats = {"D_t(a,b)": {"estimate": 1, "lower90": .5, "upper90": 2}}
    assert study.difference(stats, "t", "b", "a") == {"estimate": -1, "lower90": -2, "upper90": -.5}


def test_registration_needs_link_time_and_the_same_files(tmp_path):
    freeze = tmp_path / "freeze.json"
    freeze.write_text("{}")
    entry = {"url": "https://example.org/x", "time_stamp": "2027-01-01", "freeze_sha256": study.file_hash(freeze),
             "protocol_sha256": study.file_hash(study.ROOT / study.PINNED_CODE[-1])}
    path = tmp_path / "registration.json"
    path.write_text(json.dumps(entry))
    assert study.registered(path, freeze)["url"] == entry["url"]
    for key in entry:
        path.write_text(json.dumps({k: v for k, v in entry.items() if k != key}))
        with pytest.raises(ValueError):
            study.registered(path, freeze)


def width_data(names, narrow=(), failed=()):
    entry = lambda n: {"kernel_id": n, "status": "excluded" if n in failed else "pass", "reason": "native_undefined_behavior", "class": "shift"}
    return {"rows": {n: {"binary_group": n.split("-")[0]} for n in names}, "queries": {n: [{"case_id": n + "-cap1"}] for n in names if n not in narrow},
            "references": {n + "-cap1": {"outcome": "safe"} for n in names}, "screen": {n: entry(n) for n in names},
            "left_out": {n: "parameter_below_16_bits" for n in narrow}, "rejected": {}}


def test_wide_functions_come_first_and_the_cap_is_four():
    names = ["p-w%d" % i for i in range(3)] + ["p-n%d" % i for i in range(3)] + ["q-w0", "r-w0"]
    narrow = [n for n in names if "-n" in n]
    data = {8: width_data(names)}
    for w in (12, 14, 16):
        data[w] = width_data(names, narrow, failed=("q-w0",) if w == 14 else ("r-w0",) if w == 16 else ())
    decisions = assemble.decide({1: data}, lambda row: "int f(int x) { return x; }", "")
    kept = [n for n, d in decisions.items() if d["decision"] == "kept"]
    assert sum(n.startswith("p-w") for n in kept) == 3 and sum(n.startswith("p-n") for n in kept) == 1
    assert decisions["q-w0"]["reason"].startswith("2^14: ")  # fails at a required width: out of every panel
    assert set(assemble.chosen(decisions, {1: data}, 14)) == {"p-w0", "p-w1", "p-w2", "r-w0"} == set(assemble.chosen(decisions, {1: data}, 12))
    assert "r-w0" not in assemble.chosen(decisions, {1: data}, 16) and len(assemble.chosen(decisions, {1: data}, 8)) == 5


def test_a_function_of_an_earlier_study_is_left_out():
    data = {w: width_data(["p-w0"]) for w in (8, 12, 14, 16)}
    decisions = assemble.decide({1: data}, lambda row: "int f(int x) /* c */ { return x; }", "xx" + assemble.plain_text("int f(int x){return x;}") + "yy")
    assert decisions["p-w0"]["reason"] == "function_of_an_earlier_study"


def test_earlier_text_never_opens_sealed_names(tmp_path):
    (tmp_path / "utf8").mkdir()
    (tmp_path / "utf8" / "a.h").write_text("int sealed;")
    (tmp_path / "b64.c").write_text("int sealed;")
    (tmp_path / "ok.c").write_text("int open; /* c */")
    assert assemble.earlier_text([tmp_path]) == ("intopen;", 1)


def test_the_overlap_check_finds_names_owners_and_text():
    listing = {"packages": [{"package": n, "excluded": None, "rank": i} for i, n in enumerate(("alpha", "beta", "gamma", "delta"), 1)]}
    packages = {n: {"Homepage": "https://github.com/%s/%s" % (o, n)} for n, o in (("alpha", "new"), ("beta", "olda"), ("gamma", "other"), ("delta", "fourth"))}
    functions = {"alpha-f": "alpha", "beta-f": "beta", "gamma-f": "gamma", "delta-f": "delta"}
    texts = {"alpha-f": "int a;", "beta-f": "int b;", "gamma-f": "int c;", "delta-f": "int a ;"}
    found = overlap.check(functions, packages, texts, {"projects": ["zlib"], "owners": ["madler"]}, listing, {("olda", "thing"), ("x", "gamma")}, "intc;")
    assert found == ["same text: delta-f and alpha-f", "function of an earlier study: gamma-f", "owner in the metadata of an earlier study: beta",
                     "project in the metadata of an earlier study: gamma"]
    assert overlap.check({"alpha-f": "alpha"}, packages, texts, {"projects": ["zlib"], "owners": ["madler"]}, listing, set(), "") == []
