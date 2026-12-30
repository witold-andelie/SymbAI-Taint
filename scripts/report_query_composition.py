"""Report-only: which functions give only one query, and the headroom without them.

Added on 29 December 2026, after Studies 5 to 9, and extended by Study 10 on the same day. It reads the published records only. A project function gives
two queries, one safe and one violating; it gives only the safe one if its largest index is 0 (capacity 1), and
only the violating one if its largest index is 65,536 or more (capacity 65,536). For each study the program prints
the saving of the better order in hindsight over the reference order (symbolic-first; in Study 10 also concrete-first) on all queries and on the subsets, and
in how many program groups an order verifies more trials. Bootstrap as in ``report_level_subsets.py``.
"""
from collections import defaultdict
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from report_level_subsets import hindsight, interval, load, table

SETS = (  # name, records, column and value of the set, reference order and other order
    ("Study 5", "study5-v5", None, None, "F", "C"),
    ("Study 7", "study7-early-stop", None, None, "FE", "CE"),
    ("Study 8 O0", "study8-optimization-levels", "level", "O0", "FE", "CE"),
    ("Study 8 O1", "study8-optimization-levels", "level", "O1", "FE", "CE"),
    ("Study 8 O2", "study8-optimization-levels", "level", "O2", "FE", "CE"),
    ("Study 9 O0", "study9-table-reads", "set", "O0", "FR", "CR"),
    ("Study 9 main", "study9-table-reads", "set", "main", "FR", "CR"),
    ("Study 9 O2", "study9-table-reads", "set", "O2", "FR", "CR"),
    ("Study 10 O0", "study10-emulation", "set", "O0", "CU", "FU"),
    ("Study 10 main", "study10-emulation", "set", "main", "CU", "FU"),
    ("Study 10 O2", "study10-emulation", "set", "O2", "CU", "FU"),
    ("Study 10 main, against symbolic-first", "study10-emulation", "set", "main", "FU", "CU"),
)


# Functions of Study 5 whose parameter is a string (``parameter_kind`` in the plan of the build). The adapter passes
# the string of the one character x. The design of the study names integer parameters only.
STRING_FUNCTIONS = ("coremark-parseval-L71", "hashmap_dl-hashmap_hash_string-L698", "libyuarel-is_relative-L62",
                    "mpack-mpack_load_u16-L851", "mpack-mpack_load_u8-L847", "pbc-_ctype-L883", "pbc-_ctype_size-L911")


def composition(rows):
    """Queries of the project functions of Study 5 by kind of function, with the program groups of each kind."""
    functions, groups = defaultdict(set), {}
    for x in rows:
        if "-cap" in x["case"] and not x["case"].startswith("CWE"):
            functions[x["case"].rsplit("-cap", 1)[0]].add(x["case"])
            groups[x["case"]] = x["group"]
    kinds = {"both": [], "safe only": [], "violation only": []}
    for name, cases in sorted(functions.items()):
        kind = "both" if len(cases) == 2 else {"1": "safe only", "65536": "violation only"}[min(cases).rsplit("-cap", 1)[1]]
        kinds[kind].append((name, cases))
    return {k: {"functions": len(v), "queries": set().union(*(c for _, c in v)), "groups": len({groups[c] for _, cs in v for c in cs})}
            for k, v in kinds.items()}


def upper_bound(n, level=.95):
    """One-sided bound for a share of which 0 of n groups were observed."""
    return 1 - (1 - level) ** (1 / n)


def headroom(trials, first, second):
    more = defaultdict(int)
    for v in trials.values():
        more[v["group"]] += hindsight(v[first], v[second])[1] - v[first][1]
    return {"trials": len(trials), "queries": len({k[0] for k in trials}), "groups": len(more),
            "time": interval(trials, lambda v: v[first][0] - hindsight(v[first], v[second])[0]),
            "more verified": sum(more.values()), "groups with more": sum(n > 0 for n in more.values())}


def subsets():
    kinds = composition(load("study5-v5"))
    one = kinds["safe only"]["queries"] | kinds["violation only"]["queries"]
    out = {}
    for name, study, key, value, first, second in SETS:
        trials = table([x for x in load(study) if key is None or x[key] == value], (first, second))
        for label, drop in (("all", set()), ("without safe-only functions", kinds["safe only"]["queries"]), ("without one-query functions", one)):
            out[name, label] = headroom({k: v for k, v in trials.items() if k[0] not in drop}, first, second)
    return kinds, out


def without_strings():
    """The headroom without the functions that take a string, added on 29 December 2026."""
    out = {}
    for name, study, key, value, first, second in SETS:
        trials = table([x for x in load(study) if key is None or x[key] == value], (first, second))
        out[name, "without string parameters"] = headroom({k: v for k, v in trials.items()
                                                           if k[0].rsplit("-cap", 1)[0] not in STRING_FUNCTIONS}, first, second)
    return out


def main():
    kinds, sets = subsets()
    sets.update(without_strings())
    for kind, v in kinds.items():
        print("project functions, %s: %d functions in %d groups, %d queries" % (kind, v["functions"], v["groups"], len(v["queries"])))
    for (name, label), h in sets.items():
        text = "%s, %s: %d queries, %d groups; saving %.4f [%.4f, %.4f] s per trial; %d more verified trials in %d groups" % (
            name, label, h["queries"], h["groups"], *h["time"], h["more verified"], h["groups with more"])
        print(text + ("; share of such groups at most %.1f %% (one-sided 95 %%)" % (100 * upper_bound(h["groups"])) if not h["groups with more"] else ""))


if __name__ == "__main__":
    main()
