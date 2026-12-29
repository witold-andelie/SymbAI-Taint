#!/usr/bin/env python3
"""Report-only: headroom of the emulated checker on the 141 development queries, and which queries carry it.

Written on 29 December 2026, after Study 10. It reads the published records of the development check of that study
(``records/study10-development``). The development queries fixed the reference order CU before the run, so these
numbers are no evidence for the order. They are reported because their headroom is larger than that of the evaluation
queries and because it comes from the queries with the most inputs, a range that the evaluation does not contain.
A trial counts as decided here and not as verified: the check compares checkers with each other and reads no reference.
"""
from collections import Counter, defaultdict
import json
from pathlib import Path

RECORDS = Path(__file__).resolve().parents[1] / "benchmarks/selective_analysis/route_b/records/study10-development"
BUDGET, ORDERS = 3.0, ("CU", "FU")
WIDE = 65536


def analyse(folder=RECORDS):
    size = {q["id"]: q["maximum"] - q["minimum"] + 1 for q in json.loads((folder / "queries.json").read_bytes())["queries"]}
    trials = defaultdict(dict)
    for r in json.loads((folder / "runs.json").read_bytes()):
        decided = r["admitted"] and r["status"] in ("excluded_within_scope", "violation")
        trials[r["id"], r["repetition"]][r["method"]] = dict(r, decided=decided,
                                                             cost=r["charged_seconds"] if decided else BUDGET)
    if len(size) != 141 or len(trials) != 282 or {k[0] for k in trials} != set(size):
        raise ValueError("Expected two runs of 141 queries")

    def total(keys):
        out = {a: {"decided": sum(trials[k][a]["decided"] for k in keys), "seconds": sum(trials[k][a]["cost"] for k in keys)}
               for a in ORDERS}
        out["hindsight"] = {"decided": sum(any(trials[k][a]["decided"] for a in ORDERS) for k in keys),
                            "seconds": sum(min(trials[k][a]["cost"] for a in ORDERS) for k in keys)}
        out["trials"] = len(keys)
        out["headroom"] = {a: (out[a]["seconds"] - out["hindsight"]["seconds"]) / len(keys) for a in ORDERS}
        return out

    saving = Counter()
    for (case, _), t in trials.items():
        saving[case] += t["CU"]["cost"] - min(t[a]["cost"] for a in ORDERS)
    return {"inputs": dict(sorted(Counter(size.values()).items())), "all": total(sorted(trials)),
            "wide": total([k for k in sorted(trials) if size[k[0]] >= WIDE]),
            "without wide": total([k for k in sorted(trials) if size[k[0]] < WIDE]),
            "saving": [(case, size[case], s) for case, s in saving.most_common() if s > 0], "trials": trials}


def main():
    r = analyse()
    print("inputs per query: " + ", ".join("%d: %d" % kv for kv in r["inputs"].items()))
    for name in ("all", "wide", "without wide"):
        t = r[name]
        print("%s: %d trials; " % (name, t["trials"]) + "; ".join(
            "%s %d decided in %.1f s" % (a, t[a]["decided"], t[a]["seconds"]) for a in ORDERS + ("hindsight",))
            + "; headroom over CU %.4f s, over FU %.4f s per trial" % (t["headroom"]["CU"], t["headroom"]["FU"]))
    whole = sum(s for _, _, s in r["saving"])
    for case, inputs, s in r["saving"][:6]:
        runs = ["%s: %s by %s in %.2f s" % (a, t["status"], t["backend"], t["cost"])
                for a in ORDERS for t in [r["trials"][case, 0][a]]]
        print("%5.1f %% of the saving, %6d inputs, %s; %s" % (100 * s / whole, inputs, case.rsplit(":", 1)[1], "; ".join(runs)))


if __name__ == "__main__":
    main()
