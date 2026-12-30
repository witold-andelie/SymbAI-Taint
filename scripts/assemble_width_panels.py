#!/usr/bin/env python3
"""Put the screened batches of Study 11 together (native, Windows).

Every batch was built and screened at each width by the programs of Study 5 and ``build_width_panel.py``. This
program applies the rules of the protocol to all of them: a function with a parameter of at least 16 bits must pass
at 2^8, 2^12 and 2^14; other functions need 2^8 only; no function text may occur in the sources of an earlier study;
at most four functions per package, wide ones first, each kind in the order of the SHA-256 of its name. The panels
for 2^12 and 2^14 hold the same functions, and the panel for 2^16 those of them that pass there as well. Without
--output it only prints the numbers that decide whether another batch is needed. Calls no checker.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import shutil
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.build_width_panel import WIDTHS, kernel_of
from scripts.prepare_width_candidates import SEALED, SOURCE, function_text
from scripts.run_early_stop import read

CAP = 4
REQUIRED = (8, 12, 14)


def plain_text(text):
    return re.sub(r"\s+", "", re.sub(r"/\*.*?\*/|//[^\n]*", " ", text, flags=re.S))


def earlier_text(folders):
    """All source text of the earlier studies in one string. Files with a sealed name are never opened."""
    parts, files = [], 0
    for folder in folders:
        if not Path(folder).is_dir():
            raise ValueError("Missing folder: " + str(folder))
        for path in sorted(Path(folder).rglob("*")):
            names = [p.lower() for p in path.relative_to(folder).parts]
            if SOURCE.search(path.name) and not any(word in n for n in names for word in SEALED) and path.is_file():
                parts.append(plain_text(path.read_text(encoding="utf-8", errors="replace")))
                files += 1
    return "\n".join(parts), files


def load_width(build, screen, hashes):
    """Built rows, queries, references and screen entries of one batch at one width."""
    plan, entries = read(build / "plan.json"), read(screen / "screen.json")
    if (entries["plan_sha256"] != hashes(build / "plan.json")
            or entries["references_sha256"] != hashes(build / "unscreened-references.json")):
        raise ValueError("The screen belongs to another build: " + build.name)
    rows = {r["case_id"]: r for r in plan["candidates"]}
    queries = {}
    for record in read(build / "unscreened-panel.json")["records"]:
        queries.setdefault(kernel_of(record["case_id"], rows), []).append(record)
    return {"rows": rows, "queries": queries, "references": read(build / "unscreened-references.json")["references"],
            "screen": {k["kernel_id"]: k for k in entries["kernels"]}, "build": build,
            "left_out": {k["case_id"]: k["reason"] for k in plan.get("left_out", [])},
            "rejected": {k["case_id"]: k["reason"] for k in plan["rejections"]}}


def outcome(data, name):
    """None if the function passes at this width, else the reason."""
    if name not in data["queries"]:
        return data["rejected"].get(name, "not_built")
    entry = data["screen"][name]
    return None if entry["status"] == "pass" else entry["reason"] + ":" + str(entry["class"])


def decide(batches, text_of, known):
    """One decision per function that was built at 2^8. ``batches`` maps a batch to its data per width."""
    decisions, waiting = {}, {}
    for batch, data in batches.items():
        for name in sorted(data[8]["queries"]):
            row = data[8]["rows"][name]
            entry = {"function": name, "package": row["binary_group"], "batch": batch, "kind": None, "decision": "excluded"}
            if name in decisions:
                raise ValueError("Duplicate function: " + name)
            decisions[name] = entry
            entry["reason"] = outcome(data[8], name)
            if entry["reason"]:
                entry["reason"] = "2^8: " + entry["reason"]
                continue
            narrow = data[12]["left_out"].get(name)
            entry["kind"] = narrow or "wide"
            if not narrow:
                failed = [(w, outcome(data[w], name)) for w in REQUIRED[1:]]
                failed = [(w, reason) for w, reason in failed if reason]
                if failed:
                    entry["reason"] = "2^%d: %s" % failed[0]
                    continue
            if known and plain_text(text_of(row)) in known:
                entry["reason"] = "function_of_an_earlier_study"
                continue
            waiting.setdefault(entry["package"], []).append(name)
    from scripts.build_route_b_v5_panel import digest_order
    for package, names in waiting.items():
        ordered = sorted(names, key=lambda n: (decisions[n]["kind"] != "wide", digest_order(n)))
        for rank, name in enumerate(ordered):
            decisions[name].update(decision="kept" if rank < CAP else "excluded", rank=rank + 1,
                                   reason=None if rank < CAP else "cap_of_four_functions")
    return decisions


def chosen(decisions, batches, width):
    """Functions of the panel at one width."""
    names = [n for n, d in decisions.items() if d["decision"] == "kept" and (width == 8 or d["kind"] == "wide")]
    if width == 16:
        names = [n for n in names if outcome(batches[decisions[n]["batch"]][16], n) is None]
    return names


def report(decisions, batches, width):
    names, kinds, outcomes = chosen(decisions, batches, width), {}, Counter()
    for n in names:
        data = batches[decisions[n]["batch"]][width]
        kinds[n] = [data["references"][r["case_id"]]["outcome"] for r in data["queries"][n]]
        outcomes.update(kinds[n])
    return {"schema": "symbai.width_panel.v2", "width": width, "functions": len(names), "queries": sum(outcomes.values()),
            "groups": len({decisions[n]["package"] for n in names}), "outcomes": dict(sorted(outcomes.items())),
            "functions_by_queries": dict(sorted(Counter("both" if len(k) == 2 else k[0] + " only" for k in kinds.values()).items())),
            "kept": sorted(names)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--batch", nargs=2, action="append", required=True, metavar=("NUMBER", "PATTERN"),
                        help="folder pattern with {kind} (build, screen) and {width}")
    parser.add_argument("--earlier-sources", type=Path, nargs="+", required=True)
    parser.add_argument("--output", help="pattern of the new panel folders with {width}")
    args = parser.parse_args()
    from scripts.build_route_b_v5_panel import fixture, write_panel
    import scripts.build_route_b_v5_panel as builder

    batches = {int(n): {w: load_width(Path(p.format(kind="build", width=w)), Path(p.format(kind="screen", width=w)), fixture.file_hash)
                        for w in WIDTHS} for n, p in args.batch}
    known, files = earlier_text(args.earlier_sources)
    decisions = decide(batches, lambda row: function_text(row, builder), known)
    print("earlier source files searched:", files)
    print("functions:", dict(Counter((d["reason"] or "kept").split(":")[0] + (" (%s)" % d["kind"] if d["decision"] == "kept" else "") for d in decisions.values())))
    for width in WIDTHS:
        r = report(decisions, batches, width)
        print(json.dumps({k: v for k, v in r.items() if k not in ("schema", "kept")}))
        if not args.output:
            continue
        output = builder.v4.output_directory(args.output.format(width=width))
        output.mkdir()
        records, references = [], {}
        for name in r["kept"]:
            data = batches[decisions[name]["batch"]][width]
            for record in data["queries"][name]:
                shutil.copyfile(str(data["build"] / record["query"]["binary"]), str(output / record["query"]["binary"]))
                records.append(record)
                references[record["case_id"]] = data["references"][record["case_id"]]
        write_panel(output, records, references, screened=True)
        r["decisions"] = [decisions[n] for n in sorted(decisions)]
        fixture.write_json(output / "selection.json", r)
    return 0


if __name__ == "__main__":
    sys.exit(main())
