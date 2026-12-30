#!/usr/bin/env python3
"""Rebuild the project functions of finished Route B panels for a wider input range (native, Windows).

Written for the development part of Study 11. The function, the compiler flags and the headers are those of the
archived plan. Only the range of x changes to 0 .. 2^width - 1, and with it the native reference and the capacities.
Functions whose parameter has fewer than 16 bits and functions with a string parameter are left out, because x would
be cut off in the call. The output has the form of an unscreened v5 build, so that the sanitizer screen of v5
(``screen_route_b_v5_sanitizers.py``) covers all inputs of the new range without a change. ``finalize`` keeps the
functions that pass the screen. Calls no checker.
"""
import argparse
from collections import Counter
import copy
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.build_route_b_v5_panel import build_panel, fixture, relative, v4, write_panel
from scripts.run_early_stop import read

WIDTHS = (8, 12, 14, 16)


def kernel_of(case, candidates):
    return case if case in candidates else re.sub(r"-cap[0-9]+$", "", case)


def wide_parameter(spec, cast, folder):
    """Whether the parameter has at least 16 bits, as the compiler sees it in the adapter."""
    source = folder / "width-probe.c"
    flags = list(spec.get("flags", fixture.FLAGS))
    for directory in spec.get("include_directories", []):
        flags += ["-I", os.path.relpath(str(ROOT / directory), str(folder))]
    fixture.write_text(source, fixture.adapter(spec, {}, 1)
                       + "char width_probe[sizeof((%s)0) >= 2 ? 1 : -1];\n" % cast)
    try:
        run = lambda extra: subprocess.run(["gcc"] + flags + ["-fsyntax-only"] + extra + [source.name], cwd=str(folder),
                                           capture_output=True, text=True, timeout=40)
        result = run([])
        if result.returncode and "width_probe" not in result.stderr:
            raise ValueError("The probe of the parameter width does not compile: " + result.stderr[-300:])
        return result.returncode == 0
    finally:
        source.unlink()


def make_plan(sources, width, folder):
    """Candidates of the finished panels with the new range. ``sources`` is a list of (panel, build) folders."""
    candidates, left_out, origin = [], [], []
    for panel, build in sources:
        rows = {r["case_id"]: r for r in read(build / "plan.json")["candidates"]}
        kernels = {kernel_of(r["case_id"], rows): r for r in read(panel / "panel.json")["records"] if r["stratum"] == "S2"}
        origin.append({"panel": relative(panel), "build": relative(build),
                       "panel_sha256": fixture.file_hash(panel / "panel.json"),
                       "plan_sha256": fixture.file_hash(build / "plan.json"), "functions": len(kernels)})
        for name in sorted(kernels):
            row = copy.deepcopy(rows[name])
            if row["parameter_kind"] != "integer":
                left_out.append({"case_id": name, "reason": "string_parameter"})
            elif not wide_parameter(row["spec"], row["cast"], folder):
                left_out.append({"case_id": name, "reason": "parameter_below_16_bits"})
            else:
                row["spec"]["max"] = 2 ** width - 1
                row["status"] = "pending_freestanding_link"
                candidates.append(row)
    if len({r["case_id"] for r in candidates}) != len(candidates):
        raise ValueError("Duplicate function")
    return {"schema": "symbai.route_b_v5_plan.v1", "mode": "build", "purpose": "width_panel", "width": width,
            "domain": {"minimum": 0, "maximum": 2 ** width - 1}, "origin": origin, "candidates": candidates,
            "left_out": left_out, "rejections": [], "hashes": {}, "overlap_check": {"projects": {}},
            "compiler": {"version": fixture.cmd(["gcc", "--version"], ROOT).splitlines()[0],
                         "target": fixture.cmd(["gcc", "-dumpmachine"], ROOT).strip()}}


def control(output, sources):
    """At width 8 every function must give the binaries and references of its panel."""
    new = {r["case_id"]: r["query"] for r in read(output / "unscreened-panel.json")["records"]}
    references = read(output / "unscreened-references.json")["references"]
    old, truth = {}, {}
    for panel, _ in sources:
        old.update({r["case_id"]: r["query"] for r in read(panel / "panel.json")["records"]})
        truth.update(read(panel / "offline-references.json")["references"])
    return sorted(c for c in new if c not in old or new[c]["binary_sha256"] != old[c]["binary_sha256"]
                  or references[c]["indices"] != truth[c]["indices"])


def finalize(build, screen_path, output, only=None):
    """Keep the functions that pass the screen, and of these only the functions in ``only`` if it is given."""
    plan, screen = read(build / "plan.json"), read(screen_path)
    if screen["plan_sha256"] != fixture.file_hash(build / "plan.json") or \
            screen["references_sha256"] != fixture.file_hash(build / "unscreened-references.json"):
        raise ValueError("The screen belongs to another build")
    rows = {r["case_id"]: r for r in plan["candidates"]}
    passed = {k["kernel_id"] for k in screen["kernels"] if k["status"] == "pass"}
    kept = passed if only is None else passed & set(only)
    references = read(build / "unscreened-references.json")["references"]
    records = [r for r in read(build / "unscreened-panel.json")["records"] if kernel_of(r["case_id"], rows) in kept]
    output.mkdir()
    for r in records:
        shutil.copyfile(str(build / r["query"]["binary"]), str(output / r["query"]["binary"]))
    write_panel(output, records, {r["case_id"]: references[r["case_id"]] for r in records}, screened=True)
    kinds = {}
    for r in records:
        kinds.setdefault(kernel_of(r["case_id"], rows), []).append(references[r["case_id"]]["outcome"])
    report = {"schema": "symbai.width_panel.v1", "width": plan.get("width", 8), "build": build.name, "screen": screen_path.name,
              "functions": len(kept), "queries": len(records), "groups": len({r["binary_group"] for r in records}),
              "outcomes": dict(Counter(references[r["case_id"]]["outcome"] for r in records)),
              "functions_by_queries": dict(Counter("both" if len(k) == 2 else k[0] + " only" for k in kinds.values())),
              "not_built": [{k: r.get(k) for k in ("case_id", "reason", "detail")} for r in plan["rejections"]],
              "not_passed": [{k: r[k] for k in ("kernel_id", "reason", "class")} for r in screen["kernels"] if r["status"] != "pass"],
              "left_out": plan.get("left_out", []), "kept": sorted(kept)}
    fixture.write_json(output / "selection.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("build", "finalize"))
    parser.add_argument("--source", type=Path, nargs=2, action="append", metavar=("PANEL", "BUILD"), default=[])
    parser.add_argument("--width", type=int, choices=WIDTHS)
    parser.add_argument("--build-dir", type=Path)
    parser.add_argument("--screen", type=Path)
    parser.add_argument("--only", type=Path, help="selection.json of another width whose functions are kept")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = v4.output_directory(str(args.output))
    if args.command == "finalize":
        only = read(args.only)["kept"] if args.only else None
        report = finalize(args.build_dir.resolve(), args.screen.resolve(), output, only)
        print(json.dumps({k: v for k, v in report.items() if k not in ("kept", "left_out")}, indent=1))
        return 0
    output.mkdir()
    sources = [(p.resolve(), b.resolve()) for p, b in args.source]
    plan = make_plan(sources, args.width, output)
    build_panel(plan, output)
    print("width %d: %d functions built, %d rejected, %d left out" % (
        args.width, sum(r["status"] == "built" for r in plan["candidates"]), len(plan["rejections"]), len(plan["left_out"])))
    if args.width == 8:
        different = control(output, sources)
        print("control at width 8: %d queries differ from the panels" % len(different), different[:5])
        return 1 if different else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
