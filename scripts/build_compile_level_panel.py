#!/usr/bin/env python3
"""Rebuild the project queries of a Route B panel at another optimization level (native, Windows).

Protocol: benchmarks/selective_analysis/route_b/compile_level_protocol.md. Only the -O flag of the
archived build changes. Adapters are the archived, pinned ones. Calls no checker.
"""
import argparse
from dataclasses import asdict
import json
import os
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.prepare_external_cbmc import find_adapter, find_spec
from src.selective_analysis import fixture_build as fixture

SCRATCH = (ROOT.parent / ".scratch/selective_analysis").resolve()
LEVELS = ("O0", "O1", "O2")


def level_flags(flags, level):
    """Replace the one -O flag; anything else is an error."""
    if [f for f in flags if f.startswith("-O")] != ["-O1"]:
        raise ValueError("Expected exactly one -O1 flag")
    return ["-" + level if f == "-O1" else f for f in flags]


def build(panel, archive, level, output):
    records = json.loads((panel / "panel.json").read_bytes())["records"]
    references = json.loads((panel / "offline-references.json").read_bytes())["references"]
    candidates = {r["case_id"]: r for r in json.loads((archive / "plan.json").read_bytes())["candidates"]}
    pins = {}
    if (panel / "selection.json").exists():
        pins = json.loads((panel / "selection.json").read_bytes())["pins"]["build_files"]
    built, kept, rejected, identical = [], {}, [], 0
    for record in records:
        if record["stratum"] != "S2":
            continue
        case, capacity = record["case_id"], record["query"]["capacity"]
        kernel, spec = find_spec(case, candidates)
        adapter = archive / find_adapter(case, kernel, spec, capacity, archive)
        if pins and pins.get(adapter.name) != fixture.file_hash(adapter):
            raise ValueError("Adapter differs from the panel pin: " + adapter.name)
        flags = level_flags(list(spec.get("flags", fixture.FLAGS)), level)
        for directory in spec.get("include_directories", []):
            flags += ["-I", os.path.relpath(str(ROOT / directory), str(output))]
        source, log = output / (case + "-adapter.c"), output / (case + "-build.log")
        source.write_bytes(adapter.read_bytes())
        fixture.write_text(log, "")
        named = dict(spec, id=case)
        row = {"case_id": case, "kernel": kernel, "binary_group": record["binary_group"]}
        try:
            query = asdict(fixture.link_fixture(named, source, output, capacity, flags, log))
            indices = fixture.native_reference(named, source, output, flags, log)
        except (OSError, ValueError, RuntimeError, AssertionError, KeyError,
                subprocess.TimeoutExpired) as error:
            rejected.append(dict(row, reason="build_failed", detail="%s: %s" % (type(error).__name__,
                                                                               str(error)[:300])))
            continue
        if indices != references[case]["indices"]:
            rejected.append(dict(row, reason="reference_differs"))
            continue
        query["inputs"] = [dict(item) for item in query["inputs"]]
        identical += query["binary_sha256"] == record["query"]["binary_sha256"]
        built.append({key: record[key] for key in ("case_id", "stratum", "project", "binary_group")})
        built[-1]["query"] = query
        kept[case] = references[case]
    fixture.write_json(output / "panel.json", {"schema": "symbai.compile_level_panel.v1", "level": level,
                                               "records": built})
    fixture.write_json(output / "offline-references.json", {
        "schema": "symbai.compile_level_references.v1", "references": kept})
    report = {"schema": "symbai.compile_level_build.v1", "level": level, "source_panel": panel.name,
              "source_panel_sha256": fixture.file_hash(panel / "panel.json"), "archive": archive.name,
              "compiler": fixture.cmd(["gcc", "--version"], ROOT).splitlines()[0],
              "queries": len(built), "groups": len({r["binary_group"] for r in built}),
              "identical_to_source_panel": identical, "rejected": rejected}
    fixture.write_json(output / "build.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--panel", type=Path, required=True)
    parser.add_argument("--build", type=Path, required=True, help="archived build directory of the panel")
    parser.add_argument("--level", choices=LEVELS, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.relative_to(SCRATCH)
    output.mkdir()
    report = build(args.panel.resolve(), args.build.resolve(), args.level, output)
    print(json.dumps(report, indent=1))
    if args.level == "O1" and (report["rejected"] or report["identical_to_source_panel"] != report["queries"]):
        print("The -O1 control does not reproduce the panel", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
