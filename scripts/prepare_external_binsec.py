#!/usr/bin/env python3
"""Prepare one BINSEC script per query of a Route B panel, from panel.json and the ELF fixtures.

The script holds what the angr checkers receive: the binary, the entry, the write, the object, the
capacity and the input range. No reference or outcome is read or written.
"""
import argparse
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.selective_analysis.contracts import file_hash
from src.selective_analysis.external_tools import binsec_script

SCRATCH = (ROOT.parent / ".scratch/selective_analysis").resolve()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--panel", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    panel, output = args.panel.resolve(), args.output.resolve()
    output.relative_to(SCRATCH)
    output.mkdir()
    cases = {}
    for record in json.loads((panel / "panel.json").read_bytes())["records"]:
        case, query = record["case_id"], record["query"]
        binary = panel / query["binary"]
        if file_hash(binary) != query["binary_sha256"]:
            raise ValueError("Fixture differs from the panel: " + query["binary"])
        path = output / (case + ".ini")
        path.write_bytes(binsec_script(query, binary.read_bytes()).encode("ascii"))
        cases[case] = {"file": path.name, "sha256": file_hash(path)}
    manifest = {"schema": "symbai.external_binsec_inputs.v1", "panel": panel.name,
                "panel_sha256": file_hash(panel / "panel.json"), "script_sha256": file_hash(__file__),
                "cases": cases}
    (output / "manifest.json").write_bytes((json.dumps(manifest, indent=2) + "\n").encode("ascii"))
    print("prepared {} scripts in {}".format(len(cases), output))


if __name__ == "__main__":
    main()
