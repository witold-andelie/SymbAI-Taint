"""Checks of the symbolic checker that reads tables by address, on hand-made functions with wide inputs.

Needs angr and Unicorn, like ``test_emulated_enumeration.py``, whose ELF writer is used here.
"""
import random
import struct
import time

import pytest

pytest.importorskip("angr")
from tests.test_emulated_enumeration import BAD, DATA, SAFE, TABLE, UNKNOWN, at, build, run
from src.selective_analysis import address_cases, emulated_enumeration as emu, table_reads

WIDE = 4095
MASK = b"\x89\xf8\x25\xff\x00\x00\x00"  # mov eax, edi; and eax, 0xff
BYTE, WORD, DWORD = (at(b"\x0f\xb6\x80", TABLE), at(b"\x0f\xb7\x04\x45", TABLE), at(b"\x8b\x04\x85", TABLE))
# cmp edi, 0xff; ja +9; movzx eax, byte [rdi + TABLE]; jmp +2; xor eax, eax
GUARDED = b"\x81\xff\xff\x00\x00\x00\x77\x09" + at(b"\x0f\xb6\x87", TABLE) + b"\xeb\x02" + b"\x31\xc0"
ENTRIES = bytes((7 * i) % 200 for i in range(256))

CASES = {
    "masked byte table": (MASK + BYTE, 200, ENTRIES, SAFE),
    "masked byte table outside": (MASK + BYTE, 199, ENTRIES, BAD),
    "guarded byte table": (GUARDED, 200, ENTRIES, SAFE),
    "guarded byte table outside": (GUARDED, 199, ENTRIES, BAD),
    "masked word table": (MASK + WORD, 500, struct.pack("<256H", *((3 * i) % 500 for i in range(256))), SAFE),
    "masked dword table": (MASK + DWORD, 900, struct.pack("<256I", *((5 * i) % 900 for i in range(256))), SAFE),
    "masked dword table outside": (MASK + DWORD, 899, struct.pack("<256I", *((29 * i) % 900 for i in range(256))), BAD),
    # movzx eax, byte [rdi + TABLE]: 4,096 cells are more than the limit
    "table with too many cells": (at(b"\x0f\xb6\x87", TABLE), 200, bytes(4096), UNKNOWN),
    # and eax, 0x3ff on a table of 256 bytes at the end of its page: the other cells do not exist
    "cells that nobody has set": (b"\x89\xf8\x25\xff\x03\x00\x00" + at(b"\x0f\xb6\x80", TABLE + 0xF00), 200,
                                  bytes(0xF00) + ENTRIES, UNKNOWN),
}


@pytest.mark.parametrize("name", CASES)
def test_answer_and_agreement_with_the_emulated_checker(tmp_path, name):
    code, capacity, table, expected = CASES[name]
    query = build(tmp_path / "f.elf", code, capacity, maximum=WIDE, table=table)
    result = run(address_cases.symbolic_address_cases, query)
    assert result["status"] == expected
    concrete = run(emu.concrete_emulated, query)["status"]
    assert concrete == expected or UNKNOWN in (concrete, expected)


@pytest.mark.parametrize("name", ["masked byte table", "guarded byte table"])
def test_the_older_checker_gives_up_on_wide_inputs(tmp_path, name):
    code, capacity, table, _ = CASES[name]
    assert run(table_reads.symbolic_table_reads, build(tmp_path / "f.elf", code, capacity, maximum=WIDE, table=table))["status"] == UNKNOWN


def test_narrow_inputs_take_the_older_path(tmp_path, monkeypatch):
    def fail(*_):
        raise AssertionError("not for 1,024 inputs or fewer")
    monkeypatch.setattr(address_cases.AddressCaseChecker, "_read_cells", fail)
    query = build(tmp_path / "f.elf", MASK + BYTE, 200, maximum=1023, table=ENTRIES)
    result = run(address_cases.symbolic_address_cases, query)
    assert result["status"] == SAFE and result["table_reads"] >= 1


def test_random_tables_and_bounds(tmp_path):
    rng = random.Random(11)
    for i in range(12):
        bits = rng.choice((4, 6, 8))
        table = bytes(rng.randrange(rng.choice((2, 40, 256))) for _ in range(1 << bits))
        code = b"\x89\xf8\xc1\xe8" + bytes([rng.randrange(5)]) + b"\x25" + struct.pack("<I", (1 << bits) - 1) + BYTE  # shift, mask, read
        capacity = max(1, max(table) + rng.randrange(2))
        query = build(tmp_path / ("f%d.elf" % i), code, capacity, maximum=WIDE, table=table)
        symbolic, concrete = run(address_cases.symbolic_address_cases, query)["status"], run(emu.concrete_emulated, query)["status"]
        assert symbolic == concrete == (SAFE if max(table) < capacity else BAD)


def test_limits_match_a_full_list():
    import claripy

    checker = object.__new__(address_cases.AddressCaseChecker)
    checker.claripy = claripy
    symbol = claripy.BVS("input_rdi", 64, explicit_name=True)
    rng = random.Random(5)
    for _ in range(25):
        factor, mask, base = rng.randrange(1, 9), rng.randrange(1, 128), rng.choice((0x400000, 0, (1 << 64) - 40))
        address = base + factor * (symbol & mask)
        solver = claripy.Solver()
        solver.add(claripy.ULE(symbol, 4095))
        everything = sorted({(base + factor * (x & mask)) % (1 << 64) for x in range(4096)})
        state = type("S", (), {"solver": solver})()
        start = solver.eval(address, 1)[0]
        up, down = checker._limit(state, address, start, 1), checker._limit(state, address, start, -1)
        distances = [(a - start) % (1 << 64) for a in everything]
        assert up == max(d for d in distances if d < 1 << 63)
        assert down == max((-d) % (1 << 64) for d in distances if d == 0 or d >= 1 << 63)


def test_worker_answers_with_both_checkers(tmp_path):
    query = build(tmp_path / "f.elf", MASK + BYTE, 200, maximum=16383, table=ENTRIES)
    worker = address_cases.AddressCaseWorker()
    try:
        from dataclasses import asdict
        result = worker.run("1", asdict(query), ("symbolic_certificate", "concrete_enumeration"), 30)
    finally:
        worker.stop()
    assert result["status"] == SAFE and result["final"]["backend"] == "symbolic_certificate"
