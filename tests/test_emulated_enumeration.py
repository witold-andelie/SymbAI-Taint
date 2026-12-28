"""Checks of the emulated concrete checker on small hand-made functions, and of the report of its study.

The functions are machine code in an ELF file that the test writes. Needs Unicorn; the comparison with the
frozen checker needs angr as well. In WSL: SYMBAI_UNICORN_PATH=<folder> python -m pytest tests/<this file>.
"""
import struct
import time

import pytest

pytest.importorskip("angr")
from src.selective_analysis import emulated_enumeration as emu

try:
    emu.load_unicorn()
except ImportError:
    pytest.skip("Unicorn is not available", allow_module_level=True)

from src.selective_analysis import finite_backends as fb
from src.selective_analysis.contracts import InputRange, Query, file_hash
from src.selective_analysis.early_stop import concrete_early_stop

BASE, TEXT, DATA, TABLE = 0x400000, 0x401000, 0x402000, 0x405000
STATIC = DATA + 0x800
WRITE = b"\xc6\x80" + struct.pack("<I", DATA) + b"\x41"  # mov byte ptr [rax + DATA], 0x41
SAFE, BAD, UNKNOWN = fb.PROVEN, "violation", "unknown"
NOP = b"\x90"
INDEX = b"\x89\xf8"  # mov eax, edi


def at(opcode, address):
    return opcode + struct.pack("<I", address)


def build(path, code, capacity, maximum=255, table=b"", tail=b"", table_at=TABLE, entry=0):
    """Text, one writable page pair and one read-only table, laid out like the queries of the studies."""
    text = code + WRITE + b"\xc3" + tail
    parts = [(BASE, 4, b"", 4096), (TEXT, 5, text, len(text)), (DATA, 6, b"", 0x1800), (table_at, 4, table or b"\0", len(table) or 1)]
    segments, payload, offset = [], bytearray(), 4096
    for address, flags, data, size in parts:
        segments.append(struct.pack("<IIQQQQQQ", 1, flags, 0 if address == BASE else offset, address, address,
                                    4096 if address == BASE else len(data), size, 4096))
        if address != BASE:
            payload += data + bytes(-len(data) % 4096)
            offset += len(data) + (-len(data)) % 4096
    header = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01" + bytes(9), 2, 62, 1, TEXT, 64, 0, 0, 64, 56,
                         len(segments), 0, 0, 0)
    path.write_bytes((header + b"".join(segments)).ljust(4096, b"\0") + payload)
    return Query("t", str(path), file_hash(path), TEXT - BASE + entry, TEXT - BASE + len(code), DATA - BASE, capacity,
                 (InputRange("rdi", 0, maximum),))


# name: (code before the write, capacity, options, expected answer, input that shows the violation)
CASES = {
    "identity is safe": (INDEX, 256, {}, SAFE, None),
    "identity leaves a smaller object": (INDEX, 100, {}, BAD, 100),
    "table entry": (at(b"\x0f\xb6\x87", TABLE), 200, {"table": bytes((7 * i) % 200 for i in range(256))}, SAFE, None),
    "table entry outside": (at(b"\x0f\xb6\x87", TABLE), 199, {"table": bytes((7 * i) % 200 for i in range(256))}, BAD, 57),
    "input is spilled and read back": (b"\x89\x7c\x24\xf0\x8b\x44\x24\xf0", 256, {}, SAFE, None),
    "uninitialized register": (b"\x89\xd8\x83\xe0\x0f", 16, {}, UNKNOWN, None),
    "uninitialized stack": (b"\x8b\x44\x24\xe0\x83\xe0\x0f", 16, {}, UNKNOWN, None),
    "uninitialized vector register": (b"\x66\x0f\x7e\xc0\x83\xe0\x0f", 16, {}, UNKNOWN, None),
    "uninitialized flag": (b"\x0f\x92\xc0\x0f\xb6\xc0", 2, {}, UNKNOWN, None),
    "branch on an uninitialized register": (b"\x31\xc0\x85\xdb\x74\x01\x90", 1, {}, UNKNOWN, None),
    "branch that only a positive value shows": (b"\x31\xc0\x83\xfb\x05\x7f\x01\x90", 1, {}, UNKNOWN, None),
    "uninitialized but irrelevant": (b"\x89\xd9\x31\xc0", 1, {}, SAFE, None),
    "static counter": (at(b"\x8b\x04\x25", STATIC) + at(b"\xff\x04\x25", STATIC), 1, {}, SAFE, None),
    "zero-initialized data": (at(b"\x8b\x04\x25", STATIC), 1, {}, SAFE, None),
    "unmapped read": (at(b"\x8b\x04\x25", 0x10000), 256, {}, UNKNOWN, None),
    "return before the write": (INDEX + b"\x83\xff\x05\x75\x01\xc3", 256, {}, UNKNOWN, None),
    "violation in spite of an early return": (INDEX + b"\x83\xff\x05\x75\x01\xc3", 100, {}, BAD, 100),
    "endless loop": (b"\xeb\xfe", 256, {}, UNKNOWN, None),
    "last admitted instruction": (NOP * 126 + INDEX, 256, {}, SAFE, None),
    "one instruction too many": (NOP * 127 + INDEX, 256, {}, UNKNOWN, None),
    "system call": (b"\x0f\x05" + INDEX, 256, {}, UNKNOWN, None),
    "jump into data": (b"\xe9" + struct.pack("<i", DATA - TEXT - 5), 256, {}, UNKNOWN, None),
    "trailing zeros of zero, bsf": (b"\x0f\xbc\xc7", 256, {}, UNKNOWN, None),
    "call and return": (b"\xe8" + struct.pack("<i", len(WRITE) + 1), 256, {"tail": INDEX + b"\xc3"}, SAFE, None),
}


def run(checker, query, seconds=60):
    return checker(query, time.monotonic() + seconds)


@pytest.mark.parametrize("name", CASES)
def test_answer_and_agreement_with_the_frozen_checker(tmp_path, name):
    code, capacity, options, expected, witness = CASES[name]
    query = build(tmp_path / "f.elf", code, capacity, **options)
    result, frozen = run(emu.concrete_emulated, query), run(concrete_early_stop, query)
    assert (result["status"], result["witness"]) == (expected, witness)
    assert (frozen["status"], frozen["witness"], frozen["inputs_run"], frozen["inputs_unresolved"]) == (
        result["status"], result["witness"], result["inputs_run"], result["inputs_unresolved"])


@pytest.mark.parametrize("code", [b"\x0f\xa2" + INDEX, b"\x0f\x31" + INDEX, b"\x64\x8b\x04\x25\x28\0\0\0"],
                         ids=["cpuid", "rdtsc", "thread local"])
def test_machine_dependent_code_is_not_decided(tmp_path, code):
    assert run(emu.concrete_emulated, build(tmp_path / "f.elf", code, 256))["status"] == UNKNOWN


def test_write_as_first_instruction_depends_on_an_uninitialized_register(tmp_path):
    assert run(emu.concrete_emulated, build(tmp_path / "f.elf", b"", 256))["status"] == UNKNOWN


def test_segments_that_share_a_page_are_not_decided(tmp_path):
    query = build(tmp_path / "f.elf", INDEX, 256, table_at=DATA + 0x1900)
    result = run(emu.concrete_emulated, query)
    assert result["status"] == UNKNOWN and result["unresolved_reasons"] == ["segments_share_a_page"]


def test_bytes_behind_a_segment_are_uninitialized_here_and_zero_in_angr(tmp_path):
    """The one known difference: the emulated checker is the more conservative one."""
    query = build(tmp_path / "f.elf", at(b"\x0f\xb6\x04\x25", TABLE + 4), 256, table=b"\1\2\3\4")
    assert run(emu.concrete_emulated, query)["status"] == UNKNOWN and run(concrete_early_stop, query)["status"] == SAFE


def test_every_input_starts_from_the_same_state(tmp_path):
    checker = emu.EmulatedFirstWrite(build(tmp_path / "f.elf", CASES["static counter"][0], 1))
    machine = checker.machines[0]
    before = {base: bytes(machine.uc.mem_read(base, len(data))) for base, data in machine.memory.items()}
    assert len({checker.observe(x)["address"] for x in range(256)}) == 1
    assert {base: bytes(machine.uc.mem_read(base, len(data))) for base, data in machine.memory.items()} == before
    # Without the restoration the second input would see the counter of the first.
    machine.restore = lambda: None
    machine.run(0)
    assert machine.run(1)[1] == machine.run(0)[1] - 1


def test_one_fill_alone_would_call_the_uninitialized_index_safe(tmp_path, monkeypatch):
    query = build(tmp_path / "f.elf", CASES["uninitialized register"][0], 16)
    monkeypatch.setattr(emu, "FILLS", emu.FILLS[:1])
    assert run(emu.concrete_emulated, query)["status"] == SAFE
    query = build(tmp_path / "g.elf", CASES["branch that only a positive value shows"][0], 1)
    monkeypatch.setattr(emu, "FILLS", (bytes(8), b"\xff" * 8))
    assert run(emu.concrete_emulated, query)["status"] == SAFE


def test_deadline(tmp_path):
    result = run(emu.concrete_emulated, build(tmp_path / "f.elf", INDEX, 256), seconds=0)
    assert result["status"] == UNKNOWN and result["route"] == "budget_expired"
