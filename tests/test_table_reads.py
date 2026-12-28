"""Checks of the exact table reads and of the report of their study. No angr project is loaded."""
import random

import pytest

from scripts import run_table_reads as study


# ---------------- exact reads

@pytest.fixture
def tools():
    claripy = pytest.importorskip("claripy")
    from src.selective_analysis.table_reads import TableReadChecker

    checker = object.__new__(TableReadChecker)
    checker.claripy, checker.table_reads, checker._addresses = claripy, 0, {}
    return claripy, checker


class State:
    """Memory with constant bytes, and path constraints on the input."""

    def __init__(self, claripy, memory, constraint=None):
        self.claripy, self.bytes, self.constraint = claripy, memory, constraint
        self.memory = self.solver = self
        self.inspect = type("Inspect", (), {})()

    def load(self, address, length, endness=None, inspect=True, disable_actions=False):
        assert inspect is False
        data = [self.bytes.get(address + i) for i in range(length)]
        if None in data:
            return self.claripy.BVS("unmapped", 8 * length)
        return self.claripy.BVV(int.from_bytes(bytes(data), "little"), 8 * length)

    def satisfiable(self, extra_constraints=()):
        solver = self.claripy.Solver()
        solver.add([c for c in (self.constraint, *extra_constraints) if c is not None])
        return solver.satisfiable()

    def read(self, checker, symbol, domain, address, length=1, condition=None):
        self.inspect.__dict__.update(mem_read_address=address, mem_read_length=length, mem_read_endness=None,
                                     mem_read_condition=condition, mem_read_expr=None)
        checker._read(self, symbol, domain)
        return self.inspect.mem_read_expr


def values(claripy, expression, symbol, domain):
    return [claripy.replace(expression, symbol, claripy.BVV(x, 64)).args[0] for x in domain]


def test_result_equals_the_table_for_every_input(tools):
    claripy, checker = tools
    rng = random.Random(3)
    symbol = claripy.BVS("input_rdi", 64, explicit_name=True)
    for length, distinct in ((1, 2), (1, 256), (2, 5), (4, 256), (8, 3)):
        pool = [rng.randrange(1 << (8 * length)) for _ in range(distinct)]
        table = [rng.choice(pool) for _ in range(256)]
        memory = {0x1000 + i * length + j: b for i, v in enumerate(table)
                  for j, b in enumerate(v.to_bytes(length, "little"))}
        checker._addresses.clear()
        result = State(claripy, memory).read(checker, symbol, range(256), 0x1000 + symbol * length, length)
        assert values(claripy, result, symbol, range(256)) == table


def test_a_large_domain_does_not_nest_deeply(tools):
    claripy, checker = tools
    symbol = claripy.BVS("input_rdi", 64, explicit_name=True)
    memory = {0x1000 + i: (7 * i) % 256 for i in range(1024)}
    result = State(claripy, memory).read(checker, symbol, range(1024), 0x1000 + symbol)
    assert result.depth < 20 and values(claripy, result, symbol, range(1024)) == [(7 * i) % 256 for i in range(1024)]


def test_unmapped_values_count_only_if_an_input_can_reach_the_read(tools):
    claripy, checker = tools
    symbol = claripy.BVS("input_rdi", 64, explicit_name=True)
    memory = {0x1000 + i: i + 1 for i in range(8)}
    domain = range(16)
    guarded = State(claripy, memory, claripy.ULT(symbol, 8))
    result = guarded.read(checker, symbol, domain, 0x1000 + symbol)
    assert values(claripy, result, symbol, range(8)) == list(range(1, 9))
    assert State(claripy, memory).read(checker, symbol, domain, 0x1000 + symbol) is None
    late = State(claripy, {0x1000 + i: i for i in range(8, 16)}, claripy.UGE(symbol, 8))
    assert values(claripy, late.read(checker, symbol, domain, 0x1000 + symbol), symbol, range(8, 16)) == list(range(8, 16))


def test_other_reads_are_left_alone(tools):
    claripy, checker = tools
    symbol, other = claripy.BVS("input_rdi", 64, explicit_name=True), claripy.BVS("reg_rax", 64)
    memory = {0x1000 + i: i % 256 for i in range(4096)}
    state = State(claripy, memory)
    assert state.read(checker, symbol, range(16), claripy.BVV(0x1000, 64)) is None
    assert state.read(checker, symbol, range(16), 0x1000 + symbol + (other & 1)) is None
    assert state.read(checker, symbol, range(16), 0x1000 + symbol, condition=symbol == 1) is None
    assert checker.table_reads == 0


# ---------------- report

def rows_for(name, case, group, values):
    return [{"set": name, "case": case, "group": group, "repetition": 0, "arm": arm, "status": "x",
             "charged_for_m2": seconds, "correct": correct, "decisive": correct is not None, "reason": "r"}
            for arm, (seconds, correct) in values.items()]


def sample(concrete=1.0, repaired=0.2):
    return [r for name in study.SETS for i in range(5)
            for r in rows_for(name, "c%d" % i, "g%d" % i, {"FE": (0.5, True), "FR": (repaired, True),
                                                           "CR": (concrete, True), "BINSEC": (0.05, True)})]


def test_rules_after_a_repair_that_works():
    rules = study.summarize(sample(), 3.0)["sets"]["main"]["rules"]
    assert rules["H1_equivalent_to_hindsight"] and rules["R_repair_faster_without_losing_verified"]
    assert rules["A_BINSEC_faster_without_losing_verified"] and not rules["H2_material_headroom"]


def test_rules_if_headroom_remains_or_the_repair_is_slower():
    summary = study.summarize(sample(concrete=0.1, repaired=0.6), 3.0)["sets"]["O0"]
    assert summary["rules"]["H2_material_headroom"] and summary["better_fixed_order"] == "CR"
    assert not summary["rules"]["R_repair_faster_without_losing_verified"]
    assert summary["contrasts"]["D_t(FR,OR)"]["estimate"] == pytest.approx(0.5)


def test_wrong_and_unconfirmed_decisions_block_their_rules():
    rows = sample()
    rows[1].update(correct=False)  # FR in the main set
    sets = study.summarize(rows, 3.0, [{"case": "c0", "arm": "BINSEC", "repetition": 0, "set": "O2"}])["sets"]
    assert not sets["main"]["rules"]["H1_equivalent_to_hindsight"]
    assert not sets["main"]["rules"]["R_repair_faster_without_losing_verified"]
    assert sets["O0"]["rules"]["H1_equivalent_to_hindsight"]
    assert not sets["O2"]["rules"]["A_BINSEC_faster_without_losing_verified"]


def test_incomplete_trials_are_an_error():
    with pytest.raises(ValueError):
        study.summarize(sample()[:-1], 3.0)


def test_development_check_compares_with_every_recorded_checker():
    old = [{"id": "a", "backend": "symbolic_certificate", "status": "unknown", "admitted": True},
           {"id": "a", "backend": "concrete_enumeration", "status": "violation", "admitted": True},
           {"id": "b", "backend": "concrete_enumeration", "status": "violation", "admitted": False}]
    new = [{"id": "a", "status": "excluded_within_scope", "admitted": True},
           {"id": "b", "status": "excluded_within_scope", "admitted": True}]
    bad, compared = study.disagreements(new, old)
    assert compared == 1 and bad[0]["old_backend"] == "concrete_enumeration"
