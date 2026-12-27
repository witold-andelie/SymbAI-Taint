"""Concrete checker that stops at the first violating input, and a worker that uses it.

``finite_backends.concrete_enumeration`` runs every input before it answers, also when an early input
already leaves the object. This module holds the variant for the supplementary early-stop study
(``benchmarks/selective_analysis/route_b/early_stop_protocol.md``). The frozen modules
``finite_backends`` and ``v4_runner`` are not changed: ``EarlyStopWorker`` replaces the one function
inside its own child process, so orders, deadlines and charging are those of ``WarmWorker``.
"""
import time

from . import finite_backends as fb
from . import v4_runner


def concrete_early_stop(query, deadline, emit=fb._noop):
    """Execute the inputs in ascending order and answer at the first write outside the object.

    One observed write outside the object is a violation whatever the other inputs do. ``safe`` still
    needs every input of the domain to reach the write inside the object.
    """
    checker = fb.ConcreteFirstWrite(fb.BinaryChecker(query))
    (bounds,) = query.inputs
    unknown = observed = 0
    started = time.monotonic()
    emit("producer_started")
    try:
        for value in range(bounds.minimum, bounds.maximum + 1):
            try:
                observation = checker.observe(value, deadline, fb.MAX_STEPS)
            except fb.IncompleteExecution as error:
                emit("input_unresolved", input=value, reason=str(error))
                unknown += 1
                continue
            observed += 1
            emit("first_write_observed", **observation)
            if not observation["within_object"]:
                emit("producer_finished", status="violation", complete=False, paths_checked=observed,
                     producer_seconds=time.monotonic() - started)
                return {"status": "violation", "route": "early_stop",
                        "in_time": time.monotonic() < deadline, "witness": value,
                        "inputs_run": observed + unknown, "inputs_unresolved": unknown}
    except fb.BudgetExpired:
        return {"status": "unknown", "route": "budget_expired", "in_time": False}
    status = fb.PROVEN if observed and not unknown else "unknown"
    emit("producer_finished", status=status, complete=not unknown, paths_checked=observed,
         producer_seconds=time.monotonic() - started)
    return {"status": status, "route": "exact_enumeration" if status == fb.PROVEN else "concrete_incomplete",
            "in_time": time.monotonic() < deadline, "witness": None,
            "inputs_run": observed + unknown, "inputs_unresolved": unknown}


def _worker(connection):
    fb.concrete_enumeration = concrete_early_stop  # this child process only
    v4_runner._worker(connection)


class EarlyStopWorker(v4_runner.WarmWorker):
    def start(self):
        """As ``WarmWorker.start``, with the child that uses the early-stop checker."""
        started = time.monotonic()
        parent, child = self.context.Pipe()
        self.process = self.context.Process(target=_worker, args=(child,), daemon=True)
        self.process.start()
        self.connection = parent
        if not parent.poll(300) or parent.recv().get("event") != "ready":
            raise RuntimeError("Worker did not become ready")
        return time.monotonic() - started
