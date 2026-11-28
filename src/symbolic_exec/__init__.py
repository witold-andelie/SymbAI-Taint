"""
LEGACY: part of the original OPM taint pipeline (src/pipeline.py). It is not used by the
selective-analysis study in src/selective_analysis/ or by any Route B result; see
docs/README.md, "Legacy implementation records".

Type-Guided Symbolic Execution Module

Implements:
- TypedIR + TypeRecoveryOutput → PathPrioritization
- Type-Guided Symbolic Execution

From infra.txt:
    TypedIR + TypeRecoveryOutput → PathPrioritization → TypeGuidedSymbolicExecution
    TypeGuidedSymbolicExecution → SymbolicState + ExecutionPaths
"""

from .guided_executor import execute_guided, TypeGuidedExecutor
from .path_prioritizer import prioritize_paths, PathPrioritizer
from .heuristic_pruning import HeuristicPathPruner, AdaptivePathPruner, create_pruner, PruningStrategy
