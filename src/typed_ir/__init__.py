"""
LEGACY: part of the original OPM taint pipeline (src/pipeline.py). It is not used by the
selective-analysis study in src/selective_analysis/ or by any Route B result; see
docs/README.md, "Legacy implementation records".

Typed IR Module

Implements: VEX IR + CFG + DFG + TypeRecoveryOutput → TypeMetadataInjection → TypedIR
From infra.txt: "Type Metadata Injection"

This module handles:
1. Injecting type metadata into IR
2. Creating type-augmented intermediate representation
3. Linking type information to variables
"""

from .type_injector import inject_type_metadata, TypedIR
from .ir_types import IRType, IRVariable, IRFunction
