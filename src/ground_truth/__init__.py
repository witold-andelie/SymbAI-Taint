"""
LEGACY: part of the original OPM taint pipeline (src/pipeline.py). It is not used by the
selective-analysis study in src/selective_analysis/ or by any Route B result; see
docs/README.md, "Legacy implementation records".

Ground Truth Extraction Module

Implements: SourceCode → GroundTruthExtraction → GroundTruth
From infra.txt: "Ground Truth Extraction"

This module handles:
1. Extracting expected source/sink functions from source code
2. Extracting variable types from source code
3. Identifying expected defective paths
4. Validating ground truth against binary analysis results
"""

from .extractor import extract_ground_truth, extract_from_source
from .validator import validate_ground_truth, compute_accuracy
