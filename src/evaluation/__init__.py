"""
LEGACY: part of the original OPM taint pipeline (src/pipeline.py). It is not used by the
selective-analysis study in src/selective_analysis/ or by any Route B result; see
docs/README.md, "Legacy implementation records".

Evaluation Module

Implements:
- TaintTrace + GroundTruth → Evaluation → EvaluationMetrics
- TaintTrace + EvaluationMetrics → ReportGeneration → Report

From infra.txt:
    "Evaluation and Comparison"
    "Report Generation"
"""

from .metrics import compute_metrics, EvaluationMetrics
from .reporter import generate_report, AnalysisReport
