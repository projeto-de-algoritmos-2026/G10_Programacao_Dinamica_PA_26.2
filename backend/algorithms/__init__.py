"""Núcleo de programação dinâmica do ThreatAlign."""

from backend.algorithms.needleman_wunsch import (
    align_global,
    align_global_with_trace,
    score_global,
)
from backend.algorithms.smith_waterman import align_local, align_local_with_trace, score_local
from backend.algorithms.types import (
    DEFAULT_SCORING,
    AlgorithmName,
    AlignmentColumn,
    AlignmentInterval,
    AlignmentResult,
    AlignmentStatus,
    AlignmentTrace,
    ColumnOperation,
    ScoringConfig,
    TracebackDirection,
    TracebackStep,
)

__all__ = [
    "AlgorithmName",
    "AlignmentColumn",
    "AlignmentInterval",
    "AlignmentResult",
    "AlignmentStatus",
    "AlignmentTrace",
    "ColumnOperation",
    "DEFAULT_SCORING",
    "ScoringConfig",
    "TracebackDirection",
    "TracebackStep",
    "align_global",
    "align_global_with_trace",
    "align_local",
    "align_local_with_trace",
    "score_global",
    "score_local",
]
