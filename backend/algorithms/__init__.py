"""Núcleo de programação dinâmica do ThreatAlign."""

from backend.algorithms.needleman_wunsch import align_global
from backend.algorithms.smith_waterman import align_local
from backend.algorithms.types import (
    DEFAULT_SCORING,
    AlgorithmName,
    AlignmentColumn,
    AlignmentInterval,
    AlignmentResult,
    AlignmentStatus,
    ColumnOperation,
    ScoringConfig,
)

__all__ = [
    "AlgorithmName",
    "AlignmentColumn",
    "AlignmentInterval",
    "AlignmentResult",
    "AlignmentStatus",
    "ColumnOperation",
    "DEFAULT_SCORING",
    "ScoringConfig",
    "align_global",
    "align_local",
]
