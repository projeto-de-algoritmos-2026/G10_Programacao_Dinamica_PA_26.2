"""Tipos imutáveis do núcleo de programação dinâmica do ThreatAlign."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

AlgorithmName = Literal["needleman_wunsch", "smith_waterman"]
AlignmentStatus = Literal["aligned", "no_positive_alignment"]
ColumnOperation = Literal["match", "substitution", "gap"]

MATCH_MIN = 1
MATCH_MAX = 100
MISMATCH_MIN = -100
MISMATCH_MAX = 0
GAP_MIN = -100
GAP_MAX = -1


def _is_strict_int(value: object) -> bool:
    """Aceita inteiros Python estritos, rejeitando booleanos."""
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass(frozen=True, slots=True)
class ScoringConfig:
    """Parâmetros de pontuação linear para alinhamento de sequências.

    Os limites seguem o contrato TA-01:
    - match: 1..100 (padrão 2)
    - mismatch: -100..0 (padrão -1)
    - gap: -100..-1 (padrão -2)
    """

    match: int = 2
    mismatch: int = -1
    gap: int = -2

    def __post_init__(self) -> None:
        if not _is_strict_int(self.match) or not (MATCH_MIN <= self.match <= MATCH_MAX):
            raise ValueError(
                f"scoring.match deve ser inteiro entre {MATCH_MIN} e {MATCH_MAX}."
            )
        if not _is_strict_int(self.mismatch) or not (
            MISMATCH_MIN <= self.mismatch <= MISMATCH_MAX
        ):
            raise ValueError(
                f"scoring.mismatch deve ser inteiro entre {MISMATCH_MIN} e {MISMATCH_MAX}."
            )
        if not _is_strict_int(self.gap) or not (GAP_MIN <= self.gap <= GAP_MAX):
            raise ValueError(
                f"scoring.gap deve ser inteiro entre {GAP_MIN} e {GAP_MAX}."
            )

    def substitution_score(self, token_a: str, token_b: str) -> int:
        """Retorna a pontuação da coluna diagonal entre dois tokens."""
        return self.match if token_a == token_b else self.mismatch


DEFAULT_SCORING = ScoringConfig()


@dataclass(frozen=True, slots=True)
class AlignmentColumn:
    """Uma coluna do alinhamento reconstruído pelo traceback."""

    operation: ColumnOperation
    a_index: int | None
    b_index: int | None


@dataclass(frozen=True, slots=True)
class AlignmentInterval:
    """Intervalo semiaberto [start, end) consumido em um dos recortes."""

    start: int
    end: int


@dataclass(frozen=True, slots=True)
class AlignmentResult:
    """Resultado completo devolvido pelo núcleo de programação dinâmica."""

    algorithm: AlgorithmName
    status: AlignmentStatus
    score: int
    columns: tuple[AlignmentColumn, ...]
    interval_a: AlignmentInterval | None
    interval_b: AlignmentInterval | None
    cells_evaluated: int
    cells_allocated: int
