"""Oráculo dos escores ótimos por enumeração, restrito a sequências pequenas."""

from collections.abc import Iterator
from itertools import product

from backend.algorithms.types import ScoringConfig

SMALL_SEQUENCES = tuple(
    tokens for length in range(5) for tokens in product(("A", "B"), repeat=length)
)
ORACLE_SCORINGS = (
    ScoringConfig(),
    ScoringConfig(match=1, mismatch=0, gap=-1),
    ScoringConfig(match=3, mismatch=-5, gap=-2),
    ScoringConfig(match=2, mismatch=-2, gap=-1),
)


def brute_force_global_score(
    seq_a: tuple[str, ...], seq_b: tuple[str, ...], scoring: ScoringConfig
) -> int:
    """Visita todos os caminhos completos, acumulando a pontuação por coluna."""
    n, m = len(seq_a), len(seq_b)

    def path_scores(i: int, j: int, score: int) -> Iterator[int]:
        if i == n and j == m:
            yield score
        if i < n and j < m:
            diagonal = scoring.match if seq_a[i] == seq_b[j] else scoring.mismatch
            yield from path_scores(i + 1, j + 1, score + diagonal)
        if i < n:
            yield from path_scores(i + 1, j, score + scoring.gap)
        if j < m:
            yield from path_scores(i, j + 1, score + scoring.gap)

    return max(path_scores(0, 0, 0))


def brute_force_local_score(
    seq_a: tuple[str, ...], seq_b: tuple[str, ...], scoring: ScoringConfig
) -> int:
    """Considera toda dupla de fatias não vazias e o alinhamento vazio (zero)."""
    # Uma fatia vazia contra outra não vazia só produz lacunas de escore negativo.
    scores = (
        brute_force_global_score(seq_a[i:end_a], seq_b[j:end_b], scoring)
        for i in range(len(seq_a))
        for end_a in range(i + 1, len(seq_a) + 1)
        for j in range(len(seq_b))
        for end_b in range(j + 1, len(seq_b) + 1)
    )
    return max(0, max(scores, default=0))
