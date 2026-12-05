"""Alinhamento local iterativo de Smith–Waterman em Python puro.

Implementação própria para a disciplina Projeto de Algoritmos (FGA0124),
com reset para zero, escolha da primeira célula máxima em ordem de linhas
e traceback determinístico (diagonal, cima, esquerda) até célula zero.
"""

from __future__ import annotations

from collections.abc import Sequence

from backend.algorithms.types import (
    DEFAULT_SCORING,
    AlignmentColumn,
    AlignmentInterval,
    AlignmentResult,
    AlignmentTrace,
    ScoringConfig,
    TracebackDirection,
    TracebackStep,
)


def _fill_local_matrix(
    seq_a: Sequence[str],
    seq_b: Sequence[str],
    cfg: ScoringConfig,
) -> tuple[list[list[int]], int, int, int]:
    n = len(seq_a)
    m = len(seq_b)
    gap = cfg.gap
    match = cfg.match
    mismatch = cfg.mismatch

    # Matriz (n + 1) x (m + 1) com primeira linha e primeira coluna zeradas.
    dp: list[list[int]] = [[0] * (m + 1) for _ in range(n + 1)]

    max_score = 0
    max_i = 0
    max_j = 0

    # Preenchimento em ordem de linhas. O uso estrito de '>' garante a
    # primeira célula máxima em ordem lexicográfica (linha, depois coluna).
    for i in range(1, n + 1):
        tok_a = seq_a[i - 1]
        row = dp[i]
        prev_row = dp[i - 1]
        for j in range(1, m + 1):
            sub = match if tok_a == seq_b[j - 1] else mismatch
            diag = prev_row[j - 1] + sub
            up = prev_row[j] + gap
            left = row[j - 1] + gap

            best = 0
            if diag > best:
                best = diag
            if up > best:
                best = up
            if left > best:
                best = left
            row[j] = best

            if best > max_score:
                max_score = best
                max_i = i
                max_j = j

    return dp, max_score, max_i, max_j


def score_local(
    seq_a: Sequence[str],
    seq_b: Sequence[str],
    scoring: ScoringConfig | None = None,
) -> int:
    """Calcula o escore local em O(nm) tempo e O(min(n, m) + 1) memória auxiliar."""
    cfg = DEFAULT_SCORING if scoring is None else scoring
    if len(seq_a) < len(seq_b):
        seq_a, seq_b = seq_b, seq_a
    if not seq_b:
        return 0

    width = len(seq_b) + 1
    gap, match, mismatch = cfg.gap, cfg.match, cfg.mismatch
    previous = [0] * width
    current = [0] * width
    max_score = 0
    for token_a in seq_a:
        for j, token_b in enumerate(seq_b, start=1):
            substitution = match if token_a == token_b else mismatch
            diag = previous[j - 1] + substitution
            up = previous[j] + gap
            left = current[j - 1] + gap
            best = 0
            if diag > best:
                best = diag
            if up > best:
                best = up
            if left > best:
                best = left
            current[j] = best
            if best > max_score:
                max_score = best
        previous, current = current, previous
    return max_score


def align_local(
    seq_a: Sequence[str],
    seq_b: Sequence[str],
    scoring: ScoringConfig | None = None,
) -> AlignmentResult:
    """Executa Smith–Waterman iterativo com matriz completa e traceback.

    Args:
        seq_a: Sequência ordenada de tokens do recorte A (comprimento n).
        seq_b: Sequência ordenada de tokens do recorte B (comprimento m).
        scoring: Parâmetros de pontuação; usa (+2, -1, -2) quando omitido.

    Returns:
        AlignmentResult com escore ótimo local, status ``aligned`` ou
        ``no_positive_alignment``, colunas, intervalos semiabertos [start, end)
        (ou None quando não há alinhamento positivo) e contagens de células.
    """
    cfg = DEFAULT_SCORING if scoring is None else scoring
    n = len(seq_a)
    m = len(seq_b)
    gap = cfg.gap
    match = cfg.match
    mismatch = cfg.mismatch

    dp, max_score, max_i, max_j = _fill_local_matrix(seq_a, seq_b, cfg)

    if max_score == 0:
        return AlignmentResult(
            algorithm="smith_waterman",
            status="no_positive_alignment",
            score=0,
            columns=(),
            interval_a=None,
            interval_b=None,
            cells_evaluated=n * m,
            cells_allocated=(n + 1) * (m + 1),
        )

    # Traceback a partir de (max_i, max_j) até encontrar uma célula zero,
    # encerrando antes de emitir coluna a partir de célula zero.
    # Ordem de desempate contratada: diagonal -> cima -> esquerda.
    columns_rev: list[AlignmentColumn] = []
    i = max_i
    j = max_j
    while i > 0 and j > 0 and dp[i][j] > 0:
        is_match = seq_a[i - 1] == seq_b[j - 1]
        sub = match if is_match else mismatch
        current = dp[i][j]

        if current == dp[i - 1][j - 1] + sub:
            columns_rev.append(
                AlignmentColumn(
                    operation="match" if is_match else "substitution",
                    a_index=i - 1,
                    b_index=j - 1,
                )
            )
            i -= 1
            j -= 1
        elif current == dp[i - 1][j] + gap:
            columns_rev.append(
                AlignmentColumn(
                    operation="gap",
                    a_index=i - 1,
                    b_index=None,
                )
            )
            i -= 1
        else:
            columns_rev.append(
                AlignmentColumn(
                    operation="gap",
                    a_index=None,
                    b_index=j - 1,
                )
            )
            j -= 1

    columns_rev.reverse()

    return AlignmentResult(
        algorithm="smith_waterman",
        status="aligned",
        score=max_score,
        columns=tuple(columns_rev),
        interval_a=AlignmentInterval(start=i, end=max_i),
        interval_b=AlignmentInterval(start=j, end=max_j),
        cells_evaluated=n * m,
        cells_allocated=(n + 1) * (m + 1),
    )


def align_local_with_trace(
    seq_a: Sequence[str],
    seq_b: Sequence[str],
    scoring: ScoringConfig | None = None,
) -> AlignmentTrace:
    """Executa Smith–Waterman retornando também a matriz DP e os passos do traceback."""
    cfg = DEFAULT_SCORING if scoring is None else scoring
    n = len(seq_a)
    m = len(seq_b)
    gap = cfg.gap
    match = cfg.match
    mismatch = cfg.mismatch

    dp, max_score, max_i, max_j = _fill_local_matrix(seq_a, seq_b, cfg)
    matrix_tuple = tuple(tuple(row) for row in dp)

    if max_score == 0:
        result = AlignmentResult(
            algorithm="smith_waterman",
            status="no_positive_alignment",
            score=0,
            columns=(),
            interval_a=None,
            interval_b=None,
            cells_evaluated=n * m,
            cells_allocated=(n + 1) * (m + 1),
        )
        return AlignmentTrace(
            result=result,
            matrix=matrix_tuple,
            start_cell=None,
            stop_cell=None,
            path_cells=(),
            traceback_steps=(),
        )

    columns_rev: list[AlignmentColumn] = []
    steps: list[TracebackStep] = []
    path_cells: list[tuple[int, int]] = [(max_i, max_j)]
    i = max_i
    j = max_j
    step_num = 0

    while i > 0 and j > 0 and dp[i][j] > 0:
        from_cell = (i, j)
        current = dp[i][j]
        is_match = seq_a[i - 1] == seq_b[j - 1]
        sub = match if is_match else mismatch
        direction: TracebackDirection

        if current == dp[i - 1][j - 1] + sub:
            direction = "diagonal"
            col = AlignmentColumn(
                operation="match" if is_match else "substitution",
                a_index=i - 1,
                b_index=j - 1,
            )
            delta = sub
            i -= 1
            j -= 1
        elif current == dp[i - 1][j] + gap:
            direction = "up"
            col = AlignmentColumn(operation="gap", a_index=i - 1, b_index=None)
            delta = gap
            i -= 1
        else:
            direction = "left"
            col = AlignmentColumn(operation="gap", a_index=None, b_index=j - 1)
            delta = gap
            j -= 1

        step_num += 1
        to_cell = (i, j)
        path_cells.append(to_cell)
        columns_rev.append(col)
        steps.append(
            TracebackStep(
                step=step_num,
                from_cell=from_cell,
                to_cell=to_cell,
                direction=direction,
                operation=col.operation,
                a_index=col.a_index,
                b_index=col.b_index,
                cell_score=current,
                prev_score=dp[i][j],
                delta=delta,
            )
        )

    columns_rev.reverse()
    result = AlignmentResult(
        algorithm="smith_waterman",
        status="aligned",
        score=max_score,
        columns=tuple(columns_rev),
        interval_a=AlignmentInterval(start=i, end=max_i),
        interval_b=AlignmentInterval(start=j, end=max_j),
        cells_evaluated=n * m,
        cells_allocated=(n + 1) * (m + 1),
    )

    return AlignmentTrace(
        result=result,
        matrix=matrix_tuple,
        start_cell=(max_i, max_j),
        stop_cell=(i, j),
        path_cells=tuple(path_cells),
        traceback_steps=tuple(steps),
    )
