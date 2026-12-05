"""Alinhamento global iterativo de Needleman–Wunsch em Python puro.

Implementação própria para a disciplina Projeto de Algoritmos (FGA0124),
seguindo a formulação de maximização com penalidade linear por lacuna e
desempate determinístico na ordem: diagonal, cima e esquerda.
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


def _fill_global_matrix(
    seq_a: Sequence[str],
    seq_b: Sequence[str],
    cfg: ScoringConfig,
) -> list[list[int]]:
    n = len(seq_a)
    m = len(seq_b)
    gap = cfg.gap
    match = cfg.match
    mismatch = cfg.mismatch

    # Alocação explícita da matriz (n + 1) x (m + 1) com condições de borda:
    # D[i][0] = i * gap e D[0][j] = j * gap (lacunas terminais penalizadas).
    dp: list[list[int]] = [[0] * (m + 1) for _ in range(n + 1)]
    for i in range(1, n + 1):
        dp[i][0] = i * gap
    for j in range(1, m + 1):
        dp[0][j] = j * gap

    # Preenchimento iterativo em ordem de linhas: cada célula depende apenas
    # de (i-1, j-1), (i-1, j) e (i, j-1), já computadas.
    for i in range(1, n + 1):
        tok_a = seq_a[i - 1]
        row = dp[i]
        prev_row = dp[i - 1]
        for j in range(1, m + 1):
            sub = match if tok_a == seq_b[j - 1] else mismatch
            diag = prev_row[j - 1] + sub
            up = prev_row[j] + gap
            left = row[j - 1] + gap

            best = diag
            if up > best:
                best = up
            if left > best:
                best = left
            row[j] = best

    return dp


def score_global(
    seq_a: Sequence[str],
    seq_b: Sequence[str],
    scoring: ScoringConfig | None = None,
) -> int:
    """Calcula o escore global em O(nm) tempo e O(min(n, m) + 1) memória auxiliar."""
    cfg = DEFAULT_SCORING if scoring is None else scoring
    if len(seq_a) < len(seq_b):
        seq_a, seq_b = seq_b, seq_a
    if not seq_b:
        return len(seq_a) * cfg.gap

    width = len(seq_b) + 1
    gap, match, mismatch = cfg.gap, cfg.match, cfg.mismatch
    previous = [j * gap for j in range(width)]
    current = [0] * width
    for i, token_a in enumerate(seq_a, start=1):
        current[0] = i * gap
        for j, token_b in enumerate(seq_b, start=1):
            substitution = match if token_a == token_b else mismatch
            best = previous[j - 1] + substitution
            up = previous[j] + gap
            left = current[j - 1] + gap
            if up > best:
                best = up
            if left > best:
                best = left
            current[j] = best
        previous, current = current, previous
    return previous[-1]


def align_global(
    seq_a: Sequence[str],
    seq_b: Sequence[str],
    scoring: ScoringConfig | None = None,
) -> AlignmentResult:
    """Executa Needleman–Wunsch iterativo com matriz completa e traceback.

    Args:
        seq_a: Sequência ordenada de tokens do recorte A (comprimento n).
        seq_b: Sequência ordenada de tokens do recorte B (comprimento m).
        scoring: Parâmetros de pontuação; usa (+2, -1, -2) quando omitido.

    Returns:
        AlignmentResult com escore ótimo D[n][m], colunas em ordem de exibição,
        intervalos completos [0, n) e [0, m) e contagens de células.
    """
    cfg = DEFAULT_SCORING if scoring is None else scoring
    n = len(seq_a)
    m = len(seq_b)
    gap = cfg.gap
    match = cfg.match
    mismatch = cfg.mismatch

    dp = _fill_global_matrix(seq_a, seq_b, cfg)

    # Traceback determinístico de (n, m) até (0, 0).
    # Ordem de desempate contratada: diagonal -> cima -> esquerda.
    columns_rev: list[AlignmentColumn] = []
    i = n
    j = m
    while i > 0 or j > 0:
        if i > 0 and j > 0:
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
        elif i > 0:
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
        algorithm="needleman_wunsch",
        status="aligned",
        score=dp[n][m],
        columns=tuple(columns_rev),
        interval_a=AlignmentInterval(start=0, end=n),
        interval_b=AlignmentInterval(start=0, end=m),
        cells_evaluated=n * m,
        cells_allocated=(n + 1) * (m + 1),
    )


def align_global_with_trace(
    seq_a: Sequence[str],
    seq_b: Sequence[str],
    scoring: ScoringConfig | None = None,
) -> AlignmentTrace:
    """Executa Needleman–Wunsch retornando também a matriz DP e os passos do traceback."""
    cfg = DEFAULT_SCORING if scoring is None else scoring
    n = len(seq_a)
    m = len(seq_b)
    gap = cfg.gap
    match = cfg.match
    mismatch = cfg.mismatch

    dp = _fill_global_matrix(seq_a, seq_b, cfg)

    columns_rev: list[AlignmentColumn] = []
    steps: list[TracebackStep] = []
    path_cells: list[tuple[int, int]] = [(n, m)]
    i = n
    j = m
    step_num = 0

    while i > 0 or j > 0:
        from_cell = (i, j)
        current = dp[i][j]
        direction: TracebackDirection
        if i > 0 and j > 0:
            is_match = seq_a[i - 1] == seq_b[j - 1]
            sub = match if is_match else mismatch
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
        elif i > 0:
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
        algorithm="needleman_wunsch",
        status="aligned",
        score=dp[n][m],
        columns=tuple(columns_rev),
        interval_a=AlignmentInterval(start=0, end=n),
        interval_b=AlignmentInterval(start=0, end=m),
        cells_evaluated=n * m,
        cells_allocated=(n + 1) * (m + 1),
    )

    return AlignmentTrace(
        result=result,
        matrix=tuple(tuple(row) for row in dp),
        start_cell=(n, m),
        stop_cell=(0, 0),
        path_cells=tuple(path_cells),
        traceback_steps=tuple(steps),
    )
