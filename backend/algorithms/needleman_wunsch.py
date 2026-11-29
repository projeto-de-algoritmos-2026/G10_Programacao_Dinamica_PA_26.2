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
    ScoringConfig,
)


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
