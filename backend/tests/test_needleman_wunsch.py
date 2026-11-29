"""Testes unitários e oráculo enumerativo para Needleman–Wunsch (TA-02)."""

from __future__ import annotations

import itertools
import json
from pathlib import Path

import pytest

from backend.algorithms import (
    AlignmentColumn,
    AlignmentInterval,
    AlignmentResult,
    ScoringConfig,
    align_global,
)

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "ta01-align.json"


def _recalculate_score(
    seq_a: list[str],
    seq_b: list[str],
    result: AlignmentResult,
    scoring: ScoringConfig,
) -> int:
    """Recalcula o escore diretamente a partir das colunas retornadas."""
    total = 0
    for col in result.columns:
        if col.operation == "gap":
            assert (col.a_index is None) != (col.b_index is None)
            total += scoring.gap
        elif col.operation == "match":
            assert col.a_index is not None and col.b_index is not None
            assert seq_a[col.a_index] == seq_b[col.b_index]
            total += scoring.match
        elif col.operation == "substitution":
            assert col.a_index is not None and col.b_index is not None
            assert seq_a[col.a_index] != seq_b[col.b_index]
            total += scoring.mismatch
        else:
            raise AssertionError(f"Operação inesperada: {col.operation}")
    return total


def _assert_global_invariants(
    seq_a: list[str],
    seq_b: list[str],
    result: AlignmentResult,
    scoring: ScoringConfig,
) -> None:
    """Valida todos os invariantes contratuais de um alinhamento global."""
    n = len(seq_a)
    m = len(seq_b)

    assert result.algorithm == "needleman_wunsch"
    assert result.status == "aligned"
    assert result.interval_a == AlignmentInterval(0, n)
    assert result.interval_b == AlignmentInterval(0, m)
    assert result.cells_evaluated == n * m
    assert result.cells_allocated == (n + 1) * (m + 1)

    a_indices = [col.a_index for col in result.columns if col.a_index is not None]
    b_indices = [col.b_index for col in result.columns if col.b_index is not None]
    assert a_indices == list(range(n))
    assert b_indices == list(range(m))
    assert _recalculate_score(seq_a, seq_b, result, scoring) == result.score


def _brute_force_global_score(
    seq_a: list[str],
    seq_b: list[str],
    scoring: ScoringConfig,
) -> int:
    """Oráculo independente por enumeração exaustiva de caminhos globais."""
    n = len(seq_a)
    m = len(seq_b)

    def enumerate_from(i: int, j: int) -> int:
        if i == n and j == m:
            return 0
        candidates: list[int] = []
        if i < n and j < m:
            sub = scoring.match if seq_a[i] == seq_b[j] else scoring.mismatch
            candidates.append(sub + enumerate_from(i + 1, j + 1))
        if i < n:
            candidates.append(scoring.gap + enumerate_from(i + 1, j))
        if j < m:
            candidates.append(scoring.gap + enumerate_from(i, j + 1))
        return max(candidates)

    return enumerate_from(0, 0)


def test_global_both_empty() -> None:
    scoring = ScoringConfig()
    result = align_global([], [], scoring)
    assert result.score == 0
    assert result.columns == ()
    _assert_global_invariants([], [], result, scoring)


def test_global_one_side_empty() -> None:
    scoring = ScoringConfig(match=2, mismatch=-1, gap=-2)

    res_a_empty = align_global([], ["MOV", "RET"], scoring)
    assert res_a_empty.score == -4
    assert res_a_empty.columns == (
        AlignmentColumn("gap", None, 0),
        AlignmentColumn("gap", None, 1),
    )
    _assert_global_invariants([], ["MOV", "RET"], res_a_empty, scoring)

    res_b_empty = align_global(["PUSH", "POP", "RET"], [], scoring)
    assert res_b_empty.score == -6
    assert res_b_empty.columns == (
        AlignmentColumn("gap", 0, None),
        AlignmentColumn("gap", 1, None),
        AlignmentColumn("gap", 2, None),
    )
    _assert_global_invariants(["PUSH", "POP", "RET"], [], res_b_empty, scoring)


def test_global_nop_insertion_matches_ta01_fixture() -> None:
    fixtures = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    case = next(item for item in fixtures if item["case"] == "global_with_insertion")
    expected = case["expected_response"]

    seq_a = [inst["token"] for inst in expected["inputs"]["a"]["instructions"]]
    seq_b = [inst["token"] for inst in expected["inputs"]["b"]["instructions"]]
    scoring = ScoringConfig(**expected["scoring"])

    result = align_global(seq_a, seq_b, scoring)
    _assert_global_invariants(seq_a, seq_b, result, scoring)

    assert result.score == expected["score"] == 10
    assert result.cells_evaluated == expected["algorithm_stats"]["cells_evaluated"] == 42
    assert result.cells_allocated == expected["algorithm_stats"]["cells_allocated"] == 56
    assert [
        {"operation": c.operation, "a_index": c.a_index, "b_index": c.b_index}
        for c in result.columns
    ] == expected["columns"]


def test_global_deletion_and_substitution() -> None:
    scoring = ScoringConfig(match=2, mismatch=-1, gap=-2)

    # Remoção: A tem NOP extra em relação a B
    seq_a = ["PUSH", "NOP", "RET"]
    seq_b = ["PUSH", "RET"]
    res_del = align_global(seq_a, seq_b, scoring)
    assert res_del.score == 2
    assert res_del.columns == (
        AlignmentColumn("match", 0, 0),
        AlignmentColumn("gap", 1, None),
        AlignmentColumn("match", 2, 1),
    )
    _assert_global_invariants(seq_a, seq_b, res_del, scoring)

    # Substituição: ADD -> SUB
    seq_a2 = ["MOV", "ADD", "RET"]
    seq_b2 = ["MOV", "SUB", "RET"]
    res_sub = align_global(seq_a2, seq_b2, scoring)
    assert res_sub.score == 3
    assert res_sub.columns == (
        AlignmentColumn("match", 0, 0),
        AlignmentColumn("substitution", 1, 1),
        AlignmentColumn("match", 2, 2),
    )
    _assert_global_invariants(seq_a2, seq_b2, res_sub, scoring)


def test_global_zero_and_negative_scores_remain_aligned() -> None:
    scoring = ScoringConfig(match=2, mismatch=-1, gap=-2)

    # Escore zero: match (+2) + gap (-2) = 0
    res_zero = align_global(["MOV"], ["MOV", "NOP"], scoring)
    assert res_zero.status == "aligned"
    assert res_zero.score == 0
    _assert_global_invariants(["MOV"], ["MOV", "NOP"], res_zero, scoring)

    # Escore negativo: duas substituições = -2
    res_neg = align_global(["MOV", "ADD"], ["NOP", "RET"], scoring)
    assert res_neg.status == "aligned"
    assert res_neg.score == -2
    _assert_global_invariants(["MOV", "ADD"], ["NOP", "RET"], res_neg, scoring)


def test_global_tie_breaking_diagonal_over_up_over_left() -> None:
    # 1) Diagonal vs Cima/Esquerda: com mismatch=-2, gap=-1, A=["X"], B=["Y"]
    #    diagonal: -2; cima+esquerda: -1 + -1 = -2.
    #    Desempate deve preferir diagonal (substitution).
    scoring_diag = ScoringConfig(match=2, mismatch=-2, gap=-1)
    res_diag = align_global(["X"], ["Y"], scoring_diag)
    assert res_diag.score == -2
    assert res_diag.columns == (AlignmentColumn("substitution", 0, 0),)
    _assert_global_invariants(["X"], ["Y"], res_diag, scoring_diag)

    # 2) Cima vs Esquerda em (2, 2):
    #    A=["X", "Y"], B=["Y", "X"], match=2, mismatch=-5, gap=-1.
    #    Ótimo é alinhar X ou Y com 2 gaps (escore 0):
    #    Em (2, 2): diag = D[1,1]-5 = -5; up = D[1,2]-1 = 0; left = D[2,1]-1 = 0.
    #    Empate entre cima e esquerda -> deve escolher cima (gap em B, a_index=1)
    #    no passo (2,2) -> (1,2).
    scoring_ul = ScoringConfig(match=2, mismatch=-5, gap=-1)
    res_ul = align_global(["X", "Y"], ["Y", "X"], scoring_ul)
    assert res_ul.score == 0
    assert res_ul.columns[-1] == AlignmentColumn("gap", 1, None)
    _assert_global_invariants(["X", "Y"], ["Y", "X"], res_ul, scoring_ul)


def test_global_double_gap_beats_expensive_substitution() -> None:
    scoring = ScoringConfig(match=2, mismatch=-5, gap=-2)
    res = align_global(["X"], ["Y"], scoring)
    assert res.score == -4
    assert len(res.columns) == 2
    assert all(col.operation == "gap" for col in res.columns)
    # Em (1,1): up = D[0,1]-2 = -4 e left = D[1,0]-2 = -4 -> cima primeiro no traceback,
    # logo na ordem final a última coluna é (0, None) e a primeira é (None, 0).
    assert res.columns == (
        AlignmentColumn("gap", None, 0),
        AlignmentColumn("gap", 0, None),
    )
    _assert_global_invariants(["X"], ["Y"], res, scoring)


def test_scoring_config_validation() -> None:
    with pytest.raises(ValueError):
        ScoringConfig(match=0, mismatch=-1, gap=-2)
    with pytest.raises(ValueError):
        ScoringConfig(match=101, mismatch=-1, gap=-2)
    with pytest.raises(ValueError):
        ScoringConfig(match=2, mismatch=1, gap=-2)
    with pytest.raises(ValueError):
        ScoringConfig(match=2, mismatch=-1, gap=0)
    with pytest.raises(ValueError):
        ScoringConfig(match=True, mismatch=-1, gap=-2)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "scoring",
    [
        ScoringConfig(match=2, mismatch=-1, gap=-2),
        ScoringConfig(match=1, mismatch=0, gap=-1),
        ScoringConfig(match=3, mismatch=-5, gap=-2),
        ScoringConfig(match=2, mismatch=-2, gap=-1),
    ],
)
def test_global_matches_enumerative_oracle_and_symmetry(scoring: ScoringConfig) -> None:
    alphabet = ("A", "B")
    sequences = [
        list(seq)
        for length in range(0, 4)
        for seq in itertools.product(alphabet, repeat=length)
    ]

    for seq_a in sequences:
        for seq_b in sequences:
            result = align_global(seq_a, seq_b, scoring)
            expected_score = _brute_force_global_score(seq_a, seq_b, scoring)
            assert result.score == expected_score
            _assert_global_invariants(seq_a, seq_b, result, scoring)

            # Simetria do escore ótimo ao inverter A e B
            swapped = align_global(seq_b, seq_a, scoring)
            assert swapped.score == result.score
