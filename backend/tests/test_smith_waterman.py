"""Testes unitários e oráculo enumerativo para Smith–Waterman (TA-03)."""

from __future__ import annotations

from collections.abc import Sequence
import json
from pathlib import Path

import pytest

from backend.algorithms import (
    AlignmentColumn,
    AlignmentInterval,
    AlignmentResult,
    ScoringConfig,
    align_local,
    score_local,
)
from backend.tests.oracle import ORACLE_SCORINGS, SMALL_SEQUENCES, brute_force_local_score

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "ta01-align.json"


def _recalculate_score(
    seq_a: Sequence[str],
    seq_b: Sequence[str],
    result: AlignmentResult,
    scoring: ScoringConfig,
) -> int:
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


def _assert_local_invariants(
    seq_a: Sequence[str],
    seq_b: Sequence[str],
    result: AlignmentResult,
    scoring: ScoringConfig,
) -> None:
    n = len(seq_a)
    m = len(seq_b)
    assert result.algorithm == "smith_waterman"
    assert result.cells_evaluated == n * m
    assert result.cells_allocated == (n + 1) * (m + 1)

    if result.status == "no_positive_alignment":
        assert result.score == 0
        assert result.columns == ()
        assert result.interval_a is None
        assert result.interval_b is None
        return

    assert result.status == "aligned"
    assert result.score > 0
    assert result.interval_a is not None
    assert result.interval_b is not None
    assert 0 <= result.interval_a.start < result.interval_a.end <= n
    assert 0 <= result.interval_b.start < result.interval_b.end <= m

    a_indices = [col.a_index for col in result.columns if col.a_index is not None]
    b_indices = [col.b_index for col in result.columns if col.b_index is not None]
    assert a_indices == list(range(result.interval_a.start, result.interval_a.end))
    assert b_indices == list(range(result.interval_b.start, result.interval_b.end))
    assert _recalculate_score(seq_a, seq_b, result, scoring) == result.score

def test_local_empty_inputs() -> None:
    scoring = ScoringConfig()
    for seq_a, seq_b in [([], []), ([], ["MOV"]), (["MOV", "RET"], [])]:
        res = align_local(seq_a, seq_b, scoring)
        assert res.status == "no_positive_alignment"
        assert res.score == 0
        _assert_local_invariants(seq_a, seq_b, res, scoring)


def test_local_without_positive_alignment_matches_ta01_fixture() -> None:
    fixtures = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    case = next(
        item for item in fixtures if item["case"] == "local_without_positive_alignment"
    )
    expected = case["expected_response"]

    seq_a = [inst["token"] for inst in expected["inputs"]["a"]["instructions"]]
    seq_b = [inst["token"] for inst in expected["inputs"]["b"]["instructions"]]
    scoring = ScoringConfig(**expected["scoring"])

    res = align_local(seq_a, seq_b, scoring)
    _assert_local_invariants(seq_a, seq_b, res, scoring)
    assert res.status == expected["status"] == "no_positive_alignment"
    assert res.score == expected["score"] == 0
    assert res.columns == ()
    assert res.interval_a is None
    assert res.interval_b is None
    assert res.cells_evaluated == expected["algorithm_stats"]["cells_evaluated"] == 1
    assert res.cells_allocated == expected["algorithm_stats"]["cells_allocated"] == 4


def test_local_single_internal_match_rf04_example() -> None:
    # Exemplo RF-04: [PUSH, ADD, RET] vs [NOP, ADD, MOV]
    seq_a = ["PUSH", "ADD", "RET"]
    seq_b = ["NOP", "ADD", "MOV"]
    scoring = ScoringConfig(match=2, mismatch=-1, gap=-2)

    res = align_local(seq_a, seq_b, scoring)
    _assert_local_invariants(seq_a, seq_b, res, scoring)
    assert res.score == 2
    assert res.interval_a == AlignmentInterval(1, 2)
    assert res.interval_b == AlignmentInterval(1, 2)
    assert res.columns == (AlignmentColumn("match", 1, 1),)


def test_local_internal_region_with_gap_and_flanks() -> None:
    seq_a = ["XOR", "MOV", "ADD", "CMP", "RET"]
    seq_b = ["NOP", "NOP", "MOV", "SUB", "ADD", "CMP", "HLT"]
    scoring = ScoringConfig(match=3, mismatch=-2, gap=-2)

    # Melhor trecho local: A[1..4) = [MOV, ADD, CMP] vs B[2..6) = [MOV, SUB, ADD, CMP]
    # Escore: MOV(+3) + gap(-2) + ADD(+3) + CMP(+3) = 7
    res = align_local(seq_a, seq_b, scoring)
    _assert_local_invariants(seq_a, seq_b, res, scoring)
    assert res.score == 7
    assert res.interval_a == AlignmentInterval(1, 4)
    assert res.interval_b == AlignmentInterval(2, 6)
    assert res.columns == (
        AlignmentColumn("match", 1, 2),
        AlignmentColumn("gap", None, 3),
        AlignmentColumn("match", 2, 4),
        AlignmentColumn("match", 3, 5),
    )


def test_local_tie_between_maxima_picks_first_in_row_major_order() -> None:
    # Dois máximos empatados com escore 2:
    # (1, 2) com "A" e (2, 1) com "B". Ordem de linhas escolhe (1, 2).
    seq_a = ["A", "B"]
    seq_b = ["B", "A"]
    scoring = ScoringConfig(match=2, mismatch=-2, gap=-2)

    res = align_local(seq_a, seq_b, scoring)
    _assert_local_invariants(seq_a, seq_b, res, scoring)
    assert res.score == 2
    assert res.interval_a == AlignmentInterval(0, 1)
    assert res.interval_b == AlignmentInterval(1, 2)
    assert res.columns == (AlignmentColumn("match", 0, 1),)

    # Empate na mesma linha: (1, 1) e (1, 3) -> escolhe (1, 1) (menor coluna)
    seq_a2 = ["MOV"]
    seq_b2 = ["MOV", "NOP", "MOV"]
    res2 = align_local(seq_a2, seq_b2, scoring)
    _assert_local_invariants(seq_a2, seq_b2, res2, scoring)
    assert res2.interval_a == AlignmentInterval(0, 1)
    assert res2.interval_b == AlignmentInterval(0, 1)


def test_local_traceback_stops_at_zero_cell() -> None:
    # Com match=2, mismatch=-2, gap=-2:
    # A=["X", "Y", "Z"], B=["X", "W", "Z"]
    # H[1,1]=2, H[2,2]=max(0, 2-2, 0, 0)=0, H[3,3]=max(0, 0+2, ...)=2.
    # Primeiro máximo é (1,1) com escore 2.
    # Agora se colocarmos um trecho mais longo após o zero:
    # A=["X", "Y", "Z", "K"], B=["X", "W", "Z", "K"] -> máximo em (4,4)=4,
    # traceback deve parar em H[2,2]=0 e retornar apenas [Z, K] (intervalos [2,4)).
    seq_a = ["X", "Y", "Z", "K"]
    seq_b = ["X", "W", "Z", "K"]
    scoring = ScoringConfig(match=2, mismatch=-2, gap=-2)

    res = align_local(seq_a, seq_b, scoring)
    _assert_local_invariants(seq_a, seq_b, res, scoring)
    assert res.score == 4
    assert res.interval_a == AlignmentInterval(2, 4)
    assert res.interval_b == AlignmentInterval(2, 4)
    assert res.columns == (
        AlignmentColumn("match", 2, 2),
        AlignmentColumn("match", 3, 3),
    )


@pytest.mark.parametrize(
    ("seq_a", "seq_b", "columns"),
    [
        (
            "ABA",
            "ABBA",
            (
                AlignmentColumn("match", 0, 0),
                AlignmentColumn("gap", None, 1),
                AlignmentColumn("match", 1, 2),
                AlignmentColumn("match", 2, 3),
            ),
        ),
        (
            "ABBA",
            "ABA",
            (
                AlignmentColumn("match", 0, 0),
                AlignmentColumn("gap", 1, None),
                AlignmentColumn("match", 2, 1),
                AlignmentColumn("match", 3, 2),
            ),
        ),
        (
            "ABAB",
            "BAAB",
            (
                AlignmentColumn("match", 0, 1),
                AlignmentColumn("gap", 1, None),
                AlignmentColumn("match", 2, 2),
                AlignmentColumn("match", 3, 3),
            ),
        ),
    ],
    ids=["diagonal-over-left", "diagonal-over-up", "up-over-left"],
)
def test_local_traceback_breaks_predecessor_ties(
    seq_a: str, seq_b: str, columns: tuple[AlignmentColumn, ...]
) -> None:
    scoring = ScoringConfig(match=2, mismatch=-2, gap=-1)
    result = align_local(seq_a, seq_b, scoring)
    _assert_local_invariants(seq_a, seq_b, result, scoring)
    assert result.score == 5
    assert result.columns == columns


@pytest.mark.parametrize("scoring", (*ORACLE_SCORINGS, ScoringConfig(100, -100, -100)))
def test_local_matches_enumerative_oracle_and_symmetry(scoring: ScoringConfig) -> None:
    for seq_a in SMALL_SEQUENCES:
        for seq_b in SMALL_SEQUENCES:
            result = align_local(seq_a, seq_b, scoring)
            expected_score = brute_force_local_score(seq_a, seq_b, scoring)
            assert result.score == expected_score, (seq_a, seq_b)
            assert score_local(seq_a, seq_b, scoring) == expected_score, (seq_a, seq_b)
            _assert_local_invariants(seq_a, seq_b, result, scoring)

            swapped = align_local(seq_b, seq_a, scoring)
            assert swapped.score == result.score, (seq_a, seq_b)
