"""Verificações do experimento de penalidade afim da TA-17."""

import pytest

from backend.algorithms import ScoringConfig
from benchmarks.scoring_experiment import experiment_rows, score_affine


@pytest.mark.parametrize(
    "seq_a,seq_b,expected_global,expected_local",
    (
        ("A", "A", 10, 10),
        ("A", "AX", 6, 10),
        ("AB", "AXXB", 15, 15),
        ("ABC", "AXBYC", 22, 22),
        ("ABC", "", -6, 0),
        ("", "", 0, 0),
        ("A", "X", -8, 0),
    ),
)
def test_affine_scores_with_hand_calculated_gaps(
    seq_a: str, seq_b: str, expected_global: int, expected_local: int,
) -> None:
    scoring = ScoringConfig(10, -20, -2)
    for a, b in ((seq_a, seq_b), (seq_b, seq_a)):
        assert score_affine(a, b, scoring, gap_open=-4, gap_extend=-1, local=False) == expected_global
        assert score_affine(a, b, scoring, gap_open=-4, gap_extend=-1, local=True) == expected_local


def test_corpus_scores_agree_on_linear_penalty() -> None:
    rows = experiment_rows()
    corpus_scenarios = {row["scenario"] for row in rows} - {
        "four_contiguous_insertions", "four_dispersed_insertions",
    }
    assert len(corpus_scenarios) == 8
    for scenario in corpus_scenarios:
        assert {
            (row["algorithm"], row["normalization"]) for row in rows if row["scenario"] == scenario
        } == {
            (algorithm, mode)
            for algorithm in ("needleman_wunsch", "smith_waterman")
            for mode in ("literal", "operand_types", "opcode")
        }
    assert all(row["reference_score"] == row["rolling_score"] == row["affine_as_linear"] for row in rows)
