"""Testes das séries automatizadas no formato do benchmark P0 (TA-16)."""

from __future__ import annotations

import pytest

from benchmarks import run_alignment


def test_p0_series_keeps_the_reference_scenarios() -> None:
    assert run_alignment.SERIES["p0"] is run_alignment.SCENARIOS


def test_scenario_names_are_unique_across_series() -> None:
    # O worker em subprocesso localiza o cenário somente pelo nome.
    series = run_alignment.SERIES | run_alignment.CORE_ONLY_SERIES
    names = [scenario.name for scenarios in series.values() for scenario in scenarios]
    assert len(names) == len(set(names))
    assert set(run_alignment.scenarios_by_name()) == set(names)


def test_every_series_fits_the_service_cell_limit() -> None:
    from backend.analysis import DEFAULT_MAX_CELLS

    for scenarios in run_alignment.SERIES.values():
        assert scenarios
        assert all(scenario.cells <= DEFAULT_MAX_CELLS for scenario in scenarios)
    for scenarios in run_alignment.CORE_ONLY_SERIES.values():
        assert scenarios
        assert all(scenario.cells > DEFAULT_MAX_CELLS for scenario in scenarios)


@pytest.mark.parametrize("algorithm", run_alignment.ALGORITHMS)
@pytest.mark.parametrize("n,m", ((3, 100), (100, 3), (0, 100), (100, 0)))
def test_benchmark_compares_rolling_scores_and_counts_rows(algorithm: str, n: int, m: int) -> None:
    scenario = run_alignment.Scenario("test", n, m)
    reference = run_alignment.measure(scenario, algorithm, "time", 1, 5)
    rolling = run_alignment.measure(scenario, algorithm, "time", 1, 5, "rolling")
    assert reference["score"] == rolling["score"]
    assert reference["cells_allocated"] == (n + 1) * (m + 1)
    assert rolling["cells_allocated"] == (8 if n and m else 0)
    assert len(rolling["warmup_ns"]) == 1
    assert len(rolling["elapsed_ns"]) == 5
