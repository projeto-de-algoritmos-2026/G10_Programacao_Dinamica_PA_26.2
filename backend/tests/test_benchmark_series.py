"""Testes das séries automatizadas no formato do benchmark P0 (TA-16)."""

from __future__ import annotations

from benchmarks import run_alignment


def test_p0_series_keeps_the_reference_scenarios() -> None:
    assert run_alignment.SERIES["p0"] is run_alignment.SCENARIOS


def test_scenario_names_are_unique_across_series() -> None:
    # O worker em subprocesso localiza o cenário somente pelo nome.
    names = [scenario.name for scenarios in run_alignment.SERIES.values() for scenario in scenarios]
    assert len(names) == len(set(names))
    assert set(run_alignment.scenarios_by_name()) == set(names)


def test_every_series_fits_the_service_cell_limit() -> None:
    from backend.analysis import DEFAULT_MAX_CELLS

    for scenarios in run_alignment.SERIES.values():
        assert scenarios
        assert all(scenario.cells <= DEFAULT_MAX_CELLS for scenario in scenarios)
