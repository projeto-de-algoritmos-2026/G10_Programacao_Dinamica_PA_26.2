"""Testes do Laboratório Visual: matriz DP, traceback passo a passo e orçamento próprio (TA-12)."""

from __future__ import annotations

import json
import math
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.algorithms import (
    ScoringConfig,
    align_global,
    align_global_with_trace,
    align_local,
    align_local_with_trace,
)
from backend.analysis import ComparisonLimits, VisualLabLimits
from backend.analysis import service as service_module
from backend.api import create_app

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "ta12-visual-lab.json"
ALGORITHMS = ("needleman_wunsch", "smith_waterman")


@pytest.fixture()
def client() -> TestClient:
    return TestClient(create_app())


def _opcode_request(a: list[str], b: list[str], algorithm: str = "needleman_wunsch") -> dict:
    return {
        "a": {"format": "json", "content": a},
        "b": {"format": "json", "content": b},
        "algorithm": algorithm,
        "normalization": "opcode",
    }


def test_ta12_fixtures_match_core_and_api_trace(client: TestClient) -> None:
    fixtures = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    for case in fixtures:
        req = case["request"]
        resp_trace = client.post("/align/trace", json=req)
        assert resp_trace.status_code == 200, case["case"]
        body = resp_trace.json()

        # Deve coincidir com a execução real do endpoint /align
        resp_align = client.post("/align", json=req)
        assert resp_align.status_code == 200, case["case"]
        align_body = resp_align.json()

        for key in (
            "contract_version",
            "algorithm_version",
            "normalization_version",
            "algorithm",
            "normalization",
            "scoring",
            "status",
            "score",
            "inputs",
            "columns",
            "intervals",
            "metrics",
        ):
            assert body[key] == align_body[key], f"{case['case']} divergiu em {key}"

        stats = body["algorithm_stats"]
        assert stats["cells_evaluated"] == align_body["algorithm_stats"]["cells_evaluated"]
        assert stats["cells_allocated"] == align_body["algorithm_stats"]["cells_allocated"]
        assert math.isfinite(stats["elapsed_ms"]) and stats["elapsed_ms"] >= 0.0

        lab = body["visual_lab"]
        assert body["status"] == case["expected_status"]
        assert body["score"] == case["expected_score"]
        assert body["intervals"] == case["expected_intervals"]
        assert lab["matrix"] == case["expected_matrix"]
        assert lab["start_cell"] == case["expected_start_cell"]
        assert lab["stop_cell"] == case["expected_stop_cell"]
        assert lab["traceback_steps"] == case["expected_traceback_steps"]

        # Reverter os passos do traceback deve reconstruir exatamente columns[]
        steps = lab["traceback_steps"]
        reconstructed = [
            {
                "operation": step["operation"],
                "a_index": step["a_index"],
                "b_index": step["b_index"],
            }
            for step in reversed(steps)
        ]
        assert reconstructed == body["columns"]
        assert sum(step["delta"] for step in steps) == body["score"]

        for step in steps:
            col = body["columns"][step["column_index"]]
            assert col["operation"] == step["operation"]
            assert col["a_index"] == step["a_index"]
            assert col["b_index"] == step["b_index"]
            assert step["cell_score"] - step["prev_score"] == step["delta"]


def test_global_vs_local_contrast_on_same_input(client: TestClient) -> None:
    base = {
        "a": {"format": "text", "content": "PUSH RBP\nADD EAX, 5\nRET"},
        "b": {"format": "text", "content": "NOP\nADD EBX, 9\nMOV ECX, 1"},
        "normalization": "opcode",
    }
    resp_global = client.post("/align/trace", json={**base, "algorithm": "needleman_wunsch"})
    resp_local = client.post("/align/trace", json={**base, "algorithm": "smith_waterman"})

    assert resp_global.status_code == resp_local.status_code == 200
    g = resp_global.json()
    l = resp_local.json()

    # Bordas negativas no global versus bordas zeradas no local
    assert g["visual_lab"]["matrix"][0] == [0, -2, -4, -6]
    assert l["visual_lab"]["matrix"][0] == [0, 0, 0, 0]

    # Global começa no canto (n, m) e termina em (0, 0); local começa no máximo (2, 2) e para em célula zero (1, 1)
    assert g["visual_lab"]["start_cell"] == {"i": 3, "j": 3}
    assert g["visual_lab"]["stop_cell"] == {"i": 0, "j": 0}
    assert l["visual_lab"]["start_cell"] == {"i": 2, "j": 2}
    assert l["visual_lab"]["stop_cell"] == {"i": 1, "j": 1}

    assert g["score"] == 0 and l["score"] == 2
    assert len(g["visual_lab"]["traceback_steps"]) == 3
    assert len(l["visual_lab"]["traceback_steps"]) == 1
    assert g["intervals"] != l["intervals"]


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_trace_matches_core_on_edge_and_tie_break_cases(algorithm: str) -> None:
    cases = [
        ([], [], ScoringConfig()),
        (["NOP", "RET"], [], ScoringConfig()),
        ([], ["PUSH", "POP"], ScoringConfig()),
        (["A", "B", "A"], ["B", "A", "B"], ScoringConfig(match=2, mismatch=-1, gap=-2)),
        (["A", "B"], ["B", "A"], ScoringConfig(match=2, mismatch=-5, gap=-2)),
        (["A", "A", "B"], ["A", "B", "A"], ScoringConfig(match=3, mismatch=0, gap=-1)),
    ]
    for seq_a, seq_b, scoring in cases:
        if algorithm == "needleman_wunsch":
            direct = align_global(seq_a, seq_b, scoring)
            trace = align_global_with_trace(seq_a, seq_b, scoring)
        else:
            direct = align_local(seq_a, seq_b, scoring)
            trace = align_local_with_trace(seq_a, seq_b, scoring)

        assert trace.result == direct
        assert len(trace.matrix) == len(seq_a) + 1
        assert all(len(row) == len(seq_b) + 1 for row in trace.matrix)

        if direct.status == "no_positive_alignment":
            assert trace.start_cell is None
            assert trace.stop_cell is None
            assert trace.path_cells == ()
            assert trace.traceback_steps == ()
        else:
            assert trace.start_cell is not None
            assert trace.stop_cell is not None
            assert trace.path_cells[0] == trace.start_cell
            assert trace.path_cells[-1] == trace.stop_cell
            assert len(trace.path_cells) == len(trace.traceback_steps) + 1
            reconstructed = tuple(
                (s.operation, s.a_index, s.b_index) for s in reversed(trace.traceback_steps)
            )
            expected = tuple((c.operation, c.a_index, c.b_index) for c in direct.columns)
            assert reconstructed == expected
            assert sum(s.delta for s in trace.traceback_steps) == direct.score


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_visual_lab_budget_accepts_boundary_and_rejects_before_allocation(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    algorithm: str,
) -> None:
    # Fronteira padrão: 16 x 16 instruções = 17 x 17 = 289 células alocadas
    ok = client.post("/align/trace", json=_opcode_request(["NOP"] * 16, ["NOP"] * 16, algorithm))
    assert ok.status_code == 200
    lab = ok.json()["visual_lab"]
    assert lab["rows"] == 17
    assert lab["cols"] == 17
    assert lab["limits"] == {"max_instructions_per_side": 16, "max_cells": 289}

    # Acima da fronteira: deve recusar ANTES de normalizar ou executar o núcleo
    def must_not_run(*args, **kwargs):
        pytest.fail("O orçamento do laboratório visual deve ser aplicado antes da normalização e do núcleo.")

    with monkeypatch.context() as guard:
        guard.setattr(service_module, "normalize_sequence", must_not_run)
        guard.setattr(service_module, "align_global_with_trace", must_not_run)
        guard.setattr(service_module, "align_local_with_trace", must_not_run)
        err_resp = client.post(
            "/align/trace",
            json=_opcode_request(["NOP"] * 17, ["NOP"] * 2, algorithm),
        )

    assert err_resp.status_code == 422
    err = err_resp.json()["error"]
    assert err["code"] == "visual_lab_limit_exceeded"
    assert err["details"]["n"] == 17
    assert err["details"]["m"] == 2
    assert err["details"]["max_instructions_per_side"] == 16
    assert err["details"]["max_cells"] == 289

    # Recuperação imediata após recusa
    recovery = client.post("/align/trace", json=_opcode_request(["NOP"], ["NOP"], algorithm))
    assert recovery.status_code == 200


def test_configured_visual_lab_budget_overrides_default() -> None:
    client = TestClient(
        create_app(visual_limits=VisualLabLimits(max_instructions_per_side=4, max_cells=16))
    )
    ok = client.post("/align/trace", json=_opcode_request(["NOP"] * 3, ["NOP"] * 3))
    assert ok.status_code == 200
    assert ok.json()["visual_lab"]["limits"] == {
        "max_instructions_per_side": 4,
        "max_cells": 16,
    }

    # 4 x 4 instruções exige 25 células (> 16) mesmo com cada lado <= 4
    too_many_cells = client.post("/align/trace", json=_opcode_request(["NOP"] * 4, ["NOP"] * 4))
    assert too_many_cells.status_code == 422
    err = too_many_cells.json()["error"]
    assert err["code"] == "visual_lab_limit_exceeded"
    assert err["details"]["requested_cells"] == 25
    assert err["details"]["max_cells"] == 16


def test_visual_lab_endpoint_transport_and_admission_controls() -> None:
    app = create_app()
    client = TestClient(app)

    r415 = client.post("/align/trace", content=b"{}", headers={"Content-Type": "text/plain"})
    assert r415.status_code == 415
    assert r415.json()["error"]["code"] == "unsupported_media_type"

    r400 = client.post(
        "/align/trace",
        content=b"{broken",
        headers={"Content-Type": "application/json"},
    )
    assert r400.status_code == 400
    assert r400.json()["error"]["code"] == "invalid_json"

    assert app.state.admission_lock.acquire(blocking=False)
    try:
        r503 = client.post("/align/trace", json=_opcode_request(["NOP"], ["NOP"]))
        assert r503.status_code == 503
        assert r503.json()["error"]["code"] == "comparison_busy"
    finally:
        app.state.admission_lock.release()

    r200 = client.post("/align/trace", json=_opcode_request(["NOP"], ["NOP"]))
    assert r200.status_code == 200
    assert r200.json()["visual_lab"]["matrix"] == [[0, -2], [-2, 2]]



@pytest.mark.parametrize(
    ("limits", "code"),
    [
        (ComparisonLimits(max_instructions=1), "instruction_count_limit_exceeded"),
        (ComparisonLimits(max_cells=4), "cell_limit_exceeded"),
        (ComparisonLimits(max_instruction_bytes=2), "instruction_size_limit_exceeded"),
    ],
)
def test_trace_applies_application_quotas_like_align(
    limits: ComparisonLimits, code: str
) -> None:
    client = TestClient(create_app(limits=limits))
    request = _opcode_request(["NOP", "RET"], ["NOP"])

    align = client.post("/align", json=request)
    trace = client.post("/align/trace", json=request)

    assert align.status_code == trace.status_code == 422
    assert align.json()["error"]["code"] == code
    assert trace.json() == align.json()
