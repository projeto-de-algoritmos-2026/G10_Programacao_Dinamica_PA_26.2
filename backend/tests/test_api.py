"""Testes de integração do serviço e da API HTTP POST /align (TA-05)."""

from __future__ import annotations

import importlib
import json
import math
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.analysis import ComparisonLimits
from backend.analysis import service as service_module
from backend.api import create_app

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "ta01-align.json"


@pytest.fixture()
def client() -> TestClient:
    return TestClient(create_app())


def test_ta01_fixtures_end_to_end(client: TestClient) -> None:
    fixtures = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    for case in fixtures:
        resp = client.post("/align", json=case["request"])
        assert resp.status_code == case["expected_http_status"], case["case"]
        body = resp.json()

        if case["expected_http_status"] == 200:
            stats = body["algorithm_stats"]
            elapsed = stats.pop("elapsed_ms")
            assert isinstance(elapsed, (int, float))
            assert math.isfinite(elapsed) and elapsed >= 0.0
            assert body == case["expected_response"], case["case"]
        else:
            assert body == case["expected_response"], case["case"]


@pytest.mark.parametrize("algorithm", ["needleman_wunsch", "smith_waterman"])
@pytest.mark.parametrize("normalization", ["literal", "operand_types", "opcode"])
@pytest.mark.parametrize(
    ("fmt_a", "fmt_b"),
    [("text", "text"), ("json", "json"), ("text", "json"), ("json", "text")],
)
def test_matrix_of_algorithms_normalizations_and_formats(
    client: TestClient,
    algorithm: str,
    normalization: str,
    fmt_a: str,
    fmt_b: str,
) -> None:
    lines_a = ["PUSH RBP", "MOV EAX, 10", "ADD EAX, 5", "RET"]
    lines_b = ["PUSH RBP", "MOV EBX, 20", "ADD EAX, 5", "RET"]

    content_a = "\n".join(lines_a) if fmt_a == "text" else lines_a
    content_b = "\n".join(lines_b) if fmt_b == "text" else lines_b

    resp = client.post(
        "/align",
        json={
            "a": {"format": fmt_a, "content": content_a},
            "b": {"format": fmt_b, "content": content_b},
            "algorithm": algorithm,
            "normalization": normalization,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["algorithm"] == algorithm
    assert data["normalization"] == normalization
    assert data["status"] == "aligned"
    assert data["metrics"]["matches"] + data["metrics"]["substitutions"] + data["metrics"]["gaps"] == len(data["columns"])

    # Em operand_types e opcode, MOV EAX, 10 e MOV EBX, 20 coincidem -> 4 matches
    if normalization in ("operand_types", "opcode"):
        assert data["score"] == 8
        assert data["metrics"]["matches"] == 4
        assert data["metrics"]["identity"] == 1.0
    else:
        assert data["metrics"]["substitutions"] == 1


def test_cell_limit_boundary_accepted_and_exceeded_before_allocation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Limite pequeno configurável para testar a fronteira exata e pré-alocação
    app = create_app(limits=ComparisonLimits(max_cells=16))  # 3x3 -> (3+1)*(3+1)=16 aceito; 4x3 -> 20 recusado
    client = TestClient(app)

    ok_resp = client.post(
        "/align",
        json={
            "a": {"format": "json", "content": ["NOP", "NOP", "NOP"]},
            "b": {"format": "json", "content": ["NOP", "NOP", "NOP"]},
            "algorithm": "needleman_wunsch",
            "normalization": "opcode",
        },
    )
    assert ok_resp.status_code == 200
    assert ok_resp.json()["algorithm_stats"]["cells_allocated"] == 16

    # Garante que o núcleo NÃO é chamado quando o teto é excedido
    def _must_not_run(*args, **kwargs):
        raise AssertionError("O núcleo não deve ser invocado acima do teto de células.")

    monkeypatch.setattr(service_module, "align_global", _must_not_run)
    monkeypatch.setattr(service_module, "align_local", _must_not_run)

    err_resp = client.post(
        "/align",
        json={
            "a": {"format": "json", "content": ["NOP", "NOP", "NOP", "NOP"]},
            "b": {"format": "json", "content": ["NOP", "NOP", "NOP"]},
            "algorithm": "needleman_wunsch",
            "normalization": "opcode",
        },
    )
    assert err_resp.status_code == 422
    err = err_resp.json()["error"]
    assert err["code"] == "cell_limit_exceeded"
    assert err["details"] == {"requested": 20, "limit": 16, "n": 4, "m": 3}


def test_transport_and_validation_errors(client: TestClient) -> None:
    # 415 Unsupported Media Type
    r415 = client.post(
        "/align",
        content=b"{}",
        headers={"Content-Type": "text/plain"},
    )
    assert r415.status_code == 415
    assert r415.json()["error"]["code"] == "unsupported_media_type"

    # 400 Invalid JSON
    r400 = client.post(
        "/align",
        content=b"{malformed",
        headers={"Content-Type": "application/json"},
    )
    assert r400.status_code == 400
    assert r400.json()["error"]["code"] == "invalid_json"

    # 400 Invalid UTF-8
    r400_utf8 = client.post(
        "/align",
        content=b"\xff\xfe",
        headers={"Content-Type": "application/json"},
    )
    assert r400_utf8.status_code == 400
    assert r400_utf8.json()["error"]["code"] == "invalid_json"

    # 413 Body limit exceeded
    small_client = TestClient(create_app(max_body_bytes=64))
    r413 = small_client.post(
        "/align",
        content=b'{"a": "' + (b"x" * 100) + b'"}',
        headers={"Content-Type": "application/json"},
    )
    assert r413.status_code == 413
    assert r413.json()["error"]["code"] == "body_limit_exceeded"
    assert r413.json()["error"]["details"] == {"limit": 64}

    # 422 Campo desconhecido no envelope
    r422_unknown = client.post(
        "/align",
        json={
            "a": {"format": "text", "content": ""},
            "b": {"format": "text", "content": ""},
            "algorithm": "needleman_wunsch",
            "normalization": "opcode",
            "extra_field": 123,
        },
    )
    assert r422_unknown.status_code == 422
    assert r422_unknown.json()["error"]["code"] == "invalid_request"
    assert r422_unknown.json()["error"]["field"] == "extra_field"

    # 422 Scoring inválido (incompleto e fora da faixa)
    r422_scoring = client.post(
        "/align",
        json={
            "a": {"format": "text", "content": ""},
            "b": {"format": "text", "content": ""},
            "algorithm": "needleman_wunsch",
            "normalization": "opcode",
            "scoring": {"match": 2, "mismatch": -1, "gap": 0},
        },
    )
    assert r422_scoring.status_code == 422
    assert r422_scoring.json()["error"]["code"] == "invalid_scoring"
    assert r422_scoring.json()["error"]["field"] == "scoring.gap"


def test_admission_control_503_and_recovery() -> None:
    app = create_app()
    client = TestClient(app)

    # Simula uma comparação já em execução segurando a trava de admissão
    assert app.state.admission_lock.acquire(blocking=False)
    try:
        r503 = client.post(
            "/align",
            json={
                "a": {"format": "text", "content": "NOP"},
                "b": {"format": "text", "content": "NOP"},
                "algorithm": "needleman_wunsch",
                "normalization": "opcode",
            },
        )
        assert r503.status_code == 503
        assert r503.json()["error"]["code"] == "comparison_busy"
    finally:
        app.state.admission_lock.release()

    # Recuperação imediata após liberação da trava
    r200 = client.post(
        "/align",
        json={
            "a": {"format": "text", "content": "NOP"},
            "b": {"format": "text", "content": "NOP"},
            "algorithm": "needleman_wunsch",
            "normalization": "opcode",
        },
    )
    assert r200.status_code == 200
    assert r200.json()["score"] == 2


def test_internal_error_hides_internal_details(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = create_app()
    client = TestClient(app)

    def _boom(*args, **kwargs):
        raise RuntimeError("segredo interno")

    api_module = importlib.import_module("backend.api.app")
    monkeypatch.setattr(api_module, "compare_sequences", _boom)

    resp = client.post(
        "/align",
        json={
            "a": {"format": "text", "content": "NOP"},
            "b": {"format": "text", "content": "NOP"},
            "algorithm": "needleman_wunsch",
            "normalization": "opcode",
        },
    )
    assert resp.status_code == 500
    err = resp.json()["error"]
    assert err["code"] == "internal_error"
    assert "segredo interno" not in err["message"]
    assert err["details"] == {}


def test_runs_without_elf_dependencies() -> None:
    assert "lief" not in sys.modules
    assert "capstone" not in sys.modules
