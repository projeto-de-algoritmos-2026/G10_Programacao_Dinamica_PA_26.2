"""Testes de integração do serviço e da API HTTP POST /align (TA-05)."""

from __future__ import annotations

import asyncio
import importlib
import json
import math
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.types import Message, Scope

from backend.analysis import ComparisonLimits
from backend.analysis import service as service_module
from backend.api import create_app

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "ta01-align.json"
ALGORITHMS = ("needleman_wunsch", "smith_waterman")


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


@pytest.mark.parametrize("algorithm", ALGORITHMS)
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


@pytest.mark.parametrize("algorithm", ALGORITHMS)
@pytest.mark.parametrize("normalization", ["literal", "operand_types", "opcode"])
def test_text_and_json_produce_the_same_alignment(
    client: TestClient, algorithm: str, normalization: str
) -> None:
    a = ["PUSH RBP", "ADD EAX, 5", "RET"]
    b = ["PUSH RBP", "NOP", "ADD EAX, 5", "RET"]
    payload = _opcode_request(a, b, algorithm)
    payload["normalization"] = normalization
    json_response = client.post("/align", json=payload)
    payload["a"] = {"format": "text", "content": "\n".join(a)}
    payload["b"] = {"format": "text", "content": "\n".join(b)}
    text_response = client.post("/align", json=payload)

    assert json_response.status_code == text_response.status_code == 200
    encoded, pasted = json_response.json(), text_response.json()
    for field in ("status", "score", "columns", "intervals", "metrics"):
        assert encoded[field] == pasted[field]


def _opcode_request(a: list[str], b: list[str], algorithm: str = "needleman_wunsch") -> dict:
    return {
        "a": {"format": "json", "content": a},
        "b": {"format": "json", "content": b},
        "algorithm": algorithm,
        "normalization": "opcode",
    }


@pytest.mark.parametrize("algorithm", ALGORITHMS)
@pytest.mark.parametrize(
    ("n", "m", "cells"),
    [(498, 500, 249_999), (499, 499, 250_000), (1999, 124, 250_000), (124, 1999, 250_000)],
)
def test_default_cell_limit_accepts_its_boundary(
    client: TestClient, algorithm: str, n: int, m: int, cells: int
) -> None:
    response = client.post("/align", json=_opcode_request(["NOP"] * n, ["NOP"] * m, algorithm))
    assert response.status_code == 200
    stats = response.json()["algorithm_stats"]
    assert stats["cells_allocated"] == cells
    assert stats["cells_evaluated"] == n * m


@pytest.mark.parametrize("algorithm", ALGORITHMS)
@pytest.mark.parametrize(
    ("n", "m", "cells"),
    [(128, 1937, 250_002), (500, 499, 250_500), (2000, 124, 250_125), (124, 2000, 250_125)],
)
def test_default_cell_limit_rejects_before_allocation_and_recovers(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, algorithm: str, n: int, m: int, cells: int
) -> None:
    def must_not_run(*args, **kwargs):
        pytest.fail("A cota de células deve ser aplicada antes da normalização e do núcleo.")

    with monkeypatch.context() as guard:
        guard.setattr(service_module, "normalize_sequence", must_not_run)
        guard.setattr(service_module, "align_global", must_not_run)
        guard.setattr(service_module, "align_local", must_not_run)
        err_resp = client.post(
            "/align", json=_opcode_request(["NOP"] * n, ["NOP"] * m, algorithm)
        )
    assert err_resp.status_code == 422
    err = err_resp.json()["error"]
    assert err["code"] == "cell_limit_exceeded"
    assert err["details"] == {"requested": cells, "limit": 250_000, "n": n, "m": m}
    recovery = client.post("/align", json=_opcode_request(["NOP"], ["NOP"], algorithm))
    assert recovery.status_code == 200


def test_configured_cell_limit_takes_precedence() -> None:
    client = TestClient(create_app(limits=ComparisonLimits(max_cells=16)))
    ok = client.post("/align", json=_opcode_request(["NOP"] * 3, ["NOP"] * 3))
    assert ok.status_code == 200
    assert ok.json()["algorithm_stats"]["cells_allocated"] == 16

    error = client.post("/align", json=_opcode_request(["NOP"] * 4, ["NOP"] * 3))
    assert error.status_code == 422
    assert error.json()["error"]["details"] == {"requested": 20, "limit": 16, "n": 4, "m": 3}


def test_default_body_limit_is_inclusive(client: TestClient) -> None:
    body = json.dumps(_opcode_request([], [])).encode("utf-8").ljust(262_144)
    headers = {"Content-Type": "application/json"}
    ok = client.post("/align", content=body, headers=headers)
    assert ok.status_code == 200

    # Um byte torna o JSON inválido e excede a cota. O primeiro erro deve ser 413.
    error = client.post("/align", content=body + b"x", headers=headers)
    assert error.request.headers["content-length"] == "262145"
    assert error.status_code == 413
    assert error.json()["error"]["code"] == "body_limit_exceeded"
    assert error.json()["error"]["details"] == {"limit": 262_144}


def test_default_body_limit_counts_multiple_asgi_messages() -> None:
    app = create_app()
    body = json.dumps(_opcode_request([], [])).encode("utf-8").ljust(262_144)
    first, second = body[:131_072], body[131_072:]

    async def post(final_chunk: bytes) -> list[Message]:
        scope: Scope = {
            "type": "http",
            "http_version": "1.1",
            "scheme": "http",
            "method": "POST",
            "path": "/align",
            "query_string": b"",
            "headers": [(b"content-type", b"application/json")],
        }
        messages = iter((
            {"type": "http.request", "body": first, "more_body": True},
            {"type": "http.request", "body": final_chunk, "more_body": False},
        ))
        response: list[Message] = []

        async def receive() -> Message:
            return next(messages)

        async def send(message: Message) -> None:
            response.append(message)

        await app(scope, receive, send)
        return response

    ok = asyncio.run(post(second))
    assert ok[0]["status"] == 200

    # Cada mensagem cabe na cota, mas a soma excede o teto por um byte.
    error = asyncio.run(post(second + b"x"))
    assert error[0]["status"] == 413
    payload = json.loads(error[1]["body"])["error"]
    assert payload["code"] == "body_limit_exceeded"
    assert payload["details"] == {"limit": 262_144}


def test_default_instruction_count_limit_is_inclusive(client: TestClient) -> None:
    ok = client.post("/align", json=_opcode_request(["NOP"] * 2_000, []))
    assert ok.status_code == 200
    assert ok.json()["inputs"]["a"]["length"] == 2_000

    error = client.post("/align", json=_opcode_request(["NOP"] * 2_001, []))
    assert error.status_code == 422
    assert error.json()["error"]["code"] == "instruction_count_limit_exceeded"
    assert error.json()["error"]["details"] == {"requested": 2_001, "limit": 2_000}


def test_default_instruction_size_limit_counts_utf8_bytes(client: TestClient) -> None:
    instruction = "NOP ; " + "é" * 125
    assert len(instruction.encode("utf-8")) == 256
    ok = client.post("/align", json=_opcode_request([], [instruction]))
    assert ok.status_code == 200
    assert ok.json()["inputs"]["b"]["instructions"][0]["original"] == instruction

    error = client.post("/align", json=_opcode_request([], [instruction + "x"]))
    assert error.status_code == 422
    err = error.json()["error"]
    assert err["code"] == "instruction_size_limit_exceeded"
    assert err["field"] == "b.content"
    assert err["source_position"] == {"element_index": 0}
    assert err["details"] == {"requested": 257, "limit": 256}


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
