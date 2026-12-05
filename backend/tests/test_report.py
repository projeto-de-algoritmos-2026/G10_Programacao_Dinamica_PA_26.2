"""Testes do relatório JSON exportável e reprodução determinística (TA-13)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.analysis import (
    REPORT_SCHEMA_ID,
    REPORT_SCHEMA_VERSION,
    export_comparison_report,
    render_report_markdown,
    replay_comparison_report,
)
from backend.api import create_app

TA01_FIXTURE_PATH = Path(__file__).parent / "fixtures" / "ta01-align.json"


@pytest.fixture()
def client() -> TestClient:
    return TestClient(create_app())


def _sample_requests() -> list[tuple[str, dict]]:
    ta01 = json.loads(TA01_FIXTURE_PATH.read_text(encoding="utf-8"))
    cases = [
        (item["case"], item["request"])
        for item in ta01
        if item["expected_http_status"] == 200
    ]
    cases.append(
        (
            "local_add_with_comments_and_custom_scoring",
            {
                "a": {
                    "format": "text",
                    "content": "; prologo\nPUSH RBP\n\nADD EAX, 5 ; soma\nRET",
                },
                "b": {
                    "format": "text",
                    "content": "NOP\nADD EBX, 9\nMOV ECX, 1",
                },
                "algorithm": "smith_waterman",
                "normalization": "opcode",
                "scoring": {"match": 4, "mismatch": -2, "gap": -3},
            },
        )
    )
    cases.append(
        (
            "global_empty_inputs",
            {
                "a": {"format": "text", "content": ""},
                "b": {"format": "json", "content": []},
                "algorithm": "needleman_wunsch",
                "normalization": "literal",
            },
        )
    )
    return cases


@pytest.mark.parametrize(("case_name", "req"), _sample_requests())
def test_export_and_replay_reproduce_deterministic_fields(
    client: TestClient,
    case_name: str,
    req: dict,
) -> None:
    export_resp = client.post("/align/report", json=req)
    assert export_resp.status_code == 200, case_name
    assert export_resp.headers["x-threatalign-report-version"] == REPORT_SCHEMA_VERSION
    report = export_resp.json()

    # Esquema versionado e seções obrigatórias
    assert report["schema"] == REPORT_SCHEMA_ID
    assert report["report_version"] == REPORT_SCHEMA_VERSION
    assert isinstance(report["generated_at"], str) and report["generated_at"].endswith("Z")
    assert set(report["versions"].keys()) == {
        "contract_version",
        "algorithm_version",
        "normalization_version",
        "report_version",
    }
    assert set(report["parameters"].keys()) == {"algorithm", "normalization", "scoring"}
    assert set(report["regions"].keys()) == {"a", "b"}
    assert set(report["reproduction"].keys()) == {"request", "references"}
    assert len(report["limitations"]) >= 3

    # Regiões refletem intervalos, coberturas e digests
    for side, cov_key in (("a", "coverage_a"), ("b", "coverage_b")):
        region = report["regions"][side]
        assert region["sha256"] == report["inputs"][side]["sha256"]
        assert region["total_instructions"] == report["inputs"][side]["length"]
        assert region["aligned_interval"] == report["result"]["intervals"][side]
        assert region["coverage"] == report["result"]["metrics"][cov_key]

    # Reexecução pelo endpoint /align/report/replay reproduz todos os campos determinísticos
    replay_resp = client.post("/align/report/replay", json=report)
    assert replay_resp.status_code == 200, case_name
    replay_body = replay_resp.json()
    assert replay_body["reproducible"] is True
    assert replay_body["mismatches"] == []

    replayed = replay_body["comparison"]
    assert replayed["score"] == report["result"]["score"]
    assert replayed["status"] == report["result"]["status"]
    assert replayed["columns"] == report["result"]["columns"]
    assert replayed["intervals"] == report["result"]["intervals"]
    assert replayed["metrics"] == report["result"]["metrics"]
    assert replayed["inputs"] == report["inputs"]
    assert (
        replayed["algorithm_stats"]["cells_evaluated"]
        == report["result"]["algorithm_stats"]["cells_evaluated"]
    )
    assert (
        replayed["algorithm_stats"]["cells_allocated"]
        == report["result"]["algorithm_stats"]["cells_allocated"]
    )


def test_replay_detects_tampered_score_columns_and_intervals() -> None:
    req = {
        "a": {"format": "text", "content": "PUSH RBP\nADD EAX, 5\nRET"},
        "b": {"format": "text", "content": "NOP\nADD EBX, 9\nMOV ECX, 1"},
        "algorithm": "smith_waterman",
        "normalization": "opcode",
    }
    report = export_comparison_report(req)
    assert replay_comparison_report(report)["reproducible"] is True

    tampered = copy.deepcopy(report)
    tampered["result"]["score"] = 999
    tampered["result"]["intervals"]["a"] = {"start": 0, "end": 3}
    tampered["result"]["columns"] = []

    verification = replay_comparison_report(tampered)
    assert verification["reproducible"] is False
    mismatch_fields = {item["field"] for item in verification["mismatches"]}
    assert "result.score" in mismatch_fields
    assert "result.intervals" in mismatch_fields
    assert "result.columns" in mismatch_fields


def test_replay_from_canonical_instructions_when_raw_request_omitted() -> None:
    req = {
        "a": {"format": "json", "content": ["PUSH RBP", "ADD EAX, 5", "RET"]},
        "b": {"format": "json", "content": ["PUSH RBP", "NOP", "ADD EAX, 5", "RET"]},
        "algorithm": "needleman_wunsch",
        "normalization": "operand_types",
    }
    report = export_comparison_report(req)
    # Remove raw request para provar reprodução via registros canônicos + parâmetros
    minimal = copy.deepcopy(report)
    del minimal["reproduction"]["request"]

    verification = replay_comparison_report(minimal)
    assert verification["reproducible"] is True
    assert verification["mismatches"] == []


def test_markdown_export_optional_format(client: TestClient) -> None:
    req = {
        "a": {"format": "text", "content": "PUSH RBP\nRET"},
        "b": {"format": "json", "content": ["PUSH RBP", "NOP", "RET"]},
        "algorithm": "needleman_wunsch",
        "normalization": "opcode",
    }
    resp = client.post("/align/report?format=markdown", json=req)
    assert resp.status_code == 200
    assert "text/markdown" in resp.headers["content-type"]
    md = resp.text
    assert "# ThreatAlign — Relatório de Comparação" in md
    assert "needleman_wunsch" in md
    assert "opcode" in md
    assert "Limitações" in md

    # Também funciona diretamente via função utilitária
    report = export_comparison_report(req)
    assert render_report_markdown(report).startswith("# ThreatAlign")


def test_report_endpoint_validation_and_error_cases(client: TestClient) -> None:
    req = {
        "a": {"format": "text", "content": "NOP"},
        "b": {"format": "text", "content": "NOP"},
        "algorithm": "needleman_wunsch",
        "normalization": "opcode",
    }
    bad_fmt = client.post("/align/report?format=xml", json=req)
    assert bad_fmt.status_code == 422
    assert bad_fmt.json()["error"]["code"] == "invalid_request"
    assert bad_fmt.json()["error"]["field"] == "format"

    bad_report = client.post("/align/report/replay", json={"schema": "unknown", "report_version": "0.1"})
    assert bad_report.status_code == 422
    assert bad_report.json()["error"]["code"] == "invalid_report"

    r415 = client.post("/align/report", content=b"{}", headers={"Content-Type": "text/plain"})
    assert r415.status_code == 415
    assert r415.json()["error"]["code"] == "unsupported_media_type"


def test_report_endpoints_respect_admission_lock() -> None:
    app = create_app()
    client = TestClient(app)
    req = {
        "a": {"format": "text", "content": "NOP"},
        "b": {"format": "text", "content": "NOP"},
        "algorithm": "needleman_wunsch",
        "normalization": "opcode",
    }
    assert app.state.admission_lock.acquire(blocking=False)
    try:
        r503 = client.post("/align/report", json=req)
        assert r503.status_code == 503
        assert r503.json()["error"]["code"] == "comparison_busy"
    finally:
        app.state.admission_lock.release()

    r200 = client.post("/align/report", json=req)
    assert r200.status_code == 200


def _pretty(report: dict) -> bytes:
    """Mesma serialização do arquivo baixado pela interface (JSON indentado)."""
    return (json.dumps(report, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


@pytest.mark.parametrize(
    ("count_a", "instruction"),
    [
        (1000, "MOV RAX, RBX ;" + "x" * 90),
        (2000, "MOV RAX, RBX ;" + "x" * 105),
    ],
)
def test_exported_report_can_always_be_replayed(
    client: TestClient, count_a: int, instruction: str
) -> None:
    req = {
        "a": {"format": "json", "content": [instruction] * count_a},
        "b": {"format": "json", "content": ["NOP"]},
        "algorithm": "needleman_wunsch",
        "normalization": "literal",
    }
    export = client.post("/align/report", json=req)
    assert export.status_code == 200

    for body in (export.content, _pretty(export.json())):
        replay = client.post(
            "/align/report/replay",
            content=body,
            headers={"Content-Type": "application/json"},
        )
        assert replay.status_code == 200
        assert replay.json()["reproducible"] is True


def test_export_rejects_report_that_replay_could_not_accept() -> None:
    client = TestClient(create_app(max_body_bytes=200))
    req = {
        "a": {"format": "text", "content": "NOP"},
        "b": {"format": "text", "content": "NOP"},
        "algorithm": "needleman_wunsch",
        "normalization": "opcode",
    }
    resp = client.post("/align/report", json=req)
    assert resp.status_code == 413
    assert resp.json()["error"]["code"] == "report_limit_exceeded"


def _small_report() -> dict:
    return export_comparison_report(
        {
            "a": {"format": "text", "content": "PUSH RBP\nRET"},
            "b": {"format": "text", "content": "PUSH RBP\nNOP\nRET"},
            "algorithm": "needleman_wunsch",
            "normalization": "opcode",
        }
    )


@pytest.mark.parametrize(
    "path",
    [
        "versions.report_version",
        "regions.a.format",
        "regions.b.dialect",
        "reproduction.references.a.sha256",
        "reproduction.references.b.length",
        "inputs.a.format",
        "result.algorithm_stats.cells_allocated",
        "limitations",
    ],
)
def test_replay_detects_tampered_deterministic_metadata(path: str) -> None:
    report = _small_report()
    *parents, leaf = path.split(".")
    node = report
    for key in parents:
        node = node[key]
    node[leaf] = "adulterado"

    verification = replay_comparison_report(report)

    assert verification["reproducible"] is False
    assert [item["field"] for item in verification["mismatches"]] == [path]


@pytest.mark.parametrize(
    "path",
    [
        "generated_at",
        "regions",
        "reproduction.references",
        "regions.a.format",
        "result.algorithm_stats",
        "result.algorithm_stats.elapsed_ms",
        "limitations",
    ],
)
def test_replay_rejects_report_with_missing_section(client: TestClient, path: str) -> None:
    report = _small_report()
    *parents, leaf = path.split(".")
    node = report
    for key in parents:
        node = node[key]
    del node[leaf]

    resp = client.post("/align/report/replay", json=report)

    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "invalid_report"
    assert resp.json()["error"]["field"] == path
