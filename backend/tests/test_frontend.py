"""Testes de entrega estática e contrato da interface local (TA-06)."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.api import create_app

FRONTEND_DIR = Path(__file__).resolve().parents[2] / "frontend"
LAB_RACE_HARNESS = Path(__file__).parent / "js" / "lab_race_harness.js"
BATCH_HARNESS = Path(__file__).parent / "js" / "batch_harness.js"


def test_frontend_assets_served_on_same_origin() -> None:
    client = TestClient(create_app())

    r_html = client.get("/")
    assert r_html.status_code == 200
    assert "text/html" in r_html.headers["content-type"]
    html = r_html.text
    for element_id in (
        'id="compare-form"',
        'id="format-a"',
        'id="format-b"',
        'id="content-a"',
        'id="content-b"',
        'id="algorithm"',
        'id="normalization"',
        'id="score-match"',
        'id="score-mismatch"',
        'id="score-gap"',
        'id="error-box"',
        'id="result-section"',
        'id="columns-tbody"',
        'id="visual-lab-panel"',
        'id="lab-matrix-table"',
        'id="lab-steps-list"',
        'id="btn-lab-toggle-alg"',
        'id="batch-input"',
        'id="batch-table"',
        'id="btn-export-json"',
        'id="btn-export-md"',
        'id="elf-file-a"',
        'id="elf-file-b"',
        'id="elf-section-a"',
        'id="elf-section-b"',
        'id="elf-function-a"',
        'id="elf-function-b"',
        'id="elf-align"',
    ):
        assert element_id in html

    r_css = client.get("/styles.css")
    assert r_css.status_code == 200
    assert "text/css" in r_css.headers["content-type"]

    r_js = client.get("/app.js")
    assert r_js.status_code == 200
    assert "javascript" in r_js.headers["content-type"]


def test_frontend_renders_text_safely_without_innerhtml() -> None:
    js_source = (FRONTEND_DIR / "app.js").read_text(encoding="utf-8")
    assert "innerHTML" not in js_source
    assert "outerHTML" not in js_source
    assert "insertAdjacentHTML" not in js_source
    assert "textContent" in js_source


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js indisponível")
def test_frontend_blocks_new_comparison_while_trace_is_pending(tmp_path: Path) -> None:
    client = TestClient(create_app())
    payload = {
        "a": {"format": "text", "content": "NOP"},
        "b": {"format": "text", "content": "RET"},
        "algorithm": "needleman_wunsch",
        "normalization": "opcode",
    }
    bodies = tmp_path / "bodies.json"
    bodies.write_text(
        json.dumps(
            {
                "align": client.post("/align", json=payload).json(),
                "trace": client.post("/align/trace", json=payload).json(),
            }
        ),
        encoding="utf-8",
    )

    run = subprocess.run(
        ["node", str(LAB_RACE_HARNESS), str(FRONTEND_DIR / "app.js"), str(bodies)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=True,
    )
    seen = json.loads(run.stdout)

    assert seen["toggleDisabledWhilePending"] is True
    assert seen["requestsWhilePending"] == ["/align", "/align/trace"]
    assert seen["algorithmWhilePending"] == "needleman_wunsch"
    assert seen["toggleDisabledAfter"] is False
    assert seen["requestsAfter"] == ["/align", "/align/trace", "/align"]


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js indisponível")
def test_frontend_heatmap_opens_the_compared_alignment(tmp_path: Path) -> None:
    client = TestClient(create_app())
    sequences = [
        {"label": "v1", "format": "text", "content": "PUSH RBP\nRET"},
        {"label": "v2", "format": "json", "content": ["PUSH RBP", "NOP", "RET"]},
    ]
    batch = {"sequences": sequences, "algorithm": "smith_waterman", "normalization": "opcode"}
    pair = {
        "a": {"format": "text", "content": "PUSH RBP\nRET"},
        "b": {"format": "json", "content": ["PUSH RBP", "NOP", "RET"]},
        "algorithm": "smith_waterman",
        "normalization": "opcode",
    }
    bodies = tmp_path / "bodies.json"
    bodies.write_text(
        json.dumps(
            {
                "sequences": sequences,
                "/align/batch": client.post("/align/batch", json=batch).json(),
                "/align": client.post("/align", json=pair).json(),
                "/align/trace": client.post("/align/trace", json=pair).json(),
            }
        ),
        encoding="utf-8",
    )

    run = subprocess.run(
        ["node", str(BATCH_HARNESS), str(FRONTEND_DIR / "app.js"), str(bodies)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=True,
    )
    seen = json.loads(run.stdout)

    assert seen["batch"]["url"] == "/align/batch"
    assert seen["batch"]["body"]["sequences"] == sequences
    # Duas células fora da diagonal, ambas do único par.
    assert seen["cells"][:2] == [seen["cells"][0]] * 2
    opened = seen["opened"]["body"]
    assert opened["a"] == pair["a"]
    assert opened["b"]["format"] == "json"
    assert opened["b"]["content"] == pair["b"]["content"]
    assert (opened["algorithm"], opened["normalization"]) == ("smith_waterman", "opcode")
