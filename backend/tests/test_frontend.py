"""Testes de entrega estática e contrato da interface local (TA-06)."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from backend.api import create_app

FRONTEND_DIR = Path(__file__).resolve().parents[2] / "frontend"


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
