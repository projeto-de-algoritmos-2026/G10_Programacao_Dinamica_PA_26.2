"""Testes da matriz de similaridade em lote e de suas cotas (TA-16)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from backend.analysis import BatchLimits, ComparisonLimits
from backend.analysis import batch as batch_module
from backend.api import create_app

ALGORITHMS = ("needleman_wunsch", "smith_waterman")


def _batch(*contents: list[str], algorithm: str = "needleman_wunsch") -> dict:
    return {
        "sequences": [
            {"label": f"s{i}", "format": "json", "content": content}
            for i, content in enumerate(contents)
        ],
        "algorithm": algorithm,
        "normalization": "opcode",
    }


@pytest.fixture()
def client() -> TestClient:
    return TestClient(create_app())


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_each_pair_matches_the_single_comparison(client: TestClient, algorithm: str) -> None:
    contents = (["PUSH RBP", "ADD EAX, 5", "RET"], ["PUSH RBP", "NOP", "RET"], ["NOP"])
    request = _batch(*contents, algorithm=algorithm)

    response = client.post("/align/batch", json=request)

    assert response.status_code == 200
    body = response.json()
    assert [(pair["a"], pair["b"]) for pair in body["pairs"]] == [(0, 1), (0, 2), (1, 2)]
    for pair in body["pairs"]:
        single = client.post(
            "/align",
            json={
                "a": {"format": "json", "content": contents[pair["a"]]},
                "b": {"format": "json", "content": contents[pair["b"]]},
                "algorithm": algorithm,
                "normalization": "opcode",
            },
        ).json()
        n, m = len(contents[pair["a"]]), len(contents[pair["b"]])
        assert pair["score"] == single["score"]
        assert pair["status"] == single["status"]
        assert pair["identity"] == single["metrics"]["identity"]
        assert pair["coverage_a"] == single["metrics"]["coverage_a"]
        assert pair["coverage_b"] == single["metrics"]["coverage_b"]
        assert pair["similarity"] == 2 * single["metrics"]["matches"] / (n + m)


def test_matrix_is_symmetric_with_empty_diagonal(client: TestClient) -> None:
    body = client.post("/align/batch", json=_batch(["NOP"], ["NOP"], ["RET"], [])).json()

    assert body["metric"]["id"] == "match_dice"
    assert [item["label"] for item in body["sequences"]] == ["s0", "s1", "s2", "s3"]
    matrix = body["matrix"]
    assert [matrix[i][i] for i in range(4)] == [None] * 4
    assert all(matrix[i][j] == matrix[j][i] for i in range(4) for j in range(4))
    assert matrix[0][1] == 1.0
    assert matrix[0][2] == 0.0
    assert matrix[0][3] == 0.0


def test_similarity_is_unavailable_for_two_empty_sequences(client: TestClient) -> None:
    body = client.post("/align/batch", json=_batch([], [])).json()
    assert body["pairs"][0]["similarity"] is None


@pytest.mark.parametrize(
    ("app_kwargs", "contents", "code"),
    [
        (
            {"batch_limits": BatchLimits(max_sequences=2)},
            (["NOP"], ["NOP"], ["NOP"]),
            "batch_size_limit_exceeded",
        ),
        # Cota por par: 3 x 3 = 9 células, só no último par.
        (
            {"limits": ComparisonLimits(max_cells=8)},
            (["NOP"], ["NOP", "RET"], ["NOP", "RET"]),
            "cell_limit_exceeded",
        ),
        # Cota por lote: três pares de 4 células somam 12.
        (
            {"batch_limits": BatchLimits(max_total_cells=11)},
            (["NOP"], ["NOP"], ["NOP"]),
            "batch_cell_limit_exceeded",
        ),
        (
            {"limits": ComparisonLimits(max_instructions=1)},
            (["NOP"], ["NOP", "RET"]),
            "instruction_count_limit_exceeded",
        ),
    ],
)
def test_quotas_are_enforced_before_any_alignment(
    monkeypatch: pytest.MonkeyPatch, app_kwargs: dict, contents: tuple, code: str
) -> None:
    def must_not_run(*args, **kwargs):
        pytest.fail("As cotas devem ser aplicadas antes do primeiro alinhamento.")

    monkeypatch.setattr(batch_module, "compare_canonical_sequences", must_not_run)

    response = TestClient(create_app(**app_kwargs)).post("/align/batch", json=_batch(*contents))

    assert response.status_code == 422
    assert response.json()["error"]["code"] == code


def test_batch_accepts_exact_limits() -> None:
    client = TestClient(
        create_app(
            limits=ComparisonLimits(max_cells=4),
            batch_limits=BatchLimits(max_sequences=3, max_total_cells=12),
        )
    )
    assert client.post("/align/batch", json=_batch(["NOP"], ["NOP"], ["NOP"])).status_code == 200


def test_pair_quota_error_identifies_the_pair() -> None:
    client = TestClient(create_app(limits=ComparisonLimits(max_cells=8)))
    error = client.post(
        "/align/batch", json=_batch(["NOP"], ["NOP", "RET"], ["NOP", "RET"])
    ).json()["error"]
    assert error["details"] == {"requested": 9, "limit": 8, "pair": ["s1", "s2"]}


def test_sequence_error_identifies_the_sequence(client: TestClient) -> None:
    request = _batch(["NOP"], ["CALL alvo"])
    request["normalization"] = "operand_types"

    error = client.post("/align/batch", json=request).json()["error"]

    assert error["field"].startswith("sequences[1].content")


@pytest.mark.parametrize(
    "mutate",
    [
        lambda r: r.update(sequences=r["sequences"][:1]),
        lambda r: r.update(sequences="s0"),
        lambda r: r["sequences"][1].update(label="s0"),
        lambda r: r["sequences"][1].update(label="  "),
        lambda r: r["sequences"][1].pop("label"),
        lambda r: r["sequences"][1].update(extra=1),
        lambda r: r.update(extra=1),
        lambda r: r.pop("algorithm"),
        lambda r: r.update(normalization="semantic"),
    ],
)
def test_invalid_envelope_is_rejected(client: TestClient, mutate) -> None:
    request = _batch(["NOP"], ["RET"])
    mutate(request)

    response = client.post("/align/batch", json=request)

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_request"


def test_batch_endpoint_respects_transport_and_admission() -> None:
    app = create_app()
    client = TestClient(app)

    wrong_type = client.post("/align/batch", content=b"{}", headers={"Content-Type": "text/plain"})
    assert wrong_type.status_code == 415

    assert app.state.admission_lock.acquire(blocking=False)
    try:
        busy = client.post("/align/batch", json=_batch(["NOP"], ["NOP"]))
        assert busy.status_code == 503
    finally:
        app.state.admission_lock.release()
