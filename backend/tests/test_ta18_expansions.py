"""Fixtures e integração das cinco expansões da TA-18."""

import hashlib
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.analysis.catalog import DEFAULT_CATALOG_PATH, load_fixture
from backend.analysis.clustering import cluster_matrix
from backend.analysis.control_flow import GraphLimits
from backend.analysis.errors import ThreatAlignError
from backend.api.app import create_app

ROOT = Path(__file__).resolve().parents[2]
CLIENT = TestClient(create_app())
TELEMETRY = ("telemetry_v1_o2", "telemetry_v2_o2", "sensor_scale_control_o2")


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_catalog_loads_provenance_and_groups_three_fixtures() -> None:
    catalog = CLIENT.get("/catalog").json()
    assert catalog["schema_version"] == "1.1"
    assert set(TELEMETRY) <= {entry["id"] for entry in catalog["fixtures"]}
    entries = []
    for identifier in TELEMETRY:
        response = CLIENT.get(f"/catalog/{identifier}")
        assert response.status_code == 200
        fixture = response.json()
        assert fixture["license"] == "MIT"
        assert fixture["origin"]["c_source_path"].startswith("datasets/src/")
        expected_hash = hashlib.sha256(
            json.dumps(fixture["content"], separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        assert fixture["sha256"] == expected_hash == fixture["canonical_originals_sha256"]
        entries.append({
            "label": fixture["id"], "format": fixture["format"],
            "content": fixture["content"], "dialect": fixture["dialect"],
        })

    assert CLIENT.get("/catalog/desconhecido").status_code == 404
    payload = {
        "sequences": entries, "cluster_threshold": 0.45,
        "algorithm": "needleman_wunsch", "normalization": "opcode",
    }
    response = CLIENT.post("/align/batch", json=payload)
    assert response.status_code == 200
    batch = response.json()
    assert batch["clustering"]["groups"] == [[*TELEMETRY[:2]], [TELEMETRY[2]]]
    pair = batch["pairs"][0]
    sides = [{k: v for k, v in entries[pair[key]].items() if k != "label"} for key in ("a", "b")]
    alignment = CLIENT.post("/align", json={
        "a": sides[0], "b": sides[1], "algorithm": batch["algorithm"],
        "normalization": batch["normalization"],
    })
    assert alignment.json()["score"] == pair["score"]


@pytest.mark.parametrize("problem", ("origin", "license", "tampered", "outside"))
def test_catalog_rejects_invalid_fixture(tmp_path: Path, problem: str) -> None:
    root = tmp_path / "datasets"
    root.mkdir()
    manifest = read_json(DEFAULT_CATALOG_PATH)
    fixture = manifest["fixtures"][0]
    manifest["fixtures"] = [fixture]
    path = tmp_path / fixture["files"]["json"]["path"]
    path.parent.mkdir()
    path.write_text('["RET"]', encoding="utf-8")
    if problem in ("origin", "license"):
        del fixture[problem]
    elif problem == "outside":
        original = ROOT / fixture["files"]["json"]["path"]
        fixture["files"]["json"]["path"] = "outside.json"
        (tmp_path / "outside.json").write_bytes(original.read_bytes())
    manifest_path = root / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ThreatAlignError, match="invalid_catalog"):
        load_fixture(fixture["id"], manifest_path)


def test_average_linkage_ties_and_missing_similarity() -> None:
    labels = ["v1", "v2", "controle"]
    matrix = [[None, 0.75, 0.75], [0.75, None, 0.25], [0.75, 0.25, None]]
    assert cluster_matrix(matrix, labels, 0.25)["groups"] == [["v1", "v2"], ["controle"]]
    assert cluster_matrix(matrix, labels, 0.5)["groups"] == [labels]
    matrix[0][1] = matrix[1][0] = None
    assert cluster_matrix(matrix, labels, 0.5)["pair"] == ["v1", "v2"]


@pytest.mark.parametrize("mode,expected", (
    ("literal", ["SUB SP, SP, #0X10", "STR W0, [SP, #0XC]"]),
    ("operand_types", ["SUB REG, REG, IMM", "STR REG, MEM"]),
    ("opcode", ["SUB", "STR"]),
))
def test_aarch64_corpus_accepts_both_formats(mode: str, expected: list[str]) -> None:
    directory = ROOT / "datasets" / "aarch64"
    a = (directory / "telemetry_v1.txt").read_text(encoding="utf-8")
    b = read_json(directory / "telemetry_v2.json")
    payload = {
        "a": {"format": "text", "content": a, "dialect": "aarch64-gnu"},
        "b": {"format": "json", "content": b, "dialect": "aarch64-gnu"},
        "algorithm": "needleman_wunsch", "normalization": mode,
    }
    response = CLIENT.post("/align", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["inputs"]["a"]["dialect"] == "aarch64-gnu"
    assert [item["token"] for item in body["inputs"]["a"]["instructions"][:2]] == expected
    payload["a"].update(format="json", content=read_json(directory / "telemetry_v1.json"))
    as_json = CLIENT.post("/align", json=payload).json()
    assert body["inputs"]["a"]["sha256"] == as_json["inputs"]["a"]["sha256"]
    assert body["score"] == as_json["score"]


def test_aarch64_trace_batch_and_report_replay() -> None:
    side = {"format": "json", "content": ["b.eq #0x10", "ret"], "dialect": "aarch64-gnu"}
    payload = {"a": side, "b": dict(side), "algorithm": "smith_waterman", "normalization": "operand_types"}
    assert CLIENT.post("/align/trace", json=payload).json()["score"] == 4
    batch = {"sequences": [{"label": "A", **side}, {"label": "B", **side}],
             "algorithm": payload["algorithm"], "normalization": payload["normalization"]}
    assert CLIENT.post("/align/batch", json=batch).json()["dialect"] == "aarch64-gnu"

    report = CLIENT.post("/align/report", json=payload).json()
    assert report["reproduction"]["request"]["a"]["dialect"] == "aarch64-gnu"
    assert CLIENT.post("/align/report/replay", json=report).json()["reproducible"]
    del report["reproduction"]["request"]
    assert CLIENT.post("/align/report/replay", json=report).json()["reproducible"]

    del payload["b"]["dialect"]
    assert CLIENT.post("/align", json=payload).json()["error"]["code"] == "mixed_architectures"
    assert CLIENT.post("/align/trace", json=payload).json()["error"]["code"] == "mixed_architectures"
    del batch["sequences"][1]["dialect"]
    assert CLIENT.post("/align/batch", json=batch).json()["error"]["code"] == "mixed_architectures"


def test_ghidra_export_matches_independent_elf_reference() -> None:
    directory = ROOT / "integrations" / "ghidra"
    metadata = read_json(directory / "manifest.json")
    exported = read_json(directory / "linear_fold_v1.json")
    reference = read_json(ROOT / metadata["reference"])["extractions"][metadata["symbol"]]["worker"]
    expected = [item["original"] for item in reference["instructions"]]
    assert hashlib.sha256((ROOT / metadata["artifact"]).read_bytes()).hexdigest() == metadata["artifact_sha256"]
    assert len(exported) == len(expected) == metadata["instruction_count"]

    for algorithm in ("needleman_wunsch", "smith_waterman"):
        response = CLIENT.post("/align", json={
            "a": {"format": "json", "content": exported},
            "b": {"format": "json", "content": expected},
            "normalization": "operand_types", "algorithm": algorithm,
        })
        assert response.status_code == 200
        result = response.json()
        assert result["inputs"]["a"]["sha256"] == metadata["canonical_sha256"]
        assert result["metrics"]["matches"] == len(expected)
        assert result["score"] == 2 * len(expected)


def test_control_flow_matches_annotated_graph() -> None:
    fixture = read_json(ROOT / "frontend" / "examples" / "flow.json")
    expected = read_json(Path(__file__).parent / "fixtures" / "ta18-flow-expected.json")
    response = CLIENT.post("/inspect/control-flow", json=fixture)
    assert response.status_code == 200
    graph = response.json()
    assert [[b["start"], b["end"]] for b in graph["blocks"]] == expected["blocks"]
    assert graph["edges"] == expected["edges"]


def test_control_flow_limits_and_unresolved_targets() -> None:
    payload = {
        "start": "0x100", "end": "0x106",
        "instructions": [
            {"address": "0x100", "size": 2, "instruction": "JNE 0x200"},
            {"address": "0x102", "size": 2, "instruction": "JMP RAX"},
            {"address": "0x105", "size": 1, "instruction": "RET"},
        ],
    }
    response = CLIENT.post("/inspect/control-flow", json=payload)
    assert response.json()["edges"] == [
        {"source": "0x100", "target": "0x200", "kind": "external"},
        {"source": "0x100", "target": "0x102", "kind": "fallthrough"},
        {"source": "0x102", "target": None, "kind": "indirect"},
        {"source": "0x105", "target": None, "kind": "return"},
    ]
    for field in ("instructions", "blocks", "edges"):
        client = TestClient(create_app(graph_limits=GraphLimits(**{field: 2})))
        error = client.post("/inspect/control-flow", json=payload).json()["error"]
        assert error["code"] == "control_flow_limit_exceeded"
        assert error["field"] == field
    payload["instructions"][0]["instruction"] = "JNE 0x101"
    assert CLIENT.post("/inspect/control-flow", json=payload).json()["error"]["code"] == "invalid_control_flow"
