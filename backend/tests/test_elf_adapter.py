"""Aceite da TA-09 usando as duas amostras benignas da TA-07."""

import base64
import hashlib
import json
import os
import platform
import struct
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.analysis.elf_adapter import ELFWorkerLimits, extract_elf_section, inspect_elf_binary
from backend.analysis.elf_parser import ELFFormatError, inspect_elf_bytes, select_elf_section_region
from backend.analysis.errors import ThreatAlignError
from backend.analysis.native_adapter import invoke_native_worker
from backend.analysis.service import ComparisonLimits, compare_sequences
from backend.api.app import create_app

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = json.loads((ROOT / "experiments/elf-poc/results.json").read_text(encoding="utf-8"))
SAMPLES = [ROOT / sample["artifact_file"] for sample in MANIFEST["compiled_samples"].values()]
SUPPORTED_PLATFORM = sys.platform == "linux" and platform.machine() == "x86_64"
native = pytest.mark.skipif(
    not SUPPORTED_PLATFORM or os.environ.get("THREATALIGN_REQUIRE_NATIVE_ELF") != "1",
    reason="Aceite nativo opt-in em Linux x86-64 com Landlock e seccomp.",
)


def side(path: Path, section: str = ".text") -> dict[str, str]:
    return {"content_base64": base64.b64encode(path.read_bytes()).decode("ascii"), "section": section}


@pytest.mark.parametrize("path", SAMPLES)
def test_parser_reads_fixture_sections_and_digests(path: Path) -> None:
    binary = path.read_bytes()
    fixture = MANIFEST["compiled_samples"][path.name.removesuffix(".elf.bin")]
    info = inspect_elf_bytes(binary, max_file_bytes=8192)
    region = select_elf_section_region(binary, ".text", max_file_bytes=8192, max_region_bytes=128)
    assert info["file_sha256"] == region.file_sha256 == fixture["artifact_sha256"]
    assert info["executable_sections"] == [".text"]
    assert region.data == binary[region.file_offset:region.file_offset + region.byte_count]
    assert region.region_sha256 == hashlib.sha256(region.data).hexdigest()


@pytest.mark.parametrize("path", SAMPLES)
def test_parser_reads_functions_from_ta07_symbols(path: Path) -> None:
    name = path.name.removesuffix(".elf.bin")
    binary = path.read_bytes()
    info = inspect_elf_bytes(binary, max_file_bytes=8192)
    function, = info["functions"]
    region = select_elf_section_region(
        binary, ".text", function_id=function["id"], max_file_bytes=8192, max_region_bytes=128,
    )
    expected = MANIFEST["extractions"][name]["worker"]["metadata"]
    assert function["name"] == name
    assert function["boundary_source"]["kind"] == "SHT_SYMTAB"
    assert info["functions_truncated"] is False
    assert function["virtual_address_start"] == expected["virtual_address_start"]
    assert function["virtual_address_end"] == expected["virtual_address_end"]
    assert region.region_sha256 == expected["region_sha256"]


@pytest.mark.parametrize("length", [0, 1000])
def test_unverifiable_symbol_leaves_section_available(length: int) -> None:
    binary = bytearray(SAMPLES[0].read_bytes())
    info = inspect_elf_bytes(bytes(binary), max_file_bytes=8192)
    function, = info["functions"]
    source = function["boundary_source"]
    table = next(section for section in info["sections"] if section["index"] == source["table_index"])
    st_size = table["file_offset"] + source["symbol_index"] * 24 + 16
    struct.pack_into("<Q", binary, st_size, length)

    assert inspect_elf_bytes(bytes(binary), max_file_bytes=8192)["functions"] == []
    section = select_elf_section_region(bytes(binary), ".text", max_file_bytes=8192, max_region_bytes=128)
    assert section.function is None
    with pytest.raises(ELFFormatError) as error:
        select_elf_section_region(
            bytes(binary), ".text", function_id=function["id"],
            max_file_bytes=8192, max_region_bytes=128,
        )
    assert error.value.code == "function_not_found"


def test_parser_rejects_wrong_architecture_and_section_bounds() -> None:
    binary = bytearray(SAMPLES[0].read_bytes())
    struct.pack_into("<H", binary, 18, 183)
    with pytest.raises(ELFFormatError, match="x86-64") as error:
        inspect_elf_bytes(bytes(binary), max_file_bytes=8192)
    assert error.value.code == "unsupported_architecture"

    struct.pack_into("<H", binary, 18, 62)
    section_table = struct.unpack_from("<Q", binary, 40)[0]
    struct.pack_into("<Q", binary, section_table + 64 + 24, len(binary))
    with pytest.raises(ELFFormatError) as error:
        select_elf_section_region(bytes(binary), ".text", max_file_bytes=8192, max_region_bytes=128)
    assert error.value.code == "invalid_section_bounds"


def test_elf_api_transport_and_admission() -> None:
    app = create_app(max_body_bytes=128)
    client = TestClient(app)
    for route in ("/inspect/elf", "/align/elf"):
        assert client.post(route, content="x").status_code == 415
        assert client.post(route, json={"oversized": "x" * 128}).status_code == 413
        assert client.post(route, content="{", headers={"Content-Type": "application/json"}).status_code == 400
        assert client.post(route, json={}).status_code == 422
        with app.state.admission_lock:
            response = client.post(route, json={})
            assert (response.status_code, response.json()["error"]["code"]) == (503, "comparison_busy")


@pytest.mark.skipif(SUPPORTED_PLATFORM, reason="Teste de ambiente sem suporte a isolamento.")
def test_elf_api_refuses_unsupported_platform() -> None:
    response = TestClient(create_app()).post("/inspect/elf", json={"content_base64": "bm9w"})
    assert (response.status_code, response.json()["error"]["code"]) == (503, "isolation_unavailable")


@native
@pytest.mark.parametrize("mode", ["literal", "operand_types", "opcode"])
def test_native_api_matches_text_and_ta07_provenance(mode: str) -> None:
    client = TestClient(create_app())
    payload = {"a": side(SAMPLES[0]), "b": side(SAMPLES[1]), "algorithm": "needleman_wunsch", "normalization": mode}
    comparison = client.post("/align/elf", json=payload)
    assert comparison.status_code == 200, comparison.text
    result = comparison.json()
    reference_payload = {"algorithm": payload["algorithm"], "normalization": mode}
    for key, path in zip(("a", "b"), SAMPLES, strict=True):
        inspected = client.post("/inspect/elf", json={"content_base64": payload[key]["content_base64"]})
        assert inspected.status_code == 200, inspected.text
        expected = MANIFEST["extractions"][path.name.removesuffix(".elf.bin")]["worker"]
        source = result["inputs"][key]
        assert source["format"] == "elf"
        assert inspected.json()["file_sha256"] == source["provenance"]["file_sha256"]
        for field, value in expected["metadata"].items():
            assert source["provenance"][field] == value, field
        assert [inst["address"] for inst in source["instructions"]] == [inst["address"] for inst in expected["instructions"]]
        assert all(inst["source_position"] is None for inst in source["instructions"])
        reference_payload[key] = {"format": "text", "content": "\n".join(inst["original"] for inst in expected["instructions"])}

    reference = compare_sequences(reference_payload)
    for field in ("columns", "intervals", "metrics", "score", "status"):
        assert result[field] == reference[field]
    for key in ("a", "b"):
        native_tokens = [inst["token"] for inst in result["inputs"][key]["instructions"]]
        text_tokens = [inst["token"] for inst in reference["inputs"][key]["instructions"]]
        assert native_tokens == text_tokens


@native
def test_native_worker_enforces_isolation_caps_and_recovery() -> None:
    binary = SAMPLES[0].read_bytes()
    for code, options in (
        ("worker_file_read_blocked", {"_simulate_file_read": str(ROOT / "README.md")}),
        ("worker_network_blocked", {"_simulate_network": True}),
        ("isolation_unavailable", {"_simulate_isolation_failure": True}),
        ("worker_response_limit_exceeded", {"limits": ELFWorkerLimits(max_response_bytes=128)}),
        ("worker_timeout", {"limits": ELFWorkerLimits(timeout_seconds=0.25), "_simulate_delay_ms": 1500}),
        ("worker_protocol_error", {"_simulate_corrupt_stdout": True}),
    ):
        with pytest.raises(ThreatAlignError) as error:
            inspect_elf_binary(binary, **options)
        assert error.value.code == code
        assert inspect_elf_binary(binary)["executable_sections"] == [".text"]

    payload = invoke_native_worker(binary, binary_format="elf", mode="inspect")
    assert payload["isolation"]["filesystem"] == "landlock"
    assert payload["isolation"]["network"] == "seccomp"
    assert payload["isolation"]["rlimit_cpu_seconds"] == 5
    assert payload["isolation"]["rlimit_as_bytes"] == 256 * 1024 * 1024


@native
def test_native_elf_rejects_invalid_files_sections_and_incomplete_decode() -> None:
    binary = SAMPLES[0].read_bytes()
    with pytest.raises(ThreatAlignError) as error:
        inspect_elf_binary(b"invalido")
    assert error.value.code == "invalid_elf_format"
    for section, code in ((".missing", "section_not_found"), (".shstrtab", "section_not_executable")):
        with pytest.raises(ThreatAlignError) as error:
            extract_elf_section(binary, section=section)
        assert error.value.code == code

    region = select_elf_section_region(binary, ".text", max_file_bytes=8192, max_region_bytes=128)
    mutated = bytearray(binary)
    mutated[region.file_offset + region.byte_count - 1] = 0x0F  # Prefixo sem byte seguinte.
    with pytest.raises(ThreatAlignError) as error:
        extract_elf_section(bytes(mutated), section=".text")
    assert error.value.code == "incomplete_disassembly"

    payload = {"a": side(SAMPLES[0]), "b": side(SAMPLES[1]), "algorithm": "needleman_wunsch", "normalization": "opcode"}
    limited = TestClient(create_app(limits=ComparisonLimits(max_instructions=2)))
    assert limited.post("/align/elf", json=payload).json()["error"]["code"] == "instruction_count_limit_exceeded"
    del payload["a"]["section"]
    assert TestClient(create_app()).post("/align/elf", json=payload).json()["error"]["field"] == "a.section"


@native
def test_compare_calls_select_exact_symbol_bounds_and_keep_section_fallback(tmp_path: Path) -> None:
    binary_path = tmp_path / "linear-fold-pair.elf"
    sources = ROOT / "experiments" / "elf-poc" / "src"
    subprocess.run(
        ["gcc", "-O0", "-fno-pie", "-no-pie", "-nostdlib", "-Wl,--build-id=none,-e,linear_fold_v1",
         "-o", str(binary_path), str(sources / "linear_fold_v1.c"), str(sources / "linear_fold_v2.c")],
        check=True, timeout=20, capture_output=True,
    )
    symbols = subprocess.check_output(
        ["nm", "-S", "--defined-only", str(binary_path)], text=True, timeout=20,
        env={**os.environ, "DEBUGINFOD_URLS": "", "LC_ALL": "C"},
    )
    oracle = {}
    for line in symbols.splitlines():
        fields = line.split()
        if fields[-1] in {"linear_fold_v1", "linear_fold_v2"}:
            oracle[fields[-1]] = (int(fields[0], 16), int(fields[1], 16))

    client = TestClient(create_app())
    body = {"content_base64": side(binary_path)["content_base64"]}
    inspected = client.post("/inspect/elf", json=body)
    assert inspected.status_code == 200, inspected.text
    functions = {function["name"]: function for function in inspected.json()["functions"]}
    assert functions.keys() == oracle.keys() == {"linear_fold_v1", "linear_fold_v2"}
    text_section = next(item for item in inspected.json()["sections"] if item["name"] == ".text")

    payload = {
        "a": {**side(binary_path), "function_id": functions["linear_fold_v1"]["id"]},
        "b": {**side(binary_path), "function_id": functions["linear_fold_v2"]["id"]},
        "algorithm": "needleman_wunsch", "normalization": "opcode",
    }
    response = client.post("/align/elf", json=payload)
    assert response.status_code == 200, response.text
    for key, name in (("a", "linear_fold_v1"), ("b", "linear_fold_v2")):
        entry = response.json()["inputs"][key]
        provenance = entry["provenance"]
        address, size = oracle[name]
        assert provenance["function"] == functions[name]
        assert provenance["virtual_address_start"] == hex(address)
        assert provenance["virtual_address_end"] == hex(address + size)
        assert provenance["byte_count"] == size < text_section["byte_count"]
        assert provenance["file_offset"] == text_section["file_offset"] + address - int(text_section["virtual_address"], 16)
        assert entry["instructions"][0]["address"] == hex(address)
        assert all(address <= int(inst["address"], 16) < address + size for inst in entry["instructions"])

    limited = TestClient(create_app(elf_limits=ELFWorkerLimits(max_region_bytes=1)))
    rejected = limited.post("/align/elf", json=payload)
    assert (rejected.status_code, rejected.json()["error"]["code"]) == (422, "region_byte_limit_exceeded")
    assert rejected.json()["error"]["details"]["requested"] == oracle["linear_fold_v1"][1]

    stripped = tmp_path / "linear-fold-stripped.elf"
    subprocess.run(["strip", "--strip-all", "-o", str(stripped), str(binary_path)], check=True, timeout=10)
    info = client.post("/inspect/elf", json={"content_base64": side(stripped)["content_base64"]}).json()
    assert info["functions"] == []
    assert ".text" in info["executable_sections"]
    payload["b"]["content_base64"] = side(stripped)["content_base64"]
    stale = client.post("/align/elf", json=payload)
    assert (stale.status_code, stale.json()["error"]["code"]) == (422, "function_not_found")
    del payload["b"]["function_id"]
    fallback = client.post("/align/elf", json=payload)
    assert fallback.status_code == 200, fallback.text
    b_provenance = fallback.json()["inputs"]["b"]["provenance"]
    assert "function" not in b_provenance
    assert b_provenance["byte_count"] == text_section["byte_count"]


@native
@pytest.mark.parametrize("relocatable", [True, False])
def test_symbol_bounds_in_relocatable_and_dynamic_tables(tmp_path: Path, relocatable: bool) -> None:
    path = tmp_path / "linear-fold.bin"
    source = ROOT / "experiments" / "elf-poc" / "src" / "linear_fold_v1.c"
    flags = ["-c", "-ffunction-sections"] if relocatable else ["-shared", "-fPIC", "-nostdlib"]
    subprocess.run(["gcc", *flags, "-o", str(path), str(source)], check=True, timeout=20, capture_output=True)
    original = inspect_elf_bytes(path.read_bytes(), max_file_bytes=65536)
    match, = (function for function in original["functions"] if function["name"] == "linear_fold_v1")
    assert match["boundary_source"]["kind"] == "SHT_SYMTAB"
    if not relocatable:
        subprocess.run(["strip", "--strip-all", str(path)], check=True, timeout=10)
    binary = path.read_bytes()
    info = inspect_elf_bytes(binary, max_file_bytes=65536)
    function, = (item for item in info["functions"] if item["name"] == "linear_fold_v1")
    assert function["boundary_source"]["kind"] == ("SHT_SYMTAB" if relocatable else "SHT_DYNSYM")
    section = ".text.linear_fold_v1" if relocatable else ".text"
    extracted = extract_elf_section(binary, section=section, function_id=function["id"])
    assert extracted.provenance["function"] == function
    assert extracted.instructions[0].address == function["virtual_address_start"]
