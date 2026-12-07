"""Testes do adaptador PE x86-64: parsing, região executável, isolamento, cotas e API (TA-14)."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.analysis import (
    PEWorkerLimits,
    ThreatAlignError,
    extract_pe_section,
    inspect_pe_binary,
)
from backend.analysis.importer import import_sequence
from backend.analysis.normalizer import normalize_sequence
from backend.analysis.pe_parser import inspect_pe_bytes, select_pe_section_region
from backend.api import create_app

PE_FIXTURES_DIR = Path(__file__).parent / "fixtures" / "pe"
V1_PATH = PE_FIXTURES_DIR / "linear_fold_v1.pe.bin"
V2_PATH = PE_FIXTURES_DIR / "linear_fold_v2.pe.bin"
MANIFEST_PATH = PE_FIXTURES_DIR / "manifest.json"

HAS_CAPSTONE = importlib.util.find_spec("capstone") is not None
HAS_OBJDUMP = shutil.which("objdump") is not None
REQUIRE_NATIVE = os.environ.get("THREATALIGN_REQUIRE_NATIVE_PE") == "1"

requires_capstone = pytest.mark.skipif(
    not HAS_CAPSTONE and not REQUIRE_NATIVE,
    reason="Dependência opcional 'capstone' não instalada neste ambiente.",
)


# O worker só processa PE onde as barreiras de arquivo e rede podem ser impostas.
requires_sandbox = pytest.mark.skipif(
    sys.platform != "linux" or platform.machine() != "x86_64",
    reason="Isolamento do worker PE exige Linux x86-64 (Landlock e seccomp).",
)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _mutate_pe_machine(base_pe: bytes, *, machine: int, opt_magic: int | None = None) -> bytes:
    buf = bytearray(base_pe)
    e_lfanew = struct.unpack_from("<I", buf, 0x3C)[0]
    struct.pack_into("<H", buf, e_lfanew + 4, machine)
    if opt_magic is not None:
        struct.pack_into("<H", buf, e_lfanew + 24, opt_magic)
    return bytes(buf)


def _mutate_pe_section_text(
    base_pe: bytes,
    *,
    new_virtual_size: int | None = None,
    new_raw_size: int | None = None,
    patch_bytes_at_end: bytes | None = None,
) -> bytes:
    buf = bytearray(base_pe)
    e_lfanew = struct.unpack_from("<I", buf, 0x3C)[0]
    size_opt = struct.unpack_from("<H", buf, e_lfanew + 20)[0]
    sec0_off = e_lfanew + 24 + size_opt  # .text é a seção 0

    virt_size = struct.unpack_from("<I", buf, sec0_off + 8)[0]
    raw_ptr = struct.unpack_from("<I", buf, sec0_off + 20)[0]

    if patch_bytes_at_end is not None:
        start = raw_ptr + virt_size - len(patch_bytes_at_end)
        buf[start : raw_ptr + virt_size] = patch_bytes_at_end

    if new_virtual_size is not None:
        struct.pack_into("<I", buf, sec0_off + 8, new_virtual_size)
    if new_raw_size is not None:
        struct.pack_into("<I", buf, sec0_off + 16, new_raw_size)

    return bytes(buf)


def test_benign_pe_fixtures_are_inert_and_match_manifest() -> None:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    for key, path in (("linear_fold_v1", V1_PATH), ("linear_fold_v2", V2_PATH)):
        assert path.is_file()
        raw = path.read_bytes()
        entry = manifest["fixtures"][key]
        assert len(raw) == entry["file_size"]
        assert hashlib.sha256(raw).hexdigest() == entry["file_sha256"]
        if os.name == "posix":
            assert (path.stat().st_mode & 0o111) == 0


def test_pe_parser_inspects_and_selects_executable_regions() -> None:
    v1 = V1_PATH.read_bytes()
    info = inspect_pe_bytes(v1)
    assert info["format"] == "pe"
    assert info["architecture"] == "x86-64"
    assert info["image_base"] == "0x140000000"
    assert info["executable_sections"] == [".text", ".altcode"]

    text_region = select_pe_section_region(v1, ".text")
    assert text_region.section_name == ".text"
    assert text_region.section_index == 0
    assert text_region.byte_count == 52
    assert text_region.virtual_address == 0x140001000

    alt_region = select_pe_section_region(v1, ".altcode")
    assert alt_region.section_name == ".altcode"
    assert alt_region.section_index == 2
    assert alt_region.byte_count == 9
    assert alt_region.virtual_address == 0x140003000


@requires_sandbox
def test_pe_worker_rejects_invalid_format_arch_sections_and_quotas() -> None:
    v1 = V1_PATH.read_bytes()

    # 1. Não-PE (texto ou ELF)
    with pytest.raises(ThreatAlignError) as exc_non_pe:
        extract_pe_section(b"MOV EAX, 1\nRET\n", section=".text")
    assert exc_non_pe.value.code == "invalid_pe_format"

    # 2. Arquitetura incompatível (PE32 i386)
    with pytest.raises(ThreatAlignError) as exc_i386:
        extract_pe_section(_mutate_pe_machine(v1, machine=0x014C, opt_magic=0x010B), section=".text")
    assert exc_i386.value.code == "unsupported_architecture"

    # 3. Arquitetura incompatível (ARM64)
    with pytest.raises(ThreatAlignError) as exc_arm64:
        extract_pe_section(_mutate_pe_machine(v1, machine=0xAA64), section=".text")
    assert exc_arm64.value.code == "unsupported_architecture"

    # 4. Seção inexistente
    with pytest.raises(ThreatAlignError) as exc_missing:
        extract_pe_section(v1, section=".inexistente")
    assert exc_missing.value.code == "section_not_found"
    assert ".text" in exc_missing.value.details["available_sections"]

    # 5. Seção não executável (.rdata)
    with pytest.raises(ThreatAlignError) as exc_nonexec:
        extract_pe_section(v1, section=".rdata")
    assert exc_nonexec.value.code == "section_not_executable"

    # 6. Limites da seção fora do arquivo
    with pytest.raises(ThreatAlignError) as exc_bounds:
        extract_pe_section(_mutate_pe_section_text(v1, new_raw_size=len(v1) + 4096), section=".text")
    assert exc_bounds.value.code == "invalid_section_bounds"

    # 7. Seção executável vazia
    with pytest.raises(ThreatAlignError) as exc_empty:
        extract_pe_section(
            _mutate_pe_section_text(v1, new_virtual_size=0, new_raw_size=0),
            section=".text",
        )
    assert exc_empty.value.code == "empty_section_region"

    # 8. Cota de tamanho de arquivo (antes do worker)
    with pytest.raises(ThreatAlignError) as exc_file_quota:
        extract_pe_section(v1, section=".text", limits=PEWorkerLimits(max_file_bytes=256))
    assert exc_file_quota.value.code == "file_size_limit_exceeded"
    assert exc_file_quota.value.details == {"requested": len(v1), "limit": 256}

    # 9. Cota de bytes da região (antes da desmontagem)
    with pytest.raises(ThreatAlignError) as exc_region_quota:
        extract_pe_section(v1, section=".text", limits=PEWorkerLimits(max_region_bytes=16))
    assert exc_region_quota.value.code == "region_byte_limit_exceeded"
    assert exc_region_quota.value.details == {"requested": 52, "limit": 16}


@requires_sandbox
def test_pe_worker_isolation_supervisor_response_cap_timeout_and_cleanup() -> None:
    v1 = V1_PATH.read_bytes()
    created_dirs: list[Path] = []
    orig_mkdtemp = tempfile.mkdtemp

    def _tracked_mkdtemp(*args, **kwargs):
        path_str = orig_mkdtemp(*args, **kwargs)
        created_dirs.append(Path(path_str))
        return path_str

    tempfile.mkdtemp = _tracked_mkdtemp  # type: ignore[assignment]
    try:
        # 1. Cota de resposta aplicada pelo SUPERVISOR durante a leitura (corrige achado da TA-07)
        with pytest.raises(ThreatAlignError) as exc_resp_cap:
            inspect_pe_binary(v1, limits=PEWorkerLimits(max_response_bytes=128))
        assert exc_resp_cap.value.code == "worker_response_limit_exceeded"
        assert exc_resp_cap.value.details["limit"] == 128

        # 2. Timeout do worker com encerramento e limpeza
        with pytest.raises(ThreatAlignError) as exc_timeout:
            inspect_pe_binary(
                v1,
                limits=PEWorkerLimits(timeout_seconds=0.25),
                _simulate_delay_ms=1500,
            )
        assert exc_timeout.value.code == "worker_timeout"

        # 3. Protocolo inválido do worker (stdout não-JSON)
        with pytest.raises(ThreatAlignError) as exc_proto:
            inspect_pe_binary(v1, _simulate_corrupt_stdout=True)
        assert exc_proto.value.code == "worker_protocol_error"

        # 4. Controles POSIX: bloqueio de escrita em disco e limite de memória (RLIMIT_AS)
        if os.name == "posix":
            with pytest.raises(ThreatAlignError) as exc_write:
                inspect_pe_binary(v1, _simulate_disk_write=True)
            assert exc_write.value.code == "worker_disk_write_blocked"

            with pytest.raises(ThreatAlignError) as exc_mem:
                inspect_pe_binary(
                    v1,
                    limits=PEWorkerLimits(memory_mb=128),
                    _simulate_memory_mb=256,
                )
            assert exc_mem.value.code == "worker_memory_limit_exceeded"

        # 5. Recuperação imediata após erros e timeout
        recovered = inspect_pe_binary(v1)
        assert recovered["format"] == "pe"
        assert recovered["architecture"] == "x86-64"
        assert recovered["executable_sections"] == [".text", ".altcode"]
    finally:
        tempfile.mkdtemp = orig_mkdtemp  # type: ignore[assignment]

    assert len(created_dirs) >= 4
    assert not any(p.exists() for p in created_dirs)


@requires_capstone
@requires_sandbox
def test_pe_worker_extraction_provenance_quotas_and_incomplete_disassembly() -> None:
    v1 = V1_PATH.read_bytes()
    v2 = V2_PATH.read_bytes()

    seq_v1 = extract_pe_section(v1, section=".text")
    seq_v2 = extract_pe_section(v2, section=".text")

    assert seq_v1.format == "pe"
    assert seq_v1.length == 19
    assert seq_v2.length == 21
    assert seq_v1.provenance is not None
    assert seq_v1.provenance["format"] == "pe"
    assert seq_v1.provenance["architecture"] == "x86-64"
    assert seq_v1.provenance["section_name"] == ".text"
    assert seq_v1.provenance["section_index"] == 0
    assert seq_v1.provenance["virtual_address_start"] == "0x140001000"
    assert seq_v1.provenance["virtual_address_end"] == "0x140001034"
    assert seq_v1.provenance["byte_count"] == 52
    assert seq_v1.provenance["instruction_count"] == 19
    assert seq_v1.provenance["file_sha256"] == hashlib.sha256(v1).hexdigest()
    assert seq_v1.instructions[0].source_position is None
    assert seq_v1.instructions[0].address == "0x140001000"

    # Seleção explícita de outra região executável (.altcode)
    seq_alt = extract_pe_section(v1, section=".altcode")
    assert seq_alt.length == 5
    assert seq_alt.provenance is not None
    assert seq_alt.provenance["section_name"] == ".altcode"
    assert seq_alt.provenance["virtual_address_start"] == "0x140003000"

    # Paridade de normalização entre PE, texto e JSON
    originals = [inst.original for inst in seq_v1.instructions]
    as_text = import_sequence(side="a", fmt="text", content="\n".join(originals))
    as_json = import_sequence(side="a", fmt="json", content=originals)
    assert seq_v1.sha256 == as_text.sha256 == as_json.sha256
    for mode in ("literal", "operand_types", "opcode"):
        t_pe = [i.token for i in normalize_sequence(seq_v1, mode, side="a")]  # type: ignore[arg-type]
        t_txt = [i.token for i in normalize_sequence(as_text, mode, side="a")]  # type: ignore[arg-type]
        t_js = [i.token for i in normalize_sequence(as_json, mode, side="a")]  # type: ignore[arg-type]
        assert t_pe == t_txt == t_js

    # Cota de quantidade de instruções desmontadas
    with pytest.raises(ThreatAlignError) as exc_cnt:
        extract_pe_section(v1, section=".text", limits=PEWorkerLimits(max_instructions=5))
    assert exc_cnt.value.code == "instruction_count_limit_exceeded"

    # Decodificação incompleta (0x06 inválido em x86-64)
    with pytest.raises(ThreatAlignError) as exc_inc:
        extract_pe_section(
            _mutate_pe_section_text(v1, patch_bytes_at_end=b"\x06\x90"),
            section=".text",
        )
    assert exc_inc.value.code == "incomplete_disassembly"
    assert exc_inc.value.details["unconsumed_bytes"] == 2

    # O processo principal continua sem importar lief nem capstone
    assert "lief" not in sys.modules
    assert "capstone" not in sys.modules


@requires_capstone
@pytest.mark.skipif(not HAS_OBJDUMP, reason="GNU objdump não disponível no ambiente.")
@requires_sandbox
def test_pe_worker_matches_gnu_objdump_parity() -> None:
    line_re = re.compile(r"^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s)+)\s*(.+?)\s*$")
    for pe_path in (V1_PATH, V2_PATH):
        proc = subprocess.run(
            ["objdump", "-d", "-M", "intel", "--section=.text", str(pe_path)],
            capture_output=True,
            text=True,
            check=True,
        )
        od_insns = []
        for raw_line in proc.stdout.splitlines():
            m = line_re.match(raw_line)
            if not m:
                continue
            addr_hex, bytes_part, text_part = m.groups()
            od_insns.append(
                (
                    f"0x{int(addr_hex, 16):x}",
                    len(bytes.fromhex("".join(bytes_part.split()))),
                    text_part.split()[0].upper(),
                )
            )

        seq = extract_pe_section(pe_path.read_bytes(), section=".text")
        assert seq.length == len(od_insns)
        for inst, (od_addr, _od_sz, od_mnem) in zip(seq.instructions, od_insns, strict=True):
            assert inst.address == od_addr
            assert inst.mnemonic == od_mnem


@requires_capstone
@requires_sandbox
def test_pe_http_endpoints_inspect_and_align_end_to_end() -> None:
    client = TestClient(create_app())
    v1 = V1_PATH.read_bytes()
    v2 = V2_PATH.read_bytes()

    # 1) POST /inspect/pe
    insp = client.post("/inspect/pe", json={"content_base64": _b64(v1)})
    assert insp.status_code == 200
    insp_body = insp.json()
    assert insp_body["format"] == "pe"
    assert insp_body["architecture"] == "x86-64"
    assert insp_body["executable_sections"] == [".text", ".altcode"]

    # 2) POST /align/pe nos 3 modos de normalização (mesmos escores da TA-07)
    expected_scores = {"literal": 25, "operand_types": 31, "opcode": 34}
    for mode, expected_score in expected_scores.items():
        resp = client.post(
            "/align/pe",
            json={
                "a": {"content_base64": _b64(v1), "section": ".text"},
                "b": {"content_base64": _b64(v2), "section": ".text"},
                "algorithm": "needleman_wunsch",
                "normalization": mode,
            },
        )
        assert resp.status_code == 200, mode
        body = resp.json()
        assert body["score"] == expected_score
        assert body["status"] == "aligned"
        assert body["inputs"]["a"]["format"] == "pe"
        assert body["inputs"]["b"]["format"] == "pe"
        assert body["inputs"]["a"]["provenance"]["section_name"] == ".text"
        assert body["inputs"]["a"]["instructions"][0]["source_position"] is None
        assert body["inputs"]["a"]["instructions"][0]["address"] == "0x140001000"

    # 3) Erro em seção não executável seguido de recuperação
    bad = client.post(
        "/align/pe",
        json={
            "a": {"content_base64": _b64(v1), "section": ".rdata"},
            "b": {"content_base64": _b64(v2), "section": ".text"},
            "algorithm": "smith_waterman",
            "normalization": "opcode",
        },
    )
    assert bad.status_code == 422
    assert bad.json()["error"]["code"] == "section_not_executable"

    rec = client.post(
        "/align/pe",
        json={
            "a": {"content_base64": _b64(v1), "section": ".altcode"},
            "b": {"content_base64": _b64(v2), "section": ".altcode"},
            "algorithm": "smith_waterman",
            "normalization": "operand_types",
        },
    )
    assert rec.status_code == 200
    assert rec.json()["score"] == 10
    assert rec.json()["metrics"]["identity"] == 1.0


@requires_sandbox
def test_pe_http_endpoints_transport_validation_and_admission_lock() -> None:
    app = create_app()
    client = TestClient(app)
    v1 = V1_PATH.read_bytes()

    r415 = client.post("/inspect/pe", content=b"{}", headers={"Content-Type": "text/plain"})
    assert r415.status_code == 415
    assert r415.json()["error"]["code"] == "unsupported_media_type"

    bad_b64 = client.post("/inspect/pe", json={"content_base64": "!!!not-base64!!!"})
    assert bad_b64.status_code == 422
    assert bad_b64.json()["error"]["code"] == "invalid_request"
    assert bad_b64.json()["error"]["field"] == "content_base64"

    assert app.state.admission_lock.acquire(blocking=False)
    try:
        r503 = client.post("/inspect/pe", json={"content_base64": _b64(v1)})
        assert r503.status_code == 503
        assert r503.json()["error"]["code"] == "comparison_busy"
    finally:
        app.state.admission_lock.release()

    ok = client.post("/inspect/pe", json={"content_base64": _b64(v1)})
    assert ok.status_code == 200
    assert ok.json()["format"] == "pe"



@pytest.mark.parametrize("mode", ("inspect", "extract"))
def test_pe_worker_protocol_is_independent_of_console_code_page(mode: str) -> None:
    # Reproduz o console cp1252 do Windows: o supervisor decodifica sempre UTF-8.
    worker = Path(__file__).resolve().parents[1] / "analysis" / "native_worker.py"
    proc = subprocess.run(
        [sys.executable, str(worker), "--format", "pe", "--mode", mode],
        input=b"nao e um PE",
        capture_output=True,
        env={**os.environ, "PYTHONIOENCODING": "cp1252", "PYTHONUTF8": "0"},
        timeout=30,
        check=True,
    )
    payload = json.loads(proc.stdout.decode("utf-8"))
    assert payload["ok"] is False
    assert payload["error"]["message"]


@requires_sandbox
def test_pe_worker_cannot_read_host_files(tmp_path: Path) -> None:
    secret = tmp_path / "secret.txt"
    secret.write_text("segredo", encoding="utf-8")
    secret.chmod(0o644)

    for target in (secret, Path(__file__).resolve(), Path("/etc/passwd")):
        with pytest.raises(ThreatAlignError) as exc:
            inspect_pe_binary(V1_PATH.read_bytes(), _simulate_file_read=str(target))
        assert exc.value.code == "worker_file_read_blocked", target


@requires_sandbox
def test_pe_worker_cannot_open_network_sockets() -> None:
    with pytest.raises(ThreatAlignError) as exc:
        inspect_pe_binary(V1_PATH.read_bytes(), _simulate_network=True)
    assert exc.value.code == "worker_network_blocked"


def test_pe_worker_refuses_input_when_isolation_is_unavailable() -> None:
    with pytest.raises(ThreatAlignError) as exc:
        inspect_pe_binary(V1_PATH.read_bytes(), _simulate_isolation_failure=True)
    assert exc.value.code == "isolation_unavailable"
    assert exc.value.http_status == 503
