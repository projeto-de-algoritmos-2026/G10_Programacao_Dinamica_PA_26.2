"""Execução e verificação reproduzível dos experimentos de utilidade (TA-10).

Uso:
    python -m datasets.run_experiments
    python -m datasets.run_experiments --check
    python -m datasets.run_experiments --rebuild-fixtures
    python -m datasets.run_experiments --verify-docker
    python -m datasets.run_experiments --compile-in-docker
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import subprocess
import sys
from io import StringIO
from pathlib import Path
from typing import Any

# Garante que a raiz do repositório esteja no sys.path mesmo ao rodar como script direto
REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.analysis.importer import compute_originals_sha256, import_sequence
from backend.analysis.normalizer import normalize_sequence
from backend.analysis.service import (
    ALGORITHM_VERSION,
    CONTRACT_VERSION,
    NORMALIZATION_VERSION,
    compare_sequences,
)

DATASETS_DIR = REPO_ROOT / "datasets"
FIXTURES_DIR = DATASETS_DIR / "fixtures"
RESULTS_DIR = DATASETS_DIR / "results"
MANIFEST_PATH = DATASETS_DIR / "manifest.json"
GENERATE_SCRIPT_REL = "datasets/generate_listings.sh"
RAW_RESULTS_PATH = RESULTS_DIR / "raw_results.json"
SUMMARY_CSV_PATH = RESULTS_DIR / "summary_metrics.csv"

ALGORITHMS: tuple[str, ...] = ("needleman_wunsch", "smith_waterman")
NORMALIZATIONS: tuple[str, ...] = ("literal", "operand_types", "opcode")
FIXED_SCORING: dict[str, int] = {"match": 2, "mismatch": -1, "gap": -2}

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_OBJDUMP_HEADER_RE = re.compile(r"^(\S+):\s+file format (\S+)\s*$")
_OBJDUMP_SECTION_RE = re.compile(r"^Disassembly of section (\S+):\s*$")
_OBJDUMP_SYMBOL_RE = re.compile(r"^[0-9a-fA-F]+\s+<([^>]+)>:\s*$")
_OBJDUMP_INSN_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s+(.+?)\s*$")
_SLICE_RE = re.compile(r"^\[(\d+)\.\.(\d+)\)$")
_DOCKER_SHA_LINE_RE = re.compile(r"^([0-9a-f]{64})\s+datasets/build/([A-Za-z0-9_]+)\.o\s*$")


def compute_text_hashes(path: Path) -> tuple[str, str, str]:
    """Retorna `(sha256_lf, sha256_crlf, sha256_raw)` para um arquivo de texto UTF-8."""
    raw_bytes = path.read_bytes()
    lf_bytes = raw_bytes.replace(b"\r\n", b"\n")
    crlf_bytes = lf_bytes.replace(b"\n", b"\r\n")
    return (
        hashlib.sha256(lf_bytes).hexdigest(),
        hashlib.sha256(crlf_bytes).hexdigest(),
        hashlib.sha256(raw_bytes).hexdigest(),
    )


def verify_text_file_hashes(
    path: Path,
    *,
    expected_lf: str,
    expected_crlf: str | None = None,
    label: str,
) -> None:
    """Valida que o arquivo existe e corresponde ao digest canônico LF (e CRLF no Windows)."""
    if not path.exists():
        raise FileNotFoundError(f"Arquivo obrigatório ausente ({label}): {path}")

    actual_lf, actual_crlf, actual_raw = compute_text_hashes(path)
    if actual_lf != expected_lf:
        raise AssertionError(
            f"Hash SHA-256 (LF) divergente para {label} ({path}): "
            f"esperado {expected_lf}, obtido {actual_lf}"
        )
    if expected_crlf is not None and actual_crlf != expected_crlf:
        raise AssertionError(
            f"Hash SHA-256 (CRLF) divergente para {label} ({path}): "
            f"esperado {expected_crlf}, obtido {actual_crlf}"
        )
    if actual_raw not in (actual_lf, actual_crlf):
        raise AssertionError(
            f"Quebras de linha mistas (LF e CRLF no mesmo arquivo) detectadas em {path}."
        )


def parse_instruction_slice(slice_spec: str, total_count: int, *, context: str) -> tuple[int, int]:
    """Valida e converte uma fatia `[início..fim)` baseada em zero."""
    match = _SLICE_RE.match(slice_spec)
    if match is None:
        raise AssertionError(
            f"Fatia de instruções inválida em {context}: '{slice_spec}' (esperado '[início..fim)')."
        )
    start = int(match.group(1))
    end = int(match.group(2))
    if not (0 <= start < end <= total_count):
        raise AssertionError(
            f"Limites da fatia '{slice_spec}' fora do intervalo válido [0..{total_count}) em {context}."
        )
    return start, end


def extract_listing_region(
    listing_path: Path,
    *,
    expected_object_path: str,
    expected_elf_format: str,
    expected_section: str,
    expected_symbol: str,
    expected_slice: str | None = None,
) -> tuple[list[str], str, str]:
    """Valida cabeçalho ELF, seção, símbolo e fatia na listagem objdump Intel.

    Retorna `(sliced_instructions, start_addr_hex, last_addr_hex)`.
    """
    text = listing_path.read_text(encoding="utf-8")
    header_found: tuple[str, str] | None = None
    current_section: str | None = None
    in_target_symbol = False
    symbol_found_in_section = False
    instructions: list[str] = []
    addresses: list[int] = []

    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue

        hdr_match = _OBJDUMP_HEADER_RE.match(stripped)
        if hdr_match is not None:
            header_found = (hdr_match.group(1), hdr_match.group(2))
            continue

        sec_match = _OBJDUMP_SECTION_RE.match(stripped)
        if sec_match is not None:
            if in_target_symbol:
                break
            current_section = sec_match.group(1)
            continue

        sym_match = _OBJDUMP_SYMBOL_RE.match(stripped)
        if sym_match is not None:
            sym_name = sym_match.group(1)
            if current_section == expected_section and sym_name == expected_symbol:
                in_target_symbol = True
                symbol_found_in_section = True
                continue
            if in_target_symbol:
                break
            continue

        if in_target_symbol:
            insn_match = _OBJDUMP_INSN_RE.match(raw_line)
            if insn_match is not None:
                addresses.append(int(insn_match.group(1), 16))
                instructions.append(insn_match.group(2).strip())

    if header_found is None:
        raise AssertionError(
            f"Cabeçalho de formato ELF do objdump ausente em {listing_path}."
        )
    obj_path_in_listing, elf_fmt_in_listing = header_found
    if obj_path_in_listing != expected_object_path:
        raise AssertionError(
            f"Caminho do objeto no cabeçalho de {listing_path} ('{obj_path_in_listing}') "
            f"diverge do esperado ('{expected_object_path}')."
        )
    if not expected_elf_format.startswith(elf_fmt_in_listing):
        raise AssertionError(
            f"Formato ELF em {listing_path} ('{elf_fmt_in_listing}') "
            f"incompatível com '{expected_elf_format}'."
        )
    if not symbol_found_in_section or not instructions:
        raise AssertionError(
            f"Símbolo '<{expected_symbol}>' não encontrado na seção '{expected_section}' de {listing_path}."
        )

    if expected_slice is None:
        start_idx, end_idx = 0, len(instructions)
    else:
        start_idx, end_idx = parse_instruction_slice(
            expected_slice,
            len(instructions),
            context=f"{listing_path} ({expected_section} <{expected_symbol}>)",
        )
    sliced_insns = instructions[start_idx:end_idx]
    sliced_addrs = addresses[start_idx:end_idx]
    return sliced_insns, f"0x{sliced_addrs[0]:02x}", f"0x{sliced_addrs[-1]:02x}"


def _write_lf_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content.encode("utf-8"))


def load_manifest() -> dict[str, Any]:
    """Carrega e valida a estrutura básica do manifesto versionado."""
    if not MANIFEST_PATH.exists():
        raise FileNotFoundError(
            f"Manifesto obrigatório ausente: {MANIFEST_PATH}. "
            "O manifesto é a fonte de verdade pré-registrada e não pode estar ausente."
        )
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or "fixtures" not in manifest or "pairs" not in manifest:
        raise AssertionError(f"Estrutura inválida no manifesto {MANIFEST_PATH}.")

    params = manifest.get("fixed_parameters", {})
    if (
        params.get("contract_version") != CONTRACT_VERSION
        or params.get("algorithm_version") != ALGORITHM_VERSION
        or params.get("normalization_version") != NORMALIZATION_VERSION
        or tuple(params.get("algorithms", ())) != ALGORITHMS
        or tuple(params.get("normalizations", ())) != NORMALIZATIONS
        or params.get("scoring") != FIXED_SCORING
    ):
        raise AssertionError(
            "Os parâmetros fixos em datasets/manifest.json divergem do protocolo TA-10."
        )
    return manifest


def verify_provenance_for_compiled_fixture(fx: dict[str, Any]) -> list[str]:
    """Verifica proveniência C -> listagem objdump -> região/fatia para uma fixture compilada.

    Não altera hashes registrados e falha se a fonte C ou a listagem tiverem sido modificadas.
    """
    fid = fx["id"]
    origin = fx["origin"]
    region = fx["region"]

    src_path = REPO_ROOT / origin["c_source_path"]
    listing_path = REPO_ROOT / origin["listing_path"]

    verify_text_file_hashes(
        src_path,
        expected_lf=origin["c_source_sha256"],
        expected_crlf=origin.get("c_source_sha256_crlf"),
        label=f"fonte C de {fid}",
    )
    verify_text_file_hashes(
        listing_path,
        expected_lf=origin["listing_sha256"],
        expected_crlf=origin.get("listing_sha256_crlf"),
        label=f"listagem objdump de {fid}",
    )

    elf_sha = origin.get("elf_object_sha256", "")
    if not isinstance(elf_sha, str) or not _HEX64_RE.match(elf_sha):
        raise AssertionError(
            f"elf_object_sha256 inválido em '{fid}': esperado hash SHA-256 de 64 hex minúsculos."
        )

    extracted_insns, start_addr, end_addr = extract_listing_region(
        listing_path,
        expected_object_path=f"datasets/build/{fid}.o",
        expected_elf_format=origin["elf_object_format"],
        expected_section=region["section"],
        expected_symbol=region["symbol"],
        expected_slice=region["instruction_slice"],
    )

    if start_addr != region["start_address"] or end_addr != region["last_instruction_address"]:
        raise AssertionError(
            f"Faixa de endereços extraída ({start_addr}..{end_addr}) diverge da declarada "
            f"({region['start_address']}..{region['last_instruction_address']}) em '{fid}'."
        )
    if len(extracted_insns) != fx["instruction_count"]:
        raise AssertionError(
            f"Quantidade de instruções extraídas ({len(extracted_insns)}) diverge de "
            f"instruction_count ({fx['instruction_count']}) em '{fid}'."
        )
    return extracted_insns


def expected_pair_region_label(fx: dict[str, Any]) -> str:
    """Retorna o descritor canônico de região esperado nos pares do manifesto."""
    region = fx["region"]
    if fx["category"] == "compiled_c":
        return f"section {region['section']}, <{region['symbol']}> {region['instruction_slice']}"
    return str(region["extraction_rule"])


def rebuild_fixtures_from_verified_provenance(manifest: dict[str, Any]) -> None:
    """Reconstrói datasets/fixtures/*.{txt,json} a partir de proveniência já verificada.

    Preserva todos os hashes de proveniência (c_source_sha256, elf_object_sha256, listing_sha256)
    e recusa reconstrução caso alguma fonte C ou listagem tenha sido alterada sem recompilação.
    """
    FIXTURES_DIR.mkdir(parents=True, exist_ok=True)

    for fx in manifest["fixtures"]:
        fid = fx["id"]
        if fx["category"] == "compiled_c":
            instructions = verify_provenance_for_compiled_fixture(fx)
        elif fx["category"] == "synthetic":
            raw_insns = fx["origin"].get("instructions")
            if not isinstance(raw_insns, list) or not raw_insns:
                raise AssertionError(
                    f"Fixture sintética '{fid}' sem lista 'origin.instructions' no manifesto."
                )
            start_idx, end_idx = parse_instruction_slice(
                fx["region"]["instruction_slice"],
                len(raw_insns),
                context=f"fixture sintética {fid}",
            )
            instructions = [str(x) for x in raw_insns[start_idx:end_idx]]
            if len(instructions) != fx["instruction_count"]:
                raise AssertionError(
                    f"instruction_count divergente na fixture sintética '{fid}'."
                )
        else:
            raise AssertionError(f"Categoria de fixture desconhecida: '{fx['category']}'.")

        canonical_sha = compute_originals_sha256(instructions)
        if canonical_sha != fx["canonical_originals_sha256"]:
            raise AssertionError(
                f"SHA-256 canônico calculado ({canonical_sha}) diverge do manifesto "
                f"({fx['canonical_originals_sha256']}) para '{fid}'."
            )

        txt_path = REPO_ROOT / fx["files"]["text"]["path"]
        json_path = REPO_ROOT / fx["files"]["json"]["path"]

        _write_lf_text(txt_path, "\n".join(instructions) + "\n")
        _write_lf_text(
            json_path,
            json.dumps(instructions, indent=2, ensure_ascii=False) + "\n",
        )

        verify_text_file_hashes(
            txt_path,
            expected_lf=fx["files"]["text"]["sha256"],
            expected_crlf=fx["files"]["text"].get("sha256_crlf"),
            label=f"fixture text de {fid}",
        )
        verify_text_file_hashes(
            json_path,
            expected_lf=fx["files"]["json"]["sha256"],
            expected_crlf=fx["files"]["json"].get("sha256_crlf"),
            label=f"fixture json de {fid}",
        )


def run_docker_listings_generation(*, update_manifest: bool) -> dict[str, str]:
    """Executa datasets/generate_listings.sh em container Linux x86-64 e valida/atualiza hashes."""
    manifest = load_manifest()
    cmd = [
        "docker",
        "run",
        "--rm",
        "-v",
        ".:/work",
        "-w",
        "/work",
        "postgres:17-alpine",
        "sh",
        GENERATE_SCRIPT_REL,
    ]
    proc = subprocess.run(
        cmd,
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Falha ao executar '{' '.join(cmd)}' (código {proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )

    object_hashes: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        m = _DOCKER_SHA_LINE_RE.match(line.strip())
        if m is not None:
            object_hashes[m.group(2)] = m.group(1)

    compiled_fixtures = [
        fx for fx in manifest["fixtures"] if fx["category"] == "compiled_c"
    ]
    for fx in compiled_fixtures:
        fid = fx["id"]
        if fid not in object_hashes:
            raise AssertionError(
                f"O script Docker não reportou o hash SHA-256 do objeto '{fid}.o'."
            )

        origin = fx["origin"]
        src_path = REPO_ROOT / origin["c_source_path"]
        listing_path = REPO_ROOT / origin["listing_path"]
        src_lf, src_crlf, _ = compute_text_hashes(src_path)
        lst_lf, lst_crlf, _ = compute_text_hashes(listing_path)
        obj_sha = object_hashes[fid]

        if update_manifest:
            origin["c_source_sha256"] = src_lf
            origin["c_source_sha256_crlf"] = src_crlf
            origin["elf_object_sha256"] = obj_sha
            origin["listing_sha256"] = lst_lf
            origin["listing_sha256_crlf"] = lst_crlf

            # Atualiza também a fatia/contagem/endereços e fixtures a partir da listagem recém-gerada
            insns, start_addr, end_addr = extract_listing_region(
                listing_path,
                expected_object_path=f"datasets/build/{fid}.o",
                expected_elf_format=origin["elf_object_format"],
                expected_section=fx["region"]["section"],
                expected_symbol=fx["region"]["symbol"],
                expected_slice=None,
            )
            fx["region"]["start_address"] = start_addr
            fx["region"]["last_instruction_address"] = end_addr
            fx["region"]["instruction_slice"] = f"[0..{len(insns)})"
            fx["instruction_count"] = len(insns)
            fx["canonical_originals_sha256"] = compute_originals_sha256(insns)

            txt_path = REPO_ROOT / fx["files"]["text"]["path"]
            json_path = REPO_ROOT / fx["files"]["json"]["path"]
            _write_lf_text(txt_path, "\n".join(insns) + "\n")
            _write_lf_text(
                json_path,
                json.dumps(insns, indent=2, ensure_ascii=False) + "\n",
            )
            txt_lf, txt_crlf, _ = compute_text_hashes(txt_path)
            js_lf, js_crlf, _ = compute_text_hashes(json_path)
            fx["files"]["text"]["sha256"] = txt_lf
            fx["files"]["text"]["sha256_crlf"] = txt_crlf
            fx["files"]["json"]["sha256"] = js_lf
            fx["files"]["json"]["sha256_crlf"] = js_crlf
        else:
            if src_lf != origin["c_source_sha256"]:
                raise AssertionError(
                    f"c_source_sha256 divergente em '{fid}': manifesto={origin['c_source_sha256']}, atual={src_lf}"
                )
            if obj_sha != origin["elf_object_sha256"]:
                raise AssertionError(
                    f"elf_object_sha256 divergente após recompilação Docker em '{fid}': "
                    f"manifesto={origin['elf_object_sha256']}, compilado={obj_sha}"
                )
            if lst_lf != origin["listing_sha256"]:
                raise AssertionError(
                    f"listing_sha256 divergente após desmontagem Docker em '{fid}': "
                    f"manifesto={origin['listing_sha256']}, desmontado={lst_lf}"
                )

    if update_manifest:
        _write_lf_text(
            MANIFEST_PATH,
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        )

    return object_hashes


def verify_manifest_and_fixtures(manifest: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Valida todos os hashes, proveniência, regiões/fatias, pares e equivalência text/json."""
    fixtures_by_id: dict[str, dict[str, Any]] = {}

    if not manifest.get("fixtures"):
        raise AssertionError("O manifesto não contém fixtures declaradas.")
    if not manifest.get("pairs"):
        raise AssertionError("O manifesto não contém pares experimentais declarados.")

    for fx in manifest["fixtures"]:
        fid = fx["id"]
        if fid in fixtures_by_id:
            raise AssertionError(f"ID de fixture duplicado no manifesto: '{fid}'.")

        txt_path = REPO_ROOT / fx["files"]["text"]["path"]
        json_path = REPO_ROOT / fx["files"]["json"]["path"]

        verify_text_file_hashes(
            txt_path,
            expected_lf=fx["files"]["text"]["sha256"],
            expected_crlf=fx["files"]["text"].get("sha256_crlf"),
            label=f"fixture text de {fid}",
        )
        verify_text_file_hashes(
            json_path,
            expected_lf=fx["files"]["json"]["sha256"],
            expected_crlf=fx["files"]["json"].get("sha256_crlf"),
            label=f"fixture json de {fid}",
        )

        txt_content = txt_path.read_text(encoding="utf-8")
        json_content = json.loads(json_path.read_text(encoding="utf-8"))

        if fx["category"] == "compiled_c":
            extracted_insns = verify_provenance_for_compiled_fixture(fx)
            if extracted_insns != json_content:
                raise AssertionError(
                    f"As instruções da fixture '{fid}' divergem da extração direta de "
                    f"{fx['origin']['listing_path']}."
                )
        elif fx["category"] == "synthetic":
            raw_insns = fx["origin"].get("instructions")
            if not isinstance(raw_insns, list) or not raw_insns:
                raise AssertionError(
                    f"Fixture sintética '{fid}' deve declarar 'origin.instructions' no manifesto."
                )
            start_idx, end_idx = parse_instruction_slice(
                fx["region"]["instruction_slice"],
                len(raw_insns),
                context=f"fixture sintética {fid}",
            )
            sliced_synthetic = [str(x) for x in raw_insns[start_idx:end_idx]]
            if sliced_synthetic != json_content:
                raise AssertionError(
                    f"O conteúdo da fixture sintética '{fid}' diverge da fatia declarada no manifesto."
                )
        else:
            raise AssertionError(f"Categoria de fixture inválida: '{fx['category']}'.")

        seq_text = import_sequence(side="a", fmt="text", content=txt_content)
        seq_json = import_sequence(side="b", fmt="json", content=json_content)

        if seq_text.length != fx["instruction_count"] or seq_json.length != fx["instruction_count"]:
            raise AssertionError(f"Comprimento divergente na fixture '{fid}'.")
        if (
            seq_text.sha256 != fx["canonical_originals_sha256"]
            or seq_json.sha256 != fx["canonical_originals_sha256"]
        ):
            raise AssertionError(f"SHA-256 canônico divergente na fixture '{fid}'.")

        for mode in NORMALIZATIONS:
            norm_text = normalize_sequence(seq_text, mode, side="a")  # type: ignore[arg-type]
            norm_json = normalize_sequence(seq_json, mode, side="b")  # type: ignore[arg-type]
            if [n.token for n in norm_text] != [n.token for n in norm_json]:
                raise AssertionError(
                    f"Tokens normalizados em '{mode}' divergem entre text e json para '{fid}'."
                )

        fixtures_by_id[fid] = {
            "meta": fx,
            "text_content": txt_content,
            "json_content": json_content,
        }

    # Valida metadados e regiões declaradas em todos os pares do manifesto
    seen_pairs: set[str] = set()
    for pair in manifest["pairs"]:
        pid = pair["pair_id"]
        if pid in seen_pairs:
            raise AssertionError(f"pair_id duplicado no manifesto: '{pid}'.")
        seen_pairs.add(pid)

        for side_key in ("side_a", "side_b"):
            side = pair[side_key]
            fid = side["fixture_id"]
            if fid not in fixtures_by_id:
                raise AssertionError(
                    f"Par '{pid}' referencia fixture inexistente '{fid}' em '{side_key}'."
                )
            if side["default_format"] not in ("text", "json"):
                raise AssertionError(
                    f"Formato inválido '{side['default_format']}' em {pid}.{side_key}."
                )
            expected_reg = expected_pair_region_label(fixtures_by_id[fid]["meta"])
            if side.get("region") != expected_reg:
                raise AssertionError(
                    f"Região declarada em {pid}.{side_key} ('{side.get('region')}') "
                    f"incompatível com a região da fixture '{fid}' ('{expected_reg}')."
                )

    return fixtures_by_id


def _strip_volatile_fields(data: Any) -> Any:
    """Remove campos variáveis de tempo (elapsed_ms) para comparação determinística."""
    if isinstance(data, dict):
        return {
            k: _strip_volatile_fields(v)
            for k, v in data.items()
            if k not in ("elapsed_ms",)
        }
    if isinstance(data, list):
        return [_strip_volatile_fields(item) for item in data]
    return data


def execute_protocol(
    manifest: dict[str, Any],
    fixtures_by_id: dict[str, dict[str, Any]],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Executa todos os pares do manifesto nos 2 algoritmos e 3 modos via compare_sequences."""
    runs: list[dict[str, Any]] = []
    csv_rows: list[dict[str, Any]] = []

    for pair in manifest["pairs"]:
        pair_id = pair["pair_id"]
        fid_a = pair["side_a"]["fixture_id"]
        fid_b = pair["side_b"]["fixture_id"]
        fmt_a = pair["side_a"]["default_format"]
        fmt_b = pair["side_b"]["default_format"]

        fx_a = fixtures_by_id[fid_a]
        fx_b = fixtures_by_id[fid_b]

        content_a = fx_a["text_content"] if fmt_a == "text" else fx_a["json_content"]
        content_b = fx_b["text_content"] if fmt_b == "text" else fx_b["json_content"]

        for algorithm in ALGORITHMS:
            for normalization in NORMALIZATIONS:
                payload = {
                    "a": {"format": fmt_a, "content": content_a},
                    "b": {"format": fmt_b, "content": content_b},
                    "algorithm": algorithm,
                    "normalization": normalization,
                    "scoring": dict(FIXED_SCORING),
                }
                response = compare_sequences(payload)

                # Verifica equivalência estrita com ambos em text e ambos em json
                resp_both_text = compare_sequences(
                    {
                        "a": {"format": "text", "content": fx_a["text_content"]},
                        "b": {"format": "text", "content": fx_b["text_content"]},
                        "algorithm": algorithm,
                        "normalization": normalization,
                        "scoring": dict(FIXED_SCORING),
                    }
                )
                resp_both_json = compare_sequences(
                    {
                        "a": {"format": "json", "content": fx_a["json_content"]},
                        "b": {"format": "json", "content": fx_b["json_content"]},
                        "algorithm": algorithm,
                        "normalization": normalization,
                        "scoring": dict(FIXED_SCORING),
                    }
                )

                for alt_resp in (resp_both_text, resp_both_json):
                    if (
                        alt_resp["score"] != response["score"]
                        or alt_resp["status"] != response["status"]
                        or alt_resp["columns"] != response["columns"]
                        or alt_resp["intervals"] != response["intervals"]
                        or alt_resp["metrics"] != response["metrics"]
                        or alt_resp["inputs"]["a"]["sha256"] != response["inputs"]["a"]["sha256"]
                        or alt_resp["inputs"]["b"]["sha256"] != response["inputs"]["b"]["sha256"]
                    ):
                        raise AssertionError(
                            f"Divergência entre formatos text/json em {pair_id} ({algorithm}, {normalization})."
                        )

                det_response = _strip_volatile_fields(response)

                runs.append(
                    {
                        "pair_id": pair_id,
                        "category": pair["category"],
                        "title": pair["title"],
                        "side_a_fixture": fid_a,
                        "side_b_fixture": fid_b,
                        "length_comparable": pair["length_comparable"],
                        "algorithm": algorithm,
                        "normalization": normalization,
                        "response": det_response,
                    }
                )

                metrics = response["metrics"]
                iv_a = response["intervals"]["a"]
                iv_b = response["intervals"]["b"]
                stats = response["algorithm_stats"]

                csv_rows.append(
                    {
                        "pair_id": pair_id,
                        "category": pair["category"],
                        "side_a": fid_a,
                        "side_b": fid_b,
                        "format_a": fmt_a,
                        "format_b": fmt_b,
                        "len_a": response["inputs"]["a"]["length"],
                        "len_b": response["inputs"]["b"]["length"],
                        "length_comparable": pair["length_comparable"],
                        "algorithm": algorithm,
                        "normalization": normalization,
                        "status": response["status"],
                        "score": response["score"],
                        "matches": metrics["matches"],
                        "substitutions": metrics["substitutions"],
                        "gaps": metrics["gaps"],
                        "total_columns": len(response["columns"]),
                        "identity": (
                            f"{metrics['identity']:.6f}"
                            if metrics["identity"] is not None
                            else ""
                        ),
                        "coverage_a": (
                            f"{metrics['coverage_a']:.6f}"
                            if metrics["coverage_a"] is not None
                            else ""
                        ),
                        "coverage_b": (
                            f"{metrics['coverage_b']:.6f}"
                            if metrics["coverage_b"] is not None
                            else ""
                        ),
                        "interval_a": (
                            f"[{iv_a['start']},{iv_a['end']})"
                            if iv_a is not None
                            else "null"
                        ),
                        "interval_b": (
                            f"[{iv_b['start']},{iv_b['end']})"
                            if iv_b is not None
                            else "null"
                        ),
                        "cells_evaluated": stats["cells_evaluated"],
                        "cells_allocated": stats["cells_allocated"],
                    }
                )

    raw_bundle: dict[str, Any] = {
        "schema_version": "1.0",
        "issue": "TA-10 (#10)",
        "service_entrypoint": "backend.analysis.service.compare_sequences",
        "contract_version": CONTRACT_VERSION,
        "algorithm_version": ALGORITHM_VERSION,
        "normalization_version": NORMALIZATION_VERSION,
        "scoring": dict(FIXED_SCORING),
        "total_pairs": len(manifest["pairs"]),
        "total_runs": len(runs),
        "runs": runs,
    }
    return raw_bundle, csv_rows


def serialize_csv(rows: list[dict[str, Any]]) -> str:
    """Gera o conteúdo CSV tabular com quebras de linha LF."""
    if not rows:
        return ""
    fieldnames = list(rows[0].keys())
    buf = StringIO()
    writer = csv.DictWriter(buf, fieldnames=fieldnames, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue()


def print_summary_table(csv_rows: list[dict[str, Any]]) -> None:
    """Exibe no terminal um resumo tabular legível das 48 execuções."""
    header = (
        f"{'PAIR_ID':36s} | {'ALGORITHM':16s} | {'NORMALIZATION':13s} | "
        f"{'LEN':5s} | {'SCORE':5s} | {'M/S/G':8s} | {'IDENT':7s} | {'COV_A':7s} | {'COV_B':7s} | {'INTERVALS'}"
    )
    print(header)
    print("-" * len(header))
    for r in csv_rows:
        len_pair = f"{r['len_a']}x{r['len_b']}"
        msg = f"{r['matches']}/{r['substitutions']}/{r['gaps']}"
        ident_pct = f"{float(r['identity']) * 100:6.2f}%" if r["identity"] else "  null "
        cov_a_pct = f"{float(r['coverage_a']) * 100:6.2f}%" if r["coverage_a"] else "  null "
        cov_b_pct = f"{float(r['coverage_b']) * 100:6.2f}%" if r["coverage_b"] else "  null "
        ivs = f"A{r['interval_a']} B{r['interval_b']}"
        print(
            f"{r['pair_id']:36s} | {r['algorithm']:16s} | {r['normalization']:13s} | "
            f"{len_pair:5s} | {r['score']:5d} | {msg:8s} | {ident_pct} | {cov_a_pct} | {cov_b_pct} | {ivs}"
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Executa ou verifica o dataset e os experimentos de utilidade da TA-10."
    )
    parser.add_argument(
        "--rebuild-fixtures",
        action="store_true",
        help=(
            "Reconstrói datasets/fixtures/*.{txt,json} a partir das listagens versionadas, "
            "preservando hashes de proveniência e recusando fontes C ou listagens alteradas."
        ),
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help=(
            "Verificação offline (sem Docker): exige manifesto existente, valida hashes LF/CRLF "
            "das fontes C, listagens e fixtures, cabeçalhos ELF64, seções/símbolos/fatias e "
            "reprodução exata dos resultados brutos."
        ),
    )
    parser.add_argument(
        "--verify-docker",
        action="store_true",
        help=(
            "Recompila as fontes C em container Linux x86-64 via datasets/generate_listings.sh "
            "e verifica elf_object_sha256 (.o) e listing_sha256 contra o manifesto."
        ),
    )
    parser.add_argument(
        "--compile-in-docker",
        action="store_true",
        help=(
            "Recompila as fontes C e regera listagens objdump via Docker (datasets/generate_listings.sh), "
            "atualizando proveniência (c_source_sha256, elf_object_sha256, listing_sha256) e fixtures."
        ),
    )
    args = parser.parse_args(argv)

    if args.compile_in_docker:
        obj_hashes = run_docker_listings_generation(update_manifest=True)
        print(
            f"[OK] Compilação e desmontagem via Docker concluídas ({len(obj_hashes)} objetos ELF64 .o)."
        )

    if args.verify_docker:
        obj_hashes = run_docker_listings_generation(update_manifest=False)
        print(
            f"[OK] Hashes elf_object_sha256 (.o) e listagens objdump verificados via Docker "
            f"({len(obj_hashes)} objetos ELF64 .o)."
        )

    manifest = load_manifest()

    if args.rebuild_fixtures:
        rebuild_fixtures_from_verified_provenance(manifest)

    fixtures_by_id = verify_manifest_and_fixtures(manifest)
    raw_bundle, csv_rows = execute_protocol(manifest, fixtures_by_id)

    expected_raw_json = json.dumps(raw_bundle, indent=2, ensure_ascii=False) + "\n"
    expected_csv_text = serialize_csv(csv_rows)

    if args.check or args.verify_docker:
        if not RAW_RESULTS_PATH.exists():
            raise FileNotFoundError(f"Resultado bruto ausente: {RAW_RESULTS_PATH}")
        if not SUMMARY_CSV_PATH.exists():
            raise FileNotFoundError(f"Resumo CSV ausente: {SUMMARY_CSV_PATH}")

        current_raw = RAW_RESULTS_PATH.read_text(encoding="utf-8")
        current_csv = SUMMARY_CSV_PATH.read_text(encoding="utf-8")

        if current_raw != expected_raw_json:
            raise AssertionError(
                "datasets/results/raw_results.json diverge da reexecução determinística."
            )
        if current_csv != expected_csv_text:
            raise AssertionError(
                "datasets/results/summary_metrics.csv diverge da reexecução determinística."
            )

        print_summary_table(csv_rows)
        mode_label = (
            "offline + recompilação Docker (--verify-docker)"
            if args.verify_docker
            else "offline (--check)"
        )
        print(
            f"\n[OK] Verificação {mode_label} concluída: {len(fixtures_by_id)} fixtures "
            f"(text + json), cabeçalhos ELF64/seções/fatias, {len(manifest['pairs'])} pares e "
            f"{len(csv_rows)} execuções reproduzidos sem divergências."
        )
        return 0

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    _write_lf_text(RAW_RESULTS_PATH, expected_raw_json)
    _write_lf_text(SUMMARY_CSV_PATH, expected_csv_text)

    print_summary_table(csv_rows)
    print(
        f"\n[OK] Experimentos executados e gravados em {RAW_RESULTS_PATH.relative_to(REPO_ROOT)} "
        f"e {SUMMARY_CSV_PATH.relative_to(REPO_ROOT)} ({len(csv_rows)} comparações)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
