"""Execução e verificação reproduzível dos experimentos de utilidade (TA-10).

Uso:
    python -m datasets.run_experiments
    python -m datasets.run_experiments --check
    python -m datasets.run_experiments --rebuild-fixtures
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import platform
import re
import sys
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
SRC_DIR = DATASETS_DIR / "src"
LISTINGS_DIR = DATASETS_DIR / "listings"
FIXTURES_DIR = DATASETS_DIR / "fixtures"
RESULTS_DIR = DATASETS_DIR / "results"
MANIFEST_PATH = DATASETS_DIR / "manifest.json"
RAW_RESULTS_PATH = RESULTS_DIR / "raw_results.json"
SUMMARY_CSV_PATH = RESULTS_DIR / "summary_metrics.csv"

ALGORITHMS: tuple[str, ...] = ("needleman_wunsch", "smith_waterman")
NORMALIZATIONS: tuple[str, ...] = ("literal", "operand_types", "opcode")
FIXED_SCORING: dict[str, int] = {"match": 2, "mismatch": -1, "gap": -2}

_OBJDUMP_SYMBOL_RE = re.compile(r"^[0-9a-fA-F]+\s+<([^>]+)>:\s*$")
_OBJDUMP_INSN_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s+(.+?)\s*$")


def sha256_file(path: Path) -> str:
    """Calcula o SHA-256 hexadecimal minúsculo normalizando quebras CRLF para LF."""
    normalized_bytes = path.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(normalized_bytes).hexdigest()


def extract_listing_region(
    listing_path: Path,
    expected_symbol: str,
) -> tuple[list[str], str, str]:
    """Extrai as instruções de um símbolo na listagem objdump Intel.

    Retorna `(instructions, start_addr_hex, end_addr_hex_inclusive)`.
    """
    text = listing_path.read_text(encoding="utf-8")
    in_symbol = False
    instructions: list[str] = []
    addresses: list[int] = []

    for raw_line in text.splitlines():
        sym_match = _OBJDUMP_SYMBOL_RE.match(raw_line.strip())
        if sym_match is not None:
            sym_name = sym_match.group(1)
            if sym_name == expected_symbol:
                in_symbol = True
                continue
            if in_symbol:
                break

        if in_symbol:
            insn_match = _OBJDUMP_INSN_RE.match(raw_line)
            if insn_match is not None:
                addr_int = int(insn_match.group(1), 16)
                insn_text = insn_match.group(2).strip()
                addresses.append(addr_int)
                instructions.append(insn_text)

    if not instructions:
        raise ValueError(
            f"Nenhuma instrução encontrada para o símbolo '<{expected_symbol}>' em {listing_path}."
        )

    return instructions, f"0x{addresses[0]:02x}", f"0x{addresses[-1]:02x}"


def _write_lf_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content.encode("utf-8"))


def build_fixtures_and_manifest() -> dict[str, Any]:
    """Reconstrói os arquivos de fixture (.txt e .json) e o manifesto completo."""
    FIXTURES_DIR.mkdir(parents=True, exist_ok=True)

    common_flags = (
        "-fno-asynchronous-unwind-tables -fno-ident -fno-stack-protector -fcf-protection=none"
    )

    compiled_specs: list[dict[str, Any]] = [
        {
            "id": "telemetry_v1_o0",
            "category": "compiled_c",
            "title": "Rotina mix_telemetry v1 compilada com -O0",
            "source_path": "datasets/src/telemetry_v1.c",
            "symbol": "mix_telemetry",
            "section": ".text",
            "optimization": "-O0",
            "compiler_flags": f"-O0 {common_flags} -c",
            "compile_command": (
                f"gcc -O0 {common_flags} -c datasets/src/telemetry_v1.c "
                "-o datasets/build/telemetry_v1_o0.o"
            ),
            "disassemble_command": (
                "objdump -d -M intel --no-show-raw-insn datasets/build/telemetry_v1_o0.o "
                "> datasets/listings/telemetry_v1_o0.objdump.txt"
            ),
            "listing_path": "datasets/listings/telemetry_v1_o0.objdump.txt",
            "elf_object_sha256": "c3df63a295173d15999bd9a761e4c66e0031607f11cb1e933e478acd52c64d48",
        },
        {
            "id": "telemetry_v1_o2",
            "category": "compiled_c",
            "title": "Rotina mix_telemetry v1 compilada com -O2",
            "source_path": "datasets/src/telemetry_v1.c",
            "symbol": "mix_telemetry",
            "section": ".text",
            "optimization": "-O2",
            "compiler_flags": f"-O2 {common_flags} -c",
            "compile_command": (
                f"gcc -O2 {common_flags} -c datasets/src/telemetry_v1.c "
                "-o datasets/build/telemetry_v1_o2.o"
            ),
            "disassemble_command": (
                "objdump -d -M intel --no-show-raw-insn datasets/build/telemetry_v1_o2.o "
                "> datasets/listings/telemetry_v1_o2.objdump.txt"
            ),
            "listing_path": "datasets/listings/telemetry_v1_o2.objdump.txt",
            "elf_object_sha256": "55ce90829994d41f3b258e427e76248c2b985f1acbd2893e607a89fb5a9c42be",
        },
        {
            "id": "telemetry_v2_o0",
            "category": "compiled_c",
            "title": "Rotina mix_telemetry v2 (aparentada à v1) compilada com -O0",
            "source_path": "datasets/src/telemetry_v2.c",
            "symbol": "mix_telemetry",
            "section": ".text",
            "optimization": "-O0",
            "compiler_flags": f"-O0 {common_flags} -c",
            "compile_command": (
                f"gcc -O0 {common_flags} -c datasets/src/telemetry_v2.c "
                "-o datasets/build/telemetry_v2_o0.o"
            ),
            "disassemble_command": (
                "objdump -d -M intel --no-show-raw-insn datasets/build/telemetry_v2_o0.o "
                "> datasets/listings/telemetry_v2_o0.objdump.txt"
            ),
            "listing_path": "datasets/listings/telemetry_v2_o0.objdump.txt",
            "elf_object_sha256": "56e70bbc1894fd19f3a10a64f5bffc7beaa597fdc17efec8c2986d74fefe9cb1",
        },
        {
            "id": "telemetry_v2_o2",
            "category": "compiled_c",
            "title": "Rotina mix_telemetry v2 (aparentada à v1) compilada com -O2",
            "source_path": "datasets/src/telemetry_v2.c",
            "symbol": "mix_telemetry",
            "section": ".text",
            "optimization": "-O2",
            "compiler_flags": f"-O2 {common_flags} -c",
            "compile_command": (
                f"gcc -O2 {common_flags} -c datasets/src/telemetry_v2.c "
                "-o datasets/build/telemetry_v2_o2.o"
            ),
            "disassemble_command": (
                "objdump -d -M intel --no-show-raw-insn datasets/build/telemetry_v2_o2.o "
                "> datasets/listings/telemetry_v2_o2.objdump.txt"
            ),
            "listing_path": "datasets/listings/telemetry_v2_o2.objdump.txt",
            "elf_object_sha256": "d988c400dfed0c803a1fcabf8ef9a9b2a6232b7930ee18ca5fa2fe4d5720192d",
        },
        {
            "id": "sensor_scale_control_o0",
            "category": "compiled_c",
            "title": "Rotina scale_sensor_reading (controle não relacionado) compilada com -O0",
            "source_path": "datasets/src/sensor_scale_control.c",
            "symbol": "scale_sensor_reading",
            "section": ".text",
            "optimization": "-O0",
            "compiler_flags": f"-O0 {common_flags} -c",
            "compile_command": (
                f"gcc -O0 {common_flags} -c datasets/src/sensor_scale_control.c "
                "-o datasets/build/sensor_scale_control_o0.o"
            ),
            "disassemble_command": (
                "objdump -d -M intel --no-show-raw-insn datasets/build/sensor_scale_control_o0.o "
                "> datasets/listings/sensor_scale_control_o0.objdump.txt"
            ),
            "listing_path": "datasets/listings/sensor_scale_control_o0.objdump.txt",
            "elf_object_sha256": "9035d37dba9b9663bef505d33ebc37ed4bf6f1b97c770b6ae4517cd26414ae1b",
        },
        {
            "id": "sensor_scale_control_o2",
            "category": "compiled_c",
            "title": "Rotina scale_sensor_reading (controle não relacionado) compilada com -O2",
            "source_path": "datasets/src/sensor_scale_control.c",
            "symbol": "scale_sensor_reading",
            "section": ".text",
            "optimization": "-O2",
            "compiler_flags": f"-O2 {common_flags} -c",
            "compile_command": (
                f"gcc -O2 {common_flags} -c datasets/src/sensor_scale_control.c "
                "-o datasets/build/sensor_scale_control_o2.o"
            ),
            "disassemble_command": (
                "objdump -d -M intel --no-show-raw-insn datasets/build/sensor_scale_control_o2.o "
                "> datasets/listings/sensor_scale_control_o2.objdump.txt"
            ),
            "listing_path": "datasets/listings/sensor_scale_control_o2.objdump.txt",
            "elf_object_sha256": "b23a37e18a986118ebcfbc5cd3653cb3cbcc6cebd3394b895d67dde9547569f0",
        },
    ]

    synthetic_specs: list[dict[str, Any]] = [
        {
            "id": "synthetic_prologue_base",
            "category": "synthetic",
            "title": "Recorte sintético base de 6 instruções (proposta §3.3 e contrato TA-01)",
            "origin": "ThreatAlign-Proposta.md §3.3 / backend/tests/fixtures/ta01-align.json",
            "region": "recorte integral [0..6)",
            "instructions": [
                "PUSH RBP",
                "MOV RBP, RSP",
                "MOV EAX, 10",
                "ADD EAX, 5",
                "POP RBP",
                "RET",
            ],
        },
        {
            "id": "synthetic_prologue_nop",
            "category": "synthetic",
            "title": "Recorte sintético com inserção de NOP (7 instruções, proposta §3.3 e contrato TA-01)",
            "origin": "ThreatAlign-Proposta.md §3.3 / backend/tests/fixtures/ta01-align.json",
            "region": "recorte integral [0..7)",
            "instructions": [
                "PUSH RBP",
                "MOV RBP, RSP",
                "MOV EAX, 10",
                "ADD EAX, 5",
                "NOP",
                "POP RBP",
                "RET",
            ],
        },
        {
            "id": "synthetic_flank_a",
            "category": "synthetic",
            "title": "Recorte sintético A com apenas ADD em comum ([PUSH, ADD, RET], plano §4 e RF-04)",
            "origin": "ThreatAlign-Plano.md §4 / docs/requisitos.md RF-04 / docs/algoritmos.md §3.6",
            "region": "recorte integral [0..3)",
            "instructions": ["PUSH", "ADD", "RET"],
        },
        {
            "id": "synthetic_flank_b",
            "category": "synthetic",
            "title": "Recorte sintético B com apenas ADD em comum ([NOP, ADD, MOV], plano §4 e RF-04)",
            "origin": "ThreatAlign-Plano.md §4 / docs/requisitos.md RF-04 / docs/algoritmos.md §3.6",
            "region": "recorte integral [0..3)",
            "instructions": ["NOP", "ADD", "MOV"],
        },
    ]

    fixtures_manifest: list[dict[str, Any]] = []

    for spec in compiled_specs:
        listing_file = REPO_ROOT / spec["listing_path"]
        source_file = REPO_ROOT / spec["source_path"]
        instructions, start_addr, end_addr = extract_listing_region(
            listing_file, spec["symbol"]
        )

        txt_rel = f"datasets/fixtures/{spec['id']}.txt"
        json_rel = f"datasets/fixtures/{spec['id']}.json"
        txt_path = REPO_ROOT / txt_rel
        json_path = REPO_ROOT / json_rel

        _write_lf_text(txt_path, "\n".join(instructions) + "\n")
        _write_lf_text(
            json_path,
            json.dumps(instructions, indent=2, ensure_ascii=False) + "\n",
        )

        fixtures_manifest.append(
            {
                "id": spec["id"],
                "category": spec["category"],
                "title": spec["title"],
                "dialect": "x86-64-intel",
                "origin": {
                    "type": "c_source_disassembly",
                    "c_source_path": spec["source_path"],
                    "c_source_sha256": sha256_file(source_file),
                    "compiler": "gcc (Alpine 15.2.0) 15.2.0",
                    "target_triple": "x86_64-alpine-linux-musl",
                    "disassembler": "GNU objdump (GNU Binutils) 2.45.1",
                    "optimization": spec["optimization"],
                    "compiler_flags": spec["compiler_flags"],
                    "compile_command": spec["compile_command"],
                    "disassemble_command": spec["disassemble_command"],
                    "elf_object_format": "elf64-x86-64 (relocatable .o, não executado)",
                    "elf_object_sha256": spec["elf_object_sha256"],
                    "listing_path": spec["listing_path"],
                    "listing_sha256": sha256_file(listing_file),
                },
                "region": {
                    "section": spec["section"],
                    "symbol": spec["symbol"],
                    "start_address": start_addr,
                    "last_instruction_address": end_addr,
                    "instruction_slice": f"[0..{len(instructions)})",
                    "extraction_rule": (
                        f"Seção {spec['section']}, símbolo <{spec['symbol']}> completo; "
                        "remoção do cabeçalho do objdump e do prefixo hexadecimal de endereço "
                        "conforme docs/contratos.md."
                    ),
                },
                "instruction_count": len(instructions),
                "canonical_originals_sha256": compute_originals_sha256(instructions),
                "files": {
                    "text": {
                        "path": txt_rel,
                        "sha256": sha256_file(txt_path),
                    },
                    "json": {
                        "path": json_rel,
                        "sha256": sha256_file(json_path),
                    },
                },
            }
        )

    for spec in synthetic_specs:
        instructions = list(spec["instructions"])
        txt_rel = f"datasets/fixtures/{spec['id']}.txt"
        json_rel = f"datasets/fixtures/{spec['id']}.json"
        txt_path = REPO_ROOT / txt_rel
        json_path = REPO_ROOT / json_rel

        _write_lf_text(txt_path, "\n".join(instructions) + "\n")
        _write_lf_text(
            json_path,
            json.dumps(instructions, indent=2, ensure_ascii=False) + "\n",
        )

        fixtures_manifest.append(
            {
                "id": spec["id"],
                "category": spec["category"],
                "title": spec["title"],
                "dialect": "x86-64-intel",
                "origin": {
                    "type": "synthetic_contract_reference",
                    "reference": spec["origin"],
                },
                "region": {
                    "section": "N/A (fixture sintética)",
                    "symbol": spec["id"],
                    "start_address": None,
                    "last_instruction_address": None,
                    "instruction_slice": f"[0..{len(instructions)})",
                    "extraction_rule": spec["region"],
                },
                "instruction_count": len(instructions),
                "canonical_originals_sha256": compute_originals_sha256(instructions),
                "files": {
                    "text": {
                        "path": txt_rel,
                        "sha256": sha256_file(txt_path),
                    },
                    "json": {
                        "path": json_rel,
                        "sha256": sha256_file(json_path),
                    },
                },
            }
        )

    pairs_manifest: list[dict[str, Any]] = [
        {
            "pair_id": "related_telemetry_o0",
            "category": "related_versions",
            "title": "Par relacionado em -O0: mix_telemetry v1 vs mix_telemetry v2",
            "side_a": {
                "fixture_id": "telemetry_v1_o0",
                "default_format": "text",
                "region": "section .text, <mix_telemetry> [0..16)",
            },
            "side_b": {
                "fixture_id": "telemetry_v2_o0",
                "default_format": "json",
                "region": "section .text, <mix_telemetry> [0..18)",
            },
            "length_comparable": True,
            "predefined_objective": (
                "Avaliar a recuperação de correspondência estrutural entre duas versões "
                "aparentadas da mesma rotina sob -O0 quando constantes imediatas mudam, "
                "uma etapa aritmética é inserida e a máscara final troca imediato por registrador."
            ),
        },
        {
            "pair_id": "related_telemetry_o2",
            "category": "related_versions",
            "title": "Par relacionado em -O2: mix_telemetry v1 vs mix_telemetry v2",
            "side_a": {
                "fixture_id": "telemetry_v1_o2",
                "default_format": "text",
                "region": "section .text, <mix_telemetry> [0..5)",
            },
            "side_b": {
                "fixture_id": "telemetry_v2_o2",
                "default_format": "json",
                "region": "section .text, <mix_telemetry> [0..7)",
            },
            "length_comparable": True,
            "predefined_objective": (
                "Avaliar o efeito progressivo dos modos literal, operand_types e opcode em "
                "código otimizado (-O2), onde a realocação de registradores (eax -> edx) e "
                "mudança de imediatos derrubam o modo literal, mas preservam a assinatura tipada e de opcodes."
            ),
        },
        {
            "pair_id": "same_source_telemetry_v1_o0_vs_o2",
            "category": "optimization_levels_same_source",
            "title": "Mesma fonte C (telemetry_v1.c): compilação -O0 vs -O2",
            "side_a": {
                "fixture_id": "telemetry_v1_o0",
                "default_format": "text",
                "region": "section .text, <mix_telemetry> [0..16)",
            },
            "side_b": {
                "fixture_id": "telemetry_v1_o2",
                "default_format": "json",
                "region": "section .text, <mix_telemetry> [0..5)",
            },
            "length_comparable": False,
            "predefined_objective": (
                "Medir o impacto de otimizações do compilador (-O0 vs -O2) sobre a mesma fonte C: "
                "eliminação de prólogo/epílogo e spills de pilha ([rbp-*] -> registradores) e "
                "fusão de instruções (add/sub/mov -> lea), contrastando a penalidade de lacunas "
                "no alinhamento global com o isolamento de subtrecho no alinhamento local."
            ),
        },
        {
            "pair_id": "same_source_telemetry_v2_o0_vs_o2",
            "category": "optimization_levels_same_source",
            "title": "Mesma fonte C (telemetry_v2.c): compilação -O0 vs -O2",
            "side_a": {
                "fixture_id": "telemetry_v2_o0",
                "default_format": "text",
                "region": "section .text, <mix_telemetry> [0..18)",
            },
            "side_b": {
                "fixture_id": "telemetry_v2_o2",
                "default_format": "json",
                "region": "section .text, <mix_telemetry> [0..7)",
            },
            "length_comparable": False,
            "predefined_objective": (
                "Replicar a comparação -O0 vs -O2 na variante v2 (18 vs 7 instruções), "
                "observando como o modo opcode recupera o núcleo aritmético (rol, add, xor, ret) "
                "enquanto os modos literal e operand_types permanecem limitados pela troca MEM -> REG."
            ),
        },
        {
            "pair_id": "control_unrelated_o0",
            "category": "unrelated_control",
            "title": "Controle não relacionado em -O0: mix_telemetry v1 vs scale_sensor_reading",
            "side_a": {
                "fixture_id": "telemetry_v1_o0",
                "default_format": "text",
                "region": "section .text, <mix_telemetry> [0..16)",
            },
            "side_b": {
                "fixture_id": "sensor_scale_control_o0",
                "default_format": "json",
                "region": "section .text, <scale_sensor_reading> [0..18)",
            },
            "length_comparable": True,
            "predefined_objective": (
                "Investigar falsos positivos e padrões comuns em programas sem relação funcional "
                "compilados com -O0: quantificar a identidade local de 100% no prólogo ABI "
                "compartilhado (5 instruções) com baixa cobertura (~31%/28%) e a inflação de "
                "identidade nos modos operand_types e opcode devido aos spills MOV na pilha."
            ),
        },
        {
            "pair_id": "control_unrelated_o2",
            "category": "unrelated_control",
            "title": "Controle não relacionado em -O2: mix_telemetry v1 vs scale_sensor_reading",
            "side_a": {
                "fixture_id": "telemetry_v1_o2",
                "default_format": "text",
                "region": "section .text, <mix_telemetry> [0..5)",
            },
            "side_b": {
                "fixture_id": "sensor_scale_control_o2",
                "default_format": "json",
                "region": "section .text, <scale_sensor_reading> [0..5)",
            },
            "length_comparable": True,
            "predefined_objective": (
                "Avaliar o controle sem relação funcional após remoção do boilerplate de pilha (-O2): "
                "verificar que a identidade global cai para 20% (1/5, apenas ret/lea) e que o "
                "alinhamento local reporta 100% de identidade em um único token com apenas 20% de cobertura."
            ),
        },
        {
            "pair_id": "synthetic_nop_insertion",
            "category": "synthetic_reference",
            "title": "Referência sintética global: inserção de NOP (proposta §3.3 / plano §4)",
            "side_a": {
                "fixture_id": "synthetic_prologue_base",
                "default_format": "text",
                "region": "recorte integral [0..6)",
            },
            "side_b": {
                "fixture_id": "synthetic_prologue_nop",
                "default_format": "json",
                "region": "recorte integral [0..7)",
            },
            "length_comparable": True,
            "predefined_objective": (
                "Confirmar no pipeline do experimento a referência analítica da proposta: "
                "escore global 10, 6 correspondências, 1 lacuna, identidade 6/7 (85,71%) e cobertura 100%."
            ),
        },
        {
            "pair_id": "synthetic_shared_add_low_coverage",
            "category": "synthetic_reference",
            "title": "Referência sintética local: [PUSH, ADD, RET] vs [NOP, ADD, MOV] (plano §4 / RF-04)",
            "side_a": {
                "fixture_id": "synthetic_flank_a",
                "default_format": "text",
                "region": "recorte integral [0..3)",
            },
            "side_b": {
                "fixture_id": "synthetic_flank_b",
                "default_format": "json",
                "region": "recorte integral [0..3)",
            },
            "length_comparable": True,
            "predefined_objective": (
                "Demonstrar o caso canônico de alinhamento local com escore 2, identidade de 100% "
                "em uma única instrução (ADD) e cobertura de 1/3 (33,33%) em cada lado."
            ),
        },
    ]

    manifest: dict[str, Any] = {
        "schema_version": "1.0",
        "issue": "TA-10 (#10)",
        "protocol_reference": "ThreatAlign-Plano.md §4 (Experimentos de utilidade)",
        "pre_registration_note": (
            "Origens, recortes de seção/símbolo, comandos de compilação/desmontagem, "
            "parâmetros fixos de pontuação e pares experimentais definidos antes da "
            "medição pelo serviço backend.analysis.service.compare_sequences."
        ),
        "fixed_parameters": {
            "contract_version": CONTRACT_VERSION,
            "algorithm_version": ALGORITHM_VERSION,
            "normalization_version": NORMALIZATION_VERSION,
            "algorithms": list(ALGORITHMS),
            "normalizations": list(NORMALIZATIONS),
            "scoring": dict(FIXED_SCORING),
        },
        "environment_and_toolchain": {
            "host_os": "Windows 11 Pro x86-64 (10.0.26100)",
            "python_runtime": f"CPython {platform.python_version()} ({platform.machine()})",
            "compilation_environment": (
                "Docker Desktop 4.99.0 Engine 29.9.3 (linux/amd64) — "
                "container Alpine Linux (imagem local postgres:17-alpine, ID e5d2edd28b1f)"
            ),
            "c_compiler": "gcc (Alpine 15.2.0) 15.2.0 (target: x86_64-alpine-linux-musl)",
            "disassembler": "GNU objdump (GNU Binutils) 2.45.1 (-d -M intel --no-show-raw-insn)",
            "safety_policy": (
                "Compilação apenas para objetos relocáveis ELF64 x86-64 (-c, arquivos .o) e "
                "desmontagem estática via objdump. Nenhum binário de amostra é vinculado ou executado."
            ),
            "reproduce_listings_command": (
                'docker run --rm -v "${PWD}:/work" -w /work postgres:17-alpine sh -c '
                '"apk add --no-cache gcc musl-dev binutils >/dev/null && '
                "mkdir -p datasets/listings datasets/build && "
                "FLAGS='-fno-asynchronous-unwind-tables -fno-ident -fno-stack-protector -fcf-protection=none' && "
                "gcc -O0 $FLAGS -c datasets/src/telemetry_v1.c -o datasets/build/telemetry_v1_o0.o && "
                "gcc -O2 $FLAGS -c datasets/src/telemetry_v1.c -o datasets/build/telemetry_v1_o2.o && "
                "gcc -O0 $FLAGS -c datasets/src/telemetry_v2.c -o datasets/build/telemetry_v2_o0.o && "
                "gcc -O2 $FLAGS -c datasets/src/telemetry_v2.c -o datasets/build/telemetry_v2_o2.o && "
                "gcc -O0 $FLAGS -c datasets/src/sensor_scale_control.c -o datasets/build/sensor_scale_control_o0.o && "
                "gcc -O2 $FLAGS -c datasets/src/sensor_scale_control.c -o datasets/build/sensor_scale_control_o2.o && "
                "for n in telemetry_v1_o0 telemetry_v1_o2 telemetry_v2_o0 telemetry_v2_o2 sensor_scale_control_o0 sensor_scale_control_o2; do "
                'objdump -d -M intel --no-show-raw-insn datasets/build/${n}.o > datasets/listings/${n}.objdump.txt; done && rm -rf datasets/build"'
            ),
            "reproduce_experiments_command": "python -m datasets.run_experiments",
            "verify_experiments_command": "python -m datasets.run_experiments --check",
        },
        "fixtures": fixtures_manifest,
        "pairs": pairs_manifest,
    }

    _write_lf_text(
        MANIFEST_PATH,
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
    )
    return manifest


def verify_manifest_and_fixtures(manifest: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Valida todos os hashes, a extração a partir das listagens e a equivalência text/json."""
    fixtures_by_id: dict[str, dict[str, Any]] = {}

    for fx in manifest["fixtures"]:
        fid = fx["id"]
        txt_path = REPO_ROOT / fx["files"]["text"]["path"]
        json_path = REPO_ROOT / fx["files"]["json"]["path"]

        if not txt_path.exists():
            raise FileNotFoundError(f"Fixture text ausente: {txt_path}")
        if not json_path.exists():
            raise FileNotFoundError(f"Fixture json ausente: {json_path}")

        actual_txt_sha = sha256_file(txt_path)
        actual_json_sha = sha256_file(json_path)
        if actual_txt_sha != fx["files"]["text"]["sha256"]:
            raise AssertionError(
                f"Hash SHA-256 divergente para {txt_path}: "
                f"esperado {fx['files']['text']['sha256']}, obtido {actual_txt_sha}"
            )
        if actual_json_sha != fx["files"]["json"]["sha256"]:
            raise AssertionError(
                f"Hash SHA-256 divergente para {json_path}: "
                f"esperado {fx['files']['json']['sha256']}, obtido {actual_json_sha}"
            )

        txt_content = txt_path.read_text(encoding="utf-8")
        json_content = json.loads(json_path.read_text(encoding="utf-8"))

        if fx["category"] == "compiled_c":
            origin = fx["origin"]
            src_path = REPO_ROOT / origin["c_source_path"]
            listing_path = REPO_ROOT / origin["listing_path"]
            if sha256_file(src_path) != origin["c_source_sha256"]:
                raise AssertionError(f"Hash SHA-256 divergente para fonte C {src_path}")
            if sha256_file(listing_path) != origin["listing_sha256"]:
                raise AssertionError(
                    f"Hash SHA-256 divergente para listagem {listing_path}"
                )
            extracted_insns, start_addr, end_addr = extract_listing_region(
                listing_path, fx["region"]["symbol"]
            )
            if extracted_insns != json_content:
                raise AssertionError(
                    f"As instruções da fixture '{fid}' divergem da extração direta de {listing_path}."
                )
            if start_addr != fx["region"]["start_address"] or end_addr != fx["region"]["last_instruction_address"]:
                raise AssertionError(
                    f"Faixa de endereços divergente na fixture '{fid}'."
                )

        seq_text = import_sequence(side="a", fmt="text", content=txt_content)
        seq_json = import_sequence(side="b", fmt="json", content=json_content)

        if seq_text.length != fx["instruction_count"] or seq_json.length != fx["instruction_count"]:
            raise AssertionError(f"Comprimento divergente na fixture '{fid}'.")
        if seq_text.sha256 != fx["canonical_originals_sha256"] or seq_json.sha256 != fx["canonical_originals_sha256"]:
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

                # Armazena uma cópia determinística sem elapsed_ms volátil no bloco determinístico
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
    from io import StringIO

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
        help="Reconstrói datasets/fixtures/*.{txt,json} e datasets/manifest.json a partir das listagens.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Apenas verifica hashes, extração das listagens e reprodução exata dos resultados brutos.",
    )
    args = parser.parse_args(argv)

    if args.rebuild_fixtures or not MANIFEST_PATH.exists():
        manifest = build_fixtures_and_manifest()
    else:
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))

    fixtures_by_id = verify_manifest_and_fixtures(manifest)
    raw_bundle, csv_rows = execute_protocol(manifest, fixtures_by_id)

    expected_raw_json = json.dumps(raw_bundle, indent=2, ensure_ascii=False) + "\n"
    expected_csv_text = serialize_csv(csv_rows)

    if args.check:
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
        print(
            f"\n[OK] Verificação concluída: {len(fixtures_by_id)} fixtures (text + json), "
            f"{len(manifest['pairs'])} pares e {len(csv_rows)} execuções reproduzidos sem divergências."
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
