"""Worker isolado da prova de conceito ELF x86-64 (TA-07).

Executa em subprocesso separado, aplica limites de recursos POSIX quando disponíveis
(RLIMIT_CPU, RLIMIT_AS, RLIMIT_FSIZE, RLIMIT_NOFILE), valida o arquivo ELF64 x86-64
com LIEF e desmonta a seção executável selecionada com Capstone em sintaxe Intel.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import sys
import time
from pathlib import Path
from typing import Any


def _apply_posix_limits(
    *,
    cpu_seconds: int,
    memory_megabytes: int,
    max_open_files: int = 16,
) -> dict[str, Any]:
    """Aplica limites de recursos POSIX (CPU, memória virtual, escrita em disco e FDs)."""
    applied: dict[str, Any] = {
        "platform": sys.platform,
        "uid": os.getuid() if hasattr(os, "getuid") else None,
        "gid": os.getgid() if hasattr(os, "getgid") else None,
        "rlimits_supported": False,
    }
    try:
        import resource
    except ImportError:
        return applied

    applied["rlimits_supported"] = True
    if hasattr(signal, "SIGXFSZ"):
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)

    # 1) Tempo de CPU (segundos)
    if cpu_seconds > 0:
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))
        applied["rlimit_cpu_seconds"] = cpu_seconds

    # 2) Espaço de endereçamento / memória virtual (bytes)
    if memory_megabytes > 0:
        mem_bytes = memory_megabytes * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
        applied["rlimit_as_bytes"] = mem_bytes

    # 3) Proibição de criação/escrita de arquivos em disco pelo worker (RLIMIT_FSIZE = 0)
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    applied["rlimit_fsize_bytes"] = 0

    # 4) Limite de descritores de arquivo abertos
    if max_open_files > 0:
        _, hard_nofile = resource.getrlimit(resource.RLIMIT_NOFILE)
        target_nofile = min(max_open_files, hard_nofile)
        resource.setrlimit(resource.RLIMIT_NOFILE, (target_nofile, target_nofile))
        applied["rlimit_nofile"] = target_nofile

    return applied


def _error_payload(
    code: str,
    message: str,
    *,
    details: dict[str, Any] | None = None,
    isolation: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "ok": False,
        "error": {
            "code": code,
            "message": message,
            "details": {} if details is None else details,
        },
        "isolation": {} if isolation is None else isolation,
    }


def extract_elf_section(
    *,
    file_path: Path,
    section_name: str,
    max_file_bytes: int,
    max_region_bytes: int,
    max_instructions: int,
    isolation_info: dict[str, Any],
) -> dict[str, Any]:
    """Valida um arquivo ELF x86-64 e desmonta integralmente a seção selecionada."""
    if not file_path.is_file():
        return _error_payload(
            "file_not_found",
            f"Arquivo não encontrado: '{file_path}'.",
            isolation=isolation_info,
        )

    file_size = file_path.stat().st_size
    if file_size > max_file_bytes:
        return _error_payload(
            "file_size_limit_exceeded",
            (
                f"Arquivo possui {file_size} bytes, acima do limite de "
                f"{max_file_bytes} bytes."
            ),
            details={"requested": file_size, "limit": max_file_bytes},
            isolation=isolation_info,
        )

    raw_bytes = file_path.read_bytes()
    file_sha256 = hashlib.sha256(raw_bytes).hexdigest()

    if len(raw_bytes) < 16 or raw_bytes[:4] != b"\x7fELF":
        return _error_payload(
            "invalid_elf_format",
            "Arquivo não possui assinatura mágica ELF válida (0x7f 'E' 'L' 'F').",
            details={"file_size": file_size, "file_sha256": file_sha256},
            isolation=isolation_info,
        )

    ei_class = raw_bytes[4]  # 1 = ELFCLASS32, 2 = ELFCLASS64
    ei_data = raw_bytes[5]   # 1 = ELFDATA2LSB (little-endian)

    import capstone
    import lief

    lief.logging.disable()
    binary = lief.ELF.parse(list(raw_bytes))
    if binary is None:
        return _error_payload(
            "invalid_elf_format",
            "LIEF não conseguiu analisar a estrutura do cabeçalho ELF.",
            details={"file_size": file_size, "file_sha256": file_sha256},
            isolation=isolation_info,
        )

    arch = binary.header.machine_type
    elf_class = binary.header.identity_class
    elf_data = binary.header.identity_data

    if (
        ei_class != 2
        or ei_data != 1
        or elf_class != lief.ELF.Header.CLASS.ELF64
        or elf_data != lief.ELF.Header.ELF_DATA.LSB
        or arch != lief.ELF.ARCH.X86_64
    ):
        return _error_payload(
            "unsupported_architecture",
            (
                "Apenas binários ELF64 little-endian x86-64 (EM_X86_64) são "
                "suportados no P0."
            ),
            details={
                "ei_class": ei_class,
                "ei_data": ei_data,
                "machine_type": str(arch),
            },
            isolation=isolation_info,
        )

    # Localiza a seção pelo nome e obtém seu índice na tabela de seções
    section_index: int | None = None
    target_section = None
    for idx, sec in enumerate(binary.sections):
        if sec.name == section_name:
            section_index = idx
            target_section = sec
            break

    if target_section is None or section_index is None:
        return _error_payload(
            "section_not_found",
            f"Seção '{section_name}' não encontrada no arquivo ELF.",
            details={
                "requested_section": section_name,
                "available_sections": [s.name for s in binary.sections if s.name],
            },
            isolation=isolation_info,
        )

    # Verifica flag SHF_EXECINSTR
    is_executable = target_section.has(lief.ELF.Section.FLAGS.EXECINSTR)
    if not is_executable:
        return _error_payload(
            "section_not_executable",
            f"A seção '{section_name}' não possui permissão de execução (SHF_EXECINSTR).",
            details={
                "section_name": section_name,
                "section_index": section_index,
                "flags": int(target_section.flags),
            },
            isolation=isolation_info,
        )

    sec_offset = int(target_section.file_offset)
    sec_size = int(target_section.size)
    sec_va = int(target_section.virtual_address)
    sec_content = bytes(target_section.content)

    # Valida se os limites declarados da seção estão contidos no arquivo
    if (
        sec_offset < 0
        or sec_size < 0
        or sec_offset + sec_size > file_size
        or len(sec_content) != sec_size
        or raw_bytes[sec_offset : sec_offset + sec_size] != sec_content
    ):
        return _error_payload(
            "invalid_section_bounds",
            (
                f"Limites da seção '{section_name}' (offset={sec_offset}, "
                f"size={sec_size}) extrapolam os {file_size} bytes do arquivo."
            ),
            details={
                "section_name": section_name,
                "file_offset": sec_offset,
                "section_size": sec_size,
                "content_len": len(sec_content),
                "file_size": file_size,
            },
            isolation=isolation_info,
        )

    if sec_size == 0:
        return _error_payload(
            "empty_section_region",
            f"A seção executável '{section_name}' está vazia (0 bytes).",
            details={"section_name": section_name, "section_index": section_index},
            isolation=isolation_info,
        )

    if sec_size > max_region_bytes:
        return _error_payload(
            "region_byte_limit_exceeded",
            (
                f"A seção '{section_name}' possui {sec_size} bytes, acima do limite "
                f"de {max_region_bytes} bytes para região desmontável."
            ),
            details={"requested": sec_size, "limit": max_region_bytes},
            isolation=isolation_info,
        )

    region_sha256 = hashlib.sha256(sec_content).hexdigest()

    # Desmontagem via Capstone em modo x86-64 e sintaxe Intel
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.syntax = capstone.CS_OPT_SYNTAX_INTEL

    instructions: list[dict[str, Any]] = []
    consumed_bytes = 0
    expected_va = sec_va

    for idx, insn in enumerate(md.disasm(sec_content, sec_va)):
        if idx >= max_instructions:
            return _error_payload(
                "instruction_count_limit_exceeded",
                (
                    f"A seção '{section_name}' excede o limite de "
                    f"{max_instructions} instruções desmontadas."
                ),
                details={"limit": max_instructions, "stopped_at_index": idx},
                isolation=isolation_info,
            )

        if insn.address != expected_va:
            return _error_payload(
                "incomplete_disassembly",
                "Lacuna de endereçamento detectada durante a desmontagem da seção.",
                details={
                    "expected_address": f"0x{expected_va:x}",
                    "actual_address": f"0x{insn.address:x}",
                    "consumed_bytes": consumed_bytes,
                    "section_size": sec_size,
                },
                isolation=isolation_info,
            )

        mnemonic = insn.mnemonic.strip()
        op_str = insn.op_str.strip()
        original = f"{mnemonic} {op_str}" if op_str else mnemonic

        instructions.append(
            {
                "index": idx,
                "address": f"0x{insn.address:x}",
                "size": int(insn.size),
                "bytes_hex": bytes(insn.bytes).hex(),
                "mnemonic": mnemonic.upper(),
                "op_str": op_str,
                "original": original,
            }
        )
        consumed_bytes += int(insn.size)
        expected_va += int(insn.size)

    if consumed_bytes != sec_size or not instructions:
        return _error_payload(
            "incomplete_disassembly",
            (
                f"Desmontagem incompleta na seção '{section_name}': "
                f"consumidos {consumed_bytes} de {sec_size} bytes."
            ),
            details={
                "consumed_bytes": consumed_bytes,
                "expected_bytes": sec_size,
                "unconsumed_bytes": sec_size - consumed_bytes,
                "stopped_at_address": f"0x{expected_va:x}",
                "decoded_instructions": len(instructions),
            },
            isolation=isolation_info,
        )

    originals = [item["original"] for item in instructions]
    originals_json = json.dumps(originals, ensure_ascii=False, separators=(",", ":"))
    originals_sha256 = hashlib.sha256(originals_json.encode("utf-8")).hexdigest()

    return {
        "ok": True,
        "metadata": {
            "format": "elf",
            "architecture": "x86-64",
            "dialect": "x86-64-intel",
            "file_sha256": file_sha256,
            "file_size": file_size,
            "region_sha256": region_sha256,
            "originals_sha256": originals_sha256,
            "section_name": section_name,
            "section_index": section_index,
            "file_offset": sec_offset,
            "virtual_address_start": f"0x{sec_va:x}",
            "virtual_address_end": f"0x{sec_va + sec_size:x}",
            "byte_count": sec_size,
            "instruction_count": len(instructions),
        },
        "instructions": instructions,
        "isolation": isolation_info,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Worker isolado da PoC ELF (TA-07).")
    parser.add_argument("--file", required=True, help="Caminho da amostra ELF inerte.")
    parser.add_argument("--section", default=".text", help="Nome da seção executável.")
    parser.add_argument("--max-file-bytes", type=int, default=1_048_576)
    parser.add_argument("--max-region-bytes", type=int, default=16_384)
    parser.add_argument("--max-instructions", type=int, default=2_000)
    parser.add_argument("--max-response-bytes", type=int, default=262_144)
    parser.add_argument("--cpu-seconds", type=int, default=5)
    parser.add_argument("--memory-mb", type=int, default=256)
    parser.add_argument("--simulate-delay-ms", type=int, default=0)
    parser.add_argument("--simulate-memory-mb", type=int, default=0)
    parser.add_argument("--simulate-disk-write", type=str, default="")
    args = parser.parse_args()

    # Importa lief e capstone antes de aplicar RLIMIT_AS estrito para evitar
    # falha no mmap das bibliotecas compartilhadas C++ durante o carregamento dinâmico.
    import capstone  # noqa: F401
    import lief  # noqa: F401

    isolation_info = _apply_posix_limits(
        cpu_seconds=args.cpu_seconds,
        memory_megabytes=args.memory_mb,
    )

    if args.simulate_delay_ms > 0:
        time.sleep(args.simulate_delay_ms / 1000.0)

    if args.simulate_memory_mb > 0:
        try:
            _hog = bytearray(args.simulate_memory_mb * 1024 * 1024)
            isolation_info["memory_hog_allocated"] = len(_hog)
        except MemoryError:
            payload = _error_payload(
                "worker_memory_limit_exceeded",
                (
                    f"Alocação de {args.simulate_memory_mb} MiB bloqueada por "
                    "RLIMIT_AS no worker isolado."
                ),
                details={
                    "attempted_mb": args.simulate_memory_mb,
                    "limit_mb": args.memory_mb,
                },
                isolation=isolation_info,
            )
            sys.stdout.write(json.dumps(payload, ensure_ascii=False))
            return 0

    if args.simulate_disk_write:
        try:
            with open(args.simulate_disk_write, "wb") as fh:
                fh.write(b"blocked")
                fh.flush()
        except OSError as exc:
            payload = _error_payload(
                "worker_disk_write_blocked",
                "Tentativa de escrita em disco bloqueada no worker isolado.",
                details={"errno": exc.errno, "error": str(exc)},
                isolation=isolation_info,
            )
            sys.stdout.write(json.dumps(payload, ensure_ascii=False))
            return 0

    result = extract_elf_section(
        file_path=Path(args.file),
        section_name=args.section,
        max_file_bytes=args.max_file_bytes,
        max_region_bytes=args.max_region_bytes,
        max_instructions=args.max_instructions,
        isolation_info=isolation_info,
    )

    serialized = json.dumps(result, ensure_ascii=False)
    encoded = serialized.encode("utf-8")
    if len(encoded) > args.max_response_bytes:
        fallback = _error_payload(
            "worker_response_limit_exceeded",
            (
                f"Resposta do worker ({len(encoded)} bytes) excede o limite de "
                f"{args.max_response_bytes} bytes."
            ),
            details={"requested": len(encoded), "limit": args.max_response_bytes},
            isolation=isolation_info,
        )
        sys.stdout.write(json.dumps(fallback, ensure_ascii=False))
        return 0

    sys.stdout.write(serialized)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
