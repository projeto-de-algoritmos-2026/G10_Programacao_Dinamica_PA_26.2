"""Inspeção e desmontagem x86-64 em processo isolado, via stdin."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import socket
import sys
import time
from pathlib import Path
from typing import Any

# O supervisor copia o parser escolhido e o sandbox para o diretório temporário.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from pe_sandbox import SandboxUnavailable, apply_sandbox  # noqa: E402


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
        "groups": list(os.getgroups()) if hasattr(os, "getgroups") else [],
        "rlimits_supported": False,
    }
    try:
        import resource
    except ImportError:
        return applied

    applied["rlimits_supported"] = True
    if hasattr(signal, "SIGXFSZ"):
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)

    if cpu_seconds > 0:
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))
        applied["rlimit_cpu_seconds"] = cpu_seconds

    if memory_megabytes > 0:
        mem_bytes = memory_megabytes * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
        applied["rlimit_as_bytes"] = mem_bytes

    # Proíbe criação ou crescimento de arquivos no disco (RLIMIT_FSIZE = 0)
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    applied["rlimit_fsize_bytes"] = 0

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


def _emit(payload: dict[str, Any]) -> int:
    """Escreve a resposta em ASCII, independente da página de código do subprocesso."""
    sys.stdout.write(json.dumps(payload, ensure_ascii=True))
    sys.stdout.flush()
    return 0


def _disassemble_region(
    *,
    region: Any,
    binary_format: str,
    max_instructions: int,
    isolation_info: dict[str, Any],
    capstone_mod: Any,
) -> dict[str, Any]:
    if capstone_mod is None:
        return _error_payload(
            "native_disassembler_unavailable",
            (
                f"Dependência opcional 'capstone' não está instalada para desmontagem {binary_format.upper()}. "
                "Instale com o extra 'native'."
            ),
            isolation=isolation_info,
        )

    md = capstone_mod.Cs(capstone_mod.CS_ARCH_X86, capstone_mod.CS_MODE_64)
    md.syntax = capstone_mod.CS_OPT_SYNTAX_INTEL
    function = region.function if binary_format == "elf" else None
    region_label = f"função '{function['name']}'" if function else f"seção '{region.section_name}'"

    instructions: list[dict[str, Any]] = []
    consumed_bytes = 0
    expected_va = region.virtual_address

    for idx, insn in enumerate(md.disasm(region.data, region.virtual_address)):
        if idx >= max_instructions:
            return _error_payload(
                "instruction_count_limit_exceeded",
                (
                    f"A {region_label} excede o limite de "
                    f"{max_instructions} instruções desmontadas."
                ),
                details={"limit": max_instructions, "stopped_at_index": idx},
                isolation=isolation_info,
            )

        if insn.address != expected_va:
            return _error_payload(
                "incomplete_disassembly",
                "Lacuna de endereçamento detectada durante a desmontagem da seção executável.",
                details={
                    "expected_address": f"0x{expected_va:x}",
                    "actual_address": f"0x{insn.address:x}",
                    "consumed_bytes": consumed_bytes,
                    "section_size": region.byte_count,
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

    if consumed_bytes != region.byte_count or not instructions:
        return _error_payload(
            "incomplete_disassembly",
            (
                f"Desmontagem incompleta na {region_label}: "
                f"consumidos {consumed_bytes} de {region.byte_count} bytes."
            ),
            details={
                "consumed_bytes": consumed_bytes,
                "expected_bytes": region.byte_count,
                "unconsumed_bytes": region.byte_count - consumed_bytes,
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
            "format": binary_format,
            "architecture": "x86-64",
            "dialect": "x86-64-intel",
            "file_sha256": region.file_sha256,
            "file_size": region.file_size,
            "region_sha256": region.region_sha256,
            "originals_sha256": originals_sha256,
            "section_name": region.section_name,
            "section_index": region.section_index,
            "file_offset": region.file_offset,
            "virtual_address_start": f"0x{region.virtual_address:x}",
            "virtual_address_end": f"0x{region.virtual_address + region.byte_count:x}",
            "byte_count": region.byte_count,
            "instruction_count": len(instructions),
            **(
                {"image_base": f"0x{region.image_base:x}", "characteristics": f"0x{region.characteristics:08x}"}
                if binary_format == "pe" else {"section_flags": f"0x{region.flags:x}"}
            ),
            **({"function": function} if function is not None else {}),
        },
        "instructions": instructions,
        "isolation": isolation_info,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Worker isolado para binários x86-64.")
    parser.add_argument("--format", choices=("elf", "pe"), required=True)
    parser.add_argument("--mode", choices=("inspect", "extract"), required=True)
    parser.add_argument("--section", default=".text")
    parser.add_argument("--function-id")
    parser.add_argument("--max-file-bytes", type=int, default=1_048_576)
    parser.add_argument("--max-region-bytes", type=int, default=16_384)
    parser.add_argument("--max-instructions", type=int, default=2_000)
    parser.add_argument("--cpu-seconds", type=int, default=5)
    parser.add_argument("--memory-mb", type=int, default=256)
    parser.add_argument("--simulate-delay-ms", type=int, default=0)
    parser.add_argument("--simulate-memory-mb", type=int, default=0)
    parser.add_argument("--simulate-disk-write", type=str, default="")
    parser.add_argument("--simulate-corrupt-stdout", action="store_true")
    parser.add_argument("--simulate-file-read", type=str, default="")
    parser.add_argument("--simulate-network", action="store_true")
    parser.add_argument("--simulate-isolation-failure", action="store_true")
    args = parser.parse_args()

    if args.format == "elf":
        from elf_parser import ELFFormatError as FormatError
        from elf_parser import inspect_elf_bytes as inspect_bytes
        from elf_parser import select_elf_section_region as select_region
    else:
        from pe_parser import PEFormatError as FormatError
        from pe_parser import inspect_pe_bytes as inspect_bytes
        from pe_parser import select_pe_section_region as select_region

    # Pré-importa capstone (quando necessário) antes de ativar RLIMIT_AS estrito
    capstone_mod: Any = None
    if args.mode == "extract":
        try:
            import capstone as _capstone  # type: ignore[import-not-found]

            capstone_mod = _capstone
        except ImportError:
            capstone_mod = None

    isolation_info = _apply_posix_limits(
        cpu_seconds=args.cpu_seconds,
        memory_megabytes=args.memory_mb,
    )

    # Falha fechada: sem as barreiras, nenhum byte da amostra é lido nem analisado.
    try:
        if args.simulate_isolation_failure:
            raise SandboxUnavailable("Falha de isolamento simulada.")
        isolation_info.update(apply_sandbox())
    except SandboxUnavailable as exc:
        return _emit(
            _error_payload(
                "isolation_unavailable",
                f"Processamento {args.format.upper()} desabilitado neste ambiente. {exc}",
                isolation=isolation_info,
            )
        )

    # Lê no máximo max_file_bytes + 1 de stdin para limitar memória antes do parsing
    raw_bytes = sys.stdin.buffer.read(args.max_file_bytes + 1)

    if args.simulate_delay_ms > 0:
        time.sleep(args.simulate_delay_ms / 1000.0)

    if args.simulate_corrupt_stdout:
        sys.stdout.write("{invalid-json-response")
        sys.stdout.flush()
        return 0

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
            return _emit(payload)

    if args.simulate_file_read:
        try:
            with open(args.simulate_file_read, "rb") as fh:
                fh.read(1)
        except PermissionError as exc:
            return _emit(
                _error_payload(
                    "worker_file_read_blocked",
                    "Leitura de arquivo do hospedeiro bloqueada no worker isolado.",
                    details={"errno": exc.errno},
                    isolation=isolation_info,
                )
            )

    if args.simulate_network:
        try:
            socket.socket(socket.AF_INET, socket.SOCK_STREAM).close()
        except PermissionError as exc:
            return _emit(
                _error_payload(
                    "worker_network_blocked",
                    "Abertura de socket bloqueada no worker isolado.",
                    details={"errno": exc.errno},
                    isolation=isolation_info,
                )
            )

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
            return _emit(payload)

    try:
        if args.mode == "inspect":
            result = {
                "ok": True,
                "inspection": inspect_bytes(raw_bytes, max_file_bytes=args.max_file_bytes),
                "isolation": isolation_info,
            }
        else:
            region_options = {"function_id": args.function_id} if args.format == "elf" else {}
            region = select_region(
                raw_bytes, args.section,
                max_file_bytes=args.max_file_bytes,
                max_region_bytes=args.max_region_bytes,
                **region_options,
            )
            result = _disassemble_region(
                region=region,
                binary_format=args.format,
                max_instructions=args.max_instructions,
                isolation_info=isolation_info,
                capstone_mod=capstone_mod,
            )
    except FormatError as exc:
        result = _error_payload(
            exc.code, exc.message, details=exc.details, isolation=isolation_info,
        )
    return _emit(result)


if __name__ == "__main__":
    raise SystemExit(main())
