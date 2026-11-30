"""Executor e verificador completo da prova de conceito ELF x86-64 (TA-07).

Compila as duas fontes C benignas controladas, conserva os binários como dados
inertes (modo 0644), compara a seção .text com GNU objdump, executa o worker
isolado com privilégios reduzidos e limites de recursos POSIX, valida a
integração com o importador/normalizador/núcleo do ThreatAlign e exercita
todos os casos negativos, cotas, decodificação incompleta, timeout e limpeza.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

POC_DIR = Path(__file__).resolve().parent
REPO_ROOT = POC_DIR.parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.analysis.importer import import_sequence  # noqa: E402
from backend.analysis.normalizer import normalize_sequence  # noqa: E402
from backend.analysis.service import compare_sequences  # noqa: E402

SRC_DIR = POC_DIR / "src"
SAMPLES_DIR = POC_DIR / "samples"
RESULTS_PATH = POC_DIR / "results.json"
WORKER_SCRIPT = POC_DIR / "poc_worker.py"

GCC_FLAGS = (
    "-O0",
    "-fno-pic",
    "-fno-pie",
    "-no-pie",
    "-nostdlib",
    "-fno-asynchronous-unwind-tables",
    "-fno-ident",
    "-fcf-protection=none",
    "-Wl,--build-id=none",
)

OBJDUMP_LINE_RE = re.compile(
    r"^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s)+)\s*(.+?)\s*$"
)
OBJDUMP_CONTINUATION_RE = re.compile(
    r"^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s*)+)\s*$"
)


def _run_cmd(cmd: list[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        check=True,
    )


def compile_inert_samples() -> dict[str, Any]:
    """Compila as duas amostras C benignas e remove bits de execução (modo 0644)."""
    SAMPLES_DIR.mkdir(parents=True, exist_ok=True)
    specs = [
        ("linear_fold_v1", SRC_DIR / "linear_fold_v1.c", "linear_fold_v1"),
        ("linear_fold_v2", SRC_DIR / "linear_fold_v2.c", "linear_fold_v2"),
    ]
    compiled: dict[str, Any] = {}
    for name, src_path, entry in specs:
        out_path = SAMPLES_DIR / f"{name}.elf.bin"
        cmd = [
            "gcc",
            *GCC_FLAGS,
            f"-Wl,-e,{entry}",
            "-o",
            str(out_path),
            str(src_path),
        ]
        _run_cmd(cmd, cwd=POC_DIR)
        os.chmod(out_path, 0o644)
        raw = out_path.read_bytes()
        mode_octal = oct(out_path.stat().st_mode & 0o777)
        compiled[name] = {
            "source_file": str(src_path.relative_to(REPO_ROOT)).replace("\\", "/"),
            "source_sha256": hashlib.sha256(src_path.read_bytes()).hexdigest(),
            "artifact_file": str(out_path.relative_to(REPO_ROOT)).replace("\\", "/"),
            "artifact_sha256": hashlib.sha256(raw).hexdigest(),
            "artifact_size_bytes": len(raw),
            "file_mode": mode_octal,
            "is_executable_bit_set": bool(out_path.stat().st_mode & 0o111),
            "compile_command": " ".join(
                [
                    "gcc",
                    *GCC_FLAGS,
                    f"-Wl,-e,{entry}",
                    "-o",
                    f"samples/{name}.elf.bin",
                    f"src/{src_path.name}",
                ]
            ),
        }
    return compiled


def parse_objdump_section(elf_path: Path, section_name: str = ".text") -> dict[str, Any]:
    """Executa objdump -d -M intel na seção selecionada e extrai instruções."""
    cmd = ["objdump", "-d", "-M", "intel", f"--section={section_name}", str(elf_path)]
    proc = _run_cmd(cmd, cwd=POC_DIR)
    instructions: list[dict[str, Any]] = []
    for raw_line in proc.stdout.splitlines():
        cont_match = OBJDUMP_CONTINUATION_RE.match(raw_line)
        if cont_match and instructions:
            extra_bytes = bytes.fromhex("".join(cont_match.group(2).split()))
            prev = instructions[-1]
            prev["size"] += len(extra_bytes)
            prev["bytes_hex"] += extra_bytes.hex()
            continue
        match = OBJDUMP_LINE_RE.match(raw_line)
        if not match:
            continue
        addr_hex, bytes_part, disasm_text = match.groups()
        # Remove comentários ou anotações simbólicas do objdump (<...>, # ...)
        clean_text = re.sub(r"\s*#.*$", "", disasm_text)
        clean_text = re.sub(r"\s+<[^>]+>$", "", clean_text).strip()
        raw_bytes = bytes.fromhex("".join(bytes_part.split()))
        parts = clean_text.split(None, 1)
        mnemonic = parts[0].upper()
        op_str = parts[1].strip() if len(parts) > 1 else ""
        addr_int = int(addr_hex, 16)
        instructions.append(
            {
                "index": len(instructions),
                "address": f"0x{addr_int:x}",
                "size": len(raw_bytes),
                "bytes_hex": raw_bytes.hex(),
                "mnemonic": mnemonic,
                "op_str": op_str,
                "original": clean_text,
            }
        )
    total_bytes = sum(item["size"] for item in instructions)
    return {
        "command": f"objdump -d -M intel --section={section_name} samples/{elf_path.name}",
        "instruction_count": len(instructions),
        "byte_count": total_bytes,
        "instructions": instructions,
        "raw_output": proc.stdout,
    }


def invoke_isolated_worker(
    elf_bytes: bytes,
    *,
    section: str = ".text",
    max_file_bytes: int = 1_048_576,
    max_region_bytes: int = 16_384,
    max_instructions: int = 2_000,
    max_response_bytes: int = 262_144,
    cpu_seconds: int = 5,
    memory_mb: int = 256,
    timeout_seconds: float = 10.0,
    simulate_delay_ms: int = 0,
    simulate_memory_mb: int = 0,
    simulate_disk_write: bool = False,
    writable_subdir: bool = False,
) -> dict[str, Any]:
    """Executa poc_worker.py em diretório temporário isolado com limpeza garantida."""
    temp_dir_path: Path | None = None
    worker_source = WORKER_SCRIPT.read_bytes()
    try:
        with tempfile.TemporaryDirectory(prefix="threatalign_elf_poc_") as tmp_dir:
            temp_dir_path = Path(tmp_dir)
            os.chmod(temp_dir_path, 0o755)
            local_worker = temp_dir_path / "poc_worker.py"
            local_worker.write_bytes(worker_source)
            os.chmod(local_worker, 0o644)
            sample_path = temp_dir_path / "input.elf.bin"
            sample_path.write_bytes(elf_bytes)
            os.chmod(sample_path, 0o644)

            cmd = [
                sys.executable,
                "-I",
                str(local_worker),
                "--file",
                str(sample_path),
                "--section",
                section,
                "--max-file-bytes",
                str(max_file_bytes),
                "--max-region-bytes",
                str(max_region_bytes),
                "--max-instructions",
                str(max_instructions),
                "--max-response-bytes",
                str(max_response_bytes),
                "--cpu-seconds",
                str(cpu_seconds),
                "--memory-mb",
                str(memory_mb),
            ]
            if simulate_delay_ms > 0:
                cmd.extend(["--simulate-delay-ms", str(simulate_delay_ms)])
            if simulate_memory_mb > 0:
                cmd.extend(["--simulate-memory-mb", str(simulate_memory_mb)])
            if simulate_disk_write:
                if writable_subdir:
                    wdir = temp_dir_path / "writable"
                    wdir.mkdir(exist_ok=True)
                    os.chmod(wdir, 0o777)
                    target_write = wdir / "forbidden_rlimit.out"
                else:
                    target_write = temp_dir_path / "forbidden.out"
                cmd.extend(["--simulate-disk-write", str(target_write)])

            run_kwargs: dict[str, Any] = {
                "cwd": str(temp_dir_path),
                "capture_output=True": True,
            }
            # Se estiver rodando como root em Linux, reduz privilégios para nobody (65534)
            demote_user = hasattr(os, "getuid") and os.getuid() == 0
            t0 = time.perf_counter()
            try:
                proc = subprocess.run(
                    cmd,
                    cwd=str(temp_dir_path),
                    capture_output=True,
                    text=True,
                    timeout=timeout_seconds,
                    user=65534 if demote_user else None,
                    group=65534 if demote_user else None,
                    env={"PATH": os.environ.get("PATH", ""), " LC_ALL": "C.UTF-8"},
                )
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
            except subprocess.TimeoutExpired:
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                return {
                    "ok": False,
                    "error": {
                        "code": "worker_timeout",
                        "message": (
                            f"Worker ELF excedeu o prazo de {timeout_seconds:.2f}s "
                            "e foi encerrado pelo supervisor."
                        ),
                        "details": {
                            "timeout_seconds": timeout_seconds,
                            "elapsed_ms": round(elapsed_ms, 2),
                        },
                    },
                    "cleanup": {},
                }

            if proc.returncode != 0 and not proc.stdout.strip():
                return {
                    "ok": False,
                    "error": {
                        "code": "worker_process_failed",
                        "message": "Subprocesso do worker terminou com código não zero.",
                        "details": {
                            "returncode": proc.returncode,
                            "stderr": proc.stderr.strip()[:400],
                        },
                    },
                    "cleanup": {},
                }

            payload = json.loads(proc.stdout)
            payload["elapsed_ms"] = round(elapsed_ms, 2)
            return payload
    finally:
        pass


def run_worker_with_cleanup_check(elf_bytes: bytes, **kwargs: Any) -> dict[str, Any]:
    """Envolve a chamada do worker verificando explicitamente a remoção do diretório temporário."""
    created_dirs: list[Path] = []
    orig_mkdtemp = tempfile.mkdtemp

    def _tracked_mkdtemp(*args: Any, **kw: Any) -> str:
        path_str = orig_mkdtemp(*args, **kw)
        created_dirs.append(Path(path_str))
        return path_str

    tempfile.mkdtemp = _tracked_mkdtemp  # type: ignore[assignment]
    try:
        res = invoke_isolated_worker(elf_bytes, **kwargs)
    finally:
        tempfile.mkdtemp = orig_mkdtemp  # type: ignore[assignment]

    res["cleanup"] = {
        "temp_dirs_created": len(created_dirs),
        "temp_dir_exists_after": any(p.exists() for p in created_dirs),
    }
    return res


def compare_worker_with_objdump(
    worker_res: dict[str, Any],
    objdump_res: dict[str, Any],
) -> dict[str, Any]:
    """Compara contagens, endereços e tamanhos de instrução entre Capstone/LIEF e objdump."""
    w_insns = worker_res["instructions"]
    o_insns = objdump_res["instructions"]

    count_match = len(w_insns) == len(o_insns)
    byte_count_match = worker_res["metadata"]["byte_count"] == objdump_res["byte_count"]

    per_instruction: list[dict[str, Any]] = []
    all_addresses_match = count_match
    all_sizes_match = count_match
    all_bytes_match = count_match
    mnemonic_differences: list[dict[str, Any]] = []

    for idx in range(min(len(w_insns), len(o_insns))):
        wi = w_insns[idx]
        oi = o_insns[idx]
        addr_ok = wi["address"] == oi["address"]
        size_ok = wi["size"] == oi["size"]
        bytes_ok = wi["bytes_hex"] == oi["bytes_hex"]
        all_addresses_match = all_addresses_match and addr_ok
        all_sizes_match = all_sizes_match and size_ok
        all_bytes_match = all_bytes_match and bytes_ok
        if wi["mnemonic"] != oi["mnemonic"]:
            mnemonic_differences.append(
                {
                    "index": idx,
                    "address": wi["address"],
                    "capstone_mnemonic": wi["mnemonic"],
                    "objdump_mnemonic": oi["mnemonic"],
                }
            )
        per_instruction.append(
            {
                "index": idx,
                "address": wi["address"],
                "size": wi["size"],
                "bytes_hex": wi["bytes_hex"],
                "objdump_original": oi["original"],
                "capstone_original": wi["original"],
                "address_match": addr_ok,
                "size_match": size_ok,
                "bytes_match": bytes_ok,
            }
        )

    return {
        "instruction_count_match": count_match,
        "byte_count_match": byte_count_match,
        "all_addresses_match": all_addresses_match,
        "all_sizes_match": all_sizes_match,
        "all_bytes_match": all_bytes_match,
        "mnemonic_differences": mnemonic_differences,
        "per_instruction": per_instruction,
    }


def validate_canonical_normalization_parity(worker_res: dict[str, Any]) -> dict[str, Any]:
    """Verifica que as instruções desmontadas passam pela importação e normalização TA-04."""
    lines = [item["original"] for item in worker_res["instructions"]]
    text_blob = "\n".join(lines)

    seq_text = import_sequence(side="a", fmt="text", content=text_blob)
    seq_json = import_sequence(side="a", fmt="json", content=lines)

    sha256_matches_importer = (
        seq_text.sha256 == worker_res["metadata"]["originals_sha256"]
        and seq_json.sha256 == worker_res["metadata"]["originals_sha256"]
    )

    modes_summary: dict[str, Any] = {}
    for mode in ("literal", "operand_types", "opcode"):
        norm_text = normalize_sequence(seq_text, mode, side="a")  # type: ignore[arg-type]
        norm_json = normalize_sequence(seq_json, mode, side="a")  # type: ignore[arg-type]
        tokens_text = [inst.token for inst in norm_text]
        tokens_json = [inst.token for inst in norm_json]
        modes_summary[mode] = {
            "text_json_identical": tokens_text == tokens_json,
            "instruction_count": len(tokens_text),
            "tokens": tokens_text,
        }

    return {
        "sha256_matches_importer": sha256_matches_importer,
        "instruction_count": seq_text.length,
        "modes": modes_summary,
    }


def _mutate_elf_machine(base_elf: bytes, *, ei_class: int, e_machine: int) -> bytes:
    buf = bytearray(base_elf)
    buf[4] = ei_class
    struct.pack_into("<H", buf, 18, e_machine)
    return bytes(buf)


def _mutate_elf_section_text(
    base_elf: bytes,
    *,
    new_size: int | None = None,
    patch_bytes_at_end: bytes | None = None,
) -> bytes:
    import lief

    binary = lief.ELF.parse(list(base_elf))
    assert binary is not None
    sec = binary.get_section(".text")
    assert sec is not None
    offset = int(sec.file_offset)
    size = int(sec.size)

    buf = bytearray(base_elf)
    if patch_bytes_at_end is not None:
        start = offset + size - len(patch_bytes_at_end)
        buf[start : offset + size] = patch_bytes_at_end

    if new_size is not None:
        # Localiza a entrada do section header correspondente ao .text
        e_shoff = struct.unpack_from("<Q", buf, 40)[0]
        e_shentsize = struct.unpack_from("<H", buf, 58)[0]
        e_shnum = struct.unpack_from("<H", buf, 60)[0]
        for idx in range(e_shnum):
            sh_pos = e_shoff + idx * e_shentsize
            sh_offset = struct.unpack_from("<Q", buf, sh_pos + 24)[0]
            sh_size = struct.unpack_from("<Q", buf, sh_pos + 32)[0]
            if sh_offset == offset and sh_size == size:
                struct.pack_into("<Q", buf, sh_pos + 32, new_size)
                break
    return bytes(buf)


def check_network_isolation() -> dict[str, Any]:
    """Verifica ausência de conectividade externa no ambiente do container."""
    external_blocked = False
    error_detail = ""
    try:
        sock = socket.create_connection(("1.1.1.1", 53), timeout=1.0)
        sock.close()
    except OSError as exc:
        external_blocked = True
        error_detail = str(exc)
    return {
        "external_connect_blocked": external_blocked,
        "detail": error_detail,
    }


def main() -> int:
    compiled = compile_inert_samples()

    v1_path = SAMPLES_DIR / "linear_fold_v1.elf.bin"
    v2_path = SAMPLES_DIR / "linear_fold_v2.elf.bin"
    v1_bytes = v1_path.read_bytes()
    v2_bytes = v2_path.read_bytes()

    objdump_v1 = parse_objdump_section(v1_path, ".text")
    objdump_v2 = parse_objdump_section(v2_path, ".text")

    worker_v1 = run_worker_with_cleanup_check(v1_bytes, section=".text")
    worker_v2 = run_worker_with_cleanup_check(v2_bytes, section=".text")

    assert worker_v1["ok"], f"Falha inesperada em v1: {worker_v1}"
    assert worker_v2["ok"], f"Falha inesperada em v2: {worker_v2}"

    parity_v1 = compare_worker_with_objdump(worker_v1, objdump_v1)
    parity_v2 = compare_worker_with_objdump(worker_v2, objdump_v2)

    norm_v1 = validate_canonical_normalization_parity(worker_v1)
    norm_v2 = validate_canonical_normalization_parity(worker_v2)

    # Alinhamentos reais entre os dois ELFs usando o serviço de comparação
    lines_v1 = [item["original"] for item in worker_v1["instructions"]]
    lines_v2 = [item["original"] for item in worker_v2["instructions"]]
    alignments: dict[str, Any] = {}
    for alg in ("needleman_wunsch", "smith_waterman"):
        alignments[alg] = {}
        for norm_mode in ("literal", "operand_types", "opcode"):
            res = compare_sequences(
                {
                    "a": {"format": "json", "content": lines_v1},
                    "b": {"format": "json", "content": lines_v2},
                    "algorithm": alg,
                    "normalization": norm_mode,
                }
            )
            alignments[alg][norm_mode] = {
                "status": res["status"],
                "score": res["score"],
                "metrics": res["metrics"],
                "intervals": res["intervals"],
                "columns_count": len(res["columns"]),
            }

    # Casos negativos, cotas, isolamento e recuperação (Critérios 2, 3 e 4)
    negative_cases: dict[str, Any] = {}

    # 1. Fixture não-ELF
    negative_cases["non_elf_fixture"] = run_worker_with_cleanup_check(
        b"MOV EAX, 1\nRET\n"
    )

    # 2. Arquitetura incompatível (ELF32 i386)
    negative_cases["incompatible_arch_elf32"] = run_worker_with_cleanup_check(
        _mutate_elf_machine(v1_bytes, ei_class=1, e_machine=3)
    )

    # 3. Arquitetura incompatível (ELF64 AArch64 / ARM64 = 183)
    negative_cases["incompatible_arch_arm64"] = run_worker_with_cleanup_check(
        _mutate_elf_machine(v1_bytes, ei_class=2, e_machine=183)
    )

    # 4. Seção inexistente
    negative_cases["missing_section"] = run_worker_with_cleanup_check(
        v1_bytes,
        section=".secao_inexistente",
    )

    # 5. Seção sem flag executável (.shstrtab)
    negative_cases["non_executable_section"] = run_worker_with_cleanup_check(
        v1_bytes,
        section=".shstrtab",
    )

    # 6. Limites da seção fora do arquivo (seção truncada)
    negative_cases["truncated_section_bounds"] = run_worker_with_cleanup_check(
        _mutate_elf_section_text(v1_bytes, new_size=len(v1_bytes) + 4096)
    )

    # 7. Seção executável vazia (0 bytes)
    negative_cases["empty_executable_section"] = run_worker_with_cleanup_check(
        _mutate_elf_section_text(v1_bytes, new_size=0)
    )

    # 8. Decodificação interrompida / consumo incompleto de bytes (opcode 0x06 inválido em x86-64)
    negative_cases["incomplete_disassembly_invalid_byte"] = run_worker_with_cleanup_check(
        _mutate_elf_section_text(v1_bytes, patch_bytes_at_end=b"\x06\x90")
    )

    # 9. Arquivo acima do limite antes do parsing
    negative_cases["file_size_quota_exceeded"] = run_worker_with_cleanup_check(
        v1_bytes,
        max_file_bytes=512,
    )

    # 10. Região acima do limite de bytes
    negative_cases["region_byte_quota_exceeded"] = run_worker_with_cleanup_check(
        v1_bytes,
        max_region_bytes=16,
    )

    # 11. Quantidade de instruções acima do limite
    negative_cases["instruction_count_quota_exceeded"] = run_worker_with_cleanup_check(
        v1_bytes,
        max_instructions=5,
    )

    # 12. Volume de resposta do worker acima do limite
    negative_cases["worker_response_quota_exceeded"] = run_worker_with_cleanup_check(
        v1_bytes,
        max_response_bytes=256,
    )

    # 13. Cota de memória virtual (RLIMIT_AS) bloqueando alocação excessiva
    negative_cases["worker_memory_limit_rlimit_as"] = run_worker_with_cleanup_check(
        v1_bytes,
        memory_mb=128,
        simulate_memory_mb=256,
    )

    # 14a. Bloqueio de escrita por permissão de diretório (workdir 0755, uid=65534)
    negative_cases["worker_disk_write_blocked"] = run_worker_with_cleanup_check(
        v1_bytes,
        simulate_disk_write=True,
        writable_subdir=False,
    )

    # 14b. Bloqueio de escrita pelo kernel via RLIMIT_FSIZE = 0 em diretório gravável (0777)
    negative_cases["worker_disk_write_blocked_rlimit_fsize"] = run_worker_with_cleanup_check(
        v1_bytes,
        simulate_disk_write=True,
        writable_subdir=True,
    )

    # 15. Prazo (timeout) com worker atrasado e limpeza de temporários
    negative_cases["worker_timeout_and_cleanup"] = run_worker_with_cleanup_check(
        v1_bytes,
        simulate_delay_ms=1200,
        timeout_seconds=0.25,
    )

    # 16. Recuperação após erro e timeout
    recovery_check = run_worker_with_cleanup_check(v2_bytes, section=".text")

    # 17. Diagnóstico complementar: binário ELF padrão com CRT glibc e desvios relativos
    with tempfile.TemporaryDirectory(prefix="threatalign_crt_diag_") as diag_dir:
        diag_path = Path(diag_dir)
        crt_c = diag_path / "crt_branch.c"
        crt_elf = diag_path / "crt_branch.elf.bin"
        crt_c.write_text(
            "int branch_step(int x) {\n"
            "    if (x > 3) return x + 1;\n"
            "    return x - 1;\n"
            "}\n"
            "int main(void) {\n"
            "    return branch_step(5);\n"
            "}\n",
            encoding="utf-8",
        )
        _run_cmd(["gcc", "-O0", str(crt_c), "-o", str(crt_elf)])
        os.chmod(crt_elf, 0o644)
        crt_od = parse_objdump_section(crt_elf, ".text")
        crt_wk = run_worker_with_cleanup_check(crt_elf.read_bytes(), section=".text")
        crt_parity = compare_worker_with_objdump(crt_wk, crt_od)
        crt_norm = validate_canonical_normalization_parity(crt_wk)
        crt_diagnostic = {
            "section_byte_count": crt_wk["metadata"]["byte_count"],
            "section_instruction_count": crt_wk["metadata"]["instruction_count"],
            "user_functions_instruction_count": 18,
            "crt_boilerplate_instruction_count": crt_wk["metadata"]["instruction_count"] - 18,
            "crt_boilerplate_ratio": round(
                (crt_wk["metadata"]["instruction_count"] - 18)
                / crt_wk["metadata"]["instruction_count"],
                4,
            ),
            "instruction_count_match": crt_parity["instruction_count_match"],
            "byte_count_match": crt_parity["byte_count_match"],
            "all_addresses_match": crt_parity["all_addresses_match"],
            "all_sizes_match": crt_parity["all_sizes_match"],
            "all_bytes_match": crt_parity["all_bytes_match"],
            "mnemonic_differences": crt_parity["mnemonic_differences"],
            "capstone_operand_types_ok": crt_norm["modes"]["operand_types"]["text_json_identical"],
        }

    import capstone
    import lief

    gcc_ver = _run_cmd(["gcc", "--version"]).stdout.splitlines()[0]
    objdump_ver = _run_cmd(["objdump", "--version"]).stdout.splitlines()[0]

    summary = {
        "environment": {
            "platform": platform.platform(),
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python_version": platform.python_version(),
            "gcc_version": gcc_ver,
            "objdump_version": objdump_ver,
            "lief_version": getattr(lief, "__version__", "unknown"),
            "capstone_version": getattr(capstone, "__version__", "unknown"),
            "network_isolation": check_network_isolation(),
        },
        "compiled_samples": compiled,
        "extractions": {
            "linear_fold_v1": {
                "worker": worker_v1,
                "objdump": {
                    k: v for k, v in objdump_v1.items() if k != "raw_output"
                },
                "objdump_parity": parity_v1,
                "normalization_parity": norm_v1,
            },
            "linear_fold_v2": {
                "worker": worker_v2,
                "objdump": {
                    k: v for k, v in objdump_v2.items() if k != "raw_output"
                },
                "objdump_parity": parity_v2,
                "normalization_parity": norm_v2,
            },
        },
        "alignments": alignments,
        "negative_and_quota_cases": {
            name: {
                "ok": case_res["ok"],
                "error_code": case_res.get("error", {}).get("code"),
                "error_message": case_res.get("error", {}).get("message"),
                "details": case_res.get("error", {}).get("details"),
                "cleanup": case_res.get("cleanup"),
            }
            for name, case_res in negative_cases.items()
        },
        "post_failure_recovery": {
            "ok": recovery_check["ok"],
            "instruction_count": recovery_check.get("metadata", {}).get("instruction_count"),
            "file_sha256": recovery_check.get("metadata", {}).get("file_sha256"),
            "cleanup": recovery_check.get("cleanup"),
        },
        "std_crt_diagnostic": crt_diagnostic,
    }

    RESULTS_PATH.write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(f"PoC concluída com sucesso. Resultados salvos em {RESULTS_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
