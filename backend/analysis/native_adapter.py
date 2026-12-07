"""Supervisor e importação canônica compartilhados por ELF e PE."""

from __future__ import annotations

import base64
import binascii
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from backend.algorithms import DEFAULT_SCORING
from backend.analysis.elf_parser import valid_elf_function_id, valid_elf_section_name
from backend.analysis.errors import ThreatAlignError
from backend.analysis.importer import compute_originals_sha256, parse_instruction
from backend.analysis.models import (
    DEFAULT_MAX_INSTRUCTION_BYTES,
    DEFAULT_MAX_INSTRUCTIONS,
    DIALECT_X86_64_INTEL,
    CanonicalInstruction,
    CanonicalSequence,
)
from backend.analysis.service import (
    DEFAULT_LIMITS,
    ComparisonLimits,
    _validate_scoring,
    compare_canonical_sequences,
)

_ANALYSIS_DIR = Path(__file__).resolve().parent
NativeFormat = Literal["elf", "pe"]

_MAX_STDERR_BYTES = 4096
_READ_CHUNK_BYTES = 4096

_WORKER_ERROR_HTTP_STATUS: dict[str, int] = {
    "isolation_unavailable": 503,
    "native_disassembler_unavailable": 503,
    "worker_timeout": 504,
    "worker_protocol_error": 502,
    "worker_process_failed": 502,
}


@dataclass(frozen=True, slots=True)
class NativeWorkerLimits:
    """Cotas de entrada, desmontagem, resposta e isolamento do worker nativo."""

    max_file_bytes: int = 1_048_576
    max_region_bytes: int = 16_384
    max_instructions: int = DEFAULT_MAX_INSTRUCTIONS
    max_instruction_bytes: int = DEFAULT_MAX_INSTRUCTION_BYTES
    max_response_bytes: int = 262_144
    cpu_seconds: int = 5
    memory_mb: int = 256
    timeout_seconds: float = 10.0


DEFAULT_NATIVE_LIMITS = NativeWorkerLimits()


def _terminate_process_group(proc: subprocess.Popen[bytes]) -> None:
    """Encerra o worker e todo o seu grupo de processos sem deixar órfãos."""
    if proc.poll() is not None:
        return
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        pass


def invoke_native_worker(
    binary: bytes,
    *,
    binary_format: NativeFormat,
    mode: str,
    section: str = ".text",
    function_id: str | None = None,
    limits: NativeWorkerLimits | None = None,
    field: str | None = None,
    _simulate_delay_ms: int = 0,
    _simulate_memory_mb: int = 0,
    _simulate_disk_write: bool = False,
    _simulate_corrupt_stdout: bool = False,
    _simulate_file_read: str = "",
    _simulate_network: bool = False,
    _simulate_isolation_failure: bool = False,
) -> dict[str, Any]:
    """Executa o worker isolado com leitura limitada pelo supervisor."""
    cfg = DEFAULT_NATIVE_LIMITS if limits is None else limits
    format_name = binary_format.upper()

    if len(binary) > cfg.max_file_bytes:
        raise ThreatAlignError(
            code="file_size_limit_exceeded",
            message=(
                f"Arquivo {format_name} possui {len(binary)} bytes, acima do limite de "
                f"{cfg.max_file_bytes} bytes."
            ),
            http_status=422,
            field=field,
            details={"requested": len(binary), "limit": cfg.max_file_bytes},
        )

    with tempfile.TemporaryDirectory(prefix=f"threatalign_{binary_format}_worker_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        for name in ("native_worker.py", "pe_sandbox.py", f"{binary_format}_parser.py"):
            local_file = tmp_path / name
            local_file.write_bytes((_ANALYSIS_DIR / name).read_bytes())
            if os.name == "posix":
                local_file.chmod(0o444)
        if os.name == "posix":
            os.chmod(tmp_path, 0o555)

        try:
            cmd = [
                sys.executable,
                "-I",
                str(tmp_path / "native_worker.py"),
                "--format",
                binary_format,
                "--mode",
                mode,
                f"--section={section}",
                "--max-file-bytes",
                str(cfg.max_file_bytes),
                "--max-region-bytes",
                str(cfg.max_region_bytes),
                "--max-instructions",
                str(cfg.max_instructions),
                "--cpu-seconds",
                str(cfg.cpu_seconds),
                "--memory-mb",
                str(cfg.memory_mb),
            ]
            if function_id is not None:
                cmd.append(f"--function-id={function_id}")
            if _simulate_delay_ms > 0:
                cmd.extend(["--simulate-delay-ms", str(_simulate_delay_ms)])
            if _simulate_memory_mb > 0:
                cmd.extend(["--simulate-memory-mb", str(_simulate_memory_mb)])
            if _simulate_disk_write:
                cmd.extend(["--simulate-disk-write", str(tmp_path / "forbidden.out")])
            if _simulate_corrupt_stdout:
                cmd.append("--simulate-corrupt-stdout")
            if _simulate_file_read:
                cmd.extend(["--simulate-file-read", _simulate_file_read])
            if _simulate_network:
                cmd.append("--simulate-network")
            if _simulate_isolation_failure:
                cmd.append("--simulate-isolation-failure")

            popen_kwargs: dict[str, Any] = {
                "cwd": str(tmp_path),
                "stdin": subprocess.PIPE,
                "stdout": subprocess.PIPE,
                "stderr": subprocess.PIPE,
                "env": {"LC_ALL": "C.UTF-8"},
                "start_new_session": True,
            }
            if os.name == "posix" and os.geteuid() == 0:
                popen_kwargs["user"] = 65534
                popen_kwargs["group"] = 65534
                popen_kwargs["extra_groups"] = []

            proc = subprocess.Popen(cmd, **popen_kwargs)

            stdout_buf = bytearray()
            stderr_buf = bytearray()
            stdout_overflow = threading.Event()

            def _write_stdin() -> None:
                assert proc.stdin is not None
                try:
                    proc.stdin.write(binary)
                except BrokenPipeError:
                    pass
                finally:
                    try:
                        proc.stdin.close()
                    except OSError:
                        pass

            def _read_stdout_bounded() -> None:
                assert proc.stdout is not None
                max_bytes = cfg.max_response_bytes
                try:
                    while True:
                        remaining = (max_bytes + 1) - len(stdout_buf)
                        if remaining <= 0:
                            stdout_overflow.set()
                            _terminate_process_group(proc)
                            break
                        chunk = proc.stdout.read(min(_READ_CHUNK_BYTES, remaining))
                        if not chunk:
                            break
                        stdout_buf.extend(chunk)
                        if len(stdout_buf) > max_bytes:
                            stdout_overflow.set()
                            _terminate_process_group(proc)
                            break
                finally:
                    try:
                        proc.stdout.close()
                    except OSError:
                        pass

            def _read_stderr_bounded() -> None:
                assert proc.stderr is not None
                try:
                    while len(stderr_buf) < _MAX_STDERR_BYTES:
                        chunk = proc.stderr.read(_MAX_STDERR_BYTES - len(stderr_buf))
                        if not chunk:
                            break
                        stderr_buf.extend(chunk)
                finally:
                    try:
                        proc.stderr.close()
                    except OSError:
                        pass

            t_in = threading.Thread(target=_write_stdin, daemon=True)
            t_out = threading.Thread(target=_read_stdout_bounded, daemon=True)
            t_err = threading.Thread(target=_read_stderr_bounded, daemon=True)
            t_in.start()
            t_out.start()
            t_err.start()

            timed_out = False
            try:
                proc.wait(timeout=cfg.timeout_seconds)
            except subprocess.TimeoutExpired:
                timed_out = True
                _terminate_process_group(proc)

            t_in.join(timeout=1.0)
            t_out.join(timeout=1.0)
            t_err.join(timeout=1.0)
        finally:
            if os.name == "posix" and tmp_path.exists():
                os.chmod(tmp_path, 0o700)

    if stdout_overflow.is_set():
        raise ThreatAlignError(
            code="worker_response_limit_exceeded",
            message=(
                f"Resposta do worker {format_name} excedeu o limite de {cfg.max_response_bytes} bytes "
                "e foi interrompida pelo supervisor."
            ),
            http_status=422,
            field=field,
            details={"limit": cfg.max_response_bytes},
        )

    if timed_out:
        raise ThreatAlignError(
            code="worker_timeout",
            message=(
                f"Worker {format_name} excedeu o prazo de {cfg.timeout_seconds:.2f}s "
                "e foi encerrado pelo supervisor."
            ),
            http_status=504,
            field=field,
            details={"timeout_seconds": cfg.timeout_seconds},
        )

    if not stdout_buf and proc.returncode != 0:
        raise ThreatAlignError(
            code="worker_process_failed",
            message=f"Subprocesso do worker {format_name} terminou com falha inesperada.",
            http_status=502,
            field=field,
            details={"returncode": proc.returncode},
        )

    try:
        payload = json.loads(stdout_buf.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ThreatAlignError(
            code="worker_protocol_error",
            message=f"Resposta inválida recebida do worker {format_name} isolado.",
            http_status=502,
            field=field,
        ) from exc

    if not isinstance(payload, dict) or not isinstance(payload.get("ok"), bool):
        raise ThreatAlignError(
            code="worker_protocol_error",
            message=f"Envelope de resposta inválido retornado pelo worker {format_name}.",
            http_status=502,
            field=field,
        )

    if not payload["ok"]:
        err = payload.get("error")
        if not isinstance(err, dict) or not isinstance(err.get("code"), str):
            raise ThreatAlignError(
                code="worker_protocol_error",
                message="Erro malformado retornado pelo worker.",
                http_status=502,
                field=field,
            )
        code = err["code"]
        message = str(err.get("message") or f"Falha ao processar binário {format_name}.")
        details = err.get("details") if isinstance(err.get("details"), dict) else {}
        raise ThreatAlignError(
            code=code,
            message=message,
            http_status=_WORKER_ERROR_HTTP_STATUS.get(code, 422),
            field=field,
            details=details,
        )

    return payload


def inspect_native_binary(
    binary: bytes,
    binary_format: NativeFormat,
    *,
    limits: NativeWorkerLimits | None = None,
    field: str | None = None,
    **worker_options: Any,
) -> dict[str, Any]:
    """Retorna os metadados de inspeção do worker."""
    payload = invoke_native_worker(
        binary, binary_format=binary_format, mode="inspect",
        limits=limits, field=field, **worker_options,
    )
    inspection = payload.get("inspection")
    if not isinstance(inspection, dict):
        raise ThreatAlignError(
            code="worker_protocol_error",
            message="Worker não retornou metadados de inspeção válidos.",
            http_status=502,
            field=field,
        )
    return inspection


def extract_native_section(
    binary: bytes,
    binary_format: NativeFormat,
    *,
    section: str = ".text",
    function_id: str | None = None,
    side: str = "a",
    limits: NativeWorkerLimits | None = None,
) -> CanonicalSequence:
    """Extrai e converte uma seção executável x86-64 em CanonicalSequence."""
    cfg = DEFAULT_NATIVE_LIMITS if limits is None else limits
    field_name = f"{side}.content_base64"
    payload = invoke_native_worker(
        binary,
        binary_format=binary_format,
        mode="extract",
        section=section,
        function_id=function_id,
        limits=cfg,
        field=field_name,
    )

    raw_instructions = payload.get("instructions")
    metadata = payload.get("metadata")
    if not isinstance(raw_instructions, list) or not isinstance(metadata, dict):
        raise ThreatAlignError(
            code="worker_protocol_error",
            message="Worker retornou estrutura de instruções inválida.",
            http_status=502,
            field=field_name,
        )

    canonical_list: list[CanonicalInstruction] = []
    for idx, item in enumerate(raw_instructions):
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("original"), str)
            or not isinstance(item.get("address"), str)
        ):
            raise ThreatAlignError(
                code="worker_protocol_error",
                message="Registro de instrução malformado retornado pelo worker.",
                http_status=502,
                field=field_name,
            )
        original = item["original"]
        byte_len = len(original.encode("utf-8"))
        if byte_len > cfg.max_instruction_bytes:
            raise ThreatAlignError(
                code="instruction_size_limit_exceeded",
                message=(
                    f"Instrução desmontada excede o limite de {cfg.max_instruction_bytes} "
                    f"bytes em UTF-8 ({byte_len} bytes)."
                ),
                http_status=422,
                field=field_name,
                details={"requested": byte_len, "limit": cfg.max_instruction_bytes},
            )
        canonical_list.append(
            parse_instruction(
                original,
                index=idx,
                field=field_name,
                source_position=None,
                address=item["address"],
            )
        )

    sha256 = compute_originals_sha256([inst.original for inst in canonical_list])
    return CanonicalSequence(
        format=binary_format,
        dialect=DIALECT_X86_64_INTEL,
        sha256=sha256,
        instructions=tuple(canonical_list),
        provenance=dict(metadata),
    )


def decode_binary_base64(raw_b64: Any, *, field: str) -> bytes:
    """Decodifica o campo content_base64 com validação estrita."""
    if not isinstance(raw_b64, str) or not raw_b64.strip():
        raise ThreatAlignError(
            code="invalid_request",
            message=f"O campo '{field}' deve ser uma string base64 não vazia.",
            http_status=422,
            field=field,
        )
    try:
        return base64.b64decode(raw_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ThreatAlignError(
            code="invalid_request",
            message=f"O campo '{field}' não contém base64 válido.",
            http_status=422,
            field=field,
        ) from exc


def _validate_binary_side(
    side: str, raw: Any, binary_format: NativeFormat,
) -> tuple[bytes, str, str | None]:
    if not isinstance(raw, dict):
        raise ThreatAlignError(
            code="invalid_request",
            message=f"O campo '{side}' deve ser um objeto com 'content_base64' e 'section'.",
            field=side,
        )
    allowed = {"content_base64", "section"}
    if binary_format == "elf":
        allowed.add("function_id")
    for key in raw:
        if key not in allowed:
            raise ThreatAlignError(
                code="invalid_request",
                message=f"Campo desconhecido em '{side}': '{key}'.",
                field=f"{side}.{key}",
            )
    if "content_base64" not in raw:
        raise ThreatAlignError(
            code="invalid_request",
            message=f"Campo obrigatório ausente: '{side}.content_base64'.",
            field=f"{side}.content_base64",
        )
    section = raw.get("section") if binary_format == "elf" else raw.get("section", ".text")
    if (
        not isinstance(section, str) or not section.strip() or "\x00" in section
        or (binary_format == "elf" and not valid_elf_section_name(section))
    ):
        raise ThreatAlignError(
            code="invalid_request",
            message=f"O campo '{side}.section' deve ser o nome de uma seção executável.",
            field=f"{side}.section",
        )
    function_id = raw.get("function_id")
    if "function_id" in raw and (not isinstance(function_id, str) or not valid_elf_function_id(function_id)):
        raise ThreatAlignError(
            code="invalid_request",
            message="Selecione uma função retornada na inspeção ELF.",
            field=f"{side}.function_id",
        )
    binary = decode_binary_base64(raw["content_base64"], field=f"{side}.content_base64")
    return binary, section, function_id


def compare_native_binaries(
    payload: Any,
    binary_format: NativeFormat,
    *,
    limits: ComparisonLimits | None = None,
    worker_limits: NativeWorkerLimits,
) -> dict[str, Any]:
    """Extrai regiões executáveis de dois binários x86-64 e compara pelo mesmo serviço."""
    cfg_limits = DEFAULT_LIMITS if limits is None else limits

    if not isinstance(payload, dict):
        raise ThreatAlignError(
            code="invalid_request",
            message="O corpo da requisição deve ser um objeto JSON.",
            field=None,
        )

    allowed_top = frozenset({"a", "b", "algorithm", "normalization", "scoring"})
    for key in payload:
        if key not in allowed_top:
            raise ThreatAlignError(
                code="invalid_request",
                message=f"Campo desconhecido na requisição: '{key}'.",
                field=key,
            )
    for required in ("a", "b", "algorithm", "normalization"):
        if required not in payload:
            raise ThreatAlignError(
                code="invalid_request",
                message=f"Campo obrigatório ausente: '{required}'.",
                field=required,
            )

    bytes_a, section_a, function_a = _validate_binary_side("a", payload["a"], binary_format)
    bytes_b, section_b, function_b = _validate_binary_side("b", payload["b"], binary_format)
    scoring = (
        _validate_scoring(payload["scoring"])
        if "scoring" in payload
        else DEFAULT_SCORING
    )

    seq_a = extract_native_section(
        bytes_a, binary_format, section=section_a, function_id=function_a, side="a", limits=worker_limits,
    )
    seq_b = extract_native_section(
        bytes_b, binary_format, section=section_b, function_id=function_b, side="b", limits=worker_limits,
    )

    return compare_canonical_sequences(
        seq_a,
        seq_b,
        algorithm=payload["algorithm"],
        normalization=payload["normalization"],
        scoring=scoring,
        limits=cfg_limits,
    )
