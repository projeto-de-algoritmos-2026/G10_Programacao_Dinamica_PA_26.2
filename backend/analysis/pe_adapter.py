"""Adaptador e supervisor isolado para binários PE32+ x86-64 (TA-14).

Implementa os mesmos critérios de proveniência, cotas, isolamento e erros
estabelecidos para ELF na TA-07/TA-09, incorporando as correções da revisão:
- entrega dos bytes apenas por stdin (sem expor caminhos do workspace ao worker);
- remoção explícita de grupos suplementares quando executado como root;
- leitura limitada de stdout pelo supervisor durante o streaming, encerrando o
  worker imediatamente se a cota de resposta ou o prazo forem excedidos.
"""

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
from typing import Any

from backend.algorithms import DEFAULT_SCORING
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
_PE_PARSER_PATH = _ANALYSIS_DIR / "pe_parser.py"
_PE_SANDBOX_PATH = _ANALYSIS_DIR / "pe_sandbox.py"
_PE_WORKER_PATH = _ANALYSIS_DIR / "pe_worker.py"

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
class PEWorkerLimits:
    """Cotas de entrada, desmontagem, resposta e isolamento do worker PE."""

    max_file_bytes: int = 1_048_576
    max_region_bytes: int = 16_384
    max_instructions: int = DEFAULT_MAX_INSTRUCTIONS
    max_instruction_bytes: int = DEFAULT_MAX_INSTRUCTION_BYTES
    max_response_bytes: int = 262_144
    cpu_seconds: int = 5
    memory_mb: int = 256
    timeout_seconds: float = 10.0


DEFAULT_PE_LIMITS = PEWorkerLimits()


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


def _invoke_pe_worker(
    pe_bytes: bytes,
    *,
    mode: str,
    section: str = ".text",
    limits: PEWorkerLimits | None = None,
    field: str | None = None,
    _simulate_delay_ms: int = 0,
    _simulate_memory_mb: int = 0,
    _simulate_disk_write: bool = False,
    _simulate_corrupt_stdout: bool = False,
    _simulate_file_read: str = "",
    _simulate_network: bool = False,
    _simulate_isolation_failure: bool = False,
) -> dict[str, Any]:
    """Executa pe_worker.py em subprocesso isolado com leitura limitada pelo supervisor."""
    cfg = DEFAULT_PE_LIMITS if limits is None else limits

    # Cota de arquivo aplicada ANTES de iniciar o worker ou alocar no subprocesso
    if len(pe_bytes) > cfg.max_file_bytes:
        raise ThreatAlignError(
            code="file_size_limit_exceeded",
            message=(
                f"Arquivo PE possui {len(pe_bytes)} bytes, acima do limite de "
                f"{cfg.max_file_bytes} bytes."
            ),
            http_status=422,
            field=field,
            details={"requested": len(pe_bytes), "limit": cfg.max_file_bytes},
        )

    parser_src = _PE_PARSER_PATH.read_bytes()
    sandbox_src = _PE_SANDBOX_PATH.read_bytes()
    worker_src = _PE_WORKER_PATH.read_bytes()

    with tempfile.TemporaryDirectory(prefix="threatalign_pe_worker_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        local_parser = tmp_path / "pe_parser.py"
        local_sandbox = tmp_path / "pe_sandbox.py"
        local_worker = tmp_path / "pe_worker.py"
        local_parser.write_bytes(parser_src)
        local_sandbox.write_bytes(sandbox_src)
        local_worker.write_bytes(worker_src)

        if os.name == "posix":
            os.chmod(local_parser, 0o444)
            os.chmod(local_sandbox, 0o444)
            os.chmod(local_worker, 0o444)
            os.chmod(tmp_path, 0o555)

        try:
            cmd = [
                sys.executable,
                "-I",
                str(local_worker),
                "--mode",
                mode,
                "--section",
                section,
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
                    proc.stdin.write(pe_bytes)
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
                f"Resposta do worker PE excedeu o limite de {cfg.max_response_bytes} bytes "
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
                f"Worker PE excedeu o prazo de {cfg.timeout_seconds:.2f}s "
                "e foi encerrado pelo supervisor."
            ),
            http_status=504,
            field=field,
            details={"timeout_seconds": cfg.timeout_seconds},
        )

    if not stdout_buf and proc.returncode != 0:
        raise ThreatAlignError(
            code="worker_process_failed",
            message="Subprocesso do worker PE terminou com falha inesperada.",
            http_status=502,
            field=field,
            details={"returncode": proc.returncode},
        )

    try:
        payload = json.loads(stdout_buf.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ThreatAlignError(
            code="worker_protocol_error",
            message="Resposta inválida recebida do worker PE isolado.",
            http_status=502,
            field=field,
        ) from exc

    if not isinstance(payload, dict) or not isinstance(payload.get("ok"), bool):
        raise ThreatAlignError(
            code="worker_protocol_error",
            message="Envelope de resposta inválido retornado pelo worker PE.",
            http_status=502,
            field=field,
        )

    if not payload["ok"]:
        err = payload.get("error")
        if not isinstance(err, dict) or not isinstance(err.get("code"), str):
            raise ThreatAlignError(
                code="worker_protocol_error",
                message="Erro malformado retornado pelo worker PE.",
                http_status=502,
                field=field,
            )
        code = err["code"]
        message = str(err.get("message") or "Falha ao processar binário PE.")
        details = err.get("details") if isinstance(err.get("details"), dict) else {}
        raise ThreatAlignError(
            code=code,
            message=message,
            http_status=_WORKER_ERROR_HTTP_STATUS.get(code, 422),
            field=field,
            details=details,
        )

    return payload


def inspect_pe_binary(
    pe_bytes: bytes,
    *,
    limits: PEWorkerLimits | None = None,
    field: str | None = None,
    _simulate_delay_ms: int = 0,
    _simulate_memory_mb: int = 0,
    _simulate_disk_write: bool = False,
    _simulate_corrupt_stdout: bool = False,
    _simulate_file_read: str = "",
    _simulate_network: bool = False,
    _simulate_isolation_failure: bool = False,
) -> dict[str, Any]:
    """Inspeciona cabeçalhos, arquitetura e seções de um PE32+ em worker isolado."""
    payload = _invoke_pe_worker(
        pe_bytes,
        mode="inspect",
        limits=limits,
        field=field,
        _simulate_delay_ms=_simulate_delay_ms,
        _simulate_memory_mb=_simulate_memory_mb,
        _simulate_disk_write=_simulate_disk_write,
        _simulate_corrupt_stdout=_simulate_corrupt_stdout,
        _simulate_file_read=_simulate_file_read,
        _simulate_network=_simulate_network,
        _simulate_isolation_failure=_simulate_isolation_failure,
    )
    inspection = payload.get("inspection")
    if not isinstance(inspection, dict):
        raise ThreatAlignError(
            code="worker_protocol_error",
            message="Worker PE não retornou metadados de inspeção válidos.",
            http_status=502,
            field=field,
        )
    return inspection


def extract_pe_section(
    pe_bytes: bytes,
    *,
    section: str = ".text",
    side: str = "a",
    limits: PEWorkerLimits | None = None,
) -> CanonicalSequence:
    """Extrai e converte uma seção executável PE32+ x86-64 em CanonicalSequence."""
    cfg = DEFAULT_PE_LIMITS if limits is None else limits
    field_name = f"{side}.content_base64"
    payload = _invoke_pe_worker(
        pe_bytes,
        mode="extract",
        section=section,
        limits=cfg,
        field=field_name,
    )

    raw_instructions = payload.get("instructions")
    metadata = payload.get("metadata")
    if not isinstance(raw_instructions, list) or not isinstance(metadata, dict):
        raise ThreatAlignError(
            code="worker_protocol_error",
            message="Worker PE retornou estrutura de instruções inválida.",
            http_status=502,
            field=field_name,
        )

    canonical_list: list[CanonicalInstruction] = []
    for idx, item in enumerate(raw_instructions):
        if not isinstance(item, dict) or not isinstance(item.get("original"), str):
            raise ThreatAlignError(
                code="worker_protocol_error",
                message="Registro de instrução malformado retornado pelo worker PE.",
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
        address = item.get("address") if isinstance(item.get("address"), str) else None
        canonical_list.append(
            parse_instruction(
                original,
                index=idx,
                field=field_name,
                source_position=None,
                address=address,
            )
        )

    sha256 = compute_originals_sha256([inst.original for inst in canonical_list])
    return CanonicalSequence(
        format="pe",
        dialect=DIALECT_X86_64_INTEL,
        sha256=sha256,
        instructions=tuple(canonical_list),
        provenance=dict(metadata),
    )


def decode_base64_pe(raw_b64: Any, *, field: str) -> bytes:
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


def _validate_pe_side(side: str, raw: Any) -> tuple[bytes, str]:
    if not isinstance(raw, dict):
        raise ThreatAlignError(
            code="invalid_request",
            message=f"O campo '{side}' deve ser um objeto com 'content_base64' e 'section'.",
            field=side,
        )
    allowed = frozenset({"content_base64", "section"})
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
    section = raw.get("section", ".text")
    if not isinstance(section, str) or not section.strip():
        raise ThreatAlignError(
            code="invalid_request",
            message=f"O campo '{side}.section' deve ser o nome de uma seção executável.",
            field=f"{side}.section",
        )
    pe_bytes = decode_base64_pe(raw["content_base64"], field=f"{side}.content_base64")
    return pe_bytes, section


def compare_pe_binaries(
    payload: Any,
    *,
    limits: ComparisonLimits | None = None,
    pe_limits: PEWorkerLimits | None = None,
) -> dict[str, Any]:
    """Extrai regiões executáveis de dois PE32+ x86-64 e compara pelo mesmo serviço."""
    cfg_limits = DEFAULT_LIMITS if limits is None else limits
    cfg_pe = DEFAULT_PE_LIMITS if pe_limits is None else pe_limits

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

    bytes_a, section_a = _validate_pe_side("a", payload["a"])
    bytes_b, section_b = _validate_pe_side("b", payload["b"])
    scoring = (
        _validate_scoring(payload["scoring"])
        if "scoring" in payload
        else DEFAULT_SCORING
    )

    seq_a = extract_pe_section(bytes_a, section=section_a, side="a", limits=cfg_pe)
    seq_b = extract_pe_section(bytes_b, section=section_b, side="b", limits=cfg_pe)

    return compare_canonical_sequences(
        seq_a,
        seq_b,
        algorithm=payload["algorithm"],
        normalization=payload["normalization"],
        scoring=scoring,
        limits=cfg_limits,
    )
