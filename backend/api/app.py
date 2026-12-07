"""Aplicação FastAPI em loopback para comparação de instruções Assembly."""

from __future__ import annotations

import json
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles

from backend.analysis.batch import DEFAULT_BATCH_LIMITS, BatchLimits, compare_batch
from backend.analysis.catalog import (
    CATALOG_SCHEMA_VERSION,
    DEFAULT_CATALOG_PATH,
    list_fixtures,
    load_fixture,
)
from backend.analysis.control_flow import GraphLimits, build_control_flow
from backend.analysis.elf_adapter import (
    DEFAULT_ELF_LIMITS,
    ELFWorkerLimits,
    compare_elf_binaries,
    inspect_elf_binary,
)
from backend.analysis.errors import ThreatAlignError
from backend.analysis.native_adapter import decode_binary_base64
from backend.analysis.pe_adapter import (
    DEFAULT_PE_LIMITS,
    PEWorkerLimits,
    compare_pe_binaries,
    decode_base64_pe,
    inspect_pe_binary,
)
from backend.analysis.report import (
    REPORT_BODY_FACTOR,
    REPORT_SCHEMA_VERSION,
    export_comparison_report,
    render_report_markdown,
    replay_comparison_report,
    serialized_report_size,
)
from backend.analysis.service import (
    DEFAULT_LIMITS,
    DEFAULT_VISUAL_LAB_LIMITS,
    ComparisonLimits,
    VisualLabLimits,
    compare_sequences,
    compare_sequences_with_trace,
)

DEFAULT_MAX_BODY_BYTES = 262_144  # 256 KiB
DEFAULT_FRONTEND_DIR = Path(__file__).resolve().parents[2] / "frontend"


def _error_response(
    *,
    status_code: int,
    code: str,
    message: str,
    field: str | None = None,
    source_position: dict[str, int] | None = None,
    details: dict[str, Any] | None = None,
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={
            "error": {
                "code": code,
                "message": message,
                "field": field,
                "source_position": source_position,
                "details": {} if details is None else details,
            }
        },
    )


def _is_json_content_type(content_type: str | None) -> bool:
    if not content_type:
        return False
    media_type = content_type.split(";", maxsplit=1)[0].strip().lower()
    return media_type == "application/json"


def create_app(
    *,
    limits: ComparisonLimits | None = None,
    visual_limits: VisualLabLimits | None = None,
    pe_limits: PEWorkerLimits | None = None,
    elf_limits: ELFWorkerLimits | None = None,
    batch_limits: BatchLimits | None = None,
    catalog_path: Path = DEFAULT_CATALOG_PATH,
    graph_limits: GraphLimits = GraphLimits(),
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    frontend_dir: Path | None = DEFAULT_FRONTEND_DIR,
) -> FastAPI:
    """Cria a instância FastAPI configurada com limites e trava de admissão."""
    cfg_limits = DEFAULT_LIMITS if limits is None else limits
    cfg_visual_limits = (
        DEFAULT_VISUAL_LAB_LIMITS if visual_limits is None else visual_limits
    )
    cfg_pe_limits = DEFAULT_PE_LIMITS if pe_limits is None else pe_limits
    cfg_elf_limits = DEFAULT_ELF_LIMITS if elf_limits is None else elf_limits
    cfg_batch_limits = DEFAULT_BATCH_LIMITS if batch_limits is None else batch_limits
    admission_lock = threading.Lock()
    max_report_bytes = max_body_bytes * REPORT_BODY_FACTOR

    application = FastAPI(
        title="ThreatAlign",
        version="1.0",
        description="Comparação local de recortes Assembly x86-64 e AArch64 por programação dinâmica.",
    )
    application.state.admission_lock = admission_lock
    application.state.limits = cfg_limits
    application.state.visual_limits = cfg_visual_limits
    application.state.pe_limits = cfg_pe_limits
    application.state.batch_limits = cfg_batch_limits
    application.state.max_body_bytes = max_body_bytes

    async def _read_json_payload(
        request: Request, max_bytes: int = max_body_bytes
    ) -> tuple[Any, JSONResponse | None]:
        # 1) Verificação do tipo de mídia antes de ler/decodificar
        if not _is_json_content_type(request.headers.get("content-type")):
            return None, _error_response(
                status_code=415,
                code="unsupported_media_type",
                message="O cabeçalho Content-Type deve ser 'application/json'.",
            )

        # 2) Limite de tamanho do corpo antes da decodificação JSON
        content_length_hdr = request.headers.get("content-length")
        if content_length_hdr is not None:
            try:
                declared_len = int(content_length_hdr)
            except ValueError:
                declared_len = -1
            if declared_len > max_bytes:
                return None, _error_response(
                    status_code=413,
                    code="body_limit_exceeded",
                    message=(
                        f"O corpo da requisição excede o limite de {max_bytes} bytes. "
                        "Reduza o tamanho dos recortes enviados."
                    ),
                    details={"limit": max_bytes},
                )

        chunks: list[bytes] = []
        total_bytes = 0
        async for chunk in request.stream():
            total_bytes += len(chunk)
            if total_bytes > max_bytes:
                return None, _error_response(
                    status_code=413,
                    code="body_limit_exceeded",
                    message=(
                        f"O corpo da requisição excede o limite de {max_bytes} bytes. "
                        "Reduza o tamanho dos recortes enviados."
                    ),
                    details={"limit": max_bytes},
                )
            chunks.append(chunk)

        raw_body = b"".join(chunks)

        # 3) Decodificação UTF-8 e JSON
        try:
            decoded = raw_body.decode("utf-8")
            payload = json.loads(decoded)
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None, _error_response(
                status_code=400,
                code="invalid_json",
                message="Corpo JSON ou codificação UTF-8 inválidos.",
            )
        return payload, None

    @application.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @application.get("/catalog")
    def catalog_endpoint() -> JSONResponse:
        try:
            return JSONResponse(content={
                "schema_version": CATALOG_SCHEMA_VERSION, "fixtures": list_fixtures(catalog_path),
            })
        except ThreatAlignError as exc:
            return JSONResponse(status_code=exc.http_status, content=exc.to_payload())

    @application.get("/catalog/{identifier}")
    def catalog_fixture_endpoint(identifier: str) -> JSONResponse:
        try:
            return JSONResponse(content=load_fixture(identifier, catalog_path))
        except ThreatAlignError as exc:
            return JSONResponse(status_code=exc.http_status, content=exc.to_payload())

    @application.post("/inspect/control-flow")
    async def control_flow_endpoint(request: Request) -> JSONResponse:
        payload, err_response = await _read_json_payload(request)
        if err_response is not None:
            return err_response
        try:
            return JSONResponse(content=build_control_flow(payload, limits=graph_limits))
        except ThreatAlignError as exc:
            return JSONResponse(status_code=exc.http_status, content=exc.to_payload())

    @application.post("/align")
    async def align_endpoint(request: Request) -> JSONResponse:
        payload, err_response = await _read_json_payload(request)
        if err_response is not None:
            return err_response

        # 4) Admissão de apenas uma comparação ativa por vez
        if not admission_lock.acquire(blocking=False):
            return _error_response(
                status_code=503,
                code="comparison_busy",
                message="Já existe uma comparação em andamento. Tente novamente em instantes.",
            )

        try:
            result = compare_sequences(payload, limits=cfg_limits)
            return JSONResponse(status_code=200, content=result)
        except ThreatAlignError as exc:
            return JSONResponse(status_code=exc.http_status, content=exc.to_payload())
        except Exception:
            return _error_response(
                status_code=500,
                code="internal_error",
                message="Erro interno inesperado ao processar a comparação.",
            )
        finally:
            admission_lock.release()

    @application.post("/align/batch")
    async def align_batch_endpoint(request: Request) -> JSONResponse:
        payload, err_response = await _read_json_payload(request)
        if err_response is not None:
            return err_response

        if not admission_lock.acquire(blocking=False):
            return _error_response(
                status_code=503,
                code="comparison_busy",
                message="Já existe uma comparação em andamento. Tente novamente em instantes.",
            )

        try:
            result = compare_batch(payload, limits=cfg_limits, batch_limits=cfg_batch_limits)
            return JSONResponse(status_code=200, content=result)
        except ThreatAlignError as exc:
            return JSONResponse(status_code=exc.http_status, content=exc.to_payload())
        except Exception:
            return _error_response(
                status_code=500,
                code="internal_error",
                message="Erro interno inesperado ao comparar o lote.",
            )
        finally:
            admission_lock.release()

    @application.post("/align/trace")
    async def align_trace_endpoint(request: Request) -> JSONResponse:
        payload, err_response = await _read_json_payload(request)
        if err_response is not None:
            return err_response

        if not admission_lock.acquire(blocking=False):
            return _error_response(
                status_code=503,
                code="comparison_busy",
                message="Já existe uma comparação em andamento. Tente novamente em instantes.",
            )

        try:
            result = compare_sequences_with_trace(
                payload,
                limits=cfg_limits,
                visual_limits=cfg_visual_limits,
            )
            return JSONResponse(status_code=200, content=result)
        except ThreatAlignError as exc:
            return JSONResponse(status_code=exc.http_status, content=exc.to_payload())
        except Exception:
            return _error_response(
                status_code=500,
                code="internal_error",
                message="Erro interno inesperado ao processar o laboratório visual.",
            )
        finally:
            admission_lock.release()

    @application.post("/align/report")
    async def align_report_endpoint(
        request: Request,
        report_format: str = Query(default="json", alias="format"),
    ) -> Response:
        if report_format not in ("json", "markdown"):
            return _error_response(
                status_code=422,
                code="invalid_request",
                message="O formato do relatório deve ser 'json' ou 'markdown'.",
                field="format",
            )

        payload, err_response = await _read_json_payload(request)
        if err_response is not None:
            return err_response

        if not admission_lock.acquire(blocking=False):
            return _error_response(
                status_code=503,
                code="comparison_busy",
                message="Já existe uma comparação em andamento. Tente novamente em instantes.",
            )

        try:
            report = export_comparison_report(payload, limits=cfg_limits)
            headers = {"X-ThreatAlign-Report-Version": REPORT_SCHEMA_VERSION}
            if report_format == "markdown":
                md = render_report_markdown(report)
                headers["Content-Disposition"] = 'attachment; filename="threatalign-report.md"'
                return PlainTextResponse(
                    status_code=200,
                    content=md,
                    media_type="text/markdown; charset=utf-8",
                    headers=headers,
                )
            # Nunca entregar um relatório que o próprio replay recusaria por tamanho.
            if serialized_report_size(report) > max_report_bytes:
                return _error_response(
                    status_code=413,
                    code="report_limit_exceeded",
                    message=(
                        f"O relatório excede o limite de {max_report_bytes} bytes aceito na "
                        "reexecução. Reduza o tamanho dos recortes."
                    ),
                    details={"limit": max_report_bytes},
                )
            return JSONResponse(status_code=200, content=report, headers=headers)
        except ThreatAlignError as exc:
            return JSONResponse(status_code=exc.http_status, content=exc.to_payload())
        except Exception:
            return _error_response(
                status_code=500,
                code="internal_error",
                message="Erro interno inesperado ao gerar o relatório.",
            )
        finally:
            admission_lock.release()

    @application.post("/align/report/replay")
    async def align_report_replay_endpoint(request: Request) -> JSONResponse:
        payload, err_response = await _read_json_payload(request, max_report_bytes)
        if err_response is not None:
            return err_response

        if not admission_lock.acquire(blocking=False):
            return _error_response(
                status_code=503,
                code="comparison_busy",
                message="Já existe uma comparação em andamento. Tente novamente em instantes.",
            )

        try:
            verification = replay_comparison_report(payload, limits=cfg_limits)
            return JSONResponse(status_code=200, content=verification)
        except ThreatAlignError as exc:
            return JSONResponse(status_code=exc.http_status, content=exc.to_payload())
        except Exception:
            return _error_response(
                status_code=500,
                code="internal_error",
                message="Erro interno inesperado ao reexecutar o relatório.",
            )
        finally:
            admission_lock.release()

    @application.post("/inspect/pe")
    async def inspect_pe_endpoint(request: Request) -> JSONResponse:
        payload, err_response = await _read_json_payload(request)
        if err_response is not None:
            return err_response

        if not isinstance(payload, dict) or set(payload.keys()) - {"content_base64"}:
            return _error_response(
                status_code=422,
                code="invalid_request",
                message="O corpo deve ser um objeto JSON contendo apenas 'content_base64'.",
            )
        if "content_base64" not in payload:
            return _error_response(
                status_code=422,
                code="invalid_request",
                message="Campo obrigatório ausente: 'content_base64'.",
                field="content_base64",
            )

        if not admission_lock.acquire(blocking=False):
            return _error_response(
                status_code=503,
                code="comparison_busy",
                message="Já existe uma operação em andamento. Tente novamente em instantes.",
            )

        try:
            pe_bytes = decode_base64_pe(payload["content_base64"], field="content_base64")
            result = inspect_pe_binary(
                pe_bytes,
                limits=cfg_pe_limits,
                field="content_base64",
            )
            return JSONResponse(status_code=200, content=result)
        except ThreatAlignError as exc:
            return JSONResponse(status_code=exc.http_status, content=exc.to_payload())
        except Exception:
            return _error_response(
                status_code=500,
                code="internal_error",
                message="Erro interno inesperado ao inspecionar o binário PE.",
            )
        finally:
            admission_lock.release()

    @application.post("/align/pe")
    async def align_pe_endpoint(request: Request) -> JSONResponse:
        payload, err_response = await _read_json_payload(request)
        if err_response is not None:
            return err_response

        if not admission_lock.acquire(blocking=False):
            return _error_response(
                status_code=503,
                code="comparison_busy",
                message="Já existe uma comparação em andamento. Tente novamente em instantes.",
            )

        try:
            result = compare_pe_binaries(
                payload,
                limits=cfg_limits,
                pe_limits=cfg_pe_limits,
            )
            return JSONResponse(status_code=200, content=result)
        except ThreatAlignError as exc:
            return JSONResponse(status_code=exc.http_status, content=exc.to_payload())
        except Exception:
            return _error_response(
                status_code=500,
                code="internal_error",
                message="Erro interno inesperado ao comparar binários PE.",
            )
        finally:
            admission_lock.release()

    def _inspect_elf(payload: Any) -> dict[str, Any]:
        if not isinstance(payload, dict) or payload.keys() != {"content_base64"}:
            raise ThreatAlignError(
                code="invalid_request",
                message="Informe um objeto contendo apenas o campo 'content_base64'.",
                field="content_base64",
            )
        binary = decode_binary_base64(payload["content_base64"], field="content_base64")
        return inspect_elf_binary(binary, limits=cfg_elf_limits, field="content_base64")

    def _align_elf(payload: Any) -> dict[str, Any]:
        return compare_elf_binaries(payload, limits=cfg_limits, elf_limits=cfg_elf_limits)

    async def _run_elf(
        request: Request, operation: Callable[[Any], dict[str, Any]],
    ) -> JSONResponse:
        payload, error = await _read_json_payload(request)
        if error is not None:
            return error
        if not admission_lock.acquire(blocking=False):
            return _error_response(
                status_code=503, code="comparison_busy",
                message="Já existe uma operação em andamento. Tente novamente em instantes.",
            )
        try:
            result = await run_in_threadpool(operation, payload)
            return JSONResponse(status_code=200, content=result)
        except ThreatAlignError as exc:
            return JSONResponse(status_code=exc.http_status, content=exc.to_payload())
        except Exception:
            return _error_response(
                status_code=500, code="internal_error",
                message="Erro interno inesperado ao processar o binário ELF.",
            )
        finally:
            admission_lock.release()

    @application.post("/inspect/elf")
    async def inspect_elf_endpoint(request: Request) -> JSONResponse:
        return await _run_elf(request, _inspect_elf)

    @application.post("/align/elf")
    async def align_elf_endpoint(request: Request) -> JSONResponse:
        return await _run_elf(request, _align_elf)

    if frontend_dir is not None and frontend_dir.is_dir():
        application.mount(
            "/",
            StaticFiles(directory=str(frontend_dir), html=True),
            name="frontend",
        )

    return application


app = create_app()
