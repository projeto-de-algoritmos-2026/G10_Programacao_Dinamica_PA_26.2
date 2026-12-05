"""Serviço de comparação: orquestra importação, orçamento, normalização, núcleo e métricas."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from backend.algorithms import (
    DEFAULT_SCORING,
    AlignmentResult,
    AlignmentTrace,
    ScoringConfig,
    align_global,
    align_global_with_trace,
    align_local,
    align_local_with_trace,
)
from backend.analysis.errors import ThreatAlignError
from backend.analysis.importer import import_sequence
from backend.analysis.models import (
    DEFAULT_MAX_INSTRUCTION_BYTES,
    DEFAULT_MAX_INSTRUCTIONS,
    DIALECT_X86_64_INTEL,
    SUPPORTED_DIALECTS,
    CanonicalSequence,
    NormalizedInstruction,
)
from backend.analysis.normalizer import normalize_sequence

CONTRACT_VERSION = "1.0"
ALGORITHM_VERSION = "1"
NORMALIZATION_VERSION = "1"

DEFAULT_MAX_CELLS = 250_000
DEFAULT_VISUAL_LAB_MAX_SIDE = 16
DEFAULT_VISUAL_LAB_MAX_CELLS = (DEFAULT_VISUAL_LAB_MAX_SIDE + 1) ** 2  # 289

_ALLOWED_TOP_KEYS = frozenset({"a", "b", "algorithm", "normalization", "scoring"})
_REQUIRED_TOP_KEYS = ("a", "b", "algorithm", "normalization")
_ALLOWED_SIDE_KEYS = frozenset({"format", "content", "dialect"})
_ALLOWED_SCORING_KEYS = frozenset({"match", "mismatch", "gap"})
_ALLOWED_ALGORITHMS = frozenset({"needleman_wunsch", "smith_waterman"})
_ALLOWED_NORMALIZATIONS = frozenset({"literal", "operand_types", "opcode"})


@dataclass(frozen=True, slots=True)
class ComparisonLimits:
    """Cotas configuráveis aplicadas antes da alocação da matriz."""

    max_instructions: int = DEFAULT_MAX_INSTRUCTIONS
    max_instruction_bytes: int = DEFAULT_MAX_INSTRUCTION_BYTES
    max_cells: int = DEFAULT_MAX_CELLS


@dataclass(frozen=True, slots=True)
class VisualLabLimits:
    """Orçamento visual próprio para exibição de matriz DP e passos do traceback."""

    max_instructions_per_side: int = DEFAULT_VISUAL_LAB_MAX_SIDE
    max_cells: int = DEFAULT_VISUAL_LAB_MAX_CELLS
    max_instruction_bytes: int = DEFAULT_MAX_INSTRUCTION_BYTES


DEFAULT_LIMITS = ComparisonLimits()
DEFAULT_VISUAL_LAB_LIMITS = VisualLabLimits()


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_side(side: str, raw: Any) -> tuple[str, Any, str]:
    if not isinstance(raw, dict):
        raise ThreatAlignError(
            code="invalid_request",
            message=f"O campo '{side}' deve ser um objeto com 'format' e 'content'.",
            field=side,
        )
    for key in raw:
        if key not in _ALLOWED_SIDE_KEYS:
            raise ThreatAlignError(
                code="invalid_request",
                message=f"Campo desconhecido em '{side}': '{key}'.",
                field=f"{side}.{key}",
            )
    if "format" not in raw:
        raise ThreatAlignError(
            code="invalid_request",
            message=f"Campo obrigatório ausente: '{side}.format'.",
            field=f"{side}.format",
        )
    if "content" not in raw:
        raise ThreatAlignError(
            code="invalid_request",
            message=f"Campo obrigatório ausente: '{side}.content'.",
            field=f"{side}.content",
        )
    fmt = raw["format"]
    if fmt not in ("text", "json"):
        raise ThreatAlignError(
            code="invalid_request",
            message="Formato deve ser 'text' ou 'json'.",
            field=f"{side}.format",
        )
    dialect = raw.get("dialect", DIALECT_X86_64_INTEL)
    if dialect not in SUPPORTED_DIALECTS:
        raise ThreatAlignError(
            code="unsupported_dialect", message="Dialeto de instruções não suportado.", field=f"{side}.dialect",
        )
    return fmt, raw["content"], dialect


def _ensure_same_dialect(left: str, right: str, field: str) -> None:
    if left != right:
        raise ThreatAlignError(
            code="mixed_architectures",
            message="A comparação exige recortes da mesma arquitetura.",
            field=field,
            details={"expected": left, "received": right},
        )


def _validate_scoring(raw: Any) -> ScoringConfig:
    if not isinstance(raw, dict):
        raise ThreatAlignError(
            code="invalid_scoring",
            message="O campo 'scoring' deve ser um objeto com match, mismatch e gap.",
            field="scoring",
        )
    for key in raw:
        if key not in _ALLOWED_SCORING_KEYS:
            raise ThreatAlignError(
                code="invalid_scoring",
                message=f"Campo desconhecido em 'scoring': '{key}'.",
                field=f"scoring.{key}",
            )
    for required in ("match", "mismatch", "gap"):
        if required not in raw:
            raise ThreatAlignError(
                code="invalid_scoring",
                message=f"Campo obrigatório ausente em 'scoring': '{required}'.",
                field=f"scoring.{required}",
            )
        if not _is_strict_int(raw[required]):
            raise ThreatAlignError(
                code="invalid_scoring",
                message=f"O campo 'scoring.{required}' deve ser um número inteiro.",
                field=f"scoring.{required}",
            )
    try:
        return ScoringConfig(
            match=raw["match"],
            mismatch=raw["mismatch"],
            gap=raw["gap"],
        )
    except ValueError as exc:
        # Identifica o campo específico fora da faixa
        bad_field = "scoring"
        for key in ("match", "mismatch", "gap"):
            if f"scoring.{key}" in str(exc):
                bad_field = f"scoring.{key}"
                break
        raise ThreatAlignError(
            code="invalid_scoring",
            message=str(exc),
            field=bad_field,
        ) from exc


def _serialize_input_side(
    seq: CanonicalSequence,
    normalized: tuple[NormalizedInstruction, ...],
) -> dict[str, Any]:
    side_dict: dict[str, Any] = {
        "format": seq.format,
        "dialect": seq.dialect,
        "sha256": seq.sha256,
        "length": seq.length,
        "instructions": [
            {
                "index": inst.index,
                "original": inst.original,
                "token": inst.token,
                "source_position": (
                    dict(inst.source_position)
                    if inst.source_position is not None
                    else None
                ),
                "address": inst.address,
            }
            for inst in normalized
        ],
    }
    if seq.provenance is not None:
        side_dict["provenance"] = dict(seq.provenance)
    return side_dict


def _compute_metrics(result: AlignmentResult, n: int, m: int) -> dict[str, Any]:
    matches = 0
    substitutions = 0
    gaps = 0
    consumed_a = 0
    consumed_b = 0

    for col in result.columns:
        if col.operation == "match":
            matches += 1
        elif col.operation == "substitution":
            substitutions += 1
        else:
            gaps += 1
        if col.a_index is not None:
            consumed_a += 1
        if col.b_index is not None:
            consumed_b += 1

    total_cols = len(result.columns)
    identity: float | None = (matches / total_cols) if total_cols > 0 else None
    coverage_a: float | None = (consumed_a / n) if n > 0 else None
    coverage_b: float | None = (consumed_b / m) if m > 0 else None

    return {
        "matches": matches,
        "substitutions": substitutions,
        "gaps": gaps,
        "identity": identity,
        "coverage_a": coverage_a,
        "coverage_b": coverage_b,
    }


def _validate_request_envelope(
    payload: Any,
) -> tuple[tuple[str, Any, str], tuple[str, Any, str], str, str, ScoringConfig]:
    if not isinstance(payload, dict):
        raise ThreatAlignError(
            code="invalid_request",
            message="O corpo da requisição deve ser um objeto JSON.",
            field=None,
        )

    for key in payload:
        if key not in _ALLOWED_TOP_KEYS:
            raise ThreatAlignError(
                code="invalid_request",
                message=f"Campo desconhecido na requisição: '{key}'.",
                field=key,
            )

    for required in _REQUIRED_TOP_KEYS:
        if required not in payload:
            raise ThreatAlignError(
                code="invalid_request",
                message=f"Campo obrigatório ausente: '{required}'.",
                field=required,
            )

    side_a = _validate_side("a", payload["a"])
    side_b = _validate_side("b", payload["b"])
    _ensure_same_dialect(side_a[2], side_b[2], "b.dialect")

    algorithm = payload["algorithm"]
    if not isinstance(algorithm, str) or algorithm not in _ALLOWED_ALGORITHMS:
        raise ThreatAlignError(
            code="invalid_request",
            message="O algoritmo deve ser 'needleman_wunsch' ou 'smith_waterman'.",
            field="algorithm",
        )

    normalization = payload["normalization"]
    if not isinstance(normalization, str) or normalization not in _ALLOWED_NORMALIZATIONS:
        raise ThreatAlignError(
            code="invalid_request",
            message="A normalização deve ser 'literal', 'operand_types' ou 'opcode'.",
            field="normalization",
        )

    scoring = (
        _validate_scoring(payload["scoring"])
        if "scoring" in payload
        else DEFAULT_SCORING
    )
    return side_a, side_b, algorithm, normalization, scoring


def _enforce_cell_limit(n: int, m: int, max_cells: int) -> None:
    cells_needed = (n + 1) * (m + 1)
    if cells_needed > max_cells:
        raise ThreatAlignError(
            code="cell_limit_exceeded",
            message=(
                f"A matriz solicitada exige {cells_needed} células ({n} x {m} instruções), "
                f"acima do limite de {max_cells}. Reduza o tamanho de um ou ambos os recortes."
            ),
            field=None,
            details={
                "requested": cells_needed,
                "limit": max_cells,
                "n": n,
                "m": m,
            },
        )


def _build_comparison_response(
    *,
    result: AlignmentResult,
    seq_a: CanonicalSequence,
    seq_b: CanonicalSequence,
    norm_a: tuple[NormalizedInstruction, ...],
    norm_b: tuple[NormalizedInstruction, ...],
    normalization: str,
    scoring: ScoringConfig,
    elapsed_ms: float,
) -> dict[str, Any]:
    intervals = {
        "a": (
            {"start": result.interval_a.start, "end": result.interval_a.end}
            if result.interval_a is not None
            else None
        ),
        "b": (
            {"start": result.interval_b.start, "end": result.interval_b.end}
            if result.interval_b is not None
            else None
        ),
    }

    return {
        "contract_version": CONTRACT_VERSION,
        "algorithm_version": ALGORITHM_VERSION,
        "normalization_version": NORMALIZATION_VERSION,
        "algorithm": result.algorithm,
        "normalization": normalization,
        "scoring": {
            "match": scoring.match,
            "mismatch": scoring.mismatch,
            "gap": scoring.gap,
        },
        "status": result.status,
        "score": result.score,
        "inputs": {
            "a": _serialize_input_side(seq_a, norm_a),
            "b": _serialize_input_side(seq_b, norm_b),
        },
        "columns": [
            {
                "operation": col.operation,
                "a_index": col.a_index,
                "b_index": col.b_index,
            }
            for col in result.columns
        ],
        "intervals": intervals,
        "metrics": _compute_metrics(result, seq_a.length, seq_b.length),
        "algorithm_stats": {
            "cells_evaluated": result.cells_evaluated,
            "cells_allocated": result.cells_allocated,
            "elapsed_ms": elapsed_ms,
        },
    }


def _serialize_visual_lab(
    *,
    trace: AlignmentTrace,
    tokens_a: tuple[str, ...],
    tokens_b: tuple[str, ...],
    limits: VisualLabLimits,
) -> dict[str, Any]:
    total_steps = len(trace.traceback_steps)
    return {
        "limits": {
            "max_instructions_per_side": limits.max_instructions_per_side,
            "max_cells": limits.max_cells,
        },
        "rows": len(tokens_a) + 1,
        "cols": len(tokens_b) + 1,
        "row_labels": ["ε", *tokens_a],
        "col_labels": ["ε", *tokens_b],
        "matrix": [list(row) for row in trace.matrix],
        "start_cell": (
            {"i": trace.start_cell[0], "j": trace.start_cell[1]}
            if trace.start_cell is not None
            else None
        ),
        "stop_cell": (
            {"i": trace.stop_cell[0], "j": trace.stop_cell[1]}
            if trace.stop_cell is not None
            else None
        ),
        "path_cells": [{"i": i, "j": j} for i, j in trace.path_cells],
        "traceback_steps": [
            {
                "step": step.step,
                "column_index": total_steps - step.step,
                "from_cell": {"i": step.from_cell[0], "j": step.from_cell[1]},
                "to_cell": {"i": step.to_cell[0], "j": step.to_cell[1]},
                "direction": step.direction,
                "operation": step.operation,
                "a_index": step.a_index,
                "b_index": step.b_index,
                "token_a": tokens_a[step.a_index] if step.a_index is not None else None,
                "token_b": tokens_b[step.b_index] if step.b_index is not None else None,
                "cell_score": step.cell_score,
                "prev_score": step.prev_score,
                "delta": step.delta,
            }
            for step in trace.traceback_steps
        ],
    }


def compare_canonical_sequences(
    seq_a: CanonicalSequence,
    seq_b: CanonicalSequence,
    *,
    algorithm: str,
    normalization: str,
    scoring: ScoringConfig = DEFAULT_SCORING,
    limits: ComparisonLimits | None = None,
) -> dict[str, Any]:
    """Executa orçamento, normalização, núcleo e métricas sobre duas sequências canônicas."""
    cfg_limits = DEFAULT_LIMITS if limits is None else limits

    if not isinstance(algorithm, str) or algorithm not in _ALLOWED_ALGORITHMS:
        raise ThreatAlignError(
            code="invalid_request",
            message="O algoritmo deve ser 'needleman_wunsch' ou 'smith_waterman'.",
            field="algorithm",
        )
    if not isinstance(normalization, str) or normalization not in _ALLOWED_NORMALIZATIONS:
        raise ThreatAlignError(
            code="invalid_request",
            message="A normalização deve ser 'literal', 'operand_types' ou 'opcode'.",
            field="normalization",
        )

    # Verificação do teto de células ANTES da normalização e alocação da matriz.
    _ensure_same_dialect(seq_a.dialect, seq_b.dialect, "b.dialect")
    _enforce_cell_limit(seq_a.length, seq_b.length, cfg_limits.max_cells)

    norm_a = normalize_sequence(seq_a, normalization, side="a")  # type: ignore[arg-type]
    norm_b = normalize_sequence(seq_b, normalization, side="b")  # type: ignore[arg-type]

    tokens_a = tuple(inst.token for inst in norm_a)
    tokens_b = tuple(inst.token for inst in norm_b)

    t0 = time.perf_counter()
    if algorithm == "needleman_wunsch":
        result = align_global(tokens_a, tokens_b, scoring)
    else:
        result = align_local(tokens_a, tokens_b, scoring)
    elapsed_ms = max(0.0, (time.perf_counter() - t0) * 1000.0)

    return _build_comparison_response(
        result=result,
        seq_a=seq_a,
        seq_b=seq_b,
        norm_a=norm_a,
        norm_b=norm_b,
        normalization=normalization,
        scoring=scoring,
        elapsed_ms=elapsed_ms,
    )


def compare_sequences(
    payload: Any,
    *,
    limits: ComparisonLimits | None = None,
) -> dict[str, Any]:
    """Executa o fluxo completo de comparação seguindo o contrato TA-01."""
    cfg_limits = DEFAULT_LIMITS if limits is None else limits
    (
        (fmt_a, content_a, dialect_a),
        (fmt_b, content_b, dialect_b),
        algorithm,
        normalization,
        scoring,
    ) = _validate_request_envelope(payload)

    seq_a = import_sequence(
        side="a",
        fmt=fmt_a,  # type: ignore[arg-type]
        content=content_a,
        dialect=dialect_a,
        max_instructions=cfg_limits.max_instructions,
        max_instruction_bytes=cfg_limits.max_instruction_bytes,
    )
    seq_b = import_sequence(
        side="b",
        fmt=fmt_b,  # type: ignore[arg-type]
        content=content_b,
        dialect=dialect_b,
        max_instructions=cfg_limits.max_instructions,
        max_instruction_bytes=cfg_limits.max_instruction_bytes,
    )

    return compare_canonical_sequences(
        seq_a,
        seq_b,
        algorithm=algorithm,
        normalization=normalization,
        scoring=scoring,
        limits=cfg_limits,
    )


def compare_sequences_with_trace(
    payload: Any,
    *,
    limits: ComparisonLimits | None = None,
    visual_limits: VisualLabLimits | None = None,
) -> dict[str, Any]:
    """Executa comparação para o laboratório visual com matriz DP e passos do traceback."""
    cfg_limits = DEFAULT_LIMITS if limits is None else limits
    cfg_visual = DEFAULT_VISUAL_LAB_LIMITS if visual_limits is None else visual_limits
    (
        (fmt_a, content_a, dialect_a),
        (fmt_b, content_b, dialect_b),
        algorithm,
        normalization,
        scoring,
    ) = _validate_request_envelope(payload)

    max_instruction_bytes = min(
        cfg_limits.max_instruction_bytes, cfg_visual.max_instruction_bytes
    )
    seq_a = import_sequence(
        side="a",
        fmt=fmt_a,  # type: ignore[arg-type]
        content=content_a,
        dialect=dialect_a,
        max_instructions=cfg_limits.max_instructions,
        max_instruction_bytes=max_instruction_bytes,
    )
    seq_b = import_sequence(
        side="b",
        fmt=fmt_b,  # type: ignore[arg-type]
        content=content_b,
        dialect=dialect_b,
        max_instructions=cfg_limits.max_instructions,
        max_instruction_bytes=max_instruction_bytes,
    )

    n = seq_a.length
    m = seq_b.length
    # A cota da aplicação vale primeiro: o erro é o mesmo que /align devolveria.
    _enforce_cell_limit(n, m, cfg_limits.max_cells)
    cells_needed = (n + 1) * (m + 1)
    if (
        n > cfg_visual.max_instructions_per_side
        or m > cfg_visual.max_instructions_per_side
        or cells_needed > cfg_visual.max_cells
    ):
        raise ThreatAlignError(
            code="visual_lab_limit_exceeded",
            message=(
                f"O laboratório visual aceita até {cfg_visual.max_instructions_per_side} "
                f"instruções por lado e {cfg_visual.max_cells} células alocadas "
                f"(solicitado: {n} x {m}, {cells_needed} células). "
                "Reduza os recortes para inspecionar a matriz e o traceback passo a passo."
            ),
            field=None,
            details={
                "requested_cells": cells_needed,
                "max_cells": cfg_visual.max_cells,
                "max_instructions_per_side": cfg_visual.max_instructions_per_side,
                "n": n,
                "m": m,
            },
        )

    norm_a = normalize_sequence(seq_a, normalization, side="a")  # type: ignore[arg-type]
    norm_b = normalize_sequence(seq_b, normalization, side="b")  # type: ignore[arg-type]

    tokens_a = tuple(inst.token for inst in norm_a)
    tokens_b = tuple(inst.token for inst in norm_b)

    t0 = time.perf_counter()
    if algorithm == "needleman_wunsch":
        trace = align_global_with_trace(tokens_a, tokens_b, scoring)
    else:
        trace = align_local_with_trace(tokens_a, tokens_b, scoring)
    elapsed_ms = max(0.0, (time.perf_counter() - t0) * 1000.0)

    response = _build_comparison_response(
        result=trace.result,
        seq_a=seq_a,
        seq_b=seq_b,
        norm_a=norm_a,
        norm_b=norm_b,
        normalization=normalization,
        scoring=scoring,
        elapsed_ms=elapsed_ms,
    )
    response["visual_lab"] = _serialize_visual_lab(
        trace=trace,
        tokens_a=tokens_a,
        tokens_b=tokens_b,
        limits=cfg_visual,
    )
    return response
