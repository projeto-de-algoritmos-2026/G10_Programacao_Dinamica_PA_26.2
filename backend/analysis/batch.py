"""Comparação em lote limitado e matriz de similaridade (TA-16).

Cada par ``i < j`` passa pelo mesmo serviço de ``POST /align``. Todas as cotas,
por sequência, por par e por lote, são verificadas antes do primeiro
alinhamento: um lote recusado não consome tempo do núcleo.

Métrica da matriz: ``2 * matches / (n + m)``, a fração das instruções das duas
sequências que ficaram em colunas de correspondência. A identidade sozinha
daria 100% a um trecho local mínimo; esta métrica também penaliza a baixa
cobertura e não depende dos pesos de pontuação como o escore bruto.
"""

from __future__ import annotations

from dataclasses import dataclass
from itertools import combinations
from typing import Any

from backend.algorithms import DEFAULT_SCORING
from backend.analysis.clustering import cluster_matrix
from backend.analysis.errors import ThreatAlignError
from backend.analysis.importer import import_sequence
from backend.analysis.models import DIALECT_X86_64_INTEL, CanonicalSequence
from backend.analysis.normalizer import normalize_sequence
from backend.analysis.service import (
    _ALLOWED_ALGORITHMS,
    _ALLOWED_NORMALIZATIONS,
    ALGORITHM_VERSION,
    CONTRACT_VERSION,
    DEFAULT_LIMITS,
    NORMALIZATION_VERSION,
    ComparisonLimits,
    _enforce_cell_limit,
    _ensure_same_dialect,
    _validate_scoring,
    _validate_side,
    compare_canonical_sequences,
)

SIMILARITY_METRIC = {"id": "match_dice", "formula": "2 * matches / (n + m)"}
MAX_LABEL_CHARS = 64

_ALLOWED_BATCH_KEYS = frozenset({"sequences", "algorithm", "normalization", "scoring", "cluster_threshold"})


@dataclass(frozen=True, slots=True)
class BatchLimits:
    """Cotas do lote; a cota de cada par continua sendo a de ``ComparisonLimits``."""

    max_sequences: int = 8
    max_total_cells: int = 1_000_000


DEFAULT_BATCH_LIMITS = BatchLimits()


def _invalid(message: str, field: str | None) -> ThreatAlignError:
    return ThreatAlignError(code="invalid_request", message=message, field=field)


def _validate_envelope(payload: Any, max_sequences: int) -> list[dict[str, Any]]:
    if not isinstance(payload, dict):
        raise _invalid("O corpo da requisição deve ser um objeto JSON.", None)
    for key in payload:
        if key not in _ALLOWED_BATCH_KEYS:
            raise _invalid(f"Campo desconhecido na requisição: '{key}'.", key)
    for required in ("sequences", "algorithm", "normalization"):
        if required not in payload:
            raise _invalid(f"Campo obrigatório ausente: '{required}'.", required)
    if payload["algorithm"] not in tuple(_ALLOWED_ALGORITHMS):
        raise _invalid("O algoritmo deve ser 'needleman_wunsch' ou 'smith_waterman'.", "algorithm")
    if payload["normalization"] not in tuple(_ALLOWED_NORMALIZATIONS):
        raise _invalid(
            "A normalização deve ser 'literal', 'operand_types' ou 'opcode'.", "normalization"
        )

    sequences = payload["sequences"]
    if not isinstance(sequences, list) or len(sequences) < 2:
        raise _invalid("O campo 'sequences' deve ser um array com ao menos duas sequências.", "sequences")
    if len(sequences) > max_sequences:
        raise ThreatAlignError(
            code="batch_size_limit_exceeded",
            message=(
                f"O lote possui {len(sequences)} sequências, acima do limite de "
                f"{max_sequences}. Reduza o lote."
            ),
            field="sequences",
            details={"requested": len(sequences), "limit": max_sequences},
        )
    return sequences


def _import_batch(
    items: list[Any], normalization: str, limits: ComparisonLimits
) -> list[tuple[str, CanonicalSequence]]:
    """Importa e normaliza cada sequência, apontando erros para o índice no lote."""
    imported: list[tuple[str, CanonicalSequence]] = []
    seen: set[str] = set()
    for index, item in enumerate(items):
        where = f"sequences[{index}]"
        if not isinstance(item, dict):
            raise _invalid(f"'{where}' deve ser um objeto com 'label', 'format' e 'content'.", where)
        label = item.get("label")
        if (
            not isinstance(label, str)
            or not label.strip()
            or len(label) > MAX_LABEL_CHARS
            or label in seen
        ):
            raise _invalid(
                f"'{where}.label' deve ser um texto único e não vazio de até "
                f"{MAX_LABEL_CHARS} caracteres.",
                f"{where}.label",
            )
        seen.add(label)
        fmt, content, dialect = _validate_side(where, {k: v for k, v in item.items() if k != "label"})
        if imported:
            _ensure_same_dialect(imported[0][1].dialect, dialect, f"{where}.dialect")
        sequence = import_sequence(
            side=where,
            fmt=fmt,  # type: ignore[arg-type]
            content=content,
            dialect=dialect,
            max_instructions=limits.max_instructions,
            max_instruction_bytes=limits.max_instruction_bytes,
        )
        # Erros do modo escolhido também precisam aparecer antes de qualquer alinhamento.
        normalize_sequence(sequence, normalization, side=where)  # type: ignore[arg-type]
        imported.append((label, sequence))
    return imported


def compare_batch(
    payload: Any,
    *,
    limits: ComparisonLimits | None = None,
    batch_limits: BatchLimits | None = None,
) -> dict[str, Any]:
    """Compara todos os pares de um lote e devolve a matriz de similaridade."""
    cfg = DEFAULT_LIMITS if limits is None else limits
    cfg_batch = DEFAULT_BATCH_LIMITS if batch_limits is None else batch_limits

    items = _validate_envelope(payload, cfg_batch.max_sequences)
    threshold = payload.get("cluster_threshold")
    if "cluster_threshold" in payload and (type(threshold) not in (int, float) or not 0 <= threshold <= 1):
        raise _invalid("O limiar de agrupamento deve ser um número de 0 a 1.", "cluster_threshold")
    scoring = (
        _validate_scoring(payload["scoring"]) if "scoring" in payload else DEFAULT_SCORING
    )
    algorithm, normalization = payload["algorithm"], payload["normalization"]
    sequences = _import_batch(items, normalization, cfg)

    pairs = list(combinations(range(len(sequences)), 2))
    total_cells = 0
    for i, j in pairs:
        (label_a, seq_a), (label_b, seq_b) = sequences[i], sequences[j]
        try:
            _enforce_cell_limit(seq_a.length, seq_b.length, cfg.max_cells)
        except ThreatAlignError as exc:
            exc.details = {
                "requested": exc.details["requested"],
                "limit": exc.details["limit"],
                "pair": [label_a, label_b],
            }
            raise
        total_cells += (seq_a.length + 1) * (seq_b.length + 1)

    if total_cells > cfg_batch.max_total_cells:
        raise ThreatAlignError(
            code="batch_cell_limit_exceeded",
            message=(
                f"O lote exige {total_cells} células somadas, acima do limite de "
                f"{cfg_batch.max_total_cells}. Reduza o lote ou os recortes."
            ),
            field="sequences",
            details={"requested": total_cells, "limit": cfg_batch.max_total_cells},
        )

    size = len(sequences)
    matrix: list[list[float | None]] = [[None] * size for _ in range(size)]
    results: list[dict[str, Any]] = []
    for i, j in pairs:
        seq_a, seq_b = sequences[i][1], sequences[j][1]
        comparison = compare_canonical_sequences(
            seq_a,
            seq_b,
            algorithm=algorithm,
            normalization=normalization,
            scoring=scoring,
            limits=cfg,
        )
        metrics = comparison["metrics"]
        length = seq_a.length + seq_b.length
        similarity = 2 * metrics["matches"] / length if length else None
        matrix[i][j] = matrix[j][i] = similarity
        results.append(
            {
                "a": i,
                "b": j,
                "status": comparison["status"],
                "score": comparison["score"],
                "similarity": similarity,
                "identity": metrics["identity"],
                "coverage_a": metrics["coverage_a"],
                "coverage_b": metrics["coverage_b"],
                "cells": comparison["algorithm_stats"]["cells_allocated"],
            }
        )

    response = {
        "contract_version": CONTRACT_VERSION,
        "algorithm_version": ALGORITHM_VERSION,
        "normalization_version": NORMALIZATION_VERSION,
        "algorithm": algorithm,
        "normalization": normalization,
        "scoring": {"match": scoring.match, "mismatch": scoring.mismatch, "gap": scoring.gap},
        "metric": dict(SIMILARITY_METRIC),
        "limits": {
            "max_sequences": cfg_batch.max_sequences,
            "max_cells_per_pair": cfg.max_cells,
            "max_total_cells": cfg_batch.max_total_cells,
        },
        "total_cells": total_cells,
        "sequences": [
            {"label": label, "format": seq.format, "length": seq.length, "sha256": seq.sha256}
            for label, seq in sequences
        ],
        "pairs": results,
        "matrix": matrix,
    }
    dialect = sequences[0][1].dialect
    if dialect != DIALECT_X86_64_INTEL:
        response["dialect"] = dialect
    if threshold is not None:
        response["clustering"] = cluster_matrix(matrix, [label for label, _ in sequences], threshold)
    return response
