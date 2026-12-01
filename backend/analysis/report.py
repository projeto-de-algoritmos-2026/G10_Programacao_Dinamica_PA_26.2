"""Exportação versionada de relatórios JSON/Markdown e reexecução determinística (TA-13)."""

from __future__ import annotations

import copy
from datetime import datetime, timezone
from typing import Any

from backend.analysis.errors import ThreatAlignError
from backend.analysis.service import ComparisonLimits, compare_sequences

REPORT_SCHEMA_ID = "threatalign.comparison_report"
REPORT_SCHEMA_VERSION = "1.0"

REPORT_LIMITATIONS: tuple[dict[str, str], ...] = (
    {
        "code": "structural_similarity_only",
        "description": (
            "O resultado mede similaridade estrutural de tokens de instruções no modo "
            "de normalização escolhido; não estabelece equivalência semântica, autoria "
            "ou classificação de malware."
        ),
    },
    {
        "code": "linear_gap_model",
        "description": (
            "Aplica penalidade linear por coluna de lacuna e desempate determinístico "
            "na ordem diagonal, cima e esquerda."
        ),
    },
    {
        "code": "length_and_parameter_sensitivity",
        "description": (
            "Escores brutos dependem dos parâmetros de pontuação e dos comprimentos dos "
            "recortes; interprete a identidade sempre junto das coberturas e intervalos."
        ),
    },
    {
        "code": "nondeterministic_runtime_fields",
        "description": (
            "Os campos 'generated_at' e 'result.algorithm_stats.elapsed_ms' refletem "
            "telemetria de execução e podem variar ao reexecutar o relatório."
        ),
    },
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def build_comparison_report(
    request_payload: dict[str, Any],
    comparison_result: dict[str, Any],
    *,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Monta o relatório JSON versionado a partir de uma requisição e resultado válidos."""
    inputs = comparison_result["inputs"]
    intervals = comparison_result["intervals"]
    metrics = comparison_result["metrics"]

    return {
        "schema": REPORT_SCHEMA_ID,
        "report_version": REPORT_SCHEMA_VERSION,
        "generated_at": _utc_now_iso() if generated_at is None else generated_at,
        "versions": {
            "contract_version": comparison_result["contract_version"],
            "algorithm_version": comparison_result["algorithm_version"],
            "normalization_version": comparison_result["normalization_version"],
            "report_version": REPORT_SCHEMA_VERSION,
        },
        "parameters": {
            "algorithm": comparison_result["algorithm"],
            "normalization": comparison_result["normalization"],
            "scoring": copy.deepcopy(comparison_result["scoring"]),
        },
        "regions": {
            "a": {
                "format": inputs["a"]["format"],
                "dialect": inputs["a"]["dialect"],
                "sha256": inputs["a"]["sha256"],
                "total_instructions": inputs["a"]["length"],
                "aligned_interval": copy.deepcopy(intervals["a"]),
                "coverage": metrics["coverage_a"],
            },
            "b": {
                "format": inputs["b"]["format"],
                "dialect": inputs["b"]["dialect"],
                "sha256": inputs["b"]["sha256"],
                "total_instructions": inputs["b"]["length"],
                "aligned_interval": copy.deepcopy(intervals["b"]),
                "coverage": metrics["coverage_b"],
            },
        },
        "reproduction": {
            "request": {
                "a": {
                    "format": request_payload["a"]["format"],
                    "content": copy.deepcopy(request_payload["a"]["content"]),
                },
                "b": {
                    "format": request_payload["b"]["format"],
                    "content": copy.deepcopy(request_payload["b"]["content"]),
                },
                "algorithm": comparison_result["algorithm"],
                "normalization": comparison_result["normalization"],
                "scoring": copy.deepcopy(comparison_result["scoring"]),
            },
            "references": {
                "a": {
                    "format": inputs["a"]["format"],
                    "dialect": inputs["a"]["dialect"],
                    "sha256": inputs["a"]["sha256"],
                    "length": inputs["a"]["length"],
                },
                "b": {
                    "format": inputs["b"]["format"],
                    "dialect": inputs["b"]["dialect"],
                    "sha256": inputs["b"]["sha256"],
                    "length": inputs["b"]["length"],
                },
            },
        },
        "inputs": copy.deepcopy(inputs),
        "result": {
            "status": comparison_result["status"],
            "score": comparison_result["score"],
            "intervals": copy.deepcopy(intervals),
            "metrics": copy.deepcopy(metrics),
            "columns": copy.deepcopy(comparison_result["columns"]),
            "algorithm_stats": copy.deepcopy(comparison_result["algorithm_stats"]),
        },
        "limitations": [dict(item) for item in REPORT_LIMITATIONS],
    }


def export_comparison_report(
    payload: Any,
    *,
    limits: ComparisonLimits | None = None,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Executa a comparação e exporta o relatório JSON versionado completo."""
    result = compare_sequences(payload, limits=limits)
    return build_comparison_report(payload, result, generated_at=generated_at)


def _extract_replay_request(report: dict[str, Any]) -> dict[str, Any]:
    reproduction = report.get("reproduction")
    if isinstance(reproduction, dict) and isinstance(reproduction.get("request"), dict):
        return copy.deepcopy(reproduction["request"])

    parameters = report.get("parameters")
    inputs = report.get("inputs")
    if not isinstance(parameters, dict) or not isinstance(inputs, dict):
        raise ThreatAlignError(
            code="invalid_report",
            message="Relatório não contém 'reproduction.request' nem 'inputs'/'parameters' suficientes para reexecução.",
            field="reproduction",
        )

    reconstructed_sides: dict[str, dict[str, Any]] = {}
    for side in ("a", "b"):
        side_data = inputs.get(side)
        if not isinstance(side_data, dict) or not isinstance(side_data.get("instructions"), list):
            raise ThreatAlignError(
                code="invalid_report",
                message=f"Dados de entrada insuficientes em 'inputs.{side}' para reexecução.",
                field=f"inputs.{side}",
            )
        originals = [
            inst["original"]
            for inst in side_data["instructions"]
            if isinstance(inst, dict) and isinstance(inst.get("original"), str)
        ]
        if len(originals) != len(side_data["instructions"]):
            raise ThreatAlignError(
                code="invalid_report",
                message=f"Registros inválidos em 'inputs.{side}.instructions'.",
                field=f"inputs.{side}.instructions",
            )
        reconstructed_sides[side] = {"format": "json", "content": originals}

    replay_req: dict[str, Any] = {
        "a": reconstructed_sides["a"],
        "b": reconstructed_sides["b"],
        "algorithm": parameters.get("algorithm"),
        "normalization": parameters.get("normalization"),
    }
    if "scoring" in parameters:
        replay_req["scoring"] = copy.deepcopy(parameters["scoring"])
    return replay_req


def _validate_report_envelope(report: Any) -> dict[str, Any]:
    if not isinstance(report, dict):
        raise ThreatAlignError(
            code="invalid_report",
            message="O relatório deve ser um objeto JSON.",
            field=None,
        )
    if report.get("schema") != REPORT_SCHEMA_ID:
        raise ThreatAlignError(
            code="invalid_report",
            message=f"Esquema de relatório inválido ou ausente; esperado '{REPORT_SCHEMA_ID}'.",
            field="schema",
        )
    if report.get("report_version") != REPORT_SCHEMA_VERSION:
        raise ThreatAlignError(
            code="invalid_report",
            message=f"Versão de relatório não suportada; esperado '{REPORT_SCHEMA_VERSION}'.",
            field="report_version",
        )
    for required in ("versions", "parameters", "inputs", "result"):
        if not isinstance(report.get(required), dict):
            raise ThreatAlignError(
                code="invalid_report",
                message=f"Seção obrigatória ausente ou inválida no relatório: '{required}'.",
                field=required,
            )
    return report


def replay_comparison_report(
    report: Any,
    *,
    limits: ComparisonLimits | None = None,
) -> dict[str, Any]:
    """Reexecuta a comparação a partir do relatório e compara todos os campos determinísticos."""
    validated = _validate_report_envelope(report)
    replay_req = _extract_replay_request(validated)
    replayed = compare_sequences(replay_req, limits=limits)

    mismatches: list[dict[str, Any]] = []

    def _check(field_path: str, expected: Any, actual: Any) -> None:
        if expected != actual:
            mismatches.append(
                {
                    "field": field_path,
                    "reported": expected,
                    "replayed": actual,
                }
            )

    versions = validated["versions"]
    _check("versions.contract_version", versions.get("contract_version"), replayed["contract_version"])
    _check("versions.algorithm_version", versions.get("algorithm_version"), replayed["algorithm_version"])
    _check(
        "versions.normalization_version",
        versions.get("normalization_version"),
        replayed["normalization_version"],
    )

    params = validated["parameters"]
    _check("parameters.algorithm", params.get("algorithm"), replayed["algorithm"])
    _check("parameters.normalization", params.get("normalization"), replayed["normalization"])
    _check("parameters.scoring", params.get("scoring"), replayed["scoring"])

    reported_res = validated["result"]
    _check("result.status", reported_res.get("status"), replayed["status"])
    _check("result.score", reported_res.get("score"), replayed["score"])
    _check("result.intervals", reported_res.get("intervals"), replayed["intervals"])
    _check("result.metrics", reported_res.get("metrics"), replayed["metrics"])
    _check("result.columns", reported_res.get("columns"), replayed["columns"])

    rep_stats = reported_res.get("algorithm_stats")
    if isinstance(rep_stats, dict):
        _check(
            "result.algorithm_stats.cells_evaluated",
            rep_stats.get("cells_evaluated"),
            replayed["algorithm_stats"]["cells_evaluated"],
        )
        _check(
            "result.algorithm_stats.cells_allocated",
            rep_stats.get("cells_allocated"),
            replayed["algorithm_stats"]["cells_allocated"],
        )

    rep_inputs = validated["inputs"]
    has_raw_request = isinstance(validated.get("reproduction"), dict) and isinstance(
        validated["reproduction"].get("request"), dict
    )
    for side in ("a", "b"):
        rep_side = rep_inputs.get(side)
        if not isinstance(rep_side, dict):
            _check(f"inputs.{side}", rep_side, replayed["inputs"][side])
            continue
        _check(f"inputs.{side}.sha256", rep_side.get("sha256"), replayed["inputs"][side]["sha256"])
        _check(f"inputs.{side}.length", rep_side.get("length"), replayed["inputs"][side]["length"])
        if has_raw_request:
            _check(
                f"inputs.{side}.instructions",
                rep_side.get("instructions"),
                replayed["inputs"][side]["instructions"],
            )
        else:
            # Quando reconstruído a partir de registros canônicos (sem texto bruto),
            # compara índice, original, token e endereço (source_position pode mudar de text para json).
            rep_tokens = [
                (inst.get("index"), inst.get("original"), inst.get("token"), inst.get("address"))
                for inst in rep_side.get("instructions", [])
                if isinstance(inst, dict)
            ]
            replayed_tokens = [
                (inst["index"], inst["original"], inst["token"], inst["address"])
                for inst in replayed["inputs"][side]["instructions"]
            ]
            _check(f"inputs.{side}.instructions", rep_tokens, replayed_tokens)

    if isinstance(validated.get("regions"), dict):
        for side, cov_key in (("a", "coverage_a"), ("b", "coverage_b")):
            reg = validated["regions"].get(side)
            if isinstance(reg, dict):
                _check(f"regions.{side}.sha256", reg.get("sha256"), replayed["inputs"][side]["sha256"])
                _check(
                    f"regions.{side}.total_instructions",
                    reg.get("total_instructions"),
                    replayed["inputs"][side]["length"],
                )
                _check(
                    f"regions.{side}.aligned_interval",
                    reg.get("aligned_interval"),
                    replayed["intervals"][side],
                )
                _check(
                    f"regions.{side}.coverage",
                    reg.get("coverage"),
                    replayed["metrics"][cov_key],
                )

    return {
        "reproducible": len(mismatches) == 0,
        "schema": REPORT_SCHEMA_ID,
        "report_version": REPORT_SCHEMA_VERSION,
        "mismatches": mismatches,
        "comparison": replayed,
    }


def _fmt_pct(value: float | None) -> str:
    if value is None:
        return "Indisponível"
    return f"{value * 100:.1f}%".replace(".", ",")


def _fmt_interval(interval: dict[str, int] | None) -> str:
    if interval is None:
        return "Indisponível"
    return f"[{interval['start']}, {interval['end']})"


def render_report_markdown(report: dict[str, Any]) -> str:
    """Renderiza uma versão legível em Markdown de um relatório JSON exportado."""
    validated = _validate_report_envelope(report)
    versions = validated["versions"]
    params = validated["parameters"]
    scoring = params["scoring"]
    res = validated["result"]
    metrics = res["metrics"]
    inputs = validated["inputs"]

    lines = [
        "# ThreatAlign — Relatório de Comparação",
        "",
        f"- **Esquema:** `{validated['schema']}` v`{validated['report_version']}`",
        f"- **Gerado em:** `{validated.get('generated_at', '')}`",
        (
            f"- **Versões:** contrato `{versions['contract_version']}`, "
            f"algoritmo `{versions['algorithm_version']}`, "
            f"normalização `{versions['normalization_version']}`"
        ),
        (
            f"- **Parâmetros:** algoritmo `{params['algorithm']}`, "
            f"normalização `{params['normalization']}`, "
            f"pontuação `match={scoring['match']}, mismatch={scoring['mismatch']}, gap={scoring['gap']}`"
        ),
        "",
        "## Métricas e regiões",
        "",
        "| Indicador | Valor |",
        "|---|---|",
        f"| Status | `{res['status']}` |",
        f"| Escore ótimo | `{res['score']}` |",
        f"| Identidade | {_fmt_pct(metrics['identity'])} |",
        f"| Cobertura A | {_fmt_pct(metrics['coverage_a'])} ({_fmt_interval(res['intervals']['a'])}) |",
        f"| Cobertura B | {_fmt_pct(metrics['coverage_b'])} ({_fmt_interval(res['intervals']['b'])}) |",
        f"| Operações (M / S / G) | `{metrics['matches']} / {metrics['substitutions']} / {metrics['gaps']}` |",
        f"| SHA-256 A ({inputs['a']['length']} inst.) | `{inputs['a']['sha256']}` |",
        f"| SHA-256 B ({inputs['b']['length']} inst.) | `{inputs['b']['sha256']}` |",
        "",
        "## Colunas do alinhamento",
        "",
    ]

    if not res["columns"]:
        lines.append("_Nenhuma coluna emitida._")
    else:
        inst_a = inputs["a"]["instructions"]
        inst_b = inputs["b"]["instructions"]
        lines.extend(
            [
                "| # | Operação | Original A | Token A | Original B | Token B |",
                "|---:|---|---|---|---|---|",
            ]
        )
        for idx, col in enumerate(res["columns"], start=1):
            rec_a = inst_a[col["a_index"]] if col["a_index"] is not None else None
            rec_b = inst_b[col["b_index"]] if col["b_index"] is not None else None
            orig_a = rec_a["original"].replace("|", "\\|") if rec_a else "—"
            tok_a = rec_a["token"].replace("|", "\\|") if rec_a else "—"
            orig_b = rec_b["original"].replace("|", "\\|") if rec_b else "—"
            tok_b = rec_b["token"].replace("|", "\\|") if rec_b else "—"
            lines.append(
                f"| {idx} | `{col['operation']}` | `{orig_a}` | `{tok_a}` | `{orig_b}` | `{tok_b}` |"
            )

    lines.extend(["", "## Limitações", ""])
    for lim in validated.get("limitations", []):
        lines.append(f"- **`{lim['code']}`:** {lim['description']}")
    lines.append("")
    return "\n".join(lines)
