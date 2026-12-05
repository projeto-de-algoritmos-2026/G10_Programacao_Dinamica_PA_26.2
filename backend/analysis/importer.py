"""Importação de recortes Assembly a partir de texto UTF-8 ou JSON."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from backend.analysis.errors import ThreatAlignError
from backend.analysis.models import (
    DEFAULT_MAX_INSTRUCTION_BYTES,
    DEFAULT_MAX_INSTRUCTIONS,
    DIALECT_AARCH64_GNU,
    DIALECT_X86_64_INTEL,
    SUPPORTED_DIALECTS,
    CanonicalInstruction,
    CanonicalSequence,
    InputFormat,
)

ALLOWED_PREFIXES = frozenset({"LOCK", "REP", "REPE", "REPZ", "REPNE", "REPNZ"})
_MNEMONIC_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]*$")
_AARCH64_MNEMONIC_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z0-9]+)?$")
_LINE_SPLIT_RE = re.compile(r"\r\n|\n")
_WS_SEP_RE = re.compile(r"[ \t]+")


def compute_originals_sha256(originals: list[str]) -> str:
    """Calcula SHA-256 do array JSON compacto dos originais em UTF-8."""
    serialized = json.dumps(originals, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _strip_comment(raw: str, dialect: str) -> str:
    """Remove comentários conforme o dialeto."""
    semi = raw.find(";")
    if semi != -1:
        raw = raw[:semi]
    if dialect == DIALECT_AARCH64_GNU:
        raw = raw.partition("//")[0]
    return raw.strip(" \t")


def _split_operands(
    operands_raw: str,
    *,
    field: str,
    source_position: dict[str, int] | None,
) -> tuple[str, ...]:
    """Separa operandos por vírgulas externas, validando balanceamento de colchetes."""
    parts: list[str] = []
    current: list[str] = []
    bracket_depth = 0

    for ch in operands_raw:
        if ch == "[":
            bracket_depth += 1
            current.append(ch)
        elif ch == "]":
            bracket_depth -= 1
            if bracket_depth < 0:
                raise ThreatAlignError(
                    code="invalid_instruction",
                    message="Colchetes desbalanceados na instrução.",
                    field=field,
                    source_position=source_position,
                )
            current.append(ch)
        elif ch == "," and bracket_depth == 0:
            operand = "".join(current).strip(" \t")
            if not operand:
                raise ThreatAlignError(
                    code="invalid_instruction",
                    message="Operando vazio encontrado na instrução.",
                    field=field,
                    source_position=source_position,
                )
            parts.append(operand)
            current = []
        else:
            current.append(ch)

    if bracket_depth != 0:
        raise ThreatAlignError(
            code="invalid_instruction",
            message="Colchetes desbalanceados na instrução.",
            field=field,
            source_position=source_position,
        )

    last_operand = "".join(current).strip(" \t")
    if not last_operand:
        raise ThreatAlignError(
            code="invalid_instruction",
            message="Operando vazio encontrado na instrução.",
            field=field,
            source_position=source_position,
        )
    parts.append(last_operand)
    return tuple(parts)


def parse_instruction(
    original: str,
    *,
    index: int,
    field: str,
    source_position: dict[str, int] | None,
    address: str | None = None,
    dialect: str = DIALECT_X86_64_INTEL,
) -> CanonicalInstruction:
    """Valida a gramática textual do dialeto e cria o registro canônico."""
    code_part = _strip_comment(original, dialect)
    if not code_part:
        raise ThreatAlignError(
            code="invalid_instruction",
            message="Instrução vazia ou composta apenas por comentário.",
            field=field,
            source_position=source_position,
        )

    # Separa a primeira palavra do restante usando espaço ou tabulação.
    parts = _WS_SEP_RE.split(code_part, maxsplit=1)
    first_word = parts[0]
    rest = parts[1].strip(" \t") if len(parts) > 1 else ""

    prefix: str | None = None
    if dialect == DIALECT_X86_64_INTEL and first_word.upper() in ALLOWED_PREFIXES and rest:
        prefix = first_word.upper()
        rest_parts = _WS_SEP_RE.split(rest, maxsplit=1)
        mnemonic_raw = rest_parts[0]
        operands_raw = rest_parts[1].strip(" \t") if len(rest_parts) > 1 else ""
        if mnemonic_raw.upper() in ALLOWED_PREFIXES and operands_raw:
            raise ThreatAlignError(
                code="invalid_instruction",
                message="Apenas um prefixo explícito é suportado por instrução.",
                field=field,
                source_position=source_position,
            )
    else:
        mnemonic_raw = first_word
        operands_raw = rest

    mnemonic_pattern = _AARCH64_MNEMONIC_RE if dialect == DIALECT_AARCH64_GNU else _MNEMONIC_RE
    if not mnemonic_pattern.fullmatch(mnemonic_raw):
        raise ThreatAlignError(
            code="invalid_instruction",
            message=f"Mnemônico inválido: '{mnemonic_raw}'.",
            field=field,
            source_position=source_position,
        )

    operands: tuple[str, ...] = ()
    if operands_raw:
        operands = _split_operands(
            operands_raw,
            field=field,
            source_position=source_position,
        )

    return CanonicalInstruction(
        index=index,
        original=original,
        source_position=source_position,
        prefix=prefix,
        mnemonic=mnemonic_raw.upper(),
        operands=operands,
        address=address,
    )


def import_sequence(
    *,
    side: str,
    fmt: InputFormat,
    content: Any,
    dialect: str = DIALECT_X86_64_INTEL,
    max_instructions: int = DEFAULT_MAX_INSTRUCTIONS,
    max_instruction_bytes: int = DEFAULT_MAX_INSTRUCTION_BYTES,
) -> CanonicalSequence:
    """Importa um recorte em texto UTF-8 ou JSON para o formato canônico."""
    field_name = f"{side}.content"
    if dialect not in SUPPORTED_DIALECTS:
        raise ThreatAlignError(
            code="unsupported_dialect", message="Dialeto de instruções não suportado.", field=f"{side}.dialect",
        )
    candidates: list[tuple[str, dict[str, int]]] = []

    if fmt == "text":
        if not isinstance(content, str):
            raise ThreatAlignError(
                code="invalid_request",
                message="Conteúdo no formato text deve ser uma string.",
                field=field_name,
            )
        if content != "":
            lines = _LINE_SPLIT_RE.split(content)
            for line_no, raw_line in enumerate(lines, start=1):
                if "\r" in raw_line:
                    raise ThreatAlignError(
                        code="invalid_instruction",
                        message="Quebra de linha inválida na instrução.",
                        field=field_name,
                        source_position={"line": line_no},
                    )
                if not _strip_comment(raw_line, dialect):
                    continue
                candidates.append((raw_line, {"line": line_no}))
    elif fmt == "json":
        if not isinstance(content, list):
            raise ThreatAlignError(
                code="invalid_request",
                message="Conteúdo no formato json deve ser uma lista de strings.",
                field=field_name,
            )
        for elem_idx, item in enumerate(content):
            pos = {"element_index": elem_idx}
            if not isinstance(item, str):
                raise ThreatAlignError(
                    code="invalid_request",
                    message="Cada elemento do array JSON deve ser uma string.",
                    field=field_name,
                    source_position=pos,
                )
            if "\n" in item or "\r" in item:
                raise ThreatAlignError(
                    code="invalid_instruction",
                    message="Elemento JSON não pode conter quebras de linha.",
                    field=field_name,
                    source_position=pos,
                )
            if not _strip_comment(item, dialect):
                raise ThreatAlignError(
                    code="invalid_instruction",
                    message="Elemento JSON vazio ou composto apenas por comentário.",
                    field=field_name,
                    source_position=pos,
                )
            candidates.append((item, pos))
    else:
        raise ThreatAlignError(
            code="invalid_request",
            message=f"Formato de entrada não suportado: '{fmt}'.",
            field=f"{side}.format",
        )

    if len(candidates) > max_instructions:
        overflow_pos = candidates[max_instructions][1]
        raise ThreatAlignError(
            code="instruction_count_limit_exceeded",
            message=(
                f"O recorte '{side}' possui {len(candidates)} instruções, acima do "
                f"limite de {max_instructions}. Reduza o recorte antes de comparar."
            ),
            field=field_name,
            source_position=overflow_pos,
            details={"requested": len(candidates), "limit": max_instructions},
        )

    instructions: list[CanonicalInstruction] = []
    for idx, (original, pos) in enumerate(candidates):
        byte_len = len(original.encode("utf-8"))
        if byte_len > max_instruction_bytes:
            raise ThreatAlignError(
                code="instruction_size_limit_exceeded",
                message=(
                    f"Instrução excede o limite de {max_instruction_bytes} bytes em UTF-8 "
                    f"({byte_len} bytes). Reduza o tamanho da linha ou remova comentários longos."
                ),
                field=field_name,
                source_position=pos,
                details={"requested": byte_len, "limit": max_instruction_bytes},
            )
        parsed = parse_instruction(
            original,
            index=idx,
            field=field_name,
            source_position=pos,
            dialect=dialect,
        )
        instructions.append(parsed)

    sha256 = compute_originals_sha256([inst.original for inst in instructions])
    return CanonicalSequence(
        format=fmt,
        dialect=dialect,
        sha256=sha256,
        instructions=tuple(instructions),
    )
