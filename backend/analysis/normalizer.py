"""Normalização de instruções nos modos literal, operand_types e opcode."""

from __future__ import annotations

import re

from backend.analysis.errors import ThreatAlignError
from backend.analysis.models import (
    DIALECT_AARCH64_GNU,
    DIALECT_X86_64_INTEL,
    CanonicalInstruction,
    CanonicalSequence,
    NormalizationMode,
    NormalizedInstruction,
    OperandType,
)

# Registradores Intel x86-64 cobertos pela classe REG no contrato TA-01.
_GP_REGISTERS = {
    # 64 bits
    "RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "RSP",
    # 32 bits
    "EAX", "EBX", "ECX", "EDX", "ESI", "EDI", "EBP", "ESP",
    # 16 bits
    "AX", "BX", "CX", "DX", "SI", "DI", "BP", "SP",
    # 8 bits
    "AL", "BL", "CL", "DL", "AH", "BH", "CH", "DH", "SIL", "DIL", "BPL", "SPL",
    # Ponteiro de instrução
    "IP", "EIP", "RIP",
    # Segmento
    "CS", "DS", "ES", "FS", "GS", "SS",
}

_EXTENDED_GP = {
    f"R{num}{suffix}"
    for num in range(8, 16)
    for suffix in ("", "B", "W", "D")
}

_VECTOR_REGISTERS = {
    f"{prefix}{num}"
    for prefix in ("XMM", "YMM", "ZMM")
    for num in range(0, 32)
}

REGISTERS = frozenset(_GP_REGISTERS | _EXTENDED_GP | _VECTOR_REGISTERS)

_IMM_RE = re.compile(r"^[+-]?(?:0[xX][0-9A-Fa-f]+|[0-9]+)$")
_MEM_RE = re.compile(
    r"^(?:(?:BYTE|WORD|DWORD|QWORD|XMMWORD|YMMWORD|ZMMWORD)[ \t]+PTR[ \t]+)?"
    r"(?:(?:CS|DS|ES|FS|GS|SS):[ \t]*)?"
    r"\[([^\[\]]+)\]$",
    re.IGNORECASE,
)
_WS_COLLAPSE_RE = re.compile(r"[ \t]+")
_AARCH64_REG = re.compile(r"(?:[WX](?:[12]?[0-9]|30)|W?SP|[WX]ZR)")
_AARCH64_MEM = re.compile(r"\[([^\[\]]+)\]!?")
_AARCH64_SHIFT = re.compile(r"(?:LSL|LSR|ASR|ROR)[ \t]+(#.+)")


def _ascii_upper(text: str) -> str:
    """Converte apenas letras ASCII (a-z) para maiúsculas, preservando o restante."""
    return "".join(ch.upper() if "a" <= ch <= "z" else ch for ch in text)


def classify_operand(operand: str, dialect: str = DIALECT_X86_64_INTEL) -> OperandType | None:
    """Classifica um operando em REG, IMM ou MEM; retorna None se não suportado."""
    cleaned = operand.strip(" \t")
    upper = _ascii_upper(cleaned)
    if dialect == DIALECT_AARCH64_GNU:
        if _AARCH64_REG.fullmatch(upper):
            return "REG"
        shift = _AARCH64_SHIFT.fullmatch(upper)
        immediate = shift[1] if shift else cleaned
        if _IMM_RE.fullmatch(immediate.removeprefix("#")):
            return "IMM"
        memory = _AARCH64_MEM.fullmatch(upper)
        if memory and _AARCH64_REG.fullmatch(memory[1].split(",", 1)[0].strip()):
            return "MEM"
        return None

    if upper in REGISTERS:
        return "REG"

    if _IMM_RE.match(cleaned):
        return "IMM"

    mem_match = _MEM_RE.match(cleaned)
    if mem_match is not None and mem_match.group(1).strip(" \t"):
        return "MEM"

    return None


def _normalize_literal(inst: CanonicalInstruction) -> str:
    head = f"{inst.prefix} {inst.mnemonic}" if inst.prefix else inst.mnemonic
    if not inst.operands:
        return head
    norm_ops = [
        _WS_COLLAPSE_RE.sub(" ", _ascii_upper(op.strip(" \t")))
        for op in inst.operands
    ]
    return f"{head} " + ", ".join(norm_ops)


def normalize_instruction(
    inst: CanonicalInstruction,
    mode: NormalizationMode,
    *,
    field: str,
    dialect: str = DIALECT_X86_64_INTEL,
) -> NormalizedInstruction:
    """Converte uma instrução canônica em token conforme o modo escolhido."""
    if mode == "literal":
        token = _normalize_literal(inst)
        return NormalizedInstruction(
            index=inst.index,
            original=inst.original,
            token=token,
            source_position=inst.source_position,
            address=inst.address,
            operand_types=None,
        )

    if mode == "opcode":
        return NormalizedInstruction(
            index=inst.index,
            original=inst.original,
            token=inst.mnemonic,
            source_position=inst.source_position,
            address=inst.address,
            operand_types=None,
        )

    if mode == "operand_types":
        types: list[OperandType] = []
        for op_idx, op in enumerate(inst.operands):
            op_type = classify_operand(op, dialect)
            if op_type is None:
                raise ThreatAlignError(
                    code="unsupported_operand",
                    message="Operando não suportado na normalização por tipos.",
                    field=field,
                    source_position=inst.source_position,
                    details={"operand_index": op_idx},
                )
            types.append(op_type)

        token = (
            f"{inst.mnemonic} " + ", ".join(types)
            if types
            else inst.mnemonic
        )
        return NormalizedInstruction(
            index=inst.index,
            original=inst.original,
            token=token,
            source_position=inst.source_position,
            address=inst.address,
            operand_types=tuple(types),
        )

    raise ThreatAlignError(
        code="invalid_request",
        message=f"Modo de normalização não suportado: '{mode}'.",
        field="normalization",
    )


def normalize_sequence(
    sequence: CanonicalSequence,
    mode: NormalizationMode,
    *,
    side: str,
) -> tuple[NormalizedInstruction, ...]:
    """Normaliza todas as instruções de uma sequência canônica."""
    field_name = f"{side}.content"
    return tuple(
        normalize_instruction(inst, mode, field=field_name, dialect=sequence.dialect)
        for inst in sequence.instructions
    )
