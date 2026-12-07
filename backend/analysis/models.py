"""Modelos canônicos da camada de importação e normalização."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

InputFormat = Literal["text", "json", "pe", "elf"]
NormalizationMode = Literal["literal", "operand_types", "opcode"]
OperandType = Literal["REG", "IMM", "MEM"]

DIALECT_X86_64_INTEL = "x86-64-intel"
DIALECT_AARCH64_GNU = "aarch64-gnu"
SUPPORTED_DIALECTS = (DIALECT_X86_64_INTEL, DIALECT_AARCH64_GNU)
DEFAULT_MAX_INSTRUCTIONS = 2000
DEFAULT_MAX_INSTRUCTION_BYTES = 256


@dataclass(frozen=True, slots=True)
class CanonicalInstruction:
    """Registro canônico de uma instrução importada e analisada."""

    index: int
    original: str
    source_position: dict[str, int] | None
    prefix: str | None
    mnemonic: str
    operands: tuple[str, ...]
    address: str | None = None


@dataclass(frozen=True, slots=True)
class NormalizedInstruction:
    """Instrução canônica acrescida do token gerado pelo modo de normalização."""

    index: int
    original: str
    token: str
    source_position: dict[str, int] | None
    address: str | None = None
    operand_types: tuple[OperandType, ...] | None = None


@dataclass(frozen=True, slots=True)
class CanonicalSequence:
    """Sequência canônica de um dos lados (A ou B) antes da normalização."""

    format: InputFormat
    dialect: str
    sha256: str
    instructions: tuple[CanonicalInstruction, ...]
    provenance: dict[str, Any] | None = None

    @property
    def length(self) -> int:
        return len(self.instructions)
