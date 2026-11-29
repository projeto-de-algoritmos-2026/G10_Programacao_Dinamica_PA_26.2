"""Camada de análise: importação textual/JSON e normalização de instruções."""

from backend.analysis.errors import ThreatAlignError
from backend.analysis.importer import (
    ALLOWED_PREFIXES,
    compute_originals_sha256,
    import_sequence,
    parse_instruction,
)
from backend.analysis.models import (
    DEFAULT_MAX_INSTRUCTION_BYTES,
    DEFAULT_MAX_INSTRUCTIONS,
    DIALECT_X86_64_INTEL,
    CanonicalInstruction,
    CanonicalSequence,
    InputFormat,
    NormalizationMode,
    NormalizedInstruction,
    OperandType,
)
from backend.analysis.normalizer import (
    REGISTERS,
    classify_operand,
    normalize_instruction,
    normalize_sequence,
)

__all__ = [
    "ALLOWED_PREFIXES",
    "CanonicalInstruction",
    "CanonicalSequence",
    "DEFAULT_MAX_INSTRUCTION_BYTES",
    "DEFAULT_MAX_INSTRUCTIONS",
    "DIALECT_X86_64_INTEL",
    "InputFormat",
    "NormalizationMode",
    "NormalizedInstruction",
    "OperandType",
    "REGISTERS",
    "ThreatAlignError",
    "classify_operand",
    "compute_originals_sha256",
    "import_sequence",
    "normalize_instruction",
    "normalize_sequence",
    "parse_instruction",
]
