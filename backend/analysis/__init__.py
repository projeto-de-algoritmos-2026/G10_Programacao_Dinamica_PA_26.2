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
from backend.analysis.pe_adapter import (
    DEFAULT_PE_LIMITS,
    PEWorkerLimits,
    compare_pe_binaries,
    decode_base64_pe,
    extract_pe_section,
    inspect_pe_binary,
)
from backend.analysis.service import (
    ALGORITHM_VERSION,
    CONTRACT_VERSION,
    DEFAULT_LIMITS,
    DEFAULT_MAX_CELLS,
    NORMALIZATION_VERSION,
    ComparisonLimits,
    compare_canonical_sequences,
    compare_sequences,
)

__all__ = [
    "ALGORITHM_VERSION",
    "ALLOWED_PREFIXES",
    "CONTRACT_VERSION",
    "CanonicalInstruction",
    "CanonicalSequence",
    "ComparisonLimits",
    "DEFAULT_LIMITS",
    "DEFAULT_MAX_CELLS",
    "DEFAULT_MAX_INSTRUCTION_BYTES",
    "DEFAULT_MAX_INSTRUCTIONS",
    "DEFAULT_PE_LIMITS",
    "DIALECT_X86_64_INTEL",
    "InputFormat",
    "NORMALIZATION_VERSION",
    "NormalizationMode",
    "NormalizedInstruction",
    "OperandType",
    "PEWorkerLimits",
    "REGISTERS",
    "ThreatAlignError",
    "classify_operand",
    "compare_canonical_sequences",
    "compare_pe_binaries",
    "compare_sequences",
    "compute_originals_sha256",
    "decode_base64_pe",
    "extract_pe_section",
    "import_sequence",
    "inspect_pe_binary",
    "normalize_instruction",
    "normalize_sequence",
    "parse_instruction",
]
