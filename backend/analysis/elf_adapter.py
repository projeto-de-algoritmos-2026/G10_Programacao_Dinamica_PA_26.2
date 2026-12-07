"""Integração de seções ELF64 x86-64 ao serviço de comparação."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from backend.analysis.models import CanonicalSequence
from backend.analysis.native_adapter import (
    DEFAULT_NATIVE_LIMITS as DEFAULT_ELF_LIMITS,
    NativeWorkerLimits as ELFWorkerLimits,
    compare_native_binaries,
    extract_native_section,
    inspect_native_binary,
)
from backend.analysis.service import DEFAULT_LIMITS, ComparisonLimits


def inspect_elf_binary(
    binary: bytes, *, limits: ELFWorkerLimits | None = None,
    field: str | None = None, **worker_options: Any,
) -> dict[str, Any]:
    return inspect_native_binary(binary, "elf", limits=limits, field=field, **worker_options)


def extract_elf_section(
    binary: bytes, *, section: str, function_id: str | None = None,
    side: str = "a", limits: ELFWorkerLimits | None = None,
) -> CanonicalSequence:
    return extract_native_section(
        binary, "elf", section=section, function_id=function_id, side=side, limits=limits,
    )


def compare_elf_binaries(
    payload: Any, *, limits: ComparisonLimits | None = None,
    elf_limits: ELFWorkerLimits | None = None,
) -> dict[str, Any]:
    comparison = DEFAULT_LIMITS if limits is None else limits
    worker = DEFAULT_ELF_LIMITS if elf_limits is None else elf_limits
    worker = replace(
        worker,
        max_instructions=min(worker.max_instructions, comparison.max_instructions),
        max_instruction_bytes=min(worker.max_instruction_bytes, comparison.max_instruction_bytes),
    )
    return compare_native_binaries(
        payload, "elf", limits=comparison, worker_limits=worker,
    )
