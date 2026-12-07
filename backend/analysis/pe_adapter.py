"""Adaptador para binários PE32+ x86-64 (TA-14)."""

from __future__ import annotations

from typing import Any

from backend.analysis.models import CanonicalSequence
from backend.analysis.native_adapter import (
    DEFAULT_NATIVE_LIMITS as DEFAULT_PE_LIMITS,
    NativeWorkerLimits as PEWorkerLimits,
    compare_native_binaries,
    decode_binary_base64 as decode_base64_pe,
    extract_native_section,
    inspect_native_binary,
)
from backend.analysis.service import ComparisonLimits


def inspect_pe_binary(
    pe_bytes: bytes,
    *,
    limits: PEWorkerLimits | None = None,
    field: str | None = None,
    _simulate_delay_ms: int = 0,
    _simulate_memory_mb: int = 0,
    _simulate_disk_write: bool = False,
    _simulate_corrupt_stdout: bool = False,
    _simulate_file_read: str = "",
    _simulate_network: bool = False,
    _simulate_isolation_failure: bool = False,
) -> dict[str, Any]:
    """Inspeciona cabeçalhos, arquitetura e seções de um PE32+ em worker isolado."""
    return inspect_native_binary(
        pe_bytes,
        "pe",
        limits=limits,
        field=field,
        _simulate_delay_ms=_simulate_delay_ms,
        _simulate_memory_mb=_simulate_memory_mb,
        _simulate_disk_write=_simulate_disk_write,
        _simulate_corrupt_stdout=_simulate_corrupt_stdout,
        _simulate_file_read=_simulate_file_read,
        _simulate_network=_simulate_network,
        _simulate_isolation_failure=_simulate_isolation_failure,
    )


def extract_pe_section(
    pe_bytes: bytes,
    *,
    section: str = ".text",
    side: str = "a",
    limits: PEWorkerLimits | None = None,
) -> CanonicalSequence:
    """Importa uma seção executável PE32+ x86-64."""
    return extract_native_section(pe_bytes, "pe", section=section, side=side, limits=limits)


def compare_pe_binaries(
    payload: Any,
    *,
    limits: ComparisonLimits | None = None,
    pe_limits: PEWorkerLimits | None = None,
) -> dict[str, Any]:
    """Compara duas seções executáveis PE32+ x86-64."""
    return compare_native_binaries(
        payload, "pe", limits=limits,
        worker_limits=DEFAULT_PE_LIMITS if pe_limits is None else pe_limits,
    )
