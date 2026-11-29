"""Erros de domínio estruturados conforme o contrato TA-01."""

from __future__ import annotations

from dataclasses import dataclass
from dataclasses import field as dataclass_field
from typing import Any


@dataclass
class ThreatAlignError(Exception):
    """Exceção base de domínio mapeável diretamente para o envelope de erro HTTP."""

    code: str
    message: str
    http_status: int = 422
    field: str | None = None
    source_position: dict[str, int] | None = None
    details: dict[str, Any] = dataclass_field(default_factory=dict)

    def __str__(self) -> str:
        return f"[{self.code}] {self.message}"

    def to_payload(self) -> dict[str, Any]:
        """Serializa o erro exatamente no formato contratado pela API."""
        return {
            "error": {
                "code": self.code,
                "message": self.message,
                "field": self.field,
                "source_position": self.source_position,
                "details": dict(self.details),
            }
        }
