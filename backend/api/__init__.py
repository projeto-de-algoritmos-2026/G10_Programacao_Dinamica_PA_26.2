"""Camada HTTP FastAPI do ThreatAlign."""

from backend.api.app import DEFAULT_MAX_BODY_BYTES, app, create_app

__all__ = ["DEFAULT_MAX_BODY_BYTES", "app", "create_app"]
