"""Ponto de entrada local do servidor ThreatAlign vinculado ao loopback."""

from __future__ import annotations

import uvicorn


def run(host: str = "127.0.0.1", port: int = 8000) -> None:
    """Inicia o servidor Uvicorn estritamente em loopback."""
    uvicorn.run("backend.api.app:app", host=host, port=port, reload=False)


if __name__ == "__main__":
    run()
