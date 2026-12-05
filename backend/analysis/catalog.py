"""Catálogo somente leitura de recortes versionados."""

import hashlib
import json
from pathlib import Path

from backend.analysis.errors import ThreatAlignError
from backend.analysis.importer import import_sequence

DEFAULT_CATALOG_PATH = Path(__file__).resolve().parents[2] / "datasets" / "manifest.json"
CATALOG_SCHEMA_VERSION = "1.1"
MAX_FIXTURE_BYTES = 262_144


def _invalid(message: str) -> ThreatAlignError:
    return ThreatAlignError(code="invalid_catalog", message=message, field=None)


def list_fixtures(manifest_path: Path = DEFAULT_CATALOG_PATH) -> list[dict]:
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest["schema_version"] != CATALOG_SCHEMA_VERSION:
            raise ValueError("versão do catálogo")
        fixtures = manifest["fixtures"]
        seen = set()
        for fixture in fixtures:
            identifier = fixture["id"]
            origin = fixture["origin"]
            source = (
                (origin.get("c_source_path") and origin.get("compile_command") and origin.get("disassemble_command"))
                or (origin.get("reference") and origin.get("instructions"))
            )
            if (
                not isinstance(identifier, str) or not identifier or identifier in seen
                or not isinstance(fixture["license"], str) or not fixture["license"].strip()
                or not fixture["region"] or not source
            ):
                raise ValueError("identificador, origem, licença ou região inválidos")
            seen.add(identifier)
    except (OSError, UnicodeError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise _invalid("Manifesto do catálogo inválido ou indisponível.") from exc
    return fixtures


def load_fixture(identifier: str, manifest_path: Path = DEFAULT_CATALOG_PATH) -> dict:
    fixture = next((item for item in list_fixtures(manifest_path) if item["id"] == identifier), None)
    if fixture is None:
        raise ThreatAlignError(
            code="fixture_not_found", message="Recorte desconhecido no catálogo.", http_status=404, field="id",
        )

    # Os caminhos históricos do manifesto são relativos à raiz do checkout.
    # Só arquivos resolvidos dentro do diretório do manifesto podem ser lidos.
    try:
        root = manifest_path.parent.resolve()
        record = fixture["files"]["json"]
        relative = Path(record["path"])
        if relative.anchor:
            raise ValueError("caminho absoluto")
        path = (root.parent / relative).resolve()
        if not path.is_relative_to(root):
            raise ValueError("caminho fora do catálogo")
        with path.open("rb") as stream:
            data = stream.read(MAX_FIXTURE_BYTES + 1)
        if len(data) > MAX_FIXTURE_BYTES:
            raise ValueError("fixture acima da cota")
        if hashlib.sha256(data).hexdigest() not in (record["sha256"], record.get("sha256_crlf")):
            raise ValueError("hash do arquivo divergente")
        content = json.loads(data.decode("utf-8"))
        sequence = import_sequence(side="fixture", fmt="json", content=content, dialect=fixture["dialect"])
        if sequence.sha256 != fixture["canonical_originals_sha256"] or sequence.length != fixture["instruction_count"]:
            raise ValueError("conteúdo canônico divergente")
    except (OSError, UnicodeError, ValueError, KeyError, TypeError, RuntimeError, ThreatAlignError) as exc:
        raise _invalid("Arquivo do catálogo inválido, fora dos limites ou com hash divergente.") from exc
    return {**fixture, "format": "json", "content": content, "sha256": sequence.sha256}
