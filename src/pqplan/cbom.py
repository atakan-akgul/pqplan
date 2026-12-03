"""CycloneDX 1.6 CBOM yazıcısı."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from . import __version__
from .model import ScanResult


def _props(**kv) -> list[dict]:
    return [{"name": f"pqplan:{k.replace('_', '-')}", "value": str(v)} for k, v in kv.items() if v is not None]


def build_cbom(result: ScanResult) -> dict:
    components = []
    for lib in result.libraries:
        comp = {
            "type": "library",
            "bom-ref": lib.purl,
            "group": lib.group,
            "name": lib.artifact,
            "purl": lib.purl,
            "properties": _props(source="dependency", catalog_id=lib.catalog_id, role=lib.role,
                                 direct=str(lib.direct).lower(), maven_scope=lib.maven_scope,
                                 path=" > ".join(lib.path)),
        }
        if lib.version:
            comp["version"] = lib.version
        if lib.declared_in:
            occ = {"location": lib.declared_in}
            if lib.line:
                occ["line"] = lib.line
            comp["evidence"] = {"occurrences": [occ]}
        components.append(comp)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            "tools": {"components": [{"type": "application", "name": "pqplan", "version": __version__}]},
            "component": {"type": "application", "name": result.project_name,
                          **({"version": result.project_version} if result.project_version else {})},
            "properties": _props(excluded_test_scope=", ".join(f"{x.group}:{x.artifact}" for x in result.excluded) or None),
        },
        "components": components,
    }


def write_cbom(result: ScanResult, path) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(build_cbom(result), f, indent=2, ensure_ascii=False)
