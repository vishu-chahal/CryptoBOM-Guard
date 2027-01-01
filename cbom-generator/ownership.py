"""Adds services, their owners and their crypto dependencies to a CycloneDX CBOM."""
import json
from pathlib import Path

OWNERS = Path(__file__).resolve().parent.parent / "mock-repo" / "owners.json"


def service_of(location):
    text = location.replace("\\", "/")
    if text.startswith("tls://"):
        return text[6:].rsplit(":", 1)[0]
    if "services/" in text:
        return text.split("services/", 1)[1].split("/")[0]
    return Path(text).stem


def add_ownership(cbom):
    owners = json.loads(OWNERS.read_text(encoding="utf-8")) if OWNERS.exists() else {}
    uses = {}
    for asset in cbom["components"]:
        for occurrence in asset.get("evidence", {}).get("occurrences", []):
            uses.setdefault(service_of(occurrence["location"]), set()).add(asset["bom-ref"])
    for name in sorted(uses):
        ref = f"service/{name}"
        cbom["components"].append({
            "type": "application", "bom-ref": ref, "name": name,
            "properties": [{"name": "cryptobom-guard:owner", "value": owners.get(name, "Unassigned")}],
        })
        cbom.setdefault("dependencies", []).append({"ref": ref, "dependsOn": sorted(uses[name])})
    return cbom
