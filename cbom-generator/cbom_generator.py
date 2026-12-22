import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

# algorithm -> CycloneDX crypto properties
ALGO_META = {
    "MD5":     {"primitive": "hash",          "functions": ["digest"],  "oid": "1.2.840.113549.2.5",      "quantum": 0},
    "SHA-1":   {"primitive": "hash",          "functions": ["digest"],  "oid": "1.3.14.3.2.26",           "quantum": 0},
    "SHA-256": {"primitive": "hash",          "functions": ["digest"],  "oid": "2.16.840.1.101.3.4.2.1",  "quantum": 2},
    "DES":     {"primitive": "block-cipher",  "functions": ["encrypt", "decrypt"], "oid": "1.3.14.3.2.7", "quantum": 0},
    "RC4":     {"primitive": "stream-cipher", "functions": ["encrypt", "decrypt"], "oid": "1.2.840.113549.3.4", "quantum": 0},
    "AES":     {"primitive": "block-cipher",  "functions": ["encrypt", "decrypt"], "oid": "2.16.840.1.101.3.4.1", "quantum": None},
    "RSA":     {"primitive": "pke",           "functions": ["encrypt", "decrypt", "sign", "verify"], "oid": "1.2.840.113549.1.1.1", "quantum": 0},
    "ECC":     {"primitive": "signature",     "functions": ["sign", "verify"], "oid": "1.2.840.10045.2.1", "quantum": 0},
}

RISK_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}


def load(path):
    p = Path(path)
    if not p.exists():
        print(f"Warning: {path} not found, skipping")
        return []
    return json.loads(p.read_text())


def build_components(findings):
    grouped = {}
    for f in findings:
        grouped.setdefault(f["algorithm"], []).append(f)

    components = []
    for algo, items in sorted(grouped.items()):
        meta = ALGO_META.get(
            algo,
            {"primitive": "unknown", "functions": ["unknown"], "oid": None, "quantum": None},
        )

        algo_props = {
            "primitive": meta["primitive"],
            "executionEnvironment": "software-plain-ram",
            "implementationPlatform": "generic",
            "cryptoFunctions": meta["functions"],
        }
        if meta["quantum"] is not None:
            algo_props["nistQuantumSecurityLevel"] = meta["quantum"]

        crypto = {"assetType": "algorithm", "algorithmProperties": algo_props}
        if meta["oid"]:
            crypto["oid"] = meta["oid"]

        occurrences = []
        for f in items:
            occ = {"location": f["file"], "additionalContext": f["reason"]}
            if "line" in f:
                occ["line"] = f["line"]
            if "offset" in f:
                occ["offset"] = f["offset"]
            occurrences.append(occ)

        worst = max((f["risk"] for f in items), key=lambda r: RISK_ORDER[r])

        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"crypto/algorithm/{algo.lower()}",
            "name": algo,
            "cryptoProperties": crypto,
            "evidence": {"occurrences": occurrences},
            "properties": [
                {"name": "cryptobom-guard:risk", "value": worst},
                {"name": "cryptobom-guard:findings", "value": str(len(items))},
            ],
        })
    return components


def build_cbom(findings):
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": {
                "components": [
                    {"type": "application", "name": "CryptoBOM-Guard", "version": "0.1.0"}
                ]
            },
        },
        "components": build_components(findings),
    }


if __name__ == "__main__":
    ast_json = sys.argv[1] if len(sys.argv) > 1 else "findings.json"
    bin_json = sys.argv[2] if len(sys.argv) > 2 else "binary_findings.json"
    out_path = sys.argv[3] if len(sys.argv) > 3 else "cbom.json"

    findings = load(ast_json) + load(bin_json)
    cbom = build_cbom(findings)
    Path(out_path).write_text(json.dumps(cbom, indent=2))

    print(f"CBOM written to {out_path}")
    print(f"{len(cbom['components'])} cryptographic assets from {len(findings)} findings")
    for c in cbom["components"]:
        risk = c["properties"][0]["value"]
        print(f"  [{risk}] {c['name']}  ({c['properties'][1]['value']} findings)")