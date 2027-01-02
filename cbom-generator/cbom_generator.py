from ownership import add_ownership
import json
import re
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
    "ECDH":    {"primitive": "key-agree",     "functions": ["keygen", "keyderive"], "oid": None, "quantum": 0},
    "X25519MLKEM768": {"primitive": "kem",    "functions": ["keygen", "encapsulate", "decapsulate"], "oid": None, "quantum": 3},
    "ChaCha20": {"primitive": "stream-cipher", "functions": ["encrypt", "decrypt"], "oid": None, "quantum": None},
}

RISK_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}


def load(path):
    p = Path(path)
    if not p.exists():
        print(f"Warning: {path} not found, skipping")
        return []
    return json.loads(p.read_text(encoding="utf-8"))


def slug(text):
    return re.sub(r"[^a-z0-9.]+", "-", text.lower()).strip("-")


def is_protocol(finding):
    # a TLS endpoint finding whose "algorithm" is the protocol version, e.g. TLSv1.3
    return str(finding.get("file", "")).startswith("tls://") and \
        finding["algorithm"].upper().startswith(("TLS", "SSL"))


def worst_risk(items):
    return max((f["risk"] for f in items), key=lambda r: RISK_ORDER[r])


def asset_properties(risk, count):
    return [
        {"name": "cryptobom-guard:risk", "value": risk},
        {"name": "cryptobom-guard:findings", "value": str(count)},
    ]


def occurrences_for(items):
    occurrences = []
    for f in items:
        occ = {"location": f["file"], "additionalContext": f["reason"]}
        if "line" in f:
            occ["line"] = f["line"]
        if "offset" in f:
            occ["offset"] = f["offset"]
        occurrences.append(occ)
    return occurrences


def algorithm_components(findings):
    grouped = {}
    for f in findings:
        if not is_protocol(f):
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

        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"crypto/algorithm/{slug(algo)}",
            "name": algo,
            "cryptoProperties": crypto,
            "evidence": {"occurrences": occurrences_for(items)},
            "properties": asset_properties(worst_risk(items), len(items)),
        })
    return components


def protocol_components(findings):
    suite_by_endpoint = {f["file"]: f["cipher_suite"] for f in findings if "cipher_suite" in f}

    grouped = {}
    for f in findings:
        if is_protocol(f):
            grouped.setdefault(f["algorithm"], []).append(f)

    components = []
    for name, items in sorted(grouped.items()):
        version = name.replace("TLSv", "").replace("SSLv", "")
        suites = sorted({suite_by_endpoint[f["file"]] for f in items if f["file"] in suite_by_endpoint})

        protocol_props = {"type": "tls", "version": version}
        if suites:
            protocol_props["cipherSuites"] = [{"name": s} for s in suites]

        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"crypto/protocol/{slug(name)}",
            "name": name,
            "cryptoProperties": {"assetType": "protocol", "protocolProperties": protocol_props},
            "evidence": {"occurrences": occurrences_for(items)},
            "properties": asset_properties(worst_risk(items), len(items)),
        })
    return components


def certificate_components(findings):
    components = []
    for f in sorted((x for x in findings if "subject" in x), key=lambda x: x["file"]):
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"crypto/certificate/{slug(f['file'])}/{f.get('chain_position', 0)}",
            "name": f["subject"],
            "cryptoProperties": {
                "assetType": "certificate",
                "certificateProperties": {
                    "subjectName": f["subject"],
                    "issuerName": f["issuer"],
                    "notValidAfter": f"{f['expires']}T00:00:00+00:00",
                    "certificateFormat": "X.509",
                },
            },
            "evidence": {"occurrences": occurrences_for([f])},
            "properties": asset_properties(f["risk"], 1),
        })
    return components


def build_components(findings):
    return algorithm_components(findings) + protocol_components(findings) + certificate_components(findings)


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
                    {"type": "application", "name": "CryptoBOM-Guard", "version": "0.2.0"}
                ]
            },
        },
        "components": build_components(findings),
    }


if __name__ == "__main__":
    ast_json = sys.argv[1] if len(sys.argv) > 1 else "findings.json"
    bin_json = sys.argv[2] if len(sys.argv) > 2 else "binary_findings.json"
    out_path = sys.argv[3] if len(sys.argv) > 3 else "cbom.json"
    tls_json = sys.argv[4] if len(sys.argv) > 4 else None

    findings = load(ast_json) + load(bin_json)
    if tls_json:
        findings += load(tls_json)

    cbom = add_ownership(build_cbom(findings))
    Path(out_path).write_text(json.dumps(cbom, indent=2), encoding="utf-8")

    print(f"CBOM written to {out_path}")
    print(f"{len(cbom['components'])} cryptographic assets from {len(findings)} findings")
    for c in [x for x in cbom["components"] if "cryptoProperties" in x]:
        kind = c["cryptoProperties"]["assetType"]
        risk = c["properties"][0]["value"]
        count = c["properties"][1]["value"]
        print(f"  [{risk}] {kind:<11} {c['name']}  ({count} findings)")