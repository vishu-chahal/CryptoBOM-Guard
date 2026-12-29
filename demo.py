import os
import subprocess
import sys
from pathlib import Path

# Runs every check of the project one after the other, for the Mid Review demo.
# Usage: py demo.py            (waits for Enter before each step)
#        py demo.py --no-pause (runs everything without waiting)

ROOT = Path(__file__).resolve().parent
EXT = ".exe" if os.name == "nt" else ""
PY = sys.executable
PAUSE = "--no-pause" not in sys.argv

AST = ROOT / "ast-scanner-rs" / "target" / "release" / f"ast-scanner-rs{EXT}"
BIN = ROOT / "binary-scanner-rs" / "target" / "release" / f"binary-scanner-rs{EXT}"
TLS = ROOT / "tls-fingerprinter" / "go" / f"tls-fingerprinter-go{EXT}"
RISK = ROOT / "risk-scorer-rs" / "target" / "release" / f"risk-scorer-rs{EXT}"

STEPS = [
    ("1. Python scanner against the answer key (21 expected findings)",
     [[PY, "mock-repo/evaluate.py"]]),
    ("2. Rust and Tree-sitter AST scanner against the same answer key",
     [[AST, "mock-repo/services"], [PY, "mock-repo/evaluate.py", "findings_rust.json"]]),
    ("3. Cryptographic library imports in five languages",
     [[PY, "mock-repo/import_audit.py"]]),
    ("4. Binaries and Docker image layers",
     [[PY, "mock-repo/image_audit.py"]]),
    ("5. Go TLS fingerprinter on pcap and pcapng captures",
     [[PY, "tls-fingerprinter/pcap_audit.py"]]),
    ("6. CycloneDX CBOM built from the Rust and Go output, then schema validation",
     [[AST, "mock-repo/services"],
      [BIN, "binary-scanner/samples"],
      [TLS, "tls-fingerprinter/captures/demo_tls.pcap"],
      [PY, "cbom-generator/cbom_generator.py", "findings_rust.json", "binary_findings_rust.json",
       "cbom-generator/sample_cbom.json", "tls_findings_go.json"],
      [PY, "cbom-generator/validate_cbom.py"]]),
    ("7. Quantum risk scoring",
     [[RISK, "--assets", "mock-repo/assets.json", "findings_rust.json",
       "binary_findings_rust.json", "tls_findings_go.json"]]),
]


def check_programs():
    missing = [p for p in (AST, BIN, TLS) if not p.exists()]
    for program in missing:
        print(f"Missing program: {program}")
    if missing:
        print("Build the missing programs first (cargo build --release or go build), then run again.")
        sys.exit(1)
    if not RISK.exists():
        print(f"Note: {RISK.name} is not built, step 7 will be skipped.\n")


def run(command):
    print(f"\n> {' '.join(str(part) for part in command)}")
    result = subprocess.run([str(part) for part in command], cwd=ROOT)
    if result.returncode != 0:
        print(f"(this command ended with exit code {result.returncode})")


if __name__ == "__main__":
    check_programs()
    for title, commands in STEPS:
        if title.startswith("7.") and not RISK.exists():
            continue
        print("\n" + "=" * 78)
        print(title)
        print("=" * 78)
        if PAUSE:
            input("Press Enter to run this step ... ")
        for command in commands:
            run(command)
    print("\nDemo finished.")