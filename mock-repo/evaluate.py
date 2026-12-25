import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def norm(path):
    return str(path).replace("\\", "/")


def has(findings, file, algo, risk=None):
    for f in findings:
        if not norm(f["file"]).endswith(file):
            continue
        if f["algorithm"] != algo:
            continue
        if risk is None or f["risk"] == risk:
            return True
    return False


if __name__ == "__main__":
    source = load_module("source_scanner", ROOT / "ast-scanner" / "scanner.py")
    binary = load_module("binary_scanner", ROOT / "binary-scanner" / "binary_scanner.py")
    key = json.loads((Path(__file__).parent / "answer_key.json").read_text(encoding="utf-8"))

    findings = []
    if len(sys.argv) > 1:
        # use findings produced by another scanner, for example the Rust one
        findings += json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
        print(f"Source findings loaded from {sys.argv[1]}")
    else:
        findings += source.scan_folder(ROOT / "mock-repo" / "services")
    findings += binary.scan_folder(ROOT / "binary-scanner" / "samples")

    print("EXPECTED FINDINGS")
    ok = 0
    for item in key["expected"]:
        file, algo, risk = item["file"], item["algorithm"], item["risk"]
        short = file.split("/")[-1]
        if has(findings, file, algo, risk):
            status = "OK"
            ok += 1
        elif has(findings, file, algo):
            status = "WRONG RISK"
        else:
            status = "MISSED"
        print(f"  [{status:<10}] {short:<24} {algo:<8} expected {risk}")

    print("\nMUST-NOT-FLAG CHECKS")
    false_pos = 0
    for item in key["forbidden"]:
        file, algo = item["file"], item["algorithm"]
        short = file.split("/")[-1]
        if has(findings, file, algo):
            false_pos += 1
            print(f"  [FALSE POSITIVE] {short} flagged {algo}")
    if false_pos == 0:
        print("  none, no false positives")

    total = len(key["expected"])
    print(f"\nDetection: {ok}/{total} = {100 * ok / total:.0f}%")
    print(f"False positives: {false_pos}")