import sys
from pathlib import Path

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

path = Path(sys.argv[1] if len(sys.argv) > 1 else "cbom-generator/sample_cbom.json")
text = path.read_text(encoding="utf-8")

validator = JsonStrictValidator(SchemaVersion.V1_6)
error = validator.validate_str(text)

if error is None:
    print(f"VALID: {path} passes the CycloneDX 1.6 JSON schema (strict mode)")
    sys.exit(0)

problem = error.data
print(f"INVALID: {path} fails the CycloneDX 1.6 JSON schema")
print(f"Where:  {getattr(problem, 'json_path', 'unknown')}")
print(f"Reason: {getattr(problem, 'message', str(problem).splitlines()[0])}")
sys.exit(1)