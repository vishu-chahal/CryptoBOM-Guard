# Mock repository

Test fixture for CryptoBOM-Guard. The files in `services/` contain intentionally
weak cryptography (MD5, SHA-1, DES, RC4, RSA-1024) and must never be used in real software.

- `answer_key.json`: the findings each file must produce, and the ones it must not.
- `create_mock.py`: regenerates the service files and the answer key.
- `evaluate.py`: runs the source and binary scanners and prints the detection rate and false positives.

Run the check with: `py mock-repo/evaluate.py`