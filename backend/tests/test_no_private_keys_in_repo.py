"""The PDF requires that the issuer private key is never committed to Git.

This guard fails if any PEM private key, or any private JWK outside the
published test-vector keys, appears anywhere in the repository.
"""

import json
from pathlib import Path

from django.conf import settings

SKIP_DIRS = {
    ".git",
    ".venv",
    ".dart_tool",
    "build",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
}
# Public, documented test material only.
ALLOWED_PRIVATE_JWK_DIR = Path("test-vectors") / "keys"
# Assembled at runtime so this file does not match its own check.
PEM_MARKER = b"PRIVATE" + b" KEY-----"
MAX_BYTES = 2_000_000


def _repo_files():
    root = Path(settings.REPO_ROOT)
    for path in root.rglob("*"):
        relative = path.relative_to(root)
        if any(part in SKIP_DIRS for part in relative.parts):
            continue
        if path.is_file() and path.stat().st_size <= MAX_BYTES:
            yield relative, path


def _contains_private_jwk(value) -> bool:
    if isinstance(value, dict):
        if "kty" in value and "d" in value:
            return True
        return any(_contains_private_jwk(v) for v in value.values())
    if isinstance(value, list):
        return any(_contains_private_jwk(v) for v in value)
    return False


def test_no_pem_private_keys_in_repository():
    offenders = [
        str(rel) for rel, path in _repo_files() if PEM_MARKER in path.read_bytes()
    ]
    assert offenders == []


def test_private_jwks_only_in_published_test_vector_keys():
    offenders = []
    for relative, path in _repo_files():
        if path.suffix != ".json" or relative.parent == ALLOWED_PRIVATE_JWK_DIR:
            continue
        try:
            document = json.loads(path.read_text())
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if _contains_private_jwk(document):
            offenders.append(str(relative))
    assert offenders == []
