import json
import os
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from django.conf import settings as django_settings

VECTORS = Path(django_settings.REPO_ROOT) / "test-vectors"


def read_vector(relative: str) -> str:
    return (VECTORS / relative).read_text().strip()


def read_vector_json(relative: str):
    return json.loads(read_vector(relative))


def write_pem_key(
    path: Path, curve=None, mode: int = 0o600
) -> ec.EllipticCurvePrivateKey:
    """Writes an unencrypted PKCS#8 EC key file with the given permissions."""
    key = ec.generate_private_key(curve or ec.SECP256R1())
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    os.chmod(path, mode)
    return key


@pytest.fixture
def key_dir(tmp_path, settings):
    """A temporary LOCAL_SIGNING_KEY_DIR outside the repository, DEBUG on."""
    directory = tmp_path / "issuer-keys"
    directory.mkdir(mode=0o700)
    settings.LOCAL_SIGNING_KEY_DIR = directory
    settings.DEBUG = True
    return directory
