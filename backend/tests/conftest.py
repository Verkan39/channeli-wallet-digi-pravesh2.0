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


@pytest.fixture(autouse=True)
def _defaults_not_the_developers_env(settings):
    """Tests run with CI's defaults even when the local `.env` switches on
    real Channel i sign-in. Tests that need Channel i set it up themselves
    (see the `channeli` fixture in test_channeli.py)."""
    settings.AUTH_PROVIDER = "seeded"
    settings.DATA_SOURCE = "seeded"
    settings.CHANNELI_CLIENT_ID = ""
    settings.CHANNELI_CLIENT_SECRET = ""
    settings.TOKEN_ENCRYPTION_KEY = ""
    settings.CHANNELI_LOG_FIELD_NAMES = False


@pytest.fixture(autouse=True)
def _isolated_cache(settings):
    """Each test gets an empty in-memory cache instead of Redis, so login
    codes, enrolment challenges, and rate limits never leak between tests."""
    settings.CACHES = {
        "default": {
            "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
            "LOCATION": "tests",
        }
    }
    from django.core.cache import cache

    cache.clear()
    yield
    cache.clear()


@pytest.fixture
def seeded(db, tmp_path, settings):
    """The demo people loaded into the seeded data source."""
    from io import StringIO

    from django.core.management import call_command

    settings.MEDIA_ROOT = tmp_path / "media"
    call_command("seed_demo", stdout=StringIO())


@pytest.fixture
def seeded_login(seeded, settings):
    """Seeded sign-in enabled (pytest-django always runs with DEBUG off)."""
    settings.AUTH_PROVIDER = "seeded"
    settings.ENABLE_SEEDED_LOGIN = True


@pytest.fixture
def wallet(client, seeded_login):
    from .wallet_client import FakeWallet

    return FakeWallet(client)


@pytest.fixture
def issuer_key(key_dir, db):
    """An active local issuer signing key, as after create/register."""
    from io import StringIO

    from django.core.management import call_command

    write_pem_key(key_dir / "issuer.pem")
    call_command(
        "register_signing_key", ref="issuer.pem", activate=True, stdout=StringIO()
    )


@pytest.fixture
def make_credential(issuer_key):
    """Creates credential rows directly, for Status List tests."""
    import uuid
    from datetime import timedelta

    from django.utils import timezone

    from issuer.devices.models import HolderKeyEnrollment
    from issuer.identity.models import Person
    from issuer.issuance.models import Credential
    from issuer.jose import jwk_thumbprint, public_jwk
    from issuer.signing.models import IssuerSigningKey

    person = Person.objects.create(channel_i_subject="status-list-test")
    jwk = public_jwk(ec.generate_private_key(ec.SECP256R1()).public_key())
    enrollment = HolderKeyEnrollment.objects.create(
        person=person,
        platform="android",
        public_jwk=jwk,
        key_thumbprint=jwk_thumbprint(jwk),
    )
    key = IssuerSigningKey.objects.get(state="active")

    def make(status_list, index, *, expires_in=timedelta(days=30)):
        now = timezone.now()
        return Credential.objects.create(
            jti=str(uuid.uuid4()),
            person=person,
            enrollment=enrollment,
            slot="student",
            credential_type="student",
            issuer_key=key,
            issued_at=now - timedelta(days=1),
            expires_at=now + expires_in,
            status_list=status_list,
            status_list_index=index,
            claims_mac="0" * 64,
        )

    return make


@pytest.fixture
def celery_eager():
    """Runs Celery tasks inline, as a worker would, without a broker."""
    from config.celery import app

    previous = app.conf.task_always_eager, app.conf.task_eager_propagates
    app.conf.task_always_eager = True
    app.conf.task_eager_propagates = True
    yield
    app.conf.task_always_eager, app.conf.task_eager_propagates = previous


@pytest.fixture
def enrolled(wallet, settings, issuer_key):
    """Aarav signed in on a phone with an enrolled device key."""
    wallet.sign_in("ciw-demo-aarav")
    wallet.device_key = wallet.enrol_device(settings.ISSUER_ID)
    return wallet


@pytest.fixture
def attestation_root(tmp_path, settings):
    """A test attestation root, pinned in place of Google's, with the wallet
    app configured and a fresh (empty) revocation list cached."""
    from issuer.devices.revocation import store_revocation_list

    from .attestation_fixtures import WALLET_DIGEST, WALLET_PACKAGE, FakeAttestationRoot

    root = FakeAttestationRoot()
    roots_file = tmp_path / "test_roots.pem"
    roots_file.write_bytes(root.pem())
    settings.ATTESTATION_ROOTS_FILE = roots_file
    settings.WALLET_ANDROID_PACKAGES = [WALLET_PACKAGE]
    settings.WALLET_ANDROID_CERT_DIGESTS = [WALLET_DIGEST]
    store_revocation_list({})
    return root


@pytest.fixture
def key_dir(tmp_path, settings):
    """A temporary LOCAL_SIGNING_KEY_DIR outside the repository, DEBUG on."""
    directory = tmp_path / "issuer-keys"
    directory.mkdir(mode=0o700)
    settings.LOCAL_SIGNING_KEY_DIR = directory
    settings.DEBUG = True
    return directory
