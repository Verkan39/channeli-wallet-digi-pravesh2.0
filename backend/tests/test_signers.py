import stat

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from django.core.exceptions import ImproperlyConfigured
from django.core.management import call_command
from django.core.management.base import CommandError

from issuer.jose import encode_jws, jwk_thumbprint, public_jwk, verify_jws
from issuer.signing.models import IssuerSigningKey
from issuer.signing.signers import (
    LocalFileSigner,
    SignerError,
    get_active_signer,
    local_key_path,
    signer_for,
)

from .conftest import write_pem_key


class TestLocalFileSigner:
    def test_loads_a_0600_p256_key_and_signs(self, key_dir):
        key = write_pem_key(key_dir / "k.pem")
        signer = LocalFileSigner(key_dir / "k.pem")

        assert signer.public_jwk == public_jwk(key.public_key())
        assert signer.kid == jwk_thumbprint(signer.public_jwk)
        signature = signer.sign(b"header.payload")
        assert len(signature) == 64

    def test_signatures_verify_as_jws(self, key_dir):
        write_pem_key(key_dir / "k.pem")
        signer = LocalFileSigner(key_dir / "k.pem")

        token = encode_jws({"kid": signer.kid}, {"a": 1}, signer)

        assert verify_jws(token, signer.public_jwk)[1] == {"a": 1}

    @pytest.mark.parametrize("mode", [0o644, 0o640, 0o604])
    def test_rejects_key_files_readable_by_others(self, key_dir, mode):
        write_pem_key(key_dir / "k.pem", mode=mode)
        with pytest.raises(SignerError, match="chmod 600"):
            LocalFileSigner(key_dir / "k.pem")

    def test_rejects_other_curves(self, key_dir):
        write_pem_key(key_dir / "k.pem", curve=ec.SECP384R1())
        with pytest.raises(SignerError, match="P-256"):
            LocalFileSigner(key_dir / "k.pem")

    def test_rejects_missing_file(self, key_dir):
        with pytest.raises(SignerError, match="not found"):
            LocalFileSigner(key_dir / "missing.pem")

    @pytest.mark.parametrize("ref", ["", "../k.pem", "sub/k.pem", "/etc/k.pem", ".."])
    def test_key_ref_must_be_a_bare_file_name(self, key_dir, ref):
        with pytest.raises(SignerError):
            local_key_path(ref)


@pytest.mark.django_db
class TestActiveSigner:
    def test_requires_an_active_key(self, key_dir):
        with pytest.raises(ImproperlyConfigured):
            get_active_signer()

    def test_returns_the_active_key_signer(self, key_dir):
        write_pem_key(key_dir / "k.pem")
        call_command("register_signing_key", ref="k.pem", activate=True)

        signer = get_active_signer()

        assert signer.kid == IssuerSigningKey.objects.get().kid

    def test_refuses_a_key_file_that_does_not_match_its_row(self, key_dir):
        write_pem_key(key_dir / "k.pem")
        call_command("register_signing_key", ref="k.pem", activate=True)
        write_pem_key(key_dir / "k.pem")  # replaced with a different key

        with pytest.raises(SignerError, match="different key"):
            signer_for(IssuerSigningKey.objects.get())


class TestCreateDevSigningKey:
    def test_creates_a_0600_key_outside_the_repo(self, key_dir):
        call_command("create_dev_signing_key", name="dev.pem")

        path = key_dir / "dev.pem"
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert len(LocalFileSigner(path).kid) == 43

    def test_refuses_when_debug_is_off(self, key_dir, settings):
        settings.DEBUG = False
        with pytest.raises(CommandError, match="DEBUG"):
            call_command("create_dev_signing_key")

    def test_refuses_a_directory_inside_the_repository(self, key_dir, settings):
        settings.LOCAL_SIGNING_KEY_DIR = settings.REPO_ROOT / "should-not-exist"
        with pytest.raises(CommandError, match="inside the repository"):
            call_command("create_dev_signing_key")
        assert not (settings.REPO_ROOT / "should-not-exist").exists()

    def test_never_overwrites_an_existing_key(self, key_dir):
        call_command("create_dev_signing_key", name="dev.pem")
        with pytest.raises(CommandError, match="already exists"):
            call_command("create_dev_signing_key", name="dev.pem")


@pytest.mark.django_db
class TestRegisterSigningKey:
    def test_registers_a_staged_key_by_default(self, key_dir):
        write_pem_key(key_dir / "k.pem")

        call_command("register_signing_key", ref="k.pem")

        key = IssuerSigningKey.objects.get()
        assert key.state == IssuerSigningKey.State.STAGED
        assert key.backend == IssuerSigningKey.Backend.LOCAL
        assert key.kid == jwk_thumbprint(key.public_jwk)
        assert key.activated_at is None

    def test_activate_only_when_no_key_is_active(self, key_dir):
        write_pem_key(key_dir / "a.pem")
        write_pem_key(key_dir / "b.pem")
        call_command("register_signing_key", ref="a.pem", activate=True)

        with pytest.raises(CommandError, match="already active"):
            call_command("register_signing_key", ref="b.pem", activate=True)

    def test_refuses_duplicates(self, key_dir):
        write_pem_key(key_dir / "k.pem")
        call_command("register_signing_key", ref="k.pem")
        with pytest.raises(CommandError, match="already registered"):
            call_command("register_signing_key", ref="k.pem")
