import json
from io import StringIO

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError

from issuer.jose import verify_jws

from .conftest import read_vector_json, write_pem_key


def test_generate_backend_vectors(tmp_path):
    out = tmp_path / "backend"
    out.mkdir()
    (out / "notes.md").write_text("keep me")

    call_command("generate_backend_vectors", out=out, stdout=StringIO())

    metadata = json.loads((out / "metadata.json").read_text())
    credentials = [c for p in metadata["people"] for c in p["credentials"]]
    assert len(credentials) == 12
    issuer_key = read_vector_json("keys/issuer_public_jwk.json")
    for credential in credentials:
        compact = (out / credential["file"].removeprefix("backend/")).read_text()
        verify_jws(compact.split("~")[0], issuer_key, expected_typ="ciw+sd-jwt")
    assert (out / "photos" / "ciw-demo-aarav.png").exists()

    # The backend-signed Status List revokes exactly the chosen credential.
    import zlib

    from issuer.jose import b64url_decode

    _, payload = verify_jws(
        (out / "status_list.txt").read_text().strip(),
        issuer_key,
        expected_typ="statuslist+jwt",
    )
    assert payload["sub"] == metadata["status_list_uri"]
    bits = zlib.decompress(b64url_decode(payload["status_list"]["lst"]))
    for credential in credentials:
        index = credential["status_list_index"]
        assert ((bits[index // 8] >> (index % 8)) & 1) == int(credential["revoked"])
    assert [c["slot"] for c in credentials if c["revoked"]] == ["residence"]
    assert (out / "notes.md").read_text() == "keep me"  # never deletes other files


@pytest.mark.django_db
class TestPreviewCredentials:
    @pytest.fixture
    def ready(self, key_dir, tmp_path, settings):
        settings.MEDIA_ROOT = tmp_path / "media"
        write_pem_key(key_dir / "k.pem")
        call_command("register_signing_key", ref="k.pem", activate=True)
        call_command("seed_demo", stdout=StringIO())

    def test_prints_each_credential(self, ready):
        output = StringIO()
        call_command("preview_credentials", subject="ciw-demo-anil", stdout=output)
        text = output.getvalue()
        assert "facultyStaff:FacultyMember" in text
        assert "facultyStaff:NonTeachingStaff" in text
        assert "Chief Warden" in text

    def test_reports_ineligible_people(self, ready):
        output = StringIO()
        call_command("preview_credentials", subject="ciw-demo-rohan", stdout=output)
        assert "not eligible" in output.getvalue()

    def test_rejects_unknown_subjects(self, ready):
        with pytest.raises(CommandError, match="No person"):
            call_command("preview_credentials", subject="nobody")

    def test_refuses_when_debug_is_off(self, ready, settings):
        settings.DEBUG = False
        with pytest.raises(CommandError, match="DEBUG"):
            call_command("preview_credentials", subject="ciw-demo-aarav")
