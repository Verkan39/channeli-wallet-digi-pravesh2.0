"""Checks a real phone's key attestation with the issuer's own verifier
(development only).

The wallet's on-device test (apps/wallet/integration_test) prints a line
starting with ATTESTATION_JSON: the enrolment-style nonce, the public JWK and
the certificate chain of a key made exactly like the wallet's. Feed that
output here to see what the issuer would decide at enrolment:

    flutter test integration_test --flavor stage -d <device> | tee it.log
    uv run python tools/check_attestation.py it.log \
        --cert-digest <SHA-256 of the APK signing certificate>

The revocation list is fetched from Google and the cache is in memory, so
neither Redis nor a database is needed.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("log", type=Path, help="output containing ATTESTATION_JSON")
    parser.add_argument(
        "--cert-digest",
        action="append",
        default=[],
        help="APK signing certificate SHA-256 (hex, colons allowed); repeatable",
    )
    parser.add_argument(
        "--offline", action="store_true", help="skip fetching the revocation list"
    )
    args = parser.parse_args()

    lines = [
        line.split("ATTESTATION_JSON ", 1)[1]
        for line in args.log.read_text().splitlines()
        if "ATTESTATION_JSON " in line
    ]
    if not lines:
        print("No ATTESTATION_JSON line found.", file=sys.stderr)
        return 2
    data = json.loads(lines[-1])

    import django

    django.setup()
    from django.conf import settings
    from django.test.utils import override_settings

    from issuer.devices.attestation import verify_android_attestation
    from issuer.devices.revocation import refresh_revocation_list

    overrides = {
        "CACHES": {
            "default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}
        }
    }
    if args.cert_digest:
        overrides["WALLET_ANDROID_CERT_DIGESTS"] = args.cert_digest
    with override_settings(**overrides):
        if not args.offline:
            print(f"Revocation list: {refresh_revocation_list()} entries")
        result = verify_android_attestation(
            data["chain"],
            challenge=data["nonce"].encode("ascii"),
            enrolled_jwk=data["jwk"],
            now=datetime.now(UTC),
        )
        print(f"Packages accepted: {', '.join(settings.WALLET_ANDROID_PACKAGES)}")
    print(json.dumps(result.to_json(), indent=2))
    return 0 if result.verified else 1


if __name__ == "__main__":
    sys.exit(main())
