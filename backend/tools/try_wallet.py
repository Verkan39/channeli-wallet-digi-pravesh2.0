"""A command-line stand-in for the Channel i Wallet app (development only).

It plays the phone's part of the issuer API so sign-in and device enrolment
can be tried before the Flutter app exists:

    uv run python tools/try_wallet.py all --subject ciw-demo-aarav
    uv run python tools/try_wallet.py signin --subject ciw-demo-diya
    uv run python tools/try_wallet.py signin --browser      # use a real browser
    uv run python tools/try_wallet.py enrol [--new-key] [--fake-attestation]
    uv run python tools/try_wallet.py enrol --platform ios
    uv run python tools/try_wallet.py --profile p2 enrol --use-key-of default
    uv run python tools/try_wallet.py --profile p2 enrol --replace   # move here
    uv run python tools/try_wallet.py replay                 # resend the last proof
    uv run python tools/try_wallet.py devices
    uv run python tools/try_wallet.py sync [--lost]   # get or renew credentials
    uv run python tools/try_wallet.py me
    uv run python tools/try_wallet.py logout

State (session token, PKCE verifier, a test device key, the last proof) is
kept in ~/.cache/channel-i-issuer/try-wallet/<profile>/ so commands can be
run one at a time. Use --profile to act as a second phone or person.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.cookiejar
import json
import os
import re
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

REDIRECT_URI = "ciwallet://auth/callback"


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Wallet:
    def __init__(self, base: str, profile: str) -> None:
        if urllib.parse.urlsplit(base).scheme not in ("http", "https"):
            fail("--base must be an http(s) URL.")
        self.base = base.rstrip("/")
        self.dir = Path.home() / ".cache" / "channel-i-issuer" / "try-wallet" / profile
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.state_file = self.dir / "state.json"
        self.state = (
            json.loads(self.state_file.read_text()) if self.state_file.exists() else {}
        )

    def save(self) -> None:
        self.state_file.write_text(json.dumps(self.state, indent=2))
        os.chmod(self.state_file, 0o600)

    # HTTP -----------------------------------------------------------------

    def http(self, opener, method, path, body=None, headers=None):
        request = urllib.request.Request(  # noqa: S310 - base is checked http(s)
            self.base + path, data=body, method=method, headers=headers or {}
        )
        try:
            response = opener.open(request)  # noqa: S310 - http(s) base URL only
            return response.status, response.headers, response.read()
        except urllib.error.HTTPError as error:
            return error.code, error.headers, error.read()

    def api(self, method, path, payload=None, auth=True):
        headers = {"Content-Type": "application/json"}
        if auth and self.state.get("token"):
            headers["Authorization"] = f"Bearer {self.state['token']}"
        body = None if payload is None else json.dumps(payload).encode()
        status, _, raw = self.http(
            urllib.request.build_opener(_NoRedirect), method, path, body, headers
        )
        data = json.loads(raw) if raw else None
        return status, data

    # Sign-in --------------------------------------------------------------

    def start_url(self) -> str:
        verifier = secrets.token_urlsafe(48)
        self.state.update(verifier=verifier, oauth_state=secrets.token_urlsafe(12))
        self.save()
        query = urllib.parse.urlencode(
            {
                "code_challenge": b64(hashlib.sha256(verifier.encode()).digest()),
                "code_challenge_method": "S256",
                "redirect_uri": REDIRECT_URI,
                "state": self.state["oauth_state"],
            }
        )
        return f"{self.base}/auth/wallet/start?{query}"

    def browse_and_pick(self, subject: str) -> str:
        """Acts as the system browser: start, picker (with CSRF), choose."""
        jar = http.cookiejar.CookieJar()
        browser = urllib.request.build_opener(
            _NoRedirect, urllib.request.HTTPCookieProcessor(jar)
        )
        status, headers, _ = self.http(
            browser, "GET", self.start_url()[len(self.base) :]
        )
        step(f"GET /auth/wallet/start -> {status} {headers.get('Location', '')}")
        if status != 302:
            fail("Sign-in did not start. Is DEBUG on (or ENABLE_SEEDED_LOGIN set)?")
        status, _, page = self.http(browser, "GET", "/auth/wallet/seeded")
        match = re.search(rb'name="csrfmiddlewaretoken" value="([^"]+)"', page)
        step(f"GET /auth/wallet/seeded -> {status} (seeded picker page)")
        if not match:
            fail("No picker form found. Did you run manage.py seed_demo?")
        form = urllib.parse.urlencode(
            {"subject": subject, "csrfmiddlewaretoken": match.group(1).decode()}
        ).encode()
        status, headers, _ = self.http(
            browser,
            "POST",
            "/auth/wallet/seeded",
            form,
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        location = headers.get("Location", "")
        step(f"POST picker as {subject} -> {status} {location[:60]}…")
        if status != 302:
            fail(f"Picker refused the choice (HTTP {status}). Is {subject} seeded?")
        return location

    def finish_sign_in(self, callback_url: str) -> None:
        parts = urllib.parse.urlsplit(callback_url)
        query = urllib.parse.parse_qs(parts.query)
        if f"{parts.scheme}://{parts.netloc}{parts.path}" != REDIRECT_URI:
            fail(f"Not a wallet callback URL: {callback_url}")
        if query.get("state") != [self.state.get("oauth_state")]:
            fail("The state value does not match; start sign-in again.")
        status, data = self.api(
            "POST",
            "/api/auth/token",
            {
                "code": query["code"][0],
                "code_verifier": self.state["verifier"],
                "redirect_uri": REDIRECT_URI,
            },
            auth=False,
        )
        step(f"POST /api/auth/token -> {status}")
        show(data)
        if status != 200:
            fail("Code exchange failed.")
        self.state["token"] = data["access_token"]
        self.save()

    # Enrolment ------------------------------------------------------------

    @property
    def key_path(self) -> Path:
        return self.dir / "device-key.pem"

    def stored_key(self) -> ec.EllipticCurvePrivateKey | None:
        if not self.key_path.exists():
            return None
        return serialization.load_pem_private_key(self.key_path.read_bytes(), None)

    def keep_key(self, key: ec.EllipticCurvePrivateKey) -> None:
        self.key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        os.chmod(self.key_path, 0o600)

    def proof(self, key, nonce: str, audience: str) -> str:
        numbers = key.public_key().public_numbers()
        jwk = {
            "kty": "EC",
            "crv": "P-256",
            "x": b64(numbers.x.to_bytes(32, "big")),
            "y": b64(numbers.y.to_bytes(32, "big")),
        }

        def segment(value):
            return b64(json.dumps(value, separators=(",", ":")).encode())

        head = segment({"typ": "enrol+jwt", "alg": "ES256", "jwk": jwk})
        body = segment({"aud": audience, "nonce": nonce, "iat": int(time.time())})
        r, s = decode_dss_signature(
            key.sign(f"{head}.{body}".encode(), ec.ECDSA(hashes.SHA256()))
        )
        return f"{head}.{body}.{b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def step(message: str) -> None:
    print(f"\033[36m▸\033[0m {message}")


def show(data) -> None:
    print(json.dumps(data, indent=2))


def fail(message: str) -> None:
    print(f"\033[31m✗ {message}\033[0m")
    sys.exit(1)


def cmd_signin(wallet: Wallet, args) -> None:
    if args.browser:
        print("Open this URL in your browser and choose a person:\n")
        print(wallet.start_url(), "\n")
        print(
            "The browser will then try to open ciwallet://auth/callback?code=…\n"
            "Copy that whole URL (see the guide for how) and paste it here."
        )
        wallet.finish_sign_in(input("Callback URL: ").strip())
    else:
        wallet.finish_sign_in(wallet.browse_and_pick(args.subject))


def cmd_enrol(wallet: Wallet, args) -> None:
    status, data = wallet.api("POST", "/api/devices/challenge", {})
    step(f"POST /api/devices/challenge -> {status}")
    if status != 200:
        show(data)
        fail("Could not get a challenge. Sign in first.")
    nonce = data["nonce"]
    if args.use_key_of:
        key = Wallet(args.base, args.use_key_of).stored_key()
        if key is None:
            fail(f"Profile {args.use_key_of!r} has no device key yet.")
        step(f"Using the device key of profile {args.use_key_of!r}")
        is_new = False
    else:
        key = None if args.new_key else wallet.stored_key()
        is_new = key is None
        if is_new:
            key = ec.generate_private_key(ec.SECP256R1())
            step("Generated a new test device key")
    proof = wallet.proof(key, nonce, args.audience)
    body = {"proof": proof, "platform": args.platform}
    if args.replace:
        body["replace_existing"] = True
        step("Asking to move the wallet here from the currently active phone")
    if args.fake_attestation:
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
        from tests.attestation_fixtures import FakeAttestationRoot, build_chain

        body["attestation_chain"], _ = build_chain(
            FakeAttestationRoot(), key, nonce.encode()
        )
        step("Attached a synthetic attestation chain (test root, not Google's)")
    wallet.state["last_proof"] = body
    wallet.save()
    status, data = wallet.api("POST", "/api/devices/enrol", body)
    step(f"POST /api/devices/enrol -> {status}")
    show(data)
    # Keep a new key only if it was enrolled, so a refused attempt never
    # replaces the key of the device that is actually enrolled.
    if is_new and status in (200, 201):
        wallet.keep_key(key)
        step(f"Saved the enrolled device key in {wallet.key_path}")
    elif is_new:
        step("Enrolment refused; the new key was discarded")
    if data.get("error") == "device_already_enrolled":
        step("Another phone is active. Run `enrol --replace` to move the wallet here.")


def cmd_replay(wallet: Wallet, args) -> None:
    if "last_proof" not in wallet.state:
        fail("Nothing to replay; run enrol first.")
    status, data = wallet.api("POST", "/api/devices/enrol", wallet.state["last_proof"])
    step(f"POST /api/devices/enrol (same proof again) -> {status}")
    show(data)


def cmd_devices(wallet: Wallet, args) -> None:
    status, data = wallet.api("GET", "/api/devices")
    step(f"GET /api/devices -> {status}")
    show(data)


def cmd_sync(wallet: Wallet, args) -> None:
    held = [] if args.lost else list(wallet.state.get("credentials", {}))
    status, data = wallet.api("POST", "/api/credentials/sync", {"held": held})
    step(f"POST /api/credentials/sync (holding {len(held)}) -> {status}")
    if status != 200:
        show(data)
        return
    stored = wallet.state.setdefault("credentials", {})
    for jti in data["delete"]:
        stored.pop(jti, None)
    for item in data["credentials"]:
        stored[item["jti"]] = {"slot": item["slot"], "sd_jwt": item["sd_jwt"]}
    wallet.save()
    for item in data["credentials"]:
        claims = {}
        for disclosure in item["sd_jwt"].split("~")[1:-1]:
            padded = disclosure + "=" * (-len(disclosure) % 4)
            _, name, value = json.loads(base64.urlsafe_b64decode(padded))
            claims[name] = value
        expires = item["expires_at"]
        step(f"New {item['slot']} credential {item['jti']} (expires {expires})")
        show(claims)
    step(f"Deleted: {data['delete'] or 'none'}")
    step(
        "Now holding: "
        + ", ".join(f"{a['slot']} ({a['status']})" for a in data["active"])
        or "nothing"
    )


def cmd_me(wallet: Wallet, args) -> None:
    status, data = wallet.api("GET", "/api/me")
    step(f"GET /api/me -> {status}")
    show(data)


def cmd_logout(wallet: Wallet, args) -> None:
    status, data = wallet.api("POST", "/api/auth/logout", {})
    step(f"POST /api/auth/logout -> {status}")
    if data:
        show(data)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--base", default="http://localhost:8000")
    parser.add_argument("--profile", default="default", help="Act as a separate phone.")
    parser.add_argument(
        "--audience",
        default="http://localhost:8000",
        help="ISSUER_ID of the server (the proof's aud).",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    signin = commands.add_parser("signin")
    signin.add_argument("--subject", default="ciw-demo-aarav")
    signin.add_argument("--browser", action="store_true")
    enrol = commands.add_parser("enrol")
    enrol.add_argument("--new-key", action="store_true")
    enrol.add_argument("--fake-attestation", action="store_true")
    enrol.add_argument("--platform", default="android", choices=["android", "ios"])
    enrol.add_argument(
        "--use-key-of", metavar="PROFILE", help="Reuse another profile's key."
    )
    enrol.add_argument(
        "--replace",
        action="store_true",
        help="Move the wallet to this phone; the active phone stops working.",
    )
    commands.add_parser("replay")
    commands.add_parser("devices")
    sync = commands.add_parser("sync")
    sync.add_argument(
        "--lost", action="store_true", help="Report holding nothing (lost storage)."
    )
    commands.add_parser("me")
    commands.add_parser("logout")
    everything = commands.add_parser("all", help="signin + enrol + sync")
    everything.add_argument("--subject", default="ciw-demo-aarav")

    args = parser.parse_args()
    wallet = Wallet(args.base, args.profile)
    if args.command == "all":
        args.browser = False
        args.new_key = args.fake_attestation = False
        args.use_key_of = None
        args.platform = "android"
        args.lost = False
        cmd_signin(wallet, args)
        cmd_enrol(wallet, args)
        cmd_sync(wallet, args)
        return
    {
        "signin": cmd_signin,
        "enrol": cmd_enrol,
        "replay": cmd_replay,
        "devices": cmd_devices,
        "sync": cmd_sync,
        "me": cmd_me,
        "logout": cmd_logout,
    }[args.command](wallet, args)


if __name__ == "__main__":
    main()
