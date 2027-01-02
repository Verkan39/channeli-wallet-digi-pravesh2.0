# Production notes

Everything that must change between the local development setup and a real
deployment of the issuer backend (and, where it affects the backend, the
wallet app). Development defaults are safe for a laptop and wrong for
production.

Each item says **why** it matters. Items marked **(later)** depend on work
that is not built yet; they are listed so nothing is forgotten.

## 1. Decide once, before the first real credential is issued

These are baked into issued credentials or stored data. Changing them later
forces every credential to be revoked and reissued, or breaks verification.

| Setting | Production value | Why it cannot change casually |
|---|---|---|
| `ISSUER_ID` | The real public HTTPS origin, for example `https://issuer.example.in` | It is the `iss` of every credential, the expected `aud` of every enrolment proof, and the prefix of every Status List URI (stored when the list is created). Wallet and verifier builds are configured with it. |
| `CLAIMS_MAC_KEY` | A long random value, generated once: `python3 -c "import secrets; print(secrets.token_urlsafe(48))"` | It keys the fingerprint that detects changed data. If it changes, every credential looks changed and is revoked and reissued. When unset it is derived from `DJANGO_SECRET_KEY`, so rotating that key would do the same; set it explicitly. |
| Wallet Android package name | Currently `com.img.channeliwallet` (`.stage` / `.prod`); confirm with IMG | Permanent once published on the Play Store, and checked by key attestation (`WALLET_ANDROID_PACKAGES`). |
| `STATUS_LIST_SIZE` | Keep 2^20 (1,048,576) | One list serves the whole campus (see "Status List capacity" in the credential format document). The size is stored per list; changing the setting only affects new lists. |

## 2. Django and the web server

| Item | Production | Development default |
|---|---|---|
| `DJANGO_DEBUG` | `False` | `True` in `.env` |
| `DJANGO_SECRET_KEY` | Long random value (the server refuses to start with the development key when `DEBUG` is off) | Development placeholder |
| `DJANGO_ALLOWED_HOSTS` | The public host name(s) only | `localhost,127.0.0.1` |
| HTTPS | Serve only over HTTPS behind a reverse proxy (for example Caddy) that sets `X-Forwarded-Proto`. With `DEBUG` off, Django already enables SSL redirect, one-year HSTS, and secure session and CSRF cookies. | HTTP |
| `NUM_PROXIES` | The number of reverse proxies in front of Django (1 for Caddy alone; 2 with Cloudflare in front of Caddy). Rate limits key on the client address this gives | `0`: `X-Forwarded-For` ignored |
| HSTS preload | Decide once a domain exists; preload is hard to undo, so it is off | Off |
| Application server | Replace `runserver` in `backend/Dockerfile` (`CMD`) with a production server such as gunicorn **(later, M7)** | `runserver` |
| `LOG_LEVEL` | `INFO` or `WARNING`; keep logs free of personal data | `INFO` |
| Migrations | Run `manage.py migrate` on every deploy | Manual |

Run `uv run python manage.py check --deploy` with the production environment;
the only expected note is HSTS preload.

## 3. Database and Redis

- **Change the Postgres password.** `backend/compose.yaml` uses `ciw` / `ciw`
  for the local database. Use a strong password and put it in `DATABASE_URL`.
- Keep Postgres and Redis **off the public internet**. Compose already binds
  them to `127.0.0.1`; keep it that way, and add a Redis password
  (`REDIS_URL=redis://:password@host:6379/0`).
- A managed database later only needs `DATABASE_URL` changed (add
  `?sslmode=require`). Put the server in the same place as the database, or
  every query pays internet latency.
- **Backups (required):** a nightly encrypted `pg_dump` copied **off the
  machine**, and at least one tested restore. Losing the database loses the
  revocation records: when the Status List is rebuilt, revoked credentials
  would become valid again until they expire.
- `MEDIA_ROOT` (display pictures) must be on persistent, backed-up storage.
  Photo hashes in credentials refer to these exact bytes.

## 4. Secrets

Never commit any of these; keep them in the server's environment or a secrets
manager, readable only by the service user.

- `DJANGO_SECRET_KEY`, `CLAIMS_MAC_KEY`
- Database and Redis passwords
- AWS credentials for KMS **(later, M7)**
- Omniport OAuth client secret **(later)**
- SMTP credentials for alerts **(later, M7)**

The keys in `test-vectors/keys/` are **public test material**. Never use them
for anything real.

## 5. Issuer signing key

- Production must sign with **AWS KMS**, not a key file **(later, M7)**:
  an HSM-backed `ECC_NIST_P256` key with `ECDSA_SHA_256`.
- Give the backend's AWS identity **only** `kms:Sign` and
  `kms:GetPublicKey` on the active key ARNs (optionally limited to the
  server's IP). Use a separate, MFA-protected identity for key
  administration. Turn on CloudTrail to log every signature.
- Keep development, test-vector, and production keys separate.
- `create_dev_signing_key` refuses to run with `DEBUG` off; development key
  files must never be copied to production.
- Follow the planned rotation procedure (pre-publish, 48 hours, device
  acknowledgements, admin approval) and the emergency procedure in the threat
  model **(later, M7)**.

## 6. Sign-in and data source

| Setting | Production | Development |
|---|---|---|
| `ENABLE_SEEDED_LOGIN` | Unset (`False`). Only a **demo server** running seeded data may set it to `True`; its page shows a "seeded test sign-in" banner. | Not needed (`DEBUG` on) |
| `AUTH_PROVIDER` | `omniport` once Channel i OAuth is built **(later)** | `seeded` |
| `DATA_SOURCE` | `channeli` once built **(later)** | `seeded` |
| `WALLET_REDIRECT_URIS` | Keep `ciwallet://auth/callback`; move to Android App Links (`https://…`) once the domain exists **(later)** | `ciwallet://auth/callback` |
| `WALLET_SESSION_DAYS` | 30 (fixed, revocable) | 30 |

- Do **not** run `seed_demo` on a real production database.
- `preview_credentials` refuses to run with `DEBUG` off.
- Register the issuer as a **Channel i OAuth application** with IMG early;
  it depends on their review **(later)**.
- **The Channel i sign-in is the proof of phone ownership**: a new phone can
  take over the wallet on its own. So the password must be typed at every
  wallet sign-in. The app opens sign-in in a private (ephemeral) Chrome tab,
  so Chrome's saved Channel i login is never reused (Chrome 136 or newer;
  older browsers fall back to a normal tab), and the authorise URL carries
  `prompt=login`. **Ask IMG whether Omniport honours `prompt=login`** (or
  `max_age=0`); the backend cannot tell when the password was last typed.
  Ask too whether Channel i can add two-factor sign-in; it would protect the
  wallet too.

## 7. Devices and attestation

| Setting | Production | Development |
|---|---|---|
| `ATTESTATION_POLICY` | `require_hardware` (the default when `DEBUG` is off; `check --deploy` warns if set to `record`) | `record` (the default when `DEBUG` is on) |
| `WALLET_ANDROID_PACKAGES` | The confirmed release application IDs | `com.img.channeliwallet.stage`, `.prod` |
| `WALLET_ANDROID_CERT_DIGESTS` | SHA-256 (hex) of the wallet's **release** signing certificate | Empty ("not configured") |
| `DEVICE_REPLACEMENT_FRESH_SIGNIN_MINUTES` | 10 | 10 |
| `DEVICE_REPLACEMENT_COOLDOWN_HOURS` | 24 | 24 (0 to test repeated moves) |

- Sign the wallet's release builds with a **real release key**, kept safe.
  Both apps currently sign release builds with the debug key (a TODO in each
  `android/app/build.gradle.kts`); debug keys differ on every developer's
  machine, would break the attestation app check, and let anyone build an
  app that passes it. Put the release certificate's SHA-256 in
  `WALLET_ANDROID_CERT_DIGESTS`.
- A key enrolled while the policy was `record` is not re-linked under
  `require_hardware`: that device and its credentials are revoked when its
  owner next opens the app, which then sets up a new, attested key.
- After changing attestation rules, or before switching to
  `require_hardware`, run `manage.py recheck_attestations` to list active
  devices that do not meet the hardware requirement (`--save` stores the new
  results). Revoke any that look forged.
- Keep `issuer/devices/data/google_roots.pem` up to date when Google
  publishes new attestation roots. Google's post-quantum root (ML-DSA) cannot
  be pinned yet; chains ending there show `untrusted_root`.
- Watch phone moves in the device admin (`replaced_by`). More than one move
  for the same person within a few days deserves a look; the admin can revoke
  the new phone, and the student should change their Channel i password.
- Load Google's revocation list once at deploy
  (`manage.py refresh_attestation_status`); Celery beat refreshes it every
  six hours.

## 8. Background jobs

Both a Celery **worker** and **beat** must run in production:

| Job | Schedule | If it stops |
|---|---|---|
| `refresh_eligibility` | daily | Nothing visible today: it only re-checks stored data. **With Channel i, graduates and changed data are noticed only at sign-in and renewal (up to about 30 days), until this job reads Channel i itself** |
| `refresh_attestation_status` | every 6 hours | New enrolments show `revocation_status_unknown` after 48 hours |
| `publish_all_status_lists` (Status List re-signing) | hourly | **All verifiers fail closed after 24 hours** |
| `publish_status_list` (after each revocation) | ~10 s after the revocation commits | Revocations wait for the hourly re-sign (up to an hour late) |

Gate apps sync the Status List every 15 minutes while online, so a revocation
reaches online gates within about 20 minutes. Keep `/status/<id>` caching short
(5 minutes) so that timing holds.

Monitor the worker and beat. The Status List re-signing makes the issuer a
dependency of every gate: an outage longer than 24 hours stops verification.
Point your uptime monitoring at `/healthz`: it returns `503` with
`"status_lists": "stale"` once a list has gone two hours without a new
signature, leaving about 22 hours to fix it before gates fail closed. The
admin's **Status lists** page shows the same, and **Publish now** (or
`manage.py publish_status_lists`) re-signs by hand.

## 9. Admin access

- Create the first superuser with a strong, unique password.
- Do not expose `/admin/` to the public internet: put it behind a VPN such as
  Tailscale, or at least an IP allowlist, and add two-factor authentication
  **(later, M6)**.
- Expose publicly only the JWKS, Status List, health check, sign-in pages,
  and wallet API.
- Give **Suspensions** permissions (add and change) only to central admins.
  Suspending is the way to block someone: it revokes all their credentials
  (gates refuse them after their next Status List sync) and blocks sign-in
  until lifted. "Revoke device" means a lost phone (the person may set up a
  new one) and "Revoke credential" forces a re-issue; neither blocks anyone.

## 10. Other settings to review

| Setting | Default | Note |
|---|---|---|
| `CREDENTIAL_LIFETIME_DAYS` / `CREDENTIAL_RENEWAL_DAYS` | 30 / 7 | Shorter lifetimes limit revocation delay and linkability but mean more renewals |
| `THROTTLE_*` | 20, 20, 10, 30 per minute | Raise if many people share one IP (campus NAT) |
| `STATUS_LIST_WARN_FILL` / `STATUS_LIST_MAX_FILL` | 0.5 / 0.8 | Safety nets; watch the fill level in the admin |
| `JWKS_CACHE_SECONDS` | 300 | Verifiers fetch the JWKS through caches |

## 11. Hosting on one computer

- Give phones a **public HTTPS address** for the backend: a domain plus
  Cloudflare Tunnel, or router port forwarding with a reverse proxy
  **(later, M7)**.
- Plan for downtime: the signed JWKS and Status List can also be published to
  static hosting so verifiers can fetch them while the machine is briefly
  down (they still need regular re-signing).
- Keep the machine updated, and run the stack under a dedicated user.
