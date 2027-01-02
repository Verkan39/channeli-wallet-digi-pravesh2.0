# Channel i backend

One Django project with two self-contained apps:

- `issuer/`: the Channel i Wallet issuer: signing keys and JWKS, seeded data,
  credential building, wallet sign-in, and device enrolment with Android key
  attestation.
- `digipravesh/`: the Digi Pravesh 2.0 backend (filled in later). It has no
  foreign keys into `issuer/`, so it can be ported back into
  omniport-app-digi-pravesh.

Stack: Python 3.13, Django 5.2 LTS, PostgreSQL 16, Redis 7, Celery, managed
with [uv](https://docs.astral.sh/uv/).

## First-time setup

Requires Docker and uv.

```sh
cd backend
cp .env.example .env            # local settings; never commit .env
docker compose up -d db redis   # Postgres and Redis
uv sync                         # install Python dependencies
uv run python manage.py migrate
```

### Development signing key

The issuer signs with a P-256 key. In development it is a local file **outside
the repository**, readable only by you (mode 0600). Only its public half is
stored in the database and published in the JWKS.

```sh
uv run python manage.py create_dev_signing_key
uv run python manage.py register_signing_key --ref dev-signing-key.pem --activate
```

The key is written to `LOCAL_SIGNING_KEY_DIR` (default
`~/.config/channel-i-issuer/`). The command refuses to run with `DEBUG` off or
to write inside the repository, and never overwrites an existing key. In
production the private key stays in AWS KMS instead (milestone M7).

### Demo data

For development and CI, person data comes from a seeded mirror of Channel i's
kernel models (`DATA_SOURCE=seeded`); real Channel i sign-in is described in
"Signing in with Channel i" below. Load the fictional demo people:

```sh
uv run python manage.py seed_demo          # safe to rerun; --reset starts over
```

| Subject | Person | Receives |
|---|---|---|
| `ciw-demo-aarav` | B.Tech CSE, Rajendra Bhawan | Student, Residence |
| `ciw-demo-diya` | B.Tech ECE, Govind Bhawan | Student, Residence |
| `ciw-demo-kabir` | M.Tech CSE, Rajendra Bhawan | Student, Residence |
| `ciw-demo-ishita` | BS-MS Physics, no hostel | Student |
| `ciw-demo-meera` | Faculty member | Faculty/Staff |
| `ciw-demo-anil` | Faculty member and non-teaching staff | two Faculty/Staff |
| `ciw-demo-ravi` | Non-teaching staff, Rajendra Bhawan | Faculty/Staff, Residence |
| `ciw-demo-rohan` | Graduated | nothing |
| `ciw-demo-guest` | Guest | nothing |

Edit people in the admin (**Seeded Channel i data**) to simulate changes such
as moving hostel or graduating.

### Preview credentials

See the signed credentials the active key would issue for a seeded person
(development only; nothing is stored, and the holder is the test device key):

```sh
uv run python manage.py preview_credentials --list
uv run python manage.py preview_credentials --subject ciw-demo-anil
```

## Running

Either run Django natively against the Compose services:

```sh
uv run python manage.py runserver
```

or run everything in containers (`web`, Celery `worker` and `beat`):

```sh
docker compose up -d --build
```

The containers mount `LOCAL_SIGNING_KEY_DIR` read-only and run as a non-root
user with UID 1000 (override with `APP_UID=$(id -u)` if yours differs), so
the 0600 key stays readable without loosening its permissions.

Check it:

```sh
curl localhost:8000/healthz                  # database and Redis status
curl localhost:8000/.well-known/jwks.json    # published issuer keys
```

For the admin site at `/admin/`, create a login with
`uv run python manage.py createsuperuser`.

## Endpoints

Full request, response, and error details are in [API.md](API.md).

| Path | Purpose |
|---|---|
| `GET /.well-known/jwks.json` | Published issuer keys. |
| `GET /healthz` | Database and Redis status. |
| `GET /auth/wallet/start`, `/auth/wallet/seeded`, `/auth/channeli/callback` | Wallet sign-in in the system browser (PKCE): seeded picker, or Channel i OAuth. |
| `POST /api/auth/token`, `POST /api/auth/logout` | Exchange the one-time code for a wallet session; end it. |
| `POST /api/devices/challenge`, `POST /api/devices/enrol`, `GET /api/devices` | Enrol the phone's device key with a proof of possession and Android key attestation; list devices. |
| `POST /api/credentials/sync`, `GET /api/me` | Issue, renew, and retire the person's credentials for their device; the wallet home screen. |
| `GET /status/<id>` | The signed Token Status List (revocation bitstring). |
| `/admin/` | Django admin: signing keys (read-only), seeded people, wallet sessions, devices, credentials (with revoke actions), and Status Lists (fill level). |

### Trying it with the command-line wallet

`tools/try_wallet.py` plays the phone's part (development only):

```sh
uv run python tools/try_wallet.py all --subject ciw-demo-aarav   # sign in, enrol, sync
uv run python tools/try_wallet.py sync                           # renewals and changes
uv run python tools/try_wallet.py me

# A second phone taking over the wallet (needs a fresh sign-in):
uv run python tools/try_wallet.py --profile p2 signin --subject ciw-demo-aarav
uv run python tools/try_wallet.py --profile p2 enrol --replace
uv run python tools/try_wallet.py sync          # the first phone: 401 session_ended
```

### Trying sign-in by hand

With `DEBUG` on, open this in a browser (any 43-character challenge works for a
look at the flow):

```
http://localhost:8000/auth/wallet/start?code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&redirect_uri=ciwallet://auth/callback
```

After choosing a person the browser tries to open `ciwallet://auth/callback?code=…`;
on a phone with the wallet installed that returns to the app.

### Signing in with Channel i

The wallet is registered on Channel i (channeli.in/developer) as a
confidential OAuth client with the redirect URI
`http://localhost:8000/auth/channeli/callback`. To use it, put these in
`.env` (never commit them):

```sh
AUTH_PROVIDER=channeli
DATA_SOURCE=channeli
CHANNELI_CLIENT_ID=<from the developer page>
CHANNELI_CLIENT_SECRET=<from the developer page>
TOKEN_ENCRYPTION_KEY=<uv run python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())">
```

`manage.py check` reports anything missing. A phone reaches this server with
`adb reverse tcp:8000 tcp:8000`, so the redirect to `localhost` lands here.

How it works:

- Sign-in: the browser goes to channeli.in; `/auth/channeli/callback` checks
  the single-use `state`, exchanges the code with the client secret, reads
  the person's data and display picture, and stores Channel i's tokens and a
  snapshot of the data, all encrypted with `TOKEN_ENCRYPTION_KEY`.
- Between renewals, syncs and the daily check use the snapshot and never
  contact Channel i.
- At renewal (a credential due from data older than 24 hours) the server uses
  the refresh token once, stores the new one Channel i returns (committed
  before anything else happens, so it cannot be lost), and issues from the
  fresh data.
- If Channel i refuses the refresh token, nothing is issued from old data,
  current credentials keep working until they expire, and sync and
  `/api/me` answer `sign_in_required: true` until the person signs in again.
- Signing out revokes the grant at Channel i.

To check the field mapping once against a real account, set
`CHANNELI_LOG_FIELD_NAMES=True`: the log lists the names (never the values)
of the fields Channel i returns. To rotate `TOKEN_ENCRYPTION_KEY`, put the new
key first (`new,old`), run `manage.py rotate_channeli_encryption`, then drop
the old key.

### Attestation

Enrolment verifies the Android Keystore attestation chain against Google's
pinned roots (`issuer/devices/data/google_roots.pem`) and revocation list. With
`ATTESTATION_POLICY=record` (the default) every enrolment is accepted and the
proven facts and problems are stored; `require_hardware` refuses keys that are
not hardware-backed, Keystore-generated by the genuine app, and protected by
user authentication on every use. Refresh the revocation list by hand with
`uv run python manage.py refresh_attestation_status`; Celery beat does it
every six hours.

## Tests and checks

The tests need the Compose `db` service running.

```sh
uv run pytest           # includes verifying the shared ../test-vectors
uv run ruff check .
uv run ruff format --check .
```

Agreement with the Dart `credential_core` package is checked in both
directions:

- `tests/test_vectors_crosscheck.py` verifies the Dart-generated vectors with
  the issuer's Python code (signatures, thumbprints, disclosure digests,
  `sd_hash`, Status List layout).
- `tests/test_sdjwt.py` builds the reference Student credential from the same
  inputs and requires byte-identical signed header and payload.
- `manage.py generate_backend_vectors` writes issuer-made credentials for every
  demo person to `../test-vectors/backend/`, and the Dart test
  `test/conformance/backend_vectors_test.dart` verifies each one, builds a
  presentation from it, and runs the full verifier. CI does this on every push
  with freshly generated credentials.

`tests/test_no_private_keys_in_repo.py` fails if a private key appears anywhere
in the repository.

## Issuance rules

`issuer/issuance/claims.py` decides which credentials a person receives:

- **Student**: an active Student role and a student record.
- **Faculty/Staff**: one credential per active FacultyMember or
  NonTeachingStaff role with its record, so a person holding both roles gets
  two.
- **Residence**: a residence record plus at least one Student or Faculty/Staff
  credential, so a graduate's residence credential also stops.
- Other roles, such as Guest, receive nothing.

Credentials last 30 days and are renewed on sync once they are within 7 days
of expiry. Revocation happens automatically:

| Event | Credentials revoked | Sessions |
|---|---|---|
| The person's data for a slot changed | the old one (a new one is issued) | kept |
| No longer eligible for one slot | that one | kept |
| Lost every credential (graduated, left) | all | revoked |
| Never eligible for any | none | kept (signed in, no credentials) |
| Device revoked by an admin | all on that device | revoked |
| Wallet moved to a new phone | all on the old phone | revoked, except the new phone's |
| Admin revokes a credential | that one | kept |

### Changing phones

A person can move their wallet to a new phone themselves: the Channel i
sign-in is the proof of ownership. The new phone signs in, sees the other
phone in `GET /api/me`, asks the user, and enrols with `replace_existing`.
The old phone, its credentials, and every other session are revoked in the
same transaction, and the old phone is told why (`401 session_ended`,
`reason: device_replaced`). The move needs a sign-in from the last 10 minutes
and is allowed once per 24 hours; `replaced_by` on the old device is the audit
trail. Each session is linked to its own phone, so a signed-in phone that has
not enrolled never receives credentials. Details: API.md, "Changing phones".

A daily Celery task (`refresh_eligibility`) applies the data-change and
eligibility revocations even for people whose wallet never syncs. Only
credential metadata and a keyed hash of the claims (`claims_mac`) are stored,
never claim values.

Each credential holds a random slot in one Status List of 2^20 slots until a
week after it expires; the slot is then reused. The capacity argument (one
list holds the whole campus at about 13% fill in the worst case) is in the
credential format document.

### Status List publishing

The signed list is served at `GET /status/<id>`. It is re-signed:

- about 10 seconds after any revocation (a Celery task queued when the
  revocation commits; bursts are published once),
- every hour by Celery beat, even with no changes, because verifiers reject
  a list signed more than 24 hours ago,
- immediately when a new list is created.

**Celery must run** for revocations to be published promptly: `docker compose
up -d worker beat`, or `uv run celery -A config worker` and `uv run celery -A
config beat`. Without a worker, publish by hand:

```sh
uv run python manage.py publish_status_lists
```

The admin's **Status lists** page shows each list's version, when it was last
signed (red when stale), and a **Publish now** action. `/healthz` reports
`status_lists: stale` (503) if a list has not been signed for two hours.

The `degree` claim is the degree name (`B.Tech`, `M.Tech`, `BS-MS`, ...); this
is to be confirmed against the real Channel i OAuth response.

## Configuration

All settings come from environment variables (see `.env.example`).

| Variable | Purpose |
|---|---|
| `DJANGO_DEBUG` | `True` only for development. With `False`, a real `DJANGO_SECRET_KEY` is required and HTTPS hardening is on. |
| `DJANGO_SECRET_KEY`, `DJANGO_ALLOWED_HOSTS` | Standard Django settings. |
| `DATABASE_URL` | Any Postgres URL. A managed database later only needs this changed (add `?sslmode=require`). |
| `REDIS_URL` | Celery broker and result backend. |
| `ISSUER_ID` | The issuer identifier used as the credential `iss`. |
| `DATA_SOURCE` | `seeded` (default) or `channeli` (needs `AUTH_PROVIDER=channeli`). |
| `CREDENTIAL_LIFETIME_DAYS` | Credential validity (default 30). |
| `MEDIA_ROOT` | Uploaded files such as seeded display pictures (git-ignored). |
| `LOCAL_SIGNING_KEY_DIR` | Directory of development key files; keys are referenced by file name. |
| `JWKS_CACHE_SECONDS` | JWKS `Cache-Control` max-age (default 300). |
| `AUTH_PROVIDER` | `seeded` (default) or `channeli`. |
| `CHANNELI_CLIENT_ID`, `CHANNELI_CLIENT_SECRET` | The registered Channel i app (confidential client). Secret: environment only. |
| `CHANNELI_BASE_URL`, `CHANNELI_REDIRECT_URI` | `https://channeli.in` and `<ISSUER_ID>/auth/channeli/callback`; the redirect URI must match the registered one exactly. |
| `TOKEN_ENCRYPTION_KEY` | Fernet key(s), newest first, encrypting stored Channel i tokens, data and photos. |
| `CHANNELI_DATA_MAX_AGE_HOURS` | Issue only from Channel i data read within this many hours (24); older data is read again first. |
| `CHANNELI_TIMEOUT_SECONDS`, `CHANNELI_PHOTO_MAX_BYTES` | Request timeout (10 s) and largest display picture accepted (5 MB). |
| `CHANNELI_LOG_FIELD_NAMES` | Log the names of returned fields once, to check the mapping (off). |
| `ENABLE_SEEDED_LOGIN` | Allow the seeded picker with `DEBUG` off (demo servers only). |
| `WALLET_REDIRECT_URIS` | Exact app redirect URIs allowed after sign-in (default `ciwallet://auth/callback`). |
| `WALLET_SESSION_DAYS` | Wallet session lifetime (default 30, not extended by use). |
| `LOGIN_CODE_TTL_SECONDS` | One-time login code lifetime (default 60). |
| `ENROLMENT_CHALLENGE_TTL_SECONDS`, `ENROLMENT_IAT_SKEW_SECONDS` | Challenge lifetime and allowed proof clock difference (default 300 each). |
| `ATTESTATION_POLICY` | `record` (default) or `require_hardware`. |
| `DEVICE_REPLACEMENT_FRESH_SIGNIN_MINUTES` | How recent the sign-in must be to move the wallet to a new phone (default 10). |
| `DEVICE_REPLACEMENT_COOLDOWN_HOURS` | Minimum time between two moves to a new phone (default 24). |
| `WALLET_ANDROID_PACKAGES` | Genuine wallet application IDs (default `com.img.channeliwallet.stage`, `.prod`). |
| `WALLET_ANDROID_CERT_DIGESTS` | SHA-256 (hex) of the wallet's release signing certificate; empty means the app check is not configured. |
| `ATTESTATION_ROOTS_FILE`, `ATTESTATION_STATUS_URL`, `ATTESTATION_STATUS_MAX_AGE_HOURS` | Pinned roots, Google's revocation list URL, and how old the cached list may be (48 h). |
| `THROTTLE_AUTH_TOKEN`, `THROTTLE_DEVICE_CHALLENGE`, `THROTTLE_DEVICE_ENROL`, `THROTTLE_CREDENTIALS_SYNC` | Rate limits (20/min, 20/min, 10/min, 30/min). |
| `CREDENTIAL_RENEWAL_DAYS` | Renew on sync this close to expiry (default 7). |
| `CLAIMS_MAC_KEY` | Key for the claims hash that detects changed data. **Set it in production**: if it changes, every credential looks changed and is reissued. Derived from `SECRET_KEY` when unset. |
| `STATUS_LIST_SIZE`, `STATUS_LIST_SLOT_REUSE_DAYS` | Slots per Status List (2^20) and days after expiry before a slot is reused (7). |
| `STATUS_LIST_WARN_FILL`, `STATUS_LIST_MAX_FILL` | Log a warning above 50% fill; start a new list above 80% (a safety net). |
| `STATUS_LIST_RESIGN_MINUTES`, `STATUS_LIST_TTL_SECONDS` | Re-sign interval (60) and the token's `ttl` (86400). |
| `STATUS_LIST_CACHE_SECONDS` | `Cache-Control` max-age of `/status/<id>` (300; gates sync every 15 minutes). |
| `STATUS_LIST_PUBLISH_DEBOUNCE_SECONDS` | Delay after a revocation so a burst is published once (10). |
| `STATUS_LIST_STALE_AFTER_MINUTES` | `/healthz` reports a list stale when its newest signature is older (120). |
