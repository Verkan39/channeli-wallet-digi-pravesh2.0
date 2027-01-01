# Channel i backend

One Django project with two self-contained apps:

- `issuer/`: the Channel i Wallet issuer (signing keys and JWKS so far).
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

Until Channel i OAuth is connected, person data comes from a seeded mirror of
Channel i's kernel models (`DATA_SOURCE=seeded`). Load the fictional demo
people:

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

| Path | Purpose |
|---|---|
| `GET /.well-known/jwks.json` | Staged, active, and retiring issuer keys (`kid` = RFC 7638 thumbprint, `alg` ES256). Cacheable, with ETag. |
| `GET /healthz` | `200` when the database and Redis respond, otherwise `503`. |
| `/admin/` | Django admin; signing keys are read-only until M7. |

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
| `DATA_SOURCE` | `seeded` (default). `channeli` arrives with Omniport OAuth. |
| `CREDENTIAL_LIFETIME_DAYS` | Credential validity (default 30). |
| `MEDIA_ROOT` | Uploaded files such as seeded display pictures (git-ignored). |
| `LOCAL_SIGNING_KEY_DIR` | Directory of development key files; keys are referenced by file name. |
| `JWKS_CACHE_SECONDS` | JWKS `Cache-Control` max-age (default 300). |
