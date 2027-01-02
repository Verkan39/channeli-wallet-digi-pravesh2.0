"""Django settings, configured entirely from environment variables.

Copy `.env.example` to `.env` for local development. Production must set
`DJANGO_DEBUG=False` and a real `DJANGO_SECRET_KEY`.
"""

from pathlib import Path

import environ
from django.core.exceptions import ImproperlyConfigured

BASE_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = BASE_DIR.parent

env = environ.Env()
environ.Env.read_env(BASE_DIR / ".env", overwrite=False)

_DEV_SECRET_KEY = "insecure-development-key-do-not-use-in-production"  # noqa: S105

DEBUG = env.bool("DJANGO_DEBUG", default=False)
SECRET_KEY = env.str("DJANGO_SECRET_KEY", default=_DEV_SECRET_KEY)
if not DEBUG and SECRET_KEY == _DEV_SECRET_KEY:
    raise ImproperlyConfigured("Set DJANGO_SECRET_KEY when DJANGO_DEBUG is False.")
ALLOWED_HOSTS = env.list("DJANGO_ALLOWED_HOSTS", default=["localhost", "127.0.0.1"])

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "rest_framework",
    "issuer.signing",
    "issuer.datasource",
    "issuer.issuance",
    "issuer.identity",
    "issuer.devices",
    "issuer.status",
    "digipravesh",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.http.ConditionalGetMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "config.urls"
WSGI_APPLICATION = "config.wsgi.application"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

# Database. Any Postgres URL works, including a managed one later; add
# `?sslmode=require` for a remote server.
DATABASES = {
    "default": env.db("DATABASE_URL", default="postgres://ciw:ciw@localhost:5432/ciw")
}
DATABASES["default"]["CONN_MAX_AGE"] = env.int("DATABASE_CONN_MAX_AGE", default=60)
# Needed behind a transaction-mode connection pooler.
DATABASES["default"]["DISABLE_SERVER_SIDE_CURSORS"] = env.bool(
    "DATABASE_DISABLE_SERVER_SIDE_CURSORS", default=False
)
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

REDIS_URL = env.str("REDIS_URL", default="redis://localhost:6379/0")
CELERY_BROKER_URL = REDIS_URL
CELERY_RESULT_BACKEND = REDIS_URL
CELERY_TASK_ALWAYS_EAGER = env.bool("CELERY_TASK_ALWAYS_EAGER", default=False)
CELERY_TIMEZONE = "UTC"
CELERY_BEAT_SCHEDULE = {
    "resign-status-lists": {
        "task": "issuer.status.publish_all_status_lists",
        "schedule": env.int("STATUS_LIST_RESIGN_MINUTES", default=60) * 60,
    },
    "refresh-eligibility": {
        "task": "issuer.issuance.refresh_eligibility",
        "schedule": 24 * 60 * 60,  # seconds
    },
    "refresh-attestation-status-list": {
        "task": "issuer.devices.refresh_attestation_status",
        "schedule": 6 * 60 * 60,  # seconds
    },
}

# Short-lived protocol state (login codes, enrolment challenges, the Android
# attestation revocation list) and API rate limits live in Redis.
CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.redis.RedisCache",
        "LOCATION": REDIS_URL,
    }
}

REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "issuer.identity.authentication.WalletSessionAuthentication",
    ],
    "DEFAULT_PERMISSION_CLASSES": ["issuer.identity.authentication.IsWallet"],
    "DEFAULT_RENDERER_CLASSES": ["rest_framework.renderers.JSONRenderer"],
    "DEFAULT_PARSER_CLASSES": ["rest_framework.parsers.JSONParser"],
    "DEFAULT_THROTTLE_CLASSES": ["rest_framework.throttling.ScopedRateThrottle"],
    "DEFAULT_THROTTLE_RATES": {
        "auth_token": env.str("THROTTLE_AUTH_TOKEN", default="20/min"),
        "device_challenge": env.str("THROTTLE_DEVICE_CHALLENGE", default="20/min"),
        "device_enrol": env.str("THROTTLE_DEVICE_ENROL", default="10/min"),
        "credentials_sync": env.str("THROTTLE_CREDENTIALS_SYNC", default="30/min"),
    },
    "EXCEPTION_HANDLER": "issuer.api.exception_handler",
    "UNAUTHENTICATED_USER": None,
    # How many reverse proxies sit in front of Django. Rate limits key on the
    # client address; with 0 that is the connection's own address and
    # X-Forwarded-For is ignored, so a client can't claim a fresh address per
    # request. Behind N trusted proxies, set N: DRF then takes the address
    # the outermost proxy saw (Nth from the right of X-Forwarded-For).
    "NUM_PROXIES": env.int("NUM_PROXIES", default=0),
}

_VALIDATORS_MODULE = "django.contrib.auth.password_validation"
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": f"{_VALIDATORS_MODULE}.UserAttributeSimilarityValidator"},
    {"NAME": f"{_VALIDATORS_MODULE}.MinimumLengthValidator"},
    {"NAME": f"{_VALIDATORS_MODULE}.CommonPasswordValidator"},
    {"NAME": f"{_VALIDATORS_MODULE}.NumericPasswordValidator"},
]

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
# Uploaded files, such as seeded display pictures. Never committed.
MEDIA_URL = "media/"
MEDIA_ROOT = Path(env.str("MEDIA_ROOT", default=str(BASE_DIR / "media")))

# Issuer.
ISSUER_ID = env.str("ISSUER_ID", default="http://localhost:8000")
# Where person attributes come from: "seeded" (the local mirror of Channel i's
# kernel models) or "channeli" (read through Channel i OAuth at sign-in and
# renewal; needs AUTH_PROVIDER=channeli).
DATA_SOURCE = env.str("DATA_SOURCE", default="seeded")
CREDENTIAL_LIFETIME_DAYS = env.int("CREDENTIAL_LIFETIME_DAYS", default=30)
# A credential is reissued on sync once it is this close to expiry.
CREDENTIAL_RENEWAL_DAYS = env.int("CREDENTIAL_RENEWAL_DAYS", default=7)
# Key for the claims MAC, which detects changed data without storing it. Set
# it explicitly in production: if it changes (including through SECRET_KEY
# when unset), every credential looks changed and is revoked and reissued.
CLAIMS_MAC_KEY = env.str("CLAIMS_MAC_KEY", default="")

# Status List. One list of 2^20 slots holds the whole campus with a wide
# margin; see "Status List capacity" in the credential format document.
STATUS_LIST_SIZE = env.int("STATUS_LIST_SIZE", default=2**20)
# A slot is reused this many days after its credential expired.
STATUS_LIST_SLOT_REUSE_DAYS = env.int("STATUS_LIST_SLOT_REUSE_DAYS", default=7)
# Start a new list above this fill (a safety net that should never trigger).
STATUS_LIST_MAX_FILL = env.float("STATUS_LIST_MAX_FILL", default=0.8)
# Log a warning above this fill.
STATUS_LIST_WARN_FILL = env.float("STATUS_LIST_WARN_FILL", default=0.5)
# Publishing: re-sign at least this often so iat stays fresh (verifiers reject
# lists signed more than 24 hours ago).
STATUS_LIST_RESIGN_MINUTES = env.int("STATUS_LIST_RESIGN_MINUTES", default=60)
STATUS_LIST_TTL_SECONDS = env.int("STATUS_LIST_TTL_SECONDS", default=86400)
# HTTP caching of /status/<id>; gates sync every 15 minutes, so keep it short.
STATUS_LIST_CACHE_SECONDS = env.int("STATUS_LIST_CACHE_SECONDS", default=300)
# After a revocation, wait this long so a burst is published once.
STATUS_LIST_PUBLISH_DEBOUNCE_SECONDS = env.int(
    "STATUS_LIST_PUBLISH_DEBOUNCE_SECONDS", default=10
)
# /healthz reports a list as stale when its newest signature is older.
STATUS_LIST_STALE_AFTER_MINUTES = env.int(
    "STATUS_LIST_STALE_AFTER_MINUTES", default=120
)
JWKS_CACHE_SECONDS = env.int("JWKS_CACHE_SECONDS", default=300)
# Directory holding local (development) signing key files. Keys are referenced
# by file name only, so the same database works natively and in Docker, where
# this directory is mounted read-only. It must be outside the repository.
LOCAL_SIGNING_KEY_DIR = Path(
    env.str(
        "LOCAL_SIGNING_KEY_DIR",
        default=str(Path.home() / ".config" / "channel-i-issuer"),
    )
).expanduser()

# Wallet sign-in.
# "seeded": a development picker of seeded people; "channeli": Channel i OAuth.
AUTH_PROVIDER = env.str("AUTH_PROVIDER", default="seeded")
# The seeded picker is refused with DEBUG off unless this is set on purpose,
# for example on a demo server running seeded data.
ENABLE_SEEDED_LOGIN = env.bool("ENABLE_SEEDED_LOGIN", default=False)
# Exact redirect URIs the wallet may ask to return to after sign-in.
WALLET_REDIRECT_URIS = env.list(
    "WALLET_REDIRECT_URIS", default=["ciwallet://auth/callback"]
)
WALLET_SESSION_DAYS = env.int("WALLET_SESSION_DAYS", default=30)
LOGIN_CODE_TTL_SECONDS = env.int("LOGIN_CODE_TTL_SECONDS", default=60)

# Channel i OAuth (AUTH_PROVIDER=channeli). The app is registered at
# channeli.in/developer as a confidential client; the redirect URI must match
# the registered one exactly.
CHANNELI_BASE_URL = env.str("CHANNELI_BASE_URL", default="https://channeli.in")
CHANNELI_CLIENT_ID = env.str("CHANNELI_CLIENT_ID", default="")
CHANNELI_CLIENT_SECRET = env.str("CHANNELI_CLIENT_SECRET", default="")
CHANNELI_REDIRECT_URI = env.str(
    "CHANNELI_REDIRECT_URI", default=f"{ISSUER_ID}/auth/channeli/callback"
)
CHANNELI_TIMEOUT_SECONDS = env.float("CHANNELI_TIMEOUT_SECONDS", default=10)
# Credentials are issued only from data read within this many hours; older
# data is read again first (in practice: at renewal).
CHANNELI_DATA_MAX_AGE_HOURS = env.int("CHANNELI_DATA_MAX_AGE_HOURS", default=24)
CHANNELI_PHOTO_MAX_BYTES = env.int("CHANNELI_PHOTO_MAX_BYTES", default=5 * 1024 * 1024)
# Logs the names (never values) of the fields Channel i returns, to check the
# mapping once against a real account. Leave off.
CHANNELI_LOG_FIELD_NAMES = env.bool("CHANNELI_LOG_FIELD_NAMES", default=False)
# Fernet key(s) encrypting stored Channel i tokens and data; comma-separated,
# newest first. Generate one with (see README):
#   from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())
TOKEN_ENCRYPTION_KEY = env.str("TOKEN_ENCRYPTION_KEY", default="")

# Device enrolment.
ENROLMENT_CHALLENGE_TTL_SECONDS = env.int(
    "ENROLMENT_CHALLENGE_TTL_SECONDS", default=300
)
ENROLMENT_IAT_SKEW_SECONDS = env.int("ENROLMENT_IAT_SKEW_SECONDS", default=300)
# Moving the wallet to a new phone (enrolling with `replace_existing`) revokes
# the old phone. The Channel i sign-in is the proof of ownership, so it must be
# recent, and a person can move at most once per cooldown period.
DEVICE_REPLACEMENT_FRESH_SIGNIN_MINUTES = env.int(
    "DEVICE_REPLACEMENT_FRESH_SIGNIN_MINUTES", default=10
)
DEVICE_REPLACEMENT_COOLDOWN_HOURS = env.int(
    "DEVICE_REPLACEMENT_COOLDOWN_HOURS", default=24
)
# "record": always enrol and store the attestation result (development only);
# "require_hardware": refuse keys not proven to be hardware-backed, generated
# on the device by the genuine wallet, and requiring per-use user auth. Also
# applied when a known key is re-linked. Defaults to require_hardware unless
# DEBUG is on, so a production server never accepts software keys by accident.
ATTESTATION_POLICY = env.str(
    "ATTESTATION_POLICY", default="record" if DEBUG else "require_hardware"
)
# Android application IDs and release signing-certificate SHA-256 digests (hex)
# of the genuine wallet; empty means the app check is "not configured".
WALLET_ANDROID_PACKAGES = env.list(
    "WALLET_ANDROID_PACKAGES",
    default=["com.img.channeliwallet.stage", "com.img.channeliwallet.prod"],
)
WALLET_ANDROID_CERT_DIGESTS = env.list("WALLET_ANDROID_CERT_DIGESTS", default=[])
ATTESTATION_ROOTS_FILE = Path(
    env.str(
        "ATTESTATION_ROOTS_FILE",
        default=str(BASE_DIR / "issuer" / "devices" / "data" / "google_roots.pem"),
    )
)
ATTESTATION_STATUS_URL = env.str(
    "ATTESTATION_STATUS_URL",
    default="https://android.googleapis.com/attestation/status",
)
ATTESTATION_STATUS_MAX_AGE_HOURS = env.int(
    "ATTESTATION_STATUS_MAX_AGE_HOURS", default=48
)

# Production hardening, active whenever DEBUG is off.
if not DEBUG:
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
    SECURE_SSL_REDIRECT = env.bool("DJANGO_SECURE_SSL_REDIRECT", default=True)
    SECURE_HSTS_SECONDS = env.int("DJANGO_SECURE_HSTS_SECONDS", default=31536000)
    SECURE_HSTS_INCLUDE_SUBDOMAINS = True
    SESSION_COOKIE_SECURE = True
    CSRF_COOKIE_SECURE = True
SECURE_CONTENT_TYPE_NOSNIFF = True
X_FRAME_OPTIONS = "DENY"

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "handlers": {"console": {"class": "logging.StreamHandler"}},
    "root": {"handlers": ["console"], "level": env.str("LOG_LEVEL", default="INFO")},
}
