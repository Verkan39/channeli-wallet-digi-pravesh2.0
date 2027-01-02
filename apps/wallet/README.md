# Channel i Wallet (Flutter, Android)

Holds IIT Roorkee credentials bound to this phone's hardware key and shows them
to Digi Pravesh 2.0 as a QR code. Plan and status: `wallet-milestones.md` in
the assignment docs. Android only (Android 11 / API 30 or newer); iOS is not
built (no Mac), see the milestones doc.

Current state: **W2, device key**. Every wireframe screen exists with sample
data, and the device key with its fingerprint prompt works (try it from
"All screens → Key check" in a stage build). Sign-in, credentials and the
real QR arrive in W3–W5.

## Build flavours

| Flavour | Package ID | Backend |
|---|---|---|
| `stage` | `com.img.channeliwallet.stage` | `http://localhost:8000` by default |
| `prod` | `com.img.channeliwallet.prod` | must be given, HTTPS only |

The package IDs must match the backend's `WALLET_ANDROID_PACKAGES`. Stage builds
show a "STAGE" ribbon and an "All screens" list on the sign-in screen.

Settings are passed with `--dart-define` (see `lib/config/app_config.dart`):
`BACKEND_URL`, `ISSUER_ID` (defaults to `BACKEND_URL`), `VERIFIER_AUDIENCE`
(default `digipravesh://verifier`) and `QR_REFRESH_SECONDS` (5–30, default 30).
The app refuses to start with unsafe values, such as a production build
pointed at plain HTTP.

## Run on a phone

```bash
cd apps/wallet
flutter pub get
# Let the phone reach the backend running on this computer:
adb reverse tcp:8000 tcp:8000
flutter run --flavor stage
```

A production build:

```bash
flutter build apk --flavor prod --release \
  --dart-define=BACKEND_URL=https://wallet.example.org
```

## Sign-in and set-up

1. **Sign in** (screen 1): the app opens the backend's `/auth/wallet/start`
   in a Chrome Custom Tab (never a WebView) with PKCE S256 and a random
   `state`. The backend identifies the person (Channel i OAuth, or the seeded
   picker in development) and redirects to `ciwallet://auth/callback`. The app
   accepts only that exact address with its own `state`, then exchanges the
   one-time code for a 30-day session, kept in `flutter_secure_storage`
   (encrypted with a Keystore key; app backups are off).
2. **Set up** (screen 2): if another phone holds the wallet, the app asks
   before making anything ("Move wallet to this phone"). It then gets a
   challenge, creates the Keystore key with that challenge as the attestation
   challenge, signs the `enrol+jwt` proof through Android's fingerprint / PIN
   prompt, and enrols with the attestation chain.
3. **Signing in again** on the same phone re-links the key it enrolled
   before: one fingerprint, no new key, no attestation. A key that never
   finished enrolling, or that the server revoked, is deleted and replaced.

Afterwards the app checks `/api/me` at launch and when it comes back to the
foreground. `sign_in_required` shows a calm "Sign in again" banner (the
credentials still work until they expire); a `401 session_ended` signs out,
and when the wallet moved to another phone (or an admin removed this one) the
device key is deleted too and screen 10 says when it happened.

Stage builds have a screen gallery ("All screens") that previews every screen
with sample data without signing in; a real sign-in ends the preview.

### Trying it end to end

With the phone plugged in and the backend running on this computer
(`backend/README.md`):

```bash
adb reverse tcp:8000 tcp:8000      # the phone's localhost:8000 is this computer
cd apps/wallet && flutter run --flavor stage
```

With the backend's default `AUTH_PROVIDER=seeded`, the browser shows the
seeded test picker. With `AUTH_PROVIDER=channeli` (see "Signing in with
Channel i" in `backend/README.md`) it is the real channeli.in sign-in, which
returns to `http://localhost:8000/auth/channeli/callback`, the registered
redirect URI, and so also reaches this computer through `adb reverse`. The
Django admin then shows the phone under Devices with its attestation result.

## Checks (also run in CI)

```bash
dart format --output=none --set-exit-if-changed lib test
flutter analyze
flutter test
```

The tests cover the configuration rules, WCAG AA contrast for every text
colour, sign-in and set-up against a fake backend and Keystore (PKCE and
`state` checks, moving from another phone, the move guards, re-linking,
ended sessions), the HTTP client's error handling, navigation through all
screens, Android's tap-target, label and
contrast guidelines on each screen, and the key encoding with hand-made edge
cases (leading zero bytes, sign bytes, malformed DER). `integration_test/`
needs a phone, so it is not run in CI.

## Device key

The holder key lives in the Android Keystore (`lib/keys/`,
`android/.../HolderKeyChannel.kt`):

- P-256, signing only, never leaves secure hardware (StrongBox when the phone
  has it, otherwise the TEE); phones that can only do software keys are refused
- every signature needs a fingerprint, or the phone's PIN as the fallback, in
  Android's own prompt; usable only while the phone is unlocked
- adding a fingerprint does not invalidate the key (a decision: convenience
  over forcing a fresh setup)
- created with the enrolment nonce as the attestation challenge, so the issuer
  can check the key's origin

Android returns the public key as X.509 and signatures as DER; `key_encoding.dart`
turns them into a JWK with exactly 32-byte coordinates and 64-byte `R ‖ S`
signatures, rejecting anything malformed.

On-device test (150 Keystore keys, 450 signatures, plus an attested wallet-style
key), then the issuer's own attestation check on that key:

```bash
flutter test integration_test --flavor stage -d <device> | tee it.log
cd ../../backend && uv run python tools/check_attestation.py ../apps/wallet/it.log \
  --cert-digest <SHA-256 of the signing certificate>
```

For debug builds the certificate is `~/.android/debug.keystore`
(`keytool -list -v -keystore ~/.android/debug.keystore -storepass android`).

## Logo and icons

`assets/logo/src/make_logo.py` draws the final logo from Figma's "Wallet logo"
page as SVG; `assets/logo/src/render.sh` renders the PNGs. After changing
them, regenerate the launcher icon and splash screen:

```bash
dart run flutter_launcher_icons
dart run flutter_native_splash:create
```

## Layout

```
lib/
  main.dart, app.dart     start-up, theme, router
  config/                 build settings (flavour, backend, audience, QR interval)
  theme/                  colours from the wireframes and the Material theme
  routing/                paths and the go_router setup (Wallet/History/Profile tabs)
  screens/                the wireframe screens (1–11)
  widgets/                shared pieces: field groups, status chips, banners
  keys/                   device key: Keystore channel, encoding rules, signer
  api/                    the issuer backend's wallet API (backend/API.md)
  auth/                   sign-in (PKCE, Custom Tabs), session storage, set-up, sign-in state
  dev/                    sample data, the stage-only screen list and Key check
```

Nothing is backed up by Android (`allowBackup=false`, data extraction rules
exclude everything): credentials only work with this phone's key.
