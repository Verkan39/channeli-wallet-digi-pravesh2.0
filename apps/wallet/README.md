# Channel i Wallet (Flutter, Android)

Holds IIT Roorkee credentials bound to this phone's hardware key and shows them
to Digi Pravesh 2.0 as a QR code. Plan and status: `wallet-milestones.md` in
the assignment docs. Android only (Android 11 / API 30 or newer); iOS is not
built (no Mac), see the milestones doc.

Current state: **W1, app skeleton**. Every wireframe screen exists with sample
data; sign-in, keys, credentials and the real QR arrive in W2–W5.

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

## Checks (also run in CI)

```bash
dart format --output=none --set-exit-if-changed lib test
flutter analyze
flutter test
```

The tests cover the configuration rules, WCAG AA contrast for every text
colour, navigation through all screens, and Android's tap-target, label and
contrast guidelines on each screen.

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
  dev/                    sample data and the stage-only screen list
```

Nothing is backed up by Android (`allowBackup=false`, data extraction rules
exclude everything): credentials only work with this phone's key.
