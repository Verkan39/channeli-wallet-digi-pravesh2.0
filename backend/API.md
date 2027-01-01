# Issuer API

HTTP endpoints of the Channel i Wallet issuer backend. Every endpoint added or
changed is documented here.

- **Base URL:** the server origin, for example `https://issuer.example`.
- **Bodies:** JSON (`Content-Type: application/json`) unless stated otherwise.
- **Wallet authentication:** `Authorization: Bearer ciw_s_…`, the token from
  [`POST /api/auth/token`](#post-apiauthtoken). Missing, unknown, expired, or
  revoked tokens get `401` with `WWW-Authenticate: Bearer realm="wallet"`.
- **Errors** always have this shape, sometimes with extra fields noted below:

  ```json
  {"error": "invalid_grant", "detail": "The sign-in code is invalid, expired, or already used."}
  ```

  | HTTP | `error` | Meaning |
  |---|---|---|
  | 400 | `invalid_request` | Missing or malformed fields |
  | 401 | `not_authenticated`, `authentication_failed` | No or bad wallet session |
  | 429 | `throttled` | Rate limit reached; retry later |

## Public

### `GET /.well-known/jwks.json`

The issuer's public signing keys (staged, active, and retiring) for verifying
credentials and Status Lists. Cacheable (`Cache-Control: public,
max-age=300`) with an `ETag`; send `If-None-Match` to get `304`.

```json
{"keys": [{"kty": "EC", "crv": "P-256", "x": "…", "y": "…",
           "kid": "<RFC 7638 thumbprint>", "alg": "ES256", "use": "sig"}]}
```

### `GET /healthz`

`200 {"status": "ok", "database": "ok", "redis": "ok"}`, or `503` with the
failing part marked `"unavailable"`.

## Wallet sign-in

Sign-in runs in the **system browser** (not a WebView) with PKCE (RFC 7636,
S256 only). The browser part identifies the person; the app then exchanges a
one-time code for a wallet session.

```
app ──► GET /auth/wallet/start ──► identify the person ──► 302 ciwallet://auth/callback?code=…&state=…
app ──► POST /api/auth/token {code, code_verifier, redirect_uri} ──► {access_token}
```

With `AUTH_PROVIDER=seeded`, the person is chosen on a seeded test page. The
Omniport OAuth provider will replace only that step.

### `GET /auth/wallet/start` (browser)

| Query parameter | Required | Value |
|---|---|---|
| `code_challenge` | yes | Base64URL SHA-256 of the app's code verifier (43 chars) |
| `code_challenge_method` | yes | `S256` |
| `redirect_uri` | yes | Exactly one of `WALLET_REDIRECT_URIS` (default `ciwallet://auth/callback`) |
| `state` | no | Opaque app value (≤ 512 printable chars), returned unchanged |

Responses: `302` to the provider's sign-in step, or an HTML error page: `400`
for invalid parameters (an unknown `redirect_uri` is **never** redirected
to), `403` when sign-in is disabled on the server.

### `GET, POST /auth/wallet/seeded` (browser, seeded mode only)

A CSRF-protected page listing seeded people with a "seeded test sign-in"
banner. Posting `subject=<user_id>` finishes sign-in with
`302 <redirect_uri>?code=<one-time code>&state=<state>`. Available when
`DEBUG` is on or `ENABLE_SEEDED_LOGIN=True`; otherwise `403`.

The code (`ciw_c_…`) is valid for `LOGIN_CODE_TTL_SECONDS` (60) and can be
used once.

### `POST /api/auth/token`

No authentication. Rate limit: `auth_token` (20/min per IP).

```json
{"code": "ciw_c_…", "code_verifier": "<43-128 chars>", "redirect_uri": "ciwallet://auth/callback"}
```

`200`, with `Cache-Control: no-store`:

```json
{"access_token": "ciw_s_…", "token_type": "Bearer", "expires_in": 2592000,
 "subject": "ciw-demo-aarav"}
```

The session lasts `WALLET_SESSION_DAYS` (30) and is not extended by use; the
app signs in again when it expires. Only the token's SHA-256 is stored.

Errors: `400 invalid_grant` when the code is unknown, expired, already used,
or the verifier or `redirect_uri` does not match. The code is consumed by the
first attempt, so it cannot be retried after a wrong verifier.

### `POST /api/auth/logout`

Wallet session. Revokes the session used for the request. `204`.

## Device enrolment

A phone enrols one P-256 device key. It proves it holds the private key with
a self-signed `enrol+jwt`, and on Android it adds the Keystore **attestation
chain** proving where the key lives. A person has at most one active device;
a key can be enrolled only once, ever.

```
POST /api/devices/challenge ──► nonce
Keystore: generate key with attestation challenge = ASCII bytes of nonce,
          requiring user authentication for every use
POST /api/devices/enrol {proof (enrol+jwt), platform, attestation_chain}
```

### `POST /api/devices/challenge`

Wallet session. Rate limit: `device_challenge` (20/min per person). `200`,
`Cache-Control: no-store`:

```json
{"nonce": "<43-char Base64URL>", "expires_in": 300}
```

The nonce belongs to this session, is valid for
`ENROLMENT_CHALLENGE_TTL_SECONDS` (300), replaces any earlier one, and is used
up by the next enrolment attempt, successful or not.

### `POST /api/devices/enrol`

Wallet session. Rate limit: `device_enrol` (10/min per person).

```json
{
  "proof": "<enrol+jwt>",
  "platform": "android",
  "attestation_chain": ["<leaf cert, base64 DER>", "…", "<root cert>"]
}
```

- `proof`: header `{"typ": "enrol+jwt", "alg": "ES256", "jwk": <public P-256
  key>}`, payload `{"aud": <ISSUER_ID>, "nonce": <challenge>, "iat": <unix
  seconds>}`, signed by that key. `credential_core`'s `EnrolmentProofBuilder`
  builds it. `iat` may differ from server time by up to
  `ENROLMENT_IAT_SKEW_SECONDS` (300).
- `platform`: `android` or `ios`.
- `attestation_chain` (Android): the output of
  `KeyStore.getCertificateChain(alias)`, standard Base64 DER, leaf first,
  2–10 certificates. Optional under the `record` policy.

`201` when enrolled, `200` when this exact key is already this person's active
device (a safe retry):

```json
{
  "id": 7,
  "platform": "android",
  "key_thumbprint": "<RFC 7638 thumbprint>",
  "status": "active",
  "registered_at": "2027-01-01T10:00:00+00:00",
  "revoked_at": null,
  "attestation": {
    "verified": true,
    "security_level": "trusted_environment",
    "user_auth_per_use": true,
    "app_verified": true,
    "problems": []
  }
}
```

`security_level` is `strongbox`, `trusted_environment`, `software`, or
`unknown` (not proven). `app_verified` is `null` when the genuine app's
package and signing-certificate digest are not configured.

Errors:

| HTTP | `error` | Extra fields | When |
|---|---|---|---|
| 400 | `invalid_enrolment_proof` | `reason` | The proof failed; `reason` is one of `malformed`, `unsupported_algorithm`, `wrong_type`, `invalid_key`, `bad_signature`, `wrong_audience`, `wrong_nonce` (no, expired, used, or another session's challenge), `stale_proof` |
| 403 | `attestation_insufficient` | `problems` | `ATTESTATION_POLICY=require_hardware` and the attestation does not prove a hardware-backed, Keystore-generated key from the genuine app, requiring user authentication for every use, on a verified and locked device |
| 409 | `device_already_enrolled` | | Another device is active for this person; it must be revoked first |
| 409 | `key_already_registered` | | This key was enrolled before (by anyone, including a revoked device) |

#### Attestation problems

Recorded on every enrolment and returned in `attestation.problems`. Those
marked **core** mean the attestation itself is not trusted (`verified` is
false); the others describe a weaker key or device.

| Problem | Core | Meaning |
|---|---|---|
| `no_attestation_chain` | ✓ | No chain was sent |
| `ios_not_attested` | ✓ | iOS enrolments are not attested (yet) |
| `chain_unparseable` | ✓ | The chain is not 2–10 Base64 DER certificates |
| `chain_signature_invalid` | ✓ | A certificate is not signed by the next one |
| `untrusted_root` | ✓ | The root key is not a pinned Google attestation root |
| `certificate_expired` | ✓ | An intermediate or root is outside its validity period |
| `certificate_revoked` | ✓ | A certificate is on Google's revocation list |
| `key_mismatch` | ✓ | The attested key is not the key that signed the proof |
| `extension_missing` / `extension_unparseable` | ✓ | No readable KeyDescription extension |
| `challenge_mismatch` | ✓ | The attestation was not made for this enrolment's nonce |
| `unexpected_key_parameters` | ✓ | Not an EC P-256 signing key |
| `revocation_status_unknown` | | Google's revocation list is missing or older than 48 hours |
| `software_only` | | The key is protected by software, not secure hardware |
| `not_generated_in_keystore` | | The key was imported rather than created on the device |
| `auth_not_per_use` | | The key can be used without user authentication every time |
| `boot_not_verified` / `bootloader_unlocked` | | The OS or bootloader may be modified |
| `app_mismatch` | | The key was created by a different or modified app |
| `app_check_not_configured` | | The genuine app's identity is not configured on the server |

Revoking a device (in the admin now, from the user's device page later)
revokes every credential bound to it and ends the owner's wallet sessions.

### `GET /api/devices`

Wallet session. `200 {"devices": [<device>, …]}`, newest first, in the same
shape as the enrol response, including revoked devices.

## Credentials

The wallet gets its credentials by syncing. The backend keeps only their
metadata; the signed SD-JWT exists only in the response and on the wallet.

### `POST /api/credentials/sync`

Wallet session and an active enrolled device. Rate limit: `credentials_sync`
(30/min per person).

```json
{"held": ["<jti of each credential the wallet stores>", "…"]}
```

`held` is optional (up to 50 IDs). When omitted, nothing is treated as lost
and `delete` is empty; when present (even `[]`), a slot whose newest
credential is not in the list is issued again.

For each credential the person currently qualifies for, the backend:

| Situation | Action |
|---|---|
| No usable credential for the slot | issues one |
| The slot's data changed | revokes the old one (`data_changed`) and issues a new one |
| The newest one expires within `CREDENTIAL_RENEWAL_DAYS` (7) | issues a renewal; the old one expires on its own |
| `held` is present and lacks the newest one | issues it again |

Credentials for slots the person no longer qualifies for are revoked
(`no_longer_eligible`). If they qualify for nothing at all (for example after
graduating), all their wallet sessions are also revoked.

`200`, `Cache-Control: no-store`:

```json
{
  "credentials": [
    {"slot": "residence", "credential_type": "residence", "jti": "…",
     "issued_at": "…", "expires_at": "…", "status": "valid",
     "sd_jwt": "<issuer-signed JWT>~<disclosure>~…~"}
  ],
  "delete": ["<held jti that is revoked, replaced, expired, or unknown>"],
  "active": [
    {"slot": "student", "credential_type": "student", "jti": "…",
     "issued_at": "…", "expires_at": "…", "status": "valid"}
  ]
}
```

- `credentials`: newly issued credentials. The wallet checks each with
  `credential_core`'s `IssuedCredentialVerifier` before storing it.
- `delete`: held IDs the wallet should discard.
- `active`: the newest usable credential per slot after this sync.

Slots are `student`, `residence`, and `facultyStaff:<role>` (a person who is
both FacultyMember and NonTeachingStaff has two Faculty/Staff credentials).

Errors:

| HTTP | `error` | When |
|---|---|---|
| 409 | `device_not_enrolled` | The person has no active device; enrol first |
| 503 | `data_source_unavailable` | The person's data could not be read; nothing was changed |

### `GET /api/me`

Wallet session. The wallet home screen:

```json
{
  "subject": "ciw-demo-aarav",
  "device": {"id": 7, "status": "active", "…": "as in /api/devices"},
  "credentials": [
    {"slot": "student", "credential_type": "student", "jti": "…",
     "issued_at": "…", "expires_at": "…", "status": "valid"}
  ]
}
```

`device` is `null` without an active device. Each slot shows its newest
credential; `status` is `valid`, `expiring_soon` (within 7 days of expiry),
`expired`, or `revoked`.
