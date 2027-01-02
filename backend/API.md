# Issuer API

HTTP endpoints of the Channel i Wallet issuer backend. Every endpoint added or
changed is documented here.

- **Base URL:** the server origin, for example `https://issuer.example`.
- **Bodies:** JSON (`Content-Type: application/json`) unless stated otherwise.
- **Wallet authentication:** `Authorization: Bearer ciw_s_…`, the token from
  [`POST /api/auth/token`](#post-apiauthtoken). Missing, unknown, expired, or
  revoked tokens get `401` with `WWW-Authenticate: Bearer realm="wallet"`. A
  session that really existed but has ended also says why (see below), so the
  app can explain it, for example after the wallet moved to another phone.
- **Errors** always have this shape, sometimes with extra fields noted below:

  ```json
  {"error": "invalid_grant", "detail": "The sign-in code is invalid, expired, or already used."}
  ```

  | HTTP | `error` | Meaning |
  |---|---|---|
  | 400 | `invalid_request` | Missing or malformed fields |
  | 401 | `not_authenticated`, `authentication_failed` | No or unknown wallet session |
  | 401 | `session_ended` | The session was revoked or expired; extra fields `reason` and `ended_at` |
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

```json
{"status": "ok", "database": "ok", "redis": "ok", "status_lists": "ok"}
```

`status_lists` is `ok`, `none` (no list exists yet), or `stale` when any
list's newest signature is older than `STATUS_LIST_STALE_AFTER_MINUTES` (120)
or it was never published. The response is `503` when the database or Redis
is `unavailable` or a list is `stale`, well before gates fail closed at 24
hours.

### `GET /status/<id>`

The latest signed Token Status List, at the URI credentials carry in
`status.status_list.uri`. No authentication.

- `200`, `Content-Type: application/statuslist+jwt`, body: the compact JWT.
  `Cache-Control: public, max-age=300` and an `ETag`; send `If-None-Match`
  to get `304` when it is unchanged.
- `404` for an unknown list; `503` with `Retry-After: 60` if the list has
  never been published.

Token: header `{"alg": "ES256", "kid": "<issuer key>", "typ":
"statuslist+jwt"}`, payload `{"iss", "sub": "<this URI>", "iat", "ttl":
86400, "status_list": {"bits": 1, "lst": "<Base64URL zlib bitstring>"}}`,
no `exp`. Bit *i* is byte `i / 8`, position `i % 8` from the least
significant bit; `1` means revoked.

The issuer re-signs every list after each revocation (within about 10
seconds) and at least hourly, so `iat` stays recent; verifiers reject a list
signed more than 24 hours ago. A new list is published as soon as it is
created.

### Ended sessions

```json
{"error": "session_ended", "reason": "device_replaced", "ended_at": "2027-01-02T14:05:00+00:00",
 "detail": "Your wallet was moved to another phone. If this wasn't you, change your Channel i password and contact the admin."}
```

| `reason` | Meaning | What the app does |
|---|---|---|
| `device_replaced` | The wallet moved to another phone | Deletes its credentials and key, shows the message, offers sign-in |
| `device_revoked` | An admin removed this phone | Deletes its credentials and key, offers sign-in |
| `not_eligible` | The person is no longer eligible for any credential | Deletes its credentials |
| `suspended` | An admin suspended the person's wallet | Deletes its credentials (the key stays), says to contact the admin |
| `admin` | An admin ended the session | Offers sign-in |
| `logout` | The user signed out | Offers sign-in |
| `expired` | 30 days passed (`ended_at` is the expiry) | Offers sign-in, then re-links its key |

## Wallet sign-in

Sign-in runs in the **system browser** (not a WebView) with PKCE (RFC 7636,
S256 only). The browser part identifies the person; the app then exchanges a
one-time code for a wallet session.

```
app ──► GET /auth/wallet/start ──► identify the person ──► 302 ciwallet://auth/callback?code=…&state=…
app ──► POST /api/auth/token {code, code_verifier, redirect_uri} ──► {access_token}
```

With `AUTH_PROVIDER=seeded`, the person is chosen on a seeded test page. With
`AUTH_PROVIDER=channeli`, the browser signs in on channeli.in:

```
/auth/wallet/start ──► 302 channeli.in/oauth/authorise/?client_id&response_type=code&redirect_uri&state
channeli.in ──► 302 /auth/channeli/callback?code&state ──► 302 ciwallet://auth/callback?code&state
```

The server is a confidential Channel i client: it exchanges Channel i's code
with its client secret (Channel i does not support PKCE), reads the person's
data, and stores Channel i's tokens encrypted. The app never sees them; its
own PKCE runs between the app and this server as before.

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

### `GET /auth/channeli/callback` (browser, Channel i mode only)

Channel i's redirect URI (register it exactly, for example
`http://localhost:8000/auth/channeli/callback`). Finds the sign-in by its
single-use `state` (kept on the server for 10 minutes, not in a cookie,
because private tabs may not send the cookie back) before touching the code,
exchanges
the code, reads the user data and display picture, and finishes with the same
`302 <redirect_uri>?code=…&state=…` as the seeded page.

A repeated callback for a state that already finished (Authorise submitted
twice, or a reload) gets the same redirect to the app within two minutes,
without exchanging its code; the login code stays single-use.

HTML error pages: `400` for an unknown state (or older than 10 minutes), an expired wallet sign-in, or a Channel i code that was already
used or expired; `403` when the person declined consent
(`error=access_denied`); `503` when Channel i cannot be reached.

A person with no role that earns a credential can still sign in; they simply
get no credentials.

A suspended person is sent back to the app with
`302 <redirect_uri>?error=wallet_suspended&state=…` and no code (seeded and
Channel i modes alike); their Channel i grant is not stored. Channel i's
authorise URL carries `prompt=login`, asking for the password every time.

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
`403 wallet_suspended` when the person was suspended after the code was issued.

### `POST /api/auth/logout`

Wallet session. Revokes the session used for the request (`reason: logout`).
`204`. The phone keeps its device key; after the next sign-in it re-links it.
In Channel i mode the stored Channel i grant is also revoked (at Channel i)
and deleted.

## Device enrolment

A phone enrols one P-256 device key. It proves it holds the private key with
a self-signed `enrol+jwt`, and on Android it adds the Keystore **attestation
chain** proving where the key lives. A person has at most one active device;
a key can be enrolled only once, ever.

**Each session belongs to one phone.** A successful enrol links the key to the
session that sent it, and credential sync and `/api/me` use that phone's
device, never "the person's device". After every sign-in, a phone that already
has a key sends it through enrol again (no attestation needed) to re-link it.

```
POST /api/devices/challenge ──► nonce
Keystore: generate key with attestation challenge = ASCII bytes of nonce,
          requiring user authentication for every use
POST /api/devices/enrol {proof (enrol+jwt), platform, attestation_chain}
```

### Changing phones

The Channel i sign-in is the proof that a person owns the phone they signed in
on, so a new phone can take over the wallet; no admin is needed.

```
new phone: sign in ──► GET /api/me
           other_device set? ──► ask "Move your wallet to this phone?
                                      It will stop working on <platform, date>."
           yes ──► challenge ──► generate key ──► enrol {…, replace_existing: true}
```

In one transaction the server then revokes the old device (`replaced_by` points
to the new one), revokes its credentials (`device_replaced`), ends every other
session of the person (`reason: device_replaced`), and enrols the new key. The
Status List is re-published about 10 seconds later. The old phone learns what
happened from its next request (`401 session_ended`).

Guards: the sign-in must be recent (`DEVICE_REPLACEMENT_FRESH_SIGNIN_MINUTES`,
10), and a person can move at most once per
`DEVICE_REPLACEMENT_COOLDOWN_HOURS` (24). An admin removing a phone does not
start the cooldown.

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
  2–10 certificates. Optional under the `record` policy, and not needed to
  re-link an already enrolled key.
- `replace_existing` (optional, default `false`): move the wallet here if
  another phone is active. Ask the user first.

`201` when enrolled, `200` when this exact key is already this person's active
device (a retry, or re-linking after a new sign-in; nothing else changes):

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
  },
  "replaced_device": null
}
```

`replaced_device` is `{"id", "platform", "registered_at"}` of the phone that
was just replaced, otherwise `null`. `security_level` is `strongbox`, `trusted_environment`, `software`, or
`unknown` (not proven). `app_verified` is `null` when the genuine app's
package and signing-certificate digest are not configured.

Errors:

| HTTP | `error` | Extra fields | When |
|---|---|---|---|
| 400 | `invalid_enrolment_proof` | `reason` | The proof failed; `reason` is one of `malformed`, `unsupported_algorithm`, `wrong_type`, `invalid_key`, `bad_signature`, `wrong_audience`, `wrong_nonce` (no, expired, used, or another session's challenge), `stale_proof` |
| 403 | `attestation_insufficient` | `problems` | `ATTESTATION_POLICY=require_hardware` and the attestation does not prove a hardware-backed, Keystore-generated key from the genuine app, requiring user authentication for every use, on a verified and locked device |
| 403 | `fresh_sign_in_required` | `max_age_minutes` | `replace_existing` with a session older than 10 minutes; sign in again |
| 409 | `device_already_enrolled` | `active_device` | Another phone is active and `replace_existing` was not set; `active_device` is `{"id", "platform", "registered_at"}` |
| 409 | `device_change_too_soon` | `retry_after` | The wallet already moved within the cooldown; `retry_after` is an ISO time |
| 409 | `key_already_registered` | `reason` (`below_attestation_policy`) | This key was enrolled before (by anyone, including a revoked device), or it was enrolled while the policy was `record` and does not meet `require_hardware` (that device and its credentials are then revoked; enrol a new key) |
| 403 | `wallet_suspended` | | The person is suspended |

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

Wallet session linked to an active device (this phone enrolled or re-linked
its key with this session). Rate limit: `credentials_sync`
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
(`no_longer_eligible`). If that leaves them with nothing (for example after
graduating), all their wallet sessions are also revoked. Someone who never
qualified for anything stays signed in with no credentials.

**When Channel i is read** (Channel i mode). Credentials are issued only from
data read within `CHANNELI_DATA_MAX_AGE_HOURS` (24). Sign-in reads it, so the
first sync issues at once. Later syncs use the stored snapshot and never
contact Channel i, unless a credential is about to be issued (in practice, a
renewal): then the server reads Channel i again with the stored refresh token,
saves the new refresh token Channel i returns, and issues from the fresh data.
Changes in Channel i (a new hostel, graduating) therefore take effect at the
next renewal or sign-in. If Channel i refuses the refresh token, nothing is
issued, credentials already held stay valid until they expire, and
`sign_in_required` becomes `true` until the person signs in again.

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
- `sign_in_required`: `true` when renewals need the person to sign in with
  Channel i again (always `false` with seeded data). The wallet shows a calm
  prompt; the credentials in `active` still work until they expire.

Slots are `student`, `residence`, and `facultyStaff:<role>` (a person who is
both FacultyMember and NonTeachingStaff has two Faculty/Staff credentials).

Errors:

| HTTP | `error` | When |
|---|---|---|
| 409 | `device_not_enrolled` | This session has no active device. Extra field `active_device`: the person's active phone (`{"id", "platform", "registered_at"}`) or `null`. If its `id` is this phone's own enrolment, re-link by enrolling the same key; otherwise another phone holds the wallet |
| 503 | `data_source_unavailable` | The person's data could not be read (Channel i unreachable or rate-limited); nothing was changed, try again later |

### `GET /api/me`

Wallet session. The wallet home screen:

```json
{
  "subject": "ciw-demo-aarav",
  "name": "Aarav Sharma",
  "account": "24123001",
  "device": {"id": 7, "status": "active", "…": "as in /api/devices"},
  "other_device": null,
  "sign_in_required": false,
  "credentials": [
    {"slot": "student", "credential_type": "student", "jti": "…",
     "issued_at": "…", "expires_at": "…", "status": "valid"}
  ]
}
```

`name` is the person's full name from the stored data (`null` if unknown).
`account` is what to show as their Channel i account: the Channel i username,
or else the enrolment number (`null` if neither is known). The `subject` is an
internal ID and is not meant for display.
`device` is this phone's active device (the one linked to this session), or
`null`. `other_device` is `{"id", "platform", "registered_at"}` when the
person's active device is a different phone, so a newly signed-in phone can
offer to move the wallet. `sign_in_required` is as in sync, so the app can show
the sign-in prompt when it opens. Each slot shows its newest
credential; `status` is `valid`, `expiring_soon` (within 7 days of expiry),
`expired`, or `revoked`.
