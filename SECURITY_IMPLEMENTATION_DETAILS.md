# SecureAccess Pro — Security Implementation Details

This document maps the ten security points to how they are actually implemented
in the code (file references in parentheses). Bracketed choices in the original
brief have been resolved to the option this project uses.

---

## 1. JWT Storage

The JWT issued after successful login is stored **client-side in an HttpOnly,
Secure, SameSite=Strict cookie**. This prevents client-side JavaScript from
accessing the token (`document.cookie` never exposes it), mitigating XSS-based
token theft. Because the cookie is sent automatically, a **CSRF double-submit
token** is required on every state-changing request (`X-CSRF-TOKEN`). The
browser login response contains no token at all — desktop/API clients that use
an `Authorization: Bearer` header receive it instead.
*(config.py: `JWT_TOKEN_LOCATION`, `JWT_COOKIE_SAMESITE="Strict"`,
`JWT_COOKIE_CSRF_PROTECT`; routes/auth.py: `set_access_cookies`.)*

## 2. JWT Revocation

Tokens are valid for 15 minutes **and are revocable before expiry**. A
server-side token blocklist is checked on **every request**, so an
administrator can force-logout a user immediately. Continuous verification can
also auto-revoke a live session when its risk turns High, and a password reset
revokes all of that user's active sessions.
*(app.py: `token_in_blocklist_loader`; routes/zerotrust.py: logout/revoke;
risk.py: `revoke_session`.)*

## 3. Rate Limiting Policy

Requests are rate-limited to **30 requests per 60 seconds per IP address** (per
endpoint). Exceeding this threshold returns an **HTTP 429 (Too Many Requests)**
response, protecting login and API endpoints from flooding and brute-force
automation.
*(config.py: `RATE_LIMIT_MAX=30`, `RATE_LIMIT_WINDOW_SECONDS=60`; ratelimit.py.)*

## 4. Account Lockout Policy

An account is locked after **3** consecutive failed login attempts. The lockout
is **time-based, auto-releasing after 15 minutes**, and an administrator can
also **manually unlock the account via the Manage Users screen**. Both
automatic expiry and manual admin override are supported to balance security
with usability.
*(config.py: `MAX_FAILED_ATTEMPTS=3`, `LOCKOUT_MINUTES=15`; models/user.py:
`register_failure`/`is_locked`; routes/admin.py: `/api/users/<id>/unlock`.)*

## 5. TOTP Implementation

Time-based One-Time Passwords (TOTP) are generated and verified using the
**pyotp** library, following the **RFC 6238** standard with a **30-second**
validity window. **Single-use backup/recovery codes are implemented** for
lost-device scenarios: ten codes are issued at enrollment, each usable only
once, and the user can regenerate a fresh set at any time.
*(models/user.py: TOTP; backupcodes.py: bcrypt-hashed single-use codes;
routes/auth.py.)*

## 6. Hash-Chained Log Integrity

Each log entry stores a SHA-256 hash of the previous entry, forming a
tamper-evident chain rooted at a genesis hash. To close the "same database"
weakness, the latest chain hashes are **also anchored to a separate append-only
file outside the database**. If an attacker with full database write access
rewrites the whole chain, the external anchor no longer matches and the
tampering is detected.
*(audit.py: SHA-256 chain; audit_anchor.py: external append-only anchor;
routes/admin.py: `/api/audit/verify`, `/api/audit/anchor-verify`.)*

## 7. Password Reset Flow

Password reset codes sent via email are valid for **10 minutes** and are
single-use — once a code is used to reset a password, it is invalidated and
cannot be replayed. As an added safeguard, a successful reset also revokes every
active session for that account.
*(config.py: `RESET_EXPIRES_MINUTES=10`; routes/auth.py: `reset_password`.)*

## 8. Transport Security

Communication between the client (web dashboard / desktop app) and the Flask
backend is encrypted using **HTTPS/TLS**, so credentials, OTPs and JWT tokens
are never transmitted in plaintext — essential for the Zero Trust guarantees to
hold in practice. The backend also emits security headers (Content-Security-
Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy) and **HSTS**
once the request is served over TLS. A local run uses a self-signed certificate;
production terminates TLS with a CA certificate at the deployment layer.
*(tlscert.py: self-signed cert; app.py/run.py: `ssl_context`, `JWT_COOKIE_SECURE`;
app.py: `security_headers`.)*

## 9. Database Choice (SQLite)

SQLite was chosen for its simplicity and zero-configuration setup, suitable for
a demo-scale, single-node deployment. Its concurrent-write limitation is
mitigated with **WAL journaling, a busy timeout, and per-connection foreign-key
enforcement**. For a production deployment, setting **`DATABASE_URL`** switches
the app to **PostgreSQL** (or MySQL) with no other code change — the recommended
next step (verified running on PostgreSQL 16).
*(app.py: `_sqlite_pragmas`; config.py: `_default_database_uri`.)*

## 10. Anomaly Detection Rules

The real-time anomaly detection engine flags suspicious behaviour using concrete
rule-based thresholds:

- **Brute-force detection:** 5+ failed login attempts from the same IP within a
  **2-minute** window triggers an alert.
- **Privilege probing:** 3+ "access denied" events for restricted resources from
  the same user within **5 minutes** triggers an alert.
- **Lockout spike:** multiple account lockouts from the same IP within a short
  window triggers an alert.

These rules run continuously against the access/login logs and notify the admin
on the Security Alerts screen. Every alert is mapped to its **MITRE ATT&CK**
technique (T1110, T1078, T1105, T1070, T1499).
*(routes/admin.py: `_build_alerts`; mitre.py: ATT&CK mapping; config.py:
`IP_BRUTEFORCE_THRESHOLD=5`, `BRUTEFORCE_WINDOW_MINUTES=2`, `PROBE_THRESHOLD=3`,
`PROBE_WINDOW_MINUTES=5`.)*
