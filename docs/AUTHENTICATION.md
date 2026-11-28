# Authentication and user administration

ForensiX authenticates browser users against PostgreSQL. The FastAPI backend validates
sessions and application roles. PostgreSQL privileges govern service identities. Future
case authorization must separately check case membership and permitted actions.

## Setup

A fresh install uses the database provisioning workflow in [Database](DATABASE.md).
The credential helper generates a separate, 256-bit JWT signing key alongside the database
credentials. Its environment file is ignored by Git and written with owner-only access.
The backend receives the signing key. The worker, migrator, and frontend do not receive it.

### Upgrade an existing Milestone 03 deployment

Reuse the same Compose project name, environment file, database, and volume. If you previously
used a custom Compose project name or environment path, repeat those flags on every Compose
command and pass the same path to the credential helper with `--env-file PATH`.

```bash
python3 backend/scripts/init_db_credentials.py --existing
docker compose stop frontend backend worker
docker compose up -d --wait db
docker compose run --build --rm migrate
docker compose run --rm migrate alembic current
docker compose run --rm migrate alembic check
docker compose up --build -d --wait
```

Revision `0002_authentication` adds the mandatory-password flag, refresh history, login
throttling, and audit event types. Existing rows and passwords are retained. If upgrading
from Milestone 01 or 02, use the [existing-volume database provisioning instructions](DATABASE.md#upgrade-a-milestone-01-or-02-volume)
first. Downgrading the authentication revision fails if it would invalidate newer
audit records. Preserve those records and use a reviewed recovery plan for rollback.

### Create the first Administrator

After the stack is healthy:

```bash
docker compose exec backend python -m app.security.init_admin \
  --username LOCAL_USERNAME --email LOCAL_EMAIL --display-name "LOCAL DISPLAY NAME"
```

The command prompts twice for a concealed password. The transaction acquires the same
PostgreSQL advisory lock used for administrator changes, requires an empty users table,
and records `INITIAL_ADMIN_CREATED`. The command runs with the API database identity.
A populated database requires its existing Administrator to create additional administrators
through the Administration page. Keep access to that account before ending the setup session.

## Login and sessions

1. The browser requests `GET /auth/csrf`. The server supplies a host-only nonce cookie
   and returns a signed, expiring CSRF proof. The proof is used in a request header.
2. The browser posts credentials and the proof to `/auth/login`. The server reserves a
   database-backed attempt, then verifies the stored Argon2id hash or a dummy hash.
3. A valid active user gets an access cookie and a refresh cookie. The session row and
   successful audit events are committed together. The response contains the public profile.
4. Protected requests validate the JWT and look up the session and current user. A database
   read on each protected request gives immediate revocation and current role enforcement.
5. On expiry, the browser coordinates one refresh across tabs using Web Locks. It checks
   `/auth/me` again after acquiring the lock. The server locks the user row and replaces
   the refresh digest while preserving the old digest in `refresh_history`. The stable
   session ID represents the entire token family. The original expiry remains fixed.
6. Reuse of a rotated token while the family is active revokes the family and writes audit
   events in the same transaction. Two concurrent requests with one token yield one rotation
   followed by revocation. An ambiguous network failure after rotation can require sign-in
   again. Browser mutations are not automatically replayed. Browsers lacking Web Locks only
   coordinate within one tab and can require reauthentication after concurrent refresh.

JWT access tokens use **HS256** with explicit algorithm, issuer, audience, and claim
validation. Claims include `sub`, `sid`, `jti`, `iat`, `exp`, `iss`, `aud` and
`typ=access`. Default lifetime is **15 minutes**, capped by the session's expiry.
Refresh tokens are opaque 256-bit random values. PostgreSQL stores only SHA-256 digests.
Default maximum session lifetime is **seven days**, with no sliding extension. Expired
history is pruned on login and refresh. Session rows preserve revocation metadata.

### Passwords

`argon2-cffi` creates salted Argon2id PHC strings using **64 MiB**, **3 iterations**, and
**parallelism 2**. Valid older encodings are upgraded on successful sign-in. Two Argon2
operations per API process can run concurrently, limiting the memory committed to hashing
in each process. The local API-container benchmark measured medians of 118 ms to hash
and 112 ms to verify, with five samples per operation. The password policy accepts 15–256 Unicode characters including spaces.
Passwords are verified as entered. A small offline list of common passwords and repeated
single-character strings are rejected. The blocklist is intentionally small and provides
limited coverage of compromised passwords. [OWASP password storage guidance](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)

Administrator-created and reset passwords are temporary. The user must choose a new password
before ordinary protected operations become available. Password changes and resets revoke
existing sessions. Users must sign in again after changing their password.

### Cookies and CSRF

Authentication uses host-only, HttpOnly, `SameSite=Strict` cookies. The default browser
origin is `http://127.0.0.1:3000`, with access scoped to `/api/v1` and refresh scoped to
`/api/v1/auth`. Set `FORENSIX_AUTH_ORIGIN` to the exact origin in use. HTTP is accepted
only for loopback. HTTPS always uses Secure `__Host-` cookies with path `/`.
Compose publishes only to loopback. Serving over HTTPS requires a separately configured
TLS terminator and same-origin routing.

Every auth or user-management mutation requires an exact trusted `Origin` and
`X-CSRF-Token`. The HMAC proof binds the expiry to an HttpOnly nonce cookie, and the
server also rejects cross-site Fetch Metadata. `GET /auth/csrf` rejects foreign
origins when presented and returns a no-store response. Browser credential calls require
same-origin routing. Tokens remain in cookies and protected queries stay in memory.

### Login throttling

Default limits per five minutes are **8 per normalized account**, **40 per direct peer**,
and **60 globally**. Both valid and invalid attempts count. The API reserves the attempt
under a short PostgreSQL transaction lock before doing expensive password work. Bucket
keys are HMAC pseudonyms and expired buckets are removed on subsequent login attempts.
A throttled response includes `Retry-After` and a generic message. Limits survive
process restarts; the proxy address is the common peer for Compose browser traffic.
Forwarded client IPs are ignored. Shared peers can exhaust a shared bucket.
Configuration uses `FORENSIX_AUTH_THROTTLE_SECONDS`, `FORENSIX_AUTH_ACCOUNT_LIMIT`,
`FORENSIX_AUTH_NETWORK_LIMIT`, and `FORENSIX_AUTH_GLOBAL_LIMIT`.

## Endpoints and roles

All paths have prefix `/api/v1`. Mutations require the CSRF contract described above.

| Method and path | Access and purpose |
| --- | --- |
| `GET /auth/csrf` | Same-origin bootstrap for a CSRF proof |
| `POST /auth/login` | Username and password, returns a sanitized profile and cookies |
| `POST /auth/refresh` | Active refresh cookie, returns profile and rotated cookies |
| `POST /auth/logout` | Revokes the cookie-selected session when available, clears cookies |
| `GET /auth/me` | Current profile, including mandatory-password status |
| `POST /auth/change-password` | Current and new password, revokes sessions and clears cookies |
| `POST /auth/logout-all` | Revokes all sessions for the current user and clears cookies |
| `GET /auth/sessions` | Active sessions for the current unrestricted user |
| `DELETE /auth/sessions/{session_id}` | Revokes an unrestricted user's own session |
| `GET /users`, `GET /users/{user_id}` | Administrator list, pagination, filters and detail |
| `POST /users`, `PATCH /users/{user_id}` | Administrator creation and allowed field changes |
| `POST /users/{user_id}/activate`, `POST /users/{user_id}/deactivate` | Administrator account lifecycle |
| `POST /users/{user_id}/reset-password` | Administrator temporary-password reset |

Investigators and Reviewers can sign in, use the workbench shell, and manage their own
password and sessions. Administrators have these permissions plus user administration.
An administrator cannot deactivate, demote, or reset their own account through the
administration endpoints. Serialized administrator writes protect the last active
Administrator under concurrency. Temporary-password sessions can access profile, refresh,
password change and sign-out flows. No user account can be physically deleted via the API.

## Auditing and limits

The restricted API role appends typed security events with request correlation, actor,
target, outcome, and allowlisted metadata. Logged events include initial administration,
login outcomes and throttling, session creation and revocation, reuse detection, sign-outs,
password changes and resets, user creation and edits, activation, deactivation, role changes,
and authorization denial. Success events share the mutation transaction. Failed login and
authorization denial events use explicit commits before an error response.

The deployment is a local development workbench. External identity and MFA are future work. The case service
combines current application role and active membership. [Case permissions](CASE_MANAGEMENT.md#permissions-and-disclosure) The ordinary security audit log is separate from cryptographic
custody. Assume a database administrator can alter database records. The key and cookie
settings are deployment-specific. A signing-key change invalidates access JWTs and CSRF proofs. Refresh sessions remain valid
until revoked or expired.

## Verification

See the [disposable database workflow](DEVELOPMENT.md#postgresql-privilege-and-constraint-tests)
for PostgreSQL-backed authentication and privilege tests. For a live browser suite, set
`FORENSIX_TEST_URL`, `FORENSIX_LIVE_HEALTH=1`, `FORENSIX_TEST_ADMIN_USERNAME`, and
`FORENSIX_TEST_ADMIN_PASSWORD` for a synthetic Administrator in an isolated deployment.
Then run `npm run test:browser` from `frontend/`. The live suite creates and disables a
test account. Use an isolated application instance.
