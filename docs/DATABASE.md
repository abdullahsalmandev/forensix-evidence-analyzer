# Database foundation

ForensiX uses PostgreSQL 16 and the dedicated `forensix` schema. SQLAlchemy mappings qualify
application tables. Connections use UTC and a fixed `pg_catalog, forensix, pg_temp`
search path. PostgreSQL stores timezone-aware values as instants. Alembic stores its
revision in `forensix.alembic_version`.

## PostgreSQL identities

| Database identity | Connect to the application database | Application schema | Data privileges |
| --- | --- | --- | --- |
| Bootstrap administrator (`POSTGRES_USER`) | Yes | Administrative control | Provisioning and authorized database administration. Receives the bootstrap password in `db` and the explicit `provision` command. |
| `forensix_migrator` | Yes | Owner | Owns objects it creates and applies migrations and grants. Receives only the migration password. |
| `forensix_api` | Yes | Usage | Reads and inserts users, sessions, cases, memberships, notes, note revisions, and case activity. Updates selected columns on users, sessions, cases, notes, and membership revocation. Rotates refresh digests and maintains login counters. Appends security audit events using prescribed columns. Can call `nextval` on the case sequence. |
| `forensix_worker` | Yes | Usage | Scoped access to analysis jobs, evidence metadata, indexed results, and worker-only functions. |
| `PUBLIC` | No grant on this database | No grant on `public` or `forensix` | No application table grants. |

The three named identities are independent logins without superuser, role creation,
database creation, replication, bypass-RLS, or role memberships. They lack database
`CREATE` and `TEMPORARY`. The API cannot delete or truncate domain records. It cannot read,
update, delete, or return audit event rows. No runtime container receives bootstrap or
migration credentials. The database has no published port in normal Compose operation.
Run ForensiX on its own PostgreSQL cluster. Provisioning revokes default access to
`public` in the application database and leaves existing objects and rows in place. Review
custom consumers of that schema before upgrading a customized database.
[PostgreSQL schema and search-path guidance](https://www.postgresql.org/docs/16/ddl-schemas.html)

Application roles `ADMINISTRATOR`, `INVESTIGATOR`, and `REVIEWER` are data in `users`.
They do not map to PostgreSQL logins. Case services combine application role and active case membership. Administrative case metadata can be managed under a separate
authorization decision from evidence, notes, and findings. Administrative role alone
confers no access to those contents. API database credentials can read rows across
cases, so the case API applies per-user authorization to every query.

## Entities

```mermaid
erDiagram
    USERS ||--o{ AUTH_SESSIONS : owns
    USERS ||--o{ CASES : creates
    USERS |o--o{ CASES : leads
    CASES ||--o{ CASE_MEMBERS : retains
    USERS ||--o{ CASE_MEMBERS : joins
    USERS ||--o{ CASE_MEMBERS : assigns
    USERS |o--o{ CASE_MEMBERS : revokes
    CASES ||--o{ CASE_NOTES : contains
    USERS ||--o{ CASE_NOTES : authors
    CASE_NOTES ||--o{ CASE_NOTE_REVISIONS : retains
    USERS ||--o{ CASE_NOTE_REVISIONS : edits
    CASES ||--o{ CASE_ACTIVITY_EVENTS : records
    USERS ||--o{ CASE_ACTIVITY_EVENTS : acts
    USERS |o--o{ CASE_ACTIVITY_EVENTS : targeted
    USERS |o--o{ SECURITY_AUDIT_EVENTS : acts
```

Each table has a non-null UUID primary key `id` with a database-generated UUID by default.
Every relationship below is an explicit foreign key with `ON DELETE RESTRICT`. All columns
below are required unless marked nullable. All timestamp columns use `TIMESTAMPTZ`.
Creation, assignment, update at insertion, and event occurrence timestamps default to `now()`.
ORM updates set `updated_at`. Raw updates must set it explicitly.

| Table | Columns |
| --- | --- |
| `users` | `username varchar(64)`, `email varchar(254)`, `display_name varchar(160)`, `password_hash varchar(512)`, `role varchar(16)`, `is_active boolean default true`, `created_at`, `updated_at`, nullable `last_login_at`, nullable `password_changed_at` |
| `auth_sessions` | `user_id → users`, `refresh_token_hash varchar(64)`, `created_at`, `expires_at`, nullable `last_used_at`, nullable `revoked_at`, nullable `revocation_reason varchar(120)` |
| `cases` | `case_number varchar(40)`, `title varchar(240)`, nullable `description text`, `status varchar(16) default OPEN`, `priority varchar(8) default MEDIUM`, `classification varchar(16) default INTERNAL`, `created_by → users`, nullable `lead_investigator_id → users`, `created_at`, `updated_at`, nullable `closed_at`, nullable `archived_at`, `version integer default 1` |
| `case_members` | `case_id → cases`, `user_id → users`, `assigned_by → users`, `assigned_at`, nullable `revoked_at`, nullable `revoked_by → users` |
| `case_notes` | `case_id → cases`, `author_id → users`, `content text`, `created_at`, `updated_at`, `revision integer default 1` |
| `case_note_revisions` | `note_id → case_notes`, `changed_by → users`, `revision integer`, `content text`, `saved_at`, `replaced_at` |
| `case_activity_events` | `case_id → cases`, `actor_id → users`, nullable `target_user_id → users`, `event_type varchar(40)`, nullable `from_status` and `to_status varchar(16)`, nullable `reason varchar(1000)`, `occurred_at` |
| `security_audit_events` | Nullable `actor_id → users`, `event_type varchar(64)`, `outcome varchar(8)`, nullable `target_type varchar(32)`, nullable `target_id UUID`, nullable `request_id UUID`, `details JSONB default {}`, `occurred_at` |

### Constraints and access paths

- **Users.** A username is 3–64 ASCII letters, digits, dots, underscores, or hyphens.
  Email accepts printable ASCII with exactly one separator and a value on either side.
  Unique expression indexes use `lower(username COLLATE "C")` and
  `lower(email COLLATE "C")`. These expressions also support normalized lookups.
  Preserve display casing and trim email and username input at the service boundary.
  Email syntax and ownership verification belong in future services. Username, email, and
  display name are required, and the display name cannot be blank. Database checks enforce
  fixed roles and timestamp ordering. The password hash must have the expected Argon2id PHC
  shape. Future authentication code must generate and verify real hashes and enforce
  parameters. `(role, is_active)` supports account filtering. Prefer account deactivation.
- **Sessions.** The unique digest is 64 lowercase hexadecimal characters. Future services
  must hash a cryptographically random opaque token and store only its SHA-256 digest.
  Expiry follows creation. Last use must be within the session window, and revocation
  must be on or after creation. A revocation reason requires revocation. Indexes cover
  user, expiry, and unrevoked `(user_id, expires_at)`. Check expiry at query time.
  Rotation can insert a new session and revoke the old one in a single transaction.
- **Cases.** The case number is unique and follows `FX-YYYY-NNNN` with at least four
  sequence digits. Read `nextval('forensix.case_number_seq')` for concurrency-safe allocation.
  Format it with the UTC year. The sequence is global, can contain gaps, and does not reset
  annually. A case title must be nonblank. Status is `OPEN`, `UNDER_ANALYSIS`, `UNDER_REVIEW`,
  `CLOSED`, or `ARCHIVED`. Priority is `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`.
  Classification is `INTERNAL`, `CONFIDENTIAL`, or `RESTRICTED`. Close time is required
  for closed and archived cases. Archive time exists only for an archived case and follows
  or equals close time. Indexes cover `(status, created_at)`, chronological listing, and both
  user references. The case service authorizes lifecycle transitions and lead assignment,
  serializes writes, checks the expected case version, and records the actor.
- **Members.** A partial unique index permits one unrevoked record for `(case_id, user_id)`.
  Its reverse `(user_id, case_id)` partial index serves authorized-case lookup. Separate
  full indexes serve case and user history and the assigner and revoker foreign keys.
  Revocation requires a recorded actor and time on or after assignment. A trigger prevents
  changing a revoked membership's revocation fields. Reassignment inserts a new row.
- **Notes.** Content must contain a non-whitespace character. The API role can read or
  insert notes and update only note content, revision, and update time. Author edits preserve
  prior revisions with an authenticated actor. Indexes cover
  `(case_id, created_at)` and author. Each historical revision is unique per note and revision
  number. Case activity is indexed by case, occurrence time, and ID.
- **Security audit.** The original event types in revision 0001 are `LOGIN_SUCCEEDED`, `LOGIN_FAILED`,
  `SESSION_REVOKED`, `USER_CREATED`, `USER_DEACTIVATED`, `ROLE_CHANGED`,
  `AUTHORIZATION_DENIED`, `CASE_ACCESS_GRANTED`, and `CASE_ACCESS_REVOKED`. Outcomes
  are `SUCCESS`, `FAILURE`, and `DENIED`. Revision 0002 adds events listed in
  [Authentication](AUTHENTICATION.md#auditing-and-limits). Target types are `USER`, `AUTH_SESSION`,
  `CASE`, and `CASE_MEMBER`. A target ID requires a type. The target UUID is polymorphic.
  Details accept only an object with known reason codes and fixed old/new role values.
  This excludes arbitrary payloads from metadata. Future writers must select fields from
  trusted context and use a plain insert without `RETURNING`. PostgreSQL supplies the
  event ID and occurrence time. Indexes cover `(event_type, occurred_at)`,
  `(actor_id, occurred_at)`, and `occurred_at`. The table is append-only for the API
  role. Privileged administrators retain administrative control. Cryptographic
  cryptographic custody uses the dedicated custody tables.

## Transactions

Use one SQLAlchemy session per request or unit of work. Application services own
`with session.begin():` boundaries. Repositories add, query, or flush and leave commit
and rollback to their caller. Roll back all business writes when an operation fails.
Session dependency cleanup closes the session and rolls back pending work. Where an audit
record describes a denied or failed operation, record it in a separate explicit transaction
after the failed transaction has rolled back. Allocate case numbers using the sequence
and accept gaps after rollback. Preflight reads are insufficient for uniqueness or
membership under concurrency. Rely on database constraints and handle integrity failures.

## Credentials and operations

`POSTGRES_USER`, `POSTGRES_DB`, and `POSTGRES_PASSWORD` retain their foundation meanings.
Generate missing credentials with the helper below. It writes 256-bit random passwords to
the gitignored, owner-readable `.env` and preserves existing values. The three runtime or
migration passwords are `FORENSIX_API_PASSWORD`, `FORENSIX_WORKER_PASSWORD`, and
`FORENSIX_MIGRATOR_PASSWORD`. SQLAlchemy builds URLs from components, and network
connections require SCRAM authentication. If supplying a custom Compose dotenv password
containing dollar signs or spaces, use Compose's single-quoted literal syntax. For
host-mode use, prefer supplying such values through exported environment variables.
Docker daemon access can reveal container environment variables. Treat it as privileged.

### Fresh installation

From the repository root:

```bash
python3 backend/scripts/init_db_credentials.py
docker compose config --quiet
docker compose up -d --wait db
docker compose run --build --rm provision
docker compose run --rm migrate
docker compose up --build -d --wait
```

### Upgrade a Milestone 01 or 02 volume

Use the same Compose project name and environment file as the existing deployment. If the
original command used `-p` or `--env-file`, repeat those options on every Compose invocation
and supply the original file to the credential helper using `--env-file PATH`. Back up the database and retain the original
`POSTGRES_DB`, `POSTGRES_USER`, and `POSTGRES_PASSWORD` values in the environment. With the
standard root `.env`:

```bash
python3 backend/scripts/init_db_credentials.py --existing
docker compose stop frontend backend worker
docker compose up -d --wait db
docker compose run --build --rm provision
docker compose run --rm migrate
docker compose up --build -d --wait
docker compose run --rm migrate alembic current
curl -fsS http://127.0.0.1:8000/api/v1/health/ready
```

The procedure uses the initialized volume and existing administrator login. The provisioner
creates missing roles and schema, validates credentials and capabilities of existing roles,
and reapplies database/schema access. A mismatched role password or unexpected schema owner
causes a failure. Existing role passwords are preserved. The foundation had an empty Alembic
history. If a legacy `public.alembic_version` table exists, it is preserved. The application
starts its version history in `forensix`.

`provision` and `migrate` are explicit Compose commands. Keep the `ops` profile out of
routine server startup. Provisioning uses the bootstrap administrator for cluster roles
and schema ownership. The migration role applies table DDL, table grants, the sequence and
the membership trigger. Alembic autogeneration is scoped to the application schema. Review
sequence, trigger, and privilege changes manually. API startup performs no DDL.

```bash
docker compose run --rm migrate alembic current
docker compose run --rm migrate alembic check
docker compose run --rm migrate alembic upgrade head --sql
```

Run destructive downgrades only on disposable databases. Downgrading to `base` removes
the managed tables, case-number sequence, and membership trigger function while retaining
the provisioned schema and roles. See [case migration limits](CASE_MANAGEMENT.md#upgrade-and-verification)
for revision `0003`.

## Current limits

Authentication and administrator account management are implemented. Initial account setup
requires an interactive operator command. Case authorization is implemented in the API.
[Case grants and revision 0003](CASE_MANAGEMENT.md#upgrade-and-verification)
[Authentication and revision 0002](AUTHENTICATION.md)
Readiness checks report connectivity. The worker requires the analysis schema at startup. Security audit permissions and
field constraints support future event writers. They do not provide cryptographic custody.

## Milestone 06 upgrade

Revision `0004_custody_evidence` creates the evidence, component, verification, custody
entry, and checkpoint tables. It introduces case-specific evidence numbers and a composite
case/evidence foreign key on custody entries. The API role can select and insert these
records and update only the preservation and integrity columns on evidence. The worker
receives no new database grants. The migrator owns the tables. Update, delete, and truncate
are prohibited to the API role on custody entries and checkpoints.

Back up the existing database and preserved volume before upgrading. Reuse the existing
Compose project and its environment, leaving the database and preserved volumes in place.
From the repository root:

```bash
docker compose stop frontend backend worker
docker compose up -d --wait db
docker compose run --build --rm migrate
docker compose run --rm migrate alembic current
docker compose run --rm migrate alembic check
docker compose run --rm --no-deps backend python -m app.forensic.integrity.checkpoints
docker compose up --build -d --wait
```

Run signing-key initialization once for a new key volume. The downgrade to
`0003_case_management` is supported only if revision 0004 contains no evidence, checkpoints,
or post-import custody events. For an active deployment, use a coordinated backup restore
if rollback is necessary. See [custody migration behavior](CUSTODY.md) and
[evidence reconciliation](EVIDENCE.md#resource-limits-and-failure-recovery).

## Milestone 07 upgrade

Revision `0005_forensic_engine` adds `analysis_jobs`, `indexed_volumes`, and
`indexed_files`. It grants the worker schema usage, narrow evidence reads, queue
updates and result access. Worker-only security-definer functions provide a
job eligibility boolean and scoped custody append with integrity recording.
The worker receives no access to credential or custody tables. Provisioning
preserves the runtime schema usage established by this migration.

Back up PostgreSQL and the preserved storage before upgrading. Keep the existing
Compose project and volumes. Set `FORENSIX_ENABLE_EWF=1` in the deployment environment
before building if decoded E01 analysis is needed.

```bash
docker compose stop frontend backend worker
docker compose up -d --wait db
docker compose run --build --rm migrate
docker compose run --rm migrate alembic current
docker compose run --rm migrate alembic check
docker compose up --build -d --wait
```

Downgrade to `0004_custody_evidence` is supported before an analysis job exists.
Once jobs exist, use the coordinated backup and restore procedure for rollback.
[Core forensic engine](FORENSIC_ENGINE.md)

## Milestone 08 upgrade

Revision `0006_recovery_detection` adds immutable detection-set versions,
indexed known digests and attempt-scoped examination results. It also adds a
nullable metadata sequence to indexed entries. The API can import detection
sets and read results. The worker can read detection sets and append examination
results. Its credential and direct custody grants remain denied.

Back up PostgreSQL, preserved originals and derived storage. Reuse the existing
Compose project, signing key and data volumes.

```bash
docker compose stop frontend backend worker
docker compose up -d --wait db
docker compose run --build --rm migrate
docker compose run --rm migrate alembic current
docker compose run --rm migrate alembic check
docker compose up --build -d --wait
```

Keep `FORENSIX_ENABLE_EWF=1` in the deployment environment when E01 analysis is
required. Downgrade to revision 0005 is supported before any examination jobs
or detection-set versions exist.

## Milestone 09 upgrade

Revision `0007_digital_investigation` adds `investigation_records`, indexed by
case and timestamp and by job, attempt, and category. The API receives SELECT.
The restricted worker can select and insert records. The timeline projects
published data from existing tables and writes no extra rows. Protected history
is scoped by case, evidence, job, and current attempt.

Back up PostgreSQL, preserved evidence and derivatives. Reuse the Compose project,
volumes, and signing key. Keep `FORENSIX_ENABLE_EWF=1` if E01 analysis is required.

```bash
docker compose stop frontend backend worker
docker compose up -d --wait db
docker compose run --build --rm migrate
docker compose run --rm migrate alembic current
docker compose run --rm migrate alembic check
docker compose up --build -d --wait
```

Downgrade to revision 0006 is supported before any artifact extraction or content
search job exists. The migration refuses to discard investigation history.

## Milestone 10 upgrade

Revision `0008_findings_reporting` adds findings, append-only finding revisions,
case-versioned report requests and immutable report outputs. The API can update
finding content and workflow fields and append revisions and report requests.
The worker reads its report request, appends its output, records integrity measurements,
and checks the custody prefix through restricted functions tied to a running report job
and claim token. The worker has no direct custody or identity
table grants or signing-key access.

Back up the database, preserved store, derivatives and custody keys. From the repository
root, reuse the existing Compose project, environment and volumes.

```bash
docker compose stop frontend backend worker
docker compose up -d --wait db
docker compose run --build --rm migrate
docker compose run --rm migrate alembic current
docker compose run --rm migrate alembic check
docker compose up --build -d --wait
```

Expect `0008_findings_reporting (head)` and no new schema upgrade operations. Retain the
existing signing key volume. Downgrade to `0007_digital_investigation` is supported on an
installation with empty findings and report tables. Once history exists, the migration
refuses downgrade. Use a coordinated backup restore for rollback.

## Release 1.0 with existing volumes

A Milestone 10 deployment already uses schema revision `0008_findings_reporting`.
From the repository root, keep the existing Compose project and environment and run
the [existing-volume upgrade commands](#milestone-10-upgrade). Reuse the signing key.
For older databases, complete any applicable historical provisioning steps first.

For a consistent offline backup, stop frontend, backend and worker, then use
`pg_dump -Fc` via the existing database service under an authorized operator role.
Back up the preserved, derived and custody key volumes while those processes are
stopped. Keep the database dump and volume archives together with their checksums,
original PostgreSQL role configuration and access controls. Retain a trusted copy of
the checkpoint public key separately. Restore to a disposable project first and
verify authorized evidence hashes, signed checkpoints and report exports before
using a restored deployment.
