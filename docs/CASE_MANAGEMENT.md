# Case management

ForensiX uses real case records in PostgreSQL. Case access is resolved on the server
using the current authenticated session, account status, application role, active
assignment and case state. Knowing a case UUID does not establish access.

## Permissions and disclosure

| Operation | Administrator | Assigned Investigator | Assigned Reviewer |
| --- | --- | --- | --- |
| Create a case | Yes, optionally assign an active Investigator as lead | Yes, automatically assigned as lead | No |
| List, search, count, and open cases | Administrative view of all cases | Active assignments only | Active assignments only |
| Read description, notes, revisions, and full case activity | No | Yes | Yes |
| Edit case metadata | Title, priority, and classification in editable states | Title, priority, classification, and description in OPEN or UNDER_ANALYSIS | No |
| List members | Includes revoked assignments | Active members | Active members |
| Assign or revoke members and select lead | Editable states | No | No |
| Create notes and edit own notes | No | Editable states | Editable states |
| Lifecycle | Reopen or archive a closed case | Start analysis and submit for review | Return for analysis and close |

An editable state is OPEN, UNDER_ANALYSIS, or UNDER_REVIEW. Current membership
and account status are required on each content request, including nested note and revision
URLs. An unrelated actor receives 404 for a case or nested object outside their scope.
Case listing and dashboard filters apply access rules in PostgreSQL before searching,
counting or paginating.

The Administrator response excludes the description. The API does not select that field
when building administrator views. Administrator activity omits note events before counting
and also excludes free-text transition reasons. Administrators can supply an initial
description or a reason for an administrative transition. That does not grant continuing
investigation access. The API returns separate metadata and content schemas.

## Lifecycle

```mermaid
stateDiagram-v2
    [*] --> OPEN
    OPEN --> UNDER_ANALYSIS: Assigned Investigator starts analysis
    UNDER_ANALYSIS --> UNDER_REVIEW: Assigned Investigator submits
    UNDER_REVIEW --> UNDER_ANALYSIS: Assigned Reviewer returns with reason
    UNDER_REVIEW --> CLOSED: Assigned Reviewer closes with reason
    CLOSED --> UNDER_ANALYSIS: Administrator reopens with reason
    CLOSED --> ARCHIVED: Administrator archives with reason
    ARCHIVED --> [*]
```

Starting analysis and closing require an active assigned Investigator as lead.
Submission for review also requires an active assigned Reviewer. Returning a case for
analysis is allowed when a lead is missing so a reviewer can route it back for correction.
Closure validates the case-management workflow. Evidence and reports are future modules.
Returning, closing, reopening, and archiving require a meaningful reason of 5–1000
characters. Reopening clears the current closure timestamp. A prior closure remains
in the activity history. Archived cases are terminal.

## Assignments, versions, and notes

Only active Investigator and Reviewer accounts can hold assignments. A lead must be
an active assigned Investigator. Revoking an assignment preserves the previous row
and clears a matching lead. Reassignment inserts a separate row. Role changes, deactivation,
and reactivation revoke any affected unrevoked memberships and clear lead references,
so an account change never restores a previous assignment. This account-security cleanup
also applies to closed and archived cases. The historical assignment remains available
to administrative readers. Roster role labels describe the user's current role.

Case mutation transactions and account administration share an exclusive PostgreSQL
advisory lock. Case reads use the shared form of the same lock and recheck live user and
session state after acquiring it. This keeps authorization and nested reads consistent
with revocation. The lock deliberately serializes these writes for the local workbench.
Metadata, lead and transition requests also carry the case `version` they were edited
against. Stale writes return 409. Case numbers come from the database sequence and can
contain gaps after rollbacks.

Notes use plain text and display it as text in React. An author edits their own note with
the current revision number. A successful edit stores the prior body, revision number,
timestamps and editing actor in an append-only revisions table in the same transaction.
Case activity records the action, actor, timestamp, and applicable status or target
account. Activity never includes note bodies. Security audit entries contain identifiers
and event types only for case mutations. The case activity table is ordinary attributed
history. Cryptographic custody remains a separate future capability.

## API

All paths are under `/api/v1`. Mutations use the existing signed CSRF contract.

| Method and path | Contract |
| --- | --- |
| `GET /cases` | Visible case summaries, filtered by status, priority, classification, or search against case number and title. Supports page, page_size, and allowlisted sort and direction. |
| `POST /cases` | Title, description, priority, classification, and optional lead account. Returns the created case and permitted fields. |
| `GET /cases/{id}` | Authorized metadata or investigation detail, with server-derived capabilities and available transitions. |
| `PATCH /cases/{id}` | Permitted metadata fields and current version. |
| `GET /cases/eligible-members` | Administrator-only paginated lookup of active eligible users with optional search, role, and case scope. |
| `GET /cases/{id}/members`, `POST /cases/{id}/members` | Paginated roster or assignment by user ID. |
| `POST /cases/{id}/members/{membership_id}/revoke` | Revoke the case-specific membership. |
| `PUT /cases/{id}/lead-investigator` | Replace or clear lead with user ID and current version. |
| `POST /cases/{id}/transitions` | Target status, case version, and reason when required. |
| `GET /cases/{id}/notes`, `POST /cases/{id}/notes` | Paginated notes or create a plain-text note. |
| `GET /cases/{id}/notes/{note_id}`, `PATCH /cases/{id}/notes/{note_id}` | Read a note or edit it with a matching revision. |
| `GET /cases/{id}/notes/{note_id}/revisions` | Paginated prior revisions of an authorized note. |
| `GET /cases/{id}/activity` | Paginated activity in the caller's authorized view. |
| `GET /dashboard/summary` | Visible case count, counts by status, and five recent case summaries. |

The frontend derives context from the URL only after the detail API authorizes it. It
revalidates case context on navigation and in the background. Forensic links are scoped
to the active investigation assignment. Those modules display an unavailable state.
Authentication tokens remain in HttpOnly cookies. Case records are kept in memory only.

## Upgrade and verification

Revision `0003_case_management` adds positive case and note version fields and creates
`forensix.case_activity_events` and `forensix.case_note_revisions`. API grants are
SELECT and INSERT for both history tables and column-specific UPDATE for versions and
note edits. The worker and historical security audit read privileges stay as before.

Back up the database before upgrading an existing Milestone 04 deployment. Keep the same
Compose project name, environment file, and volume. Repeat any existing `-p` and
`--env-file` options on each command. From the repository root:

```bash
docker compose stop frontend backend worker
docker compose up -d --wait db
docker compose run --build --rm migrate
docker compose run --rm migrate alembic check
docker compose up --build -d --wait
docker compose run --rm migrate alembic current
curl -fsS http://127.0.0.1:3000/api/v1/health/ready
```

Existing cases and notes begin at version or revision `1`. Historic note revisions and
case activity start tracking at deployment. Downgrading to `0002_authentication` drops both
history tables and the version columns. The previous audit constraint rejects the downgrade
once new case audit event types are present. Restore a pre-upgrade backup for operational rollback.

Use the [disposable PostgreSQL workflow](DEVELOPMENT.md#postgresql-privilege-and-constraint-tests)
to run `pytest -m postgres` against the migrated schema. The live Playwright case workflow
uses a synthetic Administrator in an isolated stack and creates synthetic accounts and case
records. Set the environment as documented in [Authentication](AUTHENTICATION.md#verification)
and run `npm run test:browser` from `frontend/`.

The authorization helper in `backend/app/security/cases.py` is the integration point for
future evidence APIs. Future custody can attach independently to committed case operations
and evidence events. Case metadata contains titles visible to administrators. Use titles
that are appropriate for that operational audience. Application-level policy runs under a
shared restricted database identity and does not provide per-user PostgreSQL row security.

Future case mutations also append a custody event in the domain transaction. Existing
cases start with an explicitly attributed migration snapshot. [Custody](CUSTODY.md)
