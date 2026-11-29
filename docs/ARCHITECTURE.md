# Architecture

## Runtime

The browser uses a React SPA. Vite proxies local development requests and Nginx serves the built
SPA in Compose, forwarding `/api/v1/` to the FastAPI service. FastAPI is the entry point for
REST requests and owns authorization, case management, intake, and job scheduling. The
worker is a separate process built from the same Python codebase. It processes leased
PostgreSQL jobs and emits a heartbeat. PostgreSQL holds identity and case tables, job state,
and indexed results. PostgreSQL connects to the API and worker over an internal Compose network.

## Application boundaries

- `api/v1` and `schemas` define HTTP contracts and runtime validation.
- `core` owns settings and structured logs. `db` owns engine, metadata, and sessions.
- `services`, `repositories`, and `models` hold use cases, queries, and mappings.
- `security` owns authentication and authorization. Custody is implemented in services and integrity primitives.
- `forensic` holds evidence readers and analysis. `workers` manages execution
  outside request lifetimes. `reporting` renders HTML and PDF from a versioned snapshot captured by the API and verified by the leased worker.
- The frontend keeps rendering, data fetching, runtime response validation, and query state in
  separate modules. The UI folder and class helper follow shadcn/ui conventions.

## Authentication boundary

The API authenticates cookie-based requests against PostgreSQL under the restricted API
identity. JWTs refer to revocable sessions and roles are resolved from current user state.
The frontend keeps protected queries in memory and coordinates refresh between tabs.
[Authentication architecture](AUTHENTICATION.md)

## Frontend workbench

React Router resolves the dashboard, cases, administration, settings, and System Health
inside a shared application shell. The shell owns the scrollable navigation, breadcrumbs,
workspace viewport, status bar, and health query observers. TanStack Query tracks
liveness, readiness, and system information independently. The liveness and readiness
timestamps reflect their respective last verified responses.

`frontend/src/navigation/routes.ts` defines navigation metadata and case module routes.
The case workspace boundary resolves the route identifier through the case detail API
before exposing case navigation or investigation content. Case context is revalidated
on navigation and in the background. The server owns authorization.

Tailwind semantic tokens and native UI primitives define the visual and interaction language.
UI preferences are isolated from query state and stored in the browser. The workspace
clock and health timestamps default to UTC.

## Case authorization and workspace

Case endpoints resolve current sessions, roles, assignments, and lifecycle state.
Administrator metadata and member investigation content have separate response schemas.
The workspace loads authorized context from the route and rechecks it when the case changes.
Case activity and immutable note revisions are stored separately from the security audit log.
[Case management](CASE_MANAGEMENT.md)

## Evidence storage and flow

Compose uses separate named volumes for PostgreSQL, preserved originals, derived artifacts,
and API signing material. The API stages and preserves evidence locally. The worker mounts
originals read-only and can write derivatives. The API mounts derivatives read-only.
Filesystem index provenance is stored with each job. Further derivative publication is
planned for later forensic milestones. [Evidence](EVIDENCE.md) · [Custody](CUSTODY.md)

## Database conventions

The bootstrap administrator provisions the application schema and independent PostgreSQL
logins. Alembic runs under the schema owner. API readiness and worker heartbeat use their
respective restricted identities. The current domain contains users, authentication sessions,
cases, memberships, notes, and security audit events. [Database architecture](DATABASE.md)

Use PostgreSQL UUID primary and foreign keys for domain records. Assign keys at creation,
declare explicit referential actions, and index foreign keys used for joins or filtering. Use
timezone-aware datetimes and PostgreSQL `TIMESTAMPTZ` in UTC. Services own transaction
boundaries and commit only complete use cases. Use one session per request or worker unit of
work. Session dependency cleanup closes and rolls back pending work. Workers use short-lived transactions to claim, report, and finish jobs. Schema changes require reviewed Alembic
revisions with an explicit upgrade procedure.

## Persistent forensic execution

The worker claims PostgreSQL jobs, renews its lease, verifies preservation baselines,
and executes an analyzer against a read-only reader. Result rows are scoped to the job
and become browsable after terminal publication. The API queries authorized results
and serves bounded preview prefixes without opening native parsers in an HTTP request.
[Execution architecture](FORENSIC_ENGINE.md)

Recovery and detection add analyzers to the same persistent worker execution path.
Derived bytes remain on separate storage. Immutable detection inputs and result
metadata live in PostgreSQL. [Recovery](RECOVERY.md) · [Detection](DETECTION.md)

Artifact extraction and bounded content search share the existing leased job processor.
Indexed lookups and the unified timeline run as authorized, paginated database queries.
[Artifacts](ARTIFACTS.md) · [Search](SEARCH.md) · [Timeline](TIMELINE.md)

## Findings and report publication

Findings keep an editable current record and append-only, attributed revisions. Validated
case-scoped links preserve original source identifiers and job attempts. Reports reserve a
case version and capture the requested excerpts and custody prefix inside one transaction.
The existing worker measures preserved evidence and uses a bounded subprocess to render
both artifacts from the same report snapshot. No new service or storage volume is required.
See [Findings](FINDINGS.md) and [Reporting](REPORTING.md).

## Local deployment diagram

[Interactive ForensiX architecture](architecture.html)

The browser enters through the React and Nginx frontend. Nginx routes same-origin
API requests to FastAPI. The API controls case access and custody signing. The Python
worker leases jobs from PostgreSQL, reads the preserved volume read-only, and writes
derived bytes and reports to a separate volume. PostgreSQL and the worker communicate
on the internal data network. The API verifies and serves derivative attachments with
case authorization.
