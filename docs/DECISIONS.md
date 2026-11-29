# Architectural decisions

## 001 · Modular monolith with an independent worker

**Accepted.** Keep domain code in one Python project and share configuration, database access,
and future domain services. Run resource-intensive work in a separate worker. Design future
job persistence around PostgreSQL to keep the local deployment small.

## 002 · PostgreSQL metadata and separate file volumes

**Accepted.** Use PostgreSQL 16 for transactions and queryable records. Keep evidence bytes
outside the database. Mount original and derived data separately with least-privilege
access for each process. Use named volumes for portable Compose development.

## 003 · Same-origin local UI

**Accepted.** Expose the UI and API on loopback. Proxy browser API calls through Vite in host
development and Nginx in Compose. Keep an explicit CORS allowlist for direct development
connections. Serve the built SPA with Nginx in Compose.

## 004 · Python 3.12 and opt-in forensic dependencies

**Accepted.** Pin the runtime and development dependencies. Validate optional forensic
packages separately on the target Linux environment and keep them outside the base images.
Enable individual readers and parsers once tests confirm actual behavior on known data.

## 005 · Migration ownership and health semantics

**Accepted.** Run Alembic explicitly from a single operator process. API liveness checks the
HTTP process. Readiness executes a database query, and the worker heartbeat confirms a
recent successful database check. The initial domain revision is applied by the separate migration identity.

## 006 · Frontend workbench and case context

**Accepted.** Use centralized route and navigation definitions with a common workbench shell.
Render a concise availability state for each future case module. Resolve case context
from authorized backend data when available. Store only display preferences in localStorage.
Build on Tailwind tokens and native controls to keep the current frontend stack. Use browser
automation for navigation, layout, keyboard workflows, and health integration.

## 007 · Database identity separation and domain history

**Accepted.** Use the bootstrap login only for PostgreSQL administration and explicit
role provisioning. The migrator owns the dedicated schema. The API receives per-object
grants for upcoming identity and case services. The worker receives connection access
only. Preserve historical relationships with restrictive foreign keys and maintain
revoked memberships as distinct rows. Use a PostgreSQL sequence for case numbers
and insert-only API permissions for security audit events. [Database specification](DATABASE.md)

## 008 · Cookie authentication with server-side sessions

**Accepted.** Issue short-lived HS256 access tokens and opaque rotating refresh tokens.
Retain spent digests until session expiry and revoke the token family on reuse. Check live
user and session state on protected requests. Use signed origin-bound CSRF handling for
browser writes, PostgreSQL-backed throttling, and an interactive bootstrap command.
[Authentication specification](AUTHENTICATION.md)

## 009 · Case authorization and attributed history

**Accepted.** Separate operator metadata from assigned investigation content at the API.
Serialize case and account authorization changes using the same PostgreSQL lock, with
case versions and note revision numbers detecting stale edits. Store case activity and
note revisions under append-only grants separate from security audit access.
[Case management](CASE_MANAGEMENT.md)

## 010 · Evidence publication and custody trust boundaries

Acquisition uses a bounded streamed request, same-volume staging, and a pending database
state. Recovery rechecks acquisition baselines before the API records preservation.
PostgreSQL owns evidence metadata and attributed case chains. The API owns the signing
key on a separate volume, with portable checkpoints for independent retention. The
worker keeps read-only access to preserved bytes and receives no key or additional
database grants. The optional libewf decoder runs in a short-lived resource-limited
helper without database credentials in its environment.

## 011 · PostgreSQL analysis leases and versioned results

Use the existing worker and PostgreSQL for queue state, claim ownership, bounded
batch writes, and terminal publication. Keep each analysis run and source reference
for provenance. A restricted database function integrates attributed worker events
with the existing custody lock. The worker captures bounded preview prefixes
during indexing so API reads avoid a native parser and original-storage access.

## 012 · Examination results and derivative publication

Examination jobs bind to a published filesystem index and immutable detection-set
versions. Results retain attempt identity, source references and content hashes.
The worker publishes bounded files on the derived volume. The API serves authorized
attachments only for the job's publishable attempt and verifies the stored hash.

## 013 · Attempt-scoped investigation records and projected timeline

Store normalized artifact observations and search hits by analysis job and attempt.
Retain raw timestamps and explicit interpretation. Project the timeline from
published forensic records and server job timestamps. Keep historical observations,
uncertain timestamps, and investigation activity in separate views.

## Milestone 10 report snapshots

Reuse the analysis queue, worker, derivative volume and custody chain for report generation.
The API captures configuration, attributed records and checkpoint verification before queuing
because it owns case authorization and custody trust. The worker receives immutable inputs,
rechecks evidence and the covered custody fingerprint and publishes both formats from one
snapshot. This preserves the four-service deployment and keeps credentials and custody signing
keys out of the worker. Analysis and report generation share the existing active evidence
constraint for the job's first in-scope item.

## Final report publication guard

Repeat final-mode source measurement after rendering to reduce the interval between
evidence verification and publication. This adds a second sequential source read for
final reports and preserves the bounded streaming reader. Diagnostic versions continue
to publish their recorded measurement warnings. Keep renderer scratch bounded at 40 MiB
in the worker container to accommodate the capped request and both bounded artifacts.
