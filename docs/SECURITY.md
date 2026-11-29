# Security model

## Trust boundaries and threats

Treat every evidence file, filesystem image, metadata field, filename, report value, and
parser output as untrusted. The browser is outside the server authorization boundary.
Threats include malicious files targeting parser bugs, path traversal, resource exhaustion,
cross-case access, alteration of original evidence, forged provenance, and disclosure
through logs, Git, reports, or outbound traffic.

## Current controls

- Compose publishes the frontend and API on IPv4 loopback. PostgreSQL has no published port.
  The worker and database attach only to the internal data network.
- Separate bootstrap, migrator, API, and worker PostgreSQL identities have independent
  credentials. The worker has scoped analysis privileges. The API can append security
  audit events with constrained metadata. It lacks privileges to read, alter, or delete
  those events. The database privilege boundary supports future server-side authorization.
  [Privilege matrix and limitations](DATABASE.md#postgresql-identities)
- API CORS accepts an explicit list of HTTP(S) origins and defaults to an empty allowlist.
  Error responses include a server-generated request ID and a generic message.
- Application logs record UTC timestamps, request methods, status codes, and error types.
  Uvicorn and Nginx access logs are disabled in the provided container configurations.
- The API, frontend, and worker run with non-root users, dropped capabilities, and
  no-new-privileges. The API and worker use read-only container roots and bounded scratch
  space. The worker has CPU, memory, and process limits.
- The worker receives a read-only preserved evidence volume and a distinct writable
  derivatives volume. Git and build context exclusions cover secrets and generated data.
- Public health endpoints expose minimal status. Protected endpoints resolve authentication,
  active sessions, and roles in PostgreSQL. The API enforces an exact origin and a signed CSRF
  proof on privileged mutations. [Authentication controls](AUTHENTICATION.md)
- The frontend persists only sidebar, density, and timezone preferences. URLs are routing
  input and do not establish case access. System status reads the existing public endpoints.

## Case access boundary

Case queries filter by active membership before counting or paginating. Administrators
receive operational metadata. Investigation descriptions, notes and revision history
require an active Investigator or Reviewer assignment. Unauthorized nested IDs are
rejected at the case boundary. [Permission matrix](CASE_MANAGEMENT.md#permissions-and-disclosure)

## Evidence invariants

- Preserve originals byte for byte. Analyzers use read-only readers. Never execute evidence.
- Use SHA-256 as the primary integrity digest. Calculate MD5 for forensic interoperability.
- Use server-generated storage identifiers and path containment. Reject traversal and unsafe
  links. Keep derivatives separate and trace every result to source evidence and its location.
- Enforce case-level authorization on the server before access, processing, or export.
- Keep custody events append-only and hash-chained. Use Ed25519-signed checkpoints and
  retain a trusted public key separately.
- Control parser privileges, resources, filesystem access, and outbound access. Keep evidence
  contents local and keep credentials and investigation details out of general logs.
- Report unavailable features and incomplete analysis explicitly. Never fabricate forensic
  results. Validate claims against known-ground-truth fixtures before enabling a capability.

## Milestone 06 controls

Custody entries and checkpoint history are append-only to runtime identities. The
case-specific chain and signed export provide verification against independently
retained trust anchors. The API-only Ed25519 key is stored outside PostgreSQL.
Preserved originals are referenced using generated UUIDs, streamed with byte limits,
and rechecked before publication. Explicit pending states cover interrupted intake.
Nested evidence and checkpoint IDs are scoped to the authorized case. A recorded
integrity failure blocks future analysis even after a later matching observation. See
[Custody](CUSTODY.md) and [Evidence](EVIDENCE.md) for verification limits and trust assumptions.

The optional libewf helper shares the API user's filesystem permissions. Its process
boundary limits decoded bytes, memory, CPU time, and wall time. Keep evidence-host and
signing-key storage access restricted to trusted operators.

## Forensic worker

The worker role sees only queue data, preserved component metadata, bounded index
results, and the outcomes of scoped custody functions. Its preserved volume is
read-only and its service has no signing volume. Secured eligibility checks
re-evaluate case state and investigator access during processing and before
publication. Preview responses require case-scoped IDs and contain bounded
derived bytes. [Integrity and custody](FORENSIC_ENGINE.md#integrity-and-custody)

## Examination and exports

Case-authorized attachment exports use a fixed generated name and recheck the
published derivative SHA-256. The API mounts derivatives read-only. The worker
writes those bytes under generated directories and never writes preserved sources.
Shared detection versions are administrator-controlled. YARA disables external
includes and imports and persists bounded offsets and metadata.

## Digital investigation

Browser SQLite queries run on a bounded in-memory working copy with trusted schemas
disabled. Browser URLs, GPS and registry values are rendered as text. The worker
makes no network requests from extracted artifacts. Regex matching has a per-file
timeout and scan budget. Artifact and search outputs are available only from
published, case-authorized attempts. Offline registry extraction uses allowlisted
paths and fields. See [Artifacts](ARTIFACTS.md) and [Search](SEARCH.md).

## Findings and reports

Finding references are resolved server-side against case and published result records.
Revision writes and custody entries share a transaction. Report generation snapshots an
authorized case and rechecks acquisition baselines and the covered custody prefix before a
verified publication. The local template escapes all supplied text. A bounded renderer
blocks file and network fetching. Reports use the existing read-only API derivative mount,
with case authorization, CSRF and byte verification on each export. See [Findings](FINDINGS.md)
and [Reporting](REPORTING.md).

## Release review

The final-report worker repeats evidence measurement after rendering, then checks
current case eligibility and custody coverage before publishing. A failed derivative
write prevents the report version from becoming downloadable and removes the incomplete
output pair where storage remains accessible. The worker's bounded scratch space
accounts for the snapshot and both formats.

The deployment retains local-only data access, CSRF-protected mutations and role checks.
The default development API documentation loads Swagger UI assets externally when a user
opens it. The local OpenAPI JSON and the workbench remain available without those assets.
The [validation record](VALIDATION.md) covers the exercised controls and advisory checks.
