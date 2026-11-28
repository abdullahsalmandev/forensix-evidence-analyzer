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
  credentials. The worker has no application schema access. The API can append security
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

## Evidence invariants for future work

- Preserve originals byte for byte. Analyzers use read-only readers. Never execute evidence.
- Use SHA-256 as the primary integrity digest. Calculate MD5 for forensic interoperability.
- Use server-generated storage identifiers and path containment. Reject traversal and unsafe
  links. Keep derivatives separate and trace every result to source evidence and its location.
- Enforce case-level authorization on the server before access, processing, or export.
- Keep custody events append-only and hash-chained. Add Ed25519-signed checkpoints and key
  management with a verification procedure.
- Control parser privileges, resources, filesystem access, and outbound access. Keep evidence
  contents local and keep credentials and investigation details out of general logs.
- Report unavailable features and incomplete analysis explicitly. Never fabricate forensic
  results. Validate claims against known-ground-truth fixtures before enabling a capability.
