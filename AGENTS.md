# ForensiX agent instructions

ForensiX is a local-first university digital forensics workbench for authorized investigators.
Work at the repository root on `main`. Preserve the configured remote, existing changes, and
review workflow. Commit or push only when requested.

## Architecture and code

- Preserve the modular monolith and four Compose services (React frontend, FastAPI backend,
  Python worker, and PostgreSQL). Record and justify architectural changes in
  `docs/DECISIONS.md`.
- Use Python 3.12, FastAPI, Pydantic v2 and Settings, SQLAlchemy 2.x, Psycopg, and Alembic.
  Use React, TypeScript strict mode, Vite, Tailwind, React Router, TanStack Query, and
  Lucide with shadcn/ui-compatible primitives.
- Keep APIs in `backend/app/api/v1`, schemas in `schemas`, use cases in `services`, data
  access in `repositories`, and forensic work in `forensic` and `workers`. Use the frontend
  layout, page, service, hook, and UI folders for their stated purposes.
- Keep code typed and focused. Run Ruff, pytest, ESLint, TypeScript, frontend tests, and
  the production build. Cover regressions at normal entry points. Use ground-truth fixtures
  for future forensic tests and report the actual tests executed.
- Keep transitive dependencies reproducible through requirements pins and the npm lockfile.
  Verify new native dependencies through isolated import and behavior tests on target Linux.
  Keep optional dependencies outside base runtime images until used by an implemented feature.

## Data and API contracts

- Version REST endpoints under `/api/v1`. Define request and response schemas. Use the
  `error.code`, `error.message`, and `error.request_id` envelope for API errors and
  propagate the server correlation ID via `X-Request-ID`. Return generic public errors
  and log event types without sensitive details.
- Keep authentication tokens in HttpOnly cookies. Use the centralized session and role
  dependencies and enforce the signed CSRF contract on cookie-authenticated mutations.
- Reuse the centralized case authorization guard for case-scoped services. Keep administrator
  metadata separate from investigation content and scope every nested identifier to its case.
- Enforce authorization in backend use cases. Keep identifiers and transaction boundaries
  explicit. Use UUIDs for domain IDs, declared foreign keys, and timezone-aware UTC timestamps.
  Scope sessions to a request or worker unit of work. Services control commits.
- Use Alembic for schema changes. Review generated SQL, check upgrade and supported
  downgrade paths, and document operational steps. Avoid application-driven schema creation.
  Preserve independent bootstrap, migration, API, and worker PostgreSQL identities.
  Add runtime grants explicitly in migrations and test effective privileges on disposable
  PostgreSQL databases. Keep worker access to identity tables denied. [Database conventions](docs/DATABASE.md)

## Evidence preservation

- Treat evidence as untrusted. Never execute it, modify originals, or transmit contents
  externally. Read originals with controlled privileges and resource limits. Derivatives
  belong on separate storage. Retain source provenance for every result.
- Use SHA-256 for integrity and MD5 for compatibility. Use system-generated storage
  identifiers and verify path containment. Keep custody append-only and hash-chained
  when implemented. Maintain signed checkpoint verification when that capability is added.
- Keep secrets, raw data, generated results, and derived files out of Git, build contexts,
  general logs, and public responses.
- Use actual analysis and test ground truth to validate claims. Expose unsupported formats
  and unavailable functionality explicitly. Never fabricate results or substitute mocked
  analysis for an actual dependency. Limit test doubles to tests.
- Stay within the requested milestone. Update architecture, development, security, roadmap,
  and decision records when a change affects them. Record validation gaps and exact failures.
