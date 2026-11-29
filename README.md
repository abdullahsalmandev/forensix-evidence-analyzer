# ForensiX 1.0.0

ForensiX is a local-first digital forensics workbench for authorized investigators.
An academic prototype for preserving evidence, examining supported forensic sources and documenting attributed findings and reports.

## Start with Docker

Use Ubuntu Linux or an equivalent development environment with Docker Engine, the Compose plugin, and access to the Docker daemon. From the repository root:

```bash
python3 backend/scripts/init_db_credentials.py
docker compose config --quiet
docker compose up -d --wait db
docker compose run --build --rm provision
docker compose run --rm migrate
docker compose run --rm --no-deps backend python -m app.forensic.integrity.checkpoints
docker compose up --build -d --wait
```

Create the first Administrator interactively after starting the stack. Open the login page
after setup.

```bash
docker compose exec backend python -m app.security.init_admin \
  --username LOCAL_USERNAME --email LOCAL_EMAIL --display-name "Local administrator"
```

[Authentication setup](docs/AUTHENTICATION.md#setup)

Existing Milestone 01 and 02 volumes use an in-place provisioning and migration procedure.
[Existing-volume upgrade instructions](docs/DATABASE.md#upgrade-a-milestone-01-or-02-volume)

Existing Milestone 05 deployments can upgrade in place.
[Custody and evidence upgrade instructions](docs/DATABASE.md#milestone-06-upgrade)

| URL | Purpose |
| --- | --- |
| http://127.0.0.1:3000/login | Sign in |
| http://127.0.0.1:3000/dashboard | ForensiX dashboard |
| http://127.0.0.1:3000/system | Live System Health |
| http://127.0.0.1:8000/docs | API documentation |
| http://127.0.0.1:8000/openapi.json | OpenAPI schema |
| http://127.0.0.1:8000/api/v1/health | API liveness |
| http://127.0.0.1:8000/api/v1/health/ready | PostgreSQL readiness |
| http://127.0.0.1:8000/api/v1/system/info | Application identity |

Run `docker compose ps` to inspect service health. Run `docker compose down` to stop the stack and retain data volumes.

## Local development and tests

Use Python 3.12, Node.js 22.13+ within major version 22, npm, and a reachable PostgreSQL 16 instance for host-mode development. [Development guide](docs/DEVELOPMENT.md)

```bash
python3.12 -m venv .venv
.venv/bin/pip install -r backend/requirements-dev.txt
(cd backend && ../.venv/bin/ruff check . && ../.venv/bin/pytest)
(cd frontend && npm ci && npm run typecheck && npm run lint && npm test && npm run build)
(cd frontend && npx playwright install chromium && npm run test:browser)
```

[Case management and Milestone 04 upgrade](docs/CASE_MANAGEMENT.md)

## Current status

The workbench includes live API and PostgreSQL status, authentication, session management,
user administration, and case management. Signed-in users see cases and dashboard counts
within their authorized scope. The case workspace includes assignments, lifecycle actions,
notes with revision history, and attributed activity. Sidebar, density, and timezone
preferences persist locally. The Evidence and Chain of Custody workspaces support preserved
uploads, baseline re-verification, case custody checks, and signed checkpoint export.
The worker runs persistent filesystem analysis jobs. File Explorer provides partition and
filesystem browsing, metadata and bounded previews. Recovery and detection cover deleted files,
FAT32 carving, file signatures, known hashes, and YARA. Artifacts, indexed lookup, text
search, and timeline views support digital investigation. Findings retain source references and attributed reviewer assessments. Reports generate
versioned HTML and PDF with evidence and custody verification.
[Evidence](docs/EVIDENCE.md) · [Custody](docs/CUSTODY.md) · [Forensic engine](docs/FORENSIC_ENGINE.md) · [Architecture](docs/ARCHITECTURE.md) ·
[Security](docs/SECURITY.md) · [Roadmap](docs/ROADMAP.md) · [Decisions](docs/DECISIONS.md)

[Findings](docs/FINDINGS.md) · [Reporting](docs/REPORTING.md) · [Existing-volume upgrade](docs/DATABASE.md#milestone-10-upgrade)

[Operation Silent Transfer](docs/DEMO_GUIDE.md) · [Validation](docs/VALIDATION.md) · [Capability limits](docs/LIMITATIONS.md) · [Release checklist](docs/FINALIZATION.md) · [Changelog](CHANGELOG.md)
