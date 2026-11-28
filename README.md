# ForensiX

ForensiX is a local-first digital forensics workbench for authorized investigators.
The workbench provides a dashboard, case-scoped route structure, display preferences, and live API and PostgreSQL status.

## Start with Docker

Use Ubuntu Linux or an equivalent development environment with Docker Engine, the Compose plugin, and access to the Docker daemon. From the repository root:

```bash
cp -n .env.example .env
chmod 600 .env
sed -i "s/^POSTGRES_PASSWORD=$/POSTGRES_PASSWORD=$(openssl rand -hex 32)/" .env
docker compose config --quiet
docker compose up --build
```

| URL | Purpose |
| --- | --- |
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

## Current status

The frontend workbench, versioned status API, PostgreSQL connectivity, Alembic infrastructure,
and idle background worker are implemented. The UI includes persisted sidebar, density, and
timezone preferences. Case and analysis routes display their availability and context requirements. Authentication, cases, evidence ingestion,
custody, job execution, forensic analysis, and reports are future milestones.
Keep real evidence outside this development foundation until case authorization and evidence
preservation controls are implemented. See the [architecture](docs/ARCHITECTURE.md),
[security model](docs/SECURITY.md), [roadmap](docs/ROADMAP.md), and [decisions](docs/DECISIONS.md).
