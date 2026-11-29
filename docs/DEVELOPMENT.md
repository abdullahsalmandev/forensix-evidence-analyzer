# Development

## Compose workflow

Follow the [fresh or existing-volume database procedure](DATABASE.md#credentials-and-operations)
before starting the runtime services.

```bash
docker compose config --quiet
docker compose up --build --detach --wait
docker compose ps
docker compose run --rm migrate alembic current
docker compose run --rm migrate alembic check
curl -fsS http://127.0.0.1:8000/api/v1/health/ready
curl -fsS http://127.0.0.1:3000/api/v1/health/ready
docker compose logs backend worker
docker compose down
```

Review new migrations and explicitly apply upgrades through the migration service. Import new
models through `app/models/__init__.py` so Alembic can see them. Run
`alembic revision --autogenerate -m "describe change"` in the host development environment.
PostgreSQL initializes its bootstrap user and database only on first use of a fresh volume.
The operator provisioning command also works against existing volumes with the same credentials.

## Host-mode workflow

Provision a dedicated PostgreSQL 16 cluster with SCRAM authentication and a bootstrap administrator. Set
`POSTGRES_HOST` and `POSTGRES_PORT` in the ignored root `.env` if the database uses a
different address than `127.0.0.1:5432`. Compose keeps its database port private.
Initialize the distinct credentials as documented in [Database foundation](DATABASE.md). Install
dependencies from the repository root:

```bash
python3.12 -m venv .venv
.venv/bin/pip install -r backend/requirements-dev.txt
(cd frontend && npm ci)
```

Prepare the host database before launching the runtime processes:

```bash
(cd backend && ../.venv/bin/python -m app.db.provision && ../.venv/bin/alembic upgrade head)
```

Run the API, frontend, and optional worker in separate terminals opened at the repository root:

```bash
(cd backend && ../.venv/bin/uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8000 --no-access-log --no-proxy-headers)
(cd frontend && npm run dev)
(cd backend && ../.venv/bin/python -m app.workers.main)
```

The Vite proxy defaults to `http://127.0.0.1:8000`. Override `FORENSIX_API_PROXY_TARGET`
in `frontend/.env.local` for an alternate local backend. For direct browser connections set
`VITE_API_BASE_URL` to a URL ending in `/api/v1` in the frontend environment before building,
and add the frontend origin to the backend CORS list. Frontend variables prefixed with
`VITE_` are public. FastAPI's default Swagger UI uses CDN assets. The OpenAPI JSON is served
locally and works offline.

```bash
(cd backend && ../.venv/bin/ruff check . && ../.venv/bin/pytest)
(cd frontend && npm run typecheck && npm run lint && npm test && npm run build)
```

Liveness can stay green during database failure. Inspect the readiness status and
`database_unavailable` events if it returns HTTP 503. Check whether PostgreSQL is listening,
its database matches the deployment, and the API credential matches the provisioned role. A local port conflict can be diagnosed by checking listeners on 3000 and 8000.

## Forensic dependency compatibility

Validated in a separate virtual environment on Ubuntu 24.04.5 LTS (amd64) with Python 3.12.3.
All packages installed and all nine import checks passed. The pinned packages are optional
and excluded from application images. Import checks establish loadability on this host.
Verifying format support requires known-ground-truth fixtures and reader-specific tests.

| Library | Imported module | Installed version | Import |
| --- | --- | --- | --- |
| pytsk3 | `pytsk3` | 20260715 | OK |
| libewf-python | `pyewf` | 20260924 | OK |
| python-magic | `magic` | 0.4.27 | OK |
| yara-python | `yara` | 4.5.4 | OK |
| python-registry | `Registry.Registry` | 1.3.1 | OK |
| ExifRead | `exifread` | 3.5.1 | OK |
| cryptography | `cryptography` | 50.0.2 | OK |
| Jinja2 | `jinja2` | 3.1.6 | OK |
| WeasyPrint | `weasyprint` | 70.0 | OK |

For a fresh Ubuntu host, install `libmagic1t64`, `libpango-1.0-0`, `libpangoft2-1.0-0`,
`libharfbuzz0b`, and `libharfbuzz-subset0` via apt as needed. A fallback for incompatible
libewf wheels is Ubuntu's `python3-libewf` package with the matching system Python.
See [Ubuntu's libewf bindings package](https://packages.ubuntu.com/noble/amd64/python/python3-libewf)
and [WeasyPrint's Linux installation guide](https://doc.courtbouillon.org/weasyprint/latest/first_steps.html).

```bash
python3.12 -m venv .venv-forensic
.venv-forensic/bin/pip install -r backend/requirements-forensic.txt
.venv-forensic/bin/python backend/scripts/check_forensic_dependencies.py
```

The checker prints the import outcome and available version for each package and exits
nonzero for any failure. The first sandboxed PyPI attempt reported `[Errno -2] Name or
service not known`. Retrying with network access resolved installation.

## Foundation verification

Validation used Ubuntu 24.04.5, Python 3.12.3, Node.js 22, Docker Engine 29.9.2, and
Docker Compose 5.7.0. The isolated Compose smoke test built the images, started all four
services, and ran Alembic against real PostgreSQL. It confirmed worker shutdown on SIGTERM
and the worker's read-only preserved mount and writable derivatives mount. Headless Chrome
checked live API and database status, the application version, loading and HTTP error
states, and an actual database outage. The Vite development proxy also returned live readiness.

## Authentication development

Use the frontend's same-origin API proxy for cookie authentication and configure
`FORENSIX_AUTH_ORIGIN` for the exact frontend URL. The backend requires the generated
`FORENSIX_AUTH_SIGNING_SECRET`. Run first-administrator initialization on a fresh database
before testing the signed-in UI. [Setup and browser validation](AUTHENTICATION.md)

## Frontend workbench

`/` redirects to `/dashboard`. Global routes include `/cases`, `/administration`,
`/settings`, and `/system`. The case workspace is `/cases/:caseId` and has these subroutes:

| Purpose | Subroutes |
| --- | --- |
| Evidence and files | `evidence`, `files`, `deleted-files`, `carving` |
| Analysis | `signatures`, `hashes`, `yara`, `artifacts`, `timeline`, `search`, `findings` |
| Accountability | `custody`, `reports` |

Future modules return an availability screen with their purpose and required case context.
Arbitrary case URLs never establish context. Unknown routes render the SPA's not-found view.
See the [frontend component conventions](../frontend/src/README.md).

The shell polls the existing public health endpoints while visible. System Health also
supports a manual refresh. Each check retains its last successful timestamp for the current
session. Dashboard counts remain unavailable until a supported backend can supply them.
Worker health is outside the current frontend status API.

For browser tests, use Playwright's Chromium, or set `FORENSIX_CHROME_PATH` to a compatible
local Chrome binary. The default test run starts an isolated Vite server and uses test-only
health responses for reproducible loading and failure coverage.

```bash
cd frontend
npm ci
npm run typecheck
npm run lint
npm test
npm run build
npx playwright install chromium
npm run test:browser
```

To test the production frontend against a running Compose deployment:

```bash
cd frontend
FORENSIX_TEST_URL=http://127.0.0.1:3000 FORENSIX_LIVE_HEALTH=1 npm run test:browser
```

Set `FORENSIX_SCREENSHOT_DIR` to capture the live dashboard, System Health, Cases, File
Explorer availability screen, and Settings during the browser suite.

Milestone 02 browser validation covered 1920, 1440, 1280, 820, and 390 pixel widths.
The production smoke test used spare loopback ports 3300 (frontend) and 8300 (API) because
port 8000 was occupied on the development host. The checked-in Compose configuration
retains its normal ports. Stopping the isolated PostgreSQL service left API liveness healthy,
preserved the previous readiness timestamp, and the page recovered through polling.

## Case workflow verification

Use an isolated PostgreSQL volume for case privilege and concurrency tests. The browser
case spec requires synthetic accounts and the live test configuration from
[Authentication](AUTHENTICATION.md#verification). [Case upgrade and test guide](CASE_MANAGEMENT.md#upgrade-and-verification)

## PostgreSQL privilege and constraint tests

Unit tests run without a database. To opt into the real PostgreSQL suite, use a new
Compose project and an explicitly named disposable database ending in `_test`.
The following commands use an isolated test network and loopback-only port 55436.
Run from the repository root with the backend virtual environment installed.

```bash
test_dir=$(mktemp -d)
printf 'POSTGRES_DB=forensix_integration_test\n' > "$test_dir/test.env"
python3 backend/scripts/init_db_credentials.py --env-file "$test_dir/test.env"
cat > "$test_dir/compose.test.yml" <<'YAML'
services:
  db:
    ports:
      - "127.0.0.1:55436:5432"
    networks: [data, test-access]
networks:
  test-access:
YAML
test_suffix=$(printf %s "${test_dir##*.}" | tr '[:upper:]' '[:lower:]')
test_project="forensix-dbtest-$test_suffix"
test_compose=(docker compose --env-file "$test_dir/test.env" -p "$test_project"
              -f docker-compose.yml -f "$test_dir/compose.test.yml")
"${test_compose[@]}" up -d --wait db
"${test_compose[@]}" run --build --rm provision
"${test_compose[@]}" run --rm migrate
(
  set -a
  source "$test_dir/test.env"
  set +a
  export POSTGRES_HOST=127.0.0.1 POSTGRES_PORT=55436
  export FORENSIX_TEST_DATABASE=forensix_integration_test
  cd backend
  ../.venv/bin/alembic check
  ../.venv/bin/pytest -m postgres
)
"${test_compose[@]}" down
```

For a downgrade/re-upgrade smoke test, use a disposable database before running `pytest`
or any other case writers. Milestone 05 security audit records can prevent downgrade to the
older constraint. Run these commands after the initial migration and before the tests:

```bash
"${test_compose[@]}" run --rm migrate alembic downgrade base
"${test_compose[@]}" run --rm migrate
"${test_compose[@]}" run --rm migrate alembic check
```

## Custody and evidence verification

Run `pytest tests/test_custody_evidence.py` against a disposable `*_test` database to
exercise the authenticated endpoints and actual restricted PostgreSQL identities. To
test the history migration, seed a synthetic case and activity row at revision 0003
before upgrading. For libewf behavior testing, use the small reference fixture and
configuration in [Evidence](EVIDENCE.md#reference-validation). The live Playwright
case suite includes intake, manual verification, and signed checkpoint export and
verification. Use the isolated administrator variables documented for the authentication
suite. Existing database and evidence volumes are outside this test workflow.

Milestone 06 validation on Linux passed 102 pytest tests, 10 frontend unit tests, and
24 Chromium tests against an isolated four-service Compose deployment. Ruff, ESLint,
TypeScript, the production build, and Alembic drift checks passed. A synthetic
64 MiB upload used HTTP chunked transfer through Nginx and matched both streaming
baselines during preservation and re-verification. The single-file and four-segment
E01 fixtures matched their expected decoded hashes. Docker reproduced the segmented
reference digest and kept signing material out of the worker. Migration tests covered
a preexisting case, the supported downgrade, and refusal once protected records exist.
Format validation covers the documented fixtures and Linux build.
The exported browser checkpoint also verified offline with the public key retrieved
independently from the API container. The largest end-to-end upload tested was 64 MiB.
The backend run emitted one Pydantic `UnsupportedFieldAttributeWarning` about the
`page` alias during the case concurrency test.

## Milestone 07 fixtures

Set `FORENSIX_ENGINE_FIXTURES` to a directory of synthetic files for the PostgreSQL
engine tests. Generate `ext4.raw` at 16 MiB with `mkfs.ext4` and `debugfs`, adding
`reference.txt` with bytes `ForensiX reference contents\n` and creating then unlinking
`removed.txt`. For `partitioned.raw`, copy that image into an MBR Linux partition
at 512-byte sector 2048 with length 32768 sectors. Generate `ntfs.raw` at 8 MiB with
`mkfs.ntfs` and `ntfscp`, and `fat32.raw` at 40 MiB with `mkfs.fat -F 32` and
`mcopy`, adding the same reference file to each. Format `exfat.raw` at 16 MiB
using `mkfs.exfat`. Keep these images outside Git. The optional E01 fixture
environment variables are documented in [Evidence](EVIDENCE.md#reference-validation).
Run backend integration tests with the pinned libraries in `requirements-analysis.txt`
and `requirements-ewf.txt` installed.

For a segmented filesystem test, copy the synthetic ext4 image, add 1,600,000 bytes
from a deterministic pseudorandom generator as `padding.bin` through `debugfs`,
then use `ewfacquirestream -q -c fast -f encase6 -S 1048576 -t reference` to write
the set. Compare the ingested decoded SHA-256 with a fresh hash of the source RAW,
then check the indexed `reference.txt` through the preview API.

Milestone 07 regression passed 113 pytest tests, 10 frontend unit tests, and 25
Chromium tests against a separate four-service Compose deployment. Ruff, ESLint,
TypeScript, the production build, and Alembic drift checks passed. Migration
validation included upgrading from revision 0004, downgrading before any job
history existed, and refusal after job creation. The worker's actual preserved
mount was read-only. Effective worker grants denied identity reads and direct
custody insertion. See the engine compatibility matrix for format coverage and gaps.

## Milestone 08 fixtures and validation

Set `FORENSIX_RECOVERY_FIXTURES` to the synthetic FAT32 fixture directory described
in [Recovery](RECOVERY.md), containing `recovery.raw`, `removed.txt`, `reference.png`
and a decimal `carved-offset.txt`. The fixture stores a valid PNG in an allocated file
and another at three bytes before the end of the first 1 MiB scan chunk of a free
extent. A truncated copy is placed 4,096 bytes after the free PNG. For the live browser
test, set `FORENSIX_RECOVERY_IMAGE` to the image path. Pillow in the optional forensic
environment is used solely to generate the synthetic JPEG test input.

The full backend suite passed 119 tests with the previous reader fixtures and the
Milestone 08 fixture. The structural scanner also validated generated JPEG, PDF,
ZIP and DOCX candidates. The partial and missing read transitions used controlled
test doubles. A genuine YARA rule timed out during the native timeout test.
The isolated Docker worker used libmagic 544 and yara-python 4.5.4 and retained a
read-only preserved mount. Effective worker grants denied detection-set updates,
identity reads, and direct custody insertion. Migration validation covered upgrade,
downgrade before examination use, refusal when history exists, and schema drift checks.
The live Chromium suite passed 26 tests, including all five examination workspaces.
Both browser downloads independently matched their ground-truth SHA-256 digests.
Frontend lint, TypeScript, 10 unit tests and the production build passed.

## Milestone 09 fixtures and validation

`backend/tests/test_investigation.py` generates the SQLite browser and JPEG EXIF
fixtures. Generate the REGF fixtures outside Git from the upstream
`REORGANIZED_VALUES_TESTS` seed with hivexsh. Set `Select\Current` to DWORD 2 and
create `ControlSet002\Enum\USBSTOR\Disk&Ven_ForensiX\FixtureSerial` with
`FriendlyName=Synthetic USB` for SYSTEM. Populate SOFTWARE with
`ProductName=Synthetic Windows` and an uninstall entry with
`DisplayName=Synthetic App`. Populate the NTUSER.DAT RecentDocs key with
`1=recent.txt`. Set `FORENSIX_SYSTEM_HIVE` to the SYSTEM file and put SOFTWARE
and NTUSER.DAT beside it. Set `FORENSIX_CHROME_FIXTURE` to a generated Chrome
SQLite file named `History` for the live browser workflow. Reuse the synthetic
FAT32 recovery fixture to exercise selected derivative search and exact hash lookup.

The full backend suite passed 128 tests. A separate native WAL-mode SQLite test
returned only the base-snapshot records with a warning and preserved the source
bytes. The Docker worker verified Chrome, Firefox, three REGF hives, EXIF GPS and
unknown timezone handling, and regex timeout behavior with SQLite 3.40.1,
ExifRead 3.5.1, python-registry 1.3.1, and regex 2026.9.10. The actual worker mount
was read-only. Effective worker grants allowed investigation record insertion and
denied updates, identity reads, and direct custody insertion. Migration checks
covered upgrade from 0006, downgrade before new history, downgrade refusal after
publication, offline SQL generation, and Alembic drift checks.
The final Chromium run passed 27 tests against the isolated Compose deployment,
including live evidence upload, indexing, extraction, text search, timeline
filtering, and source navigation. Ruff, ESLint, TypeScript, the production build,
and 10 frontend unit tests passed.

## Reporting validation

Install `requirements-reporting.txt` and the native libraries in the backend Dockerfile
for local renderer tests. The PostgreSQL reporting suite uses synthetic files and a disposable
`*_test` database. With the isolated live deployment and the usual Playwright credentials,
the reporting spec indexes a known fixture, submits and confirms an attributed finding,
creates a signed checkpoint, generates both formats and verifies the stored artifacts.
`FORENSIX_CASE_SCREENSHOTS` optionally retains the synthetic exports. Use `pdfinfo`,
`pdftotext -layout`, and `pdftoppm` to verify page count, report text and page layout.

## Release validation

Run Ruff for backend and fixture code, the PostgreSQL tests with the required fixture
environment, and the frontend lint, typecheck, unit, production build and browser scripts.
Use a disposable database with a `*_test` name. Run the generated scenario against its own
Compose project. See the [release validation record](VALIDATION.md) and [demonstration guide](DEMO_GUIDE.md).
