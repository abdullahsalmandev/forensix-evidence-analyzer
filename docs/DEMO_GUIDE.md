# Operation Silent Transfer

This fictional exercise uses a generated FAT32 filesystem and a second image that wraps
the same filesystem in GPT. Both contain a renamed PNG, a harmless hash and YARA marker,
a recoverable deleted file, a separate PNG in a genuinely free FAT32 cluster, browser
SQLite databases, a JPEG with EXIF and controlled dates. The generator emits source
payloads, catalogue inputs and a ground-truth JSON manifest with MD5, SHA-256, offsets,
expected matches and timestamps.

## Prepare isolated evidence and accounts

Install Python 3.12, Docker Compose, `dosfstools`, `mtools` and `util-linux`.
Install `exfatprogs` for the optional populated exFAT check. The commands below use the
default loopback ports. If another ForensiX project occupies them, select unused ports in
a Compose override and set `FORENSIX_AUTH_ORIGIN` for the new frontend origin before
starting the stack.

```bash
python3.12 -m venv /tmp/forensix-demo-venv
/tmp/forensix-demo-venv/bin/pip install -r backend/requirements-reporting.txt 'cryptography==50.0.2'
mkdir -p datasets/fixtures
/tmp/forensix-demo-venv/bin/python datasets/generate_demo.py datasets/fixtures/silent-transfer --exfat
python3 backend/scripts/init_db_credentials.py --env-file .env.silent-transfer
export COMPOSE_PROJECT_NAME=forensix-silent-transfer
export COMPOSE_ENV_FILES=.env.silent-transfer
docker compose config --quiet
docker compose up -d --wait db
docker compose run --build --rm provision
docker compose run --rm migrate
docker compose run --rm --no-deps backend python -m app.forensic.integrity.checkpoints
docker compose up --build -d --wait
docker compose exec backend python -m app.security.init_admin \
  --username demo_admin --email demo_admin@example.test --display-name "Demo administrator"
/tmp/forensix-demo-venv/bin/python datasets/run_demo.py \
  datasets/fixtures/silent-transfer datasets/fixtures/silent-transfer-results --admin demo_admin
```

The generator and workflow runner each require a new destination directory. The administrator command and
workflow runner prompt for the administrator password. Automated runs can provide
`FORENSIX_DEMO_ADMIN_PASSWORD` from a local secret store. The runner creates transient
Investigator and Reviewer passwords at runtime and completes their required password changes.
For an interactive browser demonstration use Administration to create separate assigned users.

## Walk through the workbench

1. As the Administrator, import the known-bad test SHA-256 and the harmless YARA rule.
2. As the Investigator, create **Operation Silent Transfer**, assign the Reviewer through
   Administration and start analysis. Import `silent-transfer-gpt.raw` as RAW and verify
   its MD5 and SHA-256 against the manifest.
3. Index the evidence. Browse the FAT32 volume at byte 1,048,576. Open `MARKER.TXT` and
   compare its preview. Recover the deleted `REMOVED.TXT` record and verify the output
   hash. The displayed FAT deleted name may start with a replacement character.
4. Carve PNG files from free space. Compare the recovered PNG hash and absolute image
   offset with the manifest. In signatures, inspect the PNG mismatch for `MOVED.TXT`.
   Run the known-file and YARA scans and find the marker file in each result set.
5. Extract browser and EXIF artifacts. Confirm the two fictional visits and camera
   make. Run the manifest's keyword and regex searches. Some files in the image are
   binary and the search reports partial coverage. Open Timeline and compare the
   browser event order and UTC times with the manifest.
6. Add a finding from the signature result. Attach the artifact and timeline sources,
   record an interpretation, and submit it. As the Reviewer, verify provenance and confirm.
7. Verify the custody chain, create a signed checkpoint, and export it. Retain its
   public key and checkpoint independently. Generate the final report with the linked
   finding and all examination sections. Download HTML and PDF as an assigned reader
   and compare each SHA-256. Close the case after assessment.

## Reproduce offline and defensive checks

The automated run stores `case.json`, `checkpoint.json`, `trusted-public-key.txt`,
`silent-transfer.html`, `silent-transfer.pdf` and the two inspected derivatives in its
output directory. To repeat signature verification without a server, use a previously
trusted copy of the demonstration public key.

```bash
/tmp/forensix-demo-venv/bin/python -c '
import json, sys
from pathlib import Path
from datasets.run_demo import verify_checkpoint
result = Path(sys.argv[1])
verify_checkpoint(json.loads((result / "checkpoint.json").read_text()), Path(sys.argv[2]).read_text().strip())
print("Ed25519 checkpoint verified")
' datasets/fixtures/silent-transfer-results /path/to/independently-retained-public-key.txt
```

Run the targeted [validation suite](VALIDATION.md) for defensive demonstrations covering
unauthorized access, worker privilege denial, synthetic evidence integrity failure,
custody validation against an independently retained anchor, and report verification.
Use the disposable PostgreSQL test contract for those cases. Keep the original demo
images for ground-truth comparison. Registry extraction is covered by supplementary
REGF fixtures in the backend suite.
