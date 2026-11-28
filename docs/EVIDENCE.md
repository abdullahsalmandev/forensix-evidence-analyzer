# Evidence intake and integrity

ForensiX preserves the uploaded streams byte-for-byte on the preserved storage volume.
Originals remain separate from derived artifacts. Storage uses a server-generated UUID
directory and numbered regular files. Browser-supplied names are metadata. The API rejects
unsafe path components, absolute paths, path overlaps, duplicate NFC and case-folded paths,
and stored symlinks. The multipart collection is represented by a manifest and a concatenated
byte stream, so the server receives file bytes and paths. A browser can dereference a source
symlink before building a file upload. The operator must confirm the source selection.

| Evidence type | Acquisition baseline |
| --- | --- |
| RAW `.dd`, `.img`, `.raw` | MD5 and SHA-256 of the entire preserved byte stream |
| Individual file | MD5 and SHA-256 of the entire preserved byte stream |
| Logical folder | MD5 and SHA-256 of the canonical manifest, plus each component's hashes |
| EWF1 E01 | MD5 and SHA-256 of every container segment and of the canonical manifest, with independent media-stream hashes when the optional libewf helper decodes successfully |

A manifest digest covers `["forensix.evidence.manifest",1,kind,[[path,size,md5,sha256],...]]`
using the compact ASCII JSON rules in [Custody](CUSTODY.md#version-1-serialization).
Logical manifest rows are sorted by normalized path before hashing. E01 manifest rows use
segment order. Component positions identify their order in the uploaded byte stream. E01 segment names must share a base name
and run in order from `.E01` to at most `.E99`. The container layout check requires a numbered
EWF1 header and forward sections ending in `next` or `done` as appropriate. See the
[libewf EWF format documentation](https://github.com/libyal/libewf/blob/main/documentation/Expert%20Witness%20Compression%20Format%20%28EWF%29.asciidoc).
Other segment naming schemes and EWF2 are outside the supported intake layout.

The default image registers E01 containers and shows decoded media as unavailable. In a
Linux host-mode API environment, install `backend/requirements-ewf.txt` to enable
bounded decoded-media hashing after validation on that host. For an opt-in Compose build,
set `FORENSIX_ENABLE_EWF=1` in the deployment's environment and rebuild the application
image with `docker compose up --build -d --wait`. Decode errors or missing
bindings leave the preserved container and its hashes usable. Verification compares the
preserved container or file streams against acquisition baselines. It does not re-decode
the media stream. RAW registration establishes byte preservation. Direct image mounting,
deleted file recovery, and threat analysis are unavailable. See [the forensic engine](FORENSIC_ENGINE.md) for indexed filesystem access.

## Resource limits and failure recovery

The HTTP body streams into a same-volume staging directory with an 8 GiB aggregate limit,
128 components, a 24 KiB manifest header, a 15-minute request-body limit, and two concurrent
storage operations per preserved volume. Nginx forwards requests without request buffering.
The API hashes on arrival and then reads the staged copy to compare it before registering.
Large sets may need to be acquired outside this milestone's upload limits.

The API flushes staged files and directories, commits a pending row with its component
baselines and custody event, renames the complete directory within the volume, flushes the
parent directory, and commits the preservation state and custody event. PostgreSQL and
filesystem operations are separate durability boundaries. Until both succeed the evidence
remains pending. If the response was lost, refresh the inventory before retrying. A second
intentional intake may have the same original filename and receives its own evidence number
and internal identifier.

**Reconcile pending intake** checks the expected byte counts and hashes against the staged
or published files before finalizing. A missing, unsafe, or mismatched copy remains pending
for operator review. A normal malformed or incomplete request before registration removes its
staging directory. A process kill or indeterminate commit can leave a staging directory with
no registered row. For offline cleanup, stop the API, inventory `.stage-<storage UUID hex>`
directories, and compare their IDs with `forensix.evidence.storage_id` using the migrator
identity. Retain any registered directory, quarantine ambiguous files outside the preserved
root, and remove confirmed abandoned staging only after recording the operational action.
The worker's preserved volume is read-only.

## Authorization and integrity

Assigned Investigators can ingest in Open and Under Analysis. They can re-verify a preserved
item or complete a pending intake on any visible case, including closed or archived cases.
These checks leave the lifecycle and original bytes intact. Assigned Reviewers have read
access to the inventory, history, and custody and can verify custody. Administrators have no
implicit investigative content access.

A byte mismatch retains the original MD5 and SHA-256, records expected and calculated
values when available, appends an attributed custody event, and sets a sticky `FAILED`
integrity state. A subsequent matching observation is a separate history row and does
not clear the failed state. Storage errors are recorded as `UNAVAILABLE` when a result
can be written. Future analysis must use the integrity guard and require preserved evidence
with a verified integrity state.

## API

Relative to `/api/v1/cases/{case_id}/evidence`:

| Method | Relative path | Purpose |
| --- | --- | --- |
| GET | empty | Paginated inventory |
| GET | `/totals` | Total preserved items and bytes |
| POST | empty | Intake, with the manifest in `X-Evidence-Manifest` |
| GET | `/{evidence_id}` | Metadata and hashed component manifest |
| POST | `/{evidence_id}/verify` | Stream verification and append the observed result |
| GET | `/{evidence_id}/verifications` | Paginated integrity verification history |
| POST | `/{evidence_id}/reconcile` | Verify and complete pending preservation |

For intake, send one ASCII JSON header containing `kind`, `name`, `source`,
`description`, and `files` (a nonempty list of objects with relative `path` and integer
`size` in bytes). The `application/octet-stream` body concatenates each file exactly in
manifest order. JSON Unicode escapes can represent non-ASCII paths. All POST requests require
the signed CSRF header. `GET /api/v1/dashboard/summary` includes authorized preserved item and
byte counts. Responses omit storage identifiers and filesystem paths.

## Reference validation

The 39,238-byte synthetic upstream `fat16-encase6-zlib.E01` fixture is kept outside Git.
Its encoded SHA-256 is
`f435137492191daecda71f75d24bbbc2672899ad2b29088c47167e16de6b20f2`.
The fixture decodes to 17,826,304 bytes. Set `FORENSIX_E01_FIXTURE` to its path for
the optional real E01 test with libewf installed. [Fixture source](https://github.com/laenix/ewfgo/blob/main/testdata/e01/fat16-encase6-zlib.E01)

The synthetic segmented example uses `encase6-split.E01` through `encase6-split.E04`
(3.15 MB total). Its independently published 3 MiB source SHA-256 is
`770be732aafc4962c6940a2076c35471419621d9d6ca57cda60cbd6e82a8b36f`.
Set `FORENSIX_E01_SPLIT_FIXTURES` to the directory containing only the required fixture
segments. [Published fixture manifest](https://github.com/abrignoni/ewfprobe/blob/main/tests/fixtures/manifest.json)

## Filesystem analysis

Preserved evidence can be indexed through the File Explorer. The worker verifies
the acquisition baseline before native parsing or logical indexing, and verifies
preserved bytes again before publication. The original acquisition hashes remain
the baseline. [Reader and integrity semantics](FORENSIC_ENGINE.md)
