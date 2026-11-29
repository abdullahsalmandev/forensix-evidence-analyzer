# Forensic artifacts

An assigned Investigator can queue extraction against a published filesystem index in an
editable case. Choose Browser, Registry, or EXIF. The worker uses existing leases,
cancellation, read-only evidence access, and pre- and post-analysis integrity checks.
The published attempt records the source file and volume, evidence, case, job, parser
version, category, record reference, raw timestamp, interpretation, and extraction
warnings. Earlier runs remain browsable. Reviewer access follows case assignment.

## Browser databases

| Source | Records | Timestamp |
| --- | --- | --- |
| Chrome or Chromium-style `History` | `urls`, `visits`; compatible `downloads` and final `downloads_url_chains` rows | Microseconds since 1601-01-01 UTC |
| Firefox `places.sqlite` | `moz_places`, `moz_historyvisits` | PRTime microseconds since 1970-01-01 UTC |

URL records include the title and visit count when corresponding columns are present.
Visit events include the recorded transition or visit type where present. Chrome download
start records include target path, bytes received, state, and URL where available.
The source timestamp is retained even when invalid. A record does not establish identity,
intent, or whether a download completed.

Only allocated indexed files with supported basenames are candidates. SQLite receives an
in-memory working copy with trusted schemas disabled and query-only mode enabled.
Queries are fixed and recognize only the documented tables and columns.
WAL and rollback journals are not replayed. Associated index entries or a WAL header
trigger warnings. Base-snapshot rows can omit journaled activity. A schema variant can
yield unsupported or partial results. Files are capped at 32 MiB, with up to 128 MiB of
candidate bytes per job, a three-second SQLite query budget per file, 2,000 rows per
supported record type per file, and 12,000 emitted observations per run.

## Offline registry

| Hive | Selected key paths |
| --- | --- |
| SYSTEM | `Select\Current` resolves `ControlSetNNN\Enum\USBSTOR`; recorded instance identifiers and allowlisted device properties |
| SOFTWARE | `Microsoft\Windows NT\CurrentVersion`; native and Wow6432Node uninstall keys with selected application properties |
| NTUSER.DAT | `Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs` and a bounded subset of subkeys |

python-registry reads genuine REGF data without mounting it. Values and bounded raw bytes
are retained for the supported fields. Binary value capture reports truncation. The
registry raw key timestamp is FILETIME and its timeline classification is key last-write.
A USBSTOR key timestamp does not identify a definitive device connection. RecentDocs
key timestamps also do not establish when a specific file was accessed.
Hive transaction logs are not replayed. Dirty headers receive a warning.
The parser accesses only the documented key paths and value lists.

## EXIF

ExifRead processes indexed JPEG and TIFF candidates. It records tags for camera make
and model, dimensions, orientation, software, capture and digitization time, embedded
offsets, and valid latitude and longitude. Raw tag strings remain available. The
result is metadata attributed to the source image.

A capture or digitization time without an EXIF offset remains timezone-uncertain.
An Investigator can supply a fixed UTC offset and a reason in a new extraction job.
The configuration retains the requesting actor and assumption. Embedded offsets take
precedence. No image, URL, or coordinates are sent to external services.

## API

Under `/api/v1/cases/{case_id}/investigation`, use
`POST /evidence/{evidence_id}/artifacts` to queue extraction. Supply `index_id`,
`categories`, and optionally both `timezone_offset_minutes` and `timezone_reason`.
Read `GET /records`, `GET /records/{id}`, and `GET /summary`.
List queries support evidence and job filters, and record lists also support category,
text, and pagination. Starting a job requires signed CSRF protection.

## Validation

Tests use small genuine SQLite databases generated with the supported Chrome and Firefox
schemas, a Pillow-generated JPEG with GPS and timestamp tags, and genuine REGF hives
populated with synthetic USB, OS, application, and recent-document values. The REGF fixture
seed is the python-registry test sample, edited with hivexsh outside the repository.
[Registry seed fixture](https://github.com/williballenthin/python-registry/blob/master/tests/reg_samples/REORGANIZED_VALUES_TESTS)
