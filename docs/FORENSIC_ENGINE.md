# Core forensic engine

## Jobs and publication

An assigned Investigator can queue a filesystem index for verified, preserved evidence in
an Open or Under Analysis case. Assigned Reviewers can inspect authorized jobs and published
results. The API scopes jobs to cases and evidence, volumes to jobs, and entries to volumes.
Administrators have no implicit access to case evidence.

Each job has a persistent UUID, actor, configuration, attempt count, timestamps, observed
work counts, library versions, and links to integrity observations. Workers claim with
`FOR UPDATE SKIP LOCKED`, a claim token, a 30-second renewable lease, and a session advisory
lock held on the dedicated database connection. A stale lease can be reclaimed after the
job lock is released. Recovery removes unpublished rows for that job and restarts the
attempt, up to three executions. A graceful stop leaves the lease available for recovery.
Explicit cancellation of queued jobs is immediate. In-flight work checks for cancellation
and renewed eligibility at least once per second between bounded operations.

Case review, closure, archival, membership revocation, account deactivation, and role changes
stop queued or running work once eligibility is checked. Publication rechecks under the case
authorization lock. A manually retried failed job has its own ID and a link to the prior run.
Completed and partial runs can be opened from history. The default view selects the latest
completed run, falling back to the latest partial run. Failed and cancelled rows are unavailable
as results. A case reader can inspect a published index only while its evidence is verified.

## Integrity and custody

The worker checks the current preservation and integrity state before processing. It hashes
all preserved components against acquisition baselines before opening a parser and again
after traversal, before publishing results. When an E01 decoded baseline exists, the
reader also verifies the decoded media against both recorded hashes before filesystem
traversal. Original baselines stay intact. Failures are recorded with the job and prevent
results from becoming available. Runtime identity and storage restrictions apply throughout.
A privileged host process can still alter bytes between an integrity check and a read.
Before and after checks reduce that interval's risk. They cannot establish continuous
integrity against a hostile host.

The worker has database access to its queue, evidence read fields, and indexed results.
Two security-definer functions expose a job-scoped eligibility boolean and record
allowlisted lifecycle or integrity events with a claim token. Custody hashing uses the
same canonical format and case lock as the API. The worker has no direct custody-table,
credential-table, or signing-key access. Job creation and preview delivery append
authenticated custody events. Metadata browsing does not append a per-row event.

## Readers, provenance and limits

The worker opens preserved components read-only by numeric storage position. RAW exposes
bounded random reads. EWF1 uses the ordered original descriptors with libewf and requires
the optional `FORENSIX_ENABLE_EWF=1` build. Logical collections and individual files use the
preserved upload manifest, expose no sector geometry, and index virtual directories implied
by manifest paths.

Sleuth Kit discovers allocated partition extents, validates byte offsets against the
media, and bounds filesystem reads to each extent. Whole-medium probing supports
filesystem-only images. A volume row records the source job, partition offset, byte
length, available sector geometry, and detected filesystem. Entries retain an ID, parent,
display path, original filename bytes where available, allocation state, and inode or
manifest component position. Duplicate names can coexist and APIs use IDs. TSK timestamps
retain distinct creation, modification, access, and metadata-change semantics. Zero or
invalid values are null, with available subsecond precision capped at PostgreSQL microseconds.
Directories are visited with ancestry-based cycle and depth limits. Deleted entries are
indexed where encountered in traversed directories. Inspect eligible entries through the [Deleted Files workspace](RECOVERY.md).

A job is capped at 50,000 entries, 128 candidate volumes, directory depth 32, a 15-minute
worker alarm, and a 32 GiB decoded EWF limit. The worker writes result batches with bounded
memory. An unsupported filesystem, traversal limit, or recoverable read issue produces
a partial result with a summary error. Each allocated file may retain a derived prefix
of at most 4 KiB, subject to an 8 MiB per-job preview budget. The bounded prefixes live
in the result database, separate from preserved evidence. Hex, Base64-binary and strict
UTF-8 text use only those prefixes. The browser renders previews as text. Preview
operations use file IDs, CSRF protection, and an attributed custody event.

## API

All routes are under `/api/v1/cases/{case_id}/analysis`. Mutations and preview requests
require the existing signed CSRF header.

| Method | Relative path | Operation |
| --- | --- | --- |
| POST | `/evidence/{id}` | Queue an index with optional `max_entries` |
| GET | `/evidence/{id}/latest` | Latest publishable run |
| GET | `/jobs`, `/jobs/{id}` | Paginated history, optional evidence filter, and job detail |
| POST | `/jobs/{id}/cancel`, `/jobs/{id}/retry` | Cancel or queue a retry |
| GET | `/jobs/{id}/volumes` | Detected partition extents and filesystems |
| GET | `/jobs/{id}/volumes/{volume_id}/files` | Paginated children, optional `parent_id` |
| GET | `/jobs/{id}/volumes/{volume_id}/files/{file_id}` | File metadata |
| POST | `/jobs/{id}/volumes/{volume_id}/files/{file_id}/preview` | Bounded hex, text or binary |

The dashboard summary counts authorized jobs by state. The analyzer registry and
validated reader context are shared by artifact extraction, search, recovery, detection and reports.

## Verified compatibility

These were exercised with pytsk3 20260715 and libewf 20260924 on Linux and in the
non-root Docker worker. This matrix describes the fixtures exercised.

| Source | Verified behavior |
| --- | --- |
| RAW ext4, whole medium and MBR partition | Known inode and file content, deleted directory entry identification, MBR offset 1,048,576 bytes |
| RAW NTFS | Recognized filesystem and previewed known file contents |
| RAW FAT32 | Recognized filesystem and previewed known file contents |
| RAW exFAT | Recognized an empty volume and previewed a known file on the populated Operation Silent Transfer fixture |
| RAW GPT FAT32 | Verified partition byte offset, known allocated content and demonstration free-space carving |
| Single EnCase 6 E01 | Verified decoded baseline and indexed FAT16 at byte offset 1,048,576 |
| Generated two-segment EnCase 6 E01 | Matched the decoded SHA-256 against the source RAW image, indexed ext4, and previewed the known file |
| Four-segment EnCase 6 reference E01 | Verified the published decoded baseline and reported a partial index for unrecognized content |
| Logical collection and individual file | Manifest-derived directory tree, source component reference, and bounded hex and text previews |

GPT and populated exFAT coverage applies to the individual test configurations above. Results reflect
the files and directory entries exposed by Sleuth Kit. [Release validation](VALIDATION.md)

## Examination analyzers

Recovery, carving, signature detection, known hashes and YARA reuse the same queue,
leases, authorization, read-only readers and integrity observations. Examination
jobs reference a published filesystem index. Job attempts keep separate result
provenance and only the final publishable attempt is exposed. See [Recovery](RECOVERY.md)
and [Detection](DETECTION.md) for allocation, scanning and export limits.

## Investigation analyzers

Artifact extraction and content search reuse the worker integrity gate and the
analysis lease. Published records retain case, evidence, job and attempt.
Cheap indexed lookup and the timeline are authorized database projections.
[Artifacts](ARTIFACTS.md) · [Search](SEARCH.md) · [Timeline](TIMELINE.md)
