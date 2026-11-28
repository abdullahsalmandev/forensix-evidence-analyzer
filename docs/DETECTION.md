# Signature, hash and YARA analysis

Investigators can queue scans against a preserved evidence index in an editable case.
The worker reads indexed allocated regular-file bytes using manifest component identity
or validated inode and partition references. All scans reuse the mandatory pre- and
post-analysis integrity checks. Each result retains the originating index, file,
volume, analysis job, and tool version. Reviewers can inspect results and administrators
manage shared configuration without implicit case access.

## Signatures

libmagic identifies file content from a bounded prefix. Supported, unambiguous formats
are compared with mapped extensions. Unknown and ambiguous content remains unknown.
ZIP office packages are identified from bounded central-directory and content-types
inspection. No archive is extracted to disk. ZIP inspection supports archives of up to
8 MiB and 1,024 members. A mismatch is an investigative indicator.

## Hash sets

The worker streams MD5, SHA-1 and SHA-256. Shared known-good and known-bad sets are
immutable versions with import actor, timestamp, source, and content digest.
Conflicting classifications preserve both kinds and all matching sets and algorithms.

- Plain text accepts one hexadecimal digest per line, or an algorithm and digest
  separated by whitespace.
- CSV accepts `algorithm,digest` rows with an optional header.
- NSRL-derived CSV accepts `SHA-1` and `MD5` header columns from legacy RDS-style
  extracts, including extracts derived from RDSv3. The import consumes those two
  columns and ignores other fields. Production SQLite packages are outside the
  import contract. Use a small selected subset and keep the source and version
  metadata with the import. [NIST RDS formats](https://www.nist.gov/itl/csd/secure-systems-and-applications/national-software-reference-library-nsrl/nsrl-download-0)

Inputs are bounded to 10,000 unique digests and a 768 KiB request. Duplicates within
a version are collapsed. NSRL matches identify a reference digest. They do not
establish a safety finding. Test validation uses NIST NSRL-published test-vector
digests in legacy CSV layout and synthetic conflicting entries. [NSRL test vectors](https://www.nist.gov/itl/ai/ai-standards-and-guidelines-group/nsrl-test-data)

## YARA

Administrators can import and inspect versioned rule source. The API validates
compilation before storing a version. Workers compile the selected version again
and scan with yara-python. Rule imports, modules and external includes are disabled.
Rule source is limited to 32 KiB and 128 rules. Scans use a two-second per-file
timeout. Results contain rule names, namespace, limited rule metadata and bounded
offset details. Matched bytes are excluded from result offsets and general logs.
YARA matches are indicators that require interpretation.

Scans cover up to 2,000 files, 32 MiB per file and 256 MiB of cumulative file data.
Files outside the limits receive an unsupported status, and failures or timeout
produce partial runs where results are available.

## API

- `GET /api/v1/detection-sets` lists shared set metadata for authenticated accounts.
- `POST /api/v1/detection-sets` imports a version. Administrators can also read
  individual set metadata and rule source.
- `POST /api/v1/cases/{case_id}/examination/evidence/{evidence_id}` queues a module
  job using a published filesystem index and the selected format or set IDs.
- `GET /api/v1/cases/{case_id}/examination/evidence/{evidence_id}/deleted` lists
  deleted regular-file entries from the supplied index.
- `GET /api/v1/cases/{case_id}/examination/jobs/{job_id}/results` and `/summary`
  return paginated results with an optional status filter and counts by status.
- `POST /api/v1/cases/{case_id}/examination/jobs/{job_id}/results/{result_id}/export`
  returns a case-authorized attachment for a published stored derivative.

Mutations and exports require signed CSRF protection. Job status, cancellation,
and retry reuse the existing analysis endpoints.
