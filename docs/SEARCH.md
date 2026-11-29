# Investigation search

Indexed lookup is a case-scoped read operation available to assigned Investigators
and Reviewers. It queries the latest valid filesystem index for filenames, paths,
extensions, allocation, and minimum size. Artifact lookup queries published results.
Exact hash lookup queries published MD5, SHA-1, and SHA-256 values from hash scans
or verified recovery and carving result metadata. It never opens originals.
Search terms are request body fields and excluded from routine logs.

Content searches use persistent jobs and are available to assigned Investigators
in editable cases. Choose allocated indexed files, explicitly selected published
derivatives, or both. Selected derivatives must belong to the same evidence and
case. Their stored SHA-256 is checked again before search. Each hit retains the
original indexed file and volume or the derivative result, the source job, its
byte offset and byte length, decoding, and bounded context.

Keyword search is case-insensitive literal matching. Regex uses case-insensitive
`regex` with a 250 ms budget per file and a 256-character pattern cap.
Email, URL, IPv4, and phone-number candidate patterns are built in. IPv4 matches
are checked against the address range. A phone pattern is an indicator.
Zero-width matches are skipped. Parsed text is strictly UTF-8 or BOM-marked UTF-16
little or big endian. UTF-8 BOMs are supported. Invalid encodings and NUL bytes in
non-BOM input return unsupported status. Byte offsets include any BOM. A whole supported file is
buffered within the size cap, so a keyword crossing a source-read chunk is visible.
There is no PDF, archive, document, or semantic text extraction.

The worker scans up to 2,000 indexed allocated files and 32 selected derivatives,
with a 2 MiB limit per file, a 128 MiB source byte budget per job, and at most
100 hits per source and 2,000 hits per job. Limits, timeouts, and source read
errors are reflected in the run or result status. Search configuration persists
with the job and completed and partial outputs retain their source provenance.

Use `POST /api/v1/cases/{case_id}/investigation/lookup` for indexed queries,
`POST /api/v1/cases/{case_id}/investigation/evidence/{evidence_id}/search` to start
content search, and `GET /records?job_id=…` under the investigation prefix to view
results. Job history and controls stay under the existing analysis API. Both POST
routes require signed CSRF protection.
