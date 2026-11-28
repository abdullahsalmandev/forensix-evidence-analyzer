# Deleted-file recovery and carving

The Deleted Files workspace lists indexed deleted regular-file metadata. Investigators
can request one entry or up to 64 entries from the same evidence index. The worker
reopens the indexed metadata address through Sleuth Kit using the validated partition
reader. It checks the current allocation flags, size, sequence when available, and
the data attribute. It rejects reused metadata, sparse, compressed, encrypted, and
missing extents. Nonresident recovery currently requires FAT32 and a consistent FAT
showing that every referenced extent remains free. Resident data is handled when
Sleuth Kit exposes a single unambiguous resident attribute. Resident recovery has
no independent format fixture validation yet.

Returned bytes are hashed with MD5 and SHA-256 and written to derived storage.
The status distinguishes retrieved bytes, a readable prefix, no usable bytes, and
reader failure. An entry with surviving metadata can still be unrecoverable.
The index and recovered result preserve the original display path, source metadata
address, expected and observed size, partition offset, and physical source extents
where available. TSK can infer contiguous extents on FAT after deletion. Even where
all bytes were read from free clusters, independent comparison is needed to establish
that they match the original contents.

## Carving

The worker scans clusters whose FAT32 entries mark them free. It checks boot-sector
geometry and requires agreeing FAT copies on mirrored volumes. The worker keeps
contiguous free ranges separate and carries signature overlap across scan chunks.
It does not assemble files across occupied clusters or infer fragmented file layouts.
Other filesystems and logical evidence return an explicit unsupported outcome when
there is no usable FAT32 source.

Candidate formats are JPEG, PNG, PDF, ZIP, and identifiable DOCX, XLSX and PPTX
packages. Validation checks JPEG markers, PNG chunk CRC and structure, PDF header
and cross-reference markers, or ZIP central directory and local headers. Office
identification uses bounded content-types inspection. Structural checks establish
limited format consistency. They do not verify the original file or guarantee that
a full application can open the candidate. Unvalidated and truncated hits are
recorded as `UNVALIDATED` without an export. Each hit is keyed to its source offset.
Validated outer candidates suppress nested signatures within the accepted extent.

Limits are 256 MiB of free-space scanning, 128 candidates, 8 MiB per output, and
64 MiB of outputs per job. Recovery also caps individual outputs at 8 MiB and the
batch at 64 MiB. Both reuse the worker lease, cancellation and integrity checks.
A scan that reaches a cap publishes a partial run.

## Exports and interruption

Outputs use server-generated IDs on the worker's separate derived volume. Atomic
publication of individual output bytes precedes the terminal database publication.
The API exposes only the current attempt of a completed or partial job, and it
rechecks case authorization, current evidence status, output length and SHA-256.
Downloads use an attachment with a generated binary filename and append an
authenticated custody event. Reviewers may export from cases they are assigned to.
Administrators have no implicit case access. Retrying a failed job creates a new run.
Automatic lease recovery removes previous unpublished derivative attempt directories.
If a job never resumes, an operator may reconcile unreferenced attempts offline
against database job state. Preserve all published result directories.

## Ground truth

The synthetic FAT32 fixture has a known deleted text file, a genuine PNG placed in
an allocated file, a matching PNG across a free-region scan chunk boundary, and a
truncated PNG in free space. The tests compare recovered and carved output hashes
with the known bytes and verify the allocated PNG does not become a carved hit.
Generation uses `mkfs.fat -F 32`, `mcopy`, `mdel`, and deterministic byte writes only
to the test image. Keep fixtures and derivatives outside Git.
