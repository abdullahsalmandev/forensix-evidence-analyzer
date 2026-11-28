# Roadmap

1. **Foundation implemented.** Local services, live status, database and migration
   infrastructure, worker lifecycle, and isolated dependency validation.
2. **Identity and cases.** Authentication, roles, case-level authorization, and audited case lifecycle.
3. **Evidence intake and custody.** Logical files, immutable originals, streaming integrity
   verification, hash-chained custody records, and signed checkpoints.
4. **Persistent execution and readers.** Queue, retries, cancellation, RAW/E01 readers,
   and partition and filesystem enumeration. Enable NTFS, FAT32, exFAT, and ext4 capabilities
   individually after validation.
5. **File and artifact analysis.** Recovery, carving, signatures, known hashes, YARA,
   browser history, Windows registry, EXIF, and keyword and regex search.
6. **Investigation outputs.** Unified timeline, findings, and reproducible HTML/PDF reports.
7. **Final validation.** Known-ground-truth testing, isolation and failure testing, tooling
   comparison, and documented capability limits.
