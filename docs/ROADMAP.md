# Roadmap

1. **Foundation implemented.** Local services, live status, database and migration
   infrastructure, worker lifecycle, and isolated dependency validation.
2. **Frontend workbench implemented.** Shared UI, persistent shell preferences, case-scoped routes,
   dashboard, and live System Health.
3. **Database foundation implemented.** Separated database identities, Alembic domain schema,
   and real PostgreSQL privilege and constraint tests.
4. **Identity and cases.** Authentication, roles, case-level authorization, and audited case lifecycle.
5. **Evidence intake and custody.** Logical files, immutable originals, streaming integrity
   verification, hash-chained custody records, and signed checkpoints.
6. **Persistent execution and readers.** Queue, retries, cancellation, RAW/E01 readers,
   and partition and filesystem enumeration. Enable NTFS, FAT32, exFAT, and ext4 capabilities
   individually after validation.
7. **File and artifact analysis.** Recovery, carving, signatures, known hashes, YARA,
   browser history, Windows registry, EXIF, and keyword and regex search.
8. **Investigation outputs.** Unified timeline, findings, and reproducible HTML/PDF reports.
9. **Final validation.** Known-ground-truth testing, isolation and failure testing, tooling
   comparison, and documented capability limits.
