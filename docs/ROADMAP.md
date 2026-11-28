# Roadmap

1. **Foundation implemented.** Local services, live status, database and migration
   infrastructure, worker lifecycle, and isolated dependency validation.
2. **Frontend workbench implemented.** Shared UI, persistent shell preferences, case-scoped routes,
   dashboard, and live System Health.
3. **Database foundation implemented.** Separated database identities, Alembic domain schema,
   and real PostgreSQL privilege and constraint tests.
4. **Authentication implemented.** Sign-in, revocable sessions, role enforcement, and
   administrator-controlled account management.
5. **Case management implemented.** Case-level authorization, lifecycle, notes, and attributed history.
6. **Evidence intake and custody.** Logical files, immutable originals, streaming integrity
   verification, hash-chained custody records, and signed checkpoints.
7. **Persistent execution and readers.** Queue, retries, cancellation, RAW/E01 readers,
   and partition and filesystem enumeration. Enable NTFS, FAT32, exFAT, and ext4 capabilities
   individually after validation.
8. **File analysis and recovery.** Deleted file recovery, carving, signatures, known hashes,
   and YARA.
9. **Artifact analysis and search.** Browser history, Windows registry, EXIF, and keyword
   and regex search.
10. **Investigation outputs.** Unified timeline, findings, and reproducible HTML/PDF reports.
11. **Final validation.** Known-ground-truth testing, isolation and failure testing, tooling
   comparison, and documented capability limits.
