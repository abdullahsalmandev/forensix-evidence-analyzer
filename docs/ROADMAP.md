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
6. **Custody & Evidence Integrity implemented.** RAW, E01 container, individual-file and
   logical intake, streaming preservation and integrity checks, hash-chained custody,
   and signed checkpoints. Optional EWF media hashing has a separate compatibility boundary.
7. **Core Forensic Engine implemented.** Persistent jobs, retries, cancellation, RAW/E01 readers,
   partition and filesystem indexing, and bounded previews. See the
   [validated fixture matrix](FORENSIC_ENGINE.md#verified-compatibility).
8. **Recovery & Threat Detection implemented.** Metadata recovery, FAT32 free-space carving,
   signatures, known hashes, YARA, and authorized derivative exports.
9. **Digital Investigation.** Browser history, Windows registry, EXIF, and keyword
   and regex search.
10. **Findings & Reporting.** Unified timeline, findings, and reproducible HTML/PDF reports.
11. **Finalization.** Known-ground-truth testing, isolation and failure testing, tooling
   comparison, and documented capability limits.
