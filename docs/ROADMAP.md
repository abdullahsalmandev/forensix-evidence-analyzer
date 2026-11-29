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
9. **Digital Investigation implemented.** Browser, registry, and EXIF artifacts, bounded
   keyword and regex scans, indexed lookup, and a unified timeline.
10. **Findings & Reporting implemented.** Attributed findings and reviews, linked sources,
    and versioned HTML/PDF reports with evidence and custody verification.
11. **Academic release preparation.** Operation Silent Transfer, GPT and populated exFAT
    validation, publication guards, workspace improvements, and a manual release checklist.

## Validation gaps for finalization

- Validate larger intake near the 8 GiB limit and run browser checks beyond Chromium.
- Expand beyond the tested single GPT FAT32 partition and one populated exFAT layout.
- Verify resident-file recovery and partial reads from genuinely damaged images.
- Validate carving beyond FAT32 free extents and full E01/RAW combinations for each
  supported layout. Keep fragmented reconstruction outside proven coverage.
- Validate production NSRL-derived CSV samples independently of published test vectors.
- Broaden Chrome and Firefox schema fixtures, registry hives from real OS versions,
  EXIF camera and TIFF coverage, and performance tests on large timelines.
  WAL, rollback journals, registry transaction logs and semantic document extraction
  remain outside the implemented reader contract.
- Stress-test report rendering near the snapshot, custody and page limits, including
  multilingual typography and alternate Linux fonts. Exercise worker restarts and storage
  exhaustion during publication and export, and extend browser tests across supported clients.

See the [validation record](VALIDATION.md) and [release checklist](FINALIZATION.md).
