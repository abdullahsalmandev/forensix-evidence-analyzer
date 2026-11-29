# Capability limits

ForensiX 1.0 is an academic forensic prototype. Preserve independent evidence copies,
validate observations with suitable tools and apply the requirements of the relevant
organization or jurisdiction before using findings outside the exercise.

- Sleuth Kit behavior depends on the exact filesystem and image. GPT is validated with a
  synthetic FAT32 partition. Populated exFAT validation covers one contiguous allocated
  file. The validated E01 cases use the optional EWF build. Coverage varies across EWF
  variants, filesystems, damaged media and unusual partition layouts.
- Recovery depends on surviving metadata and readable extents. FAT32 carving checks
  supported structures in free extents. Fragmented reconstruction, damaged-image recovery
  rates, broad resident NTFS cases and carving on other filesystems remain unvalidated.
- Hash sets classify bytes using a declared dataset. YARA and signatures provide leads for
  inspection. Production NSRL-derived catalogues and pressure testing across large inputs
  remain validation gaps.
- Chrome and Firefox fixtures cover selected history schemas. SQLite WAL and rollback
  journals, registry transaction-log replay, broader TIFF coverage, and semantic document
  extraction remain outside the validated contract. UTC conversion requires a supported
  timestamp basis. Filesystem times and metadata need source-specific interpretation.
- Search, artifacts, report excerpts and report generation use documented bounds.
  Large cases may require more selective reporting. Multilingual layout, long timelines,
  real disk-full behavior at scale and evidence near the 8 GiB limit remain untested.
- Primary browser validation uses Chromium. Other browsers, screen readers and full
  conformance auditing remain release follow-up work. The standard deployment assumes a
  trusted local workstation. Exposing it on a network requires separate deployment and
  security review.
- Checkpoint trust depends on independently retained authentic public keys and anchors.
  Administrators of the host and data volumes remain trusted operators. Evidence and
  report digests detect changes relative to trusted baselines. The renderer uses no
  platform certification or digital document signing.
