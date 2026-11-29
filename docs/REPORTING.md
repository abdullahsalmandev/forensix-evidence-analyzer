# Examination reports

Assigned investigators can request HTML and PDF from **Reports** when the case is Open,
Under Analysis, or Under Review. Choose report scope, findings, evidence and optional
examination detail. Leaving evidence unselected includes the whole case within the request
limits. Every cited source must be within scope. Executive summaries and conclusions are
written by the investigator. The template labels unselected, empty, partial and failed
examination sections according to recorded activity. Case closure has no report prerequisite.

| Mode | Publication policy |
| --- | --- |
| Diagnostic draft | Shows actual verification results and warnings. It can publish when sampled sources fail verification or the captured chain has no trusted checkpoint or is invalid. |
| Final verified report | Requires preserved evidence that re-verifies against its acquisition baselines, a structurally valid covered chain and at least one trusted signed checkpoint within the covered prefix. |

## Snapshot, worker and export

The API captures case metadata, selected finding revisions and recent reviewer assessments,
evidence acquisition baselines and recent checks, identified analysis runs and result details,
timeline events, and custody entries and checkpoints in a locked transaction. A case version
is reserved when queued. Edits to findings and later analyses appear only in subsequent report
requests. The worker uses the existing leased job infrastructure, measures in-scope evidence
read-only, and renders both formats from a single finalized snapshot. It verifies the custody
prefix fingerprint and evidence eligibility again before publication. Where acquisition has a
decoded E01 baseline, the worker checks it as well as the preserved container. The snapshot
records when evidence and custody were checked and the results of those checks.

The recorded custody sequence and head identify the covered prefix. The checkpoint coverage
can end earlier than the report's chain head. In that case the signed checkpoint anchors the
earlier sequence and structural verification extends to the captured head. Report request,
creation, verified finalization, and export are appended after the covered sequence. An
altered covered prefix prevents publication. Later appended chain entries do not rewrite a
historical report.

Each version keeps the request configuration, template version, immutable snapshot, generating
investigator, and individual SHA-256 digests for the snapshot, HTML and PDF. Verification checks
the stored snapshot and both artifacts. Each download rechecks the requested artifact's bytes,
requires a signed CSRF token and active case assignment, and records an export in custody.
Reports are served as attachments under system-generated names. Reports and their SHA-256
hashes do not constitute digital signatures or legal certification. Assigned readers retain
access to published versions in closed and archived cases.

The report worker renders an allowlisted local template with escaped text and DejaVu fonts.
WeasyPrint runs in a bounded child process with file and network URL fetches disabled.
PDF output uses A4 with page numbers. Outputs are stored on the existing derived volume, with
the API mounting it read-only. Neither report rendering nor evidence verification uses an
external service. The worker has no signing volume and cannot read identity tables.

## Scope limits

At most 16 evidence records and 16 GiB of preserved data, 32 findings, 1,500 custody entries,
256 checkpoints, and 2 MiB of request snapshot can be selected or captured in one version.
The report includes up to 240 analysis run summaries and 60 detailed rows per examination
section, with caps recorded in the document. Timeline detail includes historical observations
and the number of uncertain timestamps. The renderer bounds CPU, memory and wall time. A
PDF can contain up to 180 pages and each artifact can be up to 16 MiB. A failed version remains
in history. Submit a new request after correcting the cause. The investigator can cancel a
queued or running request while the case permits generation. Closing the case or revoking the
requesting user's assignment prevents publication.

See [Milestone 10 upgrade](DATABASE.md#milestone-10-upgrade) and the [finalization checklist](ROADMAP.md#validation-gaps-for-finalization).
