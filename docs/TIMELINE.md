# Unified forensic timeline

The timeline is a live, paginated projection of authorized, published observations.
`POST /api/v1/cases/{case_id}/investigation/timeline` is a read-only query with signed
CSRF protection. Assigned Investigators and Reviewers can query it. It creates no
new job and does not rewrite any evidence timestamps.

- **Historical evidence** includes distinct filesystem creation, modification,
  access, and metadata-change fields from the latest valid index; supported browser
  visit and download start records; EXIF timestamps with justified offsets; and
  registry key last-write metadata. The latter represents registry metadata activity.
- **Uncertain timestamps** includes source timestamp values that lack justified
  normalization. This view can contain timezone-uncertain EXIF or malformed browser
  timestamps. Date constraints address normalized UTC only.
- **Investigation activity** includes persisted analysis queue and terminal timestamps,
  including recovery and carving jobs. Chain of Custody holds the separate signed
  and attributed custody history.

Each projection row retains the evidence, case, originating job, source reference,
raw representation, UTC timestamp when justified, precision, interpretation, and
warnings. Filesystem raw display reflects the original indexed timestamp precision.
Stored browser epoch integers and registry FILETIME are rendered unchanged.
When a source is analyzed again, historical artifact interpretations remain available
with their distinct run provenance.

Filters accept evidence, category, event type, inclusive UTC date range, description,
sort order and page. The interface renders normalized instants using the existing
UTC or browser-local display preference. Uncertain values always retain the raw
source text. An investigator-supplied EXIF assumption is stored on its analysis job
with the actor, offset, and reason.

Timeline records show source observations. File metadata-change time has distinct
semantics from creation. Registry key last-write does not establish connection time
or attribution. Browser visits and EXIF claims require interpretation in context.
