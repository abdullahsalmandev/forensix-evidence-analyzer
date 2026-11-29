# Findings

Assigned investigators can record observations and interpretations in **Findings** during
Open and Under Analysis. Observations are required. Interpretation is an investigator-authored
field that can be left empty. Severity ranges from Informational through Critical and is
assigned by the finding author.

| Action | Role | From | To |
| --- | --- | --- | --- |
| Create | Investigator | | Open |
| Edit or attach a source | Finding author | Open | Open |
| Submit | Finding author | Open | Under Review |
| Comment | Reviewer | Under Review | Under Review |
| Return for clarification | Reviewer | Under Review | Open |
| Confirm | Reviewer | Under Review | Confirmed |
| Dismiss | Reviewer | Under Review | Dismissed |

Reviewer actions require a comment. Review can occur while the case is Open, Under Analysis,
or Under Review. Confirmation records the reviewer's assessment. The underlying observation,
interpretation, and links remain visible for independent evaluation. Closed and archived
cases retain read access for assigned investigators and reviewers. Administrators can see
case administration metadata as usual. Findings require an active investigation assignment.

Use **Add to Findings** in Evidence, File Explorer, recovery and detection results, artifact
and content search records, indexed lookup, or Timeline. After the server resolves the source,
create a new finding with it or select an open finding you authored and attach the source.
The editor can remove sources from the current revision. The prior revision remains in history.

Each reference retains its evidence ID, original record ID, analysis job and attempt where
applicable, and volume or timeline event type when relevant. Reanalysis does not change
historical references. The workspace flags sources with suspect integrity or unavailable
versions, as well as partial analyses. A previously published source blocked by integrity
controls can remain listed in the finding while its underlying drill-down is restricted.

Findings, revisions, summaries and lifecycle actions are scoped to
`/api/v1/cases/{case_id}/findings`. Each update requires the current revision number. The
service records a complete attributed revision and appends the corresponding custody entry in
the same transaction. History has no delete endpoint.
