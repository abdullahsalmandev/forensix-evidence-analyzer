"""Add attributed finding revisions and immutable report publications."""

from importlib import import_module

from alembic import op

revision = "0008_findings_reporting"
down_revision = "0007_digital_investigation"

DDL = """
CREATE TABLE forensix.findings (
    case_id UUID NOT NULL,
    author_id UUID NOT NULL,
    title VARCHAR(200) NOT NULL,
    observation TEXT NOT NULL,
    interpretation TEXT NOT NULL,
    severity VARCHAR(16) NOT NULL,
    status VARCHAR(16) NOT NULL,
    "references" JSONB NOT NULL,
    revision INTEGER NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL,
    id UUID DEFAULT gen_random_uuid() NOT NULL,
    CONSTRAINT pk_findings PRIMARY KEY (id),
    CONSTRAINT ck_findings_severity
        CHECK (severity IN ('INFORMATIONAL','LOW','MEDIUM','HIGH','CRITICAL')),
    CONSTRAINT ck_findings_status CHECK (status IN ('OPEN','UNDER_REVIEW','CONFIRMED','DISMISSED')),
    CONSTRAINT ck_findings_revision CHECK (revision >= 1),
    CONSTRAINT fk_findings_case_id_cases FOREIGN KEY(case_id) REFERENCES forensix.cases (id),
    CONSTRAINT fk_findings_author_id_users FOREIGN KEY(author_id) REFERENCES forensix.users (id)
);
CREATE INDEX ix_findings_case_updated ON forensix.findings (case_id, updated_at, id);
CREATE TABLE forensix.finding_revisions (
    finding_id UUID NOT NULL,
    revision INTEGER NOT NULL,
    actor_id UUID NOT NULL,
    occurred_at TIMESTAMP WITH TIME ZONE NOT NULL,
    action VARCHAR(32) NOT NULL,
    comment TEXT,
    snapshot JSONB NOT NULL,
    CONSTRAINT pk_finding_revisions PRIMARY KEY (finding_id, revision),
    CONSTRAINT fk_finding_revisions_finding_id_findings FOREIGN KEY(finding_id)
        REFERENCES forensix.findings (id),
    CONSTRAINT fk_finding_revisions_actor_id_users FOREIGN KEY(actor_id)
        REFERENCES forensix.users (id)
);
CREATE TABLE forensix.examination_reports (
    case_id UUID NOT NULL,
    version INTEGER NOT NULL,
    job_id UUID NOT NULL,
    actor_id UUID NOT NULL,
    requested_at TIMESTAMP WITH TIME ZONE NOT NULL,
    mode VARCHAR(16) NOT NULL,
    title VARCHAR(200) NOT NULL,
    template VARCHAR(24) NOT NULL,
    input JSONB NOT NULL,
    input_digest VARCHAR(64) NOT NULL,
    custody_digest VARCHAR(64) NOT NULL,
    custody_sequence INTEGER NOT NULL,
    id UUID DEFAULT gen_random_uuid() NOT NULL,
    CONSTRAINT pk_examination_reports PRIMARY KEY (id),
    CONSTRAINT uq_examination_reports_case_id UNIQUE (case_id, version),
    CONSTRAINT fk_examination_reports_case_id_cases FOREIGN KEY(case_id)
        REFERENCES forensix.cases (id),
    CONSTRAINT uq_examination_reports_job_id UNIQUE (job_id),
    CONSTRAINT fk_examination_reports_job_id_analysis_jobs FOREIGN KEY(job_id)
        REFERENCES forensix.analysis_jobs (id),
    CONSTRAINT fk_examination_reports_actor_id_users FOREIGN KEY(actor_id)
        REFERENCES forensix.users (id)
);
CREATE TABLE forensix.report_outputs (
    report_id UUID NOT NULL,
    attempt INTEGER NOT NULL,
    generated_at TIMESTAMP WITH TIME ZONE NOT NULL,
    snapshot JSONB NOT NULL,
    snapshot_digest VARCHAR(64) NOT NULL,
    html_digest VARCHAR(64) NOT NULL,
    pdf_digest VARCHAR(64) NOT NULL,
    verified BOOLEAN NOT NULL,
    CONSTRAINT pk_report_outputs PRIMARY KEY (report_id),
    CONSTRAINT fk_report_outputs_report_id_examination_reports FOREIGN KEY(report_id)
        REFERENCES forensix.examination_reports (id)
);
"""

# Reuse the original installed function bodies to keep earlier migrations immutable.
PREVIOUS = import_module("migrations.versions.0005_forensic_engine")

COVERAGE = """
CREATE FUNCTION forensix.report_prefix_digest(case_uuid uuid, covered bigint) RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, forensix, pg_temp SET TimeZone = 'UTC' AS $$
    SELECT encode(sha256(convert_to(
        coalesce((SELECT string_agg(to_jsonb(c)::text, chr(10) ORDER BY sequence)
            FROM forensix.custody_entries c
            WHERE c.case_id = case_uuid AND sequence <= covered), '')
        || chr(10) || chr(10) ||
        coalesce((SELECT string_agg(to_jsonb(s)::text, chr(10) ORDER BY sequence, id)
            FROM forensix.custody_checkpoints s
            WHERE s.case_id = case_uuid AND sequence <= covered), ''), 'UTF8')), 'hex')
$$
"""

CHECK = """
CREATE FUNCTION forensix.report_current_prefix(job uuid, token uuid) RETURNS text
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, forensix, pg_temp AS $$
    SELECT forensix.report_prefix_digest(j.case_id, r.custody_sequence)
    FROM forensix.analysis_jobs j JOIN forensix.examination_reports r ON r.job_id = j.id
    WHERE j.id = job AND j.kind = 'REPORT_GENERATE' AND j.state = 'RUNNING'
        AND j.claim_token = token AND j.case_id = r.case_id
$$
"""

INPUT = """
CREATE FUNCTION forensix.report_input(job uuid, token uuid)
RETURNS SETOF forensix.examination_reports LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, forensix, pg_temp AS $$
    SELECT r.* FROM forensix.examination_reports r
    JOIN forensix.analysis_jobs j ON r.job_id = j.id AND r.case_id = j.case_id
    WHERE j.id = job AND j.kind = 'REPORT_GENERATE' AND j.state = 'RUNNING'
        AND j.claim_token = token
$$
"""

PUBLISH = """
CREATE FUNCTION forensix.report_publish(
    job uuid, token uuid, generated timestamptz, snapshot jsonb,
    snapshot_sha text, html_sha text, pdf_sha text, verified boolean
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, forensix, pg_temp AS $$
BEGIN
    IF snapshot_sha !~ '^[a-f0-9]{64}$' OR html_sha !~ '^[a-f0-9]{64}$'
        OR pdf_sha !~ '^[a-f0-9]{64}$' THEN
        RAISE EXCEPTION 'Invalid report digest';
    END IF;
    INSERT INTO forensix.report_outputs
        (report_id, attempt, generated_at, snapshot, snapshot_digest, html_digest,
         pdf_digest, verified)
    SELECT r.id, j.attempts, generated, snapshot, snapshot_sha, html_sha, pdf_sha, verified
    FROM forensix.examination_reports r
    JOIN forensix.analysis_jobs j ON r.job_id = j.id AND r.case_id = j.case_id
    WHERE j.id = job AND j.kind = 'REPORT_GENERATE' AND j.state = 'RUNNING'
        AND j.claim_token = token AND NOT j.cancel_requested
        AND verified = (r.mode = 'FINAL');
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Report publication is unavailable';
    END IF;
END
$$
"""

MEASURE = """
CREATE FUNCTION forensix.report_measurement(
    job uuid, token uuid, evidence uuid, outcome text, observed_md5 text, observed_sha text
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, forensix, pg_temp SET TimeZone = 'UTC' AS $$
DECLARE
    j forensix.analysis_jobs%ROWTYPE;
    e forensix.evidence%ROWTYPE;
    observation uuid;
    stamp timestamptz := clock_timestamp();
BEGIN
    SELECT j2.* INTO STRICT j FROM forensix.analysis_jobs j2
        JOIN forensix.examination_reports r ON r.job_id = j2.id AND r.case_id = j2.case_id
        WHERE j2.id = job AND j2.claim_token = token AND j2.state = 'RUNNING'
            AND j2.kind = 'REPORT_GENERATE'
            AND EXISTS (
                SELECT 1 FROM jsonb_array_elements(r.input->'evidence') row
                WHERE row->>'id' = evidence::text
            );
    IF outcome IS NULL OR outcome NOT IN ('VERIFIED','FAILED','UNAVAILABLE')
        OR (observed_md5 IS NOT NULL AND observed_md5 !~ '^[a-f0-9]{32}$')
        OR (observed_sha IS NOT NULL AND observed_sha !~ '^[a-f0-9]{64}$') THEN
        RAISE EXCEPTION 'Invalid report integrity observation';
    END IF;
    SELECT * INTO STRICT e FROM forensix.evidence WHERE id = $3 AND case_id = j.case_id;
    IF outcome = 'VERIFIED' AND (e.preservation <> 'PRESERVED' OR e.integrity <> 'VERIFIED'
        OR e.md5 IS DISTINCT FROM observed_md5 OR e.sha256 IS DISTINCT FROM observed_sha) THEN
        outcome := CASE WHEN e.integrity = 'FAILED' THEN 'FAILED' ELSE 'UNAVAILABLE' END;
    END IF;
    INSERT INTO forensix.evidence_verifications
        (evidence_id, actor_id, occurred_at, expected_md5, expected_sha256,
         calculated_md5, calculated_sha256, result, reason)
    VALUES (e.id, j.actor_id, stamp, e.md5, e.sha256, observed_md5, observed_sha,
        outcome, CASE WHEN outcome <> 'VERIFIED' THEN 'REPORT_INTEGRITY_CHECK' END)
    RETURNING id INTO observation;
    UPDATE forensix.evidence SET integrity = outcome
        WHERE id = e.id AND integrity = 'VERIFIED' AND outcome <> 'VERIFIED';
    RETURN jsonb_build_object('evidence_id', e.id, 'verification_id', observation,
        'occurred_at', stamp, 'result', outcome, 'observed_md5', observed_md5,
        'observed_sha256', observed_sha);
END
$$
"""


def upgrade():
    for statement in DDL.strip().split(";"):
        if statement.strip():
            op.execute(statement.strip())
    op.execute(
        "GRANT SELECT, INSERT ON forensix.findings, forensix.finding_revisions TO forensix_api"
    )
    op.execute(
        'GRANT UPDATE (title, observation, interpretation, severity, status, "references", '
        "revision, updated_at) ON forensix.findings TO forensix_api"
    )
    op.execute("GRANT SELECT, INSERT ON forensix.examination_reports TO forensix_api")
    op.execute("GRANT SELECT ON forensix.report_outputs TO forensix_api")
    op.execute(INPUT)
    op.execute(PUBLISH)
    op.execute(COVERAGE)
    op.execute(CHECK)
    op.execute(MEASURE)
    for signature, role in (
        ("report_prefix_digest(uuid,bigint)", "forensix_api"),
        ("report_current_prefix(uuid,uuid)", "forensix_worker"),
        ("report_input(uuid,uuid)", "forensix_worker"),
        ("report_publish(uuid,uuid,timestamptz,jsonb,text,text,text,boolean)", "forensix_worker"),
        ("report_measurement(uuid,uuid,uuid,text,text,text)", "forensix_worker"),
    ):
        op.execute(f"REVOKE ALL ON FUNCTION forensix.{signature} FROM PUBLIC")
        op.execute(f"GRANT EXECUTE ON FUNCTION forensix.{signature} TO {role}")
    eligibility = PREVIOUS.ELIGIBLE.replace(
        "c.status IN ('OPEN', 'UNDER_ANALYSIS')",
        "(c.status IN ('OPEN', 'UNDER_ANALYSIS') OR "
        "(j.kind = 'REPORT_GENERATE' AND c.status = 'UNDER_REVIEW'))",
    )
    op.execute(eligibility.replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1))
    worker_events = PREVIOUS.RECORD.replace(
        "'ANALYSIS_CANCELLED','ANALYSIS_PARTIAL','ANALYSIS_FAILED'",
        "'ANALYSIS_CANCELLED','ANALYSIS_PARTIAL','ANALYSIS_FAILED',"
        "'REPORT_CREATED','REPORT_FINALIZED'",
    ).replace(
        ") OR outcome IS NOT NULL",
        ") OR (event IN ('REPORT_CREATED','REPORT_FINALIZED') AND j.kind <> 'REPORT_GENERATE')"
        " OR outcome IS NOT NULL",
    )
    op.execute(worker_events.replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1))


def downgrade():
    op.execute("""
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM forensix.findings)
                OR EXISTS (SELECT 1 FROM forensix.examination_reports) THEN
                RAISE EXCEPTION 'Findings or report history exists; downgrade refused';
            END IF;
        END $$
    """)
    for body in (PREVIOUS.RECORD, PREVIOUS.ELIGIBLE):
        op.execute(body.replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1))
    op.execute(
        "DROP FUNCTION forensix.report_publish(uuid,uuid,timestamptz,jsonb,text,text,text,boolean)"
    )
    op.execute("DROP FUNCTION forensix.report_input(uuid,uuid)")
    op.execute("DROP FUNCTION forensix.report_measurement(uuid,uuid,uuid,text,text,text)")
    op.execute("DROP FUNCTION forensix.report_current_prefix(uuid,uuid)")
    op.execute("DROP FUNCTION forensix.report_prefix_digest(uuid,bigint)")
    for table in ("report_outputs", "examination_reports", "finding_revisions", "findings"):
        op.drop_table(table, schema="forensix")
