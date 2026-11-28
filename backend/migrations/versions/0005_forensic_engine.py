"""Persistent filesystem jobs and restricted worker integration."""

from alembic import op

revision = "0005_forensic_engine"
down_revision = "0004_custody_evidence"

DDL = """
CREATE TABLE forensix.analysis_jobs (
    case_id UUID NOT NULL,
    evidence_id UUID NOT NULL,
    actor_id UUID NOT NULL,
    retry_of UUID,
    kind VARCHAR(30) NOT NULL,
    state VARCHAR(12) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    started_at TIMESTAMP WITH TIME ZONE,
    finished_at TIMESTAMP WITH TIME ZONE,
    lease_until TIMESTAMP WITH TIME ZONE,
    claim_token UUID,
    attempts INTEGER NOT NULL,
    cancel_requested BOOLEAN NOT NULL,
    processed INTEGER NOT NULL,
    total INTEGER,
    config JSONB NOT NULL,
    versions JSONB NOT NULL,
    error VARCHAR(40),
    pre_verification UUID,
    post_verification UUID,
    id UUID DEFAULT gen_random_uuid() NOT NULL,
    CONSTRAINT pk_analysis_jobs PRIMARY KEY (id),
    CONSTRAINT fk_analysis_jobs_case_id_evidence FOREIGN KEY(case_id, evidence_id)
        REFERENCES forensix.evidence (case_id, id),
    CONSTRAINT ck_analysis_jobs_state
        CHECK (state IN ('QUEUED','RUNNING','COMPLETED','PARTIAL','FAILED','CANCELLED')),
    CONSTRAINT fk_analysis_jobs_actor_id_users FOREIGN KEY(actor_id) REFERENCES forensix.users (id),
    CONSTRAINT fk_analysis_jobs_retry_of_analysis_jobs FOREIGN KEY(retry_of)
        REFERENCES forensix.analysis_jobs (id),
    CONSTRAINT fk_analysis_jobs_pre_verification_evidence_verifications
        FOREIGN KEY(pre_verification)
        REFERENCES forensix.evidence_verifications (id),
    CONSTRAINT fk_analysis_jobs_post_verification_evidence_verifications
        FOREIGN KEY(post_verification)
        REFERENCES forensix.evidence_verifications (id)
);
CREATE INDEX ix_analysis_jobs_case_evidence
        ON forensix. analysis_jobs (case_id, evidence_id, created_at);
CREATE INDEX ix_analysis_jobs_claim ON forensix.analysis_jobs (state, created_at);
CREATE UNIQUE INDEX uq_analysis_jobs_active_evidence
        ON forensix. analysis_jobs (evidence_id)
        WHERE state IN ('QUEUED','RUNNING');
CREATE TABLE forensix.indexed_volumes (
    job_id UUID NOT NULL,
    ordinal INTEGER NOT NULL,
    "offset" BIGINT NOT NULL,
    size BIGINT NOT NULL,
    sector_size INTEGER,
    start_sector BIGINT,
    sector_count BIGINT,
    label VARCHAR(255),
    filesystem VARCHAR(40),
    partition_table VARCHAR(20),
    id UUID DEFAULT gen_random_uuid() NOT NULL,
    CONSTRAINT pk_indexed_volumes PRIMARY KEY (id),
    CONSTRAINT fk_indexed_volumes_job_id_analysis_jobs FOREIGN KEY(job_id)
        REFERENCES forensix.analysis_jobs (id)
);
CREATE INDEX ix_indexed_volumes_job ON forensix.indexed_volumes (job_id, ordinal);
CREATE TABLE forensix.indexed_files (
    volume_id UUID NOT NULL,
    parent_id UUID,
    name VARCHAR(255) NOT NULL,
    path TEXT NOT NULL,
    inode BIGINT,
    component INTEGER,
    source_name_hex TEXT,
    kind VARCHAR(16) NOT NULL,
    allocation VARCHAR(12) NOT NULL,
    size BIGINT,
    created TIMESTAMP WITH TIME ZONE,
    modified TIMESTAMP WITH TIME ZONE,
    accessed TIMESTAMP WITH TIME ZONE,
    changed TIMESTAMP WITH TIME ZONE,
    preview BYTEA,
    id UUID DEFAULT gen_random_uuid() NOT NULL,
    CONSTRAINT pk_indexed_files PRIMARY KEY (id),
    CONSTRAINT fk_indexed_files_volume_id_indexed_volumes FOREIGN KEY(volume_id)
        REFERENCES forensix.indexed_volumes (id),
    CONSTRAINT fk_indexed_files_parent_id_indexed_files FOREIGN KEY(parent_id)
        REFERENCES forensix.indexed_files (id)
);
CREATE INDEX ix_indexed_files_directory ON forensix.indexed_files (volume_id, parent_id, name, id);
"""

ELIGIBLE = """
CREATE FUNCTION forensix.analysis_eligible(job uuid) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, forensix, pg_temp AS $$
    SELECT EXISTS (
        SELECT 1 FROM forensix.analysis_jobs j
        JOIN forensix.cases c ON c.id = j.case_id
        JOIN forensix.users u ON u.id = j.actor_id
        JOIN forensix.case_members m ON m.case_id = j.case_id AND m.user_id = j.actor_id
        WHERE j.id = job AND c.status IN ('OPEN', 'UNDER_ANALYSIS')
            AND u.is_active AND NOT u.must_change_password AND u.role = 'INVESTIGATOR'
            AND m.revoked_at IS NULL
    )
$$
"""

RECORD = """
CREATE FUNCTION forensix.record_analysis_event(
    job uuid, token uuid, event text, outcome text, observed_md5 text, observed_sha text
) RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, forensix, pg_temp AS $$
DECLARE
    j forensix.analysis_jobs%ROWTYPE;
    e forensix.evidence%ROWTYPE;
    verification uuid;
    seq bigint;
    prior text;
    stamp timestamptz := clock_timestamp();
    detail_text text;
    input_text text;
BEGIN
    SELECT * INTO STRICT j FROM forensix.analysis_jobs
        WHERE id = job AND state = 'RUNNING' AND claim_token = token FOR UPDATE;
    IF event IN ('ANALYSIS_PRECHECK', 'ANALYSIS_POSTCHECK') THEN
        IF outcome IS NULL OR outcome NOT IN ('VERIFIED', 'FAILED', 'UNAVAILABLE')
            OR (observed_md5 IS NOT NULL AND observed_md5 !~ '^[a-f0-9]{32}$')
            OR (observed_sha IS NOT NULL AND observed_sha !~ '^[a-f0-9]{64}$') THEN
            RAISE EXCEPTION 'Invalid analysis integrity observation';
        END IF;
        SELECT * INTO STRICT e FROM forensix.evidence
            WHERE id = j.evidence_id AND case_id = j.case_id;
        IF (event = 'ANALYSIS_PRECHECK' AND j.pre_verification IS NOT NULL)
            OR (event = 'ANALYSIS_POSTCHECK' AND
                (j.pre_verification IS NULL OR j.post_verification IS NOT NULL)) THEN
            RAISE EXCEPTION 'Invalid analysis verification phase';
        END IF;
        IF outcome = 'VERIFIED' AND (observed_sha IS DISTINCT FROM e.sha256
            OR observed_md5 IS DISTINCT FROM e.md5 OR e.integrity = 'FAILED'
            OR e.preservation <> 'PRESERVED') THEN
            outcome := 'FAILED';
        END IF;
        INSERT INTO forensix.evidence_verifications
            (evidence_id, actor_id, occurred_at, expected_md5, expected_sha256,
             calculated_md5, calculated_sha256, result, reason)
        VALUES (e.id, j.actor_id, stamp, e.md5, e.sha256, observed_md5,
            observed_sha, outcome,
            CASE WHEN outcome <> 'VERIFIED' THEN 'ANALYSIS_INTEGRITY_GUARD' END)
        RETURNING id INTO verification;
        UPDATE forensix.evidence SET integrity = outcome
            WHERE id = e.id AND integrity = 'VERIFIED' AND outcome <> 'VERIFIED';
        UPDATE forensix.analysis_jobs SET
            pre_verification = CASE WHEN event = 'ANALYSIS_PRECHECK'
                THEN verification ELSE pre_verification END,
            post_verification = CASE WHEN event = 'ANALYSIS_POSTCHECK'
                THEN verification ELSE post_verification END
            WHERE id = job;
    ELSIF event IS NULL OR event NOT IN (
        'ANALYSIS_STARTED','ANALYSIS_RECOVERED','ANALYSIS_COMPLETED',
        'ANALYSIS_CANCELLED','ANALYSIS_PARTIAL','ANALYSIS_FAILED'
    ) OR outcome IS NOT NULL OR observed_md5 IS NOT NULL OR observed_sha IS NOT NULL THEN
        RAISE EXCEPTION 'Invalid analysis custody action';
    END IF;
    PERFORM pg_advisory_xact_lock(189472032, hashtext(CAST(j.case_id AS text)));
    SELECT sequence, entry_hash INTO STRICT seq, prior FROM forensix.custody_entries
        WHERE case_id = j.case_id ORDER BY sequence DESC LIMIT 1;
    seq := seq + 1;
    -- All interpolated values are server-generated ASCII identifiers, timestamps or enums.
    detail_text := format('{"attempt":%s,"job_id":"%s","result":%s,"verification_id":%s}',
        j.attempts, job, coalesce(to_json(outcome)::text, 'null'),
        coalesce(to_json(verification)::text, 'null'));
    input_text := format(
        '["forensix.custody.entry",1,"%s",%s,null,"forensic-worker","%s","%s","%s",%s,"%s"]',
        j.case_id, seq, to_char(stamp AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
        event, j.evidence_id, detail_text, prior
    );
    INSERT INTO forensix.custody_entries
        (case_id, sequence, system_actor, occurred_at, action, evidence_id, details,
         previous_hash, entry_hash, version)
    VALUES (j.case_id, seq, 'forensic-worker', stamp, event, j.evidence_id, detail_text::jsonb,
        prior, encode(sha256(convert_to(input_text, 'UTF8')), 'hex'), 1);
    RETURN verification;
END
$$
"""


def upgrade():
    op.execute("GRANT USAGE ON SCHEMA forensix TO forensix_worker")
    for statement in DDL.split(";"):
        if statement.strip():
            op.execute(statement.strip())
    op.execute(ELIGIBLE)
    op.execute(RECORD)
    for function in (
        "analysis_eligible(uuid)",
        "record_analysis_event(uuid,uuid,text,text,text,text)",
    ):
        op.execute(f"REVOKE ALL ON FUNCTION forensix.{function} FROM PUBLIC")
        op.execute(f"GRANT EXECUTE ON FUNCTION forensix.{function} TO forensix_worker")
    op.execute("GRANT SELECT, INSERT ON forensix.analysis_jobs TO forensix_api")
    op.execute(
        "GRANT UPDATE (state, finished_at, cancel_requested) ON "
        "forensix.analysis_jobs TO forensix_api"
    )
    op.execute("GRANT SELECT ON forensix.indexed_volumes, forensix.indexed_files TO forensix_api")
    op.execute(
        "GRANT SELECT, UPDATE (state, started_at, finished_at, lease_until, claim_token, "
        "attempts, processed, total, versions, error, pre_verification, post_verification) "
        "ON forensix.analysis_jobs TO forensix_worker"
    )
    op.execute(
        "GRANT SELECT, INSERT, DELETE ON forensix.indexed_volumes, forensix.indexed_files "
        "TO forensix_worker"
    )
    op.execute(
        "GRANT SELECT (id, case_id, kind, storage_id, size, md5, sha256, media_md5, "
        "media_sha256, preservation, integrity) ON forensix.evidence TO forensix_worker"
    )
    op.execute("GRANT SELECT ON forensix.evidence_components TO forensix_worker")


def downgrade():
    op.execute("""
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM forensix.analysis_jobs) THEN
                RAISE EXCEPTION 'Analysis history exists; downgrade refused';
            END IF;
        END $$
    """)
    op.execute("DROP FUNCTION forensix.record_analysis_event(uuid,uuid,text,text,text,text)")
    op.execute("DROP FUNCTION forensix.analysis_eligible(uuid)")
    op.execute("REVOKE SELECT ON forensix.evidence_components FROM forensix_worker")
    op.execute(
        "REVOKE SELECT (id, case_id, kind, storage_id, size, md5, sha256, media_md5, "
        "media_sha256, preservation, integrity) ON forensix.evidence FROM forensix_worker"
    )
    op.execute("REVOKE USAGE ON SCHEMA forensix FROM forensix_worker")
    for table in ("indexed_files", "indexed_volumes", "analysis_jobs"):
        op.drop_table(table, schema="forensix")
