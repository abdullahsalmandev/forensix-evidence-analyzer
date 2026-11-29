"""Add attempt-scoped artifacts and content search matches."""

from alembic import op

revision = "0007_digital_investigation"
down_revision = "0006_recovery_detection"

DDL = """
CREATE TABLE forensix.investigation_records (
    case_id UUID NOT NULL,
    evidence_id UUID NOT NULL,
    job_id UUID NOT NULL,
    attempt INTEGER NOT NULL,
    file_id UUID,
    volume_id UUID,
    derivative_id UUID,
    category VARCHAR(20) NOT NULL,
    subtype VARCHAR(32) NOT NULL,
    application VARCHAR(40) NOT NULL,
    parser_version VARCHAR(40) NOT NULL,
    source_ref VARCHAR(500) NOT NULL,
    description TEXT NOT NULL,
    raw_time VARCHAR(120),
    occurred_at TIMESTAMP WITH TIME ZONE,
    interpretation VARCHAR(32) NOT NULL,
    precision VARCHAR(20),
    status VARCHAR(16) NOT NULL,
    values JSONB NOT NULL,
    warnings JSONB NOT NULL,
    id UUID DEFAULT gen_random_uuid() NOT NULL,
    CONSTRAINT pk_investigation_records PRIMARY KEY (id),
    CONSTRAINT fk_investigation_records_case_id_evidence FOREIGN KEY(case_id, evidence_id)
        REFERENCES forensix.evidence (case_id, id),
    CONSTRAINT fk_investigation_records_job_id_analysis_jobs FOREIGN KEY(job_id)
        REFERENCES forensix.analysis_jobs (id),
    CONSTRAINT fk_investigation_records_file_id_indexed_files FOREIGN KEY(file_id)
        REFERENCES forensix.indexed_files (id),
    CONSTRAINT fk_investigation_records_volume_id_indexed_volumes FOREIGN KEY(volume_id)
        REFERENCES forensix.indexed_volumes (id),
    CONSTRAINT fk_investigation_records_derivative_id_examination_results FOREIGN KEY(derivative_id)
        REFERENCES forensix.examination_results (id)
);
CREATE INDEX ix_investigation_records_case_date
        ON forensix. investigation_records (case_id, occurred_at, id);
CREATE INDEX ix_investigation_records_job
        ON forensix. investigation_records (job_id, attempt, category, id);
"""


def upgrade():
    for statement in DDL.split(";"):
        if statement.strip():
            op.execute(statement.strip())
    op.execute("GRANT SELECT ON forensix.investigation_records TO forensix_api")
    op.execute("GRANT INSERT, SELECT ON forensix.investigation_records TO forensix_worker")


def downgrade():
    op.execute("""
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM forensix.analysis_jobs
                WHERE kind IN ('ARTIFACT_EXTRACT','CONTENT_SEARCH')) THEN
                RAISE EXCEPTION 'Investigation history exists; downgrade refused';
            END IF;
        END $$
    """)
    op.drop_table("investigation_records", schema="forensix")
