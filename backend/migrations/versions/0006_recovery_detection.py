"""Add immutable detection inputs and versioned examination results."""

from alembic import op

revision = "0006_recovery_detection"
down_revision = "0005_forensic_engine"

DDL = """
CREATE TABLE forensix.detection_sets (
    kind VARCHAR(16) NOT NULL,
    name VARCHAR(120) NOT NULL,
    version VARCHAR(60) NOT NULL,
    source VARCHAR(300) NOT NULL,
    digest VARCHAR(64) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    actor_id UUID NOT NULL,
    count INTEGER NOT NULL,
    rules TEXT,
    id UUID DEFAULT gen_random_uuid() NOT NULL,
    CONSTRAINT pk_detection_sets PRIMARY KEY (id),
    CONSTRAINT fk_detection_sets_actor_id_users FOREIGN KEY(actor_id) REFERENCES forensix.users (id)
);
CREATE TABLE forensix.known_digests (
    set_id UUID NOT NULL,
    algorithm VARCHAR(8) NOT NULL,
    digest VARCHAR(64) NOT NULL,
    CONSTRAINT pk_known_digests PRIMARY KEY (set_id, algorithm, digest),
    CONSTRAINT fk_known_digests_set_id_detection_sets FOREIGN KEY(set_id)
        REFERENCES forensix.detection_sets (id)
);
CREATE INDEX ix_known_digests_lookup ON forensix.known_digests (algorithm, digest);
CREATE TABLE forensix.examination_results (
    job_id UUID NOT NULL,
    file_id UUID,
    volume_id UUID,
    name VARCHAR(255) NOT NULL,
    status VARCHAR(24) NOT NULL,
    details JSONB NOT NULL,
    size BIGINT,
    md5 VARCHAR(32),
    sha256 VARCHAR(64),
    stored BOOLEAN NOT NULL,
    attempt INTEGER NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    id UUID DEFAULT gen_random_uuid() NOT NULL,
    CONSTRAINT pk_examination_results PRIMARY KEY (id),
    CONSTRAINT fk_examination_results_job_id_analysis_jobs FOREIGN KEY(job_id)
        REFERENCES forensix.analysis_jobs (id),
    CONSTRAINT fk_examination_results_file_id_indexed_files FOREIGN KEY(file_id)
        REFERENCES forensix.indexed_files (id),
    CONSTRAINT fk_examination_results_volume_id_indexed_volumes FOREIGN KEY(volume_id)
        REFERENCES forensix.indexed_volumes (id)
);
CREATE INDEX ix_examination_results_job ON forensix.examination_results (job_id, status, id);
"""


def upgrade():
    op.execute("ALTER TABLE forensix.indexed_files ADD COLUMN source_sequence INTEGER")
    for statement in DDL.split(";"):
        if statement.strip():
            op.execute(statement.strip())
    op.execute(
        "GRANT SELECT, INSERT ON forensix.detection_sets, forensix.known_digests TO forensix_api"
    )
    op.execute("GRANT SELECT ON forensix.examination_results TO forensix_api")
    op.execute("GRANT SELECT ON forensix.detection_sets, forensix.known_digests TO forensix_worker")
    op.execute("GRANT SELECT, INSERT ON forensix.examination_results TO forensix_worker")


def downgrade():
    op.execute("""
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM forensix.detection_sets)
                OR EXISTS (SELECT 1 FROM forensix.analysis_jobs WHERE kind <> 'FILESYSTEM_INDEX')
            THEN RAISE EXCEPTION 'Examination history exists; downgrade refused';
            END IF;
        END $$
    """)
    op.execute("ALTER TABLE forensix.indexed_files DROP COLUMN source_sequence")
    for table in ("examination_results", "known_digests", "detection_sets"):
        op.drop_table(table, schema="forensix")
