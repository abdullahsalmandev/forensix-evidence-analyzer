"""Install custody and evidence preservation tables."""

from alembic import op

revision = "0004_custody_evidence"
down_revision = "0003_case_management"

DDL = """
CREATE TABLE forensix.evidence (
    case_id UUID NOT NULL,
    number INTEGER NOT NULL,
    name VARCHAR(255) NOT NULL,
    kind VARCHAR(12) NOT NULL,
    description VARCHAR(2000) NOT NULL,
    source VARCHAR(1000) NOT NULL,
    size BIGINT NOT NULL,
    storage_id UUID NOT NULL,
    md5 VARCHAR(32) NOT NULL,
    sha256 VARCHAR(64) NOT NULL,
    media_md5 VARCHAR(32),
    media_sha256 VARCHAR(64),
    media_status VARCHAR(20) NOT NULL,
    ingested_by UUID NOT NULL,
    ingested_at TIMESTAMP WITH TIME ZONE NOT NULL,
    preservation VARCHAR(16) NOT NULL,
    integrity VARCHAR(16) NOT NULL,
    analysis VARCHAR(16) NOT NULL,
    id UUID DEFAULT gen_random_uuid() NOT NULL,
    CONSTRAINT pk_evidence PRIMARY KEY (id),
    CONSTRAINT uq_evidence_case_number UNIQUE (case_id, number),
    CONSTRAINT uq_evidence_case_identity UNIQUE (case_id, id),
    CONSTRAINT fk_evidence_case_id_cases FOREIGN KEY(case_id) REFERENCES forensix.cases (id),
    CONSTRAINT uq_evidence_storage_id UNIQUE (storage_id),
    CONSTRAINT fk_evidence_ingested_by_users FOREIGN KEY(ingested_by) REFERENCES forensix.users (id)
);
CREATE TABLE forensix.evidence_components (
    evidence_id UUID NOT NULL,
    position INTEGER NOT NULL,
    path VARCHAR(500) NOT NULL,
    size BIGINT NOT NULL,
    md5 VARCHAR(32) NOT NULL,
    sha256 VARCHAR(64) NOT NULL,
    CONSTRAINT pk_evidence_components PRIMARY KEY (evidence_id, position),
    CONSTRAINT fk_evidence_components_evidence_id_evidence FOREIGN KEY(evidence_id)
        REFERENCES forensix.evidence (id)
);
CREATE TABLE forensix.evidence_verifications (
    evidence_id UUID NOT NULL,
    actor_id UUID NOT NULL,
    occurred_at TIMESTAMP WITH TIME ZONE NOT NULL,
    expected_md5 VARCHAR(32) NOT NULL,
    expected_sha256 VARCHAR(64) NOT NULL,
    calculated_md5 VARCHAR(32),
    calculated_sha256 VARCHAR(64),
    result VARCHAR(16) NOT NULL,
    reason VARCHAR(40),
    id UUID DEFAULT gen_random_uuid() NOT NULL,
    CONSTRAINT pk_evidence_verifications PRIMARY KEY (id),
    CONSTRAINT fk_evidence_verifications_evidence_id_evidence FOREIGN KEY(evidence_id)
        REFERENCES forensix.evidence (id),
    CONSTRAINT fk_evidence_verifications_actor_id_users FOREIGN KEY(actor_id)
        REFERENCES forensix.users (id)
);
CREATE INDEX ix_forensix_evidence_verifications_evidence_id
    ON forensix.evidence_verifications (evidence_id);
CREATE TABLE forensix.custody_entries (
    case_id UUID NOT NULL,
    sequence BIGINT NOT NULL,
    actor_id UUID,
    system_actor VARCHAR(40),
    occurred_at TIMESTAMP WITH TIME ZONE NOT NULL,
    action VARCHAR(48) NOT NULL,
    evidence_id UUID,
    details JSONB NOT NULL,
    previous_hash VARCHAR(64) NOT NULL,
    entry_hash VARCHAR(64) NOT NULL,
    version INTEGER NOT NULL,
    CONSTRAINT pk_custody_entries PRIMARY KEY (case_id, sequence),
    CONSTRAINT fk_custody_entries_case_id_evidence FOREIGN KEY(case_id, evidence_id)
        REFERENCES forensix.evidence (case_id, id),
    CONSTRAINT fk_custody_entries_case_id_cases FOREIGN KEY(case_id) REFERENCES forensix.cases (id),
    CONSTRAINT fk_custody_entries_actor_id_users FOREIGN KEY(actor_id)
        REFERENCES forensix.users (id)
);
CREATE TABLE forensix.custody_checkpoints (
    case_id UUID NOT NULL,
    sequence BIGINT NOT NULL,
    head_hash VARCHAR(64) NOT NULL,
    occurred_at TIMESTAMP WITH TIME ZONE NOT NULL,
    key_id VARCHAR(64) NOT NULL,
    version INTEGER NOT NULL,
    signature VARCHAR(128) NOT NULL,
    id UUID DEFAULT gen_random_uuid() NOT NULL,
    CONSTRAINT pk_custody_checkpoints PRIMARY KEY (id),
    CONSTRAINT fk_custody_checkpoints_case_id_custody_entries FOREIGN KEY(case_id, sequence)
        REFERENCES forensix.custody_entries (case_id, sequence)
);
CREATE INDEX ix_forensix_custody_checkpoints_case_id ON forensix.custody_checkpoints (case_id);
"""

IMPORT_HISTORY = """
WITH snapshot AS (
    SELECT case_id, count(*) AS event_count,
           encode(sha256(convert_to(
               string_agg(to_jsonb(a)::text, E'\n' ORDER BY occurred_at, id), 'UTF8'
           )), 'hex') AS history_digest
    FROM forensix.case_activity_events a GROUP BY case_id
), records AS (
    SELECT c.id, statement_timestamp() AS recorded_at,
           coalesce(s.event_count, 0) AS event_count,
           coalesce(s.history_digest, encode(sha256(''::bytea), 'hex')) AS history_digest,
           encode(sha256(convert_to(format('["forensix.custody.genesis",1,"%s"]', c.id),
               'UTF8')), 'hex') AS genesis_hash
    FROM forensix.cases c LEFT JOIN snapshot s ON s.case_id = c.id
)
INSERT INTO forensix.custody_entries
    (case_id, sequence, system_actor, occurred_at, action, details, previous_hash,
     entry_hash, version)
SELECT id, 1, 'migration:0004', recorded_at, 'HISTORICAL_IMPORT',
       jsonb_build_object('event_count', event_count, 'history_sha256', history_digest),
       genesis_hash,
       encode(sha256(convert_to(format(
           '["forensix.custody.entry",1,"%s",1,null,"migration:0004","%s",'
           '"HISTORICAL_IMPORT",null,{"event_count":%s,"history_sha256":"%s"},"%s"]',
           id, to_char(recorded_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
           event_count, history_digest, genesis_hash
       ), 'UTF8')), 'hex'), 1
FROM records
"""


def upgrade():
    op.execute("SELECT pg_advisory_xact_lock(189472031, 5)")
    op.execute("SET LOCAL TIME ZONE 'UTC'")
    for statement in DDL.strip().split(";"):
        if statement.strip():
            op.execute(statement.strip())
    op.execute(IMPORT_HISTORY)
    op.execute("""
        GRANT SELECT, INSERT ON forensix.evidence, forensix.evidence_components,
            forensix.evidence_verifications, forensix.custody_entries,
            forensix.custody_checkpoints TO forensix_api
    """)
    op.execute("GRANT UPDATE (preservation, integrity) ON forensix.evidence TO forensix_api")


def downgrade():
    # Never discard acquired evidence or cryptographic history on rollback.
    op.execute("""
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM forensix.evidence)
               OR EXISTS (SELECT 1 FROM forensix.custody_checkpoints)
               OR EXISTS (SELECT 1 FROM forensix.custody_entries
                          WHERE action <> 'HISTORICAL_IMPORT') THEN
                RAISE EXCEPTION 'Custody or evidence records exist; downgrade refused';
            END IF;
        END $$
    """)
    for table in (
        "custody_checkpoints",
        "custody_entries",
        "evidence_verifications",
        "evidence_components",
        "evidence",
    ):
        op.drop_table(table, schema="forensix")
