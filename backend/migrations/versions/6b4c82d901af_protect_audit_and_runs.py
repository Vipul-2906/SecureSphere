"""Protect audit tables from truncation and preserve run identity and lifecycle.

Revision ID: 6b4c82d901af
Revises: 32e5d218418c
"""
from alembic import op

revision = "6b4c82d901af"
down_revision = "32e5d218418c"
branch_labels = None
depends_on = None

TABLES = ("pipeline_runs", "evidence_records", "audit_events",
          "policy_decisions", "policy_decision_evidence")


def upgrade():
    # Compose creates this role before migrations. Do not grant it access to
    # Alembic's version table or any unrelated present/future application table.
    op.execute("""
        DO $$ BEGIN
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'securesphere_app') THEN
                GRANT SELECT, INSERT, UPDATE ON pipeline_runs, evidence_records,
                    audit_events, policy_decisions, policy_decision_evidence
                    TO securesphere_app;
            END IF;
        END $$;
    """)
    for table in TABLES:
        op.execute(f"""CREATE TRIGGER trg_{table}_no_truncate
            BEFORE TRUNCATE ON {table} FOR EACH STATEMENT
            EXECUTE FUNCTION securesphere_reject_immutable_mutation();""")
    op.execute("""
        CREATE FUNCTION securesphere_guard_pipeline_run() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'Pipeline runs cannot be deleted';
            END IF;
            IF OLD.status IN ('completed', 'failed') THEN
                RAISE EXCEPTION 'Terminal pipeline runs are immutable';
            END IF;
            IF ROW(NEW.id, NEW.external_run_id, NEW.repository, NEW.commit_sha,
                   NEW.metadata, NEW.created_at)
                IS DISTINCT FROM
               ROW(OLD.id, OLD.external_run_id, OLD.repository, OLD.commit_sha,
                   OLD.metadata, OLD.created_at) THEN
                RAISE EXCEPTION 'Pipeline run identity is immutable';
            END IF;
            IF NOT ((OLD.status = 'created' AND NEW.status = 'running') OR
                    (OLD.status = 'running' AND NEW.status IN ('completed','failed'))) THEN
                RAISE EXCEPTION 'Invalid pipeline run transition';
            END IF;
            IF NEW.started_at IS NULL OR
               (OLD.started_at IS NOT NULL AND NEW.started_at IS DISTINCT FROM OLD.started_at) OR
               (NEW.status = 'running' AND NEW.completed_at IS NOT NULL) OR
               (NEW.status IN ('completed','failed') AND
                (NEW.completed_at IS NULL OR NEW.completed_at < NEW.started_at)) THEN
                RAISE EXCEPTION 'Invalid pipeline run timestamps';
            END IF;
            RETURN NEW;
        END; $$;
        CREATE TRIGGER trg_pipeline_runs_guard BEFORE UPDATE OR DELETE ON pipeline_runs
        FOR EACH ROW EXECUTE FUNCTION securesphere_guard_pipeline_run();
    """)


def downgrade():
    op.execute("DROP TRIGGER trg_pipeline_runs_guard ON pipeline_runs")
    op.execute("DROP FUNCTION securesphere_guard_pipeline_run()")
    for table in TABLES:
        op.execute(f"DROP TRIGGER trg_{table}_no_truncate ON {table}")
