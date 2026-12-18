"""Durable repository assessment queue and immutable finalized reports.

Revision ID: 8ce46f391b2d
Revises: 6b4c82d901af
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision='8ce46f391b2d'
down_revision='6b4c82d901af'
branch_labels=None
depends_on=None

def upgrade():
    op.create_table('repository_assessments',
        sa.Column('id',UUID(as_uuid=True),primary_key=True),
        sa.Column('assessment_id',sa.String(100),nullable=False),
        sa.Column('repository_url',sa.String(300),nullable=False),sa.Column('ref',sa.String(200)),
        sa.Column('commit_sha',sa.String(64)),sa.Column('status',sa.String(20),nullable=False,server_default='queued'),
        sa.Column('progress',JSONB,nullable=False,server_default=sa.text("'{}'::jsonb")),
        sa.Column('summary',JSONB,nullable=False,server_default=sa.text("'{}'::jsonb")),
        sa.Column('report',JSONB),sa.Column('report_sha256',sa.String(64)),sa.Column('worker_id',sa.String(64)),
        sa.Column('created_at',sa.DateTime(timezone=True),nullable=False,server_default=sa.func.now()),
        sa.Column('started_at',sa.DateTime(timezone=True)),sa.Column('completed_at',sa.DateTime(timezone=True)),
        sa.UniqueConstraint('assessment_id',name='uq_repository_assessments_external_id'),
        sa.CheckConstraint("status IN ('queued','running','completed','partial','failed')",name='ck_repository_assessments_status'),
        sa.CheckConstraint("report_sha256 IS NULL OR report_sha256 ~ '^[0-9a-f]{64}$'",name='ck_repository_assessments_digest'))
    op.create_index('ix_repository_assessments_created','repository_assessments',['created_at','id'])
    op.create_index('ix_repository_assessments_queue','repository_assessments',['status','created_at'])
    op.create_table('assessment_worker_state',sa.Column('worker_id',sa.String(64),primary_key=True),
        sa.Column('last_seen',sa.DateTime(timezone=True),nullable=False),sa.Column('busy',sa.Boolean(),nullable=False),
        sa.Column('private_repositories',sa.Boolean(),nullable=False))
    op.execute("""
      CREATE FUNCTION securesphere_guard_assessment() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN
        IF TG_OP = 'DELETE' OR OLD.status IN ('completed','partial','failed') THEN
          RAISE EXCEPTION 'Final assessment reports cannot be edited or deleted';
        END IF;
        IF ROW(NEW.id,NEW.assessment_id,NEW.repository_url,NEW.ref,NEW.created_at)
          IS DISTINCT FROM ROW(OLD.id,OLD.assessment_id,OLD.repository_url,OLD.ref,OLD.created_at) THEN
          RAISE EXCEPTION 'Assessment request identity is immutable';
        END IF;
        IF NOT ((OLD.status='queued' AND NEW.status='running') OR
                (OLD.status='running' AND NEW.status IN ('running','completed','partial','failed'))) THEN
          RAISE EXCEPTION 'Invalid assessment transition';
        END IF;
        IF NEW.started_at IS NULL OR (OLD.started_at IS NOT NULL AND NEW.started_at IS DISTINCT FROM OLD.started_at)
          OR (NEW.status='running' AND NEW.completed_at IS NOT NULL)
          OR (NEW.status IN ('completed','partial','failed') AND (NEW.completed_at IS NULL OR
              NEW.completed_at < NEW.started_at OR NEW.report IS NULL OR NEW.report_sha256 IS NULL)) THEN
          RAISE EXCEPTION 'Invalid assessment finalization';
        END IF;
        IF NEW.report IS NOT NULL AND octet_length(NEW.report::text)>12582912 THEN
          RAISE EXCEPTION 'Assessment report exceeds storage bound';
        END IF;
        RETURN NEW;
      END; $$;
      CREATE TRIGGER trg_repository_assessments_guard BEFORE UPDATE OR DELETE ON repository_assessments
        FOR EACH ROW EXECUTE FUNCTION securesphere_guard_assessment();
      CREATE TRIGGER trg_repository_assessments_no_truncate BEFORE TRUNCATE ON repository_assessments
        FOR EACH STATEMENT EXECUTE FUNCTION securesphere_reject_immutable_mutation();
      DO $$ BEGIN
        IF EXISTS (SELECT FROM pg_roles WHERE rolname='securesphere_app') THEN
          GRANT SELECT,INSERT,UPDATE ON repository_assessments,assessment_worker_state TO securesphere_app;
        END IF;
      END $$;
    """)

def downgrade():
    op.drop_table('assessment_worker_state')
    op.drop_table('repository_assessments')
    op.execute('DROP FUNCTION securesphere_guard_assessment()')
