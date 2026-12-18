"""Create organization-scoped hosted assessment storage."""

from alembic import op
import sqlalchemy as sa

revision = '2ad810ed6be1'
down_revision = '8ce46f391b2d'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table('hosted_organizations',
                    sa.Column('id', sa.String(64), primary_key=True),
                    sa.Column('name', sa.String(120), nullable=False))
    op.create_table('hosted_members',
                    sa.Column('subject', sa.String(255), primary_key=True),
                    sa.Column('organization_id', sa.String(64), sa.ForeignKey('hosted_organizations.id'), nullable=False),
                    sa.Column('role', sa.String(20), nullable=False),
                    sa.CheckConstraint("role IN ('member','viewer')", name='ck_hosted_member_role'))
    op.create_index('ix_hosted_members_organization_id', 'hosted_members', ['organization_id'])
    op.create_table('hosted_assessments',
                    sa.Column('id', sa.Uuid, primary_key=True),
                    sa.Column('assessment_id', sa.String(29), nullable=False, unique=True),
                    sa.Column('organization_id', sa.String(64), sa.ForeignKey('hosted_organizations.id'), nullable=False),
                    sa.Column('submitted_by', sa.String(255), nullable=False),
                    sa.Column('repository_url', sa.String(300), nullable=False),
                    sa.Column('ref', sa.String(200)),
                    sa.Column('status', sa.String(20), nullable=False),
                    sa.Column('attempts', sa.Integer, nullable=False),
                    sa.Column('lease_id', sa.String(64)),
                    sa.Column('lease_expires_at', sa.DateTime(timezone=True)),
                    sa.Column('progress', sa.JSON, nullable=False),
                    sa.Column('summary', sa.JSON, nullable=False),
                    sa.Column('report', sa.JSON),
                    sa.Column('report_sha256', sa.String(64)),
                    sa.Column('commit_sha', sa.String(64)),
                    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
                    sa.Column('started_at', sa.DateTime(timezone=True)),
                    sa.Column('completed_at', sa.DateTime(timezone=True)),
                    sa.CheckConstraint("status IN ('queued','running','completed','partial','failed')",
                                       name='ck_hosted_assessment_status'))
    op.create_index('ix_hosted_assessments_org_created', 'hosted_assessments', ['organization_id','created_at','id'])
    op.create_index('ix_hosted_assessments_queue', 'hosted_assessments', ['status','created_at','id'])
    op.create_index('ix_hosted_assessments_lease', 'hosted_assessments', ['status','lease_expires_at'])
    op.create_table('hosted_workers',
                    sa.Column('name', sa.String(64), primary_key=True),
                    sa.Column('last_seen', sa.DateTime(timezone=True), nullable=False))


def downgrade():
    for name in ('hosted_workers', 'hosted_assessments', 'hosted_members', 'hosted_organizations'):
        op.drop_table(name)
