"""Storage for the hosted assessment service, separate from local releases."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, Integer, JSON, String, Uuid, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class HostedOrganization(Base):
    __tablename__ = 'hosted_organizations'

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(120))


class HostedMember(Base):
    __tablename__ = 'hosted_members'
    __table_args__ = (CheckConstraint("role IN ('member', 'viewer')", name='ck_hosted_member_role'),)

    subject: Mapped[str] = mapped_column(String(255), primary_key=True)
    organization_id: Mapped[str] = mapped_column(ForeignKey('hosted_organizations.id'), index=True)
    role: Mapped[str] = mapped_column(String(20))


class HostedAssessment(Base):
    __tablename__ = 'hosted_assessments'
    __table_args__ = (
        CheckConstraint("status IN ('queued','running','completed','partial','failed')", name='ck_hosted_assessment_status'),
        Index('ix_hosted_assessments_org_created', 'organization_id', 'created_at', 'id'),
        Index('ix_hosted_assessments_queue', 'status', 'created_at', 'id'),
        Index('ix_hosted_assessments_lease', 'status', 'lease_expires_at'),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    assessment_id: Mapped[str] = mapped_column(String(29), unique=True)
    organization_id: Mapped[str] = mapped_column(ForeignKey('hosted_organizations.id'))
    submitted_by: Mapped[str] = mapped_column(String(255))
    repository_url: Mapped[str] = mapped_column(String(300))
    ref: Mapped[str | None] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(20), default='queued')
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    lease_id: Mapped[str | None] = mapped_column(String(64))
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    progress: Mapped[dict] = mapped_column(JSON, default=dict)
    summary: Mapped[dict] = mapped_column(JSON, default=dict)
    report: Mapped[dict | None] = mapped_column(JSON)
    report_sha256: Mapped[str | None] = mapped_column(String(64))
    commit_sha: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class HostedWorker(Base):
    __tablename__ = 'hosted_workers'

    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
