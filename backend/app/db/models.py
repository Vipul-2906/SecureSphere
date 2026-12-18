import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Table,
    Column,
    text,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import Uuid

from app.db.base import Base


# Records which evidence items were considered for each policy decision.
policy_decision_evidence = Table(
    "policy_decision_evidence",
    Base.metadata,
    Column(
        "policy_decision_id",
        Uuid(as_uuid=True),
        ForeignKey("policy_decisions.id", ondelete="RESTRICT"),
        primary_key=True,
    ),
    Column(
        "evidence_record_id",
        Uuid(as_uuid=True),
        ForeignKey("evidence_records.id", ondelete="RESTRICT"),
        primary_key=True,
    ),
)


class PipelineRun(Base):
    __tablename__ = "pipeline_runs"

    __table_args__ = (
        UniqueConstraint("external_run_id", name="uq_pipeline_runs_external_id"),
        CheckConstraint(
            "status IN ('created', 'running', 'completed', 'failed')",
            name="ck_pipeline_runs_status",
        ),
        Index("ix_pipeline_runs_created_at", "created_at"),
        Index("ix_pipeline_runs_status_created", "status", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    external_run_id: Mapped[str] = mapped_column(String(100), nullable=False)
    repository: Mapped[str | None] = mapped_column(String(255))
    commit_sha: Mapped[str | None] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default="created", server_default=text("'created'")
    )
    metadata_json: Mapped[dict] = mapped_column(
        "metadata", JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class EvidenceRecord(Base):
    __tablename__ = "evidence_records"

    __table_args__ = (
        UniqueConstraint("evidence_id", name="uq_evidence_records_external_id"),
        CheckConstraint(
            "stage IN ('source', 'dependency', 'sbom', 'build', "
            "'signing', 'container', 'deployment', 'runtime')",
            name="ck_evidence_records_stage",
        ),
        CheckConstraint(
            "status IN ('pass', 'warn', 'fail')",
            name="ck_evidence_records_status",
        ),
        CheckConstraint(
            "findings_count >= 0",
            name="ck_evidence_records_findings_nonnegative",
        ),
        CheckConstraint(
            "content_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_evidence_records_digest_format",
        ),
        Index("ix_evidence_records_pipeline_created", "pipeline_run_id", "created_at"),
        Index("ix_evidence_records_stage_status", "stage", "status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    evidence_id: Mapped[str] = mapped_column(String(100), nullable=False)
    pipeline_run_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("pipeline_runs.id", ondelete="RESTRICT"),
        nullable=False,
    )
    stage: Mapped[str] = mapped_column(String(30), nullable=False)
    status: Mapped[str] = mapped_column(String(10), nullable=False)
    tool_name: Mapped[str] = mapped_column(String(100), nullable=False)
    findings_count: Mapped[int] = mapped_column(Integer, nullable=False)
    summary: Mapped[str] = mapped_column(String(500), nullable=False)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class PolicyDecision(Base):
    __tablename__ = "policy_decisions"

    __table_args__ = (
        CheckConstraint(
            "decision IN ('allow', 'deny', 'review')",
            name="ck_policy_decisions_decision",
        ),
        Index("ix_policy_decisions_pipeline_created", "pipeline_run_id", "created_at"),
        Index("ix_policy_decisions_policy_version", "policy_id", "policy_version"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    pipeline_run_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("pipeline_runs.id", ondelete="RESTRICT"),
        nullable=False,
    )
    policy_id: Mapped[str] = mapped_column(String(100), nullable=False)
    policy_version: Mapped[str] = mapped_column(String(50), nullable=False)
    decision: Mapped[str] = mapped_column(String(10), nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    finalized_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True)
    )
    details: Mapped[dict] = mapped_column(
        JSONB, nullable=False, default=dict,
        server_default=text("'{}'::jsonb"),
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class AuditEvent(Base):
    __tablename__ = "audit_events"

    __table_args__ = (
        Index("ix_audit_events_pipeline_created", "pipeline_run_id", "created_at"),
        Index("ix_audit_events_type_created", "event_type", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    pipeline_run_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("pipeline_runs.id", ondelete="RESTRICT"),
    )
    evidence_record_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("evidence_records.id", ondelete="RESTRICT"),
    )
    policy_decision_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("policy_decisions.id", ondelete="RESTRICT"),
    )
    event_type: Mapped[str] = mapped_column(String(100), nullable=False)
    actor: Mapped[str] = mapped_column(String(100), nullable=False)
    details: Mapped[dict] = mapped_column(
        JSONB, nullable=False, default=dict,
        server_default=text("'{}'::jsonb"),
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class RepositoryAssessment(Base):
    __tablename__ = 'repository_assessments'
    __table_args__ = (
        UniqueConstraint('assessment_id', name='uq_repository_assessments_external_id'),
        CheckConstraint("status IN ('queued','running','completed','partial','failed')", name='ck_repository_assessments_status'),
        CheckConstraint("report_sha256 IS NULL OR report_sha256 ~ '^[0-9a-f]{64}$'", name='ck_repository_assessments_digest'),
        Index('ix_repository_assessments_created', 'created_at', 'id'),
        Index('ix_repository_assessments_queue', 'status', 'created_at'),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    assessment_id: Mapped[str] = mapped_column(String(100), nullable=False)
    repository_url: Mapped[str] = mapped_column(String(300), nullable=False)
    ref: Mapped[str | None] = mapped_column(String(200))
    commit_sha: Mapped[str | None] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(20), nullable=False, server_default=text("'queued'"))
    progress: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb"))
    summary: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb"))
    report: Mapped[dict | None] = mapped_column(JSONB)
    report_sha256: Mapped[str | None] = mapped_column(String(64))
    worker_id: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AssessmentWorkerState(Base):
    __tablename__ = 'assessment_worker_state'
    worker_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    busy: Mapped[bool] = mapped_column(nullable=False, default=False)
    private_repositories: Mapped[bool] = mapped_column(nullable=False, default=False)
