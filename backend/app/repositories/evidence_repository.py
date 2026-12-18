from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import EvidenceRecord


def create_evidence_record(
    session: Session,
    *,
    evidence_id: str,
    pipeline_run_id: UUID,
    stage: str,
    status: str,
    findings_count: int,
    content_sha256: str,
    tool_name: str,
    summary: str,
    payload: dict,
) -> EvidenceRecord:
    """Add immutable evidence without committing the transaction."""
    evidence = EvidenceRecord(
        evidence_id=evidence_id,
        pipeline_run_id=pipeline_run_id,
        stage=stage,
        status=status,
        findings_count=findings_count,
        content_sha256=content_sha256,
        tool_name=tool_name,
        summary=summary,
        payload=payload,
    )

    session.add(evidence)
    session.flush()

    return evidence


def get_evidence_by_external_id(
    session: Session,
    evidence_id: str,
) -> EvidenceRecord | None:
    """Retrieve evidence using its external identifier."""
    statement = select(EvidenceRecord).where(
        EvidenceRecord.evidence_id == evidence_id
    )
    return session.execute(statement).scalar_one_or_none()


def list_evidence_for_pipeline_run(
    session: Session,
    pipeline_run_id: UUID,
) -> list[EvidenceRecord]:
    """List evidence belonging to a pipeline run in creation order."""
    statement = (
        select(EvidenceRecord)
        .where(EvidenceRecord.pipeline_run_id == pipeline_run_id)
        .order_by(EvidenceRecord.created_at, EvidenceRecord.id)
    )
    return list(session.execute(statement).scalars().all())
