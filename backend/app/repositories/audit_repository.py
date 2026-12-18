from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import AuditEvent


def create_audit_event(
    session: Session,
    *,
    event_type: str,
    actor: str,
    details: dict | None = None,
    pipeline_run_id: UUID | None = None,
    evidence_record_id: UUID | None = None,
    policy_decision_id: UUID | None = None,
) -> AuditEvent:
    """Append an audit event without committing the transaction."""
    event = AuditEvent(
        event_type=event_type,
        actor=actor,
        details=details or {},
        pipeline_run_id=pipeline_run_id,
        evidence_record_id=evidence_record_id,
        policy_decision_id=policy_decision_id,
    )

    session.add(event)
    session.flush()

    return event


def list_audit_events_for_pipeline_run(
    session: Session,
    pipeline_run_id: UUID,
) -> list[AuditEvent]:
    """List audit events for a pipeline run in creation order."""
    statement = (
        select(AuditEvent)
        .where(AuditEvent.pipeline_run_id == pipeline_run_id)
        .order_by(AuditEvent.created_at, AuditEvent.id)
    )
    return list(session.execute(statement).scalars().all())
