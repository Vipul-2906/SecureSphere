from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import insert, select
from sqlalchemy.orm import Session

from app.db.models import PolicyDecision, policy_decision_evidence


def create_policy_decision(
    session: Session,
    *,
    pipeline_run_id: UUID,
    policy_id: str,
    policy_version: str,
    decision: str,
    rationale: str,
    details: dict | None = None,
) -> PolicyDecision:
    """Create an unfinalized policy decision without committing."""
    policy_record = PolicyDecision(
        pipeline_run_id=pipeline_run_id,
        policy_id=policy_id,
        policy_version=policy_version,
        decision=decision,
        rationale=rationale,
        details=details or {},
        finalized_at=None,
    )

    session.add(policy_record)
    session.flush()

    return policy_record


def add_evidence_to_policy_decision(
    session: Session,
    *,
    policy_decision_id: UUID,
    evidence_record_id: UUID,
) -> None:
    """Associate evidence with a decision before it is finalized."""
    statement = insert(policy_decision_evidence).values(
        policy_decision_id=policy_decision_id,
        evidence_record_id=evidence_record_id,
    )
    session.execute(statement)
    session.flush()


def finalize_policy_decision(
    session: Session,
    policy_decision_id: UUID,
) -> PolicyDecision:
    """Finalize a decision once; PostgreSQL enforces immutability."""
    statement = select(PolicyDecision).where(
        PolicyDecision.id == policy_decision_id
    )
    policy_record = session.execute(statement).scalar_one()

    if policy_record.finalized_at is not None:
        raise ValueError("Policy decision has already been finalized")

    policy_record.finalized_at = datetime.now(timezone.utc)
    session.flush()

    # The database trigger supplies the authoritative finalization time.
    session.refresh(policy_record)

    return policy_record


def get_policy_decision(
    session: Session,
    policy_decision_id: UUID,
) -> PolicyDecision | None:
    """Retrieve a policy decision by its internal UUID."""
    statement = select(PolicyDecision).where(
        PolicyDecision.id == policy_decision_id
    )
    return session.execute(statement).scalar_one_or_none()
