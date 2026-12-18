from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import PipelineRun


def create_pipeline_run(
    session: Session,
    *,
    external_run_id: str,
    repository: str | None = None,
    commit_sha: str | None = None,
    metadata: dict | None = None,
) -> PipelineRun:
    """Add a new pipeline run without committing the transaction."""
    pipeline_run = PipelineRun(
        external_run_id=external_run_id,
        repository=repository,
        commit_sha=commit_sha,
        status="created",
        metadata_json=metadata or {},
    )

    session.add(pipeline_run)
    session.flush()

    return pipeline_run


def get_pipeline_run_by_id(
    session: Session,
    pipeline_run_id: UUID,
) -> PipelineRun | None:
    """Retrieve a pipeline run by its internal UUID."""
    statement = select(PipelineRun).where(
        PipelineRun.id == pipeline_run_id
    )
    return session.execute(statement).scalar_one_or_none()


def get_pipeline_run_by_external_id(
    session: Session,
    external_run_id: str,
) -> PipelineRun | None:
    """Retrieve a pipeline run by its external identifier."""
    statement = select(PipelineRun).where(
        PipelineRun.external_run_id == external_run_id
    )
    return session.execute(statement).scalar_one_or_none()
