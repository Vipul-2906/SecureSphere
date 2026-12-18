from unittest.mock import Mock
from uuid import uuid4

from app.db.models import PipelineRun
from app.repositories.pipeline_run_repository import (
    create_pipeline_run,
    get_pipeline_run_by_external_id,
    get_pipeline_run_by_id,
)


def test_create_pipeline_run_adds_and_flushes_without_commit():
    session = Mock()

    result = create_pipeline_run(
        session,
        external_run_id="run-test-001",
        repository="SecureSphere",
        commit_sha="a" * 40,
        metadata={"trigger": "manual"},
    )

    session.add.assert_called_once_with(result)
    session.flush.assert_called_once()
    session.commit.assert_not_called()

    assert isinstance(result, PipelineRun)
    assert result.external_run_id == "run-test-001"
    assert result.repository == "SecureSphere"
    assert result.commit_sha == "a" * 40
    assert result.status == "created"
    assert result.metadata_json == {"trigger": "manual"}


def test_get_pipeline_run_by_id_returns_matching_record():
    session = Mock()
    expected = Mock(spec=PipelineRun)
    session.execute.return_value.scalar_one_or_none.return_value = expected
    pipeline_run_id = uuid4()

    result = get_pipeline_run_by_id(session, pipeline_run_id)

    assert result is expected
    session.execute.assert_called_once()


def test_get_pipeline_run_by_external_id_returns_matching_record():
    session = Mock()
    expected = Mock(spec=PipelineRun)
    session.execute.return_value.scalar_one_or_none.return_value = expected

    result = get_pipeline_run_by_external_id(session, "run-test-001")

    assert result is expected
    session.execute.assert_called_once()
