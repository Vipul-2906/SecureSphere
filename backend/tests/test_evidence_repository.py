from unittest.mock import Mock
from uuid import uuid4

from app.db.models import EvidenceRecord
from app.repositories.evidence_repository import (
    create_evidence_record,
    get_evidence_by_external_id,
    list_evidence_for_pipeline_run,
)


def test_create_evidence_adds_and_flushes_without_commit():
    session = Mock()
    pipeline_run_id = uuid4()
    digest = "a" * 64
    payload = {"scanner": "gitleaks", "findings": []}

    result = create_evidence_record(
        session,
        evidence_id="ev-test-001",
        pipeline_run_id=pipeline_run_id,
        stage="source",
        status="pass",
        findings_count=0,
        content_sha256=digest,
        tool_name="gitleaks",
        summary="No secrets detected",
        payload=payload,
    )

    session.add.assert_called_once_with(result)
    session.flush.assert_called_once()
    session.commit.assert_not_called()

    assert isinstance(result, EvidenceRecord)
    assert result.evidence_id == "ev-test-001"
    assert result.pipeline_run_id == pipeline_run_id
    assert result.content_sha256 == digest
    assert result.payload == payload


def test_get_evidence_by_external_id_returns_matching_record():
    session = Mock()
    expected = Mock(spec=EvidenceRecord)
    session.execute.return_value.scalar_one_or_none.return_value = expected

    result = get_evidence_by_external_id(session, "ev-test-001")

    assert result is expected
    session.execute.assert_called_once()


def test_list_evidence_for_pipeline_run_returns_records():
    session = Mock()
    expected = [Mock(spec=EvidenceRecord), Mock(spec=EvidenceRecord)]
    session.execute.return_value.scalars.return_value.all.return_value = expected
    pipeline_run_id = uuid4()

    result = list_evidence_for_pipeline_run(session, pipeline_run_id)

    assert result == expected
    session.execute.assert_called_once()
