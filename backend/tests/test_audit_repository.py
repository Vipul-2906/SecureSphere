from unittest.mock import Mock
from uuid import uuid4

from app.db.models import AuditEvent
from app.repositories.audit_repository import (
    create_audit_event,
    list_audit_events_for_pipeline_run,
)


def test_create_audit_event_adds_and_flushes_without_commit():
    session = Mock()
    pipeline_run_id = uuid4()
    evidence_record_id = uuid4()
    details = {"status": "pass", "findings_count": 0}

    result = create_audit_event(
        session,
        event_type="evidence.accepted",
        actor="securesphere-api",
        details=details,
        pipeline_run_id=pipeline_run_id,
        evidence_record_id=evidence_record_id,
    )

    session.add.assert_called_once_with(result)
    session.flush.assert_called_once()
    session.commit.assert_not_called()

    assert isinstance(result, AuditEvent)
    assert result.event_type == "evidence.accepted"
    assert result.actor == "securesphere-api"
    assert result.pipeline_run_id == pipeline_run_id
    assert result.evidence_record_id == evidence_record_id
    assert result.details == details


def test_create_audit_event_supports_events_without_pipeline_run():
    session = Mock()

    result = create_audit_event(
        session,
        event_type="system.configuration_checked",
        actor="securesphere-api",
    )

    assert result.pipeline_run_id is None
    assert result.details == {}
    session.add.assert_called_once_with(result)
    session.flush.assert_called_once()
    session.commit.assert_not_called()


def test_list_audit_events_for_pipeline_run_returns_events():
    session = Mock()
    expected = [Mock(spec=AuditEvent), Mock(spec=AuditEvent)]
    session.execute.return_value.scalars.return_value.all.return_value = expected

    result = list_audit_events_for_pipeline_run(session, uuid4())

    assert result == expected
    session.execute.assert_called_once()
