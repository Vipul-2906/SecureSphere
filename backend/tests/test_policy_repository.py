from datetime import datetime, timezone
from unittest.mock import Mock
from uuid import uuid4

import pytest

from app.db.models import PolicyDecision
from app.repositories.policy_repository import (
    add_evidence_to_policy_decision,
    create_policy_decision,
    finalize_policy_decision,
    get_policy_decision,
)


def test_create_policy_decision_starts_unfinalized():
    session = Mock()
    pipeline_run_id = uuid4()

    result = create_policy_decision(
        session,
        pipeline_run_id=pipeline_run_id,
        policy_id="release-policy",
        policy_version="1.0",
        decision="allow",
        rationale="All required checks passed",
        details={"checks_passed": 3},
    )

    session.add.assert_called_once_with(result)
    session.flush.assert_called_once()
    session.commit.assert_not_called()

    assert isinstance(result, PolicyDecision)
    assert result.pipeline_run_id == pipeline_run_id
    assert result.policy_id == "release-policy"
    assert result.decision == "allow"
    assert result.finalized_at is None


def test_add_evidence_to_policy_decision_flushes_without_commit():
    session = Mock()
    decision_id = uuid4()
    evidence_id = uuid4()

    add_evidence_to_policy_decision(
        session,
        policy_decision_id=decision_id,
        evidence_record_id=evidence_id,
    )

    session.execute.assert_called_once()
    session.flush.assert_called_once()
    session.commit.assert_not_called()


def test_finalize_policy_decision_sets_timestamp_and_refreshes():
    session = Mock()
    policy_record = Mock(spec=PolicyDecision)
    policy_record.finalized_at = None
    session.execute.return_value.scalar_one.return_value = policy_record

    result = finalize_policy_decision(session, uuid4())

    assert result is policy_record
    assert isinstance(policy_record.finalized_at, datetime)
    assert policy_record.finalized_at.tzinfo == timezone.utc
    session.flush.assert_called_once()
    session.refresh.assert_called_once_with(policy_record)
    session.commit.assert_not_called()


def test_finalize_policy_decision_rejects_already_finalized_record():
    session = Mock()
    policy_record = Mock(spec=PolicyDecision)
    policy_record.finalized_at = datetime.now(timezone.utc)
    session.execute.return_value.scalar_one.return_value = policy_record

    with pytest.raises(ValueError, match="already been finalized"):
        finalize_policy_decision(session, uuid4())

    session.flush.assert_not_called()
    session.refresh.assert_not_called()


def test_get_policy_decision_returns_matching_record():
    session = Mock()
    expected = Mock(spec=PolicyDecision)
    session.execute.return_value.scalar_one_or_none.return_value = expected

    result = get_policy_decision(session, uuid4())

    assert result is expected
    session.execute.assert_called_once()
