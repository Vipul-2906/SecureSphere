"""PostgreSQL queue with expiring leases and fenced report writes."""

from datetime import UTC, datetime, timedelta
import hashlib
import re
import secrets

from sqlalchemy import and_, or_, select

from app.assessments import TERMINAL, canonical_report
from app.assessment_worker import failure_report
from app.db.hosted import HostedAssessment


LEASE_DURATION = timedelta(minutes=20)
WORKER_FRESHNESS = timedelta(seconds=60)
MAX_ATTEMPTS = 2
MAX_REPORT_BYTES = 8 * 1024 * 1024


def finish(row, report, now):
    row.report = report
    row.report_sha256 = hashlib.sha256(canonical_report(report)).hexdigest()
    row.status = report['status']
    row.commit_sha = report.get('commit')
    row.summary = {**report['summary'], 'decision': report['decision']}
    row.completed_at = now
    row.lease_expires_at = None
    row.progress = {'stage': 'finished', 'message': 'Review the assessment findings and coverage.'}


def claim(session, now):
    candidate = session.scalar(select(HostedAssessment).where(or_(
        HostedAssessment.status == 'queued',
        and_(HostedAssessment.status == 'running', HostedAssessment.lease_expires_at <= now),
    )).order_by(HostedAssessment.created_at, HostedAssessment.id).with_for_update(skip_locked=True).limit(1))
    if candidate is None:
        return None
    if candidate.attempts >= MAX_ATTEMPTS:
        finish(candidate, failure_report('The worker lease expired twice before the scan finished.'), now)
        return None
    candidate.status = 'running'
    candidate.attempts += 1
    candidate.started_at = candidate.started_at or now
    candidate.lease_id = secrets.token_urlsafe(32)
    candidate.lease_expires_at = now + LEASE_DURATION
    candidate.progress = {'stage': 'starting', 'message': 'Preparing a bounded repository snapshot.'}
    return {'assessment_id': candidate.assessment_id, 'repository_url': candidate.repository_url,
            'ref': candidate.ref, 'lease_id': candidate.lease_id}


def valid_result(row, report):
    if (report.get('status') not in TERMINAL
            or report.get('decision') not in {'no_findings', 'review', 'blocked', 'incomplete'}
            or report.get('scope') != 'repository_snapshot'
            or report.get('repository_url') != row.repository_url or report.get('ref') != row.ref
            or not isinstance(report.get('summary'), dict)
            or not isinstance(report.get('findings'), list)
            or len(report['findings']) > 1500):
        return False
    commit = report.get('commit')
    if report['status'] == 'failed':
        return report['decision'] == 'incomplete' and commit is None and not report['findings']
    return isinstance(commit, str) and re.fullmatch(r'[a-f0-9]{40,64}', commit) is not None


def utc(value):
    return value if value.tzinfo else value.replace(tzinfo=UTC)
