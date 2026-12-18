"""Operator commands for hosted membership and report retention."""

import argparse
from datetime import UTC, datetime, timedelta
import json
import re

from sqlalchemy import delete, func, select

from app.assessments import TERMINAL
from app.db.hosted import HostedAssessment, HostedMember, HostedOrganization, HostedWorker
from app.db.session import get_session_factory
from app.hosted_jobs import WORKER_FRESHNESS, utc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    organization = commands.add_parser('organization')
    organization.add_argument('id')
    organization.add_argument('name')
    member = commands.add_parser('member')
    member.add_argument('subject')
    member.add_argument('organization')
    member.add_argument('role', choices=('member', 'viewer'))
    revoke = commands.add_parser('revoke')
    revoke.add_argument('subject')
    purge = commands.add_parser('purge')
    purge.add_argument('--days', type=int, required=True)
    commands.add_parser('status')
    args = parser.parse_args()

    with get_session_factory()() as db, db.begin():
        if args.command == 'organization':
            if not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,63}', args.id) or not 1 <= len(args.name) <= 120:
                parser.error('Use a lowercase organization ID, and a name up to 120 characters.')
            db.merge(HostedOrganization(id=args.id, name=args.name))
        elif args.command == 'member':
            if not re.fullmatch(r'[\x21-\x7e]{1,255}', args.subject) or db.get(HostedOrganization, args.organization) is None:
                parser.error('Use an exact OIDC subject and an existing organization ID.')
            db.merge(HostedMember(subject=args.subject, organization_id=args.organization, role=args.role))
        elif args.command == 'revoke':
            db.execute(delete(HostedMember).where(HostedMember.subject == args.subject))
        elif args.command == 'status':
            now = datetime.now(UTC)
            jobs = dict(db.execute(select(HostedAssessment.status, func.count()).group_by(HostedAssessment.status)).all())
            oldest = db.scalar(select(func.min(HostedAssessment.created_at)).where(HostedAssessment.status == 'queued'))
            expired = db.scalar(select(func.count()).select_from(HostedAssessment).where(
                HostedAssessment.status == 'running', HostedAssessment.lease_expires_at <= now))
            workers = db.scalar(select(func.count()).select_from(HostedWorker).where(
                HostedWorker.last_seen > now - WORKER_FRESHNESS))
            print(json.dumps({'jobs': jobs, 'workers_online': workers, 'expired_leases': expired,
                              'oldest_queued_seconds': int((now - utc(oldest)).total_seconds()) if oldest else None}))
        elif args.command == 'purge':
            if not 1 <= args.days <= 3650:
                parser.error('Choose a retention period between 1 and 3650 days.')
            now = datetime.now(UTC)
            result = db.execute(delete(HostedAssessment).where(HostedAssessment.status.in_(TERMINAL),
                                                              HostedAssessment.completed_at < now - timedelta(days=args.days)))
            db.execute(delete(HostedWorker).where(HostedWorker.last_seen < now - timedelta(days=1)))
            print(f'Purged {result.rowcount} expired hosted reports.')


if __name__ == '__main__':
    main()
