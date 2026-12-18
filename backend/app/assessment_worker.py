"""One durable assessment worker inside the trusted controller, never the public API."""
from datetime import datetime,timezone
import hashlib
import os
import re
from threading import Event,Thread
import uuid

from sqlalchemy import select,text
from sqlalchemy.dialects.postgresql import insert

from app.assessments import canonical_report
from app.db.models import RepositoryAssessment,AssessmentWorkerState,AuditEvent
from app.db.session import get_session_factory,get_engine

def failure_report(message):
    return {'scope':'repository_snapshot','status':'failed','decision':'incomplete','stages':[],
        'coverage':[],'findings':[],'errors':[message],'summary':{'total':0,'counts':{}}}

def finalize(session,row,report):
    if not isinstance(report,dict) or report.get('status') not in {'completed','partial','failed'}:
        report=failure_report('The scanner returned an invalid report. No security conclusion is available.')
    try:raw=canonical_report(report)
    except (ValueError,TypeError,UnicodeError,OverflowError):
        report=failure_report('The scanner returned an invalid report. No security conclusion is available.')
        raw=canonical_report(report)
    if len(raw)>8*1024*1024:
        report=failure_report('The bounded report size was exceeded. Narrow this repository and retry.')
        raw=canonical_report(report)
    report=dict(report)
    report['decision']={'pass':'no_findings','block':'blocked'}.get(report.get('decision'),report.get('decision','incomplete'))
    raw=canonical_report(report)
    row.report=report;row.report_sha256=hashlib.sha256(raw).hexdigest()
    row.status=report['status'];row.completed_at=datetime.now(timezone.utc)
    commit=report.get('commit')
    row.commit_sha=commit if isinstance(commit,str) and re.fullmatch(r'[a-f0-9]{40,64}',commit) else None
    summary=report.get('summary',{})
    row.summary={**(summary if isinstance(summary,dict) else {}),'decision':report['decision']}
    row.progress={'stage':'finished','message':'Assessment finished. Review findings and coverage.' if row.status!='failed' else 'Assessment could not finish. Review the reported errors.'}
    session.add(AuditEvent(event_type='assessment.finished',actor='assessment-worker',details={
        'assessment_id':row.assessment_id,'status':row.status,'report_sha256':row.report_sha256,'commit':row.commit_sha}))

class AssessmentWorker:
    def __init__(self,slot,active):
        self.slot=slot;self.active=active;self.stop=Event();self.ready=Event()
        self.identity='worker-'+uuid.uuid4().hex
        self.thread=Thread(target=self.run,name='repository-assessment-worker',daemon=True)
        self.pulse=Thread(target=self.heartbeat,name='repository-assessment-heartbeat',daemon=True)

    def start(self):
        self.thread.start();self.pulse.start();return self

    def close(self):
        self.stop.set();self.ready.clear()
        self.thread.join(timeout=2);self.pulse.join(timeout=2)

    def heartbeat(self):
        while not self.stop.is_set():
            if self.ready.is_set():
                try:
                    with get_session_factory()() as session,session.begin():
                        values={'worker_id':self.identity,'last_seen':datetime.now(timezone.utc),
                            'busy':self.active.is_set(),'private_repositories':bool(os.environ.get('SECURESPHERE_GITHUB_TOKEN_FILE'))}
                        session.execute(insert(AssessmentWorkerState).values(**values).on_conflict_do_update(
                            index_elements=['worker_id'],set_=values))
                except Exception:
                    pass  # Expiring heartbeat makes the API fail closed while storage is unavailable.
            self.stop.wait(5)
        try:
            with get_session_factory()() as session,session.begin():
                row=session.get(AssessmentWorkerState,self.identity)
                if row:row.last_seen=datetime(2000,1,1,tzinfo=timezone.utc)
        except Exception:pass

    def recover(self):
        # Called only while holding the exclusive database worker lock.
        with get_session_factory()() as session,session.begin():
            rows=session.scalars(select(RepositoryAssessment).where(RepositoryAssessment.status=='running').with_for_update()).all()
            for row in rows:
                finalize(session,row,failure_report('The worker restarted before this scan finished. Submit a new assessment; interrupted work is never reported as passing.'))

    def progress(self,identifier,value):
        if not isinstance(value,dict):return
        progress={key:str(value[key])[:500] for key in ('stage','message','status','name') if key in value}
        with get_session_factory()() as session,session.begin():
            row=session.scalar(select(RepositoryAssessment).where(RepositoryAssessment.assessment_id==identifier).with_for_update())
            if row and row.status=='running' and row.worker_id==self.identity:row.progress=progress

    def claim(self):
        with get_session_factory()() as session,session.begin():
            row=session.scalar(select(RepositoryAssessment).where(RepositoryAssessment.status=='queued')
                .order_by(RepositoryAssessment.created_at,RepositoryAssessment.id).with_for_update(skip_locked=True).limit(1))
            if row is None:return None
            row.status='running';row.started_at=datetime.now(timezone.utc);row.worker_id=self.identity
            row.progress={'stage':'starting','message':'Preparing an isolated repository snapshot.'}
            return row.assessment_id,row.repository_url,row.ref

    def process(self,job):
        identifier,url,ref=job
        from app.services.github_assessment import AssessmentError,assess_github_repository
        try:
            report=assess_github_repository(url,ref,progress=lambda value:self.progress(identifier,value))
        except AssessmentError as exc:
            report=failure_report(str(exc)[:500])
        except Exception:
            report=failure_report('The isolated scanner could not complete. Check worker availability, repository access and configured resource limits, then retry.')
        with get_session_factory()() as session,session.begin():
            row=session.scalar(select(RepositoryAssessment).where(RepositoryAssessment.assessment_id==identifier).with_for_update())
            if row and row.status=='running' and row.worker_id==self.identity:finalize(session,row,report)

    def run(self):
        while not self.stop.is_set():
            try:
                image=os.environ.get('SECURESPHERE_ASSESSMENT_IMAGE') or os.environ.get('SECURESPHERE_TRIVY_IMAGE','')
                if not re.fullmatch(r'(?:[a-zA-Z0-9./:_-]+@)?sha256:[a-f0-9]{64}',image):
                    self.stop.wait(5);continue
                with get_engine().connect().execution_options(isolation_level='AUTOCOMMIT') as lease:
                    if not lease.scalar(text('SELECT pg_try_advisory_lock(733002)')):
                        self.stop.wait(3);continue
                    try:
                        from app.services.github_assessment import cleanup_stale_assessment_resources
                        self.recover()
                        cleanup_stale_assessment_resources()
                        self.ready.set()
                        while not self.stop.is_set():
                            lease.execute(text('SELECT 1'))
                            if not self.slot.acquire(blocking=False):
                                self.stop.wait(1);continue
                            try:
                                job=self.claim()
                                if job:
                                    self.active.set();self.process(job)
                            finally:
                                self.active.clear();self.slot.release()
                            if not job:self.stop.wait(1)
                    finally:
                        self.ready.clear()
                        lease.execute(text('SELECT pg_advisory_unlock(733002)'))
            except Exception:
                self.ready.clear();self.stop.wait(3)

def start_assessment_worker(slot,active):
    return AssessmentWorker(slot,active).start()
