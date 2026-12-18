"""Browser test fixture only. Refuses non-local or non-test database targets."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import sys

from sqlalchemy import create_engine, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

project = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(project / 'backend'))
from app.db.models import AuditEvent, EvidenceRecord, PipelineRun, PolicyDecision, policy_decision_evidence

url = os.environ['SECURESPHERE_TEST_DATABASE_URL']
target = make_url(url)
if target.host not in {'127.0.0.1','localhost'} or not target.database.endswith('_reporting'):
    raise SystemExit('Use a disposable local database ending in _reporting.')
engine = create_engine(url)
with Session(engine) as session, session.begin():
    if session.execute(select(PipelineRun.id).where(PipelineRun.external_run_id=='browser-run-000')).first():
        raise SystemExit('Browser fixture already exists. Recreate the disposable test database before rerunning.')
    now=datetime.now(timezone.utc)
    runs=[PipelineRun(external_run_id=f'browser-run-{n:03}',repository='<script>window.injected=true</script>',
        commit_sha='a'*40,status='completed' if n%2==0 else 'failed',created_at=now-timedelta(seconds=n),
        started_at=now-timedelta(seconds=n+1),completed_at=now-timedelta(seconds=n)) for n in range(28)]
    session.add_all(runs);session.flush()
    evidence=[]
    for stage in ['source','container']:
        payload={'stage':stage,'summary':'Controlled browser fixture · café','details':{'image_digest':'sha256:'+'b'*64},'unsafe_text':'<img src=x onerror=window.injected=true>'}
        row=EvidenceRecord(evidence_id='browser-evidence-'+stage,pipeline_run_id=runs[0].id,stage=stage,status='pass',
            tool_name='browser-fixture',findings_count=0,summary='Controlled browser fixture',payload=payload,
            content_sha256=hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest())
        session.add(row);session.flush();evidence.append(row)
    for run,policy,decision,scope in [(runs[0],'securesphere-verification-gate','allow','verification'),
        (runs[1],'securesphere-runtime-trust','deny','runtime-image-revocation')]:
        row=PolicyDecision(pipeline_run_id=run.id,policy_id=policy,policy_version='fixture',decision=decision,
            rationale='Controlled browser fixture',details={'policy_scope':scope,'image_digest':'sha256:'+'b'*64})
        session.add(row);session.flush()
        for item in evidence:session.execute(policy_decision_evidence.insert().values(policy_decision_id=row.id,evidence_record_id=item.id))
        row.finalized_at=now;session.flush()
    session.add(AuditEvent(event_type='runtime.alert_uncorrelated',actor='browser-fixture',details={'reason':'controlled missing Pod'}))
engine.dispose()
os.environ['SECURESPHERE_DATABASE_URL']=url
os.environ['SECURESPHERE_REPORTING_TOKEN']='browser-reporting-'+'r'*40
os.environ['SECURESPHERE_METRICS_TOKEN']='browser-metrics-'+'m'*40
os.environ['SECURESPHERE_API_KEY']='browser-write-'+'w'*40
if __name__=='__main__':
    import uvicorn
    uvicorn.run('app.main:app',host='0.0.0.0' if os.environ.get('SECURESPHERE_BROWSER_BIND_ALL')=='true' else '127.0.0.1',
                port=8019,access_log=False)
