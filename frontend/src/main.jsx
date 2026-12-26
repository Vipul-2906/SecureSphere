import React, { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import './style.css';
import AssessmentApp from './assessment/AssessmentApp.jsx';

const base = '/api/v1/reporting';
const stages = ['source','dependency','sbom','build','signing','container','deployment','runtime'];
const date = value => value ? new Date(value).toLocaleString() : '—';
const short = value => value ? `${value.slice(0,12)}…` : '—';
function Badge({value}) { return <span className={`badge ${['pass','allow','completed','valid'].includes(value) ? 'good' : ['fail','deny','failed','untrusted','mismatch'].includes(value) ? 'bad' : 'neutral'}`}>{value?.replaceAll('_',' ') || 'not recorded'}</span>; }
function ErrorBox({error}) { return error && <p role="alert" className="error">{error}</p>; }
function Json({value}) { return <pre>{JSON.stringify(value, null, 2)}</pre>; }

function App() {
  const [token, setToken] = useState('');
  const [entry, setEntry] = useState('');
  const [loginError, setLoginError] = useState('');
  const [connecting, setConnecting] = useState(false);
  async function request(path, signal, credential=token) {
    const response = await fetch(base + path, {headers: {Authorization: `Bearer ${credential}`},
      cache: 'no-store', credentials: 'omit', redirect: 'error',
      signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(10000)]) : AbortSignal.timeout(10000)});
    if (!response.ok) throw new Error(response.status === 401 ? 'Session rejected. Disconnect and enter a valid reporting token.' :
      response.status === 404 ? 'The requested record was not found.' : response.status === 503 ? 'Reporting is unavailable. Check database and token configuration.' : `Request failed (${response.status}).`);
    return response.json();
  }
  async function connect(event) {
    event.preventDefault(); setConnecting(true); setLoginError('');
    try { await request('/summary', undefined, entry); setToken(entry); setEntry(''); }
    catch (err) { setLoginError(err.message); }
    finally { setConnecting(false); }
  }
  return <div className="shell"><aside><a className="brand" href="/dashboard/"><span className="logo">S</span>SecureSphere</a>
    <div className="eyebrow">SUPPLY CHAIN SECURITY</div><div className="nav-active">◈ &nbsp; Evidence console</div>
    <div className="sidebar-note"><span className="dot"/> Reporting workspace<p>Eight stages. One evidence trail.</p><small>Version 0.8.0</small></div></aside>
    <main><header><div><div className="eyebrow">OBSERVE / INVESTIGATE</div><h1>Evidence console</h1></div><span className="readonly">Read only</span></header>
    {!token ? <section className="login"><div className="eyebrow">OPERATOR ACCESS</div><h2>Follow the evidence.</h2><p>Browse verification runs, policy decisions and runtime trust withdrawal.</p>
      <form onSubmit={connect}><label htmlFor="token">Reporting token</label><input id="token" type="password" autoComplete="off" value={entry} required maxLength={256} onChange={e=>setEntry(e.target.value)}/>
      <button disabled={connecting}>{connecting ? 'Connecting…' : 'Open workspace'}</button></form><ErrorBox error={loginError}/>
      <p className="muted">Use the dedicated reporting credential. It stays in this page’s memory and is cleared on reload or disconnect.</p></section> :
      <Workspace request={request} disconnect={()=>setToken('')}/>}
    <footer>Reporting does not authorize deployment. No runtime alerts does not prove integrity or sensor coverage.</footer></main></div>;
}

function Workspace({request, disconnect}) {
  const [summary,setSummary] = useState(null), [error,setError] = useState(''), [revision,setRevision] = useState(0);
  const [tab,setTab] = useState('runs'), [selected,setSelected] = useState(null);
  useEffect(()=>{const c=new AbortController();setSummary(null);setError('');request('/summary',c.signal).then(setSummary).catch(e=>{if(!c.signal.aborted)setError(e.message);});return()=>c.abort();},[revision]);
  return <><div className="toolbar"><p className="muted">{summary ? `Database snapshot · ${date(summary.observed_at)}` : 'Loading database snapshot…'}</p>
    <div><button className="secondary" onClick={()=>setRevision(v=>v+1)}>Refresh</button><button className="secondary" onClick={disconnect}>Disconnect</button></div></div>
    <ErrorBox error={error}/>{summary && <div className="stats">
      <Stat label="Verification runs" value={Object.values(summary.runs).reduce((a,b)=>a+b,0)} note={`${summary.runs.running} running`}/>
      <Stat label="Completed workflows" value={summary.runs.completed} note="Selected checks passed"/>
      <Stat label="Failed workflows" value={summary.runs.failed} note="Verification did not pass"/>
      <Stat label="Revoked image digests" value={summary.runtime_revoked_images} note="Finalized runtime denial" danger/>
    </div>}
    {summary&&<p className="notice">Configured verification: {summary.verification_stages?.join(' → ')}. Deployment admission and runtime monitoring add evidence after an approved image is deployed.</p>}
    <div className="tabs" role="tablist" aria-label="Workspace"><button role="tab" aria-selected={tab==='runs'} onClick={()=>setTab('runs')}>Pipeline runs</button><button role="tab" aria-selected={tab==='audit'} onClick={()=>setTab('audit')}>Audit events</button></div>
    {tab==='audit' ? <Audit key={`audit-${revision}`} request={request}/> : selected ? <Run key={`${selected}-${revision}`} id={selected} request={request} back={()=>setSelected(null)}/> : <Runs key={revision} request={request} select={setSelected}/>}
  </>;
}
function Stat({label,value,note,danger}) {return <section className={`stat ${danger?'danger':''}`}><span>{label}</span><strong>{value}</strong><small>{note}</small></section>;}

function usePage(request,path) {
  const [page,setPage]=useState(null),[error,setError]=useState(''),[busy,setBusy]=useState(false);
  useEffect(()=>{const c=new AbortController();setPage(null);setError('');setBusy(true);request(path,c.signal).then(setPage).catch(e=>{if(!c.signal.aborted)setError(e.message);}).finally(()=>{if(!c.signal.aborted)setBusy(false);});return()=>c.abort();},[path]);
  async function more(){setBusy(true);setError('');try{const next=await request(path+`${path.includes('?')?'&':'?'}cursor=${encodeURIComponent(page.next_cursor)}`);setPage(old=>({items:[...old.items,...next.items],next_cursor:next.next_cursor}));}catch(e){setError(e.message);}finally{setBusy(false);}}
  return {items:page?.items||[],error,busy,more,hasMore:!!page?.next_cursor,loaded:!!page};
}
function PageEnd({page}) {return <><ErrorBox error={page.error}/>{page.busy && <p role="status" className="muted">Loading records…</p>}{page.loaded && !page.items.length && <p className="empty">No matching records.</p>}{page.hasMore && <button className="secondary load-more" onClick={page.more} disabled={page.busy}>Load more</button>}</>;}
function Runs({request,select}) {
  const [status,setStatus]=useState(''),[query,setQuery]=useState(''),[q,setQ]=useState('');
  const page=usePage(request,`/runs?status=${status || ''}&q=${encodeURIComponent(q)}`.replace('status=&',''));
  return <section className="panel"><div className="section-heading"><div><h2>Verification history</h2><p className="muted">Newest first. A workflow result is separate from deployment authority.</p></div></div>
    <form className="filters" onSubmit={e=>{e.preventDefault();setQ(query);}}><input aria-label="Search run ID" placeholder="Search run ID" maxLength={120} value={query} onChange={e=>setQuery(e.target.value)}/><select aria-label="Workflow status" value={status} onChange={e=>setStatus(e.target.value)}><option value="">All workflow statuses</option>{['created','running','completed','failed'].map(v=><option key={v}>{v}</option>)}</select><button className="secondary">Search</button></form>
    <div className="table-wrap"><table><thead><tr><th>Run / repository</th><th>Commit</th><th>Workflow</th><th>Created</th></tr></thead><tbody>{page.items.map(r=><tr key={r.run_id}><td><button className="link" onClick={()=>select(r.run_id)}>{r.run_id}</button><small className="subline">{r.repository || 'Repository not recorded'}</small></td><td className="mono" title={r.commit_sha}>{short(r.commit_sha)}</td><td><Badge value={r.status}/></td><td>{date(r.created_at)}</td></tr>)}</tbody></table></div><PageEnd page={page}/></section>;
}
function Run({id,request,back}) {
  const [run,setRun]=useState(null),[error,setError]=useState(''),[tab,setTab]=useState('evidence');
  useEffect(()=>{const c=new AbortController();request(`/runs/${encodeURIComponent(id)}`,c.signal).then(setRun).catch(e=>{if(!c.signal.aborted)setError(e.message);});return()=>c.abort();},[id]);
  return <><button className="link back" onClick={back}>← All pipeline runs</button><ErrorBox error={error}/>{!run&&!error&&<p role="status">Loading run…</p>}{run&&<>
    <section className="panel"><div className="section-heading"><div><div className="eyebrow">RUN DETAILS</div><h2 className="break">{run.run_id}</h2><p className="muted break">{run.repository || 'Repository not recorded'}</p></div><Badge value={run.status}/></div>
      <dl><dt>Source commit</dt><dd className="mono break">{run.commit_sha || 'Not recorded'}</dd><dt>Started / completed</dt><dd>{date(run.started_at)} / {date(run.completed_at)}</dd></dl>
      {run.images.length ? run.images.map(i=><div className="image-row" key={i.image_digest}><code>{i.image_digest}</code><Badge value={i.release_trust}/></div>) : <p className="muted">No image digest recorded.</p>}
      <p className="notice">Admission is always required. “Not revoked” is not an approval. Sensor coverage has not been assessed.</p>
      <h3>Latest recorded evidence by stage</h3><div className="stage-grid">{stages.map((s,i)=><div className="stage" key={s}><span>{String(i+1).padStart(2,'0')} · {s}</span><Badge value={run.latest_evidence[s]?.status}/></div>)}</div>
    </section>
    <div className="tabs" role="tablist" aria-label="Run records">{['evidence','decisions','audit'].map(t=><button key={t} role="tab" aria-selected={tab===t} onClick={()=>setTab(t)}>{t[0].toUpperCase()+t.slice(1)}</button>)}</div>
    {tab==='evidence'?<Evidence request={request} run={id}/>:tab==='decisions'?<Decisions request={request} run={id}/>:<Audit request={request} run={id}/>}
  </>}</>;
}
function Evidence({request,run}) {
  const [stage,setStage]=useState(''),[detail,setDetail]=useState(null),[error,setError]=useState('');
  const page=usePage(request,`/runs/${encodeURIComponent(run)}/evidence${stage?'?stage='+stage:''}`);
  async function open(id){setDetail(null);setError('');try{setDetail(await request('/evidence/'+encodeURIComponent(id)));}catch(e){setError(e.message);}}
  return <section className="panel"><div className="section-heading"><h2>Evidence records</h2><select aria-label="Evidence stage" value={stage} onChange={e=>{setStage(e.target.value);setDetail(null);}}><option value="">All stages</option>{stages.map(s=><option key={s}>{s}</option>)}</select></div>
    <div className="record-list">{page.items.map(r=><article key={r.evidence_id}><div><Badge value={r.status}/> <span className="stage-name">{r.stage}</span><small>{r.tool_name} · {date(r.created_at)}</small></div><button className="link" onClick={()=>open(r.evidence_id)}>{r.evidence_id}</button><p>{r.summary}</p><small>{r.findings_count} findings · SHA-256 {short(r.content_sha256)}</small></article>)}</div><PageEnd page={page}/><ErrorBox error={error}/>
    {detail&&<div className="detail"><div className="section-heading"><h3>Stored evidence payload</h3><button className="secondary" onClick={()=>setDetail(null)}>Close detail</button></div><p><Badge value={detail.integrity}/> Stored payload SHA-256 only; this is not a signature check.</p><code className="break">{detail.content_sha256}</code><Json value={detail.payload}/></div>}
  </section>;
}
function Decisions({request,run}) {
  const page=usePage(request,`/runs/${encodeURIComponent(run)}/decisions`),[detail,setDetail]=useState(null),[error,setError]=useState(''),[evidence,setEvidence]=useState(null);
  async function open(path,setter){setError('');try{setter(await request(path));}catch(e){setError(e.message);}}
  return <section className="panel"><h2>Policy decisions</h2><p className="muted">Verification, deployment admission and runtime withdrawal have different scopes. Unfinalized decisions are not authority.</p>
    <div className="record-list">{page.items.map(d=><article key={d.decision_id}><div><Badge value={d.decision}/><span className="stage-name">{d.finalized_at?'Finalized':'Unfinalized'}</span></div><button className="link" onClick={()=>{setEvidence(null);setDetail(null);open('/decisions/'+d.decision_id,setDetail);}}>{d.policy_id} · {d.policy_version}</button><p>{d.rationale}</p><small>{date(d.created_at)}</small></article>)}</div><PageEnd page={page}/><ErrorBox error={error}/>
    {detail&&<div className="detail"><div className="section-heading"><h3>Decision and evidence links</h3><button className="secondary" onClick={()=>{setDetail(null);setEvidence(null);}}>Close detail</button></div><p>Scope: <strong>{detail.details.policy_scope || 'Not recorded'}</strong></p><div className="evidence-links">{detail.evidence_ids.map(id=><button className="link" key={id} onClick={()=>{setEvidence(null);open('/evidence/'+encodeURIComponent(id),setEvidence);}}>{id}</button>)}</div><Json value={detail.details}/>{evidence&&<><h3>Linked evidence · {evidence.evidence_id}</h3><Badge value={evidence.integrity}/><Json value={evidence.payload}/></>}</div>}
  </section>;
}
function Audit({request,run}) {
  const [type,setType]=useState(''),[filter,setFilter]=useState('');
  const params=new URLSearchParams();if(run)params.set('run_id',run);if(filter)params.set('event_type',filter);
  const page=usePage(request,'/audit?'+params.toString());
  return <section className="panel"><h2>Audit trail</h2><p className="muted">Append-only event records. Global view includes alerts that could not be correlated.</p><form className="filters" onSubmit={e=>{e.preventDefault();setFilter(type);}}><input aria-label="Exact event type" placeholder="Exact event type, e.g. runtime.image_revoked" value={type} maxLength={100} onChange={e=>setType(e.target.value)}/><button className="secondary">Filter events</button></form>
    <div className="record-list">{page.items.map(e=><article key={e.event_id}><h3>{e.event_type}</h3><small>{e.actor} · {date(e.created_at)}</small><details><summary>Event details</summary><Json value={e.details}/></details></article>)}</div><PageEnd page={page}/></section>;
}
const demo = document.querySelector('meta[name="securesphere-demo"]') !== null;
createRoot(document.getElementById('root')).render(
  demo || location.pathname.startsWith('/scan') ? <AssessmentApp demo={demo}/> : <App/>,
);
