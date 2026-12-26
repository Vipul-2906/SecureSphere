import React, {useCallback, useEffect, useRef, useState} from 'react';
import {assessmentRequest, downloadAssessment, downloadJson, hostedAssessment, repositoryName, validRepository} from './api.js';
import {displayDate, ErrorMessage, Icon, RepositoryLink, Status, terminalStatuses, titleCase} from './components.jsx';
import AssessmentResult from './AssessmentResult.jsx';
import DemoWorkspace from './DemoWorkspace.jsx';
import './assessment.css';

export default function AssessmentApp({demo = false}) {
  const [token, setToken] = useState('');
  useEffect(()=>{document.title = demo ? 'SecureSphere | Public demo' : 'SecureSphere | Repository assessment';}, [demo]);
  return <div className="scan-app"><a className="scan-skip" href="#scan-content">Skip to content</a>
    <nav className="scan-navigation" aria-label="Main navigation"><a className="scan-brand" href={hostedAssessment ? '/demo/' : '/scan/'}><span><Icon name="shield" size={25}/></span>SecureSphere</a>
      <div className="scan-navigation-links">
        {hostedAssessment && <a href="/demo/" aria-current={demo ? 'page' : undefined}><Icon name="document" size={17}/>Public demo</a>}
        <a href="/scan/" aria-current={demo ? undefined : 'page'}><Icon name="scan" size={17}/>{hostedAssessment ? 'Private workspace' : 'Repository assessment'}</a>
        {!hostedAssessment && <a href="/dashboard/"><Icon name="document" size={17}/>Evidence console</a>}
      </div>
      {!demo && <span className="scan-local-badge"><i/> Security workspace</span>}</nav>
    <main className="scan-main" id="scan-content">
      {demo ? <DemoWorkspace/> : <>
        <div className="scan-page-heading"><div><div className="scan-eyebrow">REPOSITORY INTELLIGENCE</div><h1>Know what you're building on.</h1><p>Inspect a GitHub repository, understand the findings, and make your next move with evidence.</p></div><span className="scan-heading-mark"><Icon name="shield" size={43}/></span></div>
        {hostedAssessment ? <HostedWorkspace/> : token ? <AssessmentWorkspace token={token} disconnect={()=>setToken('')}/> : <Connect onConnect={setToken}/>}
      </>}
      <footer className="scan-footer"><a className="scan-footer-brand" href={hostedAssessment ? '/demo/' : '/scan/'}><Icon name="shield" size={16}/>SecureSphere</a>{!demo && <p>Findings reflect the checks that ran against one revision. A scan cannot guarantee that a repository is secure.</p>}{!hostedAssessment && <a href="/dashboard/">Supply chain evidence <Icon name="arrow" size={14}/></a>}</footer>
    </main></div>;
}

function HostedWorkspace() {
  const [account, setAccount] = useState(null), [error, setError] = useState('');
  useEffect(()=>{
    const controller = new AbortController();
    assessmentRequest('/account', {signal:controller.signal}).then(setAccount).catch(err=>{
      if (!controller.signal.aborted) setError(err.message);
    });
    return ()=>controller.abort();
  }, []);
  if (error) return <ErrorMessage error={error}/>;
  if (!account) return <div role="status">Loading your workspace…</div>;
  if (!account.organization) return <section className="scan-connect-card"><h2>Organization access required</h2>
    <p>Give this account ID to your organization administrator.</p><p><code>{account.subject}</code></p>
    <div className="scan-demo-actions"><a className="scan-button scan-button-secondary" href="/demo/">Explore sample report</a><a href="/oauth2/sign_out">Sign out</a></div></section>;
  return <AssessmentWorkspace account={account} disconnect={()=>window.location.assign('/oauth2/sign_out')}/>;
}

function Connect({onConnect}) {
  const [entry, setEntry] = useState(''), [busy, setBusy] = useState(false), [error, setError] = useState('');
  const mounted = useRef(true);
  useEffect(()=>()=>{mounted.current = false;}, []);
  async function connect(event) {
    event.preventDefault(); setBusy(true); setError('');
    try { await assessmentRequest('?limit=1', {token: entry.trim()}); if (mounted.current) {onConnect(entry.trim()); setEntry('');} }
    catch (err) {if (mounted.current) setError(err.message);}
    finally {if (mounted.current) setBusy(false);}
  }
  return <><div className="scan-connect-layout"><section className="scan-connect-card"><div className="scan-connect-icon"><Icon name="lock" size={23}/></div><div className="scan-eyebrow">OPERATOR ACCESS</div><h2>Your workspace starts here.</h2><p>Connect with your operator API key to run assessments and review saved results.</p>
    <form onSubmit={connect}><label htmlFor="scan-key">Operator API key</label><input id="scan-key" type="password" autoComplete="off" spellCheck="false" value={entry} onChange={e=>setEntry(e.target.value)} required maxLength={256} placeholder="Enter your configured API key" aria-describedby="scan-key-help"/><p id="scan-key-help" className="scan-field-help">Use the actual <code>SECURESPHERE_API_KEY</code> value from your server's <code>.env</code> file. The variable name itself is not a credential.</p><button className="scan-button" disabled={busy || !entry.trim()}>{busy ? 'Connecting…' : 'Open assessment workspace'}{!busy && <Icon name="arrow" size={18}/>}</button></form>
    <ErrorMessage error={error}/><div className="scan-credential-note"><Icon name="lock" size={14}/><span>Your key stays in this tab's memory. Reload or disconnect to clear it.</span></div>
  </section><section className="scan-connect-story"><div className="scan-eyebrow">FROM SOURCE TO AN INFORMED DECISION</div><h2>A clear view of repository risk.</h2><p>One place to review actionable findings, understand scan coverage, and share the result.</p><div className="scan-feature-list"><Feature name="search" title="Inspect the source" text="Check for exposed credentials, vulnerable dependencies, risky code patterns, and configuration issues."/><Feature name="document" title="See the evidence" text="Review severity, file locations, rule identifiers, and practical remediation guidance."/><Feature name="shield" title="Understand the limits" text="See exactly which checks completed and where support or access was unavailable."/></div><div className="scan-scope-callout"><span className="scan-scope-dot"/><p>Repository assessment is separate from build signing, deployment admission, and runtime monitoring in the evidence console.</p></div></section></div>
  <div className="scan-method-strip"><span>PIN THE REVISION</span><Icon name="arrow" size={15}/><span>INSPECT THE SOURCE</span><Icon name="arrow" size={15}/><span>PRIORITIZE FINDINGS</span><Icon name="arrow" size={15}/><span>EXPORT THE EVIDENCE</span></div></>;
}
function Feature({name, title, text}) {return <div className="scan-feature"><span><Icon name={name} size={19}/></span><div><h3>{title}</h3><p>{text}</p></div></div>;}

function AssessmentWorkspace({token, disconnect, account}) {
  const [capabilities, setCapabilities] = useState(null), [capabilityError, setCapabilityError] = useState('');
  const [history, setHistory] = useState([]), [cursor, setCursor] = useState(null), [historyError, setHistoryError] = useState(''), [historyBusy, setHistoryBusy] = useState(false);
  const [selected, setSelected] = useState(null), [assessment, setAssessment] = useState(null), [detailError, setDetailError] = useState('');
  const [starting, setStarting] = useState(false), [startError, setStartError] = useState(''), [refresh, setRefresh] = useState(0), [exporting, setExporting] = useState(false);
  const controller = useRef(null);
  const request = useCallback((path, options = {})=>assessmentRequest(path, {token, ...options}), [token]);
  const loadCapabilities = useCallback(async signal => {
    try {setCapabilities(await request('/capabilities', {signal})); setCapabilityError('');}
    catch (err) {if (!signal?.aborted) setCapabilityError(err.message);}
  }, [request]);
  const loadHistory = useCallback(async (signal, nextCursor) => {
    setHistoryBusy(true); setHistoryError('');
    try {const data = await request(`?limit=20${nextCursor ? '&cursor='+encodeURIComponent(nextCursor) : ''}`, {signal}); if (!signal?.aborted) {setHistory(old=>nextCursor ? [...old, ...data.items.filter(item=>!old.some(existing=>existing.assessment_id === item.assessment_id))] : data.items); setCursor(data.next_cursor || null);} }
    catch (err) {if (!signal?.aborted) setHistoryError(err.message);}
    finally {if (!signal?.aborted) setHistoryBusy(false);}
  }, [request]);
  useEffect(()=>{const c = new AbortController(); controller.current = c; loadCapabilities(c.signal); loadHistory(c.signal); return ()=>c.abort();}, [request, loadCapabilities, loadHistory]);
  useEffect(()=>{
    if (!selected) return;
    const c = new AbortController(); let timer;
    async function poll() {
      try {
        const data = await request('/'+encodeURIComponent(selected), {signal:c.signal});
        if (c.signal.aborted) return;
        setAssessment(data); setDetailError('');
        setHistory(old=>old.map(item=>item.assessment_id === selected ? {...item, ...data} : item));
        if (!terminalStatuses.includes(data.status)) timer = setTimeout(poll, 2000);
        else {loadHistory(c.signal); loadCapabilities(c.signal);}
      } catch (err) {if (!c.signal.aborted) {setDetailError(err.message); timer = setTimeout(poll, 6000);}}
    }
    poll(); return ()=>{c.abort(); clearTimeout(timer);};
  }, [selected, refresh, request, loadHistory, loadCapabilities]);
  function select(id) {if (id !== selected) {setAssessment(null); setDetailError('');} setSelected(id);}
  async function start(repository_url, ref) {
    setStarting(true); setStartError('');
    try {
      const created = await request('', {body:{repository_url, ...(ref ? {ref} : {})}, signal:controller.current?.signal});
      if (controller.current?.signal.aborted) return;
      setAssessment(created); setSelected(created.assessment_id); setDetailError('');
      setHistory(old=>[created, ...old.filter(item=>item.assessment_id !== created.assessment_id)]);
      loadCapabilities(controller.current?.signal);
    } catch (err) {if (!controller.current?.signal.aborted) setStartError(err.message);}
    finally {if (!controller.current?.signal.aborted) setStarting(false);}
  }
  async function exportSbom() {
    setExporting(true); setDetailError('');
    try {
      const data = await request('/'+encodeURIComponent(selected)+'/sbom', {signal:controller.current?.signal});
      if (!controller.current?.signal.aborted) downloadJson(data, `securesphere-${selected.replace(/[^a-zA-Z0-9_-]/g, '_')}-sbom.json`);
    } catch (err) {if (!controller.current?.signal.aborted) setDetailError(err.message);}
    finally {if (!controller.current?.signal.aborted) setExporting(false);}
  }
  const busy = assessment && !terminalStatuses.includes(assessment.status);
  return <><div className="scan-workspace-bar"><div><span className="scan-connected-dot"/> {account ? account.organization : 'Operator connected'}<span className="scan-bar-divider"/> <span className="scan-worker-label">Worker: {capabilities ? titleCase(capabilities.worker_status) : 'checking…'}</span></div><button className="scan-button scan-button-quiet" onClick={disconnect}><Icon name="close" size={15}/>{account ? 'Sign out' : 'Disconnect'}</button></div>
    <ErrorMessage error={capabilityError} onRetry={()=>loadCapabilities(controller.current?.signal)}/>
    {account?.role === 'viewer' ? <p>You have read-only access to this organization’s assessments.</p> : <RepositoryForm onStart={start} busy={starting} capabilities={capabilities}/>}<ErrorMessage error={startError}/>
    <div className="scan-workspace-grid"><section className="scan-results-column" aria-label="Assessment results">{selected ? <>
      <div className="scan-result-toolbar"><span className="scan-eyebrow">{busy ? 'ASSESSMENT IN PROGRESS' : 'ASSESSMENT RESULTS'}</span><div>{assessment && terminalStatuses.includes(assessment.status) && <><button className="scan-button scan-button-quiet" onClick={()=>downloadAssessment(assessment)}><Icon name="download" size={15}/>JSON</button><button className="scan-button scan-button-quiet" onClick={exportSbom} disabled={exporting}><Icon name="download" size={15}/>{exporting ? 'Exporting…' : 'SBOM'}</button><button className="scan-button scan-button-quiet" onClick={()=>window.print()}><Icon name="document" size={15}/>Print</button></>}<button className="scan-button scan-button-quiet" aria-label="Refresh assessment" onClick={()=>setRefresh(value=>value+1)}><Icon name="refresh" size={15}/></button></div></div>
      <ErrorMessage error={detailError} onRetry={()=>setRefresh(value=>value+1)}/>{assessment ? <AssessmentResult key={assessment.assessment_id} assessment={assessment}/> : !detailError && <div className="scan-loading" role="status"><span className="scan-spinner"/>Loading assessment…</div>}
    </> : <EmptyResults/>}</section>
    <section className="scan-history" aria-label="Assessment history"><div className="scan-history-heading"><div><Icon name="history" size={18}/><h2>Recent assessments</h2></div><button className="scan-button scan-button-quiet" aria-label="Refresh assessment history" onClick={()=>loadHistory(controller.current?.signal)} disabled={historyBusy}><Icon name="refresh" size={15}/></button></div><ErrorMessage error={historyError}/>
      {!history.length && <p className="scan-history-empty">{historyBusy ? 'Loading assessment history…' : 'Your assessments will appear here. Start with a GitHub repository above.'}</p>}
      <div className="scan-history-list">{history.map(item=><button className={`scan-history-item ${item.assessment_id === selected ? 'scan-history-selected' : ''}`} key={item.assessment_id} onClick={()=>select(item.assessment_id)}><span className="scan-history-repo"><Icon name="github" size={16}/><strong>{repositoryName(item.repository_url)}</strong></span><span className="scan-history-meta"><Status value={item.status}/><time>{displayDate(item.created_at)}</time></span><span className="scan-history-ref">{item.ref || 'Default branch'}{item.commit ? ` · ${item.commit.slice(0,8)}` : ''}</span></button>)}</div>
      {cursor && <button className="scan-button scan-button-secondary scan-history-more" disabled={historyBusy} onClick={()=>loadHistory(controller.current?.signal, cursor)}>{historyBusy ? 'Loading…' : 'Load more assessments'}</button>}
      <div className="scan-history-help"><Icon name="lock" size={15}/><p>{account ? 'Only members of this organization can access its saved results.' : 'Saved results belong to this server.'} Source access and scan coverage may differ between repositories.</p></div>
    </section></div></>;
}

function RepositoryForm({onStart, busy, capabilities}) {
  const [url, setUrl] = useState(''), [ref, setRef] = useState(''), [error, setError] = useState('');
  function submit(event) {
    event.preventDefault(); setError('');
    if (!validRepository(url)) {setError('Enter an HTTPS GitHub repository URL, for example https://github.com/owner/repository.'); return;}
    const revision = ref.trim();
    if (revision.length > 200 || /[\x00-\x20\x7f]/.test(revision) || revision.startsWith('-')) {setError('Use a branch, tag, or commit without spaces or control characters (up to 200 characters).'); return;}
    onStart(url.trim().replace(/\/$/, ''), revision);
  }
  const unavailable = capabilities?.available === false;
  return <section className="scan-intake"><div className="scan-intake-title"><span><Icon name="scan" size={24}/></span><div><h2>Assess a repository</h2><p>A focused source assessment. No repository code is executed.</p></div></div><form onSubmit={submit} className="scan-intake-form"><div className="scan-repository-field"><label htmlFor="scan-repository">GitHub repository URL</label><div className="scan-input-icon"><Icon name="github" size={19}/><input id="scan-repository" type="url" required maxLength={250} autoComplete="off" spellCheck="false" placeholder="https://github.com/owner/repository" value={url} onChange={e=>setUrl(e.target.value)} aria-describedby="scan-repository-help"/></div></div><div className="scan-ref-field"><label htmlFor="scan-ref">Revision <span>optional</span></label><input id="scan-ref" maxLength={200} autoComplete="off" spellCheck="false" placeholder="Default branch" value={ref} onChange={e=>setRef(e.target.value)}/></div><button className="scan-button scan-start-button" disabled={busy || unavailable}>{busy ? <><span className="scan-spinner"/>Starting…</> : <><Icon name="scan" size={18}/>Start assessment</>}</button></form><ErrorMessage error={error}/><div id="scan-repository-help" className="scan-intake-hint"><Icon name="lock" size={13}/><span>{unavailable ? 'The assessment worker is unavailable. Start or configure the worker before submitting a repository.' : capabilities?.private_repositories ? 'Public and authorized private GitHub repositories are supported. Access is configured on the server; do not paste a GitHub token here.' : 'Public github.com repositories are supported. Private repositories require server-side GitHub access.'}</span></div></section>;
}
function EmptyResults() {return <div className="scan-empty-results"><div className="scan-empty-illustration"><div/><Icon name="shield" size={46}/><i/><b/></div><div className="scan-eyebrow">READY WHEN YOU ARE</div><h2>Start with a repository.</h2><p>Submit a GitHub URL to build a source assessment, or open a previous result from your history.</p><div className="scan-empty-labels"><span>Secrets</span><span>Dependencies</span><span>Code patterns</span><span>Configuration</span></div><small>Source assessment does not build, sign, deploy, or run repository code.</small></div>;}
