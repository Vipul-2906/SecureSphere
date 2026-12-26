import React, {useEffect, useState} from 'react';
import {downloadAssessment} from './api.js';
import {ErrorMessage, Icon} from './components.jsx';
import AssessmentResult from './AssessmentResult.jsx';

export default function DemoWorkspace() {
  const [report, setReport] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    const controller = new AbortController();
    fetch('/api/v1/demo/report', {
      cache: 'no-store', credentials: 'same-origin', redirect: 'error',
      signal: AbortSignal.any([controller.signal, AbortSignal.timeout(15_000)]),
    }).then(response => {
      if (!response.ok) throw new Error('The sample report could not be loaded.');
      return response.json();
    }).then(setReport).catch(() => {
      if (!controller.signal.aborted) setError('The sample report could not be loaded. Reload to sign in again.');
    });
    return () => controller.abort();
  }, []);

  return <>
    <div className="scan-page-heading">
      <div><h1>Explore a sample assessment</h1>
        <p>Review example findings and coverage for a fictional repository. This demo runs on a saved sample.</p>
      </div>
      <a className="scan-button scan-button-secondary" href="/oauth2/sign_out">Sign out</a>
    </div>
    <section aria-label="Sample report" className="scan-demo-report">
      {error ? <ErrorMessage error={error}/> : report ? <>
        <div className="scan-result-toolbar"><span className="scan-eyebrow">SAMPLE REPORT</span><div>
          <button className="scan-button scan-button-quiet" onClick={() => downloadAssessment(report)}><Icon name="download" size={15}/>Sample JSON</button>
        </div></div>
        <AssessmentResult assessment={report}/>
      </> : <div className="scan-loading" role="status"><span className="scan-spinner"/>Loading sample report…</div>}
    </section>
  </>;
}
