import React from 'react';
import {repositoryName, validRepository} from './api.js';

export const severities = ['critical', 'high', 'medium', 'low', 'info', 'unknown'];
export const terminalStatuses = ['completed', 'partial', 'failed', 'cancelled'];
export const displayDate = value => value ? new Date(value).toLocaleString(undefined, {dateStyle: 'medium', timeStyle: 'short'}) : 'Not recorded';
export const titleCase = value => String(value || 'unknown').replaceAll('_', ' ').replace(/\b\w/g, letter => letter.toUpperCase());
export function Icon({name, size = 20, ...props}) {
  const paths = {
    shield: <><path d="m12 3 8 3v6c0 4-4 7-8 9-4-2-8-5-8-9V6z"/><path d="m8.5 12 2.5 2.5 5-5"/></>,
    scan: <><path d="M8 3H3v5m13-5h5v5M3 16v5h5m13-5v5h-5M5 12h14"/></>,
    arrow: <><path d="M4 12h15m-6-6 6 6-6 6"/></>,
    history: <><path d="M3 11a9 9 0 1 1 2.5 7M3 4v7h7m2-5v6l4 2"/></>,
    document: <><path d="M14 3H5v18h14V8zM14 3v5h5M8 12h8m-8 4h6"/></>,
    lock: <><rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3m-4 4v3"/></>,
    link: <><path d="m10 13 4-4m-6 6-2 2a4 4 0 0 1-6-6l4-4a4 4 0 0 1 6 0m4 2 2-2a4 4 0 0 1 6 6l-4 4a4 4 0 0 1-6 0" transform="translate(1 0)"/></>,
    check: <path d="m5 12 4 4L19 6"/>,
    alert: <><path d="m12 3 10 18H2zM12 9v5"/><path d="M12 17h.01"/></>,
    close: <path d="m6 6 12 12M18 6 6 18"/>,
    download: <><path d="M12 3v12m-5-5 5 5 5-5M4 16v5h16v-5"/></>,
    refresh: <><path d="M20 7a9 9 0 1 0 1 9M20 2v6h-6"/></>,
    github: <><path d="M9 19c-5 1-5-3-7-3m14 6v-4a3.5 3.5 0 0 0-1-3c3-.3 6-1.5 6-6a5 5 0 0 0-1.5-3.5A4.5 4.5 0 0 0 19 2s-1.5-.5-4 1a13 13 0 0 0-6 0C6.5 1.5 5 2 5 2a4.5 4.5 0 0 0-.5 3.5A5 5 0 0 0 3 9c0 4.5 3 5.7 6 6a3.5 3.5 0 0 0-1 3v4"/></>,
    search: <><circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 5 5"/></>,
    external: <><path d="M14 3h7v7m-1-6-9 9M10 3H3v18h18v-7"/></>,
  };
  return <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" {...props}>{paths[name] || paths.document}</svg>;
}
export function Status({value}) {
  const key = String(value || 'unknown').toLowerCase();
  return <span className={`scan-status scan-status-${key}`}><span/>{titleCase(key)}</span>;
}
export function Severity({value}) {const severity = String(value || 'unknown').toLowerCase(); return <span className={`scan-severity scan-severity-${severity}`}>{titleCase(severity)}</span>;}
export function ErrorMessage({error, onRetry}) {return error ? <div className="scan-error" role="alert"><Icon name="alert"/><div><strong>Something needs attention</strong><p>{error}</p></div>{onRetry && <button className="scan-button scan-button-quiet" onClick={onRetry}>Try again</button>}</div> : null;}
export function RepositoryLink({url}) {
  return validRepository(url || '') ? <a className="scan-repo-link" href={url} target="_blank" rel="noreferrer"><Icon name="github" size={16}/>{repositoryName(url)}<Icon name="external" size={13}/></a> : <span>{repositoryName(url)}</span>;
}
export function FindingLocation({finding, assessment}) {
  const file = finding.file_path || finding.file || finding.path;
  const line = finding.line || finding.line_number;
  const commit = assessment.commit_sha || assessment.commit;
  const safeFile = typeof file === 'string' && file && !file.split('/').includes('..') && !file.includes('\\') && !file.startsWith('/');
  const repo = assessment.repository_url;
  const href = validRepository(repo || '') && safeFile && /^[a-f0-9]{40,64}$/i.test(commit || '') ?
    `https://github.com/${repositoryName(repo)}/blob/${commit}/${file.split('/').map(encodeURIComponent).join('/')}${Number.isSafeInteger(line) && line > 0 ? `#L${line}` : ''}` : null;
  return file ? <div className="scan-finding-location"><Icon name="document" size={14}/>{href ? <a href={href} target="_blank" rel="noreferrer">{file}{line ? `:${line}` : ''}</a> : <code>{file}{line ? `:${line}` : ''}</code>}</div> : null;
}
