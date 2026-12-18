export const assessmentBase = '/api/v1/assessments';
export const hostedAssessment = Boolean(document.querySelector('meta[name="securesphere-hosted"]'));

export async function assessmentRequest(path, {token, signal, body} = {}) {
  const response = await fetch(assessmentBase + path, {
    method: body === undefined ? 'GET' : 'POST',
    headers: {...(hostedAssessment ? {} : {'X-API-Key': token}), ...(body === undefined ? {} : {'Content-Type': 'application/json'})},
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: hostedAssessment ? 'same-origin' : 'omit', cache: 'no-store', redirect: 'error',
    signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(20000)]) : AbortSignal.timeout(20000),
  });
  if (!response.ok) {
    let detail;
    try { const data = await response.json(); if (typeof data.detail === 'string') detail = data.detail.slice(0, 500); } catch { /* Status message remains useful without a JSON response. */ }
    const fallback = response.status === 401 ? (hostedAssessment ? 'Reload the workspace to sign in again.' : 'The operator API key was rejected. Disconnect and enter the configured key.') :
      response.status === 403 ? 'This credential does not permit repository assessments.' :
      response.status === 404 ? 'The assessment was not found, or repository assessment is not enabled on this server.' :
      response.status === 409 ? 'The assessment worker is busy. Wait for the current assessment to finish, then try again.' :
      response.status === 429 ? 'The assessment limit was reached. Wait a moment before trying again.' :
      response.status === 422 ? 'Check the GitHub repository URL and revision, then try again.' :
      response.status === 503 ? 'Repository assessment is unavailable. Check the assessment worker and server configuration.' :
      `The request failed (${response.status}). Please try again.`;
    throw new Error(detail || fallback);
  }
  return response.json();
}

export function validRepository(value) {
  try {
    const url = new URL(value.trim());
    return url.protocol === 'https:' && url.hostname === 'github.com' && !url.username && !url.password &&
      !url.port && !url.search && !url.hash && /^\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/?$/.test(url.pathname);
  } catch { return false; }
}

export function repositoryName(value = '') {
  if (!validRepository(value)) return value || 'Repository';
  return new URL(value).pathname.replace(/^\/|\/$/g, '').replace(/\.git$/, '');
}

export function downloadAssessment(assessment) {
  const data = {exported_at: new Date().toISOString(), format: 'securesphere.repository-assessment.v1', assessment};
  downloadJson(data, `securesphere-${String(assessment.assessment_id || 'assessment').replace(/[^a-zA-Z0-9_-]/g, '_')}.json`);
}

export function downloadJson(data, filename) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], {type: 'application/json'}));
  const link = document.createElement('a'); link.href = url;
  link.download = filename;
  link.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
}
