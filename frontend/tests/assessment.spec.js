import {test, expect} from '@playwright/test';
import {readFile} from 'node:fs/promises';

const key = 'browser-write-'+'w'.repeat(40);
const report = {
  assessment_id:'assessment-browser-001', repository_url:'https://github.com/example/repository', ref:'main', commit:'a'.repeat(40),
  status:'completed', created_at:'2026-12-06T10:00:00Z', started_at:'2026-12-06T10:00:01Z', completed_at:'2026-12-06T10:00:05Z',
  decision:'blocked', summary:{total:2, counts:{CRITICAL:0,HIGH:1,MEDIUM:0,LOW:1,INFO:0,UNKNOWN:0}},
  stages:[{name:'source',status:'completed',summary:'Pinned repository revision'},{name:'static_analysis',status:'completed',summary:'Scoped static checks'}],
  coverage:[{check:'secrets',status:'completed',summary:'Tracked source inspected; credential values are never included in this report.'},{check:'dynamic_testing',status:'unsupported',summary:'Application code and user flows were not executed.'}],
  findings:[{id:'finding-1',severity:'HIGH',category:'code',title:'Unsafe query construction',description:'<img src=x onerror=window.assessmentInjected=true>',file_path:'src/database.js',line:12,remediation:'Use a parameterized query and bind all untrusted values.',rule_id:'SS-JS-SQL-001',references:['https://owasp.org/www-community/attacks/SQL_Injection']},
    {id:'finding-2',severity:'LOW',category:'configuration',title:'Unpinned workflow action',description:'A workflow references a mutable tag.',file_path:'.github/workflows/test.yml',line:8,remediation:'Pin the action to a reviewed commit.',rule_id:'SS-ACTION-001'}],
  errors:[], report_sha256:'b'.repeat(64),
};

async function fixture(page, options={}) {
  let polls=0; const requests=[];
  await page.route('**/api/v1/assessments**', async route=>{
    const request=route.request(), url=new URL(request.url()), path=url.pathname.replace('/api/v1/assessments','');
    requests.push({path,method:request.method(),key:request.headers()['x-api-key'],body:request.postDataJSON()});
    if (request.headers()['x-api-key'] !== key) return route.fulfill({status:401,json:{detail:'Invalid or missing API key.'}});
    if (path === '/capabilities') return route.fulfill({json:{available:options.available !== false,worker_status:options.available === false ? 'offline' : 'ready',private_repositories:false,limits:{queue_limit:10}}});
    if (!path && request.method() === 'POST') return route.fulfill({status:202,json:{...report,status:'queued',findings:[],summary:{total:0,counts:{}},progress:{stage:'queued',message:'Waiting for a worker.'}}});
    if (!path) return route.fulfill({json:{items:options.empty ? [] : [options.report || report],next_cursor:null}});
    if (path.endsWith('/sbom')) return route.fulfill({json:{bomFormat:'CycloneDX',specVersion:'1.6',components:[{name:'example-package',version:'1.0.0'}]}});
    if (options.pollFailure && polls++ === 0) return route.fulfill({status:503,json:{detail:'The assessment worker is restarting.'}});
    if (options.pending && polls++ === 0) return route.fulfill({json:{...report,status:'running',findings:[],summary:{total:0,counts:{}},progress:{stage:'static_analysis',message:'Inspecting source files.',status:'running'}}});
    return route.fulfill({json:options.report || report});
  });
  return requests;
}
async function login(page) {
  await page.goto('/scan/'); await page.getByLabel('Operator API key').fill(key);
  await page.getByRole('button',{name:'Open assessment workspace'}).click();
  await expect(page.getByRole('heading',{name:'Assess a repository',exact:true})).toBeVisible();
}
async function openReport(page) {await page.getByRole('button',{name:'example/repository',exact:false}).click(); await expect(page.getByRole('heading',{name:'Prioritize these findings'})).toBeVisible();}

test('operator assessment submission polls, filters findings, escapes source and clears credentials', async({page})=>{
  const errors=[]; page.on('pageerror',error=>errors.push(error.message));
  const requests=await fixture(page,{empty:true,pending:true}); await login(page);
  await page.getByLabel('GitHub repository URL').fill('https://github.com/example/repository');
  await page.getByLabel('Revision').fill('main'); await page.getByRole('button',{name:'Start assessment'}).click();
  await expect(page.getByRole('heading',{name:'Building your assessment'})).toBeVisible();
  await expect(page.getByRole('heading',{name:'Prioritize these findings'})).toBeVisible({timeout:10000});
  expect(requests.find(request=>request.method==='POST').body).toEqual({repository_url:'https://github.com/example/repository',ref:'main'});
  await page.locator('.scan-finding summary').filter({hasText:'Unsafe query construction'}).click();
  await expect(page.locator('.scan-finding[open] .scan-finding-description')).toContainText('<img src=x onerror=window.assessmentInjected=true>');
  expect(await page.evaluate(()=>window.assessmentInjected)).toBeUndefined();
  await expect(page.getByRole('link',{name:'src/database.js:12'})).toHaveAttribute('href',`https://github.com/example/repository/blob/${'a'.repeat(40)}/src/database.js#L12`);
  await page.getByLabel('Finding severity').selectOption('low');
  await expect(page.locator('.scan-finding')).toHaveCount(1); await expect(page.getByRole('heading',{name:'Unpinned workflow action'})).toBeVisible();
  await page.getByLabel('Search findings').fill('not-a-real-finding');
  await expect(page.getByRole('heading',{name:'No findings match your filters.'})).toBeVisible();
  await page.getByRole('button',{name:'Clear filters'}).first().click(); await expect(page.locator('.scan-finding')).toHaveCount(2);
  expect(await page.evaluate(()=>[localStorage.length,sessionStorage.length])).toEqual([0,0]);
  await page.getByRole('button',{name:'Disconnect'}).click(); await expect(page.getByLabel('Operator API key')).toHaveValue('');
  await page.reload(); await expect(page.getByLabel('Operator API key')).toHaveValue(''); expect(errors).toEqual([]);
});

test('report exports contain evidence and all findings, never the operator credential',async({page})=>{
  await fixture(page); await login(page); await openReport(page);
  const downloadPromise=page.waitForEvent('download'); await page.getByRole('button',{name:'JSON',exact:true}).click();
  const download=await downloadPromise; const exported=JSON.parse(await readFile(await download.path(),'utf8'));
  expect(exported.assessment.report_sha256).toBe('b'.repeat(64)); expect(exported.assessment.findings).toHaveLength(2);
  expect(JSON.stringify(exported)).not.toContain(key);
  const sbomPromise=page.waitForEvent('download'); await page.getByRole('button',{name:'SBOM',exact:true}).click();
  const sbom=await sbomPromise; expect(JSON.parse(await readFile(await sbom.path(),'utf8')).bomFormat).toBe('CycloneDX');
  await page.emulateMedia({media:'print'}); await expect(page.getByRole('heading',{name:'Repository assessment report'})).toBeVisible();
  await expect(page.locator('.scan-print-report')).toContainText('Unsafe query construction'); await expect(page.locator('.scan-print-report')).toContainText('Unpinned workflow action');
  await expect(page.locator('.scan-navigation')).toBeHidden(); await expect(page.locator('.scan-print-report')).toContainText(/unsupported/i);
});

test('partial coverage and worker failures never become a clean result',async({page})=>{
  const partial={...report,status:'partial',decision:'incomplete',summary:{total:9,returned:0,truncated:true,counts:{LOW:9}},findings:[],errors:['Advisory service was unavailable; dependency checks are incomplete.']};
  await fixture(page,{report:partial,pollFailure:true}); await login(page); await page.getByRole('button',{name:'example/repository',exact:false}).click();
  await expect(page.getByRole('alert')).toContainText('worker is restarting');
  await page.getByRole('button',{name:'Try again',exact:true}).click(); await expect(page.getByRole('heading',{name:'Assessment needs attention'})).toBeVisible();
  await expect(page.getByRole('heading',{name:'No findings detected',exact:true})).toHaveCount(0);
  await expect(page.getByRole('alert')).toContainText('dependency checks are incomplete');
  await expect(page.getByText('This report contains a limited set of findings',{exact:true})).toBeVisible();
  await page.getByRole('tab',{name:'Coverage & limitations'}).click(); await expect(page.getByRole('heading',{name:'Dynamic Testing'})).toBeVisible();
  await expect(page.getByText('Application code and user flows were not executed.',{exact:true}).first()).toBeVisible();
  await page.getByRole('tab',{name:'Assessment details'}).click(); await expect(page.locator('.scan-assessment-details dd').filter({hasText:'Incomplete'})).toBeVisible();
});

test('mobile workspace fits the viewport and unavailable worker prevents submission',async({page})=>{
  await page.setViewportSize({width:390,height:844}); const requests=await fixture(page,{available:false}); await login(page);
  await expect(page.getByRole('button',{name:'Start assessment'})).toBeDisabled();
  await expect(page.getByText('The assessment worker is unavailable.',{exact:false})).toBeVisible();
  await openReport(page); await page.locator('.scan-finding summary').first().click();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
  expect(requests.some(request=>request.method==='POST')).toBe(false);
  await page.screenshot({path:'test-results/assessment-mobile.png',fullPage:true});
});

test('invalid credentials and non-GitHub intake are rejected with clear messages',async({page})=>{
  await fixture(page); await page.goto('/scan/'); await page.getByLabel('Operator API key').fill('incorrect-key');
  await page.getByRole('button',{name:'Open assessment workspace'}).click(); await expect(page.getByRole('alert')).toContainText('Invalid or missing API key');
  await page.getByLabel('Operator API key').fill(key); await page.getByRole('button',{name:'Open assessment workspace'}).click();
  await page.getByLabel('GitHub repository URL').fill('https://attacker.example/repository'); await page.getByRole('button',{name:'Start assessment'}).click();
  await expect(page.getByRole('alert')).toContainText('Enter an HTTPS GitHub repository URL');
  await page.screenshot({path:'test-results/assessment-desktop.png',fullPage:true});
});
