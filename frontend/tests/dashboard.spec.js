import {test,expect} from '@playwright/test';
const token='browser-reporting-'+'r'.repeat(40);
async function login(page){await page.goto('/dashboard/');await page.getByLabel('Reporting token').fill(token);await page.getByRole('button',{name:'Open workspace'}).click();await expect(page.getByRole('heading',{name:'Verification history'})).toBeVisible();}

test('real API, pagination, scope, evidence links, escaping and session clearing',async({page})=>{
  const errors=[];page.on('pageerror',e=>errors.push(e.message));
  await login(page);
  await expect(page.getByRole('button',{name:'browser-run-000',exact:true})).toBeVisible();
  await page.getByRole('button',{name:'Load more'}).click();
  await expect(page.getByRole('button',{name:'browser-run-027',exact:true})).toBeVisible();
  await page.getByRole('button',{name:'browser-run-000',exact:true}).click();
  await expect(page.getByRole('heading',{name:'browser-run-000',exact:true})).toBeVisible();
  await expect(page.getByText('untrusted',{exact:true})).toBeVisible();
  await expect(page.getByText('completed',{exact:true})).toBeVisible();
  await page.getByRole('button',{name:'browser-evidence-container',exact:true}).click();
  await expect(page.getByText('valid',{exact:true})).toBeVisible();
  await expect(page.locator('pre')).toContainText('<img src=x onerror=window.injected=true>');
  expect(await page.evaluate(()=>window.injected)).toBeUndefined();
  await page.getByRole('tab',{name:'Decisions',exact:true}).click();
  await page.getByRole('button',{name:'securesphere-verification-gate · fixture',exact:true}).click();
  await expect(page.getByText('verification',{exact:true})).toBeVisible();
  await page.getByRole('button',{name:'browser-evidence-source',exact:true}).click();
  await expect(page.getByRole('heading',{name:'Linked evidence · browser-evidence-source'})).toBeVisible();
  await page.getByRole('tab',{name:'Audit events',exact:true}).click();
  await page.getByLabel('Exact event type').fill('runtime.alert_uncorrelated');
  await page.getByRole('button',{name:'Filter events'}).click();
  await expect(page.getByRole('heading',{name:'runtime.alert_uncorrelated'})).toBeVisible();
  await expect(page.getByText('browser-fixture ·',{exact:false})).toBeVisible();
  expect(await page.evaluate(()=>[localStorage.length,sessionStorage.length])).toEqual([0,0]);
  await page.getByRole('button',{name:'Disconnect'}).click();
  await expect(page.getByLabel('Reporting token')).toHaveValue('');
  await page.reload();await expect(page.getByLabel('Reporting token')).toBeVisible();
  expect(errors).toEqual([]);
});

test('mobile layout, empty filters and unavailable reporting are explicit',async({page})=>{
  await page.setViewportSize({width:390,height:844});await login(page);
  await page.getByLabel('Search run ID').fill('no-such-browser-run');await page.getByRole('button',{name:'Search',exact:true}).click();
  await expect(page.getByText('No matching records.')).toBeVisible();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
  await page.screenshot({path:'test-results/mobile.png',fullPage:true});
  await page.route('**/api/v1/reporting/summary',route=>route.fulfill({status:503,contentType:'application/json',body:'{"detail":"unavailable"}'}));
  await page.getByRole('button',{name:'Refresh'}).click();
  await expect(page.getByRole('alert')).toContainText('Reporting is unavailable');
  await expect(page.getByText('Revoked image digests',{exact:true})).toHaveCount(0);
});

test('desktop snapshot and reporting token cannot authorize mutation',async({page,request})=>{
  await login(page);await page.screenshot({path:'test-results/desktop.png',fullPage:true});
  const response=await request.post('/api/v1/pipeline/verify',{headers:{Authorization:`Bearer ${token}`}});
  expect(response.status()).toBe(401);
});
