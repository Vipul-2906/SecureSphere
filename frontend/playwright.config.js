import { defineConfig } from '@playwright/test';
const python = process.env.SECURESPHERE_TEST_PYTHON || 'python';
export default defineConfig({
  testDir: './tests',
  outputDir: './test-results',
  workers: 1,
  reporter: [['list'], ['junit', {outputFile:'test-results/results.xml'}]],
  use: {baseURL:'http://127.0.0.1:8019', browserName:'chromium', viewport:{width:1440,height:1000}},
  webServer: {command:`"${python}" tests/serve_fixture.py`, url:'http://127.0.0.1:8019/health',
    reuseExistingServer:false, timeout:30000},
});
