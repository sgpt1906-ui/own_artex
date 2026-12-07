// Read-only live-session UI proof. No screenshots or user content are published.
const fs = require('node:fs');
const crypto = require('node:crypto');
let phase = 'input';
(async () => {
  const input = JSON.parse(fs.readFileSync(0, 'utf8'));
  const parsed = new URL(input.origin);
  const octets = String(input.address).split('.').map(Number);
  if (parsed.protocol !== 'http:' || parsed.port || parsed.username || parsed.password || parsed.pathname !== '/' || parsed.search || parsed.hash || !/^artex-p[1-9][0-9]{0,19}-http\.[a-zA-Z0-9.-]+\.ts\.net$/.test(parsed.hostname) || octets.length !== 4 || octets[0] !== 100 || octets[1] < 64 || octets[1] > 127 || octets.some(value => !Number.isInteger(value) || value < 0 || value > 255) || typeof input.token !== 'string' || input.token.length > 8192) throw Error('Private session input required');
  const { chromium } = require(require.resolve('playwright', { paths: ['/usr/lib/node_modules', '/usr/local/lib/node_modules'] }));
  phase = 'browser';
  const browser = await chromium.launch({ headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage', '--host-resolver-rules=MAP '+parsed.hostname+' '+input.address] });
  try {
    const context = await browser.newContext({ viewport: { width: 1440, height: 1000 }, serviceWorkers: 'block' });
    await context.route('**/*', route => {
      const request = route.request(); const url = new URL(request.url());
      const readPost = /^\/api\/lab\/(?:capabilities|samples\/list|plans\/list|sessions\/catalog|extensions\/list|sessions\/[0-9a-f-]+\/(?:status|artifacts|events|findings|reports))$/.test(url.pathname);
      if (url.origin !== parsed.origin || !(['GET','HEAD'].includes(request.method()) || (request.method() === 'POST' && readPost))) return route.abort();
      return route.continue();
    });
    await context.addInitScript(token => { localStorage.setItem('artex_token', token); document.cookie = 'artex_token=1; path=/; SameSite=Lax'; }, input.token);
    const page = await context.newPage(); const errors = [];
    page.on('pageerror', () => errors.push('uncaught'));
    page.setDefaultTimeout(30000);
    phase = 'analysis-page';
    await page.goto(parsed.origin + '/analysis/', { waitUntil: 'networkidle' });
    await page.getByRole('heading', { name: 'Binary & mobile lab', exact: true }).waitFor();
    phase = 'profile-options';
    const values = await page.locator('select option').evaluateAll(options => options.map(option => option.value));
    if (!values.includes('android-network') || !values.includes('windows-host')) throw Error('Admitted live profile options missing');
    phase = 'reload'; await page.reload({ waitUntil: 'networkidle' });
    await page.getByRole('heading', { name: 'Binary & mobile lab', exact: true }).waitFor();
    const picture = await page.screenshot({ fullPage: true });
    if (errors.length || picture.length < 1024) throw Error('Live UI render failed');
    console.log(JSON.stringify({ authenticated_private_peer: true, browser: 'chromium', analysis_page: true, reload: true, network_android_option: true, windows_option: true, read_only: true, uncaught_errors: errors.length, screenshot_sha256: crypto.createHash('sha256').update(picture).digest('hex'), phone_verified: false }));
    await context.close();
  } finally { await browser.close(); }
})().catch(() => { console.error('::error title=Live session browser::phase='+phase+' failed; all private page output withheld'); process.exitCode=1; });
