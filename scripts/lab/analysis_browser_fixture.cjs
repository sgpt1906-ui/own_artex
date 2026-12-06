// Current-source UI against a fresh real ARTEX/controller, never production.
// Read the disposable JWT only from stdin; no token in arguments, logs or files.
const fs = require('node:fs');
const crypto = require('node:crypto');
let phase = 'browser-module';
(async () => {
  // The runtime can use either the NodeSource /usr prefix or /usr/local.
  // Resolve only installed fixed global modules; never fetch via npx at runtime.
  const { chromium } = require(require.resolve('playwright', { paths: ['/usr/lib/node_modules', '/usr/local/lib/node_modules'] }));
  phase = 'browser-start';
  const input = JSON.parse(fs.readFileSync(0, 'utf8'));
  if (typeof input.token !== 'string' || input.token.length > 8192) throw Error('Disposable authentication required');
  const origin = 'http://127.0.0.1:8787';
  const browser = await chromium.launch({ headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage'] });
  try {
    const context = await browser.newContext({ viewport: { width: 1440, height: 1000 }, serviceWorkers: 'block' });
    await context.route('**/*', route => new URL(route.request().url()).origin === origin ? route.continue() : route.abort());
    await context.addInitScript(token => { localStorage.setItem('artex_token', token); document.cookie = 'artex_token=1; path=/; SameSite=Lax'; }, input.token);
    const page = await context.newPage();
    page.setDefaultTimeout(30000);
    const errors = [];
    page.on('pageerror', () => errors.push('uncaught browser exception'));
    phase = 'page-load';
    await page.goto(origin + '/analysis/', { waitUntil: 'networkidle' });
    await page.getByRole('heading', { name: 'Binary & mobile lab', exact: true }).waitFor();
    phase = 'upload';
    const upload = page.waitForResponse(response => response.url().endsWith('/lab/samples/upload') && response.request().method() === 'PUT');
    await page.getByLabel('Private sample', { exact: false }).setInputFiles({
      name: 'owned-browser-fixture.bin', mimeType: 'application/octet-stream',
      buffer: Buffer.from('FIXED BENIGN BROWSER BYTES; NEVER EXECUTED'),
    });
    phase = 'upload-response';
    const imported = await upload;
    phase = 'upload-http-'+imported.status();
    if (!imported.ok()) throw Error('Owned upload rejected');
    const receipt = await imported.json();
    if (!/^[0-9a-f-]{36}$/.test(receipt.sample_id)) throw Error('Sample receipt identity absent');
    phase = 'upload-render';
    await page.getByText('Imported: '+receipt.sample_id, { exact: true }).waitFor();
    phase = 'reserve';
    const create = page.getByRole('button', { name: 'Create session', exact: true });
    await page.waitForFunction(() => [...document.querySelectorAll('button')].some(button => button.textContent.trim() === 'Create session' && !button.disabled));
    const reservation = page.waitForResponse(response => response.url().endsWith('/lab/sessions/reserve') && response.request().method() === 'POST');
    phase = 'reserve-click';
    await create.click();
    phase = 'reserve-response';
    const reply = await reservation;
    phase = 'reserve-http-'+reply.status();
    if (!reply.ok()) throw Error('Real browser reservation rejected');
    const session = await reply.json();
    phase = 'reserve-acknowledgement';
    if (session.profile !== 'static' || session.state !== 'requested' || !/^[0-9a-f-]{36}$/.test(session.session_id)) throw Error('Browser session acknowledgement mismatch');
    phase = 'reserve-render';
    await page.getByRole('heading', { name: 'static · requested', exact: true }).waitFor();
    phase = 'reload';
    await page.reload({ waitUntil: 'networkidle' });
    const row = page.locator('aside button').filter({ hasText: session.session_id });
    await row.waitFor();
    await row.click();
    await page.getByRole('heading', { name: 'static · requested', exact: true }).waitFor();
    phase = 'cancel';
    await page.getByRole('button', { name: 'Cancel session', exact: true }).click();
    await page.getByRole('heading', { name: 'static · cancelled', exact: true }).waitFor();
    phase = 'render';
    const picture = await page.screenshot({ fullPage: true });
    if (errors.length || picture.length < 1024 || !picture.subarray(0,8).equals(Buffer.from([137,80,78,71,13,10,26,10]))) throw Error('Browser rendering/evidence contract failed');
    console.log(JSON.stringify({ browser: 'chromium', current_ui: true, actual_api: true, upload: true, reserve: true, reload: true, cancel: true, uncaught_errors: errors.length, screenshot_sha256: crypto.createHash('sha256').update(picture).digest('hex'), scope: 'fresh local owned fixture, not private Serve or phone proof' }));
    await context.close();
  } finally { await browser.close(); }
})().catch(() => { console.error('::error title=Current-source browser fixture::phase='+phase+' failed; disposable credentials and page output withheld'); process.exitCode = 1; });
