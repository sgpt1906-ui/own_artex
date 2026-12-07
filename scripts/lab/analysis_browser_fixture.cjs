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
  const origin = input.origin || 'http://127.0.0.1:8787';
  if (origin !== 'http://127.0.0.1:8787') {
    const parsed = new URL(origin);
    const octets = parsed.hostname.split('.').map(Number);
    if (parsed.protocol !== 'http:' || parsed.port !== '8799' || parsed.username || parsed.password || parsed.search || parsed.hash || parsed.pathname !== '/' || octets.length !== 4 || octets.some(value => !Number.isInteger(value) || value < 0 || value > 255) || octets[0] !== 100 || octets[1] < 64 || octets[1] > 127) throw Error('Fixed private fixture origin required');
  }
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
    phase = 'private-live-evidence';
    if (!input.evidence || !/^[0-9a-f-]{36}$/.test(input.evidence.session_id) || !/^[0-9a-f-]{36}$/.test(input.evidence.file_blob_id) || !/^[0-9a-f]{64}$/.test(input.evidence.file_sha256)) throw Error('Owned evidence identities required');
    await page.locator('aside button').filter({ hasText: input.evidence.session_id }).click();
    await page.getByText('OWNED_BROWSER_LOG: fixed generated observation, not executable behavior. <script>untrusted</script>', { exact: true }).waitFor();
    const frame = page.getByRole('img', { name: 'Latest untrusted private guest screenshot evidence', exact: true });
    await frame.waitFor();
    await frame.evaluate(image => image.decode());
    if (await frame.evaluate(image => image.naturalWidth !== 2 || image.naturalHeight !== 2)) throw Error('Owned live frame dimensions mismatch');
    phase = 'private-file-export';
    const catalog = page.locator('details').filter({ has: page.getByText('Recover evidence outside the recent event window.', { exact: false }) });
    await catalog.locator('summary').click();
    await catalog.getByRole('button', { name: 'Refresh first page', exact: true }).click();
    const artifact = catalog.locator('article').filter({ hasText: input.evidence.file_blob_id });
    await artifact.waitFor();
    const nextDownload = page.waitForEvent('download');
    await artifact.getByRole('button', { name: 'Download hash-checked binary', exact: true }).click();
    const download = await nextDownload;
    const stream = await download.createReadStream();
    if (!stream) throw Error('Owned download stream missing');
    const digest = crypto.createHash('sha256');
    let downloaded = 0;
    for await (const bytes of stream) { downloaded += bytes.length; if (downloaded > 1024) throw Error('Owned download bound'); digest.update(bytes); }
    if (digest.digest('hex') !== input.evidence.file_sha256) throw Error('Actual browser file export integrity mismatch');
    await download.delete();
    phase = 'render';
    const picture = await page.screenshot({ fullPage: true });
    if (errors.length || picture.length < 1024 || !picture.subarray(0,8).equals(Buffer.from([137,80,78,71,13,10,26,10]))) throw Error('Browser rendering/evidence contract failed');
    if (input.origin) {
      phase = 'private-peer-completion';
      await page.getByRole('button', { name: 'Cancel session', exact: true }).click();
      await page.getByRole('heading', { name: 'static · cancelled', exact: true }).waitFor();
    }
    console.log(JSON.stringify({ browser: 'chromium', current_ui: true, actual_api: true, upload: true, reserve: true, reload: true, cancel: true, live_log: true, live_screen: true, file_download_hash_verified: true, uncaught_errors: errors.length, screenshot_sha256: crypto.createHash('sha256').update(picture).digest('hex'), scope: input.origin ? 'independent peer private HTTP owned fixture; not HTTPS, phone or isolated ACL proof' : 'fresh local owned fixture, not private Serve or phone proof' }));
    await context.close();
  } finally { await browser.close(); }
})().catch(() => { console.error('::error title=Current-source browser fixture::phase='+phase+' failed; disposable credentials and page output withheld'); process.exitCode = 1; });
