// Optional: npm install --no-save playwright && npx playwright install chromium
// Run after the production build. Only the scan response is a fixture; workspace APIs use SQLite.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { WorkspaceStore } from '../server/workspace/store.ts';
import { assessment } from './fixtures/assessment.ts';
import { snapshotFromAssessment, sealSnapshot } from '../contextEngine.ts';

const require = createRequire(import.meta.url);
const { chromium } = require(process.env.GHOSTWIRES_PLAYWRIGHT_MODULE || 'playwright');
const directory = mkdtempSync(path.join(tmpdir(), 'ghostwires-browser-'));
const filename = path.join(directory, 'workspace.sqlite');
const store = new WorkspaceStore(filename);
const password = 'Browser-fixture-password-42!';
await store.createAccount('alpha', 'owner@example.com', password, 'owner');
await store.createAccount('alpha', 'viewer@example.com', password, 'viewer');
await store.createAccount('beta', 'other@example.com', password, 'owner');
const server = spawn(process.execPath, ['dist-server/server.cjs'], { env: { ...process.env, NODE_ENV: 'development', HOST: '127.0.0.1', PORT: '3420', GHOSTWIRES_BYOK_ONLY: '1', GHOSTWIRES_WORKSPACE_DB: filename }, stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; server.stdout.on('data', d => { log += d; }); server.stderr.on('data', d => { log += d; });
let browser, page;
try {
    const base = 'http://127.0.0.1:3420';
    let ready = false;
    for (let i = 0; i < 60; i++) { try { ready = (await fetch(`${base}/api/health`)).ok; if (ready) break; } catch {} await new Promise(r => setTimeout(r, 100)); }
    assert.ok(ready, log);
    browser = await chromium.launch({ ...(process.env.GHOSTWIRES_CHROMIUM_PATH ? { executablePath: process.env.GHOSTWIRES_CHROMIUM_PATH } : {}), headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu'] });
    const context = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
    page = await context.newPage(); const errors = []; page.on('pageerror', e => errors.push(e.message));
    await page.goto(base);
    await page.locator('h1').filter({hasText:'> GhostWires Mk.IV'}).waitFor();
    assert.equal(await page.getByLabel('Auto AI analysis').isChecked(), false, 'AI must be opt-in');
    if (process.env.GHOSTWIRES_QA_OUTPUT) {
        mkdirSync(process.env.GHOSTWIRES_QA_OUTPUT, { recursive: true });
        await page.screenshot({ path: path.join(process.env.GHOSTWIRES_QA_OUTPUT, '01-assessment-desktop.png'), fullPage: true });
    }
    const networkRequests = [];
    const capture = request => networkRequests.push(request.url());
    page.on('request', capture);
    await page.getByRole('button', {name:'Evidence tools', exact:true}).click();
    await page.getByLabel('Hash text').fill('abc');
    await page.getByRole('button', {name:'Calculate digest'}).click();
    const digest = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
    await page.getByLabel('Calculated digest').filter({hasText:digest}).waitFor();
    await page.getByLabel('Expected digest').fill(digest);
    await page.getByText('Digest matches.', {exact:true}).waitFor();
    await page.getByLabel('Expected digest').fill('bad');
    await page.getByText('Expected digest has the wrong length or format.', {exact:true}).waitFor();
    await page.getByLabel('Expected digest').fill(digest);
    if (process.env.GHOSTWIRES_QA_OUTPUT) {
        await page.screenshot({ path: path.join(process.env.GHOSTWIRES_QA_OUTPUT, '02-hash-desktop.png'), fullPage: true });
    }
    await page.getByRole('button', {name:'Indicator inspector',exact:true}).click();
    await page.getByLabel('Indicator', {exact:true}).fill('https://example.invalid/private?token=fixture');
    await page.getByRole('button',{name:'Inspect format'}).click();
    await page.getByRole('status').filter({hasText:'Web URL'}).waitFor();
    await page.getByText('https://example.invalid',{exact:true}).waitFor();
    await page.getByLabel('Indicator',{exact:true}).fill('https://user:pass@example.invalid');
    await page.getByRole('button',{name:'Inspect format'}).click();
    await page.getByText('Credential-bearing URLs are not accepted.',{exact:true}).waitFor();
    await page.getByLabel('Indicator',{exact:true}).fill('192.0.2.1');
    await page.getByRole('button',{name:'Inspect format'}).click();
    if(process.env.GHOSTWIRES_QA_OUTPUT)await page.screenshot({path:path.join(process.env.GHOSTWIRES_QA_OUTPUT,'05-indicator-fixture.png'),fullPage:true});
    await page.getByRole('button',{name:'Evidence register',exact:true}).click();
    await page.getByLabel('Evidence source',{exact:true}).fill('Authorised fixture A');
    await page.getByLabel('Observation time',{exact:true}).fill('2026-12-30T14:00');
    await page.getByLabel('Evidence summary',{exact:true}).fill('Synthetic configuration observation.');
    await page.getByRole('button',{name:'Add observation'}).click();
    await page.getByText('1 recorded observations',{exact:true}).waitFor();
    await page.getByLabel('Review observation 1',{exact:true}).selectOption('confirmed observation');
    const registerDownloadPromise=page.waitForEvent('download');
    await page.getByRole('button',{name:'Export checked bundle'}).click();
    const registerDownload=await registerDownloadPromise;
    const registerPath=path.join(directory,'evidence-register.json');
    await registerDownload.saveAs(registerPath);
    if(process.env.GHOSTWIRES_QA_OUTPUT)await page.screenshot({path:path.join(process.env.GHOSTWIRES_QA_OUTPUT,'06-register-fixture.png'),fullPage:true});
    page.once('dialog',d=>d.accept());
    await page.getByRole('button',{name:'Clear register'}).click();
    await page.getByText('0 recorded observations',{exact:true}).waitFor();
    await page.getByLabel('Import evidence bundle').setInputFiles(registerPath);
    await page.getByText('Digest matches. Imported observations require a fresh review.',{exact:true}).waitFor();
    assert.equal(await page.getByLabel('Review observation 1').inputValue(),'unreviewed');
    await page.getByRole('button',{name:'Hash laboratory',exact:true}).click();
    // The local hash operation must not send an API or file request.
    assert.deepEqual(networkRequests.filter(url => !url.endsWith('/api/providers') && !url.endsWith('/api/workspace/session')), []);
    page.off('request', capture);
    await page.getByRole('button', {name:'Assessment', exact:true}).click();
    const workspace = page.locator('details').filter({ has: page.locator(':scope > summary').filter({ hasText: /^Workspace/ }) }).first();
    await workspace.locator(':scope > summary').click();
    const signIn = async email => {
        await workspace.getByLabel('Email', { exact: true }).fill(email);
        await workspace.getByLabel('Password', { exact: true }).fill(password);
        await workspace.getByRole('button', { name: 'Sign in', exact: true }).click();
        await workspace.getByRole('button', { name: 'Sign out', exact: true }).waitFor();
    };
    await signIn('owner@example.com');
    const cookie = (await context.cookies()).find(c => c.name === 'gw_workspace');
    assert.ok(cookie?.httpOnly);
    const principal = store.session(cookie.value);
    const a = assessment();
    a.threatIntelligence = { source: 'CISA KEV fixture', status: 'current', detail: 'Browser test fixture, not a live feed.' };
    a.findings[0].advisory.knownExploited = true;
    a.findings[0].advisory.kev = { dateAdded: '2026-11-02', requiredAction: 'Apply the fixture vendor fix.', ransomwareUse: 'Unknown' };
    a.groups = [{ id: 'fixture-group', title: 'Dependency advisories', reason: 'Shared origin; no compromise is asserted.', findingIds: ['fixture-finding'] }];
    const report = {
        engine: 'GhostWires Mk.IV v4.3.0', generatedAt: a.generatedAt, durationMs: 10,
        target: { input: 'https://example.com/', url: 'https://example.com/', finalUrl: 'https://example.com/', hostname: 'example.com', registrableDomain: 'example.com', status: 200, contentType: 'text/html', bytes: 10, responseTimeMs: 10, redirectChain: [], resolvedIPs: [] },
        dns: { a: [], aaaa: [], cname: [], mx: [], ns: [], txt: [], caa: [], reverse: {}, emailSecurity: { spf: null, dmarc: null, dmarcPolicy: null, findings: [] }, errors: [], resolver: 'system', saasFootprint: [] },
        tls: { available: false, sans: [] }, headers: { score: 100, grade: 'A', findings: [], disclosure: [], cookies: [], raw: {} }, tech: [{ name: 'PHP', category: 'Language', version: '8.1.2', evidence: 'header x-powered-by: PHP/8.1.2', versionEvidence: 'Exact header version', confidence: 'high' }, { name: 'WordPress', category: 'CMS', evidence: 'wp-content path', confidence: 'medium' }], contacts: { emails: [], phones: [], socials: [], addresses: [] },
        meta: { title: 'Fixture website', description: '', keywords: [], lang: 'en', canonical: '', generator: '', robotsMeta: '', og: {}, twitter: {}, headings: { h1: [], h2: [] }, wordCount: 0, textSample: '', jsonLdTypes: [] },
        links: [], images: [], subfolders: [], forms: [], accessibility: { score: 100, issues: [] }, robots: { found: false, disallow: [], allow: [], sitemaps: [] }, sitemap: { found: false, urlCount: 0, sample: [], nestedSitemaps: [] }, securityTxt: { found: false, contact: [], policy: [] }, ct: { enabled: false, subdomains: [], certCount: 0 }, wayback: { enabled: false, available: false }, notes: [], assessment: a, workspaceReceipt: store.receipt(a, principal),
    };
    await page.route('**/api/recon', async route => {
        // Delay fixture so the real pending state can be observed without fake progress.
        await new Promise(r => setTimeout(r, 1100));
        await route.fulfill({ json: report });
    });
    await page.getByRole('button', { name: 'Run assessment' }).click();
    await page.getByText('Waiting for the server; individual module progress is not available.', {exact:false}).waitFor();
    assert.equal(await page.getByText('> module:', {exact:false}).count(), 0);
    await page.getByRole('tab', { name: 'Findings', exact: true }).waitFor();
    await page.getByRole('tab',{name:'Evidence analysis',exact:true}).click();
    const workbench=page.getByRole('region',{name:'Assessment workbench',exact:true});
    await workbench.getByText('Version/lifecycle or advisory candidate — not confirmed exploitable.',{exact:true}).waitFor();
    await workbench.getByText('Advisory: CVE-2026-12345', {exact:false}).waitFor();
    if(process.env.GHOSTWIRES_QA_OUTPUT)await page.screenshot({path:path.join(process.env.GHOSTWIRES_QA_OUTPUT,'07-root-cause-fixture.png'),fullPage:true});
    await workbench.getByRole('button',{name:'Exposure map',exact:true}).click();
    await workbench.getByText('PHP 8.1.2',{exact:true}).waitFor();
    if(process.env.GHOSTWIRES_QA_OUTPUT)await page.screenshot({path:path.join(process.env.GHOSTWIRES_QA_OUTPUT,'08-exposure-map-fixture.png'),fullPage:true});
    await workbench.getByRole('button',{name:'Mail defence',exact:true}).click();
    await workbench.getByLabel('Supplied DKIM record').fill('v=DKIM1; p=YWJj');
    await workbench.getByRole('button',{name:'Inspect DKIM format'}).click();
    await workbench.getByText('A non-empty base64-shaped public-key value was supplied.',{exact:false}).waitFor();
    if(process.env.GHOSTWIRES_QA_OUTPUT)await page.screenshot({path:path.join(process.env.GHOSTWIRES_QA_OUTPUT,'09-mail-defence-fixture.png'),fullPage:true});
    await workbench.getByRole('button',{name:'Fix tracker',exact:true}).click();
    const earlier=assessment();earlier.generatedAt='2026-11-02T12:00:00.000Z';
    const earlierPath=path.join(directory,'comparison-baseline.json');
    const {writeFileSync}=await import('node:fs');
    writeFileSync(earlierPath,await sealSnapshot(snapshotFromAssessment(earlier)));
    await workbench.getByLabel('Import comparison baseline').setInputFiles(earlierPath);
    await workbench.getByText('still observed',{exact:true}).waitFor();
    if(process.env.GHOSTWIRES_QA_OUTPUT)await page.screenshot({path:path.join(process.env.GHOSTWIRES_QA_OUTPUT,'10-fix-tracker-fixture.png'),fullPage:true});
    await workbench.getByRole('button',{name:'Security timeline',exact:true}).click();
    await workbench.getByText('Assessment captured',{exact:true}).waitFor();
    if(process.env.GHOSTWIRES_QA_OUTPUT)await page.screenshot({path:path.join(process.env.GHOSTWIRES_QA_OUTPUT,'11-timeline-fixture.png'),fullPage:true});
    await workbench.getByRole('button',{name:'Report studio',exact:true}).click();
    await workbench.getByRole('button',{name:'Download print-ready evidence'}).waitFor();
    if(process.env.GHOSTWIRES_QA_OUTPUT)await page.screenshot({path:path.join(process.env.GHOSTWIRES_QA_OUTPUT,'12-report-studio-fixture.png'),fullPage:true});
    await page.getByRole('tab', { name: 'Findings', exact: true }).click();
    if (process.env.GHOSTWIRES_QA_OUTPUT) {
        await page.screenshot({ path: path.join(process.env.GHOSTWIRES_QA_OUTPUT, '03-findings-fixture.png'), fullPage: true });
    }
    const downloadPromise = page.waitForEvent('download');
    await page.getByRole('button', {name:'Print-ready HTML', exact:true}).click();
    const download = await downloadPromise;
    assert.match(download.suggestedFilename(), /^ghostwires-evidence-.*\.html$/);
    if (process.env.GHOSTWIRES_QA_OUTPUT) {
        const reportPath=path.resolve(process.env.GHOSTWIRES_QA_OUTPUT,'04-print-ready-fixture.html');
        await download.saveAs(reportPath);
        const {pathToFileURL}=await import('node:url');
        const printable=await context.newPage();
        await printable.goto(pathToFileURL(reportPath).href);
        await printable.getByRole('heading',{name:'Security assessment evidence'}).waitFor();
        await printable.getByText('CVE-2026-12345',{exact:false}).waitFor();
        await printable.emulateMedia({media:'print'});
        const pdf=await printable.pdf({path:path.join(process.env.GHOSTWIRES_QA_OUTPUT,'13-print-ready-fixture.pdf'),format:'A4',printBackground:true,preferCSSPageSize:true});
        assert.equal(pdf.subarray(0,4).toString(),'%PDF');
        assert.equal((pdf.toString('latin1').match(/\/Type\s*\/Page\b/g)||[]).length,1,'Small one-finding fixture should not create an orphan second page');
        await printable.close();
    }

    await page.getByText('listed — known exploitation elsewhere', { exact: false }).waitFor();
    await page.getByLabel('Related surface').selectOption('fixture-group');
    const inventory = page.getByRole('region', { name: 'Technology inventory', exact: true });
    await inventory.getByLabel('Search technologies, versions and evidence').fill('8.1.2');
    assert.equal(await inventory.getByRole('article').count(), 1);
    await inventory.getByLabel('Search technologies, versions and evidence').fill('');
    await inventory.getByLabel('Technology category').selectOption('CMS');
    assert.equal(await inventory.getByRole('article').count(), 1);
    await inventory.getByLabel('Technology category').selectOption('all');
    const findingsSearch = page.getByLabel('Search findings, CVEs, versions and evidence');
    await findingsSearch.fill('does-not-exist');
    await page.getByText('No findings match this filter.', { exact: true }).waitFor();
    await findingsSearch.fill('CVE-2026-12345');
    await page.getByText('listed — known exploitation elsewhere', { exact: false }).waitFor();
    await findingsSearch.fill('');
    await page.getByLabel('Finding type').selectOption('exposure');
    await page.getByText('No findings match this filter.', { exact: true }).waitFor();
    await page.getByLabel('Finding type').selectOption('advisory');
    const coverage = page.locator('details').filter({ has: page.locator(':scope > summary').filter({ hasText: /^Coverage and gaps/ }) }).first();
    assert.equal(await coverage.getAttribute('open'), null);
    await page.getByText('Open source under MIT for this release.', { exact: false }).waitFor();
    await workspace.getByRole('button', { name: 'Save current assessment', exact: true }).click();
    await workspace.getByLabel('Review state', { exact: true }).waitFor();
    await workspace.getByLabel('Review state', { exact: true }).selectOption('resolved');
    await workspace.getByRole('button', { name: 'Save review', exact: true }).click();
    await workspace.getByRole('alert').filter({ hasText: 'Add a reason' }).waitFor();
    await workspace.getByLabel('Review state', { exact: true }).selectOption('in-review');
    await workspace.getByLabel('Review note', { exact: true }).fill('Browser QA review note.');
    await workspace.getByRole('button', { name: 'Save review', exact: true }).click();
    await workspace.getByText('Browser QA review note.', { exact: true }).waitFor();
    if (process.env.GHOSTWIRES_QA_OUTPUT) {
        mkdirSync(process.env.GHOSTWIRES_QA_OUTPUT, { recursive: true });
        await page.screenshot({ path: path.join(process.env.GHOSTWIRES_QA_OUTPUT, 'workspace-desktop.png'), fullPage: true });
    }
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true, 'Mobile page must not overflow horizontally');
    if (process.env.GHOSTWIRES_QA_OUTPUT) await page.screenshot({ path: path.join(process.env.GHOSTWIRES_QA_OUTPUT, 'workspace-mobile.png'), fullPage: true });
    await workspace.getByRole('button', { name: 'Sign out', exact: true }).click();
    await workspace.getByRole('button', { name: 'Sign in', exact: true }).waitFor();
    assert.equal(await page.getByRole('heading', { name: 'Reconnaissance Report', exact: true }).count(), 0, 'Sign-out clears current report evidence');
    await signIn('viewer@example.com');
    await workspace.getByRole('button').filter({ hasText: 'Assessment — example.com' }).click();
    await workspace.getByText('Browser QA review note.', { exact: true }).waitFor();
    assert.equal(await workspace.getByRole('button', { name: 'Save review', exact: true }).count(), 0);
    assert.equal(await workspace.getByRole('button', { name: 'Delete investigation', exact: true }).count(), 0);
    await workspace.getByRole('button', { name: 'Sign out', exact: true }).click();
    await workspace.getByRole('button', { name: 'Sign in', exact: true }).waitFor();
    await signIn('other@example.com');
    await workspace.getByText('No saved investigations.', { exact: true }).waitFor();
    assert.equal(await workspace.getByText('Browser QA review note.', { exact: true }).count(), 0);
    assert.deepEqual(errors, []);
    console.log('Browser smoke passed: sign-in, technology/version search, CVE and finding-type filters, collapsed coverage, licensing notice, KEV/grouped findings, real evidence save/review, closure reason, mobile overflow, logout clearing, viewer permissions and tenant isolation. Scan response was a fixture.');
} catch (error) {
    if (page) console.error('Browser state:', (await page.locator('body').innerText()).slice(0, 14000));
    throw error;
} finally {
    await browser?.close(); server.kill();
    await new Promise(resolve => server.once('close', resolve));
    store.close(); rmSync(directory, { recursive: true, force: true });
}
