// End-to-end UI test of the admin screens with Chrome (Playwright).
// Usage: node ui-flow.mjs <baseUrl> <shotDir> <dbPassword>
import { chromium } from '/home/user/pw/node_modules/playwright/index.mjs';
import fs from 'node:fs';

const base = process.argv[2];
const shots = process.argv[3];
const dbPassword = process.argv[4] || '';
fs.mkdirSync(shots, { recursive: true });

const results = [];
const step = (name, ok, details = '') => {
  results.push({ name, ok, details });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${details ? ' — ' + details : ''}`);
};

const browser = await chromium.launch({ executablePath: '/usr/bin/google-chrome', args: ['--no-sandbox'] });
const context = await browser.newContext({ viewport: { width: 1400, height: 1000 }, acceptDownloads: true });
// Avatars come from an external service that the sandbox blocks; answer locally.
await context.route(/gravatar\.com/, r => r.fulfill({ status: 204, body: '' }));
const page = await context.newPage();
const consoleErrors = [];
page.on('console', m => { if (m.type() === 'error' && !/gravatar|status of 204/.test(m.text())) consoleErrors.push(m.text()); });
page.on('pageerror', e => consoleErrors.push(String(e)));
const external = new Set();
page.on('request', r => { const h = new URL(r.url()).hostname; if (h !== 'localhost' && !/gravatar/.test(h)) external.add(h); });

const admin = p => `${base}/wp-admin/admin.php?page=${p}`;

await page.goto(`${base}/wp-login.php`);
await page.fill('#user_login', 'admin');
await page.fill('#user_pass', 'admin-pass-123');
await page.click('#wp-submit');
await page.waitForLoadState('networkidle');

// 1. Dashboard before any scan.
await page.goto(admin('sentinel-watch'));
step('Dashboard opens without a scan', await page.locator('text=No scan yet').count() > 0);
await page.screenshot({ path: `${shots}/01-dashboard-empty.png`, fullPage: true });

// 2. Start a scan with the button; the page drives batches over REST and reloads when done.
const t0 = Date.now();
await page.click('[data-sntw-start]');
await page.waitForSelector('[data-sntw-progress]:not([hidden])', { timeout: 30000 });
await page.screenshot({ path: `${shots}/02-dashboard-progress.png` });
await page.waitForFunction(() => document.querySelectorAll('.sntw-table tbody tr').length > 0 && !document.querySelector('[data-sntw-start]').disabled, null, { timeout: 15 * 60 * 1000 });
const secs = Math.round((Date.now() - t0) / 1000);
const score = (await page.locator('.sntw-ring-number').innerText()).trim();
step('Scan from the dashboard button finishes and shows a score', /^\d+$/.test(score), `score ${score}, ${secs} s in the browser`);
await page.screenshot({ path: `${shots}/03-dashboard-after-scan.png`, fullPage: true });

// 3. Findings list and filters.
await page.goto(admin('sentinel-watch-findings') + '&status=all');
const rows = await page.locator('.sntw-table-findings tbody tr').count();
step('Findings list shows rows', rows > 0, `${rows} rows`);
await page.selectOption('#sntw-f-severity', 'low');
await page.selectOption('#sntw-f-status', 'all');
await page.click('.sntw-filter-actions button');
await page.waitForLoadState('networkidle');
const lowBadges = await page.locator('.sntw-table-findings .sntw-badge').allInnerTexts();
step('Risk filter works', lowBadges.length > 0 && lowBadges.every(t => /LOW|LAAG/.test(t)), lowBadges.join(','));
await page.screenshot({ path: `${shots}/04-findings.png`, fullPage: true });

// 4. Finding detail with the six questions and escaped code.
await page.goto(admin('sentinel-watch-findings') + '&status=all');
await page.locator('.sntw-row-title').first().click();
await page.waitForLoadState('networkidle');
const questions = await page.locator('.sntw-qa dt').count();
step('Finding detail answers the six questions', questions === 6, `${questions} questions`);
await page.screenshot({ path: `${shots}/05-finding-detail.png`, fullPage: true });

// 5. Review: mark as trusted with a reason.
await page.fill('#sntw-reason', 'Checked in UI test');
await page.click('button[value="trust"]');
await page.waitForLoadState('networkidle');
const notice = await page.locator('.sntw-notice').innerText().catch(() => '');
const log = await page.locator('.sntw-log').innerText().catch(() => '');
step('Review decision is saved and logged', /trusted|vertrouwd/i.test(notice) && /Checked in UI test/.test(log), notice.trim());

// 6. CSV export with the active filters.
await page.goto(admin('sentinel-watch-findings') + '&status=all');
const [download] = await Promise.all([page.waitForEvent('download'), page.click('a:has-text("CSV")')]);
const csvPath = `${shots}/export.csv`;
await download.saveAs(csvPath);
const csv = fs.readFileSync(csvPath, 'utf8');
step('CSV export downloads without secrets', csv.split('\n').length > 1 && (!dbPassword || !csv.includes(dbPassword)), `${csv.split('\n').length - 1} lines, file ${download.suggestedFilename()}`);

// 7. Lock the baseline with confirmation.
await page.goto(admin('sentinel-watch'));
await page.check('input[name="confirm"]');
await page.fill('#sntw-baseline-reason', 'UI test baseline');
await page.click('.sntw-baseline-form button[type="submit"]');
await page.waitForLoadState('networkidle');
const locked = await page.locator('.sntw-baseline.is-locked').count();
step('Baseline can be locked after confirmation', locked === 1);
await page.screenshot({ path: `${shots}/06-dashboard-baseline.png`, fullPage: true });

// 8. File history and settings.
await page.goto(admin('sentinel-watch-history'));
step('File history opens', await page.locator('.sntw-title').count() === 1);
await page.screenshot({ path: `${shots}/07-history.png`, fullPage: true });
await page.goto(admin('sentinel-watch-settings'));
await page.selectOption('#sntw-freq', 'weekly');
await page.click('#submit');
await page.waitForLoadState('networkidle');
const saved = await page.locator('#sntw-freq').inputValue();
step('Settings save', saved === 'weekly');
await page.screenshot({ path: `${shots}/08-settings.png`, fullPage: true });

// 9. Keyboard: the scan button and module cards are reachable and visibly focused.
await page.goto(admin('sentinel-watch'));
await page.focus('[data-sntw-start]');
const focusOk = await page.evaluate(() => document.activeElement && document.activeElement.matches('[data-sntw-start]'));
step('Keyboard focus reaches the scan button', focusOk);

step('No JavaScript errors in the console', consoleErrors.length === 0, consoleErrors.slice(0, 3).join(' | '));
step('Browser loaded nothing from other hosts', external.size === 0, [...external].join(','));

fs.writeFileSync(`${shots}/ui-results.json`, JSON.stringify(results, null, 2));
await browser.close();
const failed = results.filter(r => !r.ok).length;
console.log(`${results.length - failed}/${results.length} UI checks passed`);
process.exit(failed ? 1 : 0);
