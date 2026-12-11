// Browser test of the v0.2 screens: installation filter and the quarantine flow.
// Usage: node quarantine-flow.mjs <baseUrl> <shotDir> <itApiFindingId> <wpConfigFindingId>
import { chromium } from '/home/user/pw/node_modules/playwright/index.mjs';
import fs from 'node:fs';

const [base, shots, itId, cfgId] = process.argv.slice(2);
fs.mkdirSync(shots, { recursive: true });
const results = [];
const step = (name, ok, details = '') => {
  results.push({ name, ok, details });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${details ? ' — ' + details : ''}`);
};

const browser = await chromium.launch({ executablePath: '/usr/bin/google-chrome', args: ['--no-sandbox'] });
const context = await browser.newContext({ viewport: { width: 1400, height: 1000 } });
await context.route(/gravatar\.com/, r => r.fulfill({ status: 204, body: '' }));
const page = await context.newPage();
const errors = [];
page.on('pageerror', e => errors.push(String(e)));
page.on('console', m => { if (m.type() === 'error' && !/gravatar|status of 204/.test(m.text())) errors.push(m.text()); });
const admin = (p, q = '') => `${base}/wp-admin/admin.php?page=${p}${q}`;
const status = async url => (await context.request.get(url, { maxRedirects: 0 })).status();

await page.goto(`${base}/wp-login.php`);
await page.fill('#user_login', 'admin');
await page.fill('#user_pass', 'admin-pass-123');
await page.click('#wp-submit');
await page.waitForLoadState('networkidle');

// 1. Installation filter.
await page.goto(admin('sentinel-watch-findings'));
const opts = await page.locator('#sntw-f-install option').allInnerTexts();
await page.selectOption('#sntw-f-install', 'oldcopy');
await page.click('.sntw-filter-actions button');
await page.waitForLoadState('networkidle');
const paths = await page.locator('.sntw-table-findings tbody tr').allInnerTexts();
step('Installation filter lists nested installs and filters on them', opts.length >= 3 && paths.length > 0 && paths.every(t => t.includes('oldcopy')), `options=${JSON.stringify(opts)} rows=${paths.length}`);
await page.screenshot({ path: `${shots}/q01-filter-nested.png`, fullPage: true });

// 2. Refusal on wp-config.php.
await page.goto(admin('sentinel-watch-findings', `&finding=${cfgId}`));
const cfgCard = await page.locator('h2:has-text("Quarantine")').count();
const cfgButton = await page.locator('a:has-text("Move to quarantine")').count();
step('wp-config.php finding: no quarantine button, explanation instead', cfgCard === 1 && cfgButton === 0);

// 3. Move tool-api.php to quarantine.
const before = await status(`${base}/tool-api.php`);
await page.goto(admin('sentinel-watch-findings', `&finding=${itId}`));
await page.click('a:has-text("Move to quarantine")');
await page.waitForLoadState('networkidle');
await page.screenshot({ path: `${shots}/q02-confirm.png`, fullPage: true });
const hasHash = await page.locator('text=/[a-f0-9]{64}/').count();
await page.click('form button.button-primary');
const stillConfirm = page.url().includes('confirm=');
await page.check('input[name="confirm"]');
await page.fill('#sntw-q-reason', 'UI test');
await Promise.all([page.waitForNavigation(), page.click('form button.button-primary')]);
const row = page.locator('tr', { hasText: 'tool-api.php' }).first();
const rowText = await row.innerText();
const after = await status(`${base}/tool-api.php`);
step('Confirm screen shows the hash and requires the checkbox', hasHash > 0 && stillConfirm);
step('File moved to quarantine from the browser', /quarantine/i.test(rowText) && before === 200 && after === 404, `HTTP before=${before} after=${after}; row="${rowText.replace(/\s+/g, ' ').slice(0, 120)}"`);
await page.screenshot({ path: `${shots}/q03-quarantine-list.png`, fullPage: true });

// 4. Restore.
await Promise.all([page.waitForNavigation(), row.locator('button:has-text("Restore")').click()]);
const restored = await page.locator('tr', { hasText: 'tool-api.php' }).first().innerText();
const back = await status(`${base}/tool-api.php`);
step('Restore from the browser puts the file back', /restored/i.test(restored) && back === 200, `HTTP ${back}; row="${restored.replace(/\s+/g, ' ').slice(0, 120)}"`);
await page.screenshot({ path: `${shots}/q04-restored.png`, fullPage: true });

step('No JavaScript errors', errors.length === 0, errors.slice(0, 3).join(' | '));
await browser.close();
fs.writeFileSync(`${shots}/quarantine-results.json`, JSON.stringify(results, null, 2));
const failed = results.filter(r => !r.ok).length;
console.log(`${results.length - failed}/${results.length} passed`);
process.exit(failed ? 1 : 0);
