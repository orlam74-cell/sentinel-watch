// Browser test of the v0.3 screens: plugin/publisher filters, Shift-click and select-all,
// bulk quarantine (with the checksum-verified skip), the Repair screen and the update setting.
// Usage: node v03-flow.mjs <baseUrl> <shotDir>
import { chromium } from '/home/user/pw/node_modules/playwright/index.mjs';
import fs from 'node:fs';

const [base, shots] = process.argv.slice(2);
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
// Chrome reports an aborted cross-page view transition of the WordPress 7 admin as a page error when a test navigates fast; that is not plugin code.
page.on('pageerror', e => { if (!/ViewTransition|Transition was aborted/.test(String(e))) errors.push(String(e)); });
page.on('console', m => { if (m.type() === 'error' && !/gravatar|status of 204/.test(m.text())) errors.push(m.text()); });
const admin = (p, q = '') => `${base}/wp-admin/admin.php?page=${p}${q}`;
const login = async () => {
  await page.goto(`${base}/wp-login.php`);
  await page.fill('#user_login', 'admin');
  await page.fill('#user_pass', 'admin-pass-123');
  await Promise.all([page.waitForNavigation(), page.click('#wp-submit')]);
};
const notice = async () => (await page.locator('.sntw-notice').allInnerTexts()).join(' ').replace(/\s+/g, ' ');
await login();

// 1. Publisher filter.
await page.goto(admin('sentinel-watch-findings', '&status=active'));
const pubs = await page.locator('#sntw-f-publisher option').allInnerTexts();
await page.selectOption('#sntw-f-publisher', 'Demo Vendor');
await Promise.all([page.waitForNavigation(), page.click('.sntw-filter-actions button')]);
let paths = await page.locator('.sntw-table-findings tbody .sntw-path').allInnerTexts();
step('Publisher filter shows only that publisher\'s files', paths.length > 0 && paths.every(p => p.includes('demo-hidden')), `publishers=${pubs.length} rows=${JSON.stringify(paths.map(p => p.split('\n')[0]))}`);
await page.screenshot({ path: `${shots}/v01-publisher.png`, fullPage: true });

// 2. Shift-click selects a range.
await page.goto(admin('sentinel-watch-findings', '&status=active'));
const boxes = page.locator('.sntw-table-findings tbody input[data-sntw-check]');
await boxes.nth(0).click();
await boxes.nth(4).click({ modifiers: ['Shift'] });
let checked = 0;
for (let i = 0; i < 6; i++) checked += (await boxes.nth(i).isChecked()) ? 1 : 0;
step('Shift-click selects the whole range', checked === 5, `${checked} of the first 6 checked`);

// 3. Select all on the page, then all that match the filters.
await page.locator('#sntw-check-all').check();
const boxVisible = await page.locator('[data-sntw-select-all-box]').isVisible();
const hasMore = await page.locator('[data-sntw-select-matching]').count();
if (hasMore && await page.locator('[data-sntw-select-matching]').isVisible()) {
  await page.click('[data-sntw-select-matching]');
}
const allMatching = await page.locator('[data-sntw-all-matching]').inputValue();
step('Select all offers "all findings that match"', boxVisible && (allMatching === '1' || !hasMore), `box=${boxVisible} all_matching=${allMatching}`);
await page.screenshot({ path: `${shots}/v02-select-all.png`, fullPage: true });

// 4. Bulk quarantine of the must-use plugins folder.
await page.goto(admin('sentinel-watch-findings', '&status=active&component=' + encodeURIComponent('wp-content/mu-plugins')));
await page.locator('#sntw-check-all').check();
await Promise.all([page.waitForNavigation(), page.click('[data-sntw-bulk-quarantine]')]);
const planRows = await page.locator('.sntw-table tbody .sntw-path').allInnerTexts();
await page.screenshot({ path: `${shots}/v03-bulk-confirm.png`, fullPage: true });
await page.check('input[name="confirm"]');
await Promise.all([page.waitForNavigation(), page.click('form button.button-primary')]);
const qRows = await page.locator('tr', { hasText: 'mu-plugins' }).allInnerTexts();
step('Bulk quarantine moves the selected files', planRows.length === 2 && qRows.length >= 2 && /quarantine/i.test(await notice()), `plan=${planRows.length} quarantine rows=${qRows.length}; notice="${await notice()}"`);

// 5. Bulk restore from the quarantine list.
for (const r of await page.locator('tr', { hasText: 'mu-plugins' }).all()) {
  if (/In quarantine/.test(await r.innerText())) await r.locator('input[data-sntw-check]').check();
}
await page.selectOption('#sntw-ql-action', 'restore');
await Promise.all([page.waitForNavigation(), page.click('#sntw-qlist-form button')]);
const restoredRows = (await page.locator('tr', { hasText: 'mu-plugins' }).allInnerTexts()).filter(t => /Restored/.test(t)).length;
step('Bulk restore puts them back', restoredRows >= 2 && /2 files restored, 0 failed/.test(await notice()), await notice());
await page.screenshot({ path: `${shots}/v04-bulk-restored.png`, fullPage: true });

// 6. Whole plugin: checksum-verified files are skipped unless ticked.
await page.goto(admin('sentinel-watch-findings', '&status=active&component=' + encodeURIComponent('wp-content/plugins/akismet')));
await page.locator('#sntw-check-all').check();
await Promise.all([page.waitForNavigation(), page.click('[data-sntw-bulk-quarantine]')]);
await Promise.all([page.waitForNavigation(), page.click('a:has-text("Also include the files without findings")')]);
const summary = (await page.locator('.sntw-card').first().innerText()).replace(/\s+/g, ' ');
const skippedVerified = await page.locator('text=Skipped unless ticked').count();
step('Whole plugin: files matching the official checksum are skipped by default', skippedVerified > 0 && /official WordPress\.org checksum/.test(summary), `skipped rows=${skippedVerified}; "${summary.slice(0, 160)}"`);
await page.screenshot({ path: `${shots}/v05-verified-skip.png`, fullPage: true });

// 7. Repair: clean .htaccess with preview and put back.
await page.goto(admin('sentinel-watch-repair'));
const installs = await page.locator('table >> nth=0 >> tbody tr').count();
await page.screenshot({ path: `${shots}/v06-repair.png`, fullPage: true });
await page.locator('tbody tr').first().locator('a:has-text("Clean .htaccess")').click();
await page.waitForLoadState('networkidle');
const removed = await page.locator('.sntw-diff-del').count();
const flagged = await page.locator('.sntw-diff-flag').count();
await page.screenshot({ path: `${shots}/v07-htaccess-preview.png`, fullPage: true });
await page.check('input[name="confirm"]');
await Promise.all([page.waitForNavigation(), page.click('form button.button-primary')]);
const htNotice = await notice();
const home = (await context.request.get(`${base}/`, { maxRedirects: 0 })).status();
step('Clean .htaccess shows removed lines (findings marked) and applies', removed > 0 && flagged > 0 && /only the WordPress rules/.test(htNotice) && home < 500, `installs=${installs} removed=${removed} flagged=${flagged} home=${home}; "${htNotice}"`);
await Promise.all([page.waitForNavigation(), page.locator('button:has-text("Put old version back")').first().click()]);
step('Backup can be put back with one click', /was put back/.test(await notice()), await notice());
await page.screenshot({ path: `${shots}/v08-backups.png`, fullPage: true });

// 8. Repair: new salts logs everyone out.
await page.goto(admin('sentinel-watch-repair', '&repair=salts&install='));
const masked = await page.locator('text=[VERBORGEN]').count();
await page.screenshot({ path: `${shots}/v09-salts-confirm.png`, fullPage: true });
await page.check('input[name="confirm"]');
await Promise.all([page.waitForNavigation(), page.click('form button.button-primary')]);
const atLogin = page.url().includes('wp-login.php');
await page.goto(admin('sentinel-watch-repair'));
const loggedOut = page.url().includes('wp-login.php');
await login();
await page.goto(admin('sentinel-watch-repair'));
const saltNotice = await notice();
step('New salts: 8 keys hidden, everyone logged out, login works again', masked === 8 && atLogin && loggedOut && /New salts were written/.test(saltNotice), `masked=${masked} at login=${atLogin} old cookie refused=${loggedOut}; "${saltNotice}"`);

// 9. Update setting.
await page.goto(admin('sentinel-watch-settings'));
const upd = page.locator('input[name="sntw_settings[update_check]"]');
const defaultOn = await upd.isChecked();
await upd.uncheck();
await Promise.all([page.waitForNavigation(), page.click('#submit, .sntw-settings button[type=submit], input[type=submit]')]);
const off = !(await page.locator('input[name="sntw_settings[update_check]"]').isChecked());
await page.locator('input[name="sntw_settings[update_check]"]').check();
await Promise.all([page.waitForNavigation(), page.click('#submit, .sntw-settings button[type=submit], input[type=submit]')]);
step('Update check setting: on by default and can be switched off', defaultOn && off);

step('No JavaScript errors', errors.length === 0, errors.slice(0, 3).join(' | '));
await browser.close();
fs.writeFileSync(`${shots}/v03-results.json`, JSON.stringify(results, null, 2));
const failed = results.filter(r => !r.ok).length;
console.log(`${results.length - failed}/${results.length} passed`);
process.exit(failed ? 1 : 0);
