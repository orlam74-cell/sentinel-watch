// Browser check: a main .htaccess with suspicious lines is cleaned, not shown as a skipped quarantine file.
// Usage: node v042-htaccess.mjs <baseUrl> <shotDir> <findingId> <mode: bulk|dashboard>
import { chromium } from '/home/user/pw/node_modules/playwright/index.mjs';
import fs from 'node:fs';

const [base, shots, findingId, mode] = process.argv.slice(2);
fs.mkdirSync(shots, { recursive: true });
let failed = 0;
const step = (name, ok, details = '') => { if (!ok) failed++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${details ? ' — ' + details : ''}`); };
const browser = await chromium.launch({ executablePath: '/usr/bin/google-chrome', args: ['--no-sandbox'] });
const context = await browser.newContext({ viewport: { width: 1400, height: 1000 } });
await context.route(/gravatar\.com/, r => r.fulfill({ status: 204, body: '' }));
const page = await context.newPage();
const errors = [];
page.on('pageerror', e => { if (!/ViewTransition|Transition was aborted/.test(String(e))) errors.push(String(e)); });
const admin = (p, q = '') => `${base}/wp-admin/admin.php?page=${p}${q}`;
await page.goto(`${base}/wp-login.php`);
await page.fill('#user_login', 'admin');
await page.fill('#user_pass', 'admin-pass-123');
await page.click('#wp-submit');
await page.waitForLoadState('networkidle');

if (mode === 'bulk') {
  await page.goto(admin('sentinel-watch-findings', '&status=active&install=oldcopy'));
  await page.locator(`#sntw-cb-${findingId}`).check();
  await Promise.all([page.waitForNavigation(), page.click('[data-sntw-bulk-quarantine]')]);
  const body = await page.locator('#wpbody-content').innerText();
  step('Own block "clean instead of quarantine", no "skipped" for the .htaccess', /Opschonen in plaats van quarantaine|Cleaned instead of quarantined/.test(body) && !/Overgeslagen[^\n]*\.htaccess|\.htaccess[^\n]*Overgeslagen/.test(body), body.match(/oldcopy\/\.htaccess[^\n]*/)?.[0] || '');
  await page.screenshot({ path: `${shots}/h01-bulk.png`, fullPage: true });
  const submit = page.locator('form button.button-primary').last();
  step('Button says clean up', /Opschonen|Clean up/.test(await submit.innerText()), await submit.innerText());
  await page.check('input[name="confirm"]');
  await Promise.all([page.waitForNavigation(), submit.click()]);
  const flash = (await page.locator('.notice, .sntw-flash').allInnerTexts()).join(' | ');
  step('Cleaned with the same confirmation', /opgeschoond|cleaned/i.test(flash), flash.slice(0, 200));
} else {
  await page.goto(admin('sentinel-watch'));
  const item = page.locator('#sntw-actions .sntw-action-list li', { hasText: 'oldcopy/.htaccess' });
  step('Dashboard lists the .htaccess with "Clean up"', await item.count() === 1 && /Opschonen|Clean up/.test(await item.innerText()), (await item.innerText()).replace(/\s+/g, ' ').slice(0, 160));
  await page.locator('#sntw-actions').screenshot({ path: `${shots}/h02-dashboard.png` });
  await item.locator('[data-sntw-quick-start]').click();
  await Promise.all([page.waitForNavigation(), item.locator('[data-sntw-quick-yes]').click()]);
  const flash = (await page.locator('.notice, .sntw-flash').allInnerTexts()).join(' | ');
  step('Cleaned after "Sure?"', flash.length > 0 && !/mislukt|failed|error/i.test(flash), flash.slice(0, 200));
}
step('No JavaScript errors', errors.length === 0, errors.slice(0, 3).join(' | '));
await browser.close();
console.log(failed ? `${failed} FAILED` : 'ALL PASSED');
process.exit(failed ? 1 : 0);
