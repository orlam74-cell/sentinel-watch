// Browser check for 0.4.1: REST usernames detail, hide-usernames switch, folder rows in bulk quarantine.
// Usage: node v041-flow.mjs <baseUrl> <shotDir> <restFindingId> <folderFindingId>
import { chromium } from '/home/user/pw/node_modules/playwright/index.mjs';
import fs from 'node:fs';

const [base, shots, restId, folderId] = process.argv.slice(2);
fs.mkdirSync(shots, { recursive: true });
let failed = 0;
const step = (name, ok, details = '') => { if (!ok) failed++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${details ? ' — ' + details : ''}`); };
const browser = await chromium.launch({ executablePath: '/usr/bin/google-chrome', args: ['--no-sandbox'] });
const context = await browser.newContext({ viewport: { width: 1400, height: 1000 } });
await context.route(/gravatar\.com/, r => r.fulfill({ status: 204, body: '' }));
const page = await context.newPage();
const errors = [];
page.on('pageerror', e => { if (!/ViewTransition|Transition was aborted/.test(String(e))) errors.push(String(e)); });
page.on('console', m => { if (m.type() === 'error' && !/gravatar|status of 204/.test(m.text())) errors.push(m.text()); });
const admin = (p, q = '') => `${base}/wp-admin/admin.php?page=${p}${q}`;
await page.goto(`${base}/wp-login.php`);
await page.fill('#user_login', 'admin');
await page.fill('#user_pass', 'admin-pass-123');
await page.click('#wp-submit');
await page.waitForLoadState('networkidle');

// 1. Detail of the REST usernames finding.
await page.goto(admin('sentinel-watch-findings', `&finding=${restId}`));
const main = await page.locator('.sntw-qa').first().innerText();
const names = await page.locator('.sntw-qa ul li code').allInnerTexts();
step('Detail shows the address and the visible usernames, not "seen N times in this file"', /wp-json\/wp\/v2\/users/.test(main) && names.length >= 1 && !/keer gezien|times in this file/i.test(main), names.join(', '));
await page.screenshot({ path: `${shots}/u01-rest-detail.png`, fullPage: false });
const link = page.locator('a[href*="sntw-hide-users"]');
step('Detail links to the hide-usernames switch', await link.count() === 1);
await link.click();
await page.waitForLoadState('networkidle');

// 2. Switch on, then off again.
const card = page.locator('#sntw-hide-users');
step('Repair page shows the switch, off', /Uit:|Off:/.test(await card.innerText()));
await card.locator('input[name="confirm"]').check();
await card.locator('button[type="submit"]').click();
await page.waitForLoadState('networkidle');
const onText = await page.locator('#sntw-hide-users').innerText();
const flash = await page.locator('.notice, .sntw-flash').allInnerTexts();
step('Switched on with a message', /Aan:|On:/.test(onText) && flash.join(' ').length > 0, flash.join(' | ').slice(0, 140));
await page.locator('#sntw-hide-users').screenshot({ path: `${shots}/u02-hide-users-on.png` });
const anon = await browser.newContext();
const r = await anon.request.get(`${base}/?rest_route=/wp/v2/users`);
step('Visitor gets 404 for the users route', r.status() === 404, String(r.status()));
await page.locator('#sntw-hide-users input[name="confirm"]').check();
await page.locator('#sntw-hide-users button[type="submit"]').click();
await page.waitForLoadState('networkidle');
step('Switched off again', /Uit:|Off:/.test(await page.locator('#sntw-hide-users').innerText()));
const r2 = await anon.request.get(`${base}/?rest_route=/wp/v2/users`);
step('Visitor sees the users route again', r2.status() === 200, String(r2.status()));

// 3. A folder finding in bulk quarantine.
await page.goto(admin('sentinel-watch-findings', '&rule=component.cluster&status=all'));
const cb = page.locator(`#sntw-cb-${folderId}`);
step('Folder finding is listed', await cb.count() === 1);
if (await cb.count()) {
  await cb.check();
  await page.click('button[name="bulk_quarantine"]');
  await page.waitForLoadState('networkidle');
  const rows = await page.locator('.sntw-table tbody tr').allInnerTexts();
  const folderRow = rows.find(t => /demo-lib\s/.test(t) || /demo-lib\t/.test(t)) || '';
  const inner = rows.filter(t => /demo-lib\//.test(t));
  step('Folder row says "folder", not "no longer exists", with a link to Plugins and themes', /map|folder/i.test(folderRow) && !/bestaat niet meer|no longer exists/i.test(rows.join(' ')) && /Plugins en thema|Plugins and themes/.test(folderRow), folderRow.replace(/\s+/g, ' ').slice(0, 220));
  step('Files in the folder with a finding are listed separately', inner.length >= 1, `${inner.length} files`);
  await page.screenshot({ path: `${shots}/u03-bulk-folder.png`, fullPage: false });
}
step('No JavaScript errors', errors.length === 0, errors.slice(0, 3).join(' | '));
await browser.close();
console.log(failed ? `${failed} FAILED` : 'ALL PASSED');
process.exit(failed ? 1 : 0);
