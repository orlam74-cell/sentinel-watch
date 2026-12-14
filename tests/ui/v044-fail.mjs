// Browser check: when quarantine fails from a finding page, you stay on that finding and see why.
// Usage: node v044-fail.mjs <baseUrl> <shotDir> <findingId of a file changed after the scan>
import { chromium } from '/home/user/pw/node_modules/playwright/index.mjs';
import fs from 'node:fs';

const [base, shots, id] = process.argv.slice(2);
fs.mkdirSync(shots, { recursive: true });
let failed = 0;
const step = (name, ok, details = '') => { if (!ok) failed++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${details ? ' — ' + details : ''}`); };
const browser = await chromium.launch({ executablePath: '/usr/bin/google-chrome', args: ['--no-sandbox', '--no-proxy-server'] });
const page = await (await browser.newContext({ viewport: { width: 1400, height: 1000 } })).newPage();
await page.goto(`${base}/wp-login.php`);
await page.fill('#user_login', 'admin');
await page.fill('#user_pass', 'admin-pass-123');
await page.click('#wp-submit');
await page.waitForLoadState('networkidle');
await page.goto(`${base}/wp-admin/admin.php?page=sentinel-watch-findings&finding=${id}`);
const card = page.locator('#sntw-action');
await card.locator('[data-sntw-quick-start]').click();
await Promise.all([page.waitForNavigation(), card.locator('[data-sntw-quick-yes]').click()]);
const flash = (await page.locator('.notice, .sntw-flash').allInnerTexts()).join(' | ');
step('Still on the same finding', page.url().includes(`finding=${id}`), page.url());
step('Clear reason shown in red', /niet verplaatst|Not moved/i.test(flash) && await page.locator('.notice-error, .sntw-flash-error, .notice.error').count() > 0, flash.slice(0, 220));
await page.screenshot({ path: `${shots}/f01-failed-on-finding.png`, fullPage: true });
await browser.close();
console.log(failed ? `${failed} FAILED` : 'ALL PASSED');
process.exit(failed ? 1 : 0);
