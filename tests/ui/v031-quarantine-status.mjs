// Browser check for 0.3.1: status views above the findings list and the "In quarantine" view.
// Usage: node v031-quarantine-status.mjs <baseUrl> <shotDir>  (needs a quarantined demo-hidden plugin file)
import { chromium } from '/home/user/pw/node_modules/playwright/index.mjs';
import fs from 'node:fs';

const [base, shots] = process.argv.slice(2);
fs.mkdirSync(shots, { recursive: true });
let failed = 0;
const step = (name, ok, details = '') => { if (!ok) failed++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${details ? ' — ' + details : ''}`); };
const browser = await chromium.launch({ executablePath: '/usr/bin/google-chrome', args: ['--no-sandbox'] });
const context = await browser.newContext({ viewport: { width: 1400, height: 1000 } });
await context.route(/gravatar\.com/, r => r.fulfill({ status: 204, body: '' }));
const page = await context.newPage();
const errors = [];
page.on('pageerror', e => { if (!/ViewTransition|Transition was aborted/.test(String(e))) errors.push(String(e)); });
await page.goto(`${base}/wp-login.php`);
await page.fill('#user_login', 'admin');
await page.fill('#user_pass', 'admin-pass-123');
await page.click('#wp-submit');
await page.waitForLoadState('networkidle');
await page.goto(`${base}/wp-admin/admin.php?page=sentinel-watch-findings`);
const views = await page.locator('.sntw-status-views a').allInnerTexts();
const activeRows = await page.locator('.sntw-table-findings tbody tr').allInnerTexts();
step('Status views shown, quarantined plugin not in "needs review"', views.length === 5 && !activeRows.some(t => t.includes('demo-hidden/demo-hidden.php')), JSON.stringify(views));
await page.screenshot({ path: `${shots}/s01-needs-review.png`, fullPage: false });
await page.locator('.sntw-status-views a').nth(1).click();
await page.waitForLoadState('networkidle');
const current = await page.locator('.sntw-status-views a[aria-current="page"]').innerText();
const qRows = await page.locator('.sntw-table-findings tbody tr').allInnerTexts();
step('"In quarantine" view lists the quarantined plugin with its status', /quarant/i.test(current) && qRows.some(t => t.includes('demo-hidden/demo-hidden.php') && /quarant/i.test(t)), `current=${current} rows=${qRows.length}`);
await page.screenshot({ path: `${shots}/s02-in-quarantine.png`, fullPage: false });
step('No page errors', errors.length === 0, errors.join(' | '));
await browser.close();
process.exit(failed ? 1 : 0);
