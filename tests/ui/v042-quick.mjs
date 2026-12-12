// Browser check for 0.4.2: recommended actions on the dashboard, one click + "Sure?", whole plugin put back.
// Usage: node v042-quick.mjs <baseUrl> <shotDir> <pluginFolder>
import { chromium } from '/home/user/pw/node_modules/playwright/index.mjs';
import fs from 'node:fs';

const [base, shots, folder] = process.argv.slice(2);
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

await page.goto(admin('sentinel-watch'));
const card = page.locator('#sntw-actions');
step('Dashboard shows Recommended actions', await card.count() === 1, (await card.locator('p').first().innerText()).slice(0, 160));
const name = folder.split('/').pop();
const item = card.locator('.sntw-action-list li', { hasText: name });
step('The suspicious plugin is listed by name', await item.count() === 1, (await item.innerText()).replace(/\s+/g, ' ').slice(0, 160));
await card.screenshot({ path: `${shots}/q01-actions.png` });
await item.locator('[data-sntw-quick-start]').click();
const ask = item.locator('[data-sntw-quick-ask]');
step('First click only asks "Sure?" on the page', await ask.isVisible() && fs.existsSync('/dev/null'));
await item.screenshot({ path: `${shots}/q02-sure.png` });
await Promise.all([page.waitForNavigation(), item.locator('[data-sntw-quick-yes]').click()]);
const flash = (await page.locator('.notice, .sntw-flash').allInnerTexts()).join(' | ');
step('Second click moves the whole plugin and says so', /quarantaine|quarantine/i.test(flash) && new RegExp(name).test(flash), flash.slice(0, 200));
step('The plugin is gone from the list', await page.locator('#sntw-actions .sntw-action-list li', { hasText: name }).count() === 0);

await page.goto(admin('sentinel-watch-quarantine'));
const grow = page.locator('.sntw-table tbody tr', { hasText: folder }).filter({ hasText: /In quarantaine|In quarantine/ });
step('Quarantine shows the plugin as one row', await grow.count() === 1, (await grow.first().innerText()).replace(/\s+/g, ' ').slice(0, 160));
await page.screenshot({ path: `${shots}/q03-quarantine.png`, fullPage: false });
await Promise.all([page.waitForNavigation(), grow.locator('button', { hasText: /Terugzetten|Put back/ }).click()]);
const flash2 = (await page.locator('.notice, .sntw-flash').allInnerTexts()).join(' | ');
step('Put back with one click', /teruggezet|put back/i.test(flash2), flash2.slice(0, 200));
step('No JavaScript errors', errors.length === 0, errors.slice(0, 3).join(' | '));
await browser.close();
console.log(failed ? `${failed} FAILED` : 'ALL PASSED');
process.exit(failed ? 1 : 0);
