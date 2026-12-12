// Browser check for 0.4: the Plugins and themes screen, grouping by publisher, and quarantine of added files.
// Usage: node v04-components.mjs <baseUrl> <shotDir> <folderWithAddedFile>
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
const admin = (q = '') => `${base}/wp-admin/admin.php?page=sentinel-watch-components${q}`;
await page.goto(`${base}/wp-login.php`);
await page.fill('#user_login', 'admin');
await page.fill('#user_pass', 'admin-pass-123');
await page.click('#wp-submit');
await page.waitForLoadState('networkidle');

await page.goto(admin());
const menu = await page.locator('#adminmenu a[href*="sentinel-watch-components"]').count();
const rows = await page.locator('.sntw-table-components tbody tr').count();
const verdicts = await page.locator('.sntw-table-components .sntw-verdict').allInnerTexts();
step('Menu entry and one row per component with a text verdict', menu === 1 && rows > 3 && verdicts.every(t => t.trim().length > 3), `rows=${rows} verdicts=${[...new Set(verdicts)].join(' | ')}`);
const firstRow = await page.locator('.sntw-table-components tbody tr').first().innerText();
step('Components with several warning signs come first', /waarschuwingssignalen|warning signs/i.test(firstRow), firstRow.slice(0, 80));
await page.screenshot({ path: `${shots}/c01-components.png`, fullPage: false });

await page.goto(admin('&group=publisher'));
const groups = await page.locator('.sntw-components .sntw-card-title').allInnerTexts();
step('Grouping by publisher shows one heading per publisher', groups.length >= 2, groups.slice(0, 4).join(' | '));
await page.screenshot({ path: `${shots}/c02-by-publisher.png`, fullPage: false });

await page.goto(admin('&verdict=cluster'));
const row = page.locator(`tr[data-sntw-component="${folder}"]`);
const btn = row.locator('form:has(input[value="sntw_component_added"]) button');
step('Modified plugin offers quarantine of its added files', (await btn.count()) === 1, await row.innerText().then(t => t.slice(0, 120)));
await btn.click();
await page.waitForLoadState('networkidle');
const confirmText = await page.locator('.sntw-wrap').innerText();
step('Opens the normal bulk confirmation screen listing the added file', page.url().includes('page=sentinel-watch-quarantine') && confirmText.includes(`${folder}/sntw-added.php`), page.url());
await page.screenshot({ path: `${shots}/c03-confirm-added.png`, fullPage: false });
step('No page errors', errors.length === 0, errors.join(' | '));
await browser.close();
process.exit(failed ? 1 : 0);
