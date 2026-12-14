// Browser check from the finding page itself: every open file finding shows one working action.
// A main .htaccess offers "clean up" (never a refusing quarantine button) and keeps the own-site
// redirect; a must-use plugin has its own working quarantine button.
// Usage: node v043-detail.mjs <baseUrl> <shotDir> <htaccessFindingId> <muFindingId>
import { chromium } from '/home/user/pw/node_modules/playwright/index.mjs';
import fs from 'node:fs';

const [base, shots, htId, muId] = process.argv.slice(2);
fs.mkdirSync(shots, { recursive: true });
let failed = 0;
const step = (name, ok, details = '') => { if (!ok) failed++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${details ? ' — ' + details : ''}`); };
const browser = await chromium.launch({ executablePath: '/usr/bin/google-chrome', args: ['--no-sandbox', '--no-proxy-server'] });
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

// .htaccess finding.
await page.goto(admin('sentinel-watch-findings', `&finding=${htId}`));
const card = page.locator('#sntw-action');
const text = (await card.innerText().catch(() => '')).replace(/\s+/g, ' ');
step('.htaccess: "Wat je kunt doen" with a clean-up button', /Wat je kunt doen/.test(text) && await card.locator('[data-sntw-quick-start]', { hasText: /opschonen/i }).count() === 1, text.slice(0, 160));
const side = await page.locator('.sntw-detail-side').innerText();
step('.htaccess: no quarantine button and no refusal text on the page', !/Bestand in quarantaine zetten|Niet in quarantaine gezet/.test(side));
const first = await page.locator('.sntw-detail-side > section').first().getAttribute('id');
step('.htaccess: the action is the first card next to the finding', first === 'sntw-action', String(first));
await page.screenshot({ path: `${shots}/d01-htaccess-detail.png`, fullPage: true });
await card.locator('[data-sntw-quick-start]').click();
await page.locator('#sntw-action').screenshot({ path: `${shots}/d02-htaccess-sure.png` });
await Promise.all([page.waitForNavigation(), card.locator('[data-sntw-quick-yes]').click()]);
const flash1 = (await page.locator('.notice, .sntw-flash').allInnerTexts()).join(' | ');
step('.htaccess: cleaned after "Zeker weten?"', flash1.length > 0 && !/mislukt|niet gelukt|failed|error/i.test(flash1), flash1.slice(0, 200));

// Must-use plugin finding.
await page.goto(admin('sentinel-watch-findings', `&finding=${muId}`));
const mu = page.locator('#sntw-action');
const muText = (await mu.innerText().catch(() => '')).replace(/\s+/g, ' ');
step('Must-use plugin: own quarantine button, with a host note', await mu.locator('[data-sntw-quick-start]', { hasText: /quarantaine/i }).count() === 1 && /must-use/i.test(muText), muText.slice(0, 200));
step('Must-use plugin without a name: MEDIUM, not HIGH', /Gemiddeld|Medium/i.test(await page.locator('.sntw-detail-badges').innerText()), await page.locator('.sntw-detail-badges').innerText());
await page.screenshot({ path: `${shots}/d03-mu-detail.png`, fullPage: true });
await mu.locator('[data-sntw-quick-start]').click();
await Promise.all([page.waitForNavigation(), mu.locator('[data-sntw-quick-yes]').click()]);
const flash2 = (await page.locator('.notice, .sntw-flash').allInnerTexts()).join(' | ');
step('Must-use plugin: moved to quarantine, quarantine list shown', /quarantaine/i.test(flash2) && /page=sentinel-watch-quarantine/.test(page.url()) && !/overgeslagen|mislukt/i.test(flash2), flash2.slice(0, 200));
await page.screenshot({ path: `${shots}/d04-mu-done.png`, fullPage: true });
step('No JavaScript errors', errors.length === 0, errors.slice(0, 3).join(' | '));
await browser.close();
console.log(failed ? `${failed} FAILED` : 'ALL PASSED');
process.exit(failed ? 1 : 0);
