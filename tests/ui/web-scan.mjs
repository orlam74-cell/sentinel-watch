// Time a scan driven by the dashboard (REST batches in the browser). Usage: node web-scan.mjs <baseUrl>
import { chromium } from '/home/user/pw/node_modules/playwright/index.mjs';
const base = process.argv[2];
const browser = await chromium.launch({ executablePath: '/usr/bin/google-chrome', args: ['--no-sandbox'] });
const context = await browser.newContext();
await context.route(/gravatar\.com/, r => r.fulfill({ status: 204, body: '' }));
const page = await context.newPage();
let batches = 0;
page.on('response', r => { if (/sentinel-watch\/v1\/scans/.test(r.url())) batches++; });
await page.goto(`${base}/wp-login.php`);
await page.fill('#user_login', 'admin'); await page.fill('#user_pass', 'admin-pass-123'); await page.click('#wp-submit');
await page.goto(`${base}/wp-admin/admin.php?page=sentinel-watch`);
const t0 = Date.now();
await page.click('[data-sntw-start]');
await page.waitForSelector('[data-sntw-progress]:not([hidden])');
await page.waitForFunction(() => !document.querySelector('[data-sntw-progress]') || document.querySelector('[data-sntw-progress]').hidden, null, { timeout: 30 * 60 * 1000 });
console.log(`web scan finished in ${Math.round((Date.now() - t0) / 1000)} s with ${batches} REST requests`);
await browser.close();
