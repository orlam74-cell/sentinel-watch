// Screenshots of every admin screen (visual review). Usage: node screens.mjs <baseUrl> <outDir>
import { chromium } from '/home/user/pw/node_modules/playwright/index.mjs';
const base = process.argv[2] || 'http://localhost:8072';
const out = process.argv[3] || '/tmp/shots';
const browser = await chromium.launch({ executablePath: '/usr/bin/google-chrome', args: ['--no-sandbox'] });
const page = await browser.newPage({ viewport: { width: 1400, height: 1000 } });
const errors = [];
page.on('console', m => { if (m.type() === 'error') errors.push(m.text()); });
page.on('pageerror', e => errors.push(String(e)));
await page.goto(base + '/wp-login.php');
await page.fill('#user_login', 'admin');
await page.fill('#user_pass', 'admin-pass-123');
await page.click('#wp-submit');
await page.waitForLoadState('networkidle');
const pages = (process.argv[4] || 'sentinel-watch,sentinel-watch-findings,sentinel-watch-history,sentinel-watch-settings').split(',');
for (const p of pages) {
  const url = p.includes('=') || p.includes('&') ? base + '/wp-admin/admin.php?page=' + p : base + '/wp-admin/admin.php?page=' + p;
  await page.goto(url);
  await page.waitForLoadState('networkidle');
  const file = `${out}/${p.replace(/[^a-z0-9-]/gi, '_')}.png`;
  await page.screenshot({ path: file, fullPage: true });
  console.log('shot', file);
}
console.log('console errors:', JSON.stringify(errors));
await browser.close();
