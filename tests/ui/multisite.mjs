// Checks the multisite refusal in the browser: Network Activate must show the message and leave the plugin inactive.
// Usage: node multisite.mjs <baseUrl> <shot>
import { chromium } from '/home/user/pw/node_modules/playwright/index.mjs';
const base = process.argv[2]; const shot = process.argv[3] || '/tmp/ms.png';
const browser = await chromium.launch({ executablePath: '/usr/bin/google-chrome', args: ['--no-sandbox'] });
const page = await browser.newPage({ viewport: { width: 1200, height: 800 } });
await page.route(/gravatar\.com/, r => r.fulfill({ status: 204, body: '' }));
await page.goto(base + '/wp-login.php');
await page.fill('#user_login', 'admin'); await page.fill('#user_pass', 'admin-pass-123');
await page.click('#wp-submit'); await page.waitForLoadState('networkidle');
await page.goto(base + '/wp-admin/network/plugins.php');
const link = page.locator('tr[data-slug="sentinel-watch"] a', { hasText: /Network Activate/i });
console.log('network activate link found:', await link.count());
await link.first().click(); await page.waitForLoadState('networkidle');
const text = await page.locator('body').innerText();
console.log('message shown:', /does not support WordPress Multisite/.test(text));
console.log('page text:', text.replace(/\s+/g, ' ').slice(0, 300));
await page.screenshot({ path: shot, fullPage: true });
await browser.close();
