// Browser check 0.5.0: known vulnerabilities in the admin (Dutch), one-click update closes the finding.
// Usage: node v050-vulns.cjs <baseUrl> <shotDir> <findingId of the Really Simple Security vulnerability>
const { chromium } = require('playwright');
const fs = require('node:fs');

const [base, shots, id] = process.argv.slice(2);
fs.mkdirSync(shots, { recursive: true });
let failed = 0;
const step = (name, ok, details = '') => { if (!ok) failed++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${details ? ' — ' + details : ''}`); };

(async () => {
	const browser = await chromium.launch({ args: ['--no-proxy-server'] });
	const page = await (await browser.newContext({ viewport: { width: 1400, height: 1000 }, deviceScaleFactor: 2 })).newPage();
	await page.route(/gravatar\.com/, (r) => r.abort());
	await page.goto(`${base}/wp-login.php`);
	await page.fill('#user_login', 'admin');
	await page.fill('#user_pass', 'admin-pass-123');
	await page.click('#wp-submit');
	await page.waitForLoadState('networkidle');

	await page.goto(`${base}/wp-admin/admin.php?page=sentinel-watch-findings&module=vulns`);
	const list = await page.locator('body').innerText();
	step('Findings list: module "Bekende lekken" with plugin findings', /Plugin met een bekend lek/.test(list) && /Bekende lekken/.test(list));
	await page.screenshot({ path: `${shots}/k01-findings.png`, fullPage: false });

	await page.goto(`${base}/wp-admin/admin.php?page=sentinel-watch-findings&finding=${id}`);
	const detail = await page.locator('body').innerText();
	step('Detail: CVE table with CVE-2024-10924, CVSS and fix version', /CVE-2024-10924/.test(detail) && /CVSS 9,8/.test(detail) && /Opgelost in/.test(detail), detail.match(/Werk bij naar[^\n]*/)?.[0] || '');
	const link = page.locator('a[href*="cve.org/CVERecord?id=CVE-2024-10924"]');
	step('CVE number links to cve.org', await link.count() === 1);
	const button = page.locator('#sntw-action a.button-primary');
	const label = (await button.innerText()).trim();
	step('Action card: one-click update button', /Nu bijwerken naar 9\.8\.5/.test(label), label);
	await page.screenshot({ path: `${shots}/k02-detail.png`, fullPage: true });

	await Promise.all([page.waitForLoadState('load'), button.click()]);
	await page.waitForTimeout(1500);
	const upd = await page.locator('body').innerText();
	step('WordPress updater ran', /succesvol ge(ü|u)pdatet|updated successfully/i.test(upd), upd.split('\n').filter((l) => /bijgewerkt|update/i.test(l)).slice(0, 2).join(' | '));
	await page.screenshot({ path: `${shots}/k03-updated.png`, fullPage: false });

	await page.goto(`${base}/wp-admin/admin.php?page=sentinel-watch-findings&finding=${id}`);
	const after = await page.locator('body').innerText();
	step('Finding closed right after the update (no scan)', /Opgelost/.test(after) && (await page.locator('#sntw-action').count()) === 0);

	await page.goto(`${base}/wp-admin/admin.php?page=sentinel-watch-settings`);
	const settings = await page.locator('body').innerText();
	step('Settings: switch and data status', /Plugins, thema's, WordPress en PHP controleren/.test(settings) && /bekende lekken, bijgewerkt/.test(settings), settings.match(/[\d.]+ bekende lekken[^\n]*/)?.[0] || '');
	await page.locator('text=Bekende lekken').first().scrollIntoViewIfNeeded();
	await page.screenshot({ path: `${shots}/k04-settings.png`, fullPage: false });

	await page.goto(`${base}/wp-admin/admin.php?page=sentinel-watch-components`);
	const comps = await page.locator('body').innerText();
	step('Plugins and themes: vulnerability count per component', /bekend(e)? lek/.test(comps), comps.match(/\d+ bekende? lek[^\n]*/)?.[0] || '');
	await page.screenshot({ path: `${shots}/k05-components.png`, fullPage: false });

	await page.goto(`${base}/wp-admin/plugins.php`);
	const plugins = await page.locator('body').innerText();
	step('Plugin list shows the new name NalO Shield', /NalO Shield/.test(plugins) && !/Sentinel Watch\n/.test(plugins));
	await page.goto(`${base}/wp-admin/admin.php?page=sentinel-watch`);
	await page.screenshot({ path: `${shots}/k06-dashboard.png`, fullPage: false });

	await browser.close();
	console.log(failed ? `${failed} FAILED` : 'ALL PASSED');
	process.exit(failed ? 1 : 0);
})();
