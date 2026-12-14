// Browser check for 0.4.2 (field-test advice): host files are kept out of bulk, warnings on the confirm screens.
// Usage: node v042-host.cjs <baseUrl> <shotDir> <findingId of the mu-plugin finding of WordPressSecureMode.php>
const { chromium } = require('playwright');
const fs = require('node:fs');

(async () => {
  const [base, shots] = process.argv.slice(2);
  fs.mkdirSync(shots, { recursive: true });
  let failed = 0;
  const step = (name, ok, details = '') => { if (!ok) failed++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${details ? ' — ' + details : ''}`); };
  const browser = await chromium.launch({ args: ['--no-proxy-server'] });
  const context = await browser.newContext({ viewport: { width: 1400, height: 1000 }, deviceScaleFactor: 2 });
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

  // Dashboard: must-use plugin and root file get their own "check" button, not part of "all".
  await page.goto(admin('sentinel-watch'));
  const card = page.locator('#sntw-actions');
  const muItem = card.locator('.sntw-action-list li', { hasText: 'zz-bad-mu.php' });
  const rootItem = card.locator('.sntw-action-list li', { hasText: 'sntw-bad-root.php' });
  // 0.4.3: their own working button (one at a time), not a link to another screen.
  step('Must-use plugin listed with its own quarantine button', await muItem.locator('[data-sntw-quick-start]', { hasText: /Deze in quarantaine zetten/ }).count() === 1);
  step('Root file listed with its own quarantine button', await rootItem.locator('[data-sntw-quick-start]', { hasText: /Deze in quarantaine zetten/ }).count() === 1);
  const hostListed = await card.locator('.sntw-action-list li', { hasText: /WordPressSecureMode|000-ionos|it-api\.php|automation-by-installatron|appconfig/ }).count();
  step('Known hosting files are not recommended', hostListed === 0, `listed=${hostListed}`);
  const allKeys = await card.locator('form.sntw-quick').first().locator('input[name="items[]"]').evaluateAll(els => els.map(e => e.value));
  step('"Alle N" leaves out the must-use plugin and the root file', allKeys.length > 0 && !allKeys.some(k => /zz-bad-mu|sntw-bad-root/.test(k)), allKeys.join(', ').slice(0, 200));
  step('Note about one-at-a-time is shown', /één voor één/.test(await card.innerText()));
  await card.screenshot({ path: `${shots}/h01-actions.png` });

  // Single confirm for a known host file: warning with what stops working.
  const fid = process.argv[4]; // id of the plugin.mu_plugin finding of WordPressSecureMode.php
  await page.goto(admin('sentinel-watch-findings', `&finding=${fid}`));
  const detail = await page.locator('#wpbody-content').innerText();
  step('Finding shows "Bekend hostingbestand" and LOW', /Bekend hostingbestand/.test(detail) && /LAAG|Laag|LOW/i.test(detail), detail.match(/Bekend hostingbestand[^\n]*/)?.[0]?.slice(0, 160));
  step('No one-click quarantine on a known host file', await page.locator('[data-sntw-quick-start]', { hasText: /bestand in quarantaine/i }).count() === 0);
  await page.goto(admin('sentinel-watch-quarantine', `&confirm=${fid}`));
  const warn = page.locator('.sntw-callout-warning', { hasText: /bekend bestand van je hostingpakket/ });
  step('Confirm screen warns: known hosting file and what stops', await warn.count() === 1, (await warn.first().innerText().catch(() => '')).slice(0, 200));
  await page.screenshot({ path: `${shots}/h02-host-confirm.png` });

  // Bulk confirm: select the three bad files from the findings list via the no-JS route of "all".
  await page.goto(admin('sentinel-watch'));
  const allForm = page.locator('#sntw-actions form.sntw-quick').first();
  await allForm.evaluate(f => { f.querySelector('[data-sntw-quick-confirmed]').value = ''; });
  await allForm.evaluate(f => {
    for (const p of ['f:wp-content/mu-plugins/zz-bad-mu.php', 'f:sntw-bad-root.php']) {
      const i = document.createElement('input'); i.type = 'hidden'; i.name = 'items[]'; i.value = p; f.appendChild(i);
    }
  });
  await Promise.all([page.waitForNavigation(), allForm.evaluate(f => f.submit())]);
  const bulk = await page.locator('#wpbody-content').innerText();
  step('Bulk screen skips must-use plugin and root file', /blijven staan/.test(bulk) && (bulk.match(/Gaat niet mee in (een|deze) bulkactie/g) || []).length >= 2, (bulk.match(/\d+ must-use[^\n]*/) || [''])[0].slice(0, 200));
  step('Bulk screen counts files outside plugins and themes', /hoort|horen .* niet bij een plugin of thema/.test(bulk), (bulk.match(/Daarvan[^\n]*/) || [''])[0]);
  await page.screenshot({ path: `${shots}/h03-bulk.png`, fullPage: true });

  // Dashboard score card: "Scan voltooid" line or no incomplete pill.
  await page.goto(admin('sentinel-watch'));
  step('No "Onvolledige scan" pill', await page.locator('.sntw-incomplete').count() === 0);
  step('No JavaScript errors', errors.length === 0, errors.slice(0, 3).join(' | '));
  await browser.close();
  console.log(failed ? `${failed} FAILED` : 'ALL PASSED');
  process.exit(failed ? 1 : 0);
})();
