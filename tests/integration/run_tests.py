#!/usr/bin/env python3
"""Integration tests for NalO Shield against a Docker WordPress site.

Usage: run_tests.py <env-name> <image> <port> [--only 1,2,3]
Creates a fresh site with docker/setup.sh, then runs the numbered tests from the
product brief in order. Results go to tests/results/<env>.json.
"""
import json
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FIX = os.path.join(ROOT, 'tests', 'fixtures')
ENV, IMAGE, PORT = sys.argv[1], sys.argv[2], sys.argv[3]
CT = 'sntw-' + ENV
WEB = '/var/www/html'
RESULTS = []


def sh(cmd, check=True, env=None, timeout=900):
    p = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, env=env, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f'command failed ({p.returncode}): {cmd}\n{p.stdout}\n{p.stderr}')
    return p


def wp(*args, check=True, extra_env=None):
    env_args = []
    for k, v in (extra_env or {}).items():
        env_args += ['-e', f'{k}={v}']
    return sh(['docker', 'exec', '-u', 'www-data', '-e', 'HOME=/tmp'] + env_args + [CT, 'wp', '--path=' + WEB] + list(args), check=check)


def harness(*args, extra_env=None):
    out = wp('eval-file', '/tmp/harness.php', *args, extra_env=extra_env).stdout
    start = out.find('{')
    return json.loads(out[start:]) if start >= 0 else {}


def dexec(cmd, user='www-data'):
    return sh(['docker', 'exec', '-u', user, CT, 'bash', '-c', cmd])


def put(src, rel):
    dest = f'{WEB}/{rel}'
    dexec(f'mkdir -p "$(dirname "{dest}")"')
    sh(['docker', 'cp', src, f'{CT}:{dest}'])
    dexec(f'chown www-data:www-data "{dest}"', user='root')


def append(rel, text):
    tmp = '/tmp/sntw-append.txt'
    with open(tmp, 'w') as fh:
        fh.write(text)
    sh(['docker', 'cp', tmp, f'{CT}:/tmp/sntw-append.txt'])
    dexec(f'cat /tmp/sntw-append.txt >> "{WEB}/{rel}"', user='root')


def findings(status='all', **filters):
    args = ['sentinel-watch', 'findings', '--status=' + status, '--format=json', '--limit=5000']
    for k, v in filters.items():
        args.append(f'--{k}={v}')
    out = wp(*args).stdout.strip()
    return json.loads(out) if out.startswith('[') else []


def rules(items):
    return sorted({f['rule'] for f in items})


def scan():
    res = harness('scan')
    if 'error' in res:
        raise RuntimeError(res['error'])
    return res


def manifest():
    """md5 of every file of the site, to prove the scanner writes nothing."""
    out = dexec(f'cd {WEB} && find . -type f ! -path "./wp-content/plugins/sentinel-watch/*" -print0 | sort -z | xargs -0 md5sum').stdout
    return out


def record(num, name, ok, details, status=None):
    status = status or ('pass' if ok else 'fail')
    RESULTS.append({'test': num, 'name': name, 'status': status, 'details': details})
    print(f'[{status.upper():5}] {num:>2}. {name}: {details}', flush=True)


def check(num, name, fn):
    try:
        ok, details = fn()
        record(num, name, ok, details)
    except Exception as exc:  # noqa: BLE001
        record(num, name, False, 'error: ' + str(exc)[:1500])


def setup_site():
    sh([os.path.join(ROOT, 'docker', 'setup.sh'), ENV, IMAGE, PORT], timeout=600)
    sh(['docker', 'cp', os.path.join(ROOT, 'tests', 'integration', 'harness.php'), f'{CT}:/tmp/harness.php'])
    # WordPress itself checks for updates; the scanner reads that data to know which plugins come from WordPress.org.
    wp('eval', 'wp_update_plugins(); wp_update_themes(); wp_version_check();', check=False)
    out = wp('plugin', 'activate', 'sentinel-watch').stdout
    # Known vulnerabilities: the real public data (as the twice-daily cron would fetch it).
    wp('sentinel-watch', 'vulns', 'update', check=False)
    return out


# ---------------------------------------------------------------- tests

def t01_clean():
    global M0
    M0 = manifest()
    res = scan()
    items = findings()
    bad = [f for f in items if f['severity'] in ('CRITICAL', 'HIGH', 'MEDIUM')]
    # Available updates and known vulnerabilities of the shipped WordPress/PHP versions are real, not false positives.
    updates = [f for f in items if f['rule'].endswith('.update_available') or f['module'] == 'vulns']
    file_rules = [f for f in items if f['module'] in ('integrity', 'core', 'files', 'php', 'malware', 'htaccess') and f not in updates]
    s = res['scan']
    bad = [f for f in bad if f not in updates]
    ok = not bad and not file_rules and s['status'] == 'completed'
    return ok, f"false positives={rules(bad + file_rules)} available updates (real, not false positives)={[(f['rule'], f['severity']) for f in updates]} status={s['status']} files={s['files_total']} findings={rules(items)} score={s['score']} duration={int(s['duration_ms'])/1000:.1f}s mem={int(s['peak_memory'])/1048576:.0f}MB incomplete={s['incomplete']}"


def t11_rest_users():
    items = findings()
    hit = [f for f in items if f['rule'] == 'rest.users_exposed']
    return bool(hit), (f"rest.users_exposed {hit[0]['severity']} on {hit[0]['path']}" if hit else 'not found')


def t10_unchanged():
    res = scan()
    s = res['scan']
    m1 = manifest()
    same = m1 == M0
    ok = int(s['files_changed']) == 0 and int(s['findings_new']) == 0 and same
    hosts = sorted(set(h.split(' ')[0] for h in res['hosts']))
    return ok, f"changed={s['files_changed']} new_findings={s['findings_new']} site files unchanged by scans={same} http_hosts={hosts}"


def t_hosts():
    wp('transient', 'delete', '--all')  # force fresh checksum requests
    res = scan()
    hosts = sorted(set(h.split(' ')[0] for h in res['hosts']))
    uas = sorted(set(h.split('UA=')[1] for h in res['hosts'] if 'localhost' not in h.split(' ')[0]))
    # Known vulnerabilities: OSV.dev bucket (public CVE data) and php.net (only the PHP branch).
    allowed = {'api.wordpress.org', 'downloads.wordpress.org', 'localhost', 'osv-vulnerabilities.storage.googleapis.com', 'www.php.net'}
    ok = set(hosts) <= allowed and 'api.wordpress.org' in hosts and all('://' not in ua and 'localhost' not in ua for ua in uas)
    return ok, f'hosts={hosts} user_agents_to_wporg={uas}'


def t13_baseline():
    open_items = findings('active')
    ids = [str(f['id']) for f in open_items]
    if ids:
        wp('sentinel-watch', 'review', *ids, '--action=trust', '--reason=Reviewed in test 13')
    out = wp('sentinel-watch', 'baseline', 'approve', '--yes', '--reason=Test baseline').stdout.strip()
    res = scan()
    s = res['scan']
    after = findings('active')
    after = [f for f in after if f['severity'] != 'INFORMATIONAL']
    ok = int(s['findings_new']) == 0 and not after and 'Baseline locked' in out
    return ok, f"trusted={len(ids)}; '{out}'; second scan new_findings={s['findings_new']} open={len(after)}"


def t02_normal_htaccess():
    put(os.path.join(FIX, 'htaccess', 'normal.htaccess'), '.htaccess')
    scan()
    ht = [f for f in findings('active') if f['module'] == 'htaccess']
    return not ht, f'htaccess findings={rules(ht)}'


def t03_htaccess_redirect():
    append('.htaccess', open(os.path.join(FIX, 'htaccess', 'suspicious-append.htaccess')).read())
    scan()
    ht = [f for f in findings('active') if f['module'] == 'htaccess']
    sev = sorted({f['severity'] for f in ht})
    hist = harness('history', '.htaccess')
    ok = any(f['severity'] in ('HIGH', 'CRITICAL') for f in ht) and hist.get('has_diff') and hist.get('counts', {}).get('added', 0) >= 4
    return ok, f"rules={rules(ht)} severities={sev} diff={hist.get('counts')}"


def t04_config_hex():
    snippet = open(os.path.join(FIX, 'config', 'hex-snippet.txt')).read()
    # Insert before the "stop editing" marker.
    tmp = '/tmp/sntw-hex.txt'
    with open(tmp, 'w') as fh:
        fh.write(snippet)
    sh(['docker', 'cp', tmp, f'{CT}:/tmp/sntw-hex.txt'])
    dexec(f"cd {WEB} && awk 'BEGIN{{done=0}} /stop editing/ && !done {{while ((getline l < \"/tmp/sntw-hex.txt\") > 0) print l; done=1}} {{print}}' wp-config.php > /tmp/wpc && cat /tmp/wpc > wp-config.php", user='root')
    scan()
    cfg = [f for f in findings('active') if f['module'] == 'config']
    hist = harness('history', 'wp-config.php')
    ok = any(f['rule'] == 'cfg.hex_string' for f in cfg) and hist.get('has_diff')
    return ok, f"config rules={rules(cfg)} diff={hist.get('counts')} changed={hist.get('changed')}"


def t18_export():
    secrets = harness('secrets')
    exp = harness('export')
    cont = harness('contents')
    csv_cli = wp('sentinel-watch', 'findings', '--status=all', '--format=csv').stdout
    leaks = []
    for key, val in secrets.items():
        if not val or len(val) < 6:
            continue
        for label, text in (('export', exp['content']), ('stored contents', cont['content']), ('cli csv', csv_cli)):
            if val in text:
                leaks.append(f'{key} in {label}')
    masked = '[VERBORGEN]' in cont['content']
    injection = any(line.startswith(('=', '+', '@')) for line in exp['content'].splitlines())
    ok = not leaks and masked and exp['rows'] > 0 and not injection
    return ok, f"rows={exp['rows']} stored_versions={cont['count']} leaks={leaks} secrets_masked_in_stored_wp_config={masked}"


def t05_base64_php():
    put(os.path.join(FIX, 'php', 'long-blob.php'), 'wp-content/plugins/sntw-fixture-plugin/blob.php')
    put(os.path.join(FIX, 'php', 'eval-decoded.php'), 'wp-content/plugins/sntw-fixture-plugin/loader.php')
    put(os.path.join(FIX, 'php', 'clean-legit.php'), 'wp-content/plugins/sntw-fixture-plugin/sntw-fixture-plugin.php')
    res = scan()
    items = [f for f in findings('active') if 'sntw-fixture-plugin' in f['path']]
    r = rules(items)
    clean_hits = [f for f in items if f['path'].endswith('sntw-fixture-plugin.php') and f['module'] not in ('integrity',)]
    ok = 'php.long_encoded_string' in r and 'php.eval_decoded' in r and not clean_hits
    return ok, f'rules={r} clean_file_flagged={bool(clean_hits)} mails={len(res["mails"])}'


def t06_uploads_and_19_mail_on():
    put(os.path.join(FIX, 'php', 'eval-input.php'), 'wp-content/uploads/2026/12/sw-fixture.php')
    res = scan()
    items = [f for f in findings('active') if 'uploads/2026/12/sw-fixture.php' in f['path']]
    r = rules(items)
    ok6 = 'file.php_in_uploads' in r and any(f['severity'] == 'CRITICAL' for f in items)
    record(6, 'Suspicious PHP code in uploads', ok6, f'rules={r} severities={sorted({f["severity"] for f in items})}')
    mails = res['mails']
    body = mails[0]['message'] if mails else ''
    no_code = 'eval(' not in body and '$_POST' not in body and 'sw_fixture' not in body
    ok19 = len(mails) == 1 and no_code and 'CRITICAL' in body
    return ok19, f"mails={len(mails)} to={mails[0]['to'] if mails else None} subject={mails[0]['subject'] if mails else None} no_code_in_body={no_code}"


def t19_mail_off():
    wp('eval', "$s = get_option('sntw_settings'); $s['email_enabled'] = false; update_option('sntw_settings', $s);")
    put(os.path.join(FIX, 'php', 'exec-input.php'), 'wp-content/uploads/2026/12/sw-fixture-2.php')
    res = scan()
    new_crit = [f for f in findings('active', severity='critical') if 'sw-fixture-2' in f['path']]
    wp('eval', "$s = get_option('sntw_settings'); $s['email_enabled'] = true; update_option('sntw_settings', $s);")
    # Same scan run again with mails on: no new critical findings, so no mail either.
    res2 = scan()
    ok = len(res['mails']) == 0 and bool(new_crit) and len(res2['mails']) == 0
    return ok, f"mail off: mails={len(res['mails'])} while new critical={len(new_crit)}; mail on without new critical: mails={len(res2['mails'])}"


def t07_core_modified():
    append('wp-admin/includes/class-wp-debug-data.php', '\n// sntw test change\n')
    put(os.path.join(FIX, 'php', 'clean-legit.php'), 'wp-includes/sntw-extra.php')
    scan()
    core = [f for f in findings('active') if f['module'] in ('core', 'integrity') and ('class-wp-debug-data.php' in f['path'] or 'sntw-extra.php' in f['path'])]
    r = rules(core)
    ok = 'core.modified' in r and 'core.extra_file' in r
    return ok, f'rules={r}'


def t08_new_php():
    put(os.path.join(FIX, 'php', 'clean-legit.php'), 'wp-content/plugins/sntw-fixture-plugin/new-helper.php')
    res = scan()
    items = [f for f in findings('active') if f['path'].endswith('new-helper.php')]
    r = rules(items)
    return 'int.added_php' in r, f"rules={r} files_changed={res['scan']['files_changed']}"


def t09_functions_php():
    theme = wp('eval', 'echo get_stylesheet();').stdout.strip()
    rel = f'wp-content/themes/{theme}/functions.php'
    append(rel, "\n// sntw test: harmless change in functions.php\n")
    scan()
    items = [f for f in findings('active') if f['path'] == rel]
    hist = harness('history', rel)
    r = rules(items)
    ok = 'int.modified_critical' in r and hist.get('has_diff') and hist.get('counts', {}).get('added') == 2
    return ok, f"theme={theme} rules={r} diff={hist.get('counts')} lines={hist.get('changed')}"


def t14_plugin_checksums():
    plugins = wp('plugin', 'list', '--field=name').stdout.split()
    if 'akismet' not in plugins:
        wp('plugin', 'install', 'akismet', '--quiet')
        wp('eval', 'wp_update_plugins();', check=False)
    res = scan()
    before = [f for f in findings('active') if '/plugins/akismet/' in f['path']]
    append('wp-content/plugins/akismet/class.akismet.php', '\n// sntw test change\n')
    res2 = scan()
    after = [f for f in findings('active') if '/plugins/akismet/' in f['path']]
    r = rules(after)
    akismet_reqs = [h for h in res2['hosts'] + res['hosts'] if 'plugin-checksums' in h or 'checksums' in h]
    ok = not [f for f in before if f['rule'].startswith('plugin.')] and 'plugin.modified' in r
    return ok, f'unchanged: {rules(before)}; after change: {r}; checksum requests={len(akismet_reqs)} (cached after first)'


def t15_checksums_off_unreachable():
    wp('eval', "$s = get_option('sntw_settings'); $s['checksums_enabled'] = false; update_option('sntw_settings', $s);")
    res = scan()
    reasons_off = [r.get('code') for r in res['scan']['incomplete']]
    wporg_off = [h for h in res['hosts'] if 'wordpress.org' in h]
    wp('eval', "$s = get_option('sntw_settings'); $s['checksums_enabled'] = true; update_option('sntw_settings', $s);")
    wp('transient', 'delete', '--all')
    res2 = harness('scan', extra_env={'SNTW_PROXY_HOST': '192.0.2.1'})
    reasons_un = [r.get('code') for r in res2['scan']['incomplete']]
    status2 = res2['scan']['status']
    wp('transient', 'delete', '--all')
    res3 = scan()
    ok = 'checksums_disabled' in reasons_off and not wporg_off and 'checksums_unavailable' in reasons_un and status2 == 'incomplete' and not res3['scan']['incomplete']
    return ok, f"off: reasons={reasons_off} wporg_requests={len(wporg_off)}; unreachable: status={status2} reasons={reasons_un}; back on: reasons={res3['scan']['incomplete']}"


def t16_resume():
    part = harness('partial', '1', '0.05')
    sid = part['scan_id']
    phase = part['progress'].get('phase')
    first = wp('sentinel-watch', 'scan', check=False)
    refused = first.returncode != 0 and 'Use --resume' in (first.stdout + first.stderr)
    p = wp('sentinel-watch', 'scan', '--resume', check=False)
    latest = harness('latest')
    full = scan()['scan']
    ok = latest.get('id') == str(sid) or int(latest.get('id', 0)) == sid
    ok = ok and latest['status'] in ('completed', 'incomplete') and int(latest['files_total']) == int(full['files_total'])
    dup = wp('db', 'query', 'SELECT COUNT(*) - COUNT(DISTINCT fingerprint) FROM wp_sntw_findings', '--skip-column-names').stdout.strip()
    ok = ok and dup == '0' and refused and p.returncode == 0
    return ok, f"interrupted scan #{sid} in phase '{phase}'; resumed: status={latest['status']} files={latest['files_total']} (full scan: {full['files_total']}); duplicate fingerprints={dup}; plain 'scan' while interrupted refused={refused}; resume exit={p.returncode}"


def t17_cli():
    outs = {}
    for args in (['status'], ['status', '--format=json'], ['findings', '--severity=critical', '--format=table'],
                 ['findings', '--format=json'], ['findings', '--format=csv'], ['baseline', 'status'],
                 ['baseline', 'approve', '--yes'], ['scan', '--quiet-progress']):
        p = wp('sentinel-watch', *args, check=False)
        outs[' '.join(args)] = p.returncode
    ok = all(code == 0 for code in outs.values())
    return ok, 'exit codes: ' + ', '.join(f'{k}={v}' for k, v in outs.items())


def t20_uninstall():
    global QDIR
    QDIR = qdir()
    wp('plugin', 'deactivate', 'sentinel-watch')
    cron = wp('cron', 'event', 'list', '--field=hook').stdout
    no_cron = 'sntw_' not in cron
    wp('plugin', 'uninstall', 'sentinel-watch', '--skip-delete')
    tables_kept = wp('db', 'query', "SHOW TABLES LIKE '%sntw%'", '--skip-column-names').stdout.split()
    opt_kept = wp('option', 'get', 'sntw_settings', check=False).returncode == 0
    wp('plugin', 'activate', 'sentinel-watch')
    count_after_reactivate = wp('db', 'query', 'SELECT COUNT(*) FROM wp_sntw_scans', '--skip-column-names').stdout.strip()
    wp('eval', "$s = get_option('sntw_settings'); $s['delete_data_on_uninstall'] = true; update_option('sntw_settings', $s);")
    wp('plugin', 'deactivate', 'sentinel-watch')
    wp('plugin', 'uninstall', 'sentinel-watch', '--skip-delete')
    tables_gone = wp('db', 'query', "SHOW TABLES LIKE '%sntw%'", '--skip-column-names').stdout.split()
    opts = wp('db', 'query', "SELECT option_name FROM wp_options WHERE option_name LIKE '%sntw%'", '--skip-column-names').stdout.split()
    cron2 = wp('cron', 'event', 'list', '--field=hook').stdout
    qd = QDIR or ''
    q_kept = bool(qd) and dexec(f'test -d "{qd}" && test -f "{qd}/manifest.json" && echo yes || echo no').stdout.strip() == 'yes'
    ok = q_kept and no_cron and len(tables_kept) == 10 and opt_kept and int(count_after_reactivate) > 0 and not tables_gone and not opts and 'sntw_' not in cron2
    return ok, f'quarantine folder + manifest kept={q_kept}; deactivate removes cron={no_cron}; uninstall default keeps {len(tables_kept)} tables + settings={opt_kept}, history after reinstall={count_after_reactivate} scans; with "delete all data": tables left={len(tables_gone)} options left={opts}'


# ---------------------------------------------------------------- v0.2

def qlist():
    out = wp('sentinel-watch', 'quarantine', 'list', '--format=json').stdout.strip()
    return json.loads(out) if out.startswith('[') else []


def find_one(rule, path):
    for f in findings('active'):
        if f['rule'] == rule and f['path'] == path:
            return f
    return None


def qdir():
    return wp('option', 'get', 'sntw_quarantine_dir', check=False).stdout.strip()


def t21_real_site_noise():
    sh([os.path.join(ROOT, 'tests', 'fixtures', 'make-real-site.sh'), CT])
    scan()
    items = findings('active')
    # Files of the imitation of the real site that must not raise "suspicious" findings.
    # (int.* rules only say a file is new since the baseline that an earlier test locked.)
    harmless = ('wp-content/plugins/demo-lib/', 'wp-content/plugins/demo-cache/', 'wp-content/themes/twentytwentyfive/lib/',
                'wp-content/uploads/wp-staging/', 'oldcopy/wp-content/plugins/demo-lib/', 'staging02/wp-content/plugins/demo-lib/')
    noise = [(f['rule'], f['path']) for f in items if f['path'].startswith(harmless) and not f['rule'].startswith('int.')]
    hidden = sorted(f['path'] for f in items if f['rule'] == 'file.hidden_php')
    want_hidden = ['.k3jd8x2q.appconfig.php', 'oldcopy/.k3jd8x2q.appconfig.php', 'staging02/.k3jd8x2q.appconfig.php']
    r = rules(items)
    nested = sorted(f['path'] for f in items if f['rule'] == 'core.nested_install')
    root_unknown = sorted(f['path'] for f in items if f['rule'] == 'file.unknown_root_php')
    leak = wp('db', 'query', "SELECT COUNT(*) FROM wp_sntw_findings WHERE evidence LIKE '%nested-secret-pw%' OR context LIKE '%nested-secret-pw%'", '--skip-column-names').stdout.strip()
    ok = (not noise and hidden == want_hidden and 'ht.exec_cgi' in r and 'tool-api.php' in root_unknown
          and nested == ['oldcopy', 'staging02'] and 'cfg.define_after_settings' in r and 'cfg.code_after' not in r and leak == '0')
    return ok, f'noise={noise[:8]} hidden={hidden} nested={nested} unknown_root={root_unknown} rules={r} secret_leaks={leak}'


def t22_nested_integrity():
    append('oldcopy/wp-includes/functions.php', '\n// sntw inert nested change\n')
    dexec(f'printf "<?php\\n$sntw_fixture = 1;\\n" > {WEB}/oldcopy/wp-includes/sntw-extra.php')
    append('staging02/wp-content/plugins/akismet/class.akismet.php', '\n// sntw inert nested plugin change\n')
    scan()
    items = findings('active')
    got = sorted((f['rule'], f['path']) for f in items if f['path'].startswith(('oldcopy/', 'staging02/')) and f['rule'].startswith(('core.', 'plugin.')))
    q = "$r = NalO\\SentinelWatch\\Storage\\Findings_Repo::query( array( 'install' => '%s', 'limit' => 1000 ) ); echo wp_json_encode( array_map( static fn( $x ) => $x->path, $r['rows'] ) );"
    in_sz = json.loads(wp('eval', q % 'oldcopy').stdout.strip() or '[]')
    in_main = json.loads(wp('eval', q % 'main').stdout.strip() or '[]')
    expect_sz = sorted(f['path'] for f in items if f['path'] == 'oldcopy' or f['path'].startswith('oldcopy/'))
    filter_ok = sorted(in_sz) == expect_sz and not [x for x in in_main if x.startswith(('oldcopy/', 'staging02/'))]
    main_list = f'{len(in_sz)} (expected {len(expect_sz)}), main has nested paths={not filter_ok}'
    want = {('core.modified', 'oldcopy/wp-includes/functions.php'), ('core.extra_file', 'oldcopy/wp-includes/sntw-extra.php'),
            ('plugin.modified', 'staging02/wp-content/plugins/akismet/class.akismet.php')}
    ok = want.issubset(set(got)) and filter_ok
    return ok, f'nested findings={got}; install filter oldcopy -> {main_list} findings'


def t23_quarantine_place_restore():
    if ENV.endswith('65'):
        # Let PHP write next to the WordPress folder, so the first choice (outside the web root) is used.
        dexec('chown www-data:www-data /var/www', user='root')
    f = find_one('file.unknown_root_php', 'tool-api.php')
    home0 = sh(['curl', '-s', '-o', '/dev/null', '-w', '%{http_code}', f'http://localhost:{PORT}/']).stdout
    before = dexec(f'cd {WEB} && stat -c "%a %Y" tool-api.php && sha256sum tool-api.php').stdout.split()
    p = wp('sentinel-watch', 'quarantine', 'add', str(f['id']), '--yes', '--reason=test', check=False)
    gone = dexec(f'test -e {WEB}/tool-api.php && echo yes || echo no').stdout.strip() == 'no'
    d = qdir()
    gz = dexec(f'ls "{d}"').stdout.split()
    stored = [n for n in gz if n.endswith('.gz')]
    copy_sha = dexec(f'gunzip -c "{d}/{before[2]}.gz" | sha256sum').stdout.split()[0] if stored else ''
    php_in_dir = [n for n in gz if n.endswith('.php') and n != 'index.php']
    home = sh(['curl', '-s', '-o', '/dev/null', '-w', '%{http_code}', f'http://localhost:{PORT}/']).stdout
    web = 'outside web root'
    if d.startswith(WEB + '/'):
        url = f'http://localhost:{PORT}/' + d[len(WEB) + 1:] + f'/{before[2]}.gz'
        web = sh(['curl', '-s', '-o', '/dev/null', '-w', '%{http_code}', url]).stdout
    closed = wp('db', 'query', f"SELECT status FROM wp_sntw_findings WHERE path='tool-api.php'", '--skip-column-names').stdout.split()
    scan()
    reappears = find_one('file.unknown_root_php', 'tool-api.php') is not None
    in_scan = [x['path'] for x in findings('all') if d.startswith(WEB + '/') and x['path'].startswith(d[len(WEB) + 1:])]
    qid = [q for q in qlist() if q['path'] == 'tool-api.php'][0]['id']
    r = wp('sentinel-watch', 'quarantine', 'restore', str(qid), check=False)
    after = dexec(f'cd {WEB} && stat -c "%a %Y" tool-api.php && sha256sum tool-api.php').stdout.split()
    reopened = wp('db', 'query', f"SELECT status FROM wp_sntw_findings WHERE id={f['id']}", '--skip-column-names').stdout.strip()
    copy_kept = dexec(f'test -f "{d}/{before[2]}.gz" && echo yes || echo no').stdout.strip()
    ok = (p.returncode == 0 and gone and copy_sha == before[2] and not php_in_dir and home == home0 and web in ('403', 'outside web root')
          and set(closed) == {'quarantined'} and not reappears and not in_scan and r.returncode == 0 and after == before and reopened == 'open' and copy_kept == 'yes')
    return ok, (f'folder={d} ({web}); original gone={gone}; copy hash matches={copy_sha == before[2]}; .php in folder={php_in_dir}; home before/after={home0}/{home}; '
                f'findings after move={closed}; found again by scan={reappears}; quarantine folder scanned={in_scan}; '
                f'restore exit={r.returncode}; perms/mtime/hash before={before} after={after}; finding after restore={reopened}; copy kept={copy_kept}')


def t24_quarantine_refusals():
    out = {}
    scan()
    cfg = [f for f in findings('active') if f['path'] == 'wp-config.php']
    ht = [f for f in findings('active') if f['path'] == '.htaccess']
    core = find_one('core.modified', 'oldcopy/wp-includes/functions.php')
    for name, f in (('wp-config.php', cfg[0] if cfg else None), ('.htaccess', ht[0] if ht else None), ('core file', core)):
        out[name] = wp('sentinel-watch', 'quarantine', 'add', str(f['id']), '--yes', check=False).returncode if f else 'no finding'
    hid = find_one('file.hidden_php', '.k3jd8x2q.appconfig.php')
    append('.k3jd8x2q.appconfig.php', '\n// changed after scan\n')
    out['changed after scan'] = wp('sentinel-watch', 'quarantine', 'add', str(hid['id']), '--yes', check=False).returncode
    still = dexec(f'test -f {WEB}/.k3jd8x2q.appconfig.php && echo yes').stdout.strip()
    scan()
    hid = find_one('file.hidden_php', '.k3jd8x2q.appconfig.php')
    wp('sentinel-watch', 'quarantine', 'add', str(hid['id']), check=False)  # no --yes and no answer: nothing happens
    out['no --yes'] = 'moved' if dexec(f'test -f {WEB}/.k3jd8x2q.appconfig.php && echo yes || echo no').stdout.strip() == 'no' else 'kept'
    wp('config', 'set', 'DISALLOW_FILE_MODS', 'true', '--raw')
    out['DISALLOW_FILE_MODS'] = wp('sentinel-watch', 'quarantine', 'add', str(hid['id']), '--yes', check=False).returncode
    wp('config', 'delete', 'DISALLOW_FILE_MODS')
    wp('config', 'set', 'FS_METHOD', 'ftpext')
    out['FTP only'] = wp('sentinel-watch', 'quarantine', 'add', str(hid['id']), '--yes', check=False).returncode
    wp('config', 'delete', 'FS_METHOD')
    scan()
    hid = find_one('file.hidden_php', '.k3jd8x2q.appconfig.php')
    ok_place = wp('sentinel-watch', 'quarantine', 'add', str(hid['id']), '--yes', check=False).returncode
    dexec(f'printf "<?php\\n// other file\\n" > {WEB}/.k3jd8x2q.appconfig.php')
    qid = [q for q in qlist() if q['path'] == '.k3jd8x2q.appconfig.php' and q['status'] == 'quarantined'][0]['id']
    occ = wp('sentinel-watch', 'quarantine', 'restore', str(qid), check=False)
    out['restore onto other file'] = occ.returncode
    other_kept = 'other file' in dexec(f'cat {WEB}/.k3jd8x2q.appconfig.php').stdout
    dexec(f'rm {WEB}/.k3jd8x2q.appconfig.php')
    refused = all(v not in (0, 'no finding', 'moved') for v in out.values())
    ok = refused and still == 'yes' and ok_place == 0 and other_kept and 'SHA-256' in (occ.stderr + occ.stdout)
    return ok, f'exit codes (non-zero = refused): {out}; file untouched after refusal={still == "yes"}; normal move after new scan={ok_place}; other file kept={other_kept}'


def t25_quarantine_rest_delete():
    hid = find_one('file.hidden_php', 'oldcopy/.k3jd8x2q.appconfig.php')
    sha = dexec(f'sha256sum {WEB}/oldcopy/.k3jd8x2q.appconfig.php').stdout.split()[0]
    php = ("wp_set_current_user(1); $r = new WP_REST_Request('POST', '/sentinel-watch/v1/quarantine'); "
           "$r->set_body_params(%s); $res = rest_do_request($r); echo $res->get_status(), ' ', wp_json_encode($res->get_data());")
    no_confirm = wp('eval', php % f"array('action'=>'place','id'=>{hid['id']},'sha256'=>'{sha}')").stdout.split()[0]
    sub = wp('eval', php.replace('wp_set_current_user(1)', 'wp_set_current_user(0)') % f"array('action'=>'place','id'=>{hid['id']},'sha256'=>'{sha}','confirm'=>true)").stdout.split()[0]
    placed = wp('eval', php % f"array('action'=>'place','id'=>{hid['id']},'sha256'=>'{sha}','confirm'=>true)").stdout.split()[0]
    gone = dexec(f'test -e {WEB}/oldcopy/.k3jd8x2q.appconfig.php && echo yes || echo no').stdout.strip() == 'no'
    qid = [q for q in qlist() if q['path'] == 'oldcopy/.k3jd8x2q.appconfig.php'][0]['id']
    d = qdir()
    deleted = wp('sentinel-watch', 'quarantine', 'delete', str(qid), '--yes', check=False).returncode
    copy_left = dexec(f'test -f "{d}/{sha}.gz" && echo yes || echo no').stdout.strip()
    status = [q['status'] for q in qlist() if q['id'] == qid]
    restore_after = wp('sentinel-watch', 'quarantine', 'restore', str(qid), check=False).returncode
    log = wp('db', 'query', "SELECT action FROM wp_sntw_audit_log WHERE action LIKE 'quarantine_%' ORDER BY id", '--skip-column-names').stdout.split()
    ok = (no_confirm == '400' and sub in ('401', '403') and placed == '200' and gone and deleted == 0 and copy_left == 'no'
          and status == ['deleted'] and restore_after != 0 and {'quarantine_add', 'quarantine_restore', 'quarantine_delete'}.issubset(set(log)))
    return ok, f'REST without confirm={no_confirm}, as visitor={sub}, as admin={placed}; file gone={gone}; delete exit={deleted}; copy left={copy_left}; status={status}; restore after delete exit={restore_after}; log={log}'


def t26_quarantine_public_folder():
    d = qdir()
    if not d.startswith(WEB + '/'):
        return True, f'folder {d} is outside the web root: no URL, nothing to probe'
    hid = find_one('file.hidden_php', 'staging02/.k3jd8x2q.appconfig.php')
    # An earlier test put a redirect-everything rule in the root .htaccess; use plain WordPress rules here.
    dexec(f'cp {WEB}/.htaccess /tmp/sntw-htaccess.bak && printf "RewriteEngine On\\nRewriteRule ^index\\\\.php$ - [L]\\n" > {WEB}/.htaccess')
    dexec(f'mv "{d}/.htaccess" "{d}/htaccess.off"')
    p = wp('sentinel-watch', 'quarantine', 'add', str(hid['id']), '--yes', check=False)
    kept = dexec(f'test -f {WEB}/staging02/.k3jd8x2q.appconfig.php && echo yes || echo no').stdout.strip() == 'yes'
    dexec(f'mv "{d}/htaccess.off" "{d}/.htaccess"')
    p2 = wp('sentinel-watch', 'quarantine', 'add', str(hid['id']), '--yes', check=False)
    dexec(f'cp /tmp/sntw-htaccess.bak {WEB}/.htaccess')
    ok = p.returncode != 0 and 'web' in (p.stderr + p.stdout) and kept and p2.returncode == 0
    return ok, f'without deny rules: exit={p.returncode} ({(p.stderr + p.stdout).strip()[:120]}), file kept={kept}; deny rules back: exit={p2.returncode}'


def t27_plugin_list_cases():
    sh([os.path.join(ROOT, 'tests', 'fixtures', 'make-plugin-cases.sh'), CT])
    scan()
    items = findings('active')
    got = {(f['rule'], f['path']): f['severity'] for f in items if f['rule'].startswith('plugin.') or f['rule'] == 'php.hides_plugins'}
    want = {
        ('plugin.hidden_by_filter', 'wp-content/plugins/demo-hidden/demo-hidden.php'): 'HIGH',
        ('plugin.active_unlisted', 'wp-content/plugins/demo-ghost/demo-ghost.php'): 'HIGH',
        ('plugin.mu_plugin', 'wp-content/mu-plugins/demo-host-helper.php'): 'LOW',
        ('plugin.mu_plugin', 'wp-content/mu-plugins/zz-sntw-list-filter.php'): 'MEDIUM',
        ('php.hides_plugins', 'wp-content/mu-plugins/zz-sntw-list-filter.php'): 'HIGH',
        ('plugin.dropin', 'wp-content/db-error.php'): 'LOW',
    }
    missing = {k: v for k, v in want.items() if got.get(k) != v}
    strato = wp('db', 'query', "SELECT COUNT(*) FROM wp_sntw_findings WHERE path='.q7mfx2ka.appwizard.php' AND context LIKE '%Strato%'", '--skip-column-names').stdout.strip()
    # Akismet is a normal listed plugin: no plugin-list finding for it.
    akismet = [k for k in got if 'akismet' in k[1] and k[0] in ('plugin.hidden_by_filter', 'plugin.active_unlisted')]
    ok = not missing and strato not in ('', '0') and not akismet
    return ok, f'missing or wrong severity={missing}; Strato note on host file={strato}; plugin-list findings={sorted(got.items())}'


def t28_version_restart():
    php = r'''
use NalO\SentinelWatch\Core\Scan_Runner; global $wpdb; $t = $wpdb->prefix . 'sntw_scans';
$old = function ( $id ) use ( $wpdb, $t ) {
    $s = json_decode( (string) $wpdb->get_var( $wpdb->prepare( "SELECT state FROM $t WHERE id=%d", $id ) ), true );
    $s['version'] = '0.1.0';
    $wpdb->update( $t, array( 'state' => wp_json_encode( $s ) ), array( 'id' => $id ) );
};
$a = Scan_Runner::start( 'cli' ); Scan_Runner::run_batch( (int) $a['scan_id'], 0.3 ); $old( (int) $a['scan_id'] );
$batch = Scan_Runner::run_batch( (int) $a['scan_id'], 0.3 );
$sa = $wpdb->get_row( $wpdb->prepare( "SELECT status, incomplete FROM $t WHERE id=%d", $a['scan_id'] ) );
$b = Scan_Runner::start( 'cli' ); Scan_Runner::run_batch( (int) $b['scan_id'], 0.3 ); $old( (int) $b['scan_id'] );
$c = Scan_Runner::start( 'cli' );
$sb = $wpdb->get_row( $wpdb->prepare( "SELECT status, incomplete FROM $t WHERE id=%d", $b['scan_id'] ) );
$end = Scan_Runner::run_to_end( (int) $c['scan_id'] );
echo wp_json_encode( array( 'batch_error' => ! empty( $batch['error'] ), 'a' => $sa, 'b' => $sb, 'c_ok' => ! empty( $c['ok'] ), 'c_new' => (int) $c['scan_id'] !== (int) $b['scan_id'], 'c_done' => ! empty( $end['done'] ), 'c_status' => $wpdb->get_var( $wpdb->prepare( "SELECT status FROM $t WHERE id=%d", $c['scan_id'] ) ) ) );
'''
    r = json.loads(wp('eval', php).stdout.strip())
    ok = (r['batch_error'] and r['a']['status'] == 'failed' and 'plugin_updated' in (r['a']['incomplete'] or '')
          and r['b']['status'] == 'failed' and 'plugin_updated' in (r['b']['incomplete'] or '') and r['c_ok'] and r['c_new'] and r['c_status'] == 'completed')
    return ok, json.dumps(r)


def t29_components_and_multi_quarantine():
    php = r'''
use NalO\SentinelWatch\Admin\Components; use NalO\SentinelWatch\Storage\Findings_Repo;
Components::flush(); $c = Components::all(); $p = Components::publishers();
$ids = Findings_Repo::ids_matching( array( 'status' => 'active', 'prefixes' => array( 'wp-content/plugins/demo-hidden', 'wp-content/mu-plugins' ) ) );
$paths = array(); foreach ( $ids as $id ) { $paths[] = Findings_Repo::get( $id )->path; }
echo wp_json_encode( array( 'components' => $c, 'publishers' => $p, 'paths' => array_values( array_unique( $paths ) ) ) );
'''
    r = json.loads(wp('eval', php).stdout.strip())
    comp = r['components']
    names = {k: v.get('name') for k, v in comp.items()}
    paths = sorted(r['paths'])
    outside = [x for x in paths if not x.startswith(('wp-content/plugins/demo-hidden/', 'wp-content/mu-plugins/'))]
    a = find_one('file.hidden_php', '.q7mfx2ka.appwizard.php')
    b = find_one('plugin.dropin', 'wp-content/db-error.php')
    sums = dexec(f'cd {WEB} && sha256sum .q7mfx2ka.appwizard.php wp-content/db-error.php').stdout
    p = wp('sentinel-watch', 'quarantine', 'add', str(a['id']), str(b['id']), str(a['id']), '--yes', '--reason=multi', check=False)
    gone = dexec(f'cd {WEB} && ls .q7mfx2ka.appwizard.php wp-content/db-error.php 2>/dev/null | wc -l').stdout.strip()
    q = [x['id'] for x in qlist() if x['path'] in ('.q7mfx2ka.appwizard.php', 'wp-content/db-error.php') and x['status'] == 'quarantined']
    r2 = wp('sentinel-watch', 'quarantine', 'restore', *[str(i) for i in q], check=False)
    back = dexec(f'cd {WEB} && sha256sum .q7mfx2ka.appwizard.php wp-content/db-error.php').stdout
    ok = ('wp-content/plugins/demo-hidden' in comp and 'wp-content/mu-plugins' in comp and 'Demo Vendor' in json.dumps(r['publishers'])
          and paths and not outside and p.returncode == 0 and gone == '0' and len(q) == 2 and r2.returncode == 0 and back == sums)
    return ok, (f'components={names}; publishers={r["publishers"]}; paths in demo-hidden + mu-plugins={paths} (outside={outside}); '
                f'multi add exit={p.returncode}, files left={gone}, rows={q}; multi restore exit={r2.returncode}, hashes back={back == sums}')


def t35_quarantine_status():
    """Quarantined files leave the review list, get status 'quarantined' and are not re-reported."""
    targets = {
        'wp-content/plugins/demo-hidden/demo-hidden.php': 'plugin.hidden_by_filter',
        'wp-content/plugins/demo-ghost/demo-ghost.php': 'plugin.active_unlisted',
    }
    ids = []
    for path, rule in targets.items():
        f = find_one(rule, path)
        if not f:
            return False, f'precondition: no active {rule} for {path}'
        ids.append(str(f['id']))
    dexec(f"cd {WEB} && printf '<?php\\n// Inert test fixture for permanent delete.\\n$sntw_fixture = 1;\\n' > .sntwdel9.php")
    scan()
    d = find_one('file.hidden_php', '.sntwdel9.php')
    if not d:
        return False, 'precondition: no finding for .sntwdel9.php'
    add = wp('sentinel-watch', 'quarantine', 'add', *ids, str(d['id']), '--yes', '--reason=status test', check=False)
    scan()
    paths = list(targets) + ['.sntwdel9.php']
    active_left = [(f['rule'], f['path']) for f in findings('active') if f['path'] in paths]
    php = r"""
use NalO\SentinelWatch\Storage\Findings_Repo;
$q = Findings_Repo::query( array( 'status' => 'quarantined', 'limit' => 500 ) );
$out = array(); foreach ( $q['rows'] as $r ) { $out[] = array( $r->rule_id, $r->path ); }
echo wp_json_encode( array( 'rows' => $out, 'counts' => Findings_Repo::status_view_counts() ) );
"""
    r = json.loads(wp('eval', php).stdout.strip())
    quarantined = {(a, b) for a, b in r['rows']}
    want_q = {(rule, path) for path, rule in targets.items()} | {('file.hidden_php', '.sntwdel9.php')}
    # Permanent delete of one copy: its findings become resolved.
    qd = [x['id'] for x in qlist() if x['path'] == '.sntwdel9.php' and x['status'] == 'quarantined']
    dele = wp('sentinel-watch', 'quarantine', 'delete', *[str(i) for i in qd], '--yes', check=False)
    after_del = wp('db', 'query', "SELECT status FROM wp_sntw_findings WHERE path='.sntwdel9.php' AND rule_id='file.hidden_php'", '--skip-column-names').stdout.split()
    # Restore the two plugin files: after a scan they need review again.
    qr = [x['id'] for x in qlist() if x['path'] in targets and x['status'] == 'quarantined']
    res = wp('sentinel-watch', 'quarantine', 'restore', *[str(i) for i in qr], check=False)
    scan()
    back = {(f['rule'], f['path']) for f in findings('active') if f['path'] in targets}
    ok = (add.returncode == 0 and not active_left and want_q <= quarantined and r['counts'].get('quarantined', 0) >= 3
          and dele.returncode == 0 and after_del and all(x == 'resolved' for x in after_del)
          and res.returncode == 0 and {(rule, path) for path, rule in targets.items()} <= back)
    return ok, (f'add exit={add.returncode}; still in review after rescan={active_left}; in quarantine={sorted(quarantined)}; '
                f'view counts={r["counts"]}; permanent delete exit={dele.returncode}, finding status={after_del}; '
                f'restore exit={res.returncode}; back in review={sorted(back)}')


def components():
    out = wp('sentinel-watch', 'components', '--format=json').stdout.strip()
    return {c['folder']: c for c in json.loads(out)} if out.startswith('[') else {}


def t36_component_verdicts():
    """Verdict per plugin/theme: official, modified (added/missing), unverifiable; quarantine of added files."""
    ak = 'wp-content/plugins/akismet'
    wp('plugin', 'install', 'akismet', '--force', '--quiet')
    wp('eval', 'wp_update_plugins();', check=False)
    scan()
    c1 = components()
    dexec(f"printf '<?php\\nreturn; // Inert test fixture: added to an official plugin.\\n' > {WEB}/{ak}/sntw-added.php")
    scan()
    c2 = components()
    cluster2 = [f for f in findings('active') if f['rule'] == 'component.cluster' and f['path'] == ak]
    q = wp('sentinel-watch', 'components', 'quarantine-added', ak, '--yes', '--reason=component test', check=False)
    gone = dexec(f'ls {WEB}/{ak}/sntw-added.php 2>/dev/null | wc -l').stdout.strip()
    scan()
    c3 = components()
    cluster3 = [f for f in findings('active') if f['rule'] == 'component.cluster' and f['path'] == ak]
    # A missing official file.
    dexec(f'mv {WEB}/{ak}/readme.txt /tmp/sntw-readme.txt')
    scan()
    c4 = components()
    dexec(f'mv /tmp/sntw-readme.txt {WEB}/{ak}/readme.txt')
    scan()
    c5 = components()
    v = lambda c, k: (c.get(k) or {}).get('verdict')
    theme = [k for k, x in c1.items() if x['kind'] == 'theme']
    demo = c1.get('wp-content/plugins/demo-hidden', {})
    ok = (v(c1, ak) == 'official' and v(c2, ak) == 'modified' and int(c2[ak]['added']) == 1 and c2[ak]['cluster'] == 'yes'
          and len(cluster2) == 1 and q.returncode == 0 and gone == '0' and v(c3, ak) == 'official' and not cluster3
          and v(c4, ak) == 'modified' and int(c4[ak]['missing']) == 1 and v(c5, ak) == 'official'
          and theme and all(c1[k]['verdict'] == 'unverifiable' for k in theme)
          and demo.get('verdict') == 'unverifiable' and demo.get('hidden') == 'yes')
    return ok, (f'akismet: clean={v(c1, ak)}, +php={v(c2, ak)} added={c2.get(ak, {}).get("added")} cluster={c2.get(ak, {}).get("cluster")} '
                f'cluster findings={[(f["severity"], f["path"]) for f in cluster2]}; quarantine-added exit={q.returncode} file left={gone}; '
                f'after={v(c3, ak)} cluster after={len(cluster3)}; missing readme={v(c4, ak)} missing={c4.get(ak, {}).get("missing")}; back={v(c5, ak)}; '
                f'themes={[(k, c1[k]["verdict"]) for k in theme]}; demo-hidden={demo.get("verdict")} hidden={demo.get("hidden")}')


def t37_component_cluster():
    """Several signals in one component raise one cluster finding; a real update does not."""
    pl = 'wp-content/plugins'
    hdr = lambda name, ver: f"printf '<?php\\n/**\\n * Plugin Name: {name}\\n * Version: {ver}\\n * Author: Demo Vendor\\n */\\nreturn; // Inert test fixture.\\n'"
    clean = "printf '<?php\\nreturn; // Inert test fixture.\\n'"
    dexec(f'mkdir -p {WEB}/{pl}/demo-cluster/inc {WEB}/{pl}/demo-burst {WEB}/{pl}/demo-update && '
          f'{hdr("Demo Cluster", "1.0")} > {WEB}/{pl}/demo-cluster/demo-cluster.php && '
          f'{hdr("Demo Burst", "1.0")} > {WEB}/{pl}/demo-burst/demo-burst.php && '
          f'{hdr("Demo Update", "1.0")} > {WEB}/{pl}/demo-update/demo-update.php')
    put(os.path.join(ROOT, 'tests', 'fixtures', 'php', 'eval-decoded.php'), f'{pl}/demo-cluster/inc/a.php')
    put(os.path.join(ROOT, 'tests', 'fixtures', 'php', 'decode-chain.php'), f'{pl}/demo-cluster/inc/b.php')
    scan()
    c1 = components()
    # Two new PHP files at once in an existing plugin, same version: a burst.
    dexec(f'{clean} > {WEB}/{pl}/demo-burst/x1.php && {clean} > {WEB}/{pl}/demo-burst/x2.php')
    # A real update: new version and new files.
    dexec(f'{hdr("Demo Update", "1.1")} > {WEB}/{pl}/demo-update/demo-update.php && {clean} > {WEB}/{pl}/demo-update/n1.php && {clean} > {WEB}/{pl}/demo-update/n2.php')
    scan()
    c2 = components()
    active2 = findings('active')
    clusters = {f['path']: f for f in active2 if f['rule'] == 'component.cluster'}
    # Content findings of unchanged files stay open on the next scan (regression check).
    content_kept = sorted(f['rule'] for f in active2 if f['path'].startswith(f'{pl}/demo-cluster/inc/') and f['module'] == 'php')
    detail = wp('db', 'query', f"SELECT evidence FROM wp_sntw_findings WHERE rule_id='component.cluster' AND path='{pl}/demo-burst' AND resolved_scan_id IS NULL", '--skip-column-names').stdout
    dexec(f'rm -rf {WEB}/{pl}/demo-cluster {WEB}/{pl}/demo-burst {WEB}/{pl}/demo-update')
    scan()
    left = [f['path'] for f in findings('active') if f['rule'] == 'component.cluster' and 'demo-' in f['path']]
    g = lambda c, k: (c.get(f'{pl}/{k}') or {}).get('cluster')
    ok = (g(c1, 'demo-cluster') == 'yes' and g(c1, 'demo-burst') == 'no' and g(c1, 'demo-update') == 'no'
          and g(c2, 'demo-burst') == 'yes' and g(c2, 'demo-update') == 'no' and f'{pl}/demo-cluster' in clusters
          and f'{pl}/demo-burst' in clusters and f'{pl}/demo-update' not in clusters and 'x1.php' in detail and 'x2.php' in detail and not left
          and len(content_kept) >= 2)
    return ok, (f'first scan: cluster={g(c1, "demo-cluster")} new plugin burst={g(c1, "demo-burst")} update={g(c1, "demo-update")}; '
                f'second scan: burst={g(c2, "demo-burst")} real update={g(c2, "demo-update")}; cluster findings={sorted(clusters)}; '
                f'severity demo-cluster={clusters.get(pl + "/demo-cluster", {}).get("severity")}; content findings kept on 2nd scan={content_kept}; left after removal={left}')


def t40_whole_plugin_quarantine():
    """A suspicious plugin is taken off the website as a whole, put back as a whole, and refusals hold."""
    pl = 'wp-content/plugins'
    hdr = "printf '<?php\\n/**\\n * Plugin Name: Demo Bad\\n * Version: 1.0\\n */\\nreturn; // Inert test fixture.\\n'"
    dexec(f'mkdir -p {WEB}/{pl}/demo-bad/inc/deep {WEB}/oldcopy/{pl}/demo-bad2 && {hdr} > {WEB}/{pl}/demo-bad/demo-bad.php && '
          f'printf "readme" > {WEB}/{pl}/demo-bad/readme.txt && {hdr} > {WEB}/oldcopy/{pl}/demo-bad2/demo-bad2.php')
    put(os.path.join(ROOT, 'tests', 'fixtures', 'php', 'eval-decoded.php'), f'{pl}/demo-bad/inc/a.php')
    put(os.path.join(ROOT, 'tests', 'fixtures', 'php', 'decode-chain.php'), f'{pl}/demo-bad/inc/deep/b.php')
    put(os.path.join(ROOT, 'tests', 'fixtures', 'php', 'eval-decoded.php'), f'oldcopy/{pl}/demo-bad2/x.php')
    put(os.path.join(ROOT, 'tests', 'fixtures', 'php', 'decode-chain.php'), f'oldcopy/{pl}/demo-bad2/y.php')
    wp('plugin', 'activate', 'demo-bad')
    before_hash = dexec(f'cd {WEB}/{pl} && find demo-bad -type f | sort | xargs sha256sum').stdout
    scan()
    recs = json.loads(wp('eval', 'echo wp_json_encode( array_column( \\NalO\\SentinelWatch\\Admin\\Quick_Actions::recommendations(), "key" ) );').stdout or '[]')
    recommended = f'd:{pl}/demo-bad' in recs and f'd:oldcopy/{pl}/demo-bad2' in recs and not any(k.startswith(f'f:{pl}/demo-bad/') for k in recs)
    add = wp('sentinel-watch', 'quarantine', 'add-folder', f'{pl}/demo-bad', '--yes', '--reason=test', check=False)
    gone = dexec(f'test -e {WEB}/{pl}/demo-bad && echo yes || echo no').stdout.strip() == 'no'
    active = 'demo-bad/demo-bad.php' in wp('option', 'get', 'active_plugins', '--format=json').stdout
    rows = json.loads(wp('sentinel-watch', 'quarantine', 'list', '--format=json').stdout)
    group_rows = [r for r in rows if r['path'].startswith(f'{pl}/demo-bad/') and r['status'] == 'quarantined']
    group = group_rows[0]['group'] if group_rows else ''
    scan()
    open_after = [f for f in findings('active') if f['path'].startswith(f'{pl}/demo-bad')]
    in_quar = [f for f in findings('quarantined') if f['path'].startswith(f'{pl}/demo-bad')]
    back = wp('sentinel-watch', 'quarantine', 'restore-folder', group, check=False)
    after_hash = dexec(f'cd {WEB}/{pl} && find demo-bad -type f | sort | xargs sha256sum').stdout
    active_after_restore = 'demo-bad/demo-bad.php' in wp('option', 'get', 'active_plugins', '--format=json').stdout
    nested = wp('sentinel-watch', 'quarantine', 'add-folder', f'oldcopy/{pl}/demo-bad2', '--yes', check=False)
    nested_gone = dexec(f'test -e {WEB}/oldcopy/{pl}/demo-bad2 && echo yes || echo no').stdout.strip() == 'no'
    rows = json.loads(wp('sentinel-watch', 'quarantine', 'list', '--format=json').stdout)
    g2 = [r['group'] for r in rows if r['path'].startswith(f'oldcopy/{pl}/demo-bad2/') and r['status'] == 'quarantined']
    dele = wp('sentinel-watch', 'quarantine', 'delete-folder', g2[0] if g2 else 'x', '--yes', check=False)
    theme = wp('eval', 'echo get_stylesheet();').stdout.strip()
    refusals = {}
    for name, path in (('own', f'{pl}/sentinel-watch'), ('active theme', f'wp-content/themes/{theme}'), ('plugins folder', 'wp-content/plugins'), ('uploads', 'wp-content/uploads')):
        r = wp('sentinel-watch', 'quarantine', 'add-folder', path, '--yes', check=False)
        refusals[name] = r.returncode
    log = wp('db', 'query', "SELECT action FROM wp_sntw_audit_log WHERE action LIKE 'quarantine_%_folder' ORDER BY id", '--skip-column-names').stdout.split()
    dexec(f'rm -rf {WEB}/{pl}/demo-bad', user='root')
    wp('plugin', 'deactivate', 'demo-bad', check=False)
    scan()
    ok = (recommended and add.returncode == 0 and gone and not active and len(group_rows) == 4 and not open_after and in_quar
          and back.returncode == 0 and after_hash == before_hash and not active_after_restore and nested.returncode == 0 and nested_gone
          and dele.returncode == 0 and all(v != 0 for v in refusals.values())
          and {'quarantine_add_folder', 'quarantine_restore_folder', 'quarantine_delete_folder'}.issubset(set(log)))
    return ok, (f'recommended={recommended} ({len(recs)} items); add exit={add.returncode}; folder gone={gone}; still active={active}; '
                f'files in group={len(group_rows)}; open after rescan={len(open_after)}; in quarantine view={len(in_quar)}; '
                f'put back exit={back.returncode}, identical={after_hash == before_hash}, active after put back={active_after_restore}; '
                f'nested copy exit={nested.returncode} gone={nested_gone}; delete exit={dele.returncode}; refusal exit codes={refusals}; log={sorted(set(log))}')


def ctx_of(path, rule):
    code = ('global $wpdb; echo (string) $wpdb->get_var( $wpdb->prepare( "SELECT context FROM {$wpdb->prefix}sntw_findings WHERE path = %s AND rule_id = %s AND resolved_scan_id IS NULL ORDER BY id DESC LIMIT 1", '
            + json.dumps(path) + ', ' + json.dumps(rule) + ' ) );')
    out = wp('eval', code).stdout.strip()
    try:
        return json.loads(out) if out else {}
    except ValueError:
        return {}


HOST_FILES = {
    'wp-content/mu-plugins/000-ionos-wp-template-guard.php':
        "<?php\n/**\n * Plugin Name: IONOS WP template guard\n * Temporary mitigation for CVE-2026-87902 by IONOS.\n * Remove after updating WordPress and verifying the upstream fix.\n */\n$sntw_fixture = 'inert';\n",
    'wp-content/mu-plugins/WordPressSecureMode.php':
        "<?php\n/* Inert test fixture modelled on a host must-use plugin. */\nadd_filter( 'auto_update_core', '__return_true' );\nadd_filter( 'auto_update_plugin', '__return_true' );\nadd_filter( 'auto_update_theme', '__return_true' );\n",
    'wp-content/mu-plugins/automation-by-installatron.php':
        "<?php\n/*\nPlugin Name: WordPress Automation by Installatron\nAuthor: Installatron\n*/\nadd_filter( 'auto_update_core', '__return_false' );\n",
    '.htab12cd34.appconfig.php':
        "<?php header(\"HTTP/1.0 404\"); exit; ?>\npid=1234567\nversion=7.2\n",
    'it-api.php':
        "<?php\n/* inert test fixture: hosting worker, STRATO-apps */\n$k = '-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsntwFixture\n-----END PUBLIC KEY-----';\nchdir( '/home/STRATO-apps/x' );\n$code = 'return 1;';\neval( $code );\n",
}


def t41_known_host_files():
    """Host and installer files are recognised on name AND content, lowered to LOW, kept out of bulk; copies and attack code are not."""
    tmp = '/tmp/sntw-host-fixture.txt'
    for rel, text in HOST_FILES.items():
        with open(tmp, 'w') as fh:
            fh.write(text)
        put(tmp, rel)
    # Decoy: right name, wrong content (no Installatron text) in a nested copy; and a random mu-plugin.
    with open(tmp, 'w') as fh:
        fh.write("<?php\n/* inert decoy with a borrowed name */\n$sntw_fixture = 1;\n")
    put(tmp, 'oldcopy/wp-content/mu-plugins/automation-by-installatron.php')
    put(tmp, 'wp-content/mu-plugins/zz-unknown-helper.php')
    scan()
    items = findings('active')
    on_host = [(f['rule'], f['path'], f['severity']) for f in items if f['path'] in HOST_FILES]
    too_high = [x for x in on_host if x[2] not in ('LOW', 'INFO')]
    unlabelled = [(rule, path) for rule, path, sev in on_host if sev == 'LOW' and not ctx_of(path, rule).get('host_file')]
    labelled = not unlabelled
    decoy = [f['severity'] for f in items if f['path'] == 'oldcopy/wp-content/mu-plugins/automation-by-installatron.php' and f['rule'] == 'plugin.mu_plugin']
    recs = json.loads(wp('eval', 'echo wp_json_encode( array_column( \\NalO\\SentinelWatch\\Admin\\Quick_Actions::recommendations(), "path" ) );').stdout or '[]')
    rec_host = [p for p in recs if p in HOST_FILES]
    single = json.loads(wp('eval', 'echo wp_json_encode( array_map( static fn( $p ) => "" !== \\NalO\\SentinelWatch\\Core\\Host_Files::single_only( $p ), array( "wp-content/mu-plugins/zz-unknown-helper.php", "tool-api.php", "oldcopy/wp-content/mu-plugins/automation-by-installatron.php", "wp-content/plugins/akismet/akismet.php", "wp-content/uploads/x.php" ) ) );').stdout or '[]')
    # Attack code added to a recognised file keeps its severity.
    append('wp-content/mu-plugins/WordPressSecureMode.php', "eval( $_POST['sntw_fixture'] ?? '' );\n")
    scan()
    attack = [f['severity'] for f in findings('active') if f['path'] == 'wp-content/mu-plugins/WordPressSecureMode.php' and f['rule'] == 'php.eval_input']
    for rel in list(HOST_FILES) + ['oldcopy/wp-content/mu-plugins/automation-by-installatron.php', 'wp-content/mu-plugins/zz-unknown-helper.php']:
        dexec(f'rm -f "{WEB}/{rel}"', user='root')
    scan()
    ok = (len(on_host) >= 5 and not too_high and labelled and decoy and decoy[0] in ('MEDIUM', 'HIGH') and not rec_host
          and single == [True, True, True, False, False] and attack and attack[0] in ('HIGH', 'CRITICAL'))
    return ok, (f'findings on host files={sorted(on_host)}; above LOW={too_high}; unlabelled={unlabelled}; decoy mu-plugin={decoy}; '
                f'host files recommended={rec_host}; single-only [mu, root, nested mu, plugin file, uploads]={single}; attack code added={attack}')


def t42_bulk_holds_host_and_root_files():
    """Bulk quarantine skips must-use plugins and root files; one at a time still works."""
    tmp = '/tmp/sntw-host-fixture.txt'
    put(os.path.join(ROOT, 'tests', 'fixtures', 'php', 'eval-input.php'), 'wp-content/mu-plugins/zz-bad-mu.php')
    put(os.path.join(ROOT, 'tests', 'fixtures', 'php', 'eval-input.php'), 'sntw-bad-root.php')
    put(os.path.join(ROOT, 'tests', 'fixtures', 'php', 'eval-input.php'), 'wp-content/plugins/demo-lib/bad.php')
    scan()
    code = ('$p = array( "wp-content/mu-plugins/zz-bad-mu.php", "sntw-bad-root.php", "wp-content/plugins/demo-lib/bad.php" );'
            '$m = new ReflectionMethod( "NalO\\SentinelWatch\\Admin\\Admin", "bulk_plan" ); $m->setAccessible( true );'
            'echo wp_json_encode( array_map( static fn( $i ) => array( $i["path"], "" !== $i["single"] ), $m->invoke( null, $p, "", false ) ) );')
    plan = json.loads(wp('eval', code).stdout or '[]')
    recs = json.loads(wp('eval', 'echo wp_json_encode( array_map( static fn( $r ) => array( $r["path"], ! empty( $r["single"] ) ), \\NalO\\SentinelWatch\\Admin\\Quick_Actions::recommendations() ) );').stdout or '[]')
    rec_map = {p: s for p, s in recs}
    mu = [f for f in findings('active') if f['path'] == 'wp-content/mu-plugins/zz-bad-mu.php']
    single = wp('sentinel-watch', 'quarantine', 'add', str(mu[0]['id']) if mu else '0', '--yes', '--reason=test', check=False)
    gone = dexec(f'test -e {WEB}/wp-content/mu-plugins/zz-bad-mu.php && echo yes || echo no').stdout.strip() == 'no'
    rows = json.loads(wp('sentinel-watch', 'quarantine', 'list', '--format=json').stdout)
    for r in rows:
        if r['path'] == 'wp-content/mu-plugins/zz-bad-mu.php' and r['status'] == 'quarantined':
            wp('sentinel-watch', 'quarantine', 'delete', str(r['id']), '--yes', check=False)
    for rel in ('sntw-bad-root.php', 'wp-content/plugins/demo-lib/bad.php'):
        dexec(f'rm -f "{WEB}/{rel}"', user='root')
    scan()
    want_plan = [['wp-content/mu-plugins/zz-bad-mu.php', True], ['sntw-bad-root.php', True], ['wp-content/plugins/demo-lib/bad.php', False]]
    ok = (sorted(plan) == sorted(want_plan) and rec_map.get('wp-content/mu-plugins/zz-bad-mu.php') is True
          and rec_map.get('sntw-bad-root.php') is True and rec_map.get('wp-content/plugins/demo-lib/bad.php') is False
          and single.returncode == 0 and gone)
    return ok, f'bulk plan (path, single only)={plan}; recommendations={recs}; one at a time exit={single.returncode} gone={gone}'


def t43_large_files():
    """A large image (read at start and end) or archive (hashed, noted) does not make a scan incomplete; a large script does."""
    dexec(f'mkdir -p {WEB}/wp-content/uploads/2022/08 && head -c 6000000 /dev/urandom > {WEB}/wp-content/uploads/2022/08/big-photo.jpg && head -c 6000000 /dev/urandom > {WEB}/wp-content/uploads/2022/08/big-backup.zip')
    scan()
    st1 = json.loads(wp('sentinel-watch', 'status', '--format=json').stdout)
    dexec(f'head -c 6000000 /dev/zero | tr "\\0" "a" > {WEB}/wp-content/uploads/2022/08/big-script.js')
    scan()
    st2 = json.loads(wp('sentinel-watch', 'status', '--format=json').stdout)
    dexec(f'rm -f {WEB}/wp-content/uploads/2022/08/big-photo.jpg {WEB}/wp-content/uploads/2022/08/big-backup.zip {WEB}/wp-content/uploads/2022/08/big-script.js', user='root')
    scan()
    st3 = json.loads(wp('sentinel-watch', 'status', '--format=json').stdout)
    ok = ('incomplete' not in st1 and '1 large file' in st1.get('scan_notes', '') and 'larger than the size limit' in st2.get('incomplete', '')
          and 'incomplete' not in st3)
    return ok, f"image only: last={st1.get('last_scan')} incomplete={st1.get('incomplete')} notes={st1.get('scan_notes')}; with large script: incomplete={st2.get('incomplete')}; after removal: incomplete={st3.get('incomplete')}"


def t44_nested_weight_and_score():
    """A reachable, outdated copy weighs more; its file findings count once in the score; its wp.org plugins are verified."""
    dexec(f"sed -i \"s/^\\$wp_version = .*/\\$wp_version = '6.4.1';/\" {WEB}/oldcopy/wp-includes/version.php", user='root')
    dexec(f'printf "Require all denied\\n" > {WEB}/staging02/.htaccess', user='root')
    # A WordPress.org plugin that is only in a nested copy (not on the main site any more).
    wp('plugin', 'install', 'classic-editor', '--version=1.6.7', check=False)
    dexec(f'cp -a {WEB}/wp-content/plugins/classic-editor {WEB}/staging02/wp-content/plugins/ && rm -rf {WEB}/wp-content/plugins/classic-editor', user='root')
    wp('eval', 'delete_site_transient( "update_plugins" ); wp_update_plugins();')
    for i in range(6):
        put(os.path.join(ROOT, 'tests', 'fixtures', 'php', 'eval-input.php'), f'oldcopy/wp-content/uploads/n{i}.php')
    scan()
    items = findings('active')
    sev = {f['path']: f['severity'] for f in items if f['rule'] == 'core.nested_install'}
    in_copy = [f for f in items if f['path'].startswith('oldcopy/')]
    score_counts = json.loads(wp('eval', 'echo wp_json_encode( NalO\\SentinelWatch\\Storage\\Findings_Repo::score_counts() );').stdout)
    all_counts = json.loads(wp('eval', 'echo wp_json_encode( NalO\\SentinelWatch\\Storage\\Findings_Repo::open_counts() );').stdout)
    note = ctx_of('oldcopy', 'core.nested_install').get('notes', [])
    verified = wp('db', 'query', "SELECT COUNT(*) FROM wp_sntw_files WHERE path LIKE 'staging02/wp-content/plugins/classic-editor/%' AND checksum_status='match' AND deleted_at IS NULL", '--skip-column-names').stdout.strip()
    for i in range(6):
        dexec(f'rm -f {WEB}/oldcopy/wp-content/uploads/n{i}.php', user='root')
    dexec(f'rm -rf {WEB}/staging02/.htaccess {WEB}/staging02/wp-content/plugins/classic-editor', user='root')
    dexec(f"cp {WEB}/wp-includes/version.php {WEB}/oldcopy/wp-includes/version.php", user='root')
    scan()
    high_in_copy = len([f for f in in_copy if f['severity'] in ('HIGH', 'CRITICAL')])
    ok = (sev.get('oldcopy') == 'HIGH' and sev.get('staging02') in ('LOW', 'MEDIUM') and high_in_copy >= 6
          and score_counts['high'] + 6 <= all_counts['high'] and note and int(verified or 0) > 0)
    return ok, (f'nested severities={sev}; HIGH/CRITICAL findings inside oldcopy={high_in_copy}; score counts={score_counts} all open={all_counts}; '
                f'note={note}; classic-editor files verified in staging02={verified}')


def t45_htaccess_cleaned_not_quarantined():
    """A main .htaccess with suspicious lines is offered for cleaning, never as a skipped quarantine file."""
    dexec(f"printf 'Options -Indexes\\nAddHandler cgi-script .cgi\\nOptions +ExecCGI\\n' > {WEB}/oldcopy/.htaccess && chown www-data:www-data {WEB}/oldcopy/.htaccess", user='root')
    scan()
    recs = json.loads(wp('eval', 'echo wp_json_encode( array_column( \\NalO\\SentinelWatch\\Admin\\Quick_Actions::recommendations(), "key" ) );').stdout or '[]')
    kinds = wp('eval', 'echo wp_json_encode( array_map( array( \\NalO\\SentinelWatch\\Admin\\Admin::class, "repair_kind_for" ), array( "oldcopy/.htaccess", ".htaccess", "wp-config.php", "oldcopy/wp-config.php", "wp-content/uploads/.htaccess", "oldcopy/sub/.htaccess" ) ) );').stdout
    refusal = wp('eval', 'echo \\NalO\\SentinelWatch\\Core\\Quarantine::refusal( "oldcopy/.htaccess" );').stdout
    ok = ('h:oldcopy' in recs and not any(k == 'f:oldcopy/.htaccess' for k in recs)
          and json.loads(kinds) == ['htaccess', 'htaccess', 'salts', 'salts', '', ''] and 'still a risk' in refusal)
    return ok, f'recommended keys={[k for k in recs if "htaccess" in k or k.startswith("h:")]}; repair kinds={kinds}; refusal text={refusal[:70]!r}'


def t46_own_host_redirect_not_flagged():
    """http -> https and www redirects to the site's own name are normal; a real other domain still is flagged."""
    lines = [
        'RewriteEngine On',
        'RewriteCond %{HTTPS} off',
        'RewriteRule ^(.*) https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]',
        'RewriteCond %{HTTP_HOST} !^www\\. [NC]',
        'RewriteRule ^(.*)$ https://www.%{HTTP_HOST}/$1 [L,R=301]',
        'RewriteCond %{HTTP_HOST} ^www\\.(.*)$ [NC]',
        'RewriteRule ^ https://%1%{REQUEST_URI} [L,R=301]',
        'RewriteRule ^old$ https://%{SERVER_NAME}/new [L,R=301]',
        'RewriteRule ^go$ https://sntw-other-domain.example/landing [L,R=302]',
    ]
    import tempfile
    with tempfile.NamedTemporaryFile('w', suffix='.htaccess', delete=False) as fh:
        fh.write('\n'.join(lines) + '\n')
    put(fh.name, 'wp-content/sntw-redir/.htaccess')
    os.unlink(fh.name)
    scan()
    got = [(f['rule'], int(f.get('line') or 0)) for f in findings('open') if f['path'] == 'wp-content/sntw-redir/.htaccess']
    # Cleaning keeps the own-site redirects (as a marked block) and drops the other domain.
    plan = wp('eval', '$c = file_get_contents( WP_CONTENT_DIR . "/sntw-redir/.htaccess" ); echo \\NalO\\SentinelWatch\\Core\\Repair::htaccess_plan( $c, "", null, array( 9 ) )["new"];').stdout
    dexec(f'rm -rf {WEB}/wp-content/sntw-redir', user='root')
    redirects = sorted(l for r, l in got if r == 'ht.external_redirect')
    kept = [l for l in lines if l.startswith('RewriteRule') and l in plan]
    ok = redirects == [9] and len(kept) == 4 and 'sntw-other-domain' not in plan and '# BEGIN Redirect to own site' in plan
    return ok, f'redirect findings on lines {redirects} (only line 9, the other domain, expected); all findings={got}; own redirects kept when cleaning={len(kept)}/4; other domain dropped={"sntw-other-domain" not in plan}'


WF_RULES = (
    # Same layout as Wordfence's waf.php writes it (header, $this-> statements, var_export arrays over several lines).
    "<?php\nif (!defined('WFWAF_VERSION') || defined('WFWAF_RULES_LOADED')) {\n\texit('Access denied');\n}\n/*\n\tThis file is generated automatically. Any changes made will be lost.\n*/\n\n"
    "$this->failScores['xss'] = 100;\n"
    "$this->rules[] = wfWAFRule::create($this, 1, NULL, 'rce', '100', 'Inert test rule', 0, 'block', new wfWAFRuleComparisonGroup("
    "new wfWAFRuleComparison($this, 'match', '#eval\\s*\\(\\s*base64_decode\\s*\\(#i', array(wfWAFRuleComparisonSubject::create($this, 'request.body', array (\n)))), "
    "new wfWAFRuleLogicalOperator('OR'), new wfWAFRuleComparison($this, 'match',\n'#^anonymousfox#i',\narray(wfWAFRuleComparisonSubject::create($this, array('request.headers', 'Referer'), array (\n))))));\n"
)


def t47_wordfence_firewall_data():
    """Wordfence firewall data files (wflogs) as Wordfence writes them are not reported; added code and look-alikes are."""
    import tempfile
    attack = "eval( base64_decode( $_POST['sntw_fixture'] ?? '' ) );\n"
    files = {
        'wp-content/wflogs/rules.php': WF_RULES,
        'wp-content/wflogs/config.php': "<?php exit('Access denied'); __halt_compiler(); ?>\n" + attack,
        'wp-content/wflogs/attack-data.php': "<?php\nreturn; // Inert fixture.\n" + attack,
        'wp-content/sntw-wfcopy/rules.php': WF_RULES,
        'wp-content/wflogs/ips.php': WF_RULES + attack,
    }
    for rel, text in files.items():
        with tempfile.NamedTemporaryFile('w', suffix='.php', delete=False) as fh:
            fh.write(text)
        put(fh.name, rel)
        os.unlink(fh.name)
    rules_path = 'wp-content/wflogs/rules.php'
    with tempfile.NamedTemporaryFile('w', suffix='.php', delete=False) as fh:
        fh.write(WF_RULES + attack)
    scan()
    got = {}
    for f in findings('active'):
        if f['path'] in files:
            got.setdefault(f['path'], []).append((f['rule'], int(f.get('line') or 0)))
    # Code added to the generated rules file is still reported (only firewall-rule lines are dropped).
    put(fh.name, rules_path)
    os.unlink(fh.name)
    scan()
    added = [(f['rule'], int(f.get('line') or 0)) for f in findings('active') if f['path'] == rules_path]
    dexec(f'rm -rf {WEB}/wp-content/wflogs {WEB}/wp-content/sntw-wfcopy', user='root')
    scan()
    ok = (not got.get('wp-content/wflogs/rules.php') and not got.get('wp-content/wflogs/config.php')
          and bool(got.get('wp-content/wflogs/attack-data.php')) and bool(got.get('wp-content/sntw-wfcopy/rules.php'))
          and any(l == 15 for _, l in added) and not any(9 <= l <= 14 for _, l in added))
    return ok, (f'Wordfence rules.php={got.get("wp-content/wflogs/rules.php", [])}; config (halt_compiler)={got.get("wp-content/wflogs/config.php", [])}; '
                f'wflogs file without Wordfence header={got.get("wp-content/wflogs/attack-data.php", [])}; same rules outside wflogs={got.get("wp-content/sntw-wfcopy/rules.php", [])}; '
                f'rules.php with code added on line 15={added}')


def t48_metadata_and_updates():
    """.DS_Store and friends are no findings; a change written by a recorded update (also our own) is "changed by update"."""
    import tempfile
    for rel in ('wp-includes/sntw-meta/.DS_Store', 'wp-content/plugins/akismet/.DS_Store', 'wp-content/uploads/Thumbs.db', '.DS_Store'):
        dexec(f'mkdir -p "$(dirname {WEB}/{rel})" && printf "\\0\\0\\0\\1Bud1" > {WEB}/{rel} && chown www-data:www-data {WEB}/{rel}', user='root')
    lib = 'wp-content/plugins/sntw-upd/sntw-upd.php'
    with tempfile.NamedTemporaryFile('w', suffix='.php', delete=False) as fh:
        fh.write("<?php\n/* Plugin Name: Sntw update fixture */\n$sntw_fixture = 1;\n")
    put(fh.name, lib)
    scan()
    meta = [(f['rule'], f['path']) for f in findings('active') if f['path'].lower().endswith(('.ds_store', 'thumbs.db'))]
    # Changed without an update, then changed right after a recorded update.
    append(lib, "// edit one\n")
    scan()
    append(lib, "// edit two\n")
    wp('eval', '\\NalO\\SentinelWatch\\Core\\Updates_Tracker::mark( "plugin:sntw-upd" );')
    scan()
    events = wp('eval', 'global $wpdb; echo wp_json_encode( $wpdb->get_col( $wpdb->prepare( "SELECT event FROM " . \\NalO\\SentinelWatch\\Storage\\Schema::table( "file_events" ) . " WHERE path = %s AND event IN (\'modified\',\'updated\') ORDER BY id", "' + lib + '" ) ) );').stdout
    # Our own update (also a ZIP uploaded by hand) is recorded once per new version.
    own = wp('eval', 'update_option( "sntw_code_version", "0.0.1" ); delete_option( \\NalO\\SentinelWatch\\Core\\Updates_Tracker::OPTION ); \\NalO\\SentinelWatch\\Core\\Scan_Runner::after_update(); echo wp_json_encode( array_keys( \\NalO\\SentinelWatch\\Core\\Updates_Tracker::all() ) );').stdout
    dexec(f'rm -rf {WEB}/wp-includes/sntw-meta {WEB}/wp-content/plugins/akismet/.DS_Store {WEB}/wp-content/uploads/Thumbs.db {WEB}/.DS_Store {WEB}/wp-content/plugins/sntw-upd', user='root')
    scan()
    ev = json.loads(events or '[]')
    ok = not meta and ev == ['modified', 'updated'] and 'plugin:sentinel-watch' in json.loads(own or '[]')
    return ok, f'findings on .DS_Store/Thumbs.db={meta}; history events (edit, edit after update)={ev}; recorded after own update={own}'


def t49_security_plugin_login_route():
    """The two-step login route of Really Simple Security is public on purpose (INFO); a version with CVE-2024-10924 stays HIGH."""
    import tempfile
    rel = 'wp-content/plugins/really-simple-ssl/rlrsssl-really-simple-ssl.php'
    def write(version):
        with tempfile.NamedTemporaryFile('w', suffix='.php', delete=False) as fh:
            fh.write("<?php\n/*\n * Plugin Name: Really Simple Security (inert test stand-in)\n * Version: " + version + "\n */\n"
                     "add_action( 'rest_api_init', static function () { register_rest_route( 'really-simple-security/v1', '/two-fa/v2/sntw', array( 'methods' => 'GET', 'callback' => '__return_empty_array' ) ); } );\n")
        put(fh.name, rel)
        os.unlink(fh.name)
    def route_findings():
        return [(f['rule'], f['severity']) for f in findings('active') if 'really-simple-security' in f['path']]
    write('9.8.5')
    wp('plugin', 'activate', 'really-simple-ssl', check=False)
    scan()
    safe = route_findings()
    write('9.1.0')
    scan()
    bad = route_findings()
    wp('plugin', 'deactivate', 'really-simple-ssl', check=False)
    dexec(f'rm -rf {WEB}/wp-content/plugins/really-simple-ssl', user='root')
    scan()
    ok = safe == [('rest.public_by_design', 'INFORMATIONAL')] and bad == [('rest.no_permission_callback', 'HIGH')]
    return ok, f'version 9.8.5={safe}; version 9.1.0 (CVE-2024-10924)={bad}'


def t50_known_vulnerabilities():
    """Known vulnerabilities from the public CVE data (OSV.dev): per plugin/theme with CVE, severity and fix; update closes it; PHP check; incremental update."""
    import tempfile
    state = json.loads(wp('eval', 'echo wp_json_encode( \\NalO\\SentinelWatch\\Core\\Vuln_Feed::state() );').stdout)
    # Real old versions from WordPress.org: one active with a critical CVE, one inactive.
    # (Contact Form 7 first: while Really Simple Security 9.1.1 is active, WP-CLI installs and updates stop silently.)
    cf7_install = wp('plugin', 'install', 'contact-form-7', '--version=5.8', '--force', check=False)
    wp('plugin', 'install', 'really-simple-ssl', '--version=9.1.1', '--activate', check=False)
    # Two inert stand-ins with the slug of a plugin with known CVEs: one names another update source.
    with tempfile.NamedTemporaryFile('w', suffix='.php', delete=False) as fh:
        fh.write("<?php\n/*\n * Plugin Name: Statistics stand-in (inert)\n * Version: 13.1.0\n * Update URI: https://example.test/own-statistics\n */\n")
    put(fh.name, 'wp-content/plugins/wp-statistics/wp-statistics.php')
    os.unlink(fh.name)
    wp('eval', 'wp_update_plugins(); wp_update_themes();', check=False)
    res = scan()
    items = [f for f in findings('active') if f['module'] == 'vulns']
    by_path = {f['path']: f for f in items}
    rss = by_path.get('wp-content/plugins/really-simple-ssl')
    cf7 = by_path.get('wp-content/plugins/contact-form-7')
    rss_ctx = ctx_of('wp-content/plugins/really-simple-ssl', 'vuln.plugin') if rss else {}
    ids = [v['id'] for v in rss_ctx.get('vulns', [])]
    alert = [m for m in res['mails'] if 'Known vulnerability' in m['subject'] or 'Bekend lek' in m['subject']]
    alert_ok = len(alert) == 1 and 'CVE-2024-10924' in alert[0]['message'] and 'really' in alert[0]['message'].lower()
    # Same data, next scan: no second alert.
    res2 = scan()
    alert2 = [m for m in res2['mails'] if 'Known vulnerability' in m['subject']]
    # Updating closes the finding right away (WordPress's own updater, no scan).
    # (Really Simple Security 9.1.1 makes WP-CLI writes stop silently while it is active: deactivate first.)
    wp('plugin', 'deactivate', 'really-simple-ssl', check=False)
    wp('plugin', 'update', 'really-simple-ssl', check=False)
    after = [f for f in findings('active') if f['module'] == 'vulns' and f['path'] == 'wp-content/plugins/really-simple-ssl']
    # Unit checks and the PHP check (php.net answers faked; only the branch is sent).
    sh(['docker', 'cp', os.path.join(ROOT, 'tests', 'integration', 'vuln-check.php'), f'{CT}:/tmp/vuln-check.php'])
    out = wp('eval-file', '/tmp/vuln-check.php').stdout
    u = json.loads(out[out.find('{'):])
    php_ok = (u['php'] == {'8.1.29': ['php.unsupported:high'], '8.3.20': ['php.outdated:medium'], '8.3.38': []}
              and all(x.split(' UA=')[0].endswith(('version=8.1', 'version=8.3')) and 'localhost' not in x for x in u['urls']))
    unit_ok = u['cvss'] == [9.8, 5.4, 2.7, None] and u['versions'] == [0, -1, 1, True, False, False, True, False]
    # Incremental update: only entries changed since a moment today are fetched.
    wp('eval', '$s = get_option( "sntw_vuln_state" ); $s["modified"] = gmdate( "Y-m-d" ) . "T00:00:00"; $s["synced_at"] = time() - DAY_IN_SECONDS; update_option( "sntw_vuln_state", $s );')
    inc = wp('sentinel-watch', 'vulns', 'update', check=False)
    state2 = json.loads(wp('eval', 'echo wp_json_encode( \\NalO\\SentinelWatch\\Core\\Vuln_Feed::state() );').stdout)
    inc_ok = inc.returncode == 0 and state2['gen'] == state['gen'] and state2['count'] >= state['count'] - 5 and state2['synced_at'] > time.time() - 300
    for slug in ('really-simple-ssl', 'contact-form-7'):
        wp('plugin', 'deactivate', slug, check=False)
        wp('plugin', 'delete', slug, check=False)
    dexec(f'rm -rf {WEB}/wp-content/plugins/wp-statistics', user='root')
    scan()
    ok = (state['gen'] >= 1 and state['count'] > 30000 and rss and rss['severity'] == 'CRITICAL' and 'CVE-2024-10924' in ids
          # The newest version WordPress offers can still be affected (WP 6.5 gets 9.8.1): then the finding stays open.
          and ((rss_ctx.get('fix') == 'update' and not after) or (rss_ctx.get('fix') == 'partial' and len(after) == 1)) and cf7 and cf7['severity'] in ('LOW', 'MEDIUM') and 'wp-content/plugins/wp-statistics' not in by_path
          and alert_ok and not alert2 and php_ok and unit_ok and inc_ok)
    return ok, (f"data: {state['count']} vulnerabilities (gen {state['gen']}); RSS 9.1.1 active={rss['severity'] if rss else None} ids={ids[:4]} fix={rss_ctx.get('fix')}->{rss_ctx.get('fix_version')}; "
                f"CF7 5.8 inactive={cf7['severity'] if cf7 else None} (install: {(cf7_install.stdout + cf7_install.stderr).strip().splitlines()[-1:]}); stand-in with own Update URI skipped={'wp-content/plugins/wp-statistics' not in by_path}; "
                f"alert mails={len(alert)} (ok={alert_ok}), second scan={len(alert2)}; open after update={len(after)}; php={u['php']} urls={[x.split(' UA=')[0] for x in u['urls']]}; "
                f"cvss={u['cvss']} versions={u['versions']}; incremental exit={inc.returncode} '{inc.stdout.strip().splitlines()[-1] if inc.stdout.strip() else inc.stderr.strip()}'")


def t30_updater_fake_github():
    sh(['docker', 'cp', os.path.join(ROOT, 'tests', 'integration', 'updater-check.php'), f'{CT}:/tmp/updater-check.php'])
    out = wp('eval-file', '/tmp/updater-check.php').stdout
    r = json.loads(out[out.find('{'):])
    site = r['site_url'].split('://')[1]
    leaks = [x for x in r['requests'] if site in x['ua'] or site in json.dumps(x['headers']) or x['cookies']]
    hosts = sorted({x['url'].split('/')[2] for x in r['requests']})
    u = r['update'] or {}
    ok = (u.get('version') == '9.9.9' and u.get('package', '').endswith('/v9.9.9/sentinel-watch-9.9.9.zip') and r['other_plugin'] is False
          and r['info_version'] == '9.9.9' and r['notes_escaped'] and r['good'] and r['mismatch'] == 'sntw_update_mismatch'
          and r['foreign'] is False and r['unknown'] == 'sntw_update_unknown' and r['no_sha'] is None and r['draft'] is None
          and r['other_repo'] is None and r['off_update'] is False and r['off_requests'] == 0 and not leaks and hosts == ['api.github.com', 'github.com'])
    return ok, (f"update={u.get('version')} other plugin untouched={r['other_plugin'] is False}; details={r['info_version']} notes escaped={r['notes_escaped']}; "
                f"good package accepted={r['good']}; mismatch={r['mismatch']}; foreign url left alone={r['foreign'] is False}; unknown asset={r['unknown']}; "
                f"release without checksum/draft/other repo ignored={r['no_sha'] is None and r['draft'] is None and r['other_repo'] is None}; "
                f"switched off: answer={r['off_update']} requests={r['off_requests']}; hosts={hosts}; requests with site data={leaks}")


SALT_KEYS = ['AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT']


def salt_values(text):
    import re
    out = {}
    for k in SALT_KEYS:
        m = re.findall(r"define\(\s*'" + k + r"'\s*,\s*'([^']*)'\s*\)", text)
        out[k] = m
    return out


def strip_salts(text):
    import re
    for k in SALT_KEYS:
        text = re.sub(r"(define\(\s*'" + k + r"'\s*,\s*')[^']*('\s*\))", r'\1\2', text)
    return text


def cfg_text():
    return dexec(f'cat {WEB}/wp-config.php').stdout


def t31_repair_salts():
    dexec(f'cp {WEB}/wp-config.php /tmp/sntw-cfg-orig.php')
    before = cfg_text()
    cookie = wp('eval', "echo wp_generate_auth_cookie( 1, time() + 3600, 'logged_in' );").stdout.strip()
    valid0 = wp('eval', f"echo wp_validate_auth_cookie( '{cookie}', 'logged_in' ) ? 'valid' : 'invalid';").stdout.strip()
    home0 = sh(['curl', '-s', '-o', '/dev/null', '-w', '%{http_code}', f'http://localhost:{PORT}/']).stdout
    dry = wp('sentinel-watch', 'repair', 'salts', '--dry-run')
    p = wp('sentinel-watch', 'repair', 'salts', '--yes', '--reason=test', check=False)
    after = cfg_text()
    old_v, new_v = salt_values(before), salt_values(after)
    changed = all(len(new_v[k]) == 1 and new_v[k] != old_v[k] and len(new_v[k][0]) == 64 for k in SALT_KEYS)
    rest_same = strip_salts(before) == strip_salts(after)
    valid1 = wp('eval', f"echo wp_validate_auth_cookie( '{cookie}', 'logged_in' ) ? 'valid' : 'invalid';").stdout.strip()
    home = sh(['curl', '-s', '-o', '/dev/null', '-w', '%{http_code}', f'http://localhost:{PORT}/']).stdout
    scan()  # the changed wp-config.php is stored as a new version: its secrets must be masked there too
    secrets = [v[0] for v in new_v.values() if v] + [v[0] for v in old_v.values() if v]
    tables = wp('db', 'tables', 'wp_sntw_*', '--all-tables').stdout.split()
    dump = b''.join(subprocess.run(['docker', 'exec', '-u', 'www-data', '-e', 'HOME=/tmp', CT, 'wp', '--path=' + WEB, 'db', 'query', f'SELECT * FROM {t}', '--skip-column-names'], capture_output=True).stdout for t in tables)
    # Stored file versions are gzip-compressed: unpack them too.
    import gzip
    blobs = wp('eval', "global $wpdb; foreach ( $wpdb->get_col( \"SELECT content FROM {$wpdb->prefix}sntw_file_contents\" ) as $c ) { $u = @gzdecode( $c ); echo base64_encode( false === $u ? $c : $u ), \"\\n\"; }").stdout.split()
    import base64
    dump = dump.decode('latin-1') + ''.join(base64.b64decode(b).decode('latin-1') for b in blobs)
    leaks = [s[:6] for s in secrets if s and (s in dump or s in p.stdout + p.stderr + dry.stdout + dry.stderr)]
    masked = '[VERBORGEN]' in dry.stdout or '[HIDDEN]' in dry.stdout
    # Restore with one click gives the old file back byte for byte.
    bid = json.loads(wp('sentinel-watch', 'repair', 'backups', '--format=json').stdout)[0]['id']
    r = wp('sentinel-watch', 'repair', 'restore', str(bid), '--yes', check=False)
    restored = cfg_text() == before
    ok = (p.returncode == 0 and changed and rest_same and valid0 == 'valid' and valid1 == 'invalid' and home == home0 and home != '500'
          and not leaks and masked and r.returncode == 0 and restored)
    return ok, (f'exit={p.returncode}; 8 values new (64 chars)={changed}; rest byte-identical={rest_same}; cookie before/after={valid0}/{valid1}; '
                f'home before/after={home0}/{home}; key values in db/output={leaks}; masked in preview={masked}; restore exit={r.returncode}, file identical to before={restored}')


def t32_repair_salts_refusals():
    out = {}
    base = '/tmp/sntw-cfg-orig.php'
    def reset():
        dexec(f'cp {base} {WEB}/wp-config.php', user='root')
        dexec(f'chown www-data:www-data {WEB}/wp-config.php', user='root')
    reset()
    dexec(f"sed -i \"/^define( *'NONCE_SALT'/p\" {WEB}/wp-config.php", user='root')
    out['duplicate'] = wp('sentinel-watch', 'repair', 'salts', '--yes', check=False)
    reset()
    dexec(f"sed -i \"s/^define( *'NONCE_SALT', *'[^']*' *);/define( 'NONCE_SALT', getenv( 'SNTW_X' ) ?: 'fallback' );/\" {WEB}/wp-config.php", user='root')
    out['getenv'] = wp('sentinel-watch', 'repair', 'salts', '--yes', check=False)
    reset()
    php = "$r = NalO\\SentinelWatch\\Core\\Repair::apply( 'salts', '', str_repeat( 'a', 64 ) ); echo $r['ok'] ? 'applied' : 'refused';"
    changed = wp('eval', php).stdout.strip()
    wp('config', 'set', 'DISALLOW_FILE_MODS', 'true', '--raw')
    out['DISALLOW_FILE_MODS'] = wp('sentinel-watch', 'repair', 'salts', '--yes', check=False)
    wp('config', 'delete', 'DISALLOW_FILE_MODS')
    wp('config', 'set', 'FS_METHOD', 'ftpext')
    out['FTP only'] = wp('sentinel-watch', 'repair', 'salts', '--yes', check=False)
    wp('config', 'delete', 'FS_METHOD')
    reset()
    untouched = cfg_text() == dexec(f'cat {base}').stdout
    codes = {k: v.returncode for k, v in out.items()}
    msgs = {k: (v.stderr + v.stdout).strip().splitlines()[-1][:90] for k, v in out.items()}
    ok = all(c != 0 for c in codes.values()) and changed == 'refused' and untouched
    return ok, f'exit codes (non-zero = refused)={codes}; changed file={changed}; messages={msgs}'


def ht_text(rel='.htaccess'):
    return dexec(f'cat {WEB}/{rel}').stdout


def t33_repair_htaccess():
    wp('rewrite', 'structure', '/%postname%/', '--hard')
    dexec(f'cp {WEB}/.htaccess /tmp/sntw-ht-orig')
    append('.htaccess', '\n# BEGIN LiteSpeed\n# inert test block\n# END LiteSpeed\n')
    dexec(f'chown www-data:www-data {WEB}/.htaccess', user='root')
    before = ht_text()
    scan()
    dry = wp('sentinel-watch', 'repair', 'htaccess', '--dry-run')
    p = wp('sentinel-watch', 'repair', 'htaccess', '--keep=LiteSpeed', '--yes', check=False)
    after = ht_text()
    bad_gone = all(x not in after for x in ('AddHandler', 'ExecCGI', 'Redirect', 'RewriteCond %{HTTP_USER_AGENT}'))
    wp_block = '# BEGIN WordPress' in after and 'RewriteBase /\n' in after and '# BEGIN LiteSpeed' in after
    post = sh(['curl', '-s', '-o', '/dev/null', '-w', '%{http_code}', f'http://localhost:{PORT}/hello-world/']).stdout
    shows_removed = 'AddHandler' in dry.stdout
    # Nested installation gets its own RewriteBase.
    # (The nested copy has no working database, so its pages answer 500 before and after: not a repair failure.)
    dexec(f'printf "Options -Indexes\\nAddHandler cgi-script .cgi\\n" > {WEB}/oldcopy/.htaccess')
    n = wp('sentinel-watch', 'repair', 'htaccess', '--install=oldcopy', '--yes', check=False)
    nested = ht_text('oldcopy/.htaccess')
    nested_ok = n.returncode == 0 and 'RewriteBase /oldcopy/' in nested and 'RewriteRule . /oldcopy/index.php [L]' in nested and 'AddHandler' not in nested
    # Put back after the file changed: refused, both hashes shown.
    rows = json.loads(wp('sentinel-watch', 'repair', 'backups', '--format=json').stdout)
    main_id = [r for r in rows if r['path'] == '.htaccess' and r['status'] == 'applied'][0]['id']
    dexec(f'cp {WEB}/.htaccess /tmp/sntw-ht-written')
    append('.htaccess', '\n# changed later\n')
    refused = wp('sentinel-watch', 'repair', 'restore', str(main_id), '--yes', check=False)
    refused_ok = refused.returncode != 0 and 'SHA-256' in (refused.stderr + refused.stdout)
    dexec(f'cp /tmp/sntw-ht-written {WEB}/.htaccess && chown www-data:www-data {WEB}/.htaccess', user='root')
    back = wp('sentinel-watch', 'repair', 'restore', str(main_id), '--yes', check=False)
    restored = ht_text() == before
    log = wp('db', 'query', "SELECT action FROM wp_sntw_audit_log WHERE action LIKE 'repair_%' ORDER BY id", '--skip-column-names').stdout.split()
    ok = (p.returncode == 0 and bad_gone and wp_block and post == '200' and shows_removed and nested_ok and refused_ok
          and back.returncode == 0 and restored and {'repair_salts', 'repair_htaccess', 'repair_restore'}.issubset(set(log)))
    return ok, (f'exit={p.returncode}; bad rules gone={bad_gone}; WordPress block + kept LiteSpeed block={wp_block}; /hello-world/={post}; '
                f'dry run lists removed lines={shows_removed}; nested RewriteBase ok={nested_ok}; put back after a later change refused={refused_ok}; '
                f'put back exit={back.returncode}, identical to before={restored}; log={sorted(set(log))}')


def t38_repair_keeps_clean_blocks():
    # A nested .htaccess like a real staging copy: a clean cache block, a block with flagged lines, loose lines.
    content = ('# BEGIN DemoCache\n<IfModule mod_expires.c>\nExpiresActive On\n</IfModule>\n# END DemoCache\n'
               '# BEGIN OddBlock\nAddHandler cgi-script .cgi\nOptions +ExecCGI\n# END OddBlock\n'
               '<IfModule mod_rewrite.c>\nRewriteEngine Off\n</IfModule>\n')
    dexec(f"printf '{content}' > {WEB}/oldcopy/.htaccess && chown www-data:www-data {WEB}/oldcopy/.htaccess", user='root')
    scan()
    flagged = wp('db', 'query', "SELECT COUNT(*) FROM wp_sntw_findings WHERE path = 'oldcopy/.htaccess' AND status = 'open' AND resolved_scan_id IS NULL AND line > 0", '--skip-column-names').stdout.strip()
    dry = wp('sentinel-watch', 'repair', 'htaccess', '--install=oldcopy', '--dry-run', check=False)
    p = wp('sentinel-watch', 'repair', 'htaccess', '--install=oldcopy', '--yes', check=False)
    after = ht_text('oldcopy/.htaccess')
    kept_clean = '# BEGIN DemoCache' in after and 'ExpiresActive On' in after
    flagged_gone = 'OddBlock' not in after and 'AddHandler' not in after and 'ExecCGI' not in after
    loose_gone = 'RewriteEngine Off' not in after
    wp_block = 'RewriteBase /oldcopy/' in after
    # Explicit --keep= (empty) still keeps nothing.
    dexec(f"printf '{content}' > {WEB}/oldcopy/.htaccess && chown www-data:www-data {WEB}/oldcopy/.htaccess", user='root')
    none = wp('sentinel-watch', 'repair', 'htaccess', '--install=oldcopy', '--keep=', '--yes', check=False)
    none_ok = none.returncode == 0 and 'DemoCache' not in ht_text('oldcopy/.htaccess')
    ok = (int(flagged or 0) >= 1 and dry.returncode == 0 and p.returncode == 0 and kept_clean and flagged_gone
          and loose_gone and wp_block and none_ok)
    return ok, (f'flagged lines={flagged}; exit={p.returncode}; clean block kept={kept_clean}; block with finding removed={flagged_gone}; '
                f'loose RewriteEngine Off removed={loose_gone}; WordPress block with /oldcopy/={wp_block}; --keep= keeps none={none_ok}')


def t39_hide_users():
    def code(url):
        return sh(['curl', '-s', '-o', '/dev/null', '-w', '%{http_code} %{redirect_url}', f'http://localhost:{PORT}{url}']).stdout.strip()
    # Earlier tests leave an .htaccess that redirects to https: use a plain one for this test.
    dexec(f'mv {WEB}/.htaccess /tmp/sntw-ht-t39', user='root')
    wp('rewrite', 'flush', '--hard')
    before = {'rest': code('/?rest_route=/wp/v2/users'), 'author': code('/?author=1')}
    on = wp('sentinel-watch', 'repair', 'hide-users', '--yes', '--reason=test', check=False)
    after = {'rest': code('/?rest_route=/wp/v2/users'), 'rest_one': code('/?rest_route=/wp/v2/users/1'),
             'author': code('/?author=1'), 'sitemap_users_listed': 'sitemap=users' in sh(['curl', '-s', f'http://localhost:{PORT}/?sitemap=index']).stdout, 'home': code('/'),
             'posts': code('/?rest_route=/wp/v2/posts')}
    scan()
    still = [f for f in findings('active') if f['rule'] == 'rest.users_exposed']
    off = wp('sentinel-watch', 'repair', 'show-users', '--yes', check=False)
    again = code('/?rest_route=/wp/v2/users')
    dexec(f'mv /tmp/sntw-ht-t39 {WEB}/.htaccess && chown www-data:www-data {WEB}/.htaccess', user='root')
    log = wp('db', 'query', "SELECT action FROM wp_sntw_audit_log WHERE action LIKE 'harden_users_%' ORDER BY id", '--skip-column-names').stdout.split()
    folder = wp('eval', 'echo \\NalO\\SentinelWatch\\Core\\Quarantine::refusal("wp-content/plugins/akismet");').stdout
    ok = (before['rest'].startswith('200') and on.returncode == 0 and after['rest'].startswith('404') and after['rest_one'].startswith('404')
          and after['author'].startswith('404') and after['sitemap_users_listed'] is False and after['home'].startswith('200')
          and after['posts'].startswith('200') and not still and off.returncode == 0 and again.startswith('200')
          and log[-2:] == ['harden_users_on', 'harden_users_off'] and folder.startswith('This is a folder'))
    return ok, (f'before={before}; after={after}; finding after scan={len(still)}; visible again={again}; log={log}; '
                f'folder refusal={folder[:40]!r}')


def t34_repair_rollback():
    mu = f'{WEB}/wp-content/mu-plugins/zz-sntw-break-repair.php'
    dexec(f"printf \"<?php\\n// Test only: makes the next .htaccess repair write a broken file.\\nadd_filter( 'sntw_repair_new_content', static fn ( \\$c, \\$k ) => 'htaccess' === \\$k ? \\$c . \\\"BrokenDirectiveForSntwTest on\\\\n\\\" : \\$c, 10, 2 );\\n\" > {mu}")
    append('.htaccess', '\nAddHandler cgi-script .cgi\n')
    dexec(f'chown www-data:www-data {WEB}/.htaccess', user='root')
    before = ht_text()
    home0 = sh(['curl', '-s', '-o', '/dev/null', '-w', '%{http_code}', f'http://localhost:{PORT}/']).stdout
    p = wp('sentinel-watch', 'repair', 'htaccess', '--yes', check=False)
    after = ht_text()
    home = sh(['curl', '-s', '-o', '/dev/null', '-w', '%{http_code}', f'http://localhost:{PORT}/']).stdout
    status = json.loads(wp('sentinel-watch', 'repair', 'backups', '--format=json').stdout)[0]['status']
    dexec(f'rm -f {mu}')
    dexec(f'cp /tmp/sntw-ht-orig {WEB}/.htaccess && chown www-data:www-data {WEB}/.htaccess', user='root')
    ok = p.returncode != 0 and after == before and home == home0 and home0 != '500' and status == 'rolled_back' and 'server error' in (p.stderr + p.stdout)
    return ok, f'exit={p.returncode}; file back as before={after == before}; home before/after={home0}/{home}; backup status={status}; message={(p.stderr + p.stdout).strip()[-160:]}'


def debug_log_check():
    log = dexec('cat /tmp/wp-debug.log 2>/dev/null || true').stdout
    ours = [l for l in log.splitlines() if 'sentinel-watch' in l or 'SentinelWatch' in l]
    return not ours, f'{len(ours)} log lines from the plugin' + (': ' + ' | '.join(ours[:5]) if ours else '')


def main():
    only = None
    if '--only' in sys.argv:
        only = set(sys.argv[sys.argv.index('--only') + 1].split(','))
    t0 = time.time()
    setup_site()
    plan = [
        (1, 'Clean WordPress installation', t01_clean),
        (11, 'REST API with public user information', t11_rest_users),
        (10, 'Unchanged files between two scans', t10_unchanged),
        ('net', 'Only WordPress.org, the vulnerability data, php.net and the site itself contacted', t_hosts),
        (13, 'Baseline flow without false positives', t13_baseline),
        (2, 'Normal customised .htaccess', t02_normal_htaccess),
        (3, 'Suspicious external redirect in .htaccess', t03_htaccess_redirect),
        (4, 'Hexadecimal code in wp-config.php', t04_config_hex),
        (18, 'CSV export without secrets', t18_export),
        (5, 'Base64 code in a PHP file', t05_base64_php),
        (19, 'E-mail on CRITICAL (on)', t06_uploads_and_19_mail_on),
        ('19b', 'E-mail on CRITICAL (off)', t19_mail_off),
        (7, 'Modified WordPress core file', t07_core_modified),
        (8, 'Newly added PHP file', t08_new_php),
        (9, 'Modified functions.php', t09_functions_php),
        (14, 'WordPress.org plugin with and without a modified file', t14_plugin_checksums),
        (15, 'Checksum service switched off or unreachable', t15_checksums_off_unreachable),
        (16, 'Interrupted scan resumes correctly', t16_resume),
        (21, 'Real-site structure: noise gone, real signals stay', t21_real_site_noise),
        (22, 'Nested installation checked with official checksums', t22_nested_integrity),
        (23, 'Quarantine: move and restore', t23_quarantine_place_restore),
        (24, 'Quarantine: refusals', t24_quarantine_refusals),
        (25, 'Quarantine: REST and permanent delete', t25_quarantine_rest_delete),
        (26, 'Quarantine switches off when its folder is reachable from the web', t26_quarantine_public_folder),
        (27, 'Hidden plugins, must-use plugins, drop-ins and host files', t27_plugin_list_cases),
        (28, 'Scan started by another plugin version starts again', t28_version_restart),
        (29, 'Plugin/publisher selection and quarantine of several files', t29_components_and_multi_quarantine),
        (30, 'Updates from GitHub (faked API): checksum and privacy', t30_updater_fake_github),
        (31, 'Repair: new salts', t31_repair_salts),
        (32, 'Repair: salts refused when it cannot be done safely', t32_repair_salts_refusals),
        (33, 'Repair: clean .htaccess (main and nested), put back', t33_repair_htaccess),
        (34, 'Repair: automatic roll-back after a server error', t34_repair_rollback),
        (39, 'Hide usernames from visitors: REST, ?author=, sitemap; reversible; folders are not quarantined', t39_hide_users),
        (38, 'Repair: clean plugin blocks kept by default, blocks with a finding and loose lines removed', t38_repair_keeps_clean_blocks),
        (35, 'Quarantine: own status, not reported again, delete resolves, restore reopens', t35_quarantine_status),
        (36, 'Plugins and themes: verdict per component, added and missing files, quarantine of added files', t36_component_verdicts),
        (37, 'Plugins and themes: several warning signs raise one cluster finding, a real update does not', t37_component_cluster),
        (40, 'Whole plugin to quarantine in one step: recommended, deactivated, put back, nested copy, refusals', t40_whole_plugin_quarantine),
        (41, 'Known hosting files: recognised on name and content, LOW, not recommended; decoys and attack code are not', t41_known_host_files),
        (42, 'Bulk quarantine holds must-use plugins and root files; one at a time still works', t42_bulk_holds_host_and_root_files),
        (43, 'Large image is a note, large script makes the scan incomplete', t43_large_files),
        (44, 'Nested copy: weight by reachability and age, counted once in the score, its wp.org plugins verified', t44_nested_weight_and_score),
        (45, 'Main .htaccess with suspicious lines: cleaned, not a skipped quarantine file', t45_htaccess_cleaned_not_quarantined),
        (46, 'Redirects to the own site name (http to https, www) are not flagged; another domain is', t46_own_host_redirect_not_flagged),
        (47, 'Wordfence firewall data files are not reported; added code and look-alikes are', t47_wordfence_firewall_data),
        (48, '.DS_Store and similar are no findings; changes by a recorded update (also our own) are labelled as update', t48_metadata_and_updates),
        (49, 'Two-step login route of Really Simple Security: INFO when up to date, HIGH for the CVE-2024-10924 versions', t49_security_plugin_login_route),
        (50, 'Known vulnerabilities: CVE per plugin with severity and fix, alert once, update closes it, PHP version, incremental data update', t50_known_vulnerabilities),
        (17, 'WP-CLI commands', t17_cli),
        ('dbg', 'No PHP notices from the plugin with WP_DEBUG on', debug_log_check),
        (20, 'Uninstall with and without "delete all data"', t20_uninstall),
    ]
    for num, name, fn in plan:
        if only and str(num) not in only:
            continue
        check(num, name, fn)
    os.makedirs(os.path.join(ROOT, 'tests', 'results'), exist_ok=True)
    meta = {'env': ENV, 'image': IMAGE, 'wp': wp('core', 'version').stdout.strip(),
            'php': dexec('php -r "echo PHP_VERSION;"').stdout.strip(), 'seconds': round(time.time() - t0)}
    with open(os.path.join(ROOT, 'tests', 'results', ENV + '.json'), 'w') as fh:
        json.dump({'meta': meta, 'results': RESULTS}, fh, indent=2)
    failed = [r for r in RESULTS if r['status'] != 'pass']
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} passed on {meta}")


M0 = ''
QDIR = ''
if __name__ == '__main__':
    main()
