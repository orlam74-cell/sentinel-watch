#!/usr/bin/env python3
"""Build languages/sentinel-watch-nl_NL.po/.mo from the .pot and the Dutch source files in i18n/.

The i18n/nl_*.txt files map the msgid order of the .pot at the time of writing (index<TAB>text,
plural forms separated by ||). They are converted once into i18n/nl_NL.json (msgid -> translation),
which is the lasting source and survives changes in string order.
"""
import json, os, sys
import polib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POT = os.path.join(ROOT, 'sentinel-watch', 'languages', 'sentinel-watch.pot')
SRC = os.path.join(ROOT, 'i18n', 'nl_NL.json')

pot = polib.pofile(POT)
if not os.path.exists(SRC):
    by_index = {}
    for name in sorted(f for f in os.listdir(os.path.join(ROOT, 'i18n')) if f.startswith('nl_') and f.endswith('.txt')):
        for line in open(os.path.join(ROOT, 'i18n', name), encoding='utf-8'):
            line = line.rstrip('\n')
            if not line:
                continue
            idx, text = line.split('\t', 1)
            by_index[int(idx)] = text
    mapping = {}
    for i, entry in enumerate(pot):
        if i in by_index:
            mapping[entry.msgid] = by_index[i].split('||') if entry.msgid_plural else by_index[i]
    json.dump(mapping, open(SRC, 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
mapping = json.load(open(SRC, encoding='utf-8'))

po = polib.POFile()
po.metadata = {
    'Project-Id-Version': 'Sentinel Watch 0.4.0',
    'Language': 'nl_NL',
    'MIME-Version': '1.0',
    'Content-Type': 'text/plain; charset=UTF-8',
    'Content-Transfer-Encoding': '8bit',
    'Plural-Forms': 'nplurals=2; plural=(n != 1);',
    'X-Domain': 'sentinel-watch',
}
missing = []
for entry in pot:
    t = mapping.get(entry.msgid)
    if t is None:
        missing.append(entry.msgid)
    e = polib.POEntry(msgid=entry.msgid, msgid_plural=entry.msgid_plural, comment=entry.comment, occurrences=entry.occurrences, flags=entry.flags)
    if entry.msgid_plural:
        t = t if isinstance(t, list) else ['', '']
        e.msgstr_plural = {0: t[0], 1: t[1] if len(t) > 1 else t[0]}
    else:
        e.msgstr = t or ''
    po.append(e)
base = os.path.join(ROOT, 'sentinel-watch', 'languages', 'sentinel-watch-nl_NL')
po.save(base + '.po')
po.save_as_mofile(base + '.mo')
# Placeholder sanity check.
import re
bad = []
for entry in po:
    for src, dst in ([(entry.msgid, entry.msgstr)] if not entry.msgid_plural else [(entry.msgid, entry.msgstr_plural[0]), (entry.msgid_plural, entry.msgstr_plural[1])]):
        if dst and sorted(re.findall(r'%(?:\d\$)?[sd]', src)) != sorted(re.findall(r'%(?:\d\$)?[sd]', dst)):
            bad.append(src)
print(f'{len(po)} strings, {len(missing)} missing, {len(bad)} placeholder mismatches')
for m in missing[:20]: print('  MISSING:', m)
for b in bad[:20]: print('  PLACEHOLDER:', b)
sys.exit(1 if missing or bad else 0)
