# Sentinel Watch

WordPress security and malware scanner with manual quarantine and safe repairs (new salts, clean .htaccess). Internal tool by NalO.

- Plugin source: [`sentinel-watch/`](sentinel-watch/) (PHP 8.1+, WordPress 6.5+, no multisite).
- Installable ZIP: attached to each [release](../../releases), with a `.sha256` file next to it. Install via Plugins > Add New > Upload Plugin.
- Updates: from 0.3.0 on, new releases appear on the Plugins page and install with one click. The plugin reads this repository's public release list and installs a ZIP only when it matches the published SHA-256. It can be switched off under Sentinel Watch > Settings. (Versions before 0.3.0 have no updater: upload the 0.3.0 ZIP once with "Replace current with uploaded".)
- Releasing: tag `vX.Y.Z` with assets `sentinel-watch-X.Y.Z.zip` and `sentinel-watch-X.Y.Z.zip.sha256` (the hash on the first line). Drafts and pre-releases are ignored by the updater.
- Plugin description, limitations and FAQ: [`sentinel-watch/readme.txt`](sentinel-watch/readme.txt).

## Development

- `bin/build-zip.sh` builds `dist/sentinel-watch-<version>.zip` (refuses test fixtures).
- Dutch translation source: `i18n/nl_NL.json`, built with `bin/build-translations.py` after regenerating the POT.
- Tests run against Docker WordPress sites: `docker/setup.sh <name> <image> <port>`, then
  `tests/integration/run_tests.py <name> <image> <port>`, browser checks in `tests/ui/` (Playwright).
- All test fixtures are harmless imitations; no real malware is stored or executed.

Crafted by NalO · Design, Development & AI
