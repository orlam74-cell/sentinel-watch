# Sentinel Watch

WordPress security and malware scanner with manual quarantine. Internal tool by NalO.

- Plugin source: [`sentinel-watch/`](sentinel-watch/) (PHP 8.1+, WordPress 6.5+, no multisite).
- Installable ZIP: attached to each [release](../../releases). Install via Plugins > Add New > Upload Plugin; to update, upload the new ZIP and choose "Replace current with uploaded".
- Plugin description, limitations and FAQ: [`sentinel-watch/readme.txt`](sentinel-watch/readme.txt).

## Development

- `bin/build-zip.sh` builds `dist/sentinel-watch-<version>.zip` (refuses test fixtures).
- Dutch translation source: `i18n/nl_NL.json`, built with `bin/build-translations.py` after regenerating the POT.
- Tests run against Docker WordPress sites: `docker/setup.sh <name> <image> <port>`, then
  `tests/integration/run_tests.py <name> <image> <port>`, browser checks in `tests/ui/` (Playwright).
- All test fixtures are harmless imitations; no real malware is stored or executed.

Crafted by NalO · Design, Development & AI
