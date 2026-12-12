#!/usr/bin/env bash
# Builds dist/sentinel-watch-<version>.zip from sentinel-watch/ and lists its contents.
# Only the plugin folder is packed; tests, fixtures, Docker and dev files live outside it.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/sentinel-watch"
VERSION="$(sed -n 's/^ \* Version:[[:space:]]*//p' "$SRC/sentinel-watch.php" | head -1 | tr -d '[:space:]')"
OUT="$ROOT/dist/sentinel-watch-$VERSION.zip"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$ROOT/dist"
rm -f "$OUT"
cp -a "$SRC" "$STAGE/sentinel-watch"
find "$STAGE/sentinel-watch" \( -name '.*' -o -name '*~' -o -name '*.bak' -o -name '*.orig' \
  -o -name tests -o -name fixtures -o -name node_modules -o -name vendor \
  -o -name 'composer.*' -o -name 'package*.json' -o -name 'phpcs.xml*' \) -prune -exec rm -rf {} +

# Safety net: refuse to ship test fixtures or inert-fixture markers.
if grep -rl "Inert fixture" "$STAGE" >/dev/null 2>&1 || find "$STAGE" -path '*fixture*' | grep -q .; then
  echo "ERROR: test fixtures found in package" >&2; exit 1
fi

(cd "$STAGE" && find sentinel-watch -exec touch -d '2026-01-01 00:00:00' {} + && zip -qrX "$OUT" sentinel-watch)
echo "Built $OUT ($(du -h "$OUT" | cut -f1))"
echo "Contents:"
unzip -l "$OUT"
sha256sum "$OUT"
