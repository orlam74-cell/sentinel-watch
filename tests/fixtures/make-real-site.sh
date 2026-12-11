#!/usr/bin/env bash
# Builds an INERT imitation of the structure of a real site (nested WP copies, vendor
# libraries, dev files) inside a test container. No real malware: suspicious files
# only contain harmless PHP. Usage: tests/fixtures/make-real-site.sh <container>
set -euo pipefail
CT="$1"
docker exec -i -u www-data "$CT" bash -s <<'IN'
set -e
cd /var/www/html
for d in oldcopy staging02; do
  mkdir -p $d/wp-content/plugins $d/wp-content/themes $d/wp-content/uploads
  cp -a wp-admin wp-includes $d/
  cp -a index.php wp-*.php xmlrpc.php license.txt readme.html $d/ 2>/dev/null || true
  rm -f $d/wp-config.php
  cp -a wp-content/plugins/akismet $d/wp-content/plugins/
  cp -a wp-content/index.php $d/wp-content/
  printf "<?php\ndefine( 'DB_NAME', 'nested' );\ndefine( 'DB_PASSWORD', 'nested-secret-pw' );\n\$table_prefix = 'wp_';\nrequire_once ABSPATH . 'wp-settings.php';\n" > $d/wp-config.php
  # Harmless stand-in for the suspicious hidden file seen in all three installs.
  printf "<?php\n/* inert test fixture: hidden random-named file */\n\$sntw_fixture = 'appconfig';\n" > $d/.k3jd8x2q.appconfig.php
  # Vendor-style library names inside a nested plugin.
  mkdir -p $d/wp-content/plugins/demo-lib/vendor/phpseclib/Crypt/EC/Curves $d/wp-content/plugins/demo-lib/vendor/aws/Signature
  printf "<?php\nclass sect571r1 {}\n" > $d/wp-content/plugins/demo-lib/vendor/phpseclib/Crypt/EC/Curves/sect571r1.php
  printf "<?php\nclass SignatureV4 {}\n" > $d/wp-content/plugins/demo-lib/vendor/aws/Signature/SignatureV4.php
done
printf "<?php\n/* inert test fixture */\n\$sntw_fixture = 'appconfig';\n" > .k3jd8x2q.appconfig.php
printf "<?php\n/* inert test fixture: unknown root file */\n\$sntw_fixture = 'tool-api';\n" > tool-api.php
# Main-site vendor libraries + dev dot files + scripts + backups inside plugins/themes.
mkdir -p wp-content/plugins/demo-lib/vendor/phpseclib/Crypt/EC/Curves wp-content/plugins/demo-lib/vendor/aws/Signature wp-content/plugins/demo-lib/vendor/fixer
printf "<?php\nclass sect571r1 {}\n" > wp-content/plugins/demo-lib/vendor/phpseclib/Crypt/EC/Curves/sect571r1.php
printf "<?php\nclass brainpoolP512t1 {}\n" > wp-content/plugins/demo-lib/vendor/phpseclib/Crypt/EC/Curves/brainpoolP512t1.php
printf "<?php\nclass SignatureV4 {}\n" > wp-content/plugins/demo-lib/vendor/aws/Signature/SignatureV4.php
printf "<?php\nreturn array();\n" > wp-content/plugins/demo-lib/vendor/fixer/.php_cs.dist
printf "<?php\nreturn array();\n" > wp-content/plugins/demo-lib/.php_cs
printf "<?php\n/*\nPlugin Name: Demo Lib\n*/\n" > wp-content/plugins/demo-lib/demo-lib.php
mkdir -p wp-content/plugins/demo-cache/lib/data wp-content/themes/twentytwentyfive/lib/tools
printf "CREATE TABLE demo (id int);\n" > wp-content/plugins/demo-cache/lib/data/demo_2024.sql
printf "#!/bin/sh\necho release\n" > wp-content/themes/twentytwentyfive/lib/tools/release.sh
# wp-staging style index.php in uploads (silence file).
mkdir -p wp-content/uploads/wp-staging/cache
printf "<?php\n// Silence is golden.\n" > wp-content/uploads/wp-staging/cache/index.php
# Real signal: CGI handler in .htaccess.
printf "AddHandler cgi-script .cgi .pl\nOptions +ExecCGI\n" >> .htaccess
IN
docker exec -u www-data -e HOME=/tmp "$CT" wp --path=/var/www/html config set WP_AUTO_UPDATE_CORE minor --anchor="require_once ABSPATH . 'wp-settings.php';" --placement=after --quiet || true
echo "real-site fixture ready in $CT"
