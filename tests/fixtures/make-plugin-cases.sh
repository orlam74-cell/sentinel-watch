#!/usr/bin/env bash
# INERT plugin-list cases for Sentinel Watch tests: a must-use plugin with and
# without a header, a plugin hidden from the Plugins screen by that must-use
# plugin, an active plugin without a header, a drop-in and a host management
# file that mentions STRATO. No file does anything harmful: the only behaviour
# is removing one demo entry from the admin plugin list.
# Usage: tests/fixtures/make-plugin-cases.sh <container>
set -euo pipefail
CT="$1"
docker exec -i -u www-data "$CT" bash -s <<'IN'
set -e
cd /var/www/html/wp-content
mkdir -p mu-plugins plugins/demo-hidden plugins/demo-ghost
printf "<?php\n/**\n * Plugin Name: Demo Host Helper\n * Description: Inert test fixture.\n * Author: Demo Host\n */\n\$sntw_fixture = 'mu-with-header';\n" > mu-plugins/demo-host-helper.php
cat > mu-plugins/zz-sntw-list-filter.php <<'PHP'
<?php
// Inert test fixture: hides one demo plugin from the plugin list, nothing else.
add_filter( 'all_plugins', static function ( $plugins ) {
	unset( $plugins['demo-hidden/demo-hidden.php'] );
	return $plugins;
} );
PHP
printf "<?php\n/**\n * Plugin Name: Demo Hidden\n * Author: Demo Vendor\n */\n\$sntw_fixture = 'hidden-plugin';\n" > plugins/demo-hidden/demo-hidden.php
printf "<?php\n// Inert test fixture: active plugin without a header.\n\$sntw_fixture = 'ghost';\n" > plugins/demo-ghost/demo-ghost.php
printf "<?php\n// Inert test fixture: database error page drop-in.\necho 'Database unavailable';\n" > db-error.php
cd /var/www/html
printf "<?php\n/* Inert test fixture imitating a hosting management file. STRATO AppWizard */\n\$sntw_fixture = 'STRATO-apps';\n" > .q7mfx2ka.appwizard.php
IN
# demo-hidden is hidden from the plugin list, so it is activated through the option, like demo-ghost.
docker exec -u www-data -e HOME=/tmp "$CT" wp --path=/var/www/html eval '$a = (array) get_option( "active_plugins" ); $a[] = "demo-hidden/demo-hidden.php"; $a[] = "demo-ghost/demo-ghost.php"; update_option( "active_plugins", array_values( array_unique( $a ) ) );'
echo "plugin cases ready in $CT"
