<?php
/**
 * Plugin Name:       NalO Shield
 * Plugin URI:        https://www.linkedin.com/in/olanbottenheft/
 * Description:       Security and malware scanner (formerly Sentinel Watch): known vulnerabilities (CVE) in plugins, themes, WordPress and PHP, file integrity monitoring, official checksum comparison, detection of suspicious code, hidden plugins, .htaccess and wp-config changes and REST API exposure, with manual quarantine and repairs.
 * Version:           0.5.0
 * Requires at least: 6.5
 * Requires PHP:      8.1
 * Author:            NalO
 * Author URI:        https://www.linkedin.com/in/olanbottenheft/
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       sentinel-watch
 * Domain Path:       /languages
 * Update URI:        https://github.com/orlam74-cell/sentinel-watch
 *
 * @package NalO\SentinelWatch
 */

defined( 'ABSPATH' ) || exit;

/*
 * Product identity lives in this block only. Renaming the product means changing
 * these constants, the plugin header above and the text domain.
 */
define( 'SNTW_VERSION', '0.5.0' );
define( 'SNTW_PRODUCT_NAME', 'NalO Shield' );
define( 'SNTW_SLUG', 'sentinel-watch' );
define( 'SNTW_BRAND_LINE', 'Crafted by NalO · Design, Development & AI' );
define( 'SNTW_BRAND_URL', 'https://www.linkedin.com/in/olanbottenheft/' );
define( 'SNTW_FILE', __FILE__ );
define( 'SNTW_DIR', plugin_dir_path( __FILE__ ) );
define( 'SNTW_URL', plugin_dir_url( __FILE__ ) );
define( 'SNTW_MIN_PHP', '8.1' );
define( 'SNTW_MIN_WP', '6.5' );
if ( ! defined( 'SNTW_UPDATE_REPO' ) ) {
	define( 'SNTW_UPDATE_REPO', 'orlam74-cell/sentinel-watch' );
}

if ( version_compare( PHP_VERSION, SNTW_MIN_PHP, '<' ) || version_compare( get_bloginfo( 'version' ), SNTW_MIN_WP, '<' ) ) {
	add_action(
		'admin_notices',
		static function () {
			printf(
				'<div class="notice notice-error"><p>%s</p></div>',
				esc_html(
					sprintf(
						/* translators: 1: product name, 2: minimum PHP version, 3: minimum WordPress version. */
						__( '%1$s requires PHP %2$s and WordPress %3$s or newer. The plugin is not active.', 'sentinel-watch' ),
						SNTW_PRODUCT_NAME,
						SNTW_MIN_PHP,
						SNTW_MIN_WP
					)
				)
			);
		}
	);
	return;
}

require_once SNTW_DIR . 'includes/class-autoloader.php';
\NalO\SentinelWatch\Autoloader::register();

register_activation_hook( __FILE__, array( \NalO\SentinelWatch\Plugin::class, 'activate' ) );
register_deactivation_hook( __FILE__, array( \NalO\SentinelWatch\Plugin::class, 'deactivate' ) );

add_action( 'plugins_loaded', array( \NalO\SentinelWatch\Plugin::class, 'boot' ) );
