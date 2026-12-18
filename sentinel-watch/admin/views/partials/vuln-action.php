<?php
/**
 * Finding detail: the action for a known vulnerability, the PHP version or missing data.
 * Every button here does what it says (WordPress's own update, Dashboard > Updates, our download).
 *
 * @package NalO\SentinelWatch
 *
 * @var object              $sntw_row     Finding row.
 * @var array<string,mixed> $sntw_context Finding context.
 */

use NalO\SentinelWatch\Scanners\Vulns_Scanner;

defined( 'ABSPATH' ) || exit;

$sntw_va_rule   = (string) $sntw_row->rule_id;
$sntw_va_type   = (string) ( $sntw_context['type'] ?? '' );
$sntw_va_file   = (string) ( $sntw_context['file'] ?? '' );
$sntw_va_to     = (string) ( $sntw_context['update_to'] ?? '' );
$sntw_va_fix    = (string) ( $sntw_context['fix'] ?? '' );
$sntw_va_button = '';
$sntw_va_label  = '';
if ( in_array( $sntw_va_fix, array( Vulns_Scanner::FIX_UPDATE, Vulns_Scanner::FIX_PARTIAL ), true ) && '' !== $sntw_va_to ) {
	if ( 'plugin' === $sntw_va_type && '' !== $sntw_va_file && current_user_can( 'update_plugins' ) ) {
		$sntw_va_button = wp_nonce_url( self_admin_url( 'update.php?action=upgrade-plugin&plugin=' . rawurlencode( $sntw_va_file ) ), 'upgrade-plugin_' . $sntw_va_file );
	} elseif ( 'theme' === $sntw_va_type && '' !== $sntw_va_file && current_user_can( 'update_themes' ) ) {
		$sntw_va_button = wp_nonce_url( self_admin_url( 'update.php?action=upgrade-theme&theme=' . rawurlencode( $sntw_va_file ) ), 'upgrade-theme_' . $sntw_va_file );
	} elseif ( 'core' === $sntw_va_type && current_user_can( 'update_core' ) ) {
		$sntw_va_button = self_admin_url( 'update-core.php' );
	}
	/* translators: %s: version. */
	$sntw_va_label = sprintf( __( 'Update to %s now', 'sentinel-watch' ), $sntw_va_to );
}
?>
<section class="sntw-card sntw-card-action" id="sntw-action">
	<h2 class="sntw-card-title"><?php esc_html_e( 'What you can do', 'sentinel-watch' ); ?></h2>
	<?php if ( 'vuln.data_unavailable' === $sntw_va_rule ) : ?>
		<p><?php esc_html_e( 'Download the latest list of known vulnerabilities now. Only public data is downloaded; nothing about your site is sent.', 'sentinel-watch' ); ?></p>
		<p><a class="button button-primary" href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=sntw_vuln_sync' ), 'sntw_vuln_sync' ) ); ?>"><?php esc_html_e( 'Update now', 'sentinel-watch' ); ?></a></p>
	<?php elseif ( str_starts_with( $sntw_va_rule, 'php.' ) ) : ?>
		<p><?php esc_html_e( 'PHP is installed by your host, so it cannot be updated from WordPress. Choose a newer PHP version in your hosting control panel, or ask your host. Check the site afterwards.', 'sentinel-watch' ); ?></p>
		<p><a class="button" href="<?php echo esc_url( admin_url( 'site-health.php?tab=debug' ) ); ?>"><?php esc_html_e( 'Server details in Site Health', 'sentinel-watch' ); ?></a></p>
	<?php elseif ( '' !== $sntw_va_button ) : ?>
		<p><?php echo esc_html( Vulns_Scanner::fix_summary( $sntw_context ) ); ?></p>
		<p class="sntw-muted"><?php esc_html_e( 'WordPress\'s own updater runs; make a backup first if you have no recent one. The finding closes as soon as the new version is no longer affected.', 'sentinel-watch' ); ?></p>
		<p><a class="button button-primary" href="<?php echo esc_url( $sntw_va_button ); ?>"><?php echo esc_html( $sntw_va_label ); ?></a></p>
	<?php else : ?>
		<p><?php echo esc_html( Vulns_Scanner::fix_summary( $sntw_context ) ); ?></p>
		<?php if ( 'plugin' === $sntw_va_type && '' !== $sntw_va_file && ! empty( $sntw_context['active'] ) && current_user_can( 'activate_plugins' ) ) : ?>
			<p><a class="button button-primary" href="<?php echo esc_url( wp_nonce_url( admin_url( 'plugins.php?action=deactivate&plugin=' . rawurlencode( $sntw_va_file ) ), 'deactivate-plugin_' . $sntw_va_file ) ); ?>"><?php esc_html_e( 'Deactivate this plugin', 'sentinel-watch' ); ?></a></p>
		<?php elseif ( 'core' === $sntw_va_type ) : ?>
			<p><a class="button button-primary" href="<?php echo esc_url( self_admin_url( 'update-core.php' ) ); ?>"><?php esc_html_e( 'Open Dashboard > Updates', 'sentinel-watch' ); ?></a></p>
		<?php elseif ( 'plugin' === $sntw_va_type ) : ?>
			<p><a class="button" href="<?php echo esc_url( admin_url( 'plugins.php' ) ); ?>"><?php esc_html_e( 'Open Plugins', 'sentinel-watch' ); ?></a></p>
		<?php elseif ( 'theme' === $sntw_va_type ) : ?>
			<p><a class="button" href="<?php echo esc_url( admin_url( 'themes.php' ) ); ?>"><?php esc_html_e( 'Open Themes', 'sentinel-watch' ); ?></a></p>
		<?php endif; ?>
	<?php endif; ?>
</section>
