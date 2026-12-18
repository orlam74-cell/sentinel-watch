<?php
/**
 * Settings view (Settings API, option sntw_settings).
 *
 * @package NalO\SentinelWatch
 *
 * @var array<string,mixed> $sntw View data.
 */

use NalO\SentinelWatch\Admin\Ui;
use NalO\SentinelWatch\Core\Settings;

defined( 'ABSPATH' ) || exit;

$sntw_s    = $sntw['settings'];
$sntw_name = static function ( string $key ): string {
	return Settings::OPTION . '[' . $key . ']';
};

Ui::out( Ui::header( __( 'Settings', 'sentinel-watch' ), __( 'Scans only read your site. These settings control when they run and what is kept.', 'sentinel-watch' ) ) );
settings_errors();
?>
<form method="post" action="<?php echo esc_url( admin_url( 'options.php' ) ); ?>" class="sntw-card sntw-settings">
	<?php settings_fields( 'sntw_settings' ); ?>

	<h2 class="sntw-card-title"><?php esc_html_e( 'Scanning', 'sentinel-watch' ); ?></h2>
	<table class="form-table" role="presentation">
		<tr>
			<th scope="row"><label for="sntw-freq"><?php esc_html_e( 'Scan frequency', 'sentinel-watch' ); ?></label></th>
			<td>
				<select id="sntw-freq" name="<?php echo esc_attr( $sntw_name( 'scan_frequency' ) ); ?>">
					<option value="off" <?php selected( $sntw_s['scan_frequency'], 'off' ); ?>><?php esc_html_e( 'Off (manual and WP-CLI only)', 'sentinel-watch' ); ?></option>
					<option value="daily" <?php selected( $sntw_s['scan_frequency'], 'daily' ); ?>><?php esc_html_e( 'Daily', 'sentinel-watch' ); ?></option>
					<option value="weekly" <?php selected( $sntw_s['scan_frequency'], 'weekly' ); ?>><?php esc_html_e( 'Weekly', 'sentinel-watch' ); ?></option>
				</select>
				<p class="description"><?php esc_html_e( 'Uses WP-Cron, which runs when your site gets visits.', 'sentinel-watch' ); ?></p>
			</td>
		</tr>
		<tr>
			<th scope="row"><?php esc_html_e( 'Official checksums', 'sentinel-watch' ); ?></th>
			<td>
				<label><input type="checkbox" name="<?php echo esc_attr( $sntw_name( 'checksums_enabled' ) ); ?>" value="1" <?php checked( ! empty( $sntw_s['checksums_enabled'] ) ); ?>> <?php esc_html_e( 'Fetch checksums from WordPress.org', 'sentinel-watch' ); ?></label>
				<p class="description"><?php esc_html_e( 'Only the WordPress version, locale and the names and versions of WordPress.org plugins are sent. Never file contents or your site address. When switched off, files are only compared with your own baseline.', 'sentinel-watch' ); ?></p>
			</td>
		</tr>
		<tr>
			<th scope="row"><?php esc_html_e( 'Plugin updates', 'sentinel-watch' ); ?></th>
			<td>
				<label><input type="checkbox" name="<?php echo esc_attr( $sntw_name( 'update_check' ) ); ?>" value="1" <?php checked( ! empty( $sntw_s['update_check'] ) ); ?>> <?php esc_html_e( 'Check GitHub for new versions of Sentinel Watch', 'sentinel-watch' ); ?></label>
				<p class="description"><?php esc_html_e( 'New versions then appear on the Plugins page and can be installed with one click. Only the public release list is read and the plugin version is sent as user agent: never your site address or other site data. An update is installed only when its SHA-256 checksum matches the one published with the release.', 'sentinel-watch' ); ?></p>
				<?php $sntw_upd = \NalO\SentinelWatch\Core\Updater::status_text(); ?>
				<p class="description">
					<?php
					/* translators: %s: version number. */
					echo esc_html( sprintf( __( 'Installed version: %s.', 'sentinel-watch' ), SNTW_VERSION ) . ( '' !== $sntw_upd ? ' ' . $sntw_upd : '' ) );
					?>
					<a href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=sntw_update_check' ), 'sntw_update_check' ) ); ?>"><?php esc_html_e( 'Check for updates now', 'sentinel-watch' ); ?></a>
				</p>
			</td>
		</tr>
		<tr>
			<th scope="row"><?php esc_html_e( 'Known vulnerabilities', 'sentinel-watch' ); ?></th>
			<td>
				<label><input type="checkbox" name="<?php echo esc_attr( $sntw_name( 'vuln_check' ) ); ?>" value="1" <?php checked( ! empty( $sntw_s['vuln_check'] ) ); ?>> <?php esc_html_e( 'Check plugins, themes, WordPress and PHP for published vulnerabilities (CVE)', 'sentinel-watch' ); ?></label>
				<p class="description"><?php esc_html_e( 'Twice a day the public CVE data for WordPress is downloaded from OSV.dev (osv-vulnerabilities.storage.googleapis.com; about 30 MB once a week, small updates in between) and compared with your installed versions on this server. The PHP version is checked with php.net (only the PHP branch, for example 8.3, is sent) and WordPress with WordPress.org. Nothing else about your site is sent. New serious vulnerabilities are e-mailed right away when e-mail is on.', 'sentinel-watch' ); ?></p>
				<p class="description">
					<?php echo esc_html( \NalO\SentinelWatch\Core\Vuln_Feed::status_text() ); ?>
					<?php if ( ! empty( $sntw_s['vuln_check'] ) ) : ?>
						<a href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=sntw_vuln_sync' ), 'sntw_vuln_sync' ) ); ?>"><?php esc_html_e( 'Update now', 'sentinel-watch' ); ?></a>
					<?php endif; ?>
				</p>
			</td>
		</tr>
		<tr>
			<th scope="row"><label for="sntw-excl"><?php esc_html_e( 'Excluded folders', 'sentinel-watch' ); ?></label></th>
			<td>
				<textarea id="sntw-excl" name="<?php echo esc_attr( $sntw_name( 'excluded_paths' ) ); ?>" rows="7" class="large-text code"><?php echo esc_textarea( implode( "\n", (array) $sntw_s['excluded_paths'] ) ); ?></textarea>
				<p class="description"><?php esc_html_e( 'One path per line, relative to the WordPress folder (for example wp-content/cache). Wildcards * are allowed. Cache and backup folders are excluded by default.', 'sentinel-watch' ); ?></p>
			</td>
		</tr>
		<tr>
			<th scope="row"><label for="sntw-max"><?php esc_html_e( 'Maximum file size', 'sentinel-watch' ); ?></label></th>
			<td>
				<input type="number" id="sntw-max" name="<?php echo esc_attr( $sntw_name( 'max_file_size_mb' ) ); ?>" value="<?php echo esc_attr( (string) (int) $sntw_s['max_file_size_mb'] ); ?>" min="1" max="512" step="1" class="small-text"> <?php esc_html_e( 'MB', 'sentinel-watch' ); ?>
				<p class="description"><?php esc_html_e( 'Larger files are hashed but not analysed, and the scan reports how many were skipped.', 'sentinel-watch' ); ?></p>
			</td>
		</tr>
	</table>

	<h2 class="sntw-card-title"><?php esc_html_e( 'Notifications', 'sentinel-watch' ); ?></h2>
	<table class="form-table" role="presentation">
		<tr>
			<th scope="row"><?php esc_html_e( 'E-mail on critical findings', 'sentinel-watch' ); ?></th>
			<td>
				<label><input type="checkbox" name="<?php echo esc_attr( $sntw_name( 'email_enabled' ) ); ?>" value="1" <?php checked( ! empty( $sntw_s['email_enabled'] ) ); ?>> <?php esc_html_e( 'Send an e-mail when a scan finds a new CRITICAL finding', 'sentinel-watch' ); ?></label>
				<p class="description"><?php esc_html_e( 'At most one e-mail per scan, with a summary and a link only. No code or file contents.', 'sentinel-watch' ); ?></p>
				<p class="description"><?php esc_html_e( 'Also when new vulnerability data shows a HIGH or CRITICAL known vulnerability in an installed plugin, theme or WordPress (once per vulnerability, without waiting for a scan).', 'sentinel-watch' ); ?></p>
			</td>
		</tr>
		<tr>
			<th scope="row"><label for="sntw-mail"><?php esc_html_e( 'Recipient', 'sentinel-watch' ); ?></label></th>
			<td>
				<input type="email" id="sntw-mail" name="<?php echo esc_attr( $sntw_name( 'email_recipient' ) ); ?>" value="<?php echo esc_attr( (string) $sntw_s['email_recipient'] ); ?>" class="regular-text" placeholder="<?php echo esc_attr( (string) get_option( 'admin_email' ) ); ?>">
				<p class="description"><?php esc_html_e( 'Leave empty to use the administration e-mail address.', 'sentinel-watch' ); ?></p>
			</td>
		</tr>
	</table>

	<h2 class="sntw-card-title"><?php esc_html_e( 'Data', 'sentinel-watch' ); ?></h2>
	<table class="form-table" role="presentation">
		<tr>
			<th scope="row"><label for="sntw-ret"><?php esc_html_e( 'Keep scan history', 'sentinel-watch' ); ?></label></th>
			<td>
				<input type="number" id="sntw-ret" name="<?php echo esc_attr( $sntw_name( 'retention_days' ) ); ?>" value="<?php echo esc_attr( (string) (int) $sntw_s['retention_days'] ); ?>" min="7" max="3650" step="1" class="small-text"> <?php esc_html_e( 'days', 'sentinel-watch' ); ?>
				<p class="description"><?php esc_html_e( 'Older scans are removed automatically. The baseline and the review log are always kept.', 'sentinel-watch' ); ?></p>
			</td>
		</tr>
		<tr>
			<th scope="row"><?php esc_html_e( 'When the plugin is deleted', 'sentinel-watch' ); ?></th>
			<td>
				<label><input type="checkbox" name="<?php echo esc_attr( $sntw_name( 'delete_data_on_uninstall' ) ); ?>" value="1" <?php checked( ! empty( $sntw_s['delete_data_on_uninstall'] ) ); ?>> <?php esc_html_e( 'Delete all data (tables, settings, history and the review log)', 'sentinel-watch' ); ?></label>
				<p class="description"><?php esc_html_e( 'Off by default, so your history is kept if you reinstall. Deactivating never deletes data.', 'sentinel-watch' ); ?></p>
			</td>
		</tr>
	</table>
	<?php submit_button( __( 'Save settings', 'sentinel-watch' ) ); ?>
</form>
