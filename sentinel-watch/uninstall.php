<?php
/**
 * Uninstall Sentinel Watch.
 *
 * By default all tables and settings are kept, so the history survives a reinstall.
 * Only when "Delete all data" is switched on in the settings, every sntw_ table,
 * option, transient and cron event is removed. Website files are never touched.
 *
 * @package NalO\SentinelWatch
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

foreach ( array( 'sntw_scheduled_scan', 'sntw_continue_scan', 'sntw_cleanup', 'sntw_vuln_sync', 'sntw_vuln_sync_continue' ) as $sntw_hook ) {
	wp_clear_scheduled_hook( $sntw_hook );
}

$sntw_settings = get_option( 'sntw_settings', array() );
if ( ! is_array( $sntw_settings ) || empty( $sntw_settings['delete_data_on_uninstall'] ) ) {
	return;
}

global $wpdb;

// The quarantine folder is never deleted: it may hold the only copy of a file. Before the
// tables go, write a manifest next to the copies so they can still be restored by hand.
$sntw_qdir = get_option( 'sntw_quarantine_dir', '' );
if ( is_string( $sntw_qdir ) && '' !== $sntw_qdir && is_dir( $sntw_qdir ) ) {
	$sntw_qtable = $wpdb->prefix . 'sntw_quarantine';
	// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- fixed table name.
	$sntw_qrows  = $wpdb->get_results( $wpdb->prepare( "SELECT path, status, sha256, size, perms, mtime, stored_name, created_at FROM `{$sntw_qtable}` WHERE status IN ( %s, %s )", 'quarantined', 'restored' ), ARRAY_A );
	$sntw_btable = $wpdb->prefix . 'sntw_backups';
	// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- fixed table name.
	$sntw_brows = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $sntw_btable ) ) ? $wpdb->get_results( "SELECT kind, path, status, sha256_before, sha256_after, stored_name, created_at FROM `{$sntw_btable}` WHERE stored_name <> ''", ARRAY_A ) : array();
	if ( $sntw_qrows || $sntw_brows ) {
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- one small file during uninstall.
		file_put_contents(
			$sntw_qdir . '/manifest.json',
			wp_json_encode(
				array(
					'note'    => 'Sentinel Watch was uninstalled. Each file is stored gzip-compressed as <sha256>.gz. Unpack it with gunzip and copy it back to "path" (relative to the WordPress folder). Backups of wp-config.php and .htaccess made by the repair actions are in the backups folder.',
					'files'   => $sntw_qrows,
					'backups' => $sntw_brows,
				),
				JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES
			)
		);
	}
}

foreach ( array( 'scans', 'files', 'file_events', 'findings', 'file_contents', 'trust_rules', 'audit_log', 'quarantine', 'backups', 'vulns' ) as $sntw_table ) {
	$sntw_name = $wpdb->prefix . 'sntw_' . $sntw_table;
	// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.SchemaChange,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- fixed table names.
	$wpdb->query( "DROP TABLE IF EXISTS `{$sntw_name}`" );
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- one-time cleanup.
$sntw_options = $wpdb->get_col(
	$wpdb->prepare(
		"SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s",
		$wpdb->esc_like( 'sntw_' ) . '%',
		$wpdb->esc_like( '_transient_sntw_' ) . '%',
		$wpdb->esc_like( '_transient_timeout_sntw_' ) . '%'
	)
);
// phpcs:enable
foreach ( (array) $sntw_options as $sntw_option ) {
	delete_option( $sntw_option );
}
wp_cache_flush();
