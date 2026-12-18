<?php
/**
 * Database schema and migrations.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Storage;

defined( 'ABSPATH' ) || exit;

/**
 * Creates and upgrades the plugin tables.
 */
final class Schema {

	public const DB_VERSION        = '5';
	public const DB_VERSION_OPTION = 'sntw_db_version';

	/**
	 * Table names without the WordPress prefix.
	 */
	public const TABLES = array( 'scans', 'files', 'file_events', 'findings', 'file_contents', 'trust_rules', 'audit_log', 'quarantine', 'backups', 'vulns' );

	/**
	 * Full table name.
	 *
	 * @param string $name Short name, e.g. 'files'.
	 */
	public static function table( string $name ): string {
		global $wpdb;
		return $wpdb->prefix . 'sntw_' . $name;
	}

	/**
	 * Run dbDelta when the stored version is older than the code version.
	 */
	public static function maybe_upgrade(): void {
		if ( get_option( self::DB_VERSION_OPTION ) === self::DB_VERSION ) {
			return;
		}
		self::install();
	}

	/**
	 * Create or update all tables.
	 */
	public static function install(): void {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';

		$charset = $wpdb->get_charset_collate();
		$scans   = self::table( 'scans' );
		$files   = self::table( 'files' );
		$events  = self::table( 'file_events' );
		$finds   = self::table( 'findings' );
		$conts   = self::table( 'file_contents' );
		$trust   = self::table( 'trust_rules' );
		$audit   = self::table( 'audit_log' );
		$quar    = self::table( 'quarantine' );
		$backups = self::table( 'backups' );
		$vulns   = self::table( 'vulns' );

		$sql = array();

		$sql[] = "CREATE TABLE {$scans} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			started_at datetime NOT NULL,
			updated_at datetime NOT NULL,
			finished_at datetime DEFAULT NULL,
			status varchar(20) NOT NULL DEFAULT 'running',
			trigger_type varchar(20) NOT NULL DEFAULT 'manual',
			phase varchar(30) NOT NULL DEFAULT 'init',
			state longtext NULL,
			files_total int(10) unsigned NOT NULL DEFAULT 0,
			files_analyzed int(10) unsigned NOT NULL DEFAULT 0,
			files_skipped int(10) unsigned NOT NULL DEFAULT 0,
			files_changed int(10) unsigned NOT NULL DEFAULT 0,
			findings_new int(10) unsigned NOT NULL DEFAULT 0,
			score smallint(6) DEFAULT NULL,
			incomplete text NULL,
			checksums_status varchar(20) NOT NULL DEFAULT 'pending',
			duration_ms bigint(20) unsigned NOT NULL DEFAULT 0,
			peak_memory bigint(20) unsigned NOT NULL DEFAULT 0,
			ruleset_version varchar(20) NOT NULL DEFAULT '',
			wp_version varchar(20) NOT NULL DEFAULT '',
			user_id bigint(20) unsigned NOT NULL DEFAULT 0,
			PRIMARY KEY  (id),
			KEY status (status),
			KEY started_at (started_at)
		) {$charset};";

		$sql[] = "CREATE TABLE {$files} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			path_hash char(64) NOT NULL,
			path text NOT NULL,
			source varchar(191) NOT NULL DEFAULT 'other',
			sha256 char(64) NOT NULL DEFAULT '',
			md5 char(32) NOT NULL DEFAULT '',
			size bigint(20) unsigned NOT NULL DEFAULT 0,
			mtime bigint(20) unsigned NOT NULL DEFAULT 0,
			checksum_status varchar(20) NOT NULL DEFAULT 'none',
			baseline_sha256 char(64) DEFAULT NULL,
			analyzed_sha256 char(64) DEFAULT NULL,
			analyzed_ruleset varchar(20) DEFAULT NULL,
			first_seen datetime NOT NULL,
			last_seen datetime NOT NULL,
			last_scan_id bigint(20) unsigned NOT NULL DEFAULT 0,
			deleted_at datetime DEFAULT NULL,
			deleted_scan_id bigint(20) unsigned DEFAULT NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY path_hash (path_hash),
			KEY sha256 (sha256),
			KEY last_scan_id (last_scan_id),
			KEY deleted_at (deleted_at)
		) {$charset};";

		$sql[] = "CREATE TABLE {$events} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			scan_id bigint(20) unsigned NOT NULL,
			file_id bigint(20) unsigned NOT NULL,
			path text NOT NULL,
			event varchar(30) NOT NULL,
			old_sha256 char(64) DEFAULT NULL,
			new_sha256 char(64) DEFAULT NULL,
			old_size bigint(20) unsigned DEFAULT NULL,
			new_size bigint(20) unsigned DEFAULT NULL,
			created_at datetime NOT NULL,
			PRIMARY KEY  (id),
			KEY scan_id (scan_id),
			KEY file_id (file_id)
		) {$charset};";

		$sql[] = "CREATE TABLE {$finds} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			fingerprint char(64) NOT NULL,
			module varchar(40) NOT NULL,
			rule_id varchar(80) NOT NULL,
			severity varchar(16) NOT NULL,
			kind varchar(16) NOT NULL DEFAULT 'indicator',
			path_hash char(64) NOT NULL DEFAULT '',
			path text NOT NULL,
			line int(10) unsigned NOT NULL DEFAULT 0,
			evidence text NULL,
			context longtext NULL,
			file_sha256 char(64) NOT NULL DEFAULT '',
			status varchar(20) NOT NULL DEFAULT 'open',
			status_reason text NULL,
			status_user_id bigint(20) unsigned NOT NULL DEFAULT 0,
			status_changed_at datetime DEFAULT NULL,
			first_scan_id bigint(20) unsigned NOT NULL DEFAULT 0,
			last_scan_id bigint(20) unsigned NOT NULL DEFAULT 0,
			resolved_scan_id bigint(20) unsigned DEFAULT NULL,
			created_at datetime NOT NULL,
			updated_at datetime NOT NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY fingerprint (fingerprint),
			KEY status_severity (status,severity),
			KEY path_hash (path_hash),
			KEY module (module),
			KEY first_scan_id (first_scan_id),
			KEY last_scan_id (last_scan_id)
		) {$charset};";

		$sql[] = "CREATE TABLE {$conts} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			file_id bigint(20) unsigned NOT NULL,
			sha256 char(64) NOT NULL,
			content longblob NOT NULL,
			size bigint(20) unsigned NOT NULL DEFAULT 0,
			redacted tinyint(1) NOT NULL DEFAULT 0,
			captured_at datetime NOT NULL,
			PRIMARY KEY  (id),
			KEY file_sha (file_id,sha256)
		) {$charset};";

		$sql[] = "CREATE TABLE {$trust} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			scope varchar(10) NOT NULL DEFAULT 'file',
			decision varchar(20) NOT NULL,
			path_hash char(64) NOT NULL,
			path text NOT NULL,
			hashes longtext NULL,
			reason text NULL,
			user_id bigint(20) unsigned NOT NULL DEFAULT 0,
			created_at datetime NOT NULL,
			PRIMARY KEY  (id),
			KEY path_hash (path_hash)
		) {$charset};";

		$sql[] = "CREATE TABLE {$audit} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			created_at datetime NOT NULL,
			user_id bigint(20) unsigned NOT NULL DEFAULT 0,
			action varchar(40) NOT NULL,
			object_type varchar(20) NOT NULL DEFAULT '',
			object_ref text NULL,
			reason text NULL,
			meta longtext NULL,
			PRIMARY KEY  (id),
			KEY created_at (created_at),
			KEY action (action)
		) {$charset};";

		$sql[] = "CREATE TABLE {$quar} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			path text NOT NULL,
			path_hash char(64) NOT NULL,
			sha256 char(64) NOT NULL,
			size bigint(20) unsigned NOT NULL DEFAULT 0,
			perms int(10) unsigned NOT NULL DEFAULT 0,
			mtime bigint(20) NOT NULL DEFAULT 0,
			stored_name varchar(80) NOT NULL,
			finding_ids text NULL,
			group_id varchar(32) NOT NULL DEFAULT '',
			group_path text NULL,
			status varchar(20) NOT NULL DEFAULT 'quarantined',
			reason text NULL,
			user_id bigint(20) unsigned NOT NULL DEFAULT 0,
			created_at datetime NOT NULL,
			restored_at datetime NULL,
			deleted_at datetime NULL,
			PRIMARY KEY  (id),
			KEY path_hash (path_hash),
			KEY status (status),
			KEY group_id (group_id)
		) {$charset};";

		$sql[] = "CREATE TABLE {$backups} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			kind varchar(20) NOT NULL,
			install varchar(191) NOT NULL DEFAULT '',
			path text NOT NULL,
			sha256_before varchar(64) NOT NULL DEFAULT '',
			sha256_after char(64) NOT NULL,
			size bigint(20) unsigned NOT NULL DEFAULT 0,
			perms int(10) unsigned NOT NULL DEFAULT 0,
			existed tinyint(1) NOT NULL DEFAULT 1,
			stored_name varchar(80) NOT NULL DEFAULT '',
			status varchar(20) NOT NULL DEFAULT 'applied',
			user_id bigint(20) unsigned NOT NULL DEFAULT 0,
			created_at datetime NOT NULL,
			changed_at datetime NULL,
			note text NULL,
			PRIMARY KEY  (id),
			KEY kind (kind),
			KEY status (status)
		) {$charset};";

		// Known vulnerabilities (OSV.dev WordPress data); one row per affected version range.
		$sql[] = "CREATE TABLE {$vulns} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			gen int(10) unsigned NOT NULL DEFAULT 0,
			vuln_id varchar(40) NOT NULL,
			type varchar(10) NOT NULL,
			slug varchar(191) NOT NULL,
			introduced varchar(40) NOT NULL DEFAULT '',
			fixed varchar(40) NOT NULL DEFAULT '',
			last_affected varchar(40) NOT NULL DEFAULT '',
			cvss decimal(3,1) DEFAULT NULL,
			title varchar(255) NOT NULL DEFAULT '',
			published varchar(30) NOT NULL DEFAULT '',
			PRIMARY KEY  (id),
			KEY type_slug (type,slug,gen),
			KEY vuln_id (vuln_id)
		) {$charset};";

		foreach ( $sql as $statement ) {
			dbDelta( $statement );
		}
		update_option( self::DB_VERSION_OPTION, self::DB_VERSION, false );
	}

	/**
	 * Drop every plugin table. Only called from uninstall when the user opted in.
	 */
	public static function drop_all(): void {
		global $wpdb;
		foreach ( self::TABLES as $name ) {
			$table = self::table( $name );
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.SchemaChange,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- table name is built from a constant list.
			$wpdb->query( "DROP TABLE IF EXISTS {$table}" );
		}
		delete_option( self::DB_VERSION_OPTION );
	}
}
