<?php
/**
 * Findings repository. Evidence is never overwritten; status changes are separate columns
 * plus an audit log entry.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Storage;

use NalO\SentinelWatch\Core\Finding;
use NalO\SentinelWatch\Core\Redactor;
use NalO\SentinelWatch\Core\Severity;
use NalO\SentinelWatch\Detection\Rules;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,WordPress.DB.PreparedSQL.NotPrepared -- custom tables; dynamic WHERE built from whitelisted parts with placeholders.

/**
 * Access to the sntw_findings table.
 */
final class Findings_Repo {

	public const STATUS_OPEN        = 'open';
	public const STATUS_TRUSTED     = 'trusted';
	public const STATUS_IGNORED     = 'ignored';
	public const STATUS_RESOLVED    = 'resolved';
	public const STATUS_QUARANTINED = 'quarantined';

	public const EVIDENCE_MAX = 2000;

	/**
	 * Statuses that count as open (need attention).
	 *
	 * @return string[]
	 */
	public static function statuses(): array {
		return array( self::STATUS_OPEN, self::STATUS_TRUSTED, self::STATUS_IGNORED, self::STATUS_RESOLVED, self::STATUS_QUARANTINED );
	}

	/**
	 * Insert a finding or refresh the existing one with the same fingerprint.
	 *
	 * @param Finding $finding Finding.
	 * @param int     $scan_id Scan id.
	 * @return array{id:int,new:bool}
	 */
	public static function upsert( Finding $finding, int $scan_id ): array {
		global $wpdb;
		$table       = esc_sql( Schema::table( 'findings' ) );
		$fingerprint = $finding->fingerprint();
		$now         = current_time( 'mysql', true );

		$existing = $wpdb->get_row( $wpdb->prepare( "SELECT id, status, resolved_scan_id FROM {$table} WHERE fingerprint = %s", $fingerprint ) );
		if ( $existing ) {
			$data = array(
				'last_scan_id'     => $scan_id,
				'resolved_scan_id' => null,
				'updated_at'       => $now,
				'severity'         => $finding->severity,
				'line'             => $finding->line,
				'context'          => $finding->context ? wp_json_encode( $finding->context ) : null,
			);
			// A finding that was resolved, or whose file was quarantined, is reported again: review it again.
			if ( in_array( $existing->status, array( self::STATUS_RESOLVED, self::STATUS_QUARANTINED ), true ) ) {
				$data['status'] = self::STATUS_OPEN;
			}
			$wpdb->update( $table, $data, array( 'id' => (int) $existing->id ) );
			return array(
				'id'  => (int) $existing->id,
				'new' => false,
			);
		}

		$kind     = '' !== $finding->kind ? $finding->kind : Rules::kind( $finding->rule_id );
		$evidence = Redactor::redact( $finding->evidence );
		if ( strlen( $evidence ) > self::EVIDENCE_MAX ) {
			$evidence = substr( $evidence, 0, self::EVIDENCE_MAX ) . ' …';
		}
		$status = self::STATUS_OPEN;
		$reason = null;
		$trust  = Trust_Repo::match( $finding->path, $finding->file_sha256 );
		if ( $trust && Severity::INFO !== $finding->severity ) {
			$status = $trust->decision;
			$reason = __( 'Applied from an earlier review decision for this file content.', 'sentinel-watch' );
		}

		$wpdb->insert(
			$table,
			array(
				'fingerprint'       => $fingerprint,
				'module'            => $finding->module,
				'rule_id'           => $finding->rule_id,
				'severity'          => $finding->severity,
				'kind'              => $kind,
				'path_hash'         => Files_Repo::path_hash( $finding->path ),
				'path'              => $finding->path,
				'line'              => $finding->line,
				'evidence'          => $evidence,
				'context'           => $finding->context ? wp_json_encode( $finding->context ) : null,
				'file_sha256'       => $finding->file_sha256,
				'status'            => $status,
				'status_reason'     => $reason,
				'status_changed_at' => $reason ? $now : null,
				'first_scan_id'     => $scan_id,
				'last_scan_id'      => $scan_id,
				'created_at'        => $now,
				'updated_at'        => $now,
			)
		);
		return array(
			'id'  => (int) $wpdb->insert_id,
			'new' => true,
		);
	}

	/**
	 * Mark findings of a module for a path as resolved when they were not reported again in this scan.
	 *
	 * @param string $path    Relative path; empty string for all paths of the module.
	 * @param string $module  Module id.
	 * @param int    $scan_id Scan id.
	 */
	public static function resolve_missing( string $path, string $module, int $scan_id ): void {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		if ( '' === $path ) {
			$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET resolved_scan_id = %d, status = IF(status = 'open', 'resolved', status) WHERE module = %s AND resolved_scan_id IS NULL AND last_scan_id < %d", $scan_id, $module, $scan_id ) );
			return;
		}
		$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET resolved_scan_id = %d, status = IF(status = 'open', 'resolved', status) WHERE path_hash = %s AND module = %s AND resolved_scan_id IS NULL AND last_scan_id < %d", $scan_id, Files_Repo::path_hash( $path ), $module, $scan_id ) );
	}

	/**
	 * Path hashes that currently have unresolved findings, grouped by module.
	 *
	 * @return array<string,array<string,bool>> module => [path_hash => true]
	 */
	public static function unresolved_index(): array {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		$rows  = $wpdb->get_results( "SELECT DISTINCT module, path_hash FROM {$table} WHERE resolved_scan_id IS NULL" );
		$out   = array();
		foreach ( (array) $rows as $row ) {
			$out[ $row->module ][ $row->path_hash ] = true;
		}
		return $out;
	}

	/**
	 * Keep findings of files that were not re-analyzed alive (last_scan_id) for one module set.
	 *
	 * @param int      $scan_id Scan id.
	 * @param string[] $modules Content modules.
	 */
	public static function carry_forward( int $scan_id, array $modules ): void {
		global $wpdb;
		if ( ! $modules ) {
			return;
		}
		$table        = esc_sql( Schema::table( 'findings' ) );
		$files        = esc_sql( Schema::table( 'files' ) );
		$placeholders = implode( ',', array_fill( 0, count( $modules ), '%s' ) );
		$params       = array_merge( array( $scan_id ), $modules, array( $scan_id ) );
		$wpdb->query(
			// phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- placeholders built above.
			$wpdb->prepare(
				"UPDATE {$table} fi JOIN {$files} f ON f.path_hash = fi.path_hash
				SET fi.last_scan_id = %d
				WHERE fi.module IN ({$placeholders}) AND fi.resolved_scan_id IS NULL AND f.deleted_at IS NULL
				AND f.sha256 = fi.file_sha256 AND f.last_scan_id = %d",
				$params
			)
		);
	}

	/**
	 * Get one finding.
	 *
	 * @param int $id Finding id.
	 */
	public static function get( int $id ): ?object {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		$row   = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE id = %d", $id ) );
		return $row ? $row : null;
	}

	/**
	 * Change status of findings.
	 *
	 * @param int[]  $ids    Finding ids.
	 * @param string $status New status (open, trusted, ignored).
	 * @param string $reason Optional reason.
	 * @return object[] Updated rows.
	 */
	public static function set_status( array $ids, string $status, string $reason = '' ): array {
		global $wpdb;
		if ( ! in_array( $status, array( self::STATUS_OPEN, self::STATUS_TRUSTED, self::STATUS_IGNORED ), true ) ) {
			return array();
		}
		$table   = esc_sql( Schema::table( 'findings' ) );
		$now     = current_time( 'mysql', true );
		$updated = array();
		foreach ( array_unique( array_map( 'intval', $ids ) ) as $id ) {
			$row = self::get( $id );
			if ( ! $row ) {
				continue;
			}
			$new_status = $status;
			// "Reassess" on a finding that is no longer detected keeps it resolved (or in quarantine).
			if ( self::STATUS_OPEN === $status && null !== $row->resolved_scan_id ) {
				$new_status = self::STATUS_QUARANTINED === $row->status ? self::STATUS_QUARANTINED : self::STATUS_RESOLVED;
			}
			$wpdb->update(
				$table,
				array(
					'status'            => $new_status,
					'status_reason'     => $reason,
					'status_user_id'    => get_current_user_id(),
					'status_changed_at' => $now,
					'updated_at'        => $now,
				),
				array( 'id' => $id )
			);
			Audit_Log::add(
				'finding_' . $status,
				'finding',
				(string) $id,
				$reason,
				array(
					'rule'        => $row->rule_id,
					'path'        => $row->path,
					'file_sha256' => $row->file_sha256,
					'old_status'  => $row->status,
				)
			);
			$row->status = $new_status;
			$updated[]   = $row;
		}
		return $updated;
	}

	/**
	 * Open (unreviewed, unresolved) finding ids under a path (file or directory).
	 *
	 * @param string $path Relative path.
	 * @param bool   $dir  Treat as directory prefix.
	 * @return int[]
	 */
	public static function ids_under( string $path, bool $dir ): array {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		if ( $dir ) {
			$like = $wpdb->esc_like( rtrim( $path, '/' ) . '/' ) . '%';
			return array_map( 'intval', (array) $wpdb->get_col( $wpdb->prepare( "SELECT id FROM {$table} WHERE resolved_scan_id IS NULL AND path LIKE %s", $like ) ) );
		}
		return array_map( 'intval', (array) $wpdb->get_col( $wpdb->prepare( "SELECT id FROM {$table} WHERE resolved_scan_id IS NULL AND path_hash = %s", Files_Repo::path_hash( $path ) ) ) );
	}

	/**
	 * Close the unresolved findings of a file that an administrator removed (quarantine).
	 *
	 * @param string $path   Relative path.
	 * @param string $reason Reason shown in the review log.
	 */
	public static function close_for_path( string $path, string $reason ): void {
		global $wpdb;
		$table   = esc_sql( Schema::table( 'findings' ) );
		$scan_id = (int) get_option( 'sntw_last_scan_id', 0 );
		$now     = current_time( 'mysql', true );
		$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET resolved_scan_id = %d, status = %s, status_reason = %s, status_user_id = %d, status_changed_at = %s, updated_at = %s WHERE path_hash = %s AND resolved_scan_id IS NULL", max( 1, $scan_id ), self::STATUS_QUARANTINED, $reason, get_current_user_id(), $now, $now, Files_Repo::path_hash( $path ) ) );
	}

	/**
	 * Resolve the open findings of one module for one path right away (for example after an update
	 * made a known vulnerability go away), without waiting for the next scan.
	 *
	 * @param string $module Module id.
	 * @param string $path   Relative path.
	 * @param string $reason Reason shown in the review log.
	 */
	public static function resolve_open_for( string $module, string $path, string $reason ): int {
		global $wpdb;
		$table   = esc_sql( Schema::table( 'findings' ) );
		$scan_id = max( 1, (int) get_option( 'sntw_last_scan_id', 0 ) );
		$now     = current_time( 'mysql', true );
		return (int) $wpdb->query( $wpdb->prepare( "UPDATE {$table} SET resolved_scan_id = %d, status = %s, status_reason = %s, status_changed_at = %s, updated_at = %s WHERE module = %s AND path_hash = %s AND resolved_scan_id IS NULL AND status = %s", $scan_id, self::STATUS_RESOLVED, $reason, $now, $now, $module, Files_Repo::path_hash( $path ), self::STATUS_OPEN ) );
	}

	/**
	 * Give findings that an older version closed as resolved for a quarantined file the status "quarantined".
	 *
	 * @param int[] $ids Finding ids.
	 */
	public static function mark_quarantined( array $ids ): void {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		foreach ( array_unique( array_map( 'intval', $ids ) ) as $id ) {
			$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET status = %s WHERE id = %d AND status = %s AND resolved_scan_id IS NOT NULL", self::STATUS_QUARANTINED, $id, self::STATUS_RESOLVED ) );
		}
	}

	/**
	 * Mark findings of a quarantine copy that was deleted permanently as resolved.
	 *
	 * @param int[]  $ids    Finding ids.
	 * @param string $reason Reason.
	 */
	public static function resolve_quarantined( array $ids, string $reason ): void {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		$now   = current_time( 'mysql', true );
		foreach ( array_unique( array_map( 'intval', $ids ) ) as $id ) {
			$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET status = %s, status_reason = %s, status_user_id = %d, status_changed_at = %s, updated_at = %s WHERE id = %d AND status = %s", self::STATUS_RESOLVED, $reason, get_current_user_id(), $now, $now, $id, self::STATUS_QUARANTINED ) );
		}
	}

	/**
	 * Open findings again after a file came back from quarantine.
	 *
	 * @param int[]  $ids    Finding ids.
	 * @param string $reason Reason.
	 */
	public static function reopen( array $ids, string $reason ): void {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		$now   = current_time( 'mysql', true );
		foreach ( array_unique( array_map( 'intval', $ids ) ) as $id ) {
			$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET resolved_scan_id = NULL, status = %s, status_reason = %s, status_user_id = %d, status_changed_at = %s, updated_at = %s WHERE id = %d", self::STATUS_OPEN, $reason, get_current_user_id(), $now, $now, $id ) );
		}
	}

	/**
	 * Number of findings per status view (active, quarantined, trusted, ignored, resolved).
	 *
	 * @return array<string,int>
	 */
	public static function status_view_counts(): array {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		$rows  = $wpdb->get_results( "SELECT CASE WHEN status = 'open' AND resolved_scan_id IS NULL THEN 'active' WHEN status = 'open' THEN 'resolved' ELSE status END AS v, COUNT(*) AS n FROM {$table} GROUP BY v" );
		$out   = array(
			'active'                 => 0,
			self::STATUS_QUARANTINED => 0,
			self::STATUS_TRUSTED     => 0,
			self::STATUS_IGNORED     => 0,
			self::STATUS_RESOLVED    => 0,
		);
		foreach ( (array) $rows as $row ) {
			if ( isset( $out[ $row->v ] ) ) {
				$out[ $row->v ] = (int) $row->n;
			}
		}
		return $out;
	}

	/**
	 * Count open findings per severity (status open, not resolved).
	 *
	 * @return array<string,int>
	 */
	public static function open_counts(): array {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		$rows  = $wpdb->get_results( "SELECT severity, COUNT(*) AS n FROM {$table} WHERE status = 'open' AND resolved_scan_id IS NULL GROUP BY severity" );
		$out   = array_fill_keys( Severity::all(), 0 );
		foreach ( (array) $rows as $row ) {
			$out[ $row->severity ] = (int) $row->n;
		}
		return $out;
	}

	/**
	 * Open findings per severity for the Security Score. Findings inside another WordPress
	 * installation (a staging copy) are not counted one by one: that copy's own finding
	 * stands for all of them.
	 *
	 * @return array<string,int>
	 */
	public static function score_counts(): array {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		$where = "status = 'open' AND resolved_scan_id IS NULL";
		foreach ( \NalO\SentinelWatch\Core\Paths::nested_installs() as $dir ) {
			$where .= $wpdb->prepare( ' AND path NOT LIKE %s', $wpdb->esc_like( $dir . '/' ) . '%' );
		}
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- own table, parts prepared above.
		$rows = $wpdb->get_results( "SELECT severity, COUNT(*) AS n FROM {$table} WHERE {$where} GROUP BY severity" );
		$out  = array_fill_keys( Severity::all(), 0 );
		foreach ( (array) $rows as $row ) {
			$out[ $row->severity ] = (int) $row->n;
		}
		return $out;
	}

	/**
	 * Number of open findings inside a folder.
	 *
	 * @param string $dir Relative directory.
	 */
	public static function open_count_under( string $dir ): int {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- own table.
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE status = 'open' AND resolved_scan_id IS NULL AND path LIKE %s", $wpdb->esc_like( $dir . '/' ) . '%' ) );
	}

	/**
	 * Count open findings per module and severity.
	 *
	 * @return array<string,array<string,int>>
	 */
	public static function open_counts_by_module(): array {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		$rows  = $wpdb->get_results( "SELECT module, severity, COUNT(*) AS n FROM {$table} WHERE status = 'open' AND resolved_scan_id IS NULL GROUP BY module, severity" );
		$out   = array();
		foreach ( (array) $rows as $row ) {
			$out[ $row->module ][ $row->severity ] = (int) $row->n;
		}
		return $out;
	}

	/**
	 * New open critical findings first seen in a scan.
	 *
	 * @param int $scan_id Scan id.
	 * @return array<int,object>
	 */
	public static function new_critical( int $scan_id ): array {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT id, module, rule_id, path FROM {$table} WHERE first_scan_id = %d AND severity = 'critical' AND status = 'open' AND module <> 'vulns'", $scan_id ) );
	}

	/**
	 * Count findings first seen in a scan.
	 *
	 * @param int $scan_id Scan id.
	 */
	public static function count_new( int $scan_id ): int {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE first_scan_id = %d", $scan_id ) );
	}

	/**
	 * Filtered list.
	 *
	 * @param array<string,mixed> $args severity, status, module, type (file extension), date_from, date_to, search, orderby, order, limit, offset.
	 * @return array{rows:array<int,object>,total:int}
	 */
	public static function query( array $args ): array {
		global $wpdb;
		$table                      = esc_sql( Schema::table( 'findings' ) );
		$scans                      = esc_sql( Schema::table( 'scans' ) );
		list( $where_sql, $params ) = self::build_where( $args );

		$orderby_map = array(
			'severity' => "FIELD(f.severity,'critical','high','medium','low','info')",
			'date'     => 'f.created_at',
			'path'     => 'f.path',
			'module'   => 'f.module',
			'status'   => 'f.status',
		);
		$orderby     = $orderby_map[ $args['orderby'] ?? 'severity' ] ?? $orderby_map['severity'];
		$order       = ( isset( $args['order'] ) && 'desc' === strtolower( (string) $args['order'] ) ) ? 'DESC' : 'ASC';
		if ( 'f.created_at' === $orderby && ! isset( $args['order'] ) ) {
			$order = 'DESC';
		}
		$limit  = max( 1, (int) ( $args['limit'] ?? 50 ) );
		$offset = max( 0, (int) ( $args['offset'] ?? 0 ) );

		$count_sql = "SELECT COUNT(*) FROM {$table} f WHERE {$where_sql}";
		// phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter -- table names come from a fixed list; WHERE parts use placeholders; IN lists are cast to int.
		$total = (int) ( $params ? $wpdb->get_var( $wpdb->prepare( $count_sql, $params ) ) : $wpdb->get_var( $count_sql ) );

		// phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter -- table names come from a fixed list; WHERE parts use placeholders; IN lists are cast to int.
		$sql = "SELECT f.*, s.started_at AS scan_started_at FROM {$table} f LEFT JOIN {$scans} s ON s.id = f.first_scan_id WHERE {$where_sql} ORDER BY {$orderby} {$order}, f.id DESC LIMIT %d OFFSET %d";
		// phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter -- WHERE parts use placeholders; ORDER BY comes from a whitelist; IN lists are cast to int.
		$rows = $wpdb->get_results( $wpdb->prepare( $sql, array_merge( $params, array( $limit, $offset ) ) ) );
		return array(
			'rows'  => (array) $rows,
			'total' => $total,
		);
	}

	/**
	 * Ids of all findings that match the filters (for "select all matching").
	 *
	 * @param array<string,mixed> $args Filters.
	 * @param int                 $max  Upper limit.
	 * @return int[]
	 */
	public static function ids_matching( array $args, int $max = 5000 ): array {
		global $wpdb;
		$table                      = esc_sql( Schema::table( 'findings' ) );
		list( $where_sql, $params ) = self::build_where( $args );
		$params[]                   = $max;
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- WHERE parts use placeholders.
		return array_map( 'intval', (array) $wpdb->get_col( $wpdb->prepare( "SELECT f.id FROM {$table} f WHERE {$where_sql} ORDER BY f.id LIMIT %d", $params ) ) );
	}

	/**
	 * Distinct paths of unresolved findings.
	 *
	 * @return string[]
	 */
	public static function open_paths(): array {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- fixed table name.
		return (array) $wpdb->get_col( "SELECT DISTINCT path FROM {$table} WHERE resolved_scan_id IS NULL AND path NOT LIKE '/%'" );
	}

	/**
	 * Unresolved findings inside plugin, theme and must-use folders (for the component report).
	 *
	 * @return object[]
	 */
	public static function open_rows_for_components(): array {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		return (array) $wpdb->get_results( "SELECT id, module, rule_id, severity, kind, path, status FROM {$table} WHERE resolved_scan_id IS NULL AND status = 'open' AND path LIKE '%/%' AND path NOT LIKE '/%'" );
	}

	/**
	 * Paths under a folder that have an unresolved finding of one rule.
	 *
	 * @param string $prefix Folder (relative).
	 * @param string $rule   Rule id.
	 * @return string[]
	 */
	public static function paths_with_rule_under( string $prefix, string $rule ): array {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		$like  = $wpdb->esc_like( rtrim( $prefix, '/' ) . '/' ) . '%';
		return array_map( 'strval', (array) $wpdb->get_col( $wpdb->prepare( "SELECT DISTINCT path FROM {$table} WHERE resolved_scan_id IS NULL AND status = 'open' AND rule_id = %s AND path LIKE %s", $rule, $like ) ) );
	}

	/**
	 * Paths under a folder that have any unresolved open finding.
	 *
	 * @param string $prefix Folder (relative).
	 * @return string[]
	 */
	public static function open_paths_under( string $prefix ): array {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		$like  = $wpdb->esc_like( rtrim( $prefix, '/' ) . '/' ) . '%';
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- own table.
		return array_map( 'strval', (array) $wpdb->get_col( $wpdb->prepare( "SELECT DISTINCT path FROM {$table} WHERE resolved_scan_id IS NULL AND status = 'open' AND path LIKE %s ORDER BY path LIMIT 5000", $like ) ) );
	}

	/**
	 * Build a WHERE clause from filters.
	 *
	 * @param array<string,mixed> $args Filters.
	 * @return array{0:string,1:array<int,mixed>}
	 */
	public static function build_where( array $args ): array {
		global $wpdb;
		$where  = array( '1=1' );
		$params = array();

		$severity = isset( $args['severity'] ) ? (string) $args['severity'] : '';
		if ( in_array( $severity, Severity::all(), true ) ) {
			$where[]  = 'f.severity = %s';
			$params[] = $severity;
		}

		$status = isset( $args['status'] ) ? (string) $args['status'] : 'active';
		if ( 'active' === $status ) {
			$where[] = "f.resolved_scan_id IS NULL AND f.status = 'open'";
		} elseif ( 'all' === $status || '' === $status ) {
			$where[] = '1=1';
		} elseif ( self::STATUS_RESOLVED === $status ) {
			// Open findings that were not reported again are shown as resolved too.
			$where[] = "(f.status = 'resolved' OR (f.status = 'open' AND f.resolved_scan_id IS NOT NULL))";
		} elseif ( in_array( $status, self::statuses(), true ) ) {
			$where[]  = 'f.status = %s';
			$params[] = $status;
		}

		if ( ! empty( $args['module'] ) ) {
			$where[]  = 'f.module = %s';
			$params[] = sanitize_key( (string) $args['module'] );
		}
		if ( ! empty( $args['type'] ) ) {
			$type = strtolower( preg_replace( '/[^a-zA-Z0-9]/', '', (string) $args['type'] ) );
			if ( 'endpoint' === $type ) {
				$where[] = "f.path LIKE '/%'";
			} elseif ( '' !== $type ) {
				$where[]  = 'f.path LIKE %s';
				$params[] = '%.' . $wpdb->esc_like( $type );
			}
		}
		if ( ! empty( $args['date_from'] ) && preg_match( '/^\d{4}-\d{2}-\d{2}$/', (string) $args['date_from'] ) ) {
			$where[]  = 'f.created_at >= %s';
			$params[] = $args['date_from'] . ' 00:00:00';
		}
		if ( ! empty( $args['date_to'] ) && preg_match( '/^\d{4}-\d{2}-\d{2}$/', (string) $args['date_to'] ) ) {
			$where[]  = 'f.created_at <= %s';
			$params[] = $args['date_to'] . ' 23:59:59';
		}
		if ( ! empty( $args['install'] ) ) {
			$nested = \NalO\SentinelWatch\Core\Paths::nested_installs();
			if ( 'main' === $args['install'] ) {
				foreach ( $nested as $dir ) {
					$where[]  = 'f.path NOT LIKE %s';
					$params[] = $wpdb->esc_like( $dir ) . '/%';
				}
			} elseif ( in_array( (string) $args['install'], $nested, true ) ) {
				$where[]  = '( f.path = %s OR f.path LIKE %s )';
				$params[] = (string) $args['install'];
				$params[] = $wpdb->esc_like( (string) $args['install'] ) . '/%';
			}
		}
		if ( ! empty( $args['search'] ) ) {
			$where[]  = 'f.path LIKE %s';
			$params[] = '%' . $wpdb->esc_like( (string) $args['search'] ) . '%';
		}
		if ( ! empty( $args['prefixes'] ) && is_array( $args['prefixes'] ) ) {
			$or = array();
			foreach ( $args['prefixes'] as $prefix ) {
				$or[]     = 'f.path LIKE %s';
				$params[] = $wpdb->esc_like( rtrim( (string) $prefix, '/' ) . '/' ) . '%';
			}
			$where[] = '( ' . implode( ' OR ', $or ) . ' )';
		}
		if ( ! empty( $args['ids'] ) && is_array( $args['ids'] ) ) {
			$ids     = array_map( 'intval', $args['ids'] );
			$where[] = 'f.id IN (' . implode( ',', $ids ) . ')';
		}
		return array( implode( ' AND ', $where ), $params );
	}

	/**
	 * Delete resolved findings whose resolving scan is older than a date.
	 *
	 * @param int $min_scan_id Oldest scan id that is kept.
	 */
	public static function prune_resolved_before( int $min_scan_id ): int {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		return (int) $wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE resolved_scan_id IS NOT NULL AND resolved_scan_id < %d", $min_scan_id ) );
	}
}
