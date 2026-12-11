<?php
/**
 * File change events per scan.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Storage;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,WordPress.DB.PreparedSQL.NotPrepared -- custom tables; WHERE built from fixed parts with placeholders.

/**
 * Access to the sntw_file_events table.
 */
final class Events_Repo {

	public const ADDED    = 'added';
	public const MODIFIED = 'modified';
	public const DELETED  = 'deleted';
	public const UPDATED  = 'updated';

	/**
	 * Record an event.
	 *
	 * @param int                 $scan_id Scan id.
	 * @param int                 $file_id File id.
	 * @param string              $path    Relative path.
	 * @param string              $event   Event type.
	 * @param array<string,mixed> $data    Old/new hash and size.
	 */
	public static function add( int $scan_id, int $file_id, string $path, string $event, array $data = array() ): void {
		global $wpdb;
		$wpdb->insert(
			Schema::table( 'file_events' ),
			array(
				'scan_id'    => $scan_id,
				'file_id'    => $file_id,
				'path'       => $path,
				'event'      => $event,
				'old_sha256' => $data['old_sha256'] ?? null,
				'new_sha256' => $data['new_sha256'] ?? null,
				'old_size'   => $data['old_size'] ?? null,
				'new_size'   => $data['new_size'] ?? null,
				'created_at' => current_time( 'mysql', true ),
			)
		);
	}

	/**
	 * Query events with filters, newest first.
	 *
	 * @param array<string,mixed> $args scan_id, event, search, limit, offset.
	 * @return array{rows:array<int,object>,total:int}
	 */
	public static function query( array $args ): array {
		global $wpdb;
		$table  = esc_sql( Schema::table( 'file_events' ) );
		$where  = array( '1=1' );
		$params = array();
		if ( ! empty( $args['scan_id'] ) ) {
			$where[]  = 'scan_id = %d';
			$params[] = (int) $args['scan_id'];
		}
		if ( ! empty( $args['file_id'] ) ) {
			$where[]  = 'file_id = %d';
			$params[] = (int) $args['file_id'];
		}
		if ( ! empty( $args['event'] ) ) {
			$where[]  = 'event = %s';
			$params[] = (string) $args['event'];
		}
		if ( ! empty( $args['search'] ) ) {
			$where[]  = 'path LIKE %s';
			$params[] = '%' . $wpdb->esc_like( (string) $args['search'] ) . '%';
		}
		$where_sql = implode( ' AND ', $where );
		$limit     = max( 1, (int) ( $args['limit'] ?? 50 ) );
		$offset    = max( 0, (int) ( $args['offset'] ?? 0 ) );

		$count_sql = "SELECT COUNT(*) FROM {$table} WHERE {$where_sql}";
		// phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter -- table names come from a fixed list; WHERE parts use placeholders; IN lists are cast to int.
		$total = (int) ( $params ? $wpdb->get_var( $wpdb->prepare( $count_sql, $params ) ) : $wpdb->get_var( $count_sql ) );

		// phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter -- table names come from a fixed list; WHERE parts use placeholders; IN lists are cast to int.
		$sql = "SELECT * FROM {$table} WHERE {$where_sql} ORDER BY id DESC LIMIT %d OFFSET %d";
		// phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter -- WHERE parts use placeholders; ORDER BY comes from a whitelist; IN lists are cast to int.
		$rows = $wpdb->get_results( $wpdb->prepare( $sql, array_merge( $params, array( $limit, $offset ) ) ) );
		return array(
			'rows'  => (array) $rows,
			'total' => $total,
		);
	}

	/**
	 * One event.
	 *
	 * @param int $id Event id.
	 */
	public static function get( int $id ): ?object {
		global $wpdb;
		$table = esc_sql( Schema::table( 'file_events' ) );
		$row   = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE id = %d", $id ) );
		return $row ? $row : null;
	}

	/**
	 * Count events of a scan by type.
	 *
	 * @param int $scan_id Scan id.
	 * @return array<string,int>
	 */
	public static function counts_for_scan( int $scan_id ): array {
		global $wpdb;
		$table = esc_sql( Schema::table( 'file_events' ) );
		$rows  = $wpdb->get_results( $wpdb->prepare( "SELECT event, COUNT(*) AS n FROM {$table} WHERE scan_id = %d GROUP BY event", $scan_id ) );
		$out   = array();
		foreach ( (array) $rows as $row ) {
			$out[ $row->event ] = (int) $row->n;
		}
		return $out;
	}

	/**
	 * Delete events of the given scans.
	 *
	 * @param int[] $scan_ids Scan ids.
	 */
	public static function delete_for_scans( array $scan_ids ): void {
		global $wpdb;
		if ( ! $scan_ids ) {
			return;
		}
		$table = esc_sql( Schema::table( 'file_events' ) );
		$in    = implode( ',', array_map( 'intval', $scan_ids ) );
		$wpdb->query( "DELETE FROM {$table} WHERE scan_id IN ({$in})" );
	}
}
