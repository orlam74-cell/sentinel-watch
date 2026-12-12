<?php
/**
 * Files repository: one row per known file with its current state and baseline hash.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Storage;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- custom tables; placeholders are generated to match the values.

/**
 * Access to the sntw_files table.
 */
final class Files_Repo {

	/**
	 * Hash of a relative path, used as unique key.
	 *
	 * @param string $path Relative path.
	 */
	public static function path_hash( string $path ): string {
		return hash( 'sha256', $path );
	}

	/**
	 * Existing rows for a set of paths, keyed by path.
	 *
	 * @param string[] $paths Relative paths.
	 * @return array<string,object>
	 */
	public static function get_many( array $paths ): array {
		global $wpdb;
		if ( ! $paths ) {
			return array();
		}
		$table  = esc_sql( Schema::table( 'files' ) );
		$hashes = array_map( array( self::class, 'path_hash' ), $paths );
		$out    = array();
		foreach ( array_chunk( $hashes, 500 ) as $chunk ) {
			$placeholders = implode( ',', array_fill( 0, count( $chunk ), '%s' ) );
			$rows         = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} WHERE path_hash IN ({$placeholders})", $chunk ) );
			foreach ( (array) $rows as $row ) {
				$out[ $row->path ] = $row;
			}
		}
		return $out;
	}

	/**
	 * One row by path.
	 *
	 * @param string $path Relative path.
	 */
	public static function get_by_path( string $path ): ?object {
		global $wpdb;
		$table = esc_sql( Schema::table( 'files' ) );
		$row   = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE path_hash = %s", self::path_hash( $path ) ) );
		return $row ? $row : null;
	}

	/**
	 * One row by id.
	 *
	 * @param int $id File id.
	 */
	public static function get( int $id ): ?object {
		global $wpdb;
		$table = esc_sql( Schema::table( 'files' ) );
		$row   = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE id = %d", $id ) );
		return $row ? $row : null;
	}

	/**
	 * Insert a new file row.
	 *
	 * @param array<string,mixed> $data Columns.
	 */
	public static function insert( array $data ): int {
		global $wpdb;
		$data['path_hash'] = self::path_hash( $data['path'] );
		$wpdb->insert( Schema::table( 'files' ), $data );
		return (int) $wpdb->insert_id;
	}

	/**
	 * Update a file row.
	 *
	 * @param int                 $id   File id.
	 * @param array<string,mixed> $data Columns.
	 */
	public static function update( int $id, array $data ): void {
		global $wpdb;
		$wpdb->update( Schema::table( 'files' ), $data, array( 'id' => $id ) );
	}

	/**
	 * Mark rows as seen in this scan without other changes (bulk).
	 *
	 * @param int[]  $ids     File ids.
	 * @param int    $scan_id Scan id.
	 * @param string $now     MySQL datetime.
	 */
	public static function touch_many( array $ids, int $scan_id, string $now ): void {
		global $wpdb;
		if ( ! $ids ) {
			return;
		}
		$table = esc_sql( Schema::table( 'files' ) );
		foreach ( array_chunk( array_map( 'intval', $ids ), 500 ) as $chunk ) {
			$in = implode( ',', $chunk );
			// phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter -- WHERE parts use placeholders; ORDER BY comes from a whitelist; IN lists are cast to int.
			$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET last_scan_id = %d, last_seen = %s WHERE id IN ({$in})", $scan_id, $now ) );
		}
	}

	/**
	 * Files seen in this scan that still need content analysis, after a cursor.
	 *
	 * @param int    $scan_id  Scan id.
	 * @param string $ruleset  Ruleset version.
	 * @param int    $after_id Cursor.
	 * @param int    $limit    Max rows.
	 * @return array<int,object>
	 */
	public static function needing_analysis( int $scan_id, string $ruleset, int $after_id, int $limit ): array {
		global $wpdb;
		$table = esc_sql( Schema::table( 'files' ) );
		return (array) $wpdb->get_results(
			$wpdb->prepare(
				"SELECT * FROM {$table}
				WHERE last_scan_id = %d AND deleted_at IS NULL AND id > %d
				AND ( analyzed_sha256 IS NULL OR analyzed_sha256 <> sha256 OR analyzed_ruleset IS NULL OR analyzed_ruleset <> %s )
				ORDER BY id ASC LIMIT %d",
				$scan_id,
				$after_id,
				$ruleset,
				$limit
			)
		);
	}

	/**
	 * Files not seen in this scan and not yet marked deleted, after a cursor.
	 *
	 * @param int $scan_id  Scan id.
	 * @param int $after_id Cursor.
	 * @param int $limit    Max rows.
	 * @return array<int,object>
	 */
	public static function not_seen( int $scan_id, int $after_id, int $limit ): array {
		global $wpdb;
		$table = esc_sql( Schema::table( 'files' ) );
		return (array) $wpdb->get_results(
			$wpdb->prepare(
				"SELECT * FROM {$table} WHERE last_scan_id < %d AND deleted_at IS NULL AND id > %d ORDER BY id ASC LIMIT %d",
				$scan_id,
				$after_id,
				$limit
			)
		);
	}

	/**
	 * Set the baseline hash of every live file to its current hash.
	 */
	public static function lock_baseline(): int {
		global $wpdb;
		$table = esc_sql( Schema::table( 'files' ) );
		$wpdb->query( "UPDATE {$table} SET baseline_sha256 = NULL WHERE deleted_at IS NOT NULL" );
		return (int) $wpdb->query( "UPDATE {$table} SET baseline_sha256 = sha256 WHERE deleted_at IS NULL AND sha256 <> ''" );
	}

	/**
	 * Count of live files.
	 */
	public static function count_live(): int {
		global $wpdb;
		$table = esc_sql( Schema::table( 'files' ) );
		return (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table} WHERE deleted_at IS NULL" );
	}

	/**
	 * Count files whose hash differs from the baseline.
	 */
	public static function count_changed_since_baseline(): int {
		global $wpdb;
		$table = esc_sql( Schema::table( 'files' ) );
		return (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table} WHERE ( deleted_at IS NULL AND ( baseline_sha256 IS NULL OR baseline_sha256 <> sha256 ) ) OR ( deleted_at IS NOT NULL AND baseline_sha256 IS NOT NULL )" );
	}

	/**
	 * Live file paths under a directory prefix with their hashes.
	 *
	 * @param string $dir Relative directory path.
	 * @return array<string,string> path => sha256
	 */
	public static function hashes_under( string $dir ): array {
		global $wpdb;
		$table = esc_sql( Schema::table( 'files' ) );
		$like  = $wpdb->esc_like( rtrim( $dir, '/' ) . '/' ) . '%';
		$rows  = $wpdb->get_results( $wpdb->prepare( "SELECT path, sha256 FROM {$table} WHERE deleted_at IS NULL AND path LIKE %s", $like ) );
		$out   = array();
		foreach ( (array) $rows as $row ) {
			$out[ $row->path ] = $row->sha256;
		}
		return $out;
	}

	/**
	 * Paths under a folder with a given checksum status (for example 'extra': not in the official version).
	 *
	 * @param string $dir    Relative folder.
	 * @param string $status Checksum status.
	 * @return string[]
	 */
	public static function paths_with_checksum_under( string $dir, string $status ): array {
		global $wpdb;
		$table = esc_sql( Schema::table( 'files' ) );
		$like  = $wpdb->esc_like( rtrim( $dir, '/' ) . '/' ) . '%';
		return array_map( 'strval', (array) $wpdb->get_col( $wpdb->prepare( "SELECT path FROM {$table} WHERE deleted_at IS NULL AND checksum_status = %s AND path LIKE %s ORDER BY path", $status, $like ) ) );
	}
}
