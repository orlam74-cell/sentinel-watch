<?php
/**
 * Compressed copies of critical text files, used for diffs. Secrets are removed before storing.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Storage;

use NalO\SentinelWatch\Core\Redactor;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- custom tables.

/**
 * Access to the sntw_file_contents table.
 */
final class Contents_Repo {

	public const MAX_BYTES = 524288;

	/**
	 * Store a version unless the same hash is already stored for this file.
	 *
	 * @param int    $file_id File id.
	 * @param string $sha256  Hash of the original content.
	 * @param string $content Original content.
	 */
	public static function store( int $file_id, string $sha256, string $content ): void {
		global $wpdb;
		if ( strlen( $content ) > self::MAX_BYTES ) {
			return;
		}
		$table  = esc_sql( Schema::table( 'file_contents' ) );
		$exists = $wpdb->get_var( $wpdb->prepare( "SELECT id FROM {$table} WHERE file_id = %d AND sha256 = %s LIMIT 1", $file_id, $sha256 ) );
		if ( $exists ) {
			return;
		}
		$clean      = Redactor::redact( $content );
		$compressed = gzcompress( $clean, 6 );
		if ( false === $compressed ) {
			return;
		}
		$wpdb->insert(
			$table,
			array(
				'file_id'     => $file_id,
				'sha256'      => $sha256,
				'content'     => $compressed,
				'size'        => strlen( $content ),
				'redacted'    => $clean !== $content ? 1 : 0,
				'captured_at' => current_time( 'mysql', true ),
			),
			array( '%d', '%s', '%s', '%d', '%d', '%s' )
		);
	}

	/**
	 * Get stored (redacted) content for a file version.
	 *
	 * @param int    $file_id File id.
	 * @param string $sha256  Hash.
	 */
	public static function get( int $file_id, string $sha256 ): ?string {
		global $wpdb;
		$table = esc_sql( Schema::table( 'file_contents' ) );
		$blob  = $wpdb->get_var( $wpdb->prepare( "SELECT content FROM {$table} WHERE file_id = %d AND sha256 = %s ORDER BY id DESC LIMIT 1", $file_id, $sha256 ) );
		if ( null === $blob ) {
			return null;
		}
		$text = gzuncompress( $blob );
		return false === $text ? null : $text;
	}

	/**
	 * Remove stored versions that no event references anymore, keeping the newest per file
	 * and the baseline version.
	 */
	public static function prune_unreferenced(): int {
		global $wpdb;
		$contents = esc_sql( Schema::table( 'file_contents' ) );
		$events   = esc_sql( Schema::table( 'file_events' ) );
		$files    = esc_sql( Schema::table( 'files' ) );
		return (int) $wpdb->query(
			"DELETE c FROM {$contents} c
			LEFT JOIN {$files} f ON f.id = c.file_id
			WHERE ( f.id IS NULL OR ( c.sha256 <> f.sha256 AND ( f.baseline_sha256 IS NULL OR c.sha256 <> f.baseline_sha256 ) ) )
			AND NOT EXISTS ( SELECT 1 FROM {$events} e WHERE e.file_id = c.file_id AND ( e.old_sha256 = c.sha256 OR e.new_sha256 = c.sha256 ) )"
		);
	}
}
