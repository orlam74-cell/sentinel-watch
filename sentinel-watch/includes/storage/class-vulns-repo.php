<?php
/**
 * Local copy of the known-vulnerabilities data. Rows of a complete download share one
 * generation number; the active generation is switched only when a download is complete.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Storage;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- custom table.

/**
 * Access to the sntw_vulns table.
 */
final class Vulns_Repo {

	/**
	 * Insert rows in one statement per batch.
	 *
	 * @param int                              $gen  Generation.
	 * @param array<int,array<string,mixed>>   $rows Rows with vuln_id, type, slug, introduced, fixed, last_affected, cvss, title, published.
	 */
	public static function insert( int $gen, array $rows ): void {
		global $wpdb;
		if ( ! $rows ) {
			return;
		}
		$table = Schema::table( 'vulns' );
		foreach ( array_chunk( $rows, 200 ) as $chunk ) {
			$values = array();
			$args   = array();
			foreach ( $chunk as $r ) {
				$values[] = null === $r['cvss'] ? '(%d,%s,%s,%s,%s,%s,%s,NULL,%s,%s)' : '(%d,%s,%s,%s,%s,%s,%s,%f,%s,%s)';
				$args[]   = $gen;
				$args[]   = substr( (string) $r['vuln_id'], 0, 40 );
				$args[]   = (string) $r['type'];
				$args[]   = substr( (string) $r['slug'], 0, 191 );
				$args[]   = substr( (string) $r['introduced'], 0, 40 );
				$args[]   = substr( (string) $r['fixed'], 0, 40 );
				$args[]   = substr( (string) $r['last_affected'], 0, 40 );
				if ( null !== $r['cvss'] ) {
					$args[] = (float) $r['cvss'];
				}
				$args[] = mb_substr( (string) $r['title'], 0, 255 );
				$args[] = substr( (string) $r['published'], 0, 30 );
			}
			$sql = "INSERT INTO {$table} (gen, vuln_id, type, slug, introduced, fixed, last_affected, cvss, title, published) VALUES " . implode( ',', $values );
			$wpdb->query( $wpdb->prepare( $sql, $args ) ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- placeholders built above.
		}
	}

	/**
	 * Remove the rows of some vulnerabilities in one generation (before inserting their new version).
	 *
	 * @param int      $gen Generation.
	 * @param string[] $ids Vulnerability ids.
	 */
	public static function delete_ids( int $gen, array $ids ): void {
		global $wpdb;
		$table = Schema::table( 'vulns' );
		foreach ( array_chunk( array_values( array_unique( $ids ) ), 200 ) as $chunk ) {
			$in = implode( ',', array_fill( 0, count( $chunk ), '%s' ) );
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE gen = %d AND vuln_id IN ({$in})", array_merge( array( $gen ), $chunk ) ) );
		}
	}

	/**
	 * Keep one generation, drop all others.
	 *
	 * @param int $gen Generation to keep.
	 */
	public static function keep_only( int $gen ): void {
		global $wpdb;
		$table = Schema::table( 'vulns' );
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE gen <> %d", $gen ) );
	}

	/**
	 * Rows for one plugin, theme or core.
	 *
	 * @param int    $gen  Generation.
	 * @param string $type plugin|theme|core.
	 * @param string $slug Slug.
	 * @return array<int,object>
	 */
	public static function for_slug( int $gen, string $type, string $slug ): array {
		global $wpdb;
		$table = Schema::table( 'vulns' );
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT vuln_id, introduced, fixed, last_affected, cvss, title, published FROM {$table} WHERE type = %s AND slug = %s AND gen = %d", $type, $slug, $gen ) );
	}

	/**
	 * Number of distinct vulnerabilities and rows in a generation.
	 *
	 * @param int $gen Generation.
	 */
	public static function count( int $gen ): int {
		global $wpdb;
		$table = Schema::table( 'vulns' );
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(DISTINCT vuln_id) FROM {$table} WHERE gen = %d", $gen ) );
	}
}
