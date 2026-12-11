<?php
/**
 * Review decisions per file or directory. A decision is tied to the file hashes at the moment
 * it was made: new or changed content is never trusted automatically.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Storage;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- custom tables.

/**
 * Access to the sntw_trust_rules table.
 */
final class Trust_Repo {

	/**
	 * Cache of rules per request.
	 *
	 * @var array<int,object>|null
	 */
	private static ?array $cache = null;

	/**
	 * Add a rule.
	 *
	 * @param string               $scope    'file' or 'dir'.
	 * @param string               $path     Relative path.
	 * @param string               $decision trusted|ignored.
	 * @param array<string,string> $hashes   path => sha256 covered by this rule.
	 * @param string               $reason   Reason.
	 */
	public static function add( string $scope, string $path, string $decision, array $hashes, string $reason ): void {
		global $wpdb;
		$wpdb->insert(
			Schema::table( 'trust_rules' ),
			array(
				'scope'      => 'dir' === $scope ? 'dir' : 'file',
				'decision'   => $decision,
				'path_hash'  => Files_Repo::path_hash( $path ),
				'path'       => $path,
				'hashes'     => wp_json_encode( $hashes ),
				'reason'     => $reason,
				'user_id'    => get_current_user_id(),
				'created_at' => current_time( 'mysql', true ),
			)
		);
		self::$cache = null;
	}

	/**
	 * Remove rules covering a path (used by "reassess").
	 *
	 * @param string $path Relative path.
	 */
	public static function remove_for_path( string $path ): void {
		global $wpdb;
		$wpdb->delete( Schema::table( 'trust_rules' ), array( 'path_hash' => Files_Repo::path_hash( $path ) ) );
		self::$cache = null;
	}

	/**
	 * Find the newest rule covering this exact file content.
	 *
	 * @param string $path   Relative path.
	 * @param string $sha256 Current hash; empty for non-file findings.
	 */
	public static function match( string $path, string $sha256 ): ?object {
		if ( '' === $sha256 ) {
			return null;
		}
		foreach ( self::all() as $rule ) {
			$hashes = json_decode( (string) $rule->hashes, true );
			if ( is_array( $hashes ) && isset( $hashes[ $path ] ) && hash_equals( (string) $hashes[ $path ], $sha256 ) ) {
				return $rule;
			}
		}
		return null;
	}

	/**
	 * All rules, newest first.
	 *
	 * @return array<int,object>
	 */
	public static function all(): array {
		global $wpdb;
		if ( null === self::$cache ) {
			$table       = esc_sql( Schema::table( 'trust_rules' ) );
			self::$cache = (array) $wpdb->get_results( "SELECT * FROM {$table} ORDER BY id DESC" );
		}
		return self::$cache;
	}

	/**
	 * Reset the per-request cache.
	 */
	public static function flush(): void {
		self::$cache = null;
	}
}
