<?php
/**
 * Scan lock with expiry, so only one scan runs at a time.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Option-based lock. add_option() is atomic thanks to the unique option_name key.
 */
final class Lock {

	public const SCAN_LOCK  = 'sntw_scan_lock';
	public const BATCH_LOCK = 'sntw_batch_lock';
	public const TTL        = 600;

	/**
	 * Try to take a lock.
	 *
	 * @param string $name  Option name.
	 * @param int    $owner Owner id (scan id).
	 * @param int    $ttl   Seconds until the lock may be taken over.
	 */
	public static function acquire( string $name, int $owner, int $ttl = self::TTL ): bool {
		$value = array(
			'owner'   => $owner,
			'expires' => time() + $ttl,
		);
		if ( add_option( $name, $value, '', false ) ) {
			return true;
		}
		$current = self::read( $name );
		if ( null === $current || $current['expires'] < time() || $current['owner'] === $owner ) {
			// Expired (crashed scan) or re-entry by the same owner: take over.
			self::delete_raw( $name );
			return add_option( $name, $value, '', false );
		}
		return false;
	}

	/**
	 * Extend the lock if we own it.
	 *
	 * @param string $name  Option name.
	 * @param int    $owner Owner id.
	 * @param int    $ttl   Seconds.
	 */
	public static function refresh( string $name, int $owner, int $ttl = self::TTL ): bool {
		$current = self::read( $name );
		if ( null === $current || $current['owner'] !== $owner ) {
			return false;
		}
		update_option(
			$name,
			array(
				'owner'   => $owner,
				'expires' => time() + $ttl,
			),
			false
		);
		return true;
	}

	/**
	 * Release the lock if we own it.
	 *
	 * @param string $name  Option name.
	 * @param int    $owner Owner id.
	 */
	public static function release( string $name, int $owner ): void {
		$current = self::read( $name );
		if ( null !== $current && $current['owner'] === $owner ) {
			self::delete_raw( $name );
		}
	}

	/**
	 * Current lock holder, or null.
	 *
	 * @param string $name Option name.
	 * @return array{owner:int,expires:int}|null
	 */
	public static function read( string $name ): ?array {
		global $wpdb;
		// Read straight from the database: the options cache may be stale across requests.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$raw = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", $name ) );
		if ( null === $raw ) {
			return null;
		}
		$value = maybe_unserialize( $raw );
		if ( ! is_array( $value ) || ! isset( $value['owner'], $value['expires'] ) ) {
			return null;
		}
		return array(
			'owner'   => (int) $value['owner'],
			'expires' => (int) $value['expires'],
		);
	}

	/**
	 * Is a lock held and not expired?
	 *
	 * @param string $name Option name.
	 */
	public static function is_active( string $name ): bool {
		$current = self::read( $name );
		return null !== $current && $current['expires'] >= time();
	}

	/**
	 * Delete without ownership check.
	 *
	 * @param string $name Option name.
	 */
	private static function delete_raw( string $name ): void {
		delete_option( $name );
		wp_cache_delete( $name, 'options' );
		wp_cache_delete( 'notoptions', 'options' );
	}
}
