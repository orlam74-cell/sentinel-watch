<?php
/**
 * Audit log of review decisions and other admin actions. Never pruned automatically.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Storage;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- custom tables, data changes every scan.

/**
 * Audit log repository.
 */
final class Audit_Log {

	/**
	 * Write an entry.
	 *
	 * @param string              $action      Action key.
	 * @param string              $object_type Object type.
	 * @param string              $object_ref  Object reference (id or path).
	 * @param string              $reason      Optional reason.
	 * @param array<string,mixed> $meta        Extra data.
	 */
	public static function add( string $action, string $object_type = '', string $object_ref = '', string $reason = '', array $meta = array() ): void {
		global $wpdb;
		$wpdb->insert(
			Schema::table( 'audit_log' ),
			array(
				'created_at'  => current_time( 'mysql', true ),
				'user_id'     => get_current_user_id(),
				'action'      => substr( $action, 0, 40 ),
				'object_type' => substr( $object_type, 0, 20 ),
				'object_ref'  => $object_ref,
				'reason'      => $reason,
				'meta'        => $meta ? wp_json_encode( $meta ) : null,
			),
			array( '%s', '%d', '%s', '%s', '%s', '%s', '%s' )
		);
	}

	/**
	 * Latest entries.
	 *
	 * @param int $limit Max rows.
	 * @return array<int,object>
	 */
	public static function latest( int $limit = 20 ): array {
		global $wpdb;
		$table = esc_sql( Schema::table( 'audit_log' ) );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} ORDER BY id DESC LIMIT %d", $limit ) );
	}

	/**
	 * Entries for one object.
	 *
	 * @param string $object_type Object type.
	 * @param string $object_ref  Object reference.
	 * @return array<int,object>
	 */
	public static function for_object( string $object_type, string $object_ref ): array {
		global $wpdb;
		$table = esc_sql( Schema::table( 'audit_log' ) );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} WHERE object_type = %s AND object_ref = %s ORDER BY id DESC LIMIT 50", $object_type, $object_ref ) );
	}
}
