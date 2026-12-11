<?php
/**
 * Scans repository.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Storage;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- custom tables; table names come from Schema::table().

/**
 * Access to the sntw_scans table.
 */
final class Scans_Repo {

	/**
	 * Create a scan row.
	 *
	 * @param string $trigger Trigger type.
	 */
	public static function create( string $trigger ): int {
		global $wpdb;
		$now = current_time( 'mysql', true );
		$wpdb->insert(
			Schema::table( 'scans' ),
			array(
				'started_at'      => $now,
				'updated_at'      => $now,
				'status'          => 'running',
				'trigger_type'    => $trigger,
				'phase'           => 'init',
				'state'           => '{}',
				'ruleset_version' => \NalO\SentinelWatch\Detection\Rules::VERSION,
				'wp_version'      => get_bloginfo( 'version' ),
				'user_id'         => get_current_user_id(),
			)
		);
		return (int) $wpdb->insert_id;
	}

	/**
	 * Load one scan.
	 *
	 * @param int $id Scan id.
	 */
	public static function get( int $id ): ?object {
		global $wpdb;
		$table = esc_sql( Schema::table( 'scans' ) );
		$row   = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE id = %d", $id ) );
		return $row ? $row : null;
	}

	/**
	 * Update columns.
	 *
	 * @param int                 $id   Scan id.
	 * @param array<string,mixed> $data Columns.
	 */
	public static function update( int $id, array $data ): void {
		global $wpdb;
		$data['updated_at'] = current_time( 'mysql', true );
		$wpdb->update( Schema::table( 'scans' ), $data, array( 'id' => $id ) );
	}

	/**
	 * The running scan, if any.
	 */
	public static function running(): ?object {
		global $wpdb;
		$table = esc_sql( Schema::table( 'scans' ) );
		$row   = $wpdb->get_row( "SELECT * FROM {$table} WHERE status = 'running' ORDER BY id DESC LIMIT 1" );
		return $row ? $row : null;
	}

	/**
	 * Latest finished scan (completed or incomplete).
	 */
	public static function latest_finished(): ?object {
		global $wpdb;
		$table = esc_sql( Schema::table( 'scans' ) );
		$row   = $wpdb->get_row( "SELECT * FROM {$table} WHERE status IN ('completed','incomplete') ORDER BY id DESC LIMIT 1" );
		return $row ? $row : null;
	}

	/**
	 * Most recent scans.
	 *
	 * @param int $limit Max rows.
	 * @return array<int,object>
	 */
	public static function recent( int $limit = 20 ): array {
		global $wpdb;
		$table = esc_sql( Schema::table( 'scans' ) );
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT id, started_at, finished_at, status, trigger_type, files_total, files_changed, findings_new, score, duration_ms, peak_memory FROM {$table} ORDER BY id DESC LIMIT %d", $limit ) );
	}

	/**
	 * Count finished scans.
	 */
	public static function count_finished(): int {
		global $wpdb;
		$table = esc_sql( Schema::table( 'scans' ) );
		return (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table} WHERE status IN ('completed','incomplete')" );
	}
}
