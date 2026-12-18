<?php
/**
 * WP-Cron integration: scheduled scans, continuation of running scans, retention cleanup.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Core;

use NalO\SentinelWatch\Storage\Contents_Repo;
use NalO\SentinelWatch\Storage\Events_Repo;
use NalO\SentinelWatch\Storage\Findings_Repo;
use NalO\SentinelWatch\Storage\Schema;
use NalO\SentinelWatch\Storage\Scans_Repo;

defined( 'ABSPATH' ) || exit;

/**
 * Scheduler.
 */
final class Scheduler {

	public const SCAN_EVENT     = 'sntw_scheduled_scan';
	public const CONTINUE_EVENT = 'sntw_continue_scan';
	public const CLEANUP_EVENT  = 'sntw_cleanup';
	public const VULN_EVENT     = 'sntw_vuln_sync';
	public const VULN_CONTINUE  = 'sntw_vuln_sync_continue';

	/**
	 * Hook handlers.
	 */
	public static function register(): void {
		add_action( self::SCAN_EVENT, array( self::class, 'run_scheduled_scan' ) );
		add_action( self::CONTINUE_EVENT, array( self::class, 'continue_scan' ) );
		add_action( self::CLEANUP_EVENT, array( self::class, 'cleanup' ) );
		add_action( self::VULN_EVENT, array( self::class, 'vuln_sync' ) );
		add_action( self::VULN_CONTINUE, array( self::class, 'vuln_sync' ) );
		add_action( 'update_option_' . Settings::OPTION, array( self::class, 'reschedule' ) );
		add_action( 'add_option_' . Settings::OPTION, array( self::class, 'reschedule' ) );
		add_action( 'init', array( self::class, 'ensure_vuln_event' ) );
	}

	/**
	 * Keep the twice-daily update of the vulnerability data scheduled (also after a plugin update).
	 */
	public static function ensure_vuln_event(): void {
		if ( ! Vuln_Feed::enabled() ) {
			if ( wp_next_scheduled( self::VULN_EVENT ) ) {
				wp_clear_scheduled_hook( self::VULN_EVENT );
				wp_clear_scheduled_hook( self::VULN_CONTINUE );
			}
			return;
		}
		if ( ! wp_next_scheduled( self::VULN_EVENT ) ) {
			// First download a few minutes after activation or update, then twice a day.
			wp_schedule_event( time() + 5 * MINUTE_IN_SECONDS, 'twicedaily', self::VULN_EVENT );
		}
	}

	/**
	 * Continue an unfinished update of the vulnerability data in half a minute.
	 */
	public static function vuln_continue_soon(): void {
		if ( ! wp_next_scheduled( self::VULN_CONTINUE ) ) {
			wp_schedule_single_event( time() + 30, self::VULN_CONTINUE );
		}
	}

	/**
	 * Cron: update the vulnerability data; continue in a moment when the time budget ran out.
	 */
	public static function vuln_sync(): void {
		$result = Vuln_Feed::run( 20.0 );
		if ( ! $result['done'] ) {
			self::vuln_continue_soon();
		}
	}

	/**
	 * (Re)create scheduled events according to the settings.
	 */
	public static function reschedule(): void {
		$frequency = (string) Settings::get( 'scan_frequency' );
		$next      = wp_next_scheduled( self::SCAN_EVENT );
		$current   = $next ? wp_get_schedule( self::SCAN_EVENT ) : false;
		if ( 'off' === $frequency ) {
			wp_clear_scheduled_hook( self::SCAN_EVENT );
		} elseif ( $current !== $frequency ) {
			wp_clear_scheduled_hook( self::SCAN_EVENT );
			// First run in one hour, so activating the plugin does not start a scan immediately.
			wp_schedule_event( time() + HOUR_IN_SECONDS, $frequency, self::SCAN_EVENT );
		}
		if ( ! wp_next_scheduled( self::CLEANUP_EVENT ) ) {
			wp_schedule_event( time() + 2 * HOUR_IN_SECONDS, 'daily', self::CLEANUP_EVENT );
		}
		self::ensure_vuln_event();
	}

	/**
	 * Remove all events (deactivation and uninstall).
	 */
	public static function clear_all(): void {
		wp_clear_scheduled_hook( self::SCAN_EVENT );
		wp_clear_scheduled_hook( self::CONTINUE_EVENT );
		wp_clear_scheduled_hook( self::CLEANUP_EVENT );
		wp_clear_scheduled_hook( self::VULN_EVENT );
		wp_clear_scheduled_hook( self::VULN_CONTINUE );
	}

	/**
	 * Make sure a running scan continues even when nobody keeps the dashboard open.
	 */
	public static function schedule_continue(): void {
		if ( ! wp_next_scheduled( self::CONTINUE_EVENT ) ) {
			wp_schedule_single_event( time() + MINUTE_IN_SECONDS, self::CONTINUE_EVENT );
		}
	}

	/**
	 * Cron: start a scheduled scan.
	 */
	public static function run_scheduled_scan(): void {
		$result = Scan_Runner::start( 'cron' );
		if ( ! empty( $result['ok'] ) && ! empty( $result['scan_id'] ) ) {
			Scan_Runner::run_batch( (int) $result['scan_id'] );
		}
	}

	/**
	 * Cron: run the next batch of a running scan.
	 */
	public static function continue_scan(): void {
		$running = Scans_Repo::running();
		if ( ! $running ) {
			return;
		}
		Scan_Runner::run_batch( (int) $running->id );
	}

	/**
	 * Cron: remove scan history older than the retention period.
	 * The baseline, review decisions and the audit log are kept.
	 */
	public static function cleanup(): array {
		global $wpdb;
		$days   = (int) Settings::get( 'retention_days' );
		$cutoff = gmdate( 'Y-m-d H:i:s', time() - $days * DAY_IN_SECONDS );
		$scans  = esc_sql( Schema::table( 'scans' ) );

		$keep    = array_filter(
			array(
				(int) get_option( 'sntw_last_scan_id' ),
				(int) ( Baseline::info()['scan_id'] ?? 0 ),
			)
		);
		$keep_in = $keep ? implode( ',', array_map( 'intval', $keep ) ) : '0';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		$old = array_map( 'intval', (array) $wpdb->get_col( $wpdb->prepare( "SELECT id FROM {$scans} WHERE started_at < %s AND status <> 'running' AND id NOT IN ({$keep_in})", $cutoff ) ) );

		$result = array(
			'scans'    => 0,
			'findings' => 0,
			'contents' => 0,
		);
		if ( $old ) {
			Events_Repo::delete_for_scans( $old );
			$in = implode( ',', $old );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$result['scans'] = (int) $wpdb->query( "DELETE FROM {$scans} WHERE id IN ({$in})" );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$oldest_kept        = (int) $wpdb->get_var( "SELECT MIN(id) FROM {$scans}" );
			$result['findings'] = $oldest_kept ? Findings_Repo::prune_resolved_before( $oldest_kept ) : 0;
		}
		$result['contents'] = Contents_Repo::prune_unreferenced();
		return $result;
	}
}
