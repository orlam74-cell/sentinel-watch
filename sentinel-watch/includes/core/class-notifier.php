<?php
/**
 * E-mail when a scan finds new CRITICAL issues. At most one e-mail per scan, no code or file content.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Core;

use NalO\SentinelWatch\Storage\Audit_Log;
use NalO\SentinelWatch\Storage\Findings_Repo;
use NalO\SentinelWatch\Storage\Scans_Repo;
use NalO\SentinelWatch\Detection\Rules;

defined( 'ABSPATH' ) || exit;

/**
 * Notifier.
 */
final class Notifier {

	/**
	 * Send the e-mail if enabled and needed.
	 *
	 * @param int $scan_id Scan id.
	 */
	public static function maybe_notify( int $scan_id ): bool {
		if ( ! Settings::get( 'email_enabled' ) ) {
			return false;
		}
		$critical = Findings_Repo::new_critical( $scan_id );
		if ( ! $critical ) {
			return false;
		}
		$sent_key = 'sntw_notified_' . $scan_id;
		if ( get_transient( $sent_key ) ) {
			return false;
		}
		set_transient( $sent_key, 1, DAY_IN_SECONDS );

		$scan  = Scans_Repo::get( $scan_id );
		$site  = wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES );
		$count = count( $critical );

		$subject = sprintf(
			/* translators: 1: product name, 2: site name, 3: number of findings. */
			_n( '[%1$s] %3$d new critical finding on %2$s', '[%1$s] %3$d new critical findings on %2$s', $count, 'sentinel-watch' ),
			SNTW_PRODUCT_NAME,
			$site,
			$count
		);

		$lines   = array();
		$lines[] = sprintf(
			/* translators: 1: number of findings, 2: site URL. */
			_n( 'The latest scan found %1$d new CRITICAL finding on %2$s.', 'The latest scan found %1$d new CRITICAL findings on %2$s.', $count, 'sentinel-watch' ),
			$count,
			home_url()
		);
		$lines[] = '';
		foreach ( array_slice( $critical, 0, 10 ) as $row ) {
			$rule    = Rules::get( (string) $row->rule_id );
			$lines[] = '- ' . $rule['title'] . ': ' . $row->path;
		}
		if ( $count > 10 ) {
			/* translators: %d: number of remaining findings. */
			$lines[] = sprintf( __( '…and %d more.', 'sentinel-watch' ), $count - 10 );
		}
		$lines[] = '';
		if ( $scan && null !== $scan->score ) {
			/* translators: %d: score. */
			$lines[] = sprintf( __( 'Security Score: %d / 100', 'sentinel-watch' ), (int) $scan->score );
		}
		$lines[] = __( 'Review the findings in the dashboard:', 'sentinel-watch' );
		$lines[] = admin_url( 'admin.php?page=sentinel-watch-findings&severity=critical' );
		$lines[] = '';
		$lines[] = '— ' . SNTW_PRODUCT_NAME . ' · ' . SNTW_BRAND_LINE;

		$sent = wp_mail( Settings::email_recipient(), $subject, implode( "\n", $lines ) );
		Audit_Log::add(
			'email_sent',
			'scan',
			(string) $scan_id,
			'',
			array(
				'critical' => $count,
				'sent'     => (bool) $sent,
			)
		);
		return (bool) $sent;
	}
}
