<?php
/**
 * Security Score: 100 minus a fixed weight per open finding.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Score calculation. Weights live here and can be tuned with the sntw_score_weights filter.
 */
final class Score {

	public const START             = 100;
	public const CAP_WITH_CRITICAL = 49;

	/**
	 * Deduction per open finding.
	 *
	 * @return array<string,int>
	 */
	public static function weights(): array {
		$weights = array(
			Severity::CRITICAL => 25,
			Severity::HIGH     => 10,
			Severity::MEDIUM   => 4,
			Severity::LOW      => 1,
			Severity::INFO     => 0,
		);
		/**
		 * Filter the Security Score deduction per severity.
		 *
		 * @param array<string,int> $weights Deduction per open finding.
		 */
		$filtered = apply_filters( 'sntw_score_weights', $weights );
		return is_array( $filtered ) ? array_map( 'intval', array_merge( $weights, $filtered ) ) : $weights;
	}

	/**
	 * Calculate the score from open counts per severity.
	 *
	 * @param array<string,int> $counts Open findings per severity.
	 */
	public static function calculate( array $counts ): int {
		$weights = self::weights();
		$score   = self::START;
		foreach ( $weights as $severity => $weight ) {
			$score -= $weight * (int) ( $counts[ $severity ] ?? 0 );
		}
		if ( (int) ( $counts[ Severity::CRITICAL ] ?? 0 ) > 0 ) {
			$score = min( $score, self::CAP_WITH_CRITICAL );
		}
		return max( 0, $score );
	}

	/**
	 * Score band for colour and label.
	 *
	 * @param int $score Score.
	 * @return string good|warning|critical
	 */
	public static function band( int $score ): string {
		if ( $score >= 80 ) {
			return 'good';
		}
		if ( $score >= 50 ) {
			return 'warning';
		}
		return 'critical';
	}
}
