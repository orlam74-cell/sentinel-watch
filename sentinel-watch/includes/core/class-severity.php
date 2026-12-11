<?php
/**
 * Severity levels and finding kinds.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Severity helpers.
 */
final class Severity {

	public const CRITICAL = 'critical';
	public const HIGH     = 'high';
	public const MEDIUM   = 'medium';
	public const LOW      = 'low';
	public const INFO     = 'info';

	public const KIND_VULNERABILITY = 'vulnerability';
	public const KIND_INDICATOR     = 'indicator';
	public const KIND_INFO          = 'info';

	/**
	 * Ordered from most to least severe.
	 *
	 * @return string[]
	 */
	public static function all(): array {
		return array( self::CRITICAL, self::HIGH, self::MEDIUM, self::LOW, self::INFO );
	}

	/**
	 * Numeric rank, higher is worse.
	 *
	 * @param string $severity Severity.
	 */
	public static function rank( string $severity ): int {
		$map = array(
			self::CRITICAL => 5,
			self::HIGH     => 4,
			self::MEDIUM   => 3,
			self::LOW      => 2,
			self::INFO     => 1,
		);
		return $map[ $severity ] ?? 0;
	}

	/**
	 * Severity for a rank.
	 *
	 * @param int $rank Rank 1-5.
	 */
	public static function from_rank( int $rank ): string {
		$rank = max( 1, min( 5, $rank ) );
		$all  = array_reverse( self::all() );
		return $all[ $rank - 1 ];
	}

	/**
	 * The worse of two severities.
	 *
	 * @param string $a Severity.
	 * @param string $b Severity.
	 */
	public static function max( string $a, string $b ): string {
		return self::rank( $a ) >= self::rank( $b ) ? $a : $b;
	}

	/**
	 * Lower a severity by steps, never below info.
	 *
	 * @param string $severity Severity.
	 * @param int    $steps    Steps.
	 */
	public static function lower( string $severity, int $steps = 1 ): string {
		return self::from_rank( self::rank( $severity ) - $steps );
	}

	/**
	 * Human label (uppercase, as in the product brief).
	 *
	 * @param string $severity Severity.
	 */
	public static function label( string $severity ): string {
		$labels = array(
			self::CRITICAL => __( 'CRITICAL', 'sentinel-watch' ),
			self::HIGH     => __( 'HIGH', 'sentinel-watch' ),
			self::MEDIUM   => __( 'MEDIUM', 'sentinel-watch' ),
			self::LOW      => __( 'LOW', 'sentinel-watch' ),
			self::INFO     => __( 'INFORMATIONAL', 'sentinel-watch' ),
		);
		return $labels[ $severity ] ?? $severity;
	}

	/**
	 * Kind label.
	 *
	 * @param string $kind Kind.
	 */
	public static function kind_label( string $kind ): string {
		$labels = array(
			self::KIND_VULNERABILITY => __( 'Proven vulnerability', 'sentinel-watch' ),
			self::KIND_INDICATOR     => __( 'Suspicious indicator', 'sentinel-watch' ),
			self::KIND_INFO          => __( 'Informational notice', 'sentinel-watch' ),
		);
		return $labels[ $kind ] ?? $kind;
	}
}
