<?php
/**
 * CVSS 3.x base score from a vector string, and the matching severity.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Core;

defined( 'ABSPATH' ) || exit;

/**
 * CVSS helpers. Formula from the CVSS v3.1 specification, section 7.
 */
final class Cvss {

	/**
	 * Base score of a CVSS:3.0 or CVSS:3.1 vector, or null when the vector is not valid.
	 *
	 * @param string $vector Vector such as CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H.
	 */
	public static function score( string $vector ): ?float {
		if ( ! preg_match( '#^CVSS:3\.[01]/#', $vector ) ) {
			return null;
		}
		$m = array();
		foreach ( explode( '/', substr( $vector, 9 ) ) as $part ) {
			$pair = explode( ':', $part, 2 );
			if ( 2 === count( $pair ) ) {
				$m[ $pair[0] ] = $pair[1];
			}
		}
		$av = array(
			'N' => 0.85,
			'A' => 0.62,
			'L' => 0.55,
			'P' => 0.2,
		);
		$ac = array(
			'L' => 0.77,
			'H' => 0.44,
		);
		$ui = array(
			'N' => 0.85,
			'R' => 0.62,
		);
		$ci = array(
			'H' => 0.56,
			'L' => 0.22,
			'N' => 0.0,
		);
		foreach ( array( 'AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A' ) as $key ) {
			if ( ! isset( $m[ $key ] ) ) {
				return null;
			}
		}
		$changed = 'C' === $m['S'];
		$pr      = array(
			'N' => 0.85,
			'L' => $changed ? 0.68 : 0.62,
			'H' => $changed ? 0.5 : 0.27,
		);
		if ( ! isset( $av[ $m['AV'] ], $ac[ $m['AC'] ], $pr[ $m['PR'] ], $ui[ $m['UI'] ], $ci[ $m['C'] ], $ci[ $m['I'] ], $ci[ $m['A'] ] ) ) {
			return null;
		}
		$iss    = 1 - ( ( 1 - $ci[ $m['C'] ] ) * ( 1 - $ci[ $m['I'] ] ) * ( 1 - $ci[ $m['A'] ] ) );
		$impact = $changed ? 7.52 * ( $iss - 0.029 ) - 3.25 * pow( $iss - 0.02, 15 ) : 6.42 * $iss;
		$expl   = 8.22 * $av[ $m['AV'] ] * $ac[ $m['AC'] ] * $pr[ $m['PR'] ] * $ui[ $m['UI'] ];
		if ( $impact <= 0 ) {
			return 0.0;
		}
		$base = $changed ? min( 1.08 * ( $impact + $expl ), 10 ) : min( $impact + $expl, 10 );
		return self::roundup( $base );
	}

	/**
	 * Round up to one decimal as the specification describes (avoids floating point surprises).
	 *
	 * @param float $value Value.
	 */
	private static function roundup( float $value ): float {
		$int = (int) round( $value * 100000 );
		if ( 0 === $int % 10000 ) {
			return $int / 100000.0;
		}
		return ( floor( $int / 10000 ) + 1 ) / 10.0;
	}

	/**
	 * Severity for a score (CVSS qualitative scale). Unknown scores count as medium.
	 *
	 * @param float|null $score Score.
	 */
	public static function severity( ?float $score ): string {
		if ( null === $score ) {
			return Severity::MEDIUM;
		}
		if ( $score >= 9.0 ) {
			return Severity::CRITICAL;
		}
		if ( $score >= 7.0 ) {
			return Severity::HIGH;
		}
		if ( $score >= 4.0 ) {
			return Severity::MEDIUM;
		}
		return $score > 0 ? Severity::LOW : Severity::INFO;
	}
}
