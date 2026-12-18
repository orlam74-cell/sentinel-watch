<?php
/**
 * Version comparison for plugin, theme and WordPress versions as published in vulnerability data.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Versions. Unlike version_compare(), 1.0 and 1.0.0 are equal here.
 */
final class Versions {

	/**
	 * Compare two versions: -1, 0 or 1.
	 *
	 * @param string $a Version.
	 * @param string $b Version.
	 */
	public static function compare( string $a, string $b ): int {
		$a = self::normalize( $a );
		$b = self::normalize( $b );
		if ( preg_match( '/^\d+(\.\d+)*$/', $a ) && preg_match( '/^\d+(\.\d+)*$/', $b ) ) {
			$pa = array_map( 'intval', explode( '.', $a ) );
			$pb = array_map( 'intval', explode( '.', $b ) );
			$n  = max( count( $pa ), count( $pb ) );
			for ( $i = 0; $i < $n; $i++ ) {
				$x = $pa[ $i ] ?? 0;
				$y = $pb[ $i ] ?? 0;
				if ( $x !== $y ) {
					return $x < $y ? -1 : 1;
				}
			}
			return 0;
		}
		return version_compare( $a, $b );
	}

	/**
	 * Trim, drop a leading v and trailing .0 parts.
	 *
	 * @param string $version Version.
	 */
	public static function normalize( string $version ): string {
		$version = strtolower( trim( $version ) );
		$version = ltrim( $version, 'v' );
		while ( preg_match( '/^\d+(\.\d+)*\.0$/', $version ) && substr_count( $version, '.' ) > 0 ) {
			$version = substr( $version, 0, -2 );
		}
		return $version;
	}

	/**
	 * Is a version inside a range? Empty introduced means "from the start"; fixed is exclusive,
	 * last_affected inclusive. A range with neither end affects every version from introduced on.
	 *
	 * @param string $version       Installed version.
	 * @param string $introduced    First affected version ('' or '0' for all).
	 * @param string $fixed         First fixed version ('' when unknown).
	 * @param string $last_affected Last affected version ('' when unknown).
	 */
	public static function in_range( string $version, string $introduced, string $fixed, string $last_affected ): bool {
		if ( '' === trim( $version ) ) {
			return false;
		}
		if ( '' !== $introduced && '0' !== $introduced && self::compare( $version, $introduced ) < 0 ) {
			return false;
		}
		if ( '' !== $fixed ) {
			return self::compare( $version, $fixed ) < 0;
		}
		if ( '' !== $last_affected ) {
			return self::compare( $version, $last_affected ) <= 0;
		}
		return true;
	}
}
