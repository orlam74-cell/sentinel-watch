<?php
/**
 * Is the PHP version of the server still supported, and does it have the latest security fixes?
 *
 * Source: php.net's own release information (releases/index.php?json&version=X.Y), with
 * WordPress.org's "serve happy" check (the one Site Health uses) as fallback. Only the PHP
 * branch (for example 8.3) is sent.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Core;

defined( 'ABSPATH' ) || exit;

/**
 * PHP version check.
 */
final class Php_Check {

	public const PHP_NET_URL    = 'https://www.php.net/releases/index.php';
	public const SERVE_HAPPY    = 'https://api.wordpress.org/core/serve-happy/1.0/';
	public const CACHE_KEY      = 'sntw_php_release';
	public const CACHE_TTL      = 12 * HOUR_IN_SECONDS;
	public const FAIL_CACHE_TTL = HOUR_IN_SECONDS;

	/**
	 * End of security support per branch, as published on php.net/supported-versions.
	 * Used as a floor when php.net cannot be reached: the WordPress.org fallback lags.
	 */
	public const END_OF_LIFE = array(
		'8.0' => '2023-11-26',
		'8.1' => '2025-12-31',
		'8.2' => '2026-12-31',
		'8.3' => '2027-12-31',
		'8.4' => '2028-12-31',
		'8.5' => '2029-12-31',
	);

	/**
	 * Is the branch past its known end of security support?
	 *
	 * @param string $branch Branch (major.minor).
	 * @return bool|null Null when unknown.
	 */
	public static function past_end_of_life( string $branch ): ?bool {
		if ( version_compare( $branch, '8.0', '<' ) ) {
			return true;
		}
		if ( ! isset( self::END_OF_LIFE[ $branch ] ) ) {
			return null;
		}
		return gmdate( 'Y-m-d' ) > self::END_OF_LIFE[ $branch ];
	}

	/**
	 * Running PHP version.
	 */
	public static function running(): string {
		/**
		 * Filter the PHP version that is checked (tests).
		 *
		 * @param string $version PHP_VERSION.
		 */
		return (string) apply_filters( 'sntw_php_version', PHP_VERSION );
	}

	/**
	 * Branch (major.minor) of a version.
	 *
	 * @param string $version Version.
	 */
	public static function branch( string $version ): string {
		$parts = explode( '.', $version );
		return (int) ( $parts[0] ?? 0 ) . '.' . (int) ( $parts[1] ?? 0 );
	}

	/**
	 * Release facts for the running branch.
	 *
	 * @param bool $fetch Allow a remote request when not cached.
	 * @return array{ok:bool,source:string,branch:string,latest:string,date:string,security:bool,supported:?bool,secure:?bool}
	 */
	public static function release_info( bool $fetch = true ): array {
		$branch = self::branch( self::running() );
		$cached = get_transient( self::CACHE_KEY );
		if ( is_array( $cached ) && ( $cached['branch'] ?? '' ) === $branch ) {
			return $cached;
		}
		$out = array(
			'ok'        => false,
			'source'    => '',
			'branch'    => $branch,
			'latest'    => '',
			'date'      => '',
			'security'  => false,
			'supported' => null,
			'secure'    => null,
		);
		if ( ! $fetch ) {
			return $out;
		}
		$args     = array(
			'timeout'            => 10,
			'redirection'        => 2,
			'user-agent'         => 'SentinelWatch/' . SNTW_VERSION,
			'cookies'            => array(),
			'reject_unsafe_urls' => true,
		);
		$response = wp_remote_get( self::PHP_NET_URL . '?json&version=' . rawurlencode( $branch ), $args );
		$body     = is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ? null : json_decode( (string) wp_remote_retrieve_body( $response ), true );
		if ( is_array( $body ) && isset( $body['version'] ) && is_string( $body['version'] ) && str_starts_with( $body['version'], $branch . '.' ) ) {
			$out['ok']        = true;
			$out['source']    = 'php.net';
			$out['latest']    = $body['version'];
			$out['date']      = (string) ( $body['date'] ?? '' );
			$out['security']  = in_array( 'security', (array) ( $body['tags'] ?? array() ), true );
			$out['supported'] = isset( $body['supported_versions'] ) && is_array( $body['supported_versions'] ) ? in_array( $branch, $body['supported_versions'], true ) : null;
		}
		if ( null === $out['supported'] ) {
			// Fallback: WordPress.org knows whether the branch still gets security fixes.
			$response = wp_remote_get( add_query_arg( array( 'php_version' => self::running() ), self::SERVE_HAPPY ), $args );
			$body     = is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ? null : json_decode( (string) wp_remote_retrieve_body( $response ), true );
			if ( is_array( $body ) && isset( $body['is_secure'] ) ) {
				$out['ok']        = true;
				$out['source']    = '' === $out['source'] ? 'wordpress.org' : $out['source'];
				$out['secure']    = (bool) $body['is_secure'];
				$out['supported'] = (bool) $body['is_secure'];
			}
		}
		if ( 'php.net' !== $out['source'] && true === self::past_end_of_life( $branch ) ) {
			$out['ok']        = true;
			$out['supported'] = false;
			$out['source']    = '' === $out['source'] ? 'php.net/supported-versions' : $out['source'] . ' + php.net/supported-versions';
		}
		set_transient( self::CACHE_KEY, $out, $out['ok'] ? self::CACHE_TTL : self::FAIL_CACHE_TTL );
		return $out;
	}

	/**
	 * Findings for the running PHP version.
	 *
	 * @param string $module Module id.
	 * @return Finding[]
	 */
	public static function findings( string $module ): array {
		$info    = self::release_info();
		$running = self::running();
		if ( ! $info['ok'] ) {
			return array();
		}
		if ( false === $info['supported'] ) {
			$text = sprintf(
				/* translators: 1: PHP version, 2: branch. */
				__( 'PHP %1$s is running. PHP %2$s no longer gets security fixes from the PHP project.', 'sentinel-watch' ),
				$running,
				$info['branch']
			);
			if ( '' !== $info['latest'] ) {
				/* translators: 1: version, 2: date. */
				$text .= "\n" . sprintf( __( 'Last release of this branch: %1$s (%2$s).', 'sentinel-watch' ), $info['latest'], $info['date'] );
			}
			return array(
				new Finding(
					$module,
					'php.unsupported',
					Severity::HIGH,
					'server/php',
					0,
					$text,
					array(
						'key'     => $info['branch'],
						'version' => $running,
						'latest'  => $info['latest'],
						'source'  => $info['source'],
					)
				),
			);
		}
		if ( '' !== $info['latest'] && Versions::compare( $running, $info['latest'] ) < 0 ) {
			$text = sprintf(
				/* translators: 1: running version, 2: newest version, 3: date. */
				__( 'PHP %1$s is running. The newest version in this branch is %2$s (%3$s).', 'sentinel-watch' ),
				$running,
				$info['latest'],
				$info['date']
			);
			if ( $info['security'] ) {
				$text .= "\n" . __( 'php.net marks that release as a security release.', 'sentinel-watch' );
			}
			return array(
				new Finding(
					$module,
					'php.outdated',
					$info['security'] ? Severity::MEDIUM : Severity::LOW,
					'server/php',
					0,
					$text,
					array(
						'key'      => $info['latest'],
						'version'  => $running,
						'latest'   => $info['latest'],
						'security' => $info['security'],
						'source'   => $info['source'],
					)
				),
			);
		}
		return array();
	}
}
