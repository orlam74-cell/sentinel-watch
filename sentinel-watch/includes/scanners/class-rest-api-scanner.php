<?php
/**
 * Module F: REST API exposure. Requests go to the site itself, without cookies or authentication.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Scanners;

use NalO\SentinelWatch\Core\Finding;
use NalO\SentinelWatch\Core\Scan_Context;
use NalO\SentinelWatch\Core\Severity;

defined( 'ABSPATH' ) || exit;

/**
 * REST API scanner.
 */
final class Rest_Api_Scanner extends Abstract_Scanner {

	/**
	 * Namespaces registered by WordPress itself.
	 */
	private const CORE_NAMESPACES = array( '', 'wp/v2', 'oembed/1.0', 'wp-site-health/v1', 'wp-block-editor/v1', 'batch/v1', 'wp-abilities/v1', 'wp/v3' );

	/**
	 * {@inheritDoc}
	 */
	public function id(): string {
		return 'rest';
	}

	/**
	 * {@inheritDoc}
	 */
	public function label(): string {
		return __( 'REST API Scanner', 'sentinel-watch' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return __( 'Public user lists and endpoints that anyone can call without logging in.', 'sentinel-watch' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function resolves_globally(): bool {
		return true;
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param Scan_Context $scan Scan.
	 */
	public function scan_global( Scan_Context $scan ): array {
		return array_merge( $this->check_routes(), $this->check_users_endpoint() );
	}

	/**
	 * Inspect registered routes through the WordPress REST server.
	 *
	 * @return Finding[]
	 */
	public function check_routes(): array {
		if ( ! function_exists( 'rest_get_server' ) ) {
			return array();
		}
		// Plugins may print notices while registering routes; keep them out of our output.
		ob_start();
		try {
			$routes = rest_get_server()->get_routes();
		} finally {
			ob_end_clean();
		}
		$out    = array();
		$public = array();
		foreach ( $routes as $route => $handlers ) {
			$namespace = $this->route_namespace( (string) $route );
			if ( in_array( $namespace, self::CORE_NAMESPACES, true ) ) {
				continue;
			}
			// WordPress adds a public index route for every namespace; it only lists the routes.
			if ( '/' . $namespace === (string) $route ) {
				continue;
			}
			foreach ( (array) $handlers as $handler ) {
				if ( ! is_array( $handler ) ) {
					continue;
				}
				$methods = isset( $handler['methods'] ) ? implode( ',', array_keys( array_filter( (array) $handler['methods'] ) ) ) : 'GET';
				if ( ! array_key_exists( 'permission_callback', $handler ) || null === $handler['permission_callback'] ) {
					$by_design = $this->public_by_design( (string) $route );
					if ( $by_design ) {
						$safe  = $by_design['safe'];
						$out[] = new Finding(
							$this->id(),
							$safe ? 'rest.public_by_design' : 'rest.no_permission_callback',
							$safe ? Severity::INFO : Severity::HIGH,
							'/wp-json' . $route,
							0,
							$methods . ' ' . $route,
							array(
								'key'   => $methods,
								'notes' => array( $by_design['note'] ),
							)
						);
						continue;
					}
					$out[] = new Finding(
						$this->id(),
						'rest.no_permission_callback',
						Severity::MEDIUM,
						'/wp-json' . $route,
						0,
						$methods . ' ' . $route,
						array( 'key' => $methods )
					);
				} elseif ( '__return_true' === $handler['permission_callback'] ) {
					$public[] = $methods . ' ' . $route;
				}
			}
		}
		if ( $public ) {
			$public = array_values( array_unique( $public ) );
			sort( $public );
			$out[] = new Finding(
				$this->id(),
				'rest.public_custom_routes',
				Severity::INFO,
				'/wp-json',
				0,
				implode( "\n", array_slice( $public, 0, 50 ) ),
				array(
					'count' => count( $public ),
					'notes' => array( 'loopback' ),
				)
			);
		}
		return $out;
	}

	/**
	 * Login and two-step routes that security plugins leave open on purpose (a visitor who is
	 * not logged in yet must be able to call them). Known vulnerable versions stay HIGH.
	 *
	 * @param string $route Route.
	 * @return array{safe:bool,note:string}|null
	 */
	private function public_by_design( string $route ): ?array {
		if ( ! preg_match( '#^/really-simple-security/v1/two-fa/#', $route ) ) {
			return null;
		}
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$version = '';
		$slug    = '';
		foreach ( get_plugins() as $file => $data ) {
			if ( in_array( dirname( (string) $file ), array( 'really-simple-ssl', 'really-simple-ssl-pro', 'really-simple-security-pro', 'really-simple-ssl-pro-multisite' ), true ) && is_plugin_active( (string) $file ) ) {
				$version = (string) ( $data['Version'] ?? '' );
				$slug    = dirname( (string) $file );
				break;
			}
		}
		if ( '' === $version ) {
			return null;
		}
		// Known vulnerabilities come from the public CVE data (module Known vulnerabilities).
		if ( \NalO\SentinelWatch\Core\Vuln_Feed::enabled() && \NalO\SentinelWatch\Core\Vuln_Feed::generation() > 0 ) {
			$known = array();
			foreach ( array_unique( array( $slug, 'really-simple-ssl' ) ) as $candidate ) {
				foreach ( Vulns_Scanner::analyze( 'plugin', $candidate, $version )['vulns'] as $v ) {
					if ( Severity::rank( (string) $v['severity'] ) >= Severity::rank( Severity::HIGH ) ) {
						$known[ (string) $v['id'] ] = true;
					}
				}
			}
			if ( $known ) {
				return array(
					'safe' => false,
					/* translators: 1: plugin version, 2: CVE numbers. */
					'note' => sprintf( __( 'Really Simple Security %1$s has known serious vulnerabilities (%2$s). Update the plugin now.', 'sentinel-watch' ), $version, implode( ', ', array_keys( $known ) ) ),
				);
			}
			return array(
				'safe' => true,
				/* translators: %s: plugin version. */
				'note' => sprintf( __( 'Two-step login of Really Simple Security %s: open on purpose, because you are not logged in yet at that step. The public CVE data lists no serious vulnerability for this version.', 'sentinel-watch' ), $version ),
			);
		}
		// Without vulnerability data: the one flaw known in exactly this route.
		// CVE-2024-10924: login bypass in the two-step check of versions 9.0.0 up to 9.1.1.1, fixed in 9.1.2.
		if ( version_compare( $version, '9.0.0', '>=' ) && version_compare( $version, '9.1.2', '<' ) ) {
			return array(
				'safe' => false,
				/* translators: %s: plugin version. */
				'note' => sprintf( __( 'Really Simple Security %s has a known login bypass in this route (CVE-2024-10924). Update to 9.1.2 or newer now.', 'sentinel-watch' ), $version ),
			);
		}
		return array(
			'safe' => true,
			/* translators: %s: plugin version. */
			'note' => sprintf( __( 'Two-step login of Really Simple Security %s: open on purpose, because you are not logged in yet at that step. This version is past the fix for CVE-2024-10924.', 'sentinel-watch' ), $version ),
		);
	}

	/**
	 * Namespace of a route (/ns/v1/...).
	 *
	 * @param string $route Route.
	 */
	private function route_namespace( string $route ): string {
		$parts = explode( '/', trim( $route, '/' ) );
		if ( count( $parts ) < 2 ) {
			return '' === $parts[0] ? '' : $parts[0];
		}
		return $parts[0] . '/' . $parts[1];
	}

	/**
	 * Request the public users endpoint like an anonymous visitor.
	 *
	 * @return Finding[]
	 */
	public function check_users_endpoint(): array {
		$url = rest_url( 'wp/v2/users' );
		/** This filter is documented in wp-includes/class-wp-http-streams.php */
		$sslverify = apply_filters( 'https_local_ssl_verify', false ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core filter.
		$response  = wp_remote_get(
			$url,
			array(
				'timeout'     => 10,
				'redirection' => 3,
				'cookies'     => array(),
				'sslverify'   => $sslverify,
				'user-agent'  => 'SentinelWatch/' . SNTW_VERSION . ' (self-check)',
				'headers'     => array(
					'Accept'        => 'application/json',
					'Cache-Control' => 'no-cache',
				),
			)
		);
		$path      = '/wp-json/wp/v2/users';
		if ( is_wp_error( $response ) ) {
			return array( new Finding( $this->id(), 'rest.unreachable', Severity::INFO, $path, 0, $response->get_error_code(), array( 'notes' => array( 'loopback' ) ) ) );
		}
		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( in_array( $code, array( 401, 403, 404, 410 ), true ) ) {
			return array();
		}
		$data = json_decode( (string) wp_remote_retrieve_body( $response ), true );
		if ( 200 !== $code || ! is_array( $data ) ) {
			return array( new Finding( $this->id(), 'rest.unreachable', Severity::INFO, $path, 0, 'HTTP ' . $code, array( 'notes' => array( 'loopback' ) ) ) );
		}
		$users = array();
		foreach ( $data as $user ) {
			if ( is_array( $user ) && isset( $user['slug'] ) ) {
				$users[] = sprintf( '%s (ID %d)', sanitize_user( (string) $user['slug'], true ), (int) ( $user['id'] ?? 0 ) );
			}
		}
		if ( ! $users ) {
			return array();
		}
		return array(
			new Finding(
				$this->id(),
				'rest.users_exposed',
				Severity::LOW,
				$path,
				0,
				implode( ', ', array_slice( $users, 0, 10 ) ),
				array(
					'count' => count( $users ),
					'notes' => array( 'loopback' ),
				)
			),
		);
	}
}
