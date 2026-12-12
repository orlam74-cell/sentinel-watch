<?php
/**
 * Updates from the plugin's own GitHub releases.
 *
 * WordPress asks this class for updates through the "Update URI" header
 * (filter update_plugins_github.com). Only the public release list of the
 * repository is read. The request carries a fixed user agent with the plugin
 * version and no cookies: never the site address or any other site data.
 * A package is installed only when its SHA-256 matches the checksum file
 * published with the release.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Core;

defined( 'ABSPATH' ) || exit;

/**
 * GitHub release updater.
 */
final class Updater {

	public const CACHE_KEY = 'sntw_update_release';
	public const CACHE_TTL = 6 * HOUR_IN_SECONDS;
	public const FAIL_TTL  = HOUR_IN_SECONDS;

	/**
	 * Option with the result of the last check (shown in the settings).
	 */
	public const STATUS_OPTION = 'sntw_update_status';

	/**
	 * Hook into the WordPress update system.
	 */
	public static function register(): void {
		add_filter( 'update_plugins_github.com', array( self::class, 'filter_update' ), 10, 3 );
		add_filter( 'plugins_api', array( self::class, 'filter_plugins_api' ), 10, 3 );
		add_filter( 'upgrader_pre_download', array( self::class, 'pre_download' ), 10, 3 );
		add_action( 'update_option_' . Settings::OPTION, array( self::class, 'flush' ) );
		// "Check again" under Dashboard > Updates also asks GitHub again.
		add_action( 'load-update-core.php', array( self::class, 'maybe_flush_on_force_check' ) );
	}

	/**
	 * Forget the cached release when WordPress is asked to check for updates again.
	 */
	public static function maybe_flush_on_force_check(): void {
		if ( ! empty( $_GET['force-check'] ) && current_user_can( 'update_plugins' ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- WordPress core link; only clears a cache.
			self::flush();
		}
	}

	/**
	 * Is the update check switched on?
	 */
	public static function enabled(): bool {
		return (bool) Settings::get( 'update_check' ) && '' !== self::repo();
	}

	/**
	 * Repository in owner/name form.
	 */
	public static function repo(): string {
		$repo = defined( 'SNTW_UPDATE_REPO' ) ? (string) SNTW_UPDATE_REPO : '';
		return preg_match( '#^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$#', $repo ) ? $repo : '';
	}

	/**
	 * Request arguments: no site data, fixed user agent.
	 *
	 * @param int $timeout Timeout in seconds.
	 * @return array<string,mixed>
	 */
	public static function request_args( int $timeout = 10 ): array {
		return array(
			'timeout'            => $timeout,
			'redirection'        => 5,
			'user-agent'         => 'SentinelWatch/' . SNTW_VERSION,
			'cookies'            => array(),
			'headers'            => array( 'Accept' => 'application/vnd.github+json' ),
			'reject_unsafe_urls' => true,
		);
	}

	/**
	 * Forget the cached release.
	 */
	public static function flush(): void {
		delete_site_transient( self::CACHE_KEY );
	}

	/**
	 * Latest release, cached.
	 *
	 * @param bool $fetch Allow a remote request when not cached.
	 * @return array{version:string,package:string,sha256_url:string,url:string,notes:string,published:string}|null
	 */
	public static function latest( bool $fetch = true ): ?array {
		$cached = get_site_transient( self::CACHE_KEY );
		if ( is_array( $cached ) ) {
			return empty( $cached['version'] ) ? null : $cached;
		}
		if ( ! $fetch || ! self::enabled() ) {
			return null;
		}

		$response = wp_safe_remote_get( 'https://api.github.com/repos/' . self::repo() . '/releases/latest', self::request_args() );
		$release  = null;
		if ( is_wp_error( $response ) ) {
			self::record( 'network', $response->get_error_message() );
		} elseif ( 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			$code = (int) wp_remote_retrieve_response_code( $response );
			self::record( 404 === $code ? 'no_release' : 'http', (string) $code );
		} else {
			$release = self::parse_release( json_decode( (string) wp_remote_retrieve_body( $response ), true ) );
			if ( null === $release ) {
				self::record( 'invalid_release', '' );
			}
		}

		if ( null === $release ) {
			set_site_transient( self::CACHE_KEY, array( 'version' => '' ), self::FAIL_TTL );
			return null;
		}
		self::record( 'ok', '', $release['version'] );
		set_site_transient( self::CACHE_KEY, $release, self::CACHE_TTL );
		return $release;
	}

	/**
	 * Remember the result of a check.
	 *
	 * @param string $code    ok|network|http|no_release|invalid_release.
	 * @param string $detail  Error text or HTTP status.
	 * @param string $version Version found.
	 */
	private static function record( string $code, string $detail, string $version = '' ): void {
		update_option(
			self::STATUS_OPTION,
			array(
				'time'    => time(),
				'code'    => $code,
				'detail'  => mb_substr( wp_strip_all_tags( $detail ), 0, 300 ),
				'version' => $version,
			),
			false
		);
	}

	/**
	 * Readable result of the last check, or '' when there was none.
	 */
	public static function status_text(): string {
		$status = get_option( self::STATUS_OPTION, array() );
		if ( ! is_array( $status ) || empty( $status['code'] ) ) {
			return '';
		}
		$version = (string) ( $status['version'] ?? '' );
		$detail  = (string) ( $status['detail'] ?? '' );
		switch ( $status['code'] ) {
			case 'ok':
				$text = version_compare( $version, SNTW_VERSION, '>' )
					/* translators: %s: version number. */
					? sprintf( __( 'Version %s is available. Install it under Plugins or Dashboard > Updates.', 'sentinel-watch' ), $version )
					/* translators: %s: version number. */
					: sprintf( __( 'You have the newest version (%s).', 'sentinel-watch' ), SNTW_VERSION );
				break;
			case 'network':
				/* translators: %s: error message. */
				$text = sprintf( __( 'Your server could not reach GitHub (api.github.com): %s. Your host may block outgoing connections; ask them to allow api.github.com and github.com, or install new versions with the ZIP.', 'sentinel-watch' ), $detail );
				break;
			case 'http':
				/* translators: %s: HTTP status code. */
				$text = sprintf( __( 'GitHub answered with HTTP status %s. Try again later.', 'sentinel-watch' ), $detail );
				break;
			case 'no_release':
				$text = __( 'No published release was found on GitHub yet.', 'sentinel-watch' );
				break;
			default:
				$text = __( 'The latest GitHub release has no valid ZIP and .sha256 file, so it is not offered as an update.', 'sentinel-watch' );
		}
		/* translators: 1: date and time, 2: result. */
		return sprintf( __( 'Last check %1$s: %2$s', 'sentinel-watch' ), wp_date( (string) get_option( 'date_format' ) . ' ' . (string) get_option( 'time_format' ), (int) $status['time'] ), $text );
	}

	/**
	 * Check now: forget both caches and ask GitHub and WordPress again.
	 */
	public static function check_now(): void {
		self::flush();
		self::latest();
		delete_site_transient( 'update_plugins' );
		if ( function_exists( 'wp_update_plugins' ) ) {
			wp_update_plugins();
		}
	}

	/**
	 * Turn the GitHub API answer into what we need. Public for tests.
	 *
	 * @param mixed $data Decoded JSON.
	 * @return array{version:string,package:string,sha256_url:string,url:string,notes:string,published:string}|null
	 */
	public static function parse_release( $data ): ?array {
		if ( ! is_array( $data ) || ! empty( $data['draft'] ) || ! empty( $data['prerelease'] ) ) {
			return null;
		}
		$version = ltrim( (string) ( $data['tag_name'] ?? '' ), 'vV' );
		if ( ! preg_match( '/^\d+\.\d+\.\d+$/', $version ) ) {
			return null;
		}

		$zip_name = SNTW_SLUG . '-' . $version . '.zip';
		$package  = '';
		$sha_url  = '';
		foreach ( (array) ( $data['assets'] ?? array() ) as $asset ) {
			if ( ! is_array( $asset ) ) {
				continue;
			}
			$name = (string) ( $asset['name'] ?? '' );
			$url  = (string) ( $asset['browser_download_url'] ?? '' );
			if ( ! self::is_release_url( $url ) ) {
				continue;
			}
			if ( $zip_name === $name ) {
				$package = $url;
			} elseif ( $zip_name . '.sha256' === $name ) {
				$sha_url = $url;
			}
		}
		if ( '' === $package || '' === $sha_url ) {
			return null;
		}

		return array(
			'version'    => $version,
			'package'    => $package,
			'sha256_url' => $sha_url,
			'url'        => 'https://github.com/' . self::repo() . '/releases/tag/' . rawurlencode( (string) $data['tag_name'] ),
			'notes'      => mb_substr( (string) ( $data['body'] ?? '' ), 0, 20000 ),
			'published'  => (string) ( $data['published_at'] ?? '' ),
		);
	}

	/**
	 * Only download assets of our own repository.
	 *
	 * @param string $url URL.
	 */
	private static function is_release_url( string $url ): bool {
		$prefix = 'https://github.com/' . self::repo() . '/releases/download/';
		return '' !== self::repo() && str_starts_with( $url, $prefix );
	}

	/**
	 * Answer WordPress's update question for this plugin.
	 *
	 * @param mixed                $update      Earlier answer.
	 * @param array<string,string> $plugin_data Plugin header.
	 * @param string               $plugin_file Plugin basename.
	 * @return mixed
	 */
	public static function filter_update( $update, $plugin_data, $plugin_file ) {
		if ( plugin_basename( SNTW_FILE ) !== $plugin_file || ! self::enabled() ) {
			return $update;
		}
		$release = self::latest();
		if ( null === $release ) {
			return $update;
		}
		return array(
			'slug'         => SNTW_SLUG,
			'version'      => $release['version'],
			'package'      => $release['package'],
			'url'          => $release['url'],
			'requires'     => SNTW_MIN_WP,
			'requires_php' => SNTW_MIN_PHP,
		);
	}

	/**
	 * Details popup ("View version details").
	 *
	 * @param mixed  $result Earlier result.
	 * @param string $action API action.
	 * @param object $args   Arguments.
	 * @return mixed
	 */
	public static function filter_plugins_api( $result, $action, $args ) {
		if ( 'plugin_information' !== $action || ! is_object( $args ) || SNTW_SLUG !== ( $args->slug ?? '' ) ) {
			return $result;
		}
		$release = self::latest();
		if ( null === $release ) {
			return $result;
		}
		$notes = '' !== trim( $release['notes'] )
			? '<pre>' . esc_html( $release['notes'] ) . '</pre>'
			: '<p>' . esc_html__( 'See the release page on GitHub.', 'sentinel-watch' ) . '</p>';

		return (object) array(
			'name'          => SNTW_PRODUCT_NAME,
			'slug'          => SNTW_SLUG,
			'version'       => $release['version'],
			'author'        => 'NalO',
			'homepage'      => $release['url'],
			'requires'      => SNTW_MIN_WP,
			'requires_php'  => SNTW_MIN_PHP,
			'last_updated'  => $release['published'],
			'download_link' => $release['package'],
			'sections'      => array(
				'changelog' => $notes,
			),
		);
	}

	/**
	 * Download our own package ourselves: fixed user agent and SHA-256 check.
	 *
	 * @param mixed  $reply   Earlier reply (false to let WordPress download).
	 * @param string $package Package URL.
	 * @return mixed File path, WP_Error or the earlier reply.
	 */
	public static function pre_download( $reply, $package ) {
		if ( false !== $reply || ! is_string( $package ) || ! self::is_release_url( $package ) ) {
			return $reply;
		}
		$release = self::latest( false );
		if ( null === $release || $release['package'] !== $package ) {
			$release = self::latest_uncached();
		}
		if ( null === $release || $release['package'] !== $package ) {
			return new \WP_Error( 'sntw_update_unknown', __( 'This package does not belong to the latest Sentinel Watch release.', 'sentinel-watch' ) );
		}

		$sha = wp_safe_remote_get( $release['sha256_url'], self::request_args() );
		if ( is_wp_error( $sha ) || 200 !== (int) wp_remote_retrieve_response_code( $sha ) ) {
			return new \WP_Error( 'sntw_update_sha', __( 'The checksum of the update could not be downloaded. Nothing was installed.', 'sentinel-watch' ) );
		}
		$expected = strtolower( substr( trim( (string) wp_remote_retrieve_body( $sha ) ), 0, 64 ) );
		if ( ! preg_match( '/^[a-f0-9]{64}$/', $expected ) ) {
			return new \WP_Error( 'sntw_update_sha', __( 'The checksum of the update is not valid. Nothing was installed.', 'sentinel-watch' ) );
		}

		$tmp = wp_tempnam( SNTW_SLUG . '.zip' );
		if ( ! $tmp ) {
			return new \WP_Error( 'sntw_update_tmp', __( 'Could not create a temporary file for the update.', 'sentinel-watch' ) );
		}
		$args             = self::request_args( 120 );
		$args['stream']   = true;
		$args['filename'] = $tmp;
		$args['headers']  = array( 'Accept' => 'application/octet-stream' );
		$response         = wp_safe_remote_get( $package, $args );
		if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			wp_delete_file( $tmp );
			return new \WP_Error( 'sntw_update_download', __( 'The update could not be downloaded. Nothing was installed.', 'sentinel-watch' ) );
		}
		if ( ! hash_equals( $expected, (string) hash_file( 'sha256', $tmp ) ) ) {
			wp_delete_file( $tmp );
			return new \WP_Error( 'sntw_update_mismatch', __( 'The downloaded update does not match its published checksum. Nothing was installed.', 'sentinel-watch' ) );
		}
		return $tmp;
	}

	/**
	 * Fetch the release again, bypassing the cache.
	 *
	 * @return array{version:string,package:string,sha256_url:string,url:string,notes:string,published:string}|null
	 */
	private static function latest_uncached(): ?array {
		self::flush();
		return self::latest();
	}
}
