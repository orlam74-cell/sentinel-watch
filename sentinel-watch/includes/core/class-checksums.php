<?php
/**
 * Official checksums from WordPress.org: the only external connections the plugin makes.
 * No site data is sent: a fixed user agent, no cookies, only version, locale and public plugin slug.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Checksum service client with caching.
 */
final class Checksums {

	public const CORE_URL   = 'https://api.wordpress.org/core/checksums/1.0/';
	public const PLUGIN_URL = 'https://downloads.wordpress.org/plugin-checksums/';
	public const CACHE_TTL  = WEEK_IN_SECONDS;
	public const FAIL_TTL   = HOUR_IN_SECONDS;

	public const OK          = 'ok';
	public const DISABLED    = 'disabled';
	public const UNAVAILABLE = 'unavailable';
	public const NOT_FOUND   = 'not_found';

	/**
	 * Request arguments that keep site data out of the request.
	 *
	 * @return array<string,mixed>
	 */
	public static function request_args(): array {
		return array(
			'timeout'            => 10,
			'redirection'        => 2,
			'user-agent'         => 'SentinelWatch/' . SNTW_VERSION,
			'cookies'            => array(),
			'headers'            => array( 'Accept' => 'application/json' ),
			'reject_unsafe_urls' => true,
		);
	}

	/**
	 * Are checksum lookups enabled in the settings?
	 */
	public static function enabled(): bool {
		return (bool) Settings::get( 'checksums_enabled' );
	}

	/**
	 * Core checksums for the installed version and locale.
	 *
	 * @param bool $fetch Allow a remote request when not cached.
	 * @return array{status:string,files:array<string,string>,locale:string}
	 */
	public static function core( bool $fetch = true ): array {
		$version = (string) get_bloginfo( 'version' );
		$locale  = function_exists( 'get_locale' ) ? (string) get_locale() : 'en_US';
		return self::core_for( $version, $locale, $fetch );
	}

	/**
	 * Core checksums for a given version and locale (also used for nested installations).
	 *
	 * @param string $version WordPress version.
	 * @param string $locale  Locale.
	 * @param bool   $fetch   Allow a remote request when not cached.
	 * @return array{status:string,files:array<string,string>,locale:string}
	 */
	public static function core_for( string $version, string $locale, bool $fetch = true ): array {
		if ( '' === $version || ! preg_match( '/^[0-9a-z.\-]+$/i', $version ) ) {
			return array(
				'status' => self::NOT_FOUND,
				'files'  => array(),
				'locale' => $locale,
			);
		}
		if ( ! self::enabled() ) {
			return array(
				'status' => self::DISABLED,
				'files'  => array(),
				'locale' => $locale,
			);
		}
		$key    = 'sntw_cs_core_' . md5( $version . '|' . $locale );
		$cached = get_transient( $key );
		if ( is_array( $cached ) ) {
			return $cached;
		}
		if ( ! $fetch ) {
			return array(
				'status' => self::UNAVAILABLE,
				'files'  => array(),
				'locale' => $locale,
			);
		}
		$result = self::fetch_core( $version, $locale );
		if ( self::OK !== $result['status'] && 'en_US' !== $locale ) {
			$fallback = self::fetch_core( $version, 'en_US' );
			if ( self::OK === $fallback['status'] ) {
				$result = $fallback;
			}
		}
		set_transient( $key, $result, self::OK === $result['status'] ? self::CACHE_TTL : self::FAIL_TTL );
		return $result;
	}

	/**
	 * Request core checksums.
	 *
	 * @param string $version WordPress version.
	 * @param string $locale  Locale.
	 * @return array{status:string,files:array<string,string>,locale:string}
	 */
	private static function fetch_core( string $version, string $locale ): array {
		$url      = add_query_arg(
			array(
				'version' => rawurlencode( $version ),
				'locale'  => rawurlencode( $locale ),
			),
			self::CORE_URL
		);
		$response = wp_remote_get( $url, self::request_args() );
		$out      = array(
			'status' => self::UNAVAILABLE,
			'files'  => array(),
			'locale' => $locale,
		);
		if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return $out;
		}
		$body = json_decode( (string) wp_remote_retrieve_body( $response ), true );
		if ( ! is_array( $body ) || empty( $body['checksums'] ) || ! is_array( $body['checksums'] ) ) {
			return $out;
		}
		$files = $body['checksums'];
		// Some responses are keyed by version.
		if ( isset( $files[ $version ] ) && is_array( $files[ $version ] ) ) {
			$files = $files[ $version ];
		}
		$clean = array();
		foreach ( $files as $path => $md5 ) {
			if ( is_string( $path ) && is_string( $md5 ) && preg_match( '/^[a-f0-9]{32}$/', $md5 ) ) {
				$clean[ $path ] = $md5;
			}
		}
		if ( ! $clean ) {
			return $out;
		}
		$out['status'] = self::OK;
		$out['files']  = $clean;
		return $out;
	}

	/**
	 * Plugins that come from WordPress.org, taken from data WordPress already stores
	 * (the update_plugins transient). No request is made to find out.
	 *
	 * @return array<string,string> plugin directory slug => installed version
	 */
	public static function wporg_plugins(): array {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$updates = get_site_transient( 'update_plugins' );
		$known   = array();
		if ( is_object( $updates ) ) {
			foreach ( array( 'response', 'no_update' ) as $list ) {
				if ( empty( $updates->$list ) || ! is_array( $updates->$list ) ) {
					continue;
				}
				foreach ( $updates->$list as $file => $info ) {
					$info = (object) $info;
					$id   = isset( $info->id ) ? (string) $info->id : '';
					$url  = isset( $info->url ) ? (string) $info->url : '';
					if ( str_starts_with( $id, 'w.org/plugins/' ) || str_contains( $url, 'wordpress.org/plugins/' ) ) {
						$known[ $file ] = true;
					}
				}
			}
		}
		$out = array();
		foreach ( get_plugins() as $file => $data ) {
			if ( ! isset( $known[ $file ] ) || ! str_contains( $file, '/' ) ) {
				continue;
			}
			$slug         = substr( $file, 0, strpos( $file, '/' ) );
			$out[ $slug ] = (string) ( $data['Version'] ?? '' );
		}
		return $out;
	}

	/**
	 * Slugs of plugins WordPress knows to come from WordPress.org (any version), from the
	 * update_plugins transient. Used to check copies of those plugins in nested installations.
	 *
	 * @return array<string,bool>
	 */
	public static function wporg_slugs(): array {
		$updates = get_site_transient( 'update_plugins' );
		$out     = array();
		if ( ! is_object( $updates ) ) {
			return $out;
		}
		foreach ( array( 'response', 'no_update' ) as $list ) {
			if ( empty( $updates->$list ) || ! is_array( $updates->$list ) ) {
				continue;
			}
			foreach ( $updates->$list as $file => $info ) {
				$info = (object) $info;
				$id   = isset( $info->id ) ? (string) $info->id : '';
				$url  = isset( $info->url ) ? (string) $info->url : '';
				if ( str_contains( (string) $file, '/' ) && ( str_starts_with( $id, 'w.org/plugins/' ) || str_contains( $url, 'wordpress.org/plugins/' ) ) ) {
					$out[ substr( (string) $file, 0, strpos( (string) $file, '/' ) ) ] = true;
				}
			}
		}
		return $out;
	}

	/**
	 * Plugin folders whose readme.txt has the WordPress.org layout ("=== Name ===" and a
	 * "Stable tag:" line). Read as text only.
	 *
	 * @param string $abs_plugins_dir Absolute plugins directory.
	 * @return string[] Slugs.
	 */
	public static function wporg_style_plugins_in( string $abs_plugins_dir ): array {
		$out  = array();
		$dirs = glob( $abs_plugins_dir . '/*', GLOB_ONLYDIR );
		foreach ( array_slice( is_array( $dirs ) ? $dirs : array(), 0, 300 ) as $dir ) {
			$slug = basename( $dir );
			if ( is_link( $dir ) || ! preg_match( '/^[a-z0-9._-]+$/i', $slug ) ) {
				continue;
			}
			$readme = $dir . '/readme.txt';
			if ( ! is_file( $readme ) || is_link( $readme ) ) {
				continue;
			}
			$handle = @fopen( $readme, 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.PHP.NoSilencedErrors.Discouraged
			if ( ! $handle ) {
				continue;
			}
			$head = (string) fread( $handle, 4096 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
			fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
			if ( preg_match( '/^\s*===.+===/', $head ) && preg_match( '/^\s*Stable tag:\s*\S+/mi', $head ) ) {
				$out[] = $slug;
			}
		}
		return $out;
	}

	/**
	 * Version of a plugin in a directory, read from the plugin headers as text.
	 *
	 * @param string $abs_dir Absolute plugin directory.
	 */
	public static function plugin_version_in( string $abs_dir ): string {
		$files = glob( $abs_dir . '/*.php' );
		foreach ( array_slice( is_array( $files ) ? $files : array(), 0, 20 ) as $file ) {
			$data = get_file_data(
				$file,
				array(
					'name'    => 'Plugin Name',
					'version' => 'Version',
				)
			);
			if ( '' !== $data['name'] && '' !== $data['version'] ) {
				return (string) $data['version'];
			}
		}
		return '';
	}

	/**
	 * Checksums for one plugin version.
	 *
	 * @param string $slug    Plugin slug.
	 * @param string $version Version.
	 * @param bool   $fetch   Allow a remote request when not cached.
	 * @return array{status:string,files:array<string,array{md5:string[],sha256:string[]}>}
	 */
	public static function plugin( string $slug, string $version, bool $fetch = true ): array {
		if ( ! self::enabled() ) {
			return array(
				'status' => self::DISABLED,
				'files'  => array(),
			);
		}
		$key    = 'sntw_cs_pl_' . md5( $slug . '|' . $version );
		$cached = get_transient( $key );
		if ( is_array( $cached ) ) {
			return $cached;
		}
		if ( ! $fetch ) {
			return array(
				'status' => self::UNAVAILABLE,
				'files'  => array(),
			);
		}
		$out = array(
			'status' => self::UNAVAILABLE,
			'files'  => array(),
		);
		if ( ! preg_match( '/^[a-z0-9._-]+$/i', $slug ) || ! preg_match( '/^[a-z0-9._+-]+$/i', $version ) ) {
			$out['status'] = self::NOT_FOUND;
			return $out;
		}
		$url      = self::PLUGIN_URL . rawurlencode( $slug ) . '/' . rawurlencode( $version ) . '.json';
		$response = wp_remote_get( $url, self::request_args() );
		if ( is_wp_error( $response ) ) {
			set_transient( $key, $out, self::FAIL_TTL );
			return $out;
		}
		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( 404 === $code ) {
			$out['status'] = self::NOT_FOUND;
			set_transient( $key, $out, self::CACHE_TTL );
			return $out;
		}
		$body = json_decode( (string) wp_remote_retrieve_body( $response ), true );
		if ( 200 !== $code || ! is_array( $body ) || empty( $body['files'] ) || ! is_array( $body['files'] ) ) {
			set_transient( $key, $out, self::FAIL_TTL );
			return $out;
		}
		foreach ( $body['files'] as $path => $sums ) {
			if ( ! is_string( $path ) || ! is_array( $sums ) ) {
				continue;
			}
			$out['files'][ $path ] = array(
				'md5'    => array_values( array_filter( (array) ( $sums['md5'] ?? array() ), 'is_string' ) ),
				'sha256' => array_values( array_filter( (array) ( $sums['sha256'] ?? array() ), 'is_string' ) ),
			);
		}
		$out['status'] = $out['files'] ? self::OK : self::UNAVAILABLE;
		set_transient( $key, $out, self::OK === $out['status'] ? self::CACHE_TTL : self::FAIL_TTL );
		return $out;
	}

	/**
	 * Compare a file against a plugin checksum entry.
	 *
	 * @param array{md5:string[],sha256:string[]} $entry  Checksum entry.
	 * @param string                              $sha256 File sha256.
	 * @param string                              $md5    File md5.
	 */
	public static function plugin_entry_matches( array $entry, string $sha256, string $md5 ): bool {
		foreach ( $entry['sha256'] as $sum ) {
			if ( hash_equals( strtolower( $sum ), $sha256 ) ) {
				return true;
			}
		}
		foreach ( $entry['md5'] as $sum ) {
			if ( '' !== $md5 && hash_equals( strtolower( $sum ), $md5 ) ) {
				return true;
			}
		}
		return false;
	}
}
