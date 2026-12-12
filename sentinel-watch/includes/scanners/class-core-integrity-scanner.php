<?php
/**
 * WordPress Core Integrity: official checksums for core and WordPress.org plugins,
 * missing core files and available updates.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Scanners;

use NalO\SentinelWatch\Core\Checksums;
use NalO\SentinelWatch\Core\File_Context;
use NalO\SentinelWatch\Core\Finding;
use NalO\SentinelWatch\Core\Paths;
use NalO\SentinelWatch\Core\Scan_Context;
use NalO\SentinelWatch\Core\Severity;
use NalO\SentinelWatch\Storage\Findings_Repo;

defined( 'ABSPATH' ) || exit;

/**
 * Core integrity scanner.
 */
final class Core_Integrity_Scanner extends Abstract_Scanner {

	/**
	 * {@inheritDoc}
	 */
	public function id(): string {
		return 'core';
	}

	/**
	 * {@inheritDoc}
	 */
	public function label(): string {
		return __( 'WordPress Core Integrity', 'sentinel-watch' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return __( 'Core files and WordPress.org plugins compared with the official checksums, plus available updates.', 'sentinel-watch' );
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
	 * @param File_Context $file File.
	 * @param Scan_Context $scan Scan.
	 */
	public function check_file( File_Context $file, Scan_Context $scan ): array {
		if ( 'core' === $file->checksum_source ) {
			if ( File_Context::CHECKSUM_MISMATCH === $file->checksum_status ) {
				return array( $this->file_finding( $file, 'core.modified', Severity::HIGH ) );
			}
			if ( File_Context::CHECKSUM_EXTRA === $file->checksum_status && ( str_starts_with( $file->origin['sub'], 'wp-admin/' ) || str_starts_with( $file->origin['sub'], 'wp-includes/' ) ) ) {
				return array( $this->file_finding( $file, 'core.extra_file', $file->is_php() ? Severity::HIGH : Severity::LOW ) );
			}
			return array();
		}
		if ( 'plugin' === $file->checksum_source ) {
			if ( File_Context::CHECKSUM_MISMATCH === $file->checksum_status ) {
				return array( $this->file_finding( $file, 'plugin.modified', $file->is_php() ? Severity::HIGH : Severity::MEDIUM, 0, '', array( 'plugin' => $file->origin['slug'] ) ) );
			}
			if ( File_Context::CHECKSUM_EXTRA === $file->checksum_status && $file->is_php() ) {
				return array( $this->file_finding( $file, 'plugin.extra_file', Severity::HIGH, 0, '', array( 'plugin' => $file->origin['slug'] ) ) );
			}
		}
		return array();
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param Scan_Context $scan Scan.
	 */
	public function scan_global( Scan_Context $scan ): array {
		$findings = array();
		$status   = $scan->core_checksum_status();

		if ( Checksums::OK !== $status ) {
			$findings[] = new Finding( $this->id(), 'core.checksums_unavailable', Severity::INFO, 'wordpress-core', 0, '', array( 'key' => $status ) );
		} else {
			$missing = array();
			foreach ( array_keys( $scan->core_files() ) as $rel ) {
				if ( str_starts_with( $rel, 'wp-content/' ) ) {
					continue;
				}
				if ( ! file_exists( Paths::absolute( $rel ) ) ) {
					$missing[] = $rel;
				}
			}
			if ( $missing ) {
				sort( $missing );
				$findings[] = new Finding(
					$this->id(),
					'core.missing',
					Severity::INFO,
					'wordpress-core',
					0,
					implode( "\n", array_slice( $missing, 0, 50 ) ),
					array(
						'count' => count( $missing ),
						'key'   => md5( implode( '|', $missing ) ),
					)
				);
			}
		}

		// Nested installations, one finding each.
		foreach ( (array) ( $scan->state['cs']['nested'] ?? array() ) as $dir => $info ) {
			$version = (string) ( $info['version'] ?? '' );
			$status  = (string) ( $info['status'] ?? '' );
			$text    = '' !== $version ? sprintf( 'WordPress %s', $version ) : 'WordPress';
			if ( Checksums::OK === $status ) {
				$text .= ' · ' . __( 'core compared with the official checksums', 'sentinel-watch' );
			} elseif ( Checksums::DISABLED === $status ) {
				$text .= ' · ' . __( 'core not compared: official checksums are switched off', 'sentinel-watch' );
			} else {
				$text .= ' · ' . __( 'core not compared: no official checksums available for this version', 'sentinel-watch' );
			}
			// A copy that visitors can open, or that runs an older WordPress, is a real way in.
			$public   = self::publicly_reachable( (string) $dir );
			$outdated = '' !== $version && version_compare( $version, self::current_wp_version(), '<' );
			if ( null !== $public ) {
				$text .= ' · ' . ( $public ? __( 'publicly reachable over the web', 'sentinel-watch' ) : __( 'not reachable over the web', 'sentinel-watch' ) );
			}
			if ( $outdated ) {
				/* translators: %s: WordPress version. */
				$text .= ' · ' . sprintf( __( 'outdated (current: %s)', 'sentinel-watch' ), self::current_wp_version() );
			}
			$severity = Severity::LOW;
			if ( $public && $outdated ) {
				$severity = Severity::HIGH;
			} elseif ( $public || $outdated ) {
				$severity = Severity::MEDIUM;
			}
			$open    = Findings_Repo::open_count_under( (string) $dir );
			$context = array( 'key' => $version );
			if ( $open ) {
				/* translators: %d: number of findings. */
				$context['notes'] = array( sprintf( _n( '%d open finding in this copy; together they count as this one finding in the Security Score.', '%d open findings in this copy; together they count as this one finding in the Security Score.', $open, 'sentinel-watch' ), $open ) );
			}
			$findings[] = new Finding( $this->id(), 'core.nested_install', $severity, (string) $dir, 0, $text, $context );
		}

		// Available updates, from data WordPress already stores.
		$core = get_site_transient( 'update_core' );
		if ( is_object( $core ) && ! empty( $core->updates ) && is_array( $core->updates ) ) {
			$installed = (string) get_bloginfo( 'version' );
			foreach ( $core->updates as $offer ) {
				if ( isset( $offer->response, $offer->current ) && 'upgrade' === $offer->response && version_compare( (string) $offer->current, $installed, '>' ) ) {
					$findings[] = new Finding(
						$this->id(),
						'core.update_available',
						Severity::MEDIUM,
						'wordpress-core',
						0,
						sprintf( 'WordPress %s → %s', $installed, (string) $offer->current ),
						array( 'key' => (string) $offer->current )
					);
					break;
				}
			}
		}
		$plugins = get_site_transient( 'update_plugins' );
		if ( is_object( $plugins ) && ! empty( $plugins->response ) && is_array( $plugins->response ) ) {
			if ( ! function_exists( 'get_plugins' ) ) {
				require_once ABSPATH . 'wp-admin/includes/plugin.php';
			}
			$all  = get_plugins();
			$dirs = Paths::dirs();
			foreach ( $plugins->response as $file => $info ) {
				if ( ! isset( $all[ $file ] ) ) {
					continue;
				}
				$info       = (object) $info;
				$slug       = str_contains( $file, '/' ) ? dirname( $file ) : $file;
				$findings[] = new Finding(
					$this->id(),
					'plugin.update_available',
					Severity::LOW,
					( '' !== $dirs['plugins'] ? $dirs['plugins'] . '/' : '' ) . $slug,
					0,
					sprintf( '%s %s → %s', (string) $all[ $file ]['Name'], (string) $all[ $file ]['Version'], (string) ( $info->new_version ?? '' ) ),
					array( 'key' => (string) ( $info->new_version ?? '' ) )
				);
			}
		}
		$themes = get_site_transient( 'update_themes' );
		if ( is_object( $themes ) && ! empty( $themes->response ) && is_array( $themes->response ) ) {
			$dirs = Paths::dirs();
			foreach ( $themes->response as $slug => $info ) {
				$theme = wp_get_theme( (string) $slug );
				if ( ! $theme->exists() ) {
					continue;
				}
				$info       = (array) $info;
				$findings[] = new Finding(
					$this->id(),
					'theme.update_available',
					Severity::LOW,
					( '' !== $dirs['themes'] ? $dirs['themes'] . '/' : '' ) . $slug,
					0,
					sprintf( '%s %s → %s', $theme->get( 'Name' ), $theme->get( 'Version' ), (string) ( $info['new_version'] ?? '' ) ),
					array( 'key' => (string) ( $info['new_version'] ?? '' ) )
				);
			}
		}
		return $findings;
	}

	/**
	 * Newest WordPress version this site knows of: its own, or a newer one offered as update.
	 */
	public static function current_wp_version(): string {
		$current = (string) get_bloginfo( 'version' );
		$core    = get_site_transient( 'update_core' );
		if ( is_object( $core ) && ! empty( $core->updates ) && is_array( $core->updates ) ) {
			foreach ( $core->updates as $offer ) {
				if ( isset( $offer->current ) && version_compare( (string) $offer->current, $current, '>' ) ) {
					$current = (string) $offer->current;
				}
			}
		}
		return $current;
	}

	/**
	 * Can visitors open the copy's login page? One request to this site itself. 401, 403,
	 * 404 and 410 mean it is closed; any other answer (also a server error, which means its
	 * code ran) means it is reachable. Null when the site could not reach itself.
	 *
	 * @param string $dir Relative directory of the copy.
	 */
	public static function publicly_reachable( string $dir ): ?bool {
		$segments = array_map( 'rawurlencode', array_filter( explode( '/', $dir ), 'strlen' ) );
		if ( ! $segments ) {
			return null;
		}
		$url = trailingslashit( site_url() ) . implode( '/', $segments ) . '/wp-login.php';
		/**
		 * Filter the reachability of a nested installation (tests, or sites that cannot call themselves).
		 *
		 * @param bool|null $reachable Null to check over HTTP.
		 * @param string    $dir       Relative directory.
		 * @param string    $url       Login URL of the copy.
		 */
		$pre = apply_filters( 'sntw_nested_install_reachable', null, $dir, $url );
		if ( null !== $pre ) {
			return (bool) $pre;
		}
		/** This filter is documented in wp-includes/class-wp-http-streams.php */
		$sslverify = apply_filters( 'https_local_ssl_verify', false ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core filter.
		$response  = wp_remote_head(
			$url,
			array(
				'timeout'     => 5,
				'redirection' => 0,
				'cookies'     => array(),
				'sslverify'   => $sslverify,
				'user-agent'  => 'SentinelWatch/' . SNTW_VERSION . ' (self-check)',
			)
		);
		if ( is_wp_error( $response ) ) {
			return null;
		}
		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( $code >= 300 && $code < 400 ) {
			// Only a redirect to the same login page (for example to https) is followed, once.
			// A redirect elsewhere (home page, another site) means the copy itself is not served.
			$location = (string) wp_remote_retrieve_header( $response, 'location' );
			$path     = (string) wp_parse_url( $location, PHP_URL_PATH );
			if ( '' === $location || ! str_ends_with( $path, '/' . implode( '/', $segments ) . '/wp-login.php' ) ) {
				return false;
			}
			$response = wp_remote_head(
				$location,
				array(
					'timeout'     => 5,
					'redirection' => 0,
					'cookies'     => array(),
					'sslverify'   => $sslverify,
					'user-agent'  => 'SentinelWatch/' . SNTW_VERSION . ' (self-check)',
				)
			);
			if ( is_wp_error( $response ) ) {
				return null;
			}
			$code = (int) wp_remote_retrieve_response_code( $response );
			if ( $code >= 300 && $code < 400 ) {
				return false;
			}
		}
		if ( $code <= 0 ) {
			return null;
		}
		return ! in_array( $code, array( 401, 403, 404, 410 ), true );
	}
}
