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
			$findings[] = new Finding( $this->id(), 'core.nested_install', Severity::LOW, (string) $dir, 0, $text, array( 'key' => $version ) );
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
}
