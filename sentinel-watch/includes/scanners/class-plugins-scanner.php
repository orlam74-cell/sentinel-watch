<?php
/**
 * Plugins that run but do not show in the normal plugin list: must-use plugins, drop-ins,
 * active plugins without a valid header and plugins hidden by a filter. Headers are read as text.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Scanners;

use NalO\SentinelWatch\Core\Finding;
use NalO\SentinelWatch\Core\Paths;
use NalO\SentinelWatch\Core\Scan_Context;
use NalO\SentinelWatch\Core\Severity;

defined( 'ABSPATH' ) || exit;

/**
 * Hidden plugins scanner.
 */
final class Plugins_Scanner extends Abstract_Scanner {

	/**
	 * Drop-in file names that WordPress loads from wp-content.
	 */
	private const DROPINS = array( 'advanced-cache.php', 'db.php', 'db-error.php', 'install.php', 'maintenance.php', 'object-cache.php', 'php-error.php', 'fatal-error-handler.php', 'sunrise.php', 'blog-deleted.php', 'blog-inactive.php', 'blog-suspended.php' );

	/**
	 * {@inheritDoc}
	 */
	public function id(): string {
		return 'plugins';
	}

	/**
	 * {@inheritDoc}
	 */
	public function label(): string {
		return __( 'Hidden plugins', 'sentinel-watch' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return __( 'Code that runs on every page but does not appear in the normal plugin list.', 'sentinel-watch' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function resolves_globally(): bool {
		return true;
	}

	/**
	 * Plugin list checks: hidden, unlisted, must-use and drop-ins.
	 *
	 * @param Scan_Context $scan Scan.
	 * @return Finding[]
	 */
	public function scan_global( Scan_Context $scan ): array {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$out = array();

		// Plugins hidden from the list by a filter.
		$all      = get_plugins();
		$filtered = apply_filters( 'all_plugins', $all ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core filter, read only.
		if ( is_array( $filtered ) ) {
			foreach ( array_diff_key( $all, $filtered ) as $file => $data ) {
				$out[] = $this->finding( 'plugin.hidden_by_filter', Severity::HIGH, Paths::relative( WP_PLUGIN_DIR . '/' . $file ), $this->describe( (array) $data ) );
			}
		}

		// Active plugins that WordPress does not list.
		foreach ( (array) get_option( 'active_plugins', array() ) as $file ) {
			$file = (string) $file;
			if ( '' === $file || isset( $all[ $file ] ) ) {
				continue;
			}
			$abs   = WP_PLUGIN_DIR . '/' . $file;
			$note  = is_file( $abs ) ? __( 'The file exists but has no valid plugin header, so it is not listed.', 'sentinel-watch' ) : __( 'The file does not exist (any more).', 'sentinel-watch' );
			$out[] = $this->finding( 'plugin.active_unlisted', is_file( $abs ) ? Severity::HIGH : Severity::LOW, Paths::relative( $abs ), $file . "\n" . $note );
		}

		// Must-use plugins and drop-ins, also in nested installations.
		$roots = array( '' => array( WPMU_PLUGIN_DIR, WP_CONTENT_DIR ) );
		foreach ( Paths::nested_installs() as $dir ) {
			$base          = Paths::absolute( $dir ) . '/wp-content';
			$roots[ $dir ] = array( $base . '/mu-plugins', $base );
		}
		foreach ( $roots as $install => $dirs ) {
			$mu = glob( $dirs[0] . '/*.php' );
			foreach ( is_array( $mu ) ? $mu : array() as $abs ) {
				if ( is_link( $abs ) || ! is_file( $abs ) || 'index.php' === basename( $abs ) ) {
					continue;
				}
				$data     = get_file_data(
					$abs,
					array(
						'Name'   => 'Plugin Name',
						'Author' => 'Author',
					)
				);
				$named    = '' !== trim( (string) $data['Name'] );
				$evidence = $this->describe( $data );
				if ( $this->looks_like_strato( $abs ) ) {
					$evidence .= "\n" . __( 'The file mentions STRATO: hosting providers often add must-use plugins. Ask your host to confirm.', 'sentinel-watch' );
				}
				$out[] = $this->finding( 'plugin.mu_plugin', $named ? Severity::MEDIUM : Severity::HIGH, Paths::relative( $abs ), $evidence, $abs );
			}
			foreach ( self::DROPINS as $name ) {
				$abs = $dirs[1] . '/' . $name;
				if ( is_file( $abs ) && ! is_link( $abs ) ) {
					$data  = get_file_data(
						$abs,
						array(
							'Name'   => 'Plugin Name',
							'Author' => 'Author',
						)
					);
					$out[] = $this->finding( 'plugin.dropin', Severity::LOW, Paths::relative( $abs ), $name . ' · ' . $this->describe( $data ), $abs );
				}
			}
			unset( $install );
		}
		return $out;
	}

	/**
	 * Build a finding, tied to the file's hash so trust is lost when it changes.
	 *
	 * @param string $rule     Rule.
	 * @param string $severity Severity.
	 * @param string $rel      Relative path.
	 * @param string $evidence Evidence.
	 * @param string $abs      Absolute path ('' to derive).
	 */
	private function finding( string $rule, string $severity, string $rel, string $evidence, string $abs = '' ): Finding {
		$abs = '' !== $abs ? $abs : Paths::absolute( $rel );
		$sha = is_file( $abs ) ? (string) hash_file( 'sha256', $abs ) : '';
		return new Finding( $this->id(), $rule, $severity, $rel, 0, $evidence, array( 'key' => $sha ), $sha );
	}

	/**
	 * "Name · Author" from header data.
	 *
	 * @param array<string,mixed> $data Header data.
	 */
	private function describe( array $data ): string {
		$name   = trim( wp_strip_all_tags( (string) ( $data['Name'] ?? '' ) ) );
		$author = trim( wp_strip_all_tags( (string) ( $data['Author'] ?? '' ) ) );
		if ( '' === $name ) {
			return __( 'No plugin name in the file header.', 'sentinel-watch' );
		}
		/* translators: 1: plugin name, 2: author. */
		return '' !== $author ? sprintf( __( '%1$s by %2$s', 'sentinel-watch' ), $name, $author ) : $name;
	}

	/**
	 * Does the start of the file mention STRATO?
	 *
	 * @param string $abs Absolute path.
	 */
	private function looks_like_strato( string $abs ): bool {
		$head = (string) @file_get_contents( $abs, false, null, 0, 8192 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents,WordPress.PHP.NoSilencedErrors.Discouraged
		return (bool) preg_match( '/strato/i', $head );
	}
}
