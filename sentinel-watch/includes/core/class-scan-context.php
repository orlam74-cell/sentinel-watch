<?php
/**
 * Scan-wide information shared with the scanners during one batch.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Scan context.
 */
final class Scan_Context {

	/**
	 * Core checksums for this batch.
	 *
	 * @var array<string,string>|null
	 */
	private ?array $core_files = null;

	/**
	 * Plugin checksums loaded in this batch.
	 *
	 * @var array<string,array>
	 */
	private array $plugin_files = array();

	/**
	 * Core checksums of nested installations loaded in this batch.
	 *
	 * @var array<string,array<string,string>>
	 */
	private array $nested_core = array();

	/**
	 * Constructor.
	 *
	 * @param int                 $scan_id Scan id.
	 * @param array<string,mixed> $state   Scan state (shared by reference with the runner).
	 */
	public function __construct( public int $scan_id, public array &$state ) {
	}

	/**
	 * Is a baseline approved?
	 */
	public function baseline_locked(): bool {
		return Baseline::is_locked();
	}

	/**
	 * Has an earlier scan finished? On the very first scan nothing is reported as "new".
	 */
	public function has_previous_scan(): bool {
		return ! empty( $this->state['has_previous'] );
	}

	/**
	 * Core checksum status for this scan.
	 */
	public function core_checksum_status(): string {
		return (string) ( $this->state['cs']['core_status'] ?? Checksums::UNAVAILABLE );
	}

	/**
	 * Core checksums (path => md5), loaded from cache.
	 *
	 * @return array<string,string>
	 */
	public function core_files(): array {
		if ( null === $this->core_files ) {
			$this->core_files = array();
			if ( Checksums::OK === $this->core_checksum_status() ) {
				$core             = Checksums::core( true );
				$this->core_files = Checksums::OK === $core['status'] ? $core['files'] : array();
			}
		}
		return $this->core_files;
	}

	/**
	 * Core checksums for the main installation ('') or a nested one (its directory).
	 *
	 * @param string $install Install directory, '' for the main installation.
	 * @return array<string,string>
	 */
	public function core_files_for( string $install ): array {
		if ( '' === $install ) {
			return $this->core_files();
		}
		if ( ! isset( $this->nested_core[ $install ] ) ) {
			$info                          = $this->state['cs']['nested'][ $install ] ?? null;
			$this->nested_core[ $install ] = array();
			if ( is_array( $info ) && Checksums::OK === ( $info['status'] ?? '' ) ) {
				$core                          = Checksums::core_for( (string) $info['version'], (string) $info['locale'], true );
				$this->nested_core[ $install ] = Checksums::OK === $core['status'] ? $core['files'] : array();
			}
		}
		return $this->nested_core[ $install ];
	}

	/**
	 * Key of a plugin in the scan state: the slug, prefixed with the install for nested copies.
	 *
	 * @param array $origin Result of Paths::classify().
	 */
	public static function plugin_key( array $origin ): string {
		$install = (string) ( $origin['install'] ?? '' );
		return ( '' === $install ? '' : $install . '|' ) . (string) $origin['slug'];
	}

	/**
	 * Plugin checksums for a slug, if the scan found them.
	 *
	 * @param string $slug Plugin key (slug, or install|slug).
	 * @return array<string,array{md5:string[],sha256:string[]}>|null
	 */
	public function plugin_files( string $slug ): ?array {
		$info = $this->state['cs']['plugins'][ $slug ] ?? null;
		if ( ! is_array( $info ) || Checksums::OK !== ( $info['status'] ?? '' ) ) {
			return null;
		}
		if ( ! isset( $this->plugin_files[ $slug ] ) ) {
			$data                        = Checksums::plugin( (string) ( $info['slug'] ?? $slug ), (string) $info['version'], true );
			$this->plugin_files[ $slug ] = Checksums::OK === $data['status'] ? $data['files'] : array();
		}
		return $this->plugin_files[ $slug ] ? $this->plugin_files[ $slug ] : null;
	}

	/**
	 * Relative path of this plugin's own directory.
	 */
	public function self_dir(): string {
		return Paths::relative( untrailingslashit( SNTW_DIR ) );
	}

	/**
	 * Is a path inside this plugin's own directory?
	 *
	 * @param string $rel Relative path.
	 */
	public function is_self( string $rel ): bool {
		$self = $this->self_dir();
		return '' !== $self && str_starts_with( $rel, $self . '/' );
	}

	/**
	 * Remember a path in a state list (capped).
	 *
	 * @param string $list_name List name.
	 * @param mixed  $value     Value.
	 * @param int    $cap       Max entries.
	 */
	public function remember( string $list_name, $value, int $cap = 500 ): void {
		if ( ! isset( $this->state[ $list_name ] ) || ! is_array( $this->state[ $list_name ] ) ) {
			$this->state[ $list_name ] = array();
		}
		if ( count( $this->state[ $list_name ] ) < $cap ) {
			$this->state[ $list_name ][] = $value;
		}
	}

	/**
	 * A state list.
	 *
	 * @param string $list_name List name.
	 * @return array<int,mixed>
	 */
	public function recall( string $list_name ): array {
		return isset( $this->state[ $list_name ] ) && is_array( $this->state[ $list_name ] ) ? $this->state[ $list_name ] : array();
	}

	/**
	 * Site host without www, lowercase.
	 */
	public static function site_hosts(): array {
		$hosts = array();
		foreach ( array( home_url(), site_url() ) as $url ) {
			$host = wp_parse_url( $url, PHP_URL_HOST );
			if ( $host ) {
				$host    = strtolower( $host );
				$hosts[] = preg_replace( '/^www\./', '', $host );
			}
		}
		return array_values( array_unique( $hosts ) );
	}

	/**
	 * Is a host the site itself (or a subdomain of it)?
	 *
	 * @param string $host Host.
	 */
	public static function is_own_host( string $host ): bool {
		$host = preg_replace( '/^www\./', '', strtolower( trim( $host, '.' ) ) );
		if ( '' === $host || 'localhost' === $host || '%{http_host}' === $host || '%{server_name}' === $host ) {
			return true;
		}
		foreach ( self::site_hosts() as $own ) {
			if ( $host === $own || str_ends_with( $host, '.' . $own ) ) {
				return true;
			}
		}
		return false;
	}
}
