<?php
/**
 * Remembers when WordPress, plugins and themes were updated, so changed files can be labelled.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Update tracker.
 */
final class Updates_Tracker {

	public const OPTION = 'sntw_component_updates';
	public const WINDOW = 6 * HOUR_IN_SECONDS;

	/**
	 * Hook into the upgrader.
	 */
	public static function register(): void {
		add_action( 'upgrader_process_complete', array( self::class, 'record' ), 10, 2 );
	}

	/**
	 * Record an update.
	 *
	 * @param mixed               $upgrader Upgrader instance.
	 * @param array<string,mixed> $options  Hook data.
	 */
	public static function record( $upgrader, $options ): void {
		if ( ! is_array( $options ) || empty( $options['type'] ) ) {
			return;
		}
		$now        = time();
		$components = array();
		// Uploaded as a ZIP ("replace current with uploaded"): the hook data names no plugin or
		// theme, but the upgrader knows the folder it wrote.
		$folder = is_object( $upgrader ) && isset( $upgrader->result ) && is_array( $upgrader->result ) ? (string) ( $upgrader->result['destination_name'] ?? '' ) : '';
		if ( 'install' === ( $options['action'] ?? '' ) && '' !== $folder && in_array( $options['type'], array( 'plugin', 'theme' ), true ) ) {
			$components[] = $options['type'] . ':' . $folder;
		}
		if ( 'core' === $options['type'] ) {
			$components[] = 'core';
		} elseif ( 'plugin' === $options['type'] ) {
			$list = $options['plugins'] ?? ( isset( $options['plugin'] ) ? array( $options['plugin'] ) : array() );
			foreach ( (array) $list as $plugin_file ) {
				$slug         = str_contains( (string) $plugin_file, '/' ) ? dirname( (string) $plugin_file ) : basename( (string) $plugin_file, '.php' );
				$components[] = 'plugin:' . $slug;
			}
		} elseif ( 'theme' === $options['type'] ) {
			$list = $options['themes'] ?? ( isset( $options['theme'] ) ? array( $options['theme'] ) : array() );
			foreach ( (array) $list as $theme ) {
				$components[] = 'theme:' . (string) $theme;
			}
		}
		foreach ( array_unique( $components ) as $component ) {
			self::mark( $component, $now );
		}
		// A known vulnerability that the update fixed disappears right away, not at the next scan.
		if ( Vuln_Feed::enabled() && Vuln_Feed::generation() > 0 ) {
			foreach ( array_unique( $components ) as $component ) {
				$parts = explode( ':', $component, 2 );
				try {
					\NalO\SentinelWatch\Scanners\Vulns_Scanner::recheck_after_update( $parts[0], 'core' === $parts[0] ? 'wordpress' : strtolower( (string) ( $parts[1] ?? '' ) ) );
				} catch ( \Throwable $e ) {
					unset( $e ); // Never break an update; the next scan catches up.
				}
			}
		}
	}

	/**
	 * Remember that a component was updated now.
	 *
	 * @param string   $component core, plugin:<folder> or theme:<folder>.
	 * @param int|null $time      Time (default now).
	 */
	public static function mark( string $component, ?int $time = null ): void {
		$all               = self::all();
		$all[ $component ] = $time ?? time();
		arsort( $all );
		update_option( self::OPTION, array_slice( $all, 0, 300, true ), false );
	}

	/**
	 * All recorded updates.
	 *
	 * @return array<string,int>
	 */
	public static function all(): array {
		$value = get_option( self::OPTION, array() );
		return is_array( $value ) ? array_map( 'intval', $value ) : array();
	}

	/**
	 * Was the component of this file updated around the time the file was written?
	 *
	 * @param array<string,string> $origin Origin from Paths::classify().
	 * @param int                  $mtime  File modification time.
	 */
	public static function explains_change( array $origin, int $mtime ): bool {
		if ( '' !== (string) ( $origin['install'] ?? '' ) ) {
			// Updates are only tracked for the main installation.
			return false;
		}
		$key = match ( $origin['source'] ) {
			'core'   => 'core',
			'plugin' => 'plugin:' . $origin['slug'],
			'theme'  => 'theme:' . $origin['slug'],
			default  => '',
		};
		if ( '' === $key ) {
			return false;
		}
		$all = self::all();
		if ( empty( $all[ $key ] ) ) {
			return false;
		}
		return abs( $all[ $key ] - $mtime ) <= self::WINDOW;
	}
}
