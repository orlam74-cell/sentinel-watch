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
	 * @param mixed               $upgrader Upgrader instance (unused).
	 * @param array<string,mixed> $options  Hook data.
	 */
	public static function record( $upgrader, $options ): void {
		unset( $upgrader );
		if ( ! is_array( $options ) || empty( $options['type'] ) ) {
			return;
		}
		$now        = time();
		$components = array();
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
		if ( ! $components ) {
			return;
		}
		$all = self::all();
		foreach ( $components as $component ) {
			$all[ $component ] = $now;
		}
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
