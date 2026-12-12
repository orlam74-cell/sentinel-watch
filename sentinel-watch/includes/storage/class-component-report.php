<?php
/**
 * Per-component report of the latest scan: verdict, counts and advice per plugin and theme.
 * Stored in one option (not autoloaded); headers are read as text, never included.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Storage;

use NalO\SentinelWatch\Core\Paths;

defined( 'ABSPATH' ) || exit;

/**
 * Component report.
 */
final class Component_Report {

	public const OPTION = 'sntw_component_report';

	public const OFFICIAL     = 'official';
	public const MODIFIED     = 'modified';
	public const UNVERIFIABLE = 'unverifiable';

	/**
	 * The stored report.
	 *
	 * @return array{scan_id:int,items:array<string,array<string,mixed>>}
	 */
	public static function get(): array {
		$data = get_option( self::OPTION, array() );
		return array(
			'scan_id' => (int) ( $data['scan_id'] ?? 0 ),
			'items'   => is_array( $data['items'] ?? null ) ? $data['items'] : array(),
		);
	}

	/**
	 * Store the report of a scan.
	 *
	 * @param int                               $scan_id Scan id.
	 * @param array<string,array<string,mixed>> $items   Items keyed by folder.
	 */
	public static function save( int $scan_id, array $items ): void {
		uasort(
			$items,
			static function ( $a, $b ) {
				return array( self::rank( $a ), strtolower( (string) $a['name'] ), $a['prefix'] ) <=> array( self::rank( $b ), strtolower( (string) $b['name'] ), $b['prefix'] );
			}
		);
		update_option(
			self::OPTION,
			array(
				'scan_id' => $scan_id,
				'items'   => $items,
			),
			false
		);
	}

	/**
	 * Sort rank: components that need attention first.
	 *
	 * @param array<string,mixed> $item Item.
	 */
	public static function rank( array $item ): int {
		if ( ! empty( $item['cluster'] ) ) {
			return 0;
		}
		if ( ! empty( $item['hidden'] ) ) {
			return 1;
		}
		if ( self::MODIFIED === $item['verdict'] ) {
			return 2;
		}
		if ( self::UNVERIFIABLE === $item['verdict'] ) {
			return 3;
		}
		return 4;
	}

	/**
	 * Counts per verdict.
	 *
	 * @return array<string,int>
	 */
	public static function summary(): array {
		$out = array(
			self::OFFICIAL     => 0,
			self::MODIFIED     => 0,
			self::UNVERIFIABLE => 0,
			'cluster'          => 0,
			'hidden'           => 0,
		);
		foreach ( self::get()['items'] as $item ) {
			++$out[ $item['verdict'] ];
			if ( ! empty( $item['cluster'] ) ) {
				++$out['cluster'];
			}
			if ( ! empty( $item['hidden'] ) ) {
				++$out['hidden'];
			}
		}
		return $out;
	}

	/**
	 * Verdict labels.
	 *
	 * @return array<string,string>
	 */
	public static function verdict_labels(): array {
		return array(
			self::OFFICIAL     => __( 'Matches the official version', 'sentinel-watch' ),
			self::MODIFIED     => __( 'Differs from the official version', 'sentinel-watch' ),
			self::UNVERIFIABLE => __( 'Cannot be checked against an official version', 'sentinel-watch' ),
		);
	}

	/**
	 * Why a component cannot be checked.
	 *
	 * @param string $reason Reason code.
	 */
	public static function reason_text( string $reason ): string {
		$texts = array(
			'theme'       => __( 'WordPress.org publishes no checksums for themes. Changes are tracked with the baseline and the content checks.', 'sentinel-watch' ),
			'mu'          => __( 'Must-use plugins have no official version to compare with. Check that you know every file.', 'sentinel-watch' ),
			'not_wporg'   => __( 'This plugin does not come from WordPress.org (for example a premium or custom plugin), so there are no official checksums. Changes are tracked with the baseline and the content checks.', 'sentinel-watch' ),
			'not_found'   => __( 'WordPress.org has no checksums for this version of the plugin.', 'sentinel-watch' ),
			'unavailable' => __( 'The official checksums could not be fetched during this scan.', 'sentinel-watch' ),
			'disabled'    => __( 'Official checksums are switched off in the settings.', 'sentinel-watch' ),
		);
		return $texts[ $reason ] ?? '';
	}

	/**
	 * Name, author and version from the plugin or theme headers, read as text.
	 *
	 * @param string $prefix Relative folder.
	 * @param string $kind   plugin|theme|mu-plugin.
	 * @param string $slug   Slug.
	 * @return array{name:string,author:string,version:string}
	 */
	public static function headers( string $prefix, string $kind, string $slug ): array {
		$abs = Paths::absolute( $prefix );
		$out = array(
			'name'    => '' !== $slug ? $slug : basename( $prefix ),
			'author'  => '',
			'version' => '',
		);
		if ( ! function_exists( 'get_file_data' ) ) {
			return $out;
		}
		$fields = array(
			'name'    => 'theme' === $kind ? 'Theme Name' : 'Plugin Name',
			'author'  => 'Author',
			'version' => 'Version',
		);
		if ( 'theme' === $kind ) {
			return is_file( $abs . '/style.css' ) && ! is_link( $abs . '/style.css' ) ? self::clean( get_file_data( $abs . '/style.css', $fields ), $out ) : $out;
		}
		if ( 'mu-plugin' === $kind ) {
			$out['name'] = __( 'Must-use plugins', 'sentinel-watch' );
			return $out;
		}
		$files = glob( $abs . '/*.php' );
		foreach ( array_slice( is_array( $files ) ? $files : array(), 0, 30 ) as $file ) {
			if ( is_link( $file ) ) {
				continue;
			}
			$data = get_file_data( $file, $fields );
			if ( '' !== trim( (string) $data['name'] ) ) {
				return self::clean( $data, $out );
			}
		}
		return $out;
	}

	/**
	 * Strip tags and limit length.
	 *
	 * @param array<string,string> $data     Header values.
	 * @param array<string,string> $fallback Fallback.
	 * @return array{name:string,author:string,version:string}
	 */
	private static function clean( array $data, array $fallback ): array {
		$name = trim( wp_strip_all_tags( (string) ( $data['name'] ?? '' ) ) );
		return array(
			'name'    => '' !== $name ? mb_substr( $name, 0, 80 ) : $fallback['name'],
			'author'  => mb_substr( trim( wp_strip_all_tags( (string) ( $data['author'] ?? '' ) ) ), 0, 80 ),
			'version' => mb_substr( trim( wp_strip_all_tags( (string) ( $data['version'] ?? '' ) ) ), 0, 40 ),
		);
	}
}
