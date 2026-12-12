<?php
/**
 * Plugins, themes and must-use plugins that have findings, with their name and author,
 * for the "Plugin or theme" and "Publisher" filters. Headers are read as text.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Admin;

use NalO\SentinelWatch\Core\Paths;
use NalO\SentinelWatch\Storage\Component_Report;
use NalO\SentinelWatch\Storage\Findings_Repo;
use NalO\SentinelWatch\Storage\Scans_Repo;

defined( 'ABSPATH' ) || exit;

/**
 * Component index.
 */
final class Components {

	/**
	 * Cache key.
	 */
	private const CACHE = 'sntw_components';

	/**
	 * In-request cache.
	 *
	 * @var array<string,array<string,string>>|null
	 */
	private static ?array $list = null;

	/**
	 * Components with open findings, keyed by their folder (relative path).
	 *
	 * @return array<string,array{prefix:string,kind:string,name:string,author:string,install:string}>
	 */
	public static function all(): array {
		if ( null !== self::$list ) {
			return self::$list;
		}
		$latest = Scans_Repo::latest_finished();
		$stamp  = $latest ? (int) $latest->id : 0;
		$cached = get_transient( self::CACHE );
		if ( is_array( $cached ) && ( $cached['stamp'] ?? -1 ) === $stamp && is_array( $cached['list'] ?? null ) ) {
			self::$list = $cached['list'];
			return self::$list;
		}
		$list = array();
		foreach ( Findings_Repo::open_paths() as $path ) {
			$origin = Paths::classify( (string) $path );
			$kind   = (string) $origin['source'];
			if ( ! in_array( $kind, array( 'plugin', 'theme', 'mu-plugin' ), true ) ) {
				continue;
			}
			if ( 'mu-plugin' !== $kind && '' === (string) $origin['slug'] ) {
				continue;
			}
			$sub    = (string) $origin['sub'];
			$prefix = substr( (string) $path, 0, strlen( (string) $path ) - strlen( $sub ) - 1 );
			if ( '' === $prefix || isset( $list[ $prefix ] ) ) {
				continue;
			}
			$list[ $prefix ] = array_merge(
				array(
					'prefix'  => $prefix,
					'kind'    => $kind,
					'install' => (string) ( $origin['install'] ?? '' ),
				),
				self::headers( $prefix, $kind, (string) $origin['slug'] )
			);
		}
		uasort(
			$list,
			static function ( $a, $b ) {
				return strcasecmp( $a['name'] . $a['prefix'], $b['name'] . $b['prefix'] );
			}
		);
		set_transient(
			self::CACHE,
			array(
				'stamp' => $stamp,
				'list'  => $list,
			),
			DAY_IN_SECONDS
		);
		self::$list = $list;
		return $list;
	}

	/**
	 * Publishers (authors) with the folders of their components.
	 *
	 * @return array<string,string[]> author => prefixes
	 */
	public static function publishers(): array {
		$out = array();
		foreach ( self::all() as $prefix => $component ) {
			if ( '' !== $component['author'] ) {
				$out[ $component['author'] ][] = $prefix;
			}
		}
		ksort( $out, SORT_NATURAL | SORT_FLAG_CASE );
		return $out;
	}

	/**
	 * Readable label of a component.
	 *
	 * @param array<string,string> $component Component.
	 */
	public static function label( array $component ): string {
		$kinds = array(
			'plugin'    => __( 'Plugin', 'sentinel-watch' ),
			'theme'     => __( 'Theme', 'sentinel-watch' ),
			'mu-plugin' => __( 'Must-use plugins', 'sentinel-watch' ),
		);
		$label = ( $kinds[ $component['kind'] ] ?? '' ) . ': ' . $component['name'];
		if ( '' !== $component['author'] ) {
			$label .= ' (' . $component['author'] . ')';
		}
		if ( '' !== $component['install'] ) {
			/* translators: %s: folder of another WordPress installation. */
			$label .= ' · ' . sprintf( __( 'copy in %s', 'sentinel-watch' ), $component['install'] . '/' );
		}
		return $label;
	}

	/**
	 * Drop the cache (after a scan).
	 */
	public static function flush(): void {
		self::$list = null;
		delete_transient( self::CACHE );
	}

	/**
	 * Name and author from the plugin or theme headers, read as text.
	 *
	 * @param string $prefix Relative folder.
	 * @param string $kind   plugin|theme|mu-plugin.
	 * @param string $slug   Slug.
	 * @return array{name:string,author:string}
	 */
	private static function headers( string $prefix, string $kind, string $slug ): array {
		$data = Component_Report::headers( $prefix, $kind, $slug );
		return array(
			'name'   => $data['name'],
			'author' => $data['author'],
		);
	}
}
