<?php
/**
 * Plugins and themes as a whole: one verdict per component (matches the official version,
 * modified, or cannot be checked) and a correlation finding when several suspicious files
 * appear together in one component. Headers are read as text; nothing is included.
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
use NalO\SentinelWatch\Storage\Component_Report;
use NalO\SentinelWatch\Storage\Findings_Repo;

defined( 'ABSPATH' ) || exit;

/**
 * Components scanner.
 */
final class Components_Scanner extends Abstract_Scanner {

	/**
	 * Files changed within this many seconds of each other count as one burst.
	 */
	public const BURST_WINDOW = 900;

	/**
	 * Most changed files remembered per component.
	 */
	private const RECENT_CAP = 40;

	/**
	 * Modules whose findings say something about the content of a file.
	 */
	public const CONTENT_MODULES = array( 'php', 'malware', 'files' );

	/**
	 * {@inheritDoc}
	 */
	public function id(): string {
		return 'components';
	}

	/**
	 * {@inheritDoc}
	 */
	public function label(): string {
		return __( 'Plugins and themes', 'sentinel-watch' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return __( 'One verdict per plugin and theme, and a higher risk when several suspicious files appear together in one of them.', 'sentinel-watch' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function resolves_globally(): bool {
		return true;
	}

	/**
	 * Component of a file: folder, kind, slug and install. Null for files outside plugins and themes.
	 *
	 * @param string $rel    Relative path.
	 * @param array  $origin Result of Paths::classify().
	 * @return array{prefix:string,kind:string,slug:string,install:string}|null
	 */
	public static function component_of( string $rel, array $origin ): ?array {
		$kind = (string) $origin['source'];
		if ( ! in_array( $kind, array( 'plugin', 'theme', 'mu-plugin' ), true ) ) {
			return null;
		}
		if ( 'mu-plugin' !== $kind && '' === (string) $origin['slug'] ) {
			return null;
		}
		$sub    = (string) $origin['sub'];
		$prefix = substr( $rel, 0, strlen( $rel ) - strlen( $sub ) - 1 );
		if ( '' === $prefix ) {
			return null;
		}
		return array(
			'prefix'  => $prefix,
			'kind'    => $kind,
			'slug'    => (string) $origin['slug'],
			'install' => (string) ( $origin['install'] ?? '' ),
		);
	}

	/**
	 * Count files per component while the walk hashes them.
	 *
	 * @param File_Context $file File.
	 * @param Scan_Context $scan Scan.
	 */
	public function check_file( File_Context $file, Scan_Context $scan ): array {
		$comp = self::component_of( $file->rel, $file->origin );
		if ( null === $comp ) {
			return array();
		}
		$key = $comp['prefix'];
		if ( ! isset( $scan->state['comp'][ $key ] ) ) {
			$scan->state['comp'][ $key ] = array(
				'kind'     => $comp['kind'],
				'slug'     => $comp['slug'],
				'install'  => $comp['install'],
				'files'    => 0,
				'match'    => 0,
				'mismatch' => 0,
				'extra'    => 0,
				'xphp'     => 0,
				'recent'   => array(),
			);
		}
		$c = &$scan->state['comp'][ $key ];
		++$c['files'];
		if ( File_Context::CHECKSUM_MATCH === $file->checksum_status ) {
			++$c['match'];
		} elseif ( File_Context::CHECKSUM_MISMATCH === $file->checksum_status ) {
			++$c['mismatch'];
		} elseif ( File_Context::CHECKSUM_EXTRA === $file->checksum_status ) {
			++$c['extra'];
			if ( $file->is_php() ) {
				++$c['xphp'];
			}
		}
		// PHP files that are new or changed since the previous scan, for the burst check.
		$changed = $file->is_new || ( null !== $file->prev_sha256 && $file->prev_sha256 !== $file->sha256 );
		if ( $changed && $file->is_php() && $scan->has_previous_scan() && File_Context::CHECKSUM_MATCH !== $file->checksum_status && count( $c['recent'] ) < self::RECENT_CAP ) {
			$c['recent'][] = array( $file->origin['sub'], $file->mtime );
		}
		unset( $c );
		return array();
	}

	/**
	 * Build the component report and the correlation findings.
	 *
	 * @param Scan_Context $scan Scan.
	 * @return Finding[]
	 */
	public function scan_global( Scan_Context $scan ): array {
		$counts   = (array) ( $scan->state['comp'] ?? array() );
		$previous = Component_Report::get();
		$prev     = (array) ( $previous['items'] ?? array() );
		$cs       = (array) ( $scan->state['cs']['plugins'] ?? array() );

		// Open findings per component, in one query.
		$open = Findings_Repo::open_rows_for_components();
		$by   = array();
		foreach ( $open as $row ) {
			$comp = self::component_of( (string) $row->path, Paths::classify( (string) $row->path ) );
			if ( null !== $comp ) {
				$by[ $comp['prefix'] ][] = $row;
			}
		}

		$items    = array();
		$findings = array();
		foreach ( $counts as $prefix => $c ) {
			$prefix  = (string) $prefix;
			$headers = Component_Report::headers( $prefix, (string) $c['kind'], (string) $c['slug'] );
			$cs_key  = ( '' === $c['install'] ? '' : $c['install'] . '|' ) . $c['slug'];
			$cs_info = 'plugin' === $c['kind'] ? ( $cs[ $cs_key ] ?? null ) : null;
			$status  = is_array( $cs_info ) ? (string) ( $cs_info['status'] ?? '' ) : '';
			$missing = array();
			if ( Checksums::OK === $status ) {
				$data = Checksums::plugin( (string) $cs_info['slug'], (string) $cs_info['version'], false );
				foreach ( array_keys( (array) $data['files'] ) as $sub ) {
					if ( ! file_exists( Paths::absolute( $prefix . '/' . $sub ) ) ) {
						$missing[] = (string) $sub;
					}
				}
				sort( $missing );
			}

			$severity_counts = array_fill_keys( Severity::all(), 0 );
			$hidden          = false;
			$suspicious      = array();
			$has_critical    = false;
			foreach ( $by[ $prefix ] ?? array() as $row ) {
				if ( 'open' !== $row->status ) {
					continue;
				}
				++$severity_counts[ $row->severity ];
				if ( in_array( $row->rule_id, array( 'plugin.hidden_by_filter', 'plugin.active_unlisted' ), true ) ) {
					$hidden = true;
				}
				if ( in_array( $row->module, self::CONTENT_MODULES, true ) && in_array( $row->severity, array( Severity::CRITICAL, Severity::HIGH, Severity::MEDIUM ), true ) && Severity::KIND_INFO !== $row->kind ) {
					$suspicious[ (string) $row->path ] = true;
					if ( Severity::CRITICAL === $row->severity ) {
						$has_critical = true;
					}
				}
			}

			if ( Checksums::OK === $status ) {
				$verdict = ( 0 === (int) $c['mismatch'] && 0 === (int) $c['extra'] && ! $missing ) ? Component_Report::OFFICIAL : Component_Report::MODIFIED;
			} else {
				$verdict = Component_Report::UNVERIFIABLE;
			}
			$reason = '';
			if ( Component_Report::UNVERIFIABLE === $verdict ) {
				if ( 'plugin' !== $c['kind'] ) {
					$reason = 'theme' === $c['kind'] ? 'theme' : 'mu';
				} elseif ( '' === $status ) {
					$reason = 'not_wporg';
				} else {
					$reason = $status;
				}
			}

			$items[ $prefix ] = array(
				'prefix'         => $prefix,
				'kind'           => (string) $c['kind'],
				'slug'           => (string) $c['slug'],
				'install'        => (string) $c['install'],
				'name'           => $headers['name'],
				'author'         => $headers['author'],
				'version'        => $headers['version'],
				'verdict'        => $verdict,
				'reason'         => $reason,
				'files'          => (int) $c['files'],
				'mismatch'       => (int) $c['mismatch'],
				'extra'          => (int) $c['extra'],
				'xphp'           => (int) $c['xphp'],
				'missing'        => count( $missing ),
				'missing_sample' => array_slice( $missing, 0, 20 ),
				'hidden'         => $hidden,
				'open'           => $severity_counts,
				'cluster'        => false,
			);

			// Correlation: several signals together in one component.
			$reasons = array();
			$members = array();
			if ( count( $suspicious ) >= 2 ) {
				/* translators: %d: number of files. */
				$reasons[] = sprintf( __( '%d files in this component have suspicious code.', 'sentinel-watch' ), count( $suspicious ) );
				$members   = array_merge( $members, array_keys( $suspicious ) );
			}
			if ( Checksums::OK === $status && 0 === (int) $c['mismatch'] && (int) $c['xphp'] > 0 ) {
				/* translators: %d: number of PHP files. */
				$reasons[] = sprintf( _n( 'The plugin matches the official version, except for %d added PHP file. Added code in an otherwise clean plugin is a common sign of a backdoor.', 'The plugin matches the official version, except for %d added PHP files. Added code in an otherwise clean plugin is a common sign of a backdoor.', (int) $c['xphp'], 'sentinel-watch' ), (int) $c['xphp'] );
				$members   = array_merge( $members, Findings_Repo::paths_with_rule_under( $prefix, 'plugin.extra_file' ) );
			}
			$burst = self::burst( (array) $c['recent'] );
			$same  = isset( $prev[ $prefix ] ) && (string) ( $prev[ $prefix ]['version'] ?? '' ) === $headers['version'];
			if ( count( $burst ) >= 2 && $same ) {
				/* translators: 1: number of PHP files, 2: number of minutes. */
				$reasons[] = sprintf( __( '%1$d PHP files were added or changed within %2$d minutes of each other, while the version of this component stayed the same.', 'sentinel-watch' ), count( $burst ), (int) ( self::BURST_WINDOW / 60 ) );
				foreach ( $burst as $sub ) {
					$members[] = $prefix . '/' . $sub;
				}
			}
			if ( $reasons ) {
				$members = array_values( array_unique( $members ) );
				sort( $members );
				$items[ $prefix ]['cluster'] = true;
				$evidence                    = implode( "\n", $reasons ) . "\n\n" . implode( "\n", array_slice( $members, 0, 20 ) ) . ( count( $members ) > 20 ? "\n…" : '' );
				$findings[]                  = new Finding(
					$this->id(),
					'component.cluster',
					$has_critical ? Severity::CRITICAL : Severity::HIGH,
					$prefix,
					0,
					$evidence,
					array(
						'key'     => md5( implode( '|', $members ) ),
						'members' => array_slice( $members, 0, 50 ),
					)
				);
			}
		}

		// Same publisher name as a verified plugin, but not checkable itself.
		$verified_authors = array();
		foreach ( $items as $item ) {
			if ( Component_Report::UNVERIFIABLE !== $item['verdict'] && '' !== $item['author'] ) {
				$verified_authors[ strtolower( $item['author'] ) ] = true;
			}
		}
		foreach ( $items as $prefix => $item ) {
			$items[ $prefix ]['lookalike'] = Component_Report::UNVERIFIABLE === $item['verdict'] && 'plugin' === $item['kind'] && '' !== $item['author'] && isset( $verified_authors[ strtolower( $item['author'] ) ] );
		}

		Component_Report::save( $scan->scan_id, $items );
		return $findings;
	}

	/**
	 * Largest group of changed files whose modification times lie within the burst window.
	 *
	 * @param array<int,array{0:string,1:int}> $recent Changed files (sub path, mtime).
	 * @return string[] Sub paths.
	 */
	public static function burst( array $recent ): array {
		usort(
			$recent,
			static function ( $a, $b ) {
				return (int) $a[1] <=> (int) $b[1];
			}
		);
		$best  = array();
		$count = count( $recent );
		for ( $i = 0; $i < $count; $i++ ) {
			$group = array();
			for ( $j = $i; $j < $count && (int) $recent[ $j ][1] - (int) $recent[ $i ][1] <= self::BURST_WINDOW; $j++ ) {
				$group[] = (string) $recent[ $j ][0];
			}
			if ( count( $group ) > count( $best ) ) {
				$best = $group;
			}
		}
		return $best;
	}
}
