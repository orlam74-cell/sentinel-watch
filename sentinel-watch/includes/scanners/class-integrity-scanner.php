<?php
/**
 * Module D: File Integrity Monitoring against the approved baseline.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Scanners;

use NalO\SentinelWatch\Core\Baseline;
use NalO\SentinelWatch\Core\File_Context;
use NalO\SentinelWatch\Core\Finding;
use NalO\SentinelWatch\Core\Paths;
use NalO\SentinelWatch\Core\Scan_Context;
use NalO\SentinelWatch\Core\Severity;
use NalO\SentinelWatch\Core\Updates_Tracker;

defined( 'ABSPATH' ) || exit;

/**
 * Integrity scanner.
 */
final class Integrity_Scanner extends Abstract_Scanner {

	/**
	 * {@inheritDoc}
	 */
	public function id(): string {
		return 'integrity';
	}

	/**
	 * {@inheritDoc}
	 */
	public function label(): string {
		return __( 'File Integrity', 'sentinel-watch' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return __( 'New, changed and removed files compared with your approved baseline.', 'sentinel-watch' );
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param File_Context $file File.
	 * @param Scan_Context $scan Scan.
	 */
	public function check_file( File_Context $file, Scan_Context $scan ): array {
		if ( ! $scan->baseline_locked() || $scan->is_self( $file->rel ) ) {
			return array();
		}
		// Files verified (or contradicted) by official checksums are handled by the core module.
		if ( File_Context::CHECKSUM_NONE !== $file->checksum_status ) {
			return array();
		}
		$critical = Paths::is_critical( $file->rel );
		$php      = $file->is_php();

		if ( null === $file->baseline_sha256 ) {
			if ( $file->first_seen < Baseline::locked_time() ) {
				return array();
			}
			if ( $php || $critical ) {
				return array( $this->file_finding( $file, 'int.added_php', Severity::MEDIUM ) );
			}
			if ( 'uploads' === $file->source() ) {
				return array();
			}
			return array( $this->file_finding( $file, 'int.added_other', Severity::INFO ) );
		}

		if ( hash_equals( $file->baseline_sha256, $file->sha256 ) ) {
			return array();
		}

		if ( Updates_Tracker::explains_change( $file->origin, $file->mtime ) && ! $critical ) {
			return array( $this->file_finding( $file, 'int.modified_by_update', Severity::LOW ) );
		}
		if ( $critical ) {
			return array( $this->file_finding( $file, 'int.modified_critical', Severity::HIGH ) );
		}
		if ( $php ) {
			return array( $this->file_finding( $file, 'int.modified_php', Severity::MEDIUM ) );
		}
		return array( $this->file_finding( $file, 'int.modified_other', Severity::LOW ) );
	}

	/**
	 * Finding for a file from the baseline that no longer exists.
	 *
	 * @param object $row File row.
	 */
	public function deleted_finding( object $row ): Finding {
		$rel = (string) $row->path;
		if ( Paths::is_critical( $rel ) || Paths::is_php( $rel ) ) {
			$severity = Severity::MEDIUM;
		} elseif ( 'uploads' === Paths::classify( $rel )['source'] ) {
			$severity = Severity::INFO;
		} else {
			$severity = Severity::LOW;
		}
		return new Finding( $this->id(), 'int.deleted', $severity, $rel, 0, '', array(), (string) $row->baseline_sha256 );
	}
}
